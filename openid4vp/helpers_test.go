// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/x5c"
)

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow
}

func (testClock) NowUTC() time.Time {
	return testNow
}

func (testClock) GetClock(_ context.Context) clock.Clock {
	return testClock{}
}

type testIdentityProvider struct {
	identity *openid4vp.ClientIdentity
}

func (p testIdentityProvider) GetVerifierIdentity(_ context.Context) (*openid4vp.ClientIdentity, error) {
	if p.identity == nil {
		return nil, errors.New("no identity")
	}

	return p.identity, nil
}

type testAnchors struct {
	anchors []*x509.Certificate
}

func (a testAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return a.anchors, nil
}

type testPolicy struct {
	err error
}

func (p testPolicy) CheckPresentation(_ context.Context, _ *openid4vp.Transaction, _ *openid4vp.Presentation) error {
	return p.err
}

func testStores() map[string]openid4vp.Storage {
	memory := storage.NewMemoryStore()
	memory.Clock = func() time.Time { return testNow }

	hydrating := storage.NewHydratingMemoryStore()
	hydrating.Clock = func() time.Time { return testNow }

	return map[string]openid4vp.Storage{
		"MemoryStore":          memory,
		"HydratingMemoryStore": hydrating,
	}
}

func newTestConfig(identity *openid4vp.ClientIdentity) openid4vp.Config {
	return openid4vp.Config{
		Identity:    testIdentityProvider{identity: identity},
		Anchors:     testAnchors{},
		Policy:      testPolicy{},
		Clock:       testClock{},
		RequestURI:  "https://rp.example/request",
		ResponseURI: "https://rp.example/response",
	}
}

func algorithms(values []jose.SignatureAlgorithm) []string {
	out := make([]string, len(values))

	for i, value := range values {
		out[i] = string(value)
	}

	return out
}

type testCertificate struct {
	Name         string
	CA           bool
	DNSNames     []string
	NotBefore    time.Time
	NotAfter     time.Time
	KeyUsage     x509.KeyUsage
	OmitKeyUsage bool
}

type testPKI struct {
	RootKey         *ecdsa.PrivateKey
	Root            *x509.Certificate
	IntermediateKey *ecdsa.PrivateKey
	Intermediate    *x509.Certificate
	LeafKey         *ecdsa.PrivateKey
	Leaf            *x509.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	pki := &testPKI{
		RootKey:         newTestKey(t),
		IntermediateKey: newTestKey(t),
		LeafKey:         newTestKey(t),
	}

	pki.Root = newTestCertificate(t, pki.RootKey, testCertificate{Name: "Root", CA: true, NotBefore: testNow.Add(-72 * time.Hour), NotAfter: testNow.Add(87600 * time.Hour)}, nil, nil)
	pki.Intermediate = newTestCertificate(t, pki.IntermediateKey, testCertificate{Name: "Intermediate", CA: true, NotBefore: testNow.Add(-72 * time.Hour), NotAfter: testNow.Add(8760 * time.Hour)}, pki.Root, pki.RootKey)
	pki.Leaf = pki.NewLeaf(t, pki.LeafKey, testCertificate{Name: "Verifier", DNSNames: []string{"rp.example"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(24 * time.Hour)})

	return pki
}

func (pki *testPKI) NewLeaf(t *testing.T, key crypto.Signer, options testCertificate) *x509.Certificate {
	t.Helper()

	return newTestCertificate(t, key, options, pki.Intermediate, pki.IntermediateKey)
}

func (pki *testPKI) Chain() []*x509.Certificate {
	return []*x509.Certificate{pki.Leaf, pki.Intermediate}
}

func (pki *testPKI) Identity(prefix openid4vp.ClientIDPrefix) *openid4vp.ClientIdentity {
	return &openid4vp.ClientIdentity{
		Prefix:  prefix,
		Key:     newTestJWK(pki.LeafKey),
		Chain:   pki.Chain(),
		DNSName: "rp.example",
	}
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newTestJWK(key crypto.Signer) *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: key, Algorithm: string(jose.ES256), Use: "sig"}
}

func newTestCertificate(t *testing.T, key crypto.Signer, options testCertificate, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: options.Name},
		DNSNames:              options.DNSNames,
		NotBefore:             options.NotBefore,
		NotAfter:              options.NotAfter,
		KeyUsage:              options.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  options.CA,
	}

	switch {
	case options.OmitKeyUsage:
		template.KeyUsage = 0
	case template.KeyUsage == 0:
		template.KeyUsage = x509.KeyUsageDigitalSignature
	}

	if options.CA && !options.OmitKeyUsage {
		template.KeyUsage |= x509.KeyUsageCertSign
	}

	if parent == nil {
		parent, parentKey = template, key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}
