// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testPKI struct {
	now             time.Time
	root            *x509.Certificate
	intermediate    *x509.Certificate
	leaf            *x509.Certificate
	leafCodeSigning *x509.Certificate
	leafExpired     *x509.Certificate
	selfSigned      *x509.Certificate
	unrelated       *x509.Certificate
	otherRoot       *x509.Certificate
}

type testClock struct {
	now time.Time
}

func (c testClock) Now() time.Time {
	return c.now
}

func (c testClock) NowUTC() time.Time {
	return c.now.UTC()
}

type testAnchors struct {
	anchors  []*x509.Certificate
	err      error
	requests []*AnchorRequest
}

func (p *testAnchors) GetTrustAnchors(_ context.Context, request *AnchorRequest) ([]*x509.Certificate, error) {
	p.requests = append(p.requests, request)

	return p.anchors, p.err
}

type testRevocation struct {
	err    error
	chains [][]*x509.Certificate
}

func (r *testRevocation) CheckRevocation(_ context.Context, chain []*x509.Certificate) error {
	r.chains = append(r.chains, chain)

	return r.err
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	now := time.Now().Truncate(time.Second)

	rootKey, root := newTestCertificate(t, "Root", nil, nil, true, now.Add(-72*time.Hour), now.Add(87600*time.Hour), nil)
	intermediateKey, intermediate := newTestCertificate(t, "Intermediate", root, rootKey, true, now.Add(-72*time.Hour), now.Add(8760*time.Hour), nil)
	_, leaf := newTestCertificate(t, "Leaf", intermediate, intermediateKey, false, now.Add(-time.Hour), now.Add(time.Hour), nil)
	_, leafCodeSigning := newTestCertificate(t, "Leaf Code Signing", intermediate, intermediateKey, false, now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})
	_, leafExpired := newTestCertificate(t, "Leaf Expired", intermediate, intermediateKey, false, now.Add(-48*time.Hour), now.Add(-24*time.Hour), nil)
	_, selfSigned := newTestCertificate(t, "Self Signed", nil, nil, false, now.Add(-time.Hour), now.Add(time.Hour), nil)
	_, unrelated := newTestCertificate(t, "Unrelated", nil, nil, true, now.Add(-time.Hour), now.Add(time.Hour), nil)
	_, otherRoot := newTestCertificate(t, "Other Root", nil, nil, true, now.Add(-time.Hour), now.Add(time.Hour), nil)

	return &testPKI{
		now:             now,
		root:            root,
		intermediate:    intermediate,
		leaf:            leaf,
		leafCodeSigning: leafCodeSigning,
		leafExpired:     leafExpired,
		selfSigned:      selfSigned,
		unrelated:       unrelated,
		otherRoot:       otherRoot,
	}
}

func newTestCertificate(t *testing.T, name string, parent *x509.Certificate, parentKey crypto.Signer, ca bool, notBefore, notAfter time.Time, usages []x509.ExtKeyUsage) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key, signTestCertificate(t, key, name, parent, parentKey, ca, notBefore, notAfter, usages)
}

func signTestCertificate(t *testing.T, key crypto.Signer, name string, parent *x509.Certificate, parentKey crypto.Signer, ca bool, notBefore, notAfter time.Time, usages []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           usages,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}

	if ca {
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

func newTestRSACertificate(t *testing.T, bits int) *x509.Certificate {
	t.Helper()

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RSA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	public := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), bits-1, 1), E: 65537}

	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

func encodeTestChain(certificates ...*x509.Certificate) []any {
	values := make([]any, len(certificates))

	for i, certificate := range certificates {
		values[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return values
}

func encodeTestCompactJWS(t *testing.T, header map[string]any) string {
	t.Helper()

	encoded, err := json.Marshal(header)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(encoded) + ".e30.c2ln"
}
