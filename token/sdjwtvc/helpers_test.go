// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

type testPKI struct {
	root            *x509.Certificate
	intermediate    *x509.Certificate
	leaf            *x509.Certificate
	leaf384         *x509.Certificate
	selfSigned      *x509.Certificate
	otherRoot       *x509.Certificate
	leafKey         crypto.Signer
	leaf384Key      crypto.Signer
	selfSignedKey   crypto.Signer
	holder          *ecdsa.PrivateKey
	other           *ecdsa.PrivateKey
	intermediateKey crypto.Signer
}

type testAnchors struct {
	anchors  []*x509.Certificate
	requests []*x5c.AnchorRequest
}

func (p *testAnchors) GetTrustAnchors(_ context.Context, request *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	p.requests = append(p.requests, request)

	return p.anchors, nil
}

type testKeyProvider struct {
	key      any
	alg      jose.SignatureAlgorithm
	chain    []*x509.Certificate
	err      error
	requests []string
}

func (p *testKeyProvider) GetCredentialSigningKey(_ context.Context, vct string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	p.requests = append(p.requests, vct)

	return p.key, p.alg, p.chain, p.err
}

type testResolver struct {
	identity *IssuerIdentity
	err      error
	calls    int
}

func (r *testResolver) ResolveIssuerKey(_ context.Context, _, _ map[string]any) (*IssuerIdentity, error) {
	r.calls++

	return r.identity, r.err
}

type testStatusChecker struct {
	status     uint8
	err        error
	references []*statuslist.Reference
}

func (c *testStatusChecker) CheckStatus(_ context.Context, reference *statuslist.Reference) (uint8, error) {
	c.references = append(c.references, reference)

	return c.status, c.err
}

type testBinder struct {
	err        error
	identities []*IssuerIdentity
	payloads   []map[string]any
}

func (b *testBinder) BindIssuer(_ context.Context, identity *IssuerIdentity, payload map[string]any) error {
	b.identities = append(b.identities, identity)
	b.payloads = append(b.payloads, payload)

	return b.err
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	now := time.Now().Truncate(time.Second)

	pki := &testPKI{}

	var rootKey crypto.Signer

	rootKey, pki.root = newTestCertificate(t, elliptic.P256(), "Root", nil, nil, true, now)
	pki.intermediateKey, pki.intermediate = newTestCertificate(t, elliptic.P256(), "Intermediate", pki.root, rootKey, true, now)
	pki.leafKey, pki.leaf = newTestCertificate(t, elliptic.P256(), "Leaf", pki.intermediate, pki.intermediateKey, false, now)
	pki.leaf384Key, pki.leaf384 = newTestCertificate(t, elliptic.P384(), "Leaf P-384", pki.intermediate, pki.intermediateKey, false, now)
	pki.selfSignedKey, pki.selfSigned = newTestCertificate(t, elliptic.P256(), "Self Signed", nil, nil, false, now)
	_, pki.otherRoot = newTestCertificate(t, elliptic.P256(), "Other Root", nil, nil, true, now)

	var err error

	pki.holder, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pki.other, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return pki
}

func newTestCertificate(t *testing.T, curve elliptic.Curve, name string, parent *x509.Certificate, parentKey crypto.Signer, ca bool, now time.Time) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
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

	return key, certificate
}

func (p *testPKI) provider() *testKeyProvider {
	return &testKeyProvider{key: p.leafKey, alg: jose.ES256, chain: []*x509.Certificate{p.leaf, p.intermediate}}
}

func (p *testPKI) verifier() *Verifier {
	return &Verifier{Anchors: &testAnchors{anchors: []*x509.Certificate{p.root}}, Policy: Policy{AllowUncheckedStatus: true}}
}

func (p *testPKI) statusVerifier(checker *testStatusChecker) *Verifier {
	verifier := &Verifier{Anchors: &testAnchors{anchors: []*x509.Certificate{p.root}}}

	if checker != nil {
		verifier.Status = checker
	}

	return verifier
}

func (p *testPKI) holderJWK() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: &p.holder.PublicKey}
}

func (p *testPKI) holderJWKClaim(t *testing.T) map[string]any {
	t.Helper()

	raw, err := json.Marshal(p.holderJWK())
	require.NoError(t, err)

	var claim map[string]any

	require.NoError(t, json.Unmarshal(raw, &claim))

	return claim
}

func (p *testPKI) claims(t *testing.T) map[string]any {
	t.Helper()

	return map[string]any{
		"vct":         testVCT,
		"iss":         testIssuer,
		"given_name":  "Arthur",
		"family_name": "Dent",
		"exp":         time.Now().Add(time.Hour).Unix(),
		"cnf":         map[string]any{"jwk": p.holderJWKClaim(t)},
		"status":      map[string]any{"status_list": map[string]any{"idx": 0, "uri": testStatusURI}},
	}
}

func testHeader(chain ...*x509.Certificate) map[string]any {
	return map[string]any{"typ": MediaType, "x5c": encodeTestChain(chain...)}
}

func encodeTestChain(certificates ...*x509.Certificate) []any {
	values := make([]any, len(certificates))

	for i, certificate := range certificates {
		values[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return values
}

func issueTestRaw(t *testing.T, key any, alg jose.SignatureAlgorithm, header, claims map[string]any, disclosable ...claimspath.Pointer) *sdjwt.SDJWT {
	t.Helper()

	issued, err := sdjwt.Issue(t.Context(), &sdjwt.IssueOptions{
		Claims:      claims,
		Disclosable: disclosable,
		Header:      header,
		Key:         key,
		Algorithm:   alg,
	})
	require.NoError(t, err)

	return issued
}

func issueTestCredential(t *testing.T, pki *testPKI) *sdjwt.SDJWT {
	t.Helper()

	issued, err := Issue(t.Context(), pki.provider(), &Credential{
		Type:        testVCT,
		AlsoKnownAs: []string{testVCTGeneral},
		Claims: map[string]any{
			"iss":         testIssuer,
			"given_name":  "Arthur",
			"family_name": "Dent",
			"address":     map[string]any{"locality": "Cottington", "country": "GB"},
			"status":      map[string]any{"status_list": map[string]any{"idx": 7, "uri": testStatusURI}},
		},
		Disclosable: []claimspath.Pointer{
			{claimspath.Key("given_name")},
			{claimspath.Key("address"), claimspath.Key("locality")},
		},
		HolderKey: pki.holderJWK(),
	})
	require.NoError(t, err)

	return issued
}

func issueTestDisclosed(t *testing.T, pki *testPKI, path ...string) string {
	t.Helper()

	payload := pki.claims(t)
	payload[sdjwt.ClaimSDAlg] = sdjwt.HashSHA256

	parent := payload

	for _, name := range path[:len(path)-1] {
		parent = parent[name].(map[string]any)
	}

	name := path[len(path)-1]

	disclosure, err := sdjwt.NewDisclosure("c2FsdC0wMDAwMDAwMDAw", &name, parent[name])
	require.NoError(t, err)

	digest, err := sdjwt.Digest(sdjwt.HashSHA256, disclosure.Encoded)
	require.NoError(t, err)

	delete(parent, name)
	parent[sdjwt.ClaimSD] = []any{digest}

	opts := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{}}

	for k, v := range testHeader(pki.leaf, pki.intermediate) {
		opts.ExtraHeaders[jose.HeaderKey(k)] = v
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: pki.leafKey}, opts)
	require.NoError(t, err)

	raw, err := json.Marshal(payload)
	require.NoError(t, err)

	object, err := signer.Sign(raw)
	require.NoError(t, err)

	token, err := object.CompactSerialize()
	require.NoError(t, err)

	return token + "~" + disclosure.Encoded + "~"
}

func presentTestCredential(t *testing.T, issued *sdjwt.SDJWT, key any) string {
	t.Helper()

	presentation, err := issued.Present(issued.Disclosures, &sdjwt.KeyBindingOptions{
		Key:       key,
		Algorithm: jose.ES256,
		Audience:  testAudience,
		Nonce:     testNonce,
	})
	require.NoError(t, err)

	return presentation
}

func testKeyBindingPolicy() *sdjwt.KeyBindingPolicy {
	return &sdjwt.KeyBindingPolicy{Audience: testAudience, Nonce: testNonce}
}

func decodeTestSegment(t *testing.T, token string, index int) map[string]any {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[index])
	require.NoError(t, err)

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()

	var value map[string]any

	require.NoError(t, decoder.Decode(&value))

	return value
}

type testRevocation struct {
	err error
}

func (r testRevocation) CheckRevocation(_ context.Context, _ []*x509.Certificate) error {
	return r.err
}

func otherHolderKey(pki *testPKI) func(context.Context, map[string]any) (*jose.JSONWebKey, error) {
	return func(context.Context, map[string]any) (*jose.JSONWebKey, error) {
		return &jose.JSONWebKey{Key: &pki.other.PublicKey}, nil
	}
}

func withoutStatus(claims map[string]any) map[string]any {
	delete(claims, "status")

	return claims
}

func withoutCNF(claims map[string]any) map[string]any {
	delete(claims, "cnf")

	return claims
}

func issueTestRawHash(t *testing.T, pki *testPKI, hashAlgorithm string) string {
	t.Helper()

	issued, err := sdjwt.Issue(t.Context(), &sdjwt.IssueOptions{
		Claims:        pki.claims(t),
		Disclosable:   []claimspath.Pointer{{claimspath.Key("given_name")}},
		HashAlgorithm: hashAlgorithm,
		Header:        testHeader(pki.leaf, pki.intermediate),
		Key:           pki.leafKey,
		Algorithm:     jose.ES256,
	})
	require.NoError(t, err)

	return issued.String()
}

func disclosedPaths(disclosures []*sdjwt.Disclosure) []string {
	paths := make([]string, len(disclosures))

	for i, disclosure := range disclosures {
		paths[i] = disclosure.Path.String()
	}

	return paths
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
