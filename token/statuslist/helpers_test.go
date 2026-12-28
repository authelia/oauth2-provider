// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"bytes"
	"compress/zlib"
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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/x5c"
)

type testVector struct {
	Bits     int        `json:"bits"`
	Size     uint64     `json:"size"`
	LST      string     `json:"lst"`
	Statuses [][]uint64 `json:"statuses"`
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *testClock) NowUTC() time.Time {
	return c.Now().UTC()
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

type testAnchors struct {
	anchors []*x509.Certificate
}

func (p *testAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return p.anchors, nil
}

type testRevocation struct {
	err error
}

func (r *testRevocation) CheckRevocation(_ context.Context, _ []*x509.Certificate) error {
	return r.err
}

type testKeys struct {
	key   any
	alg   jose.SignatureAlgorithm
	chain []*x509.Certificate
	err   error
	uris  []string
}

func (k *testKeys) GetStatusListSigningKey(_ context.Context, uri string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	k.uris = append(k.uris, uri)

	return k.key, k.alg, k.chain, k.err
}

type testFetcher struct {
	mu      sync.Mutex
	calls   atomic.Int64
	tokens  map[string]string
	err     error
	release chan struct{}
}

func (f *testFetcher) FetchStatusListToken(ctx context.Context, uri string) (string, error) {
	f.calls.Add(1)

	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return "", f.err
	}

	return f.tokens[uri], nil
}

func (f *testFetcher) set(uri, token string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.tokens == nil {
		f.tokens = map[string]string{}
	}

	f.tokens[uri] = token
}

type testSlowFetcher struct {
	*testFetcher

	clock *testClock
	delay time.Duration
}

func (f *testSlowFetcher) FetchStatusListToken(ctx context.Context, uri string) (string, error) {
	compact, err := f.testFetcher.FetchStatusListToken(ctx, uri)

	f.clock.Advance(f.delay)

	return compact, err
}

type testPKI struct {
	root            *x509.Certificate
	intermediate    *x509.Certificate
	leaf            *x509.Certificate
	leafKey         crypto.Signer
	leafExpired     *x509.Certificate
	leafExpiredKey  crypto.Signer
	selfSigned      *x509.Certificate
	selfSignedKey   crypto.Signer
	otherRoot       *x509.Certificate
	otherKey        crypto.Signer
	otherLeaf       *x509.Certificate
	otherLeafKey    crypto.Signer
	intermediateKey crypto.Signer
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()

	pki := &testPKI{}

	var rootKey, otherRootKey crypto.Signer

	rootKey, pki.root = newTestCertificate(t, "Root", nil, nil, true, testNow.Add(-72*time.Hour), testNow.Add(87600*time.Hour))
	pki.intermediateKey, pki.intermediate = newTestCertificate(t, "Intermediate", pki.root, rootKey, true, testNow.Add(-72*time.Hour), testNow.Add(8760*time.Hour))
	pki.leafKey, pki.leaf = newTestCertificate(t, "Leaf", pki.intermediate, pki.intermediateKey, false, testNow.Add(-24*time.Hour), testNow.Add(720*time.Hour))
	pki.leafExpiredKey, pki.leafExpired = newTestCertificate(t, "Leaf Expired", pki.intermediate, pki.intermediateKey, false, testNow.Add(-48*time.Hour), testNow.Add(-24*time.Hour))
	pki.selfSignedKey, pki.selfSigned = newTestCertificate(t, "Self Signed", nil, nil, false, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	otherRootKey, pki.otherRoot = newTestCertificate(t, "Other Root", nil, nil, true, testNow.Add(-72*time.Hour), testNow.Add(87600*time.Hour))
	pki.otherLeafKey, pki.otherLeaf = newTestCertificate(t, "Other Leaf", pki.otherRoot, otherRootKey, false, testNow.Add(-24*time.Hour), testNow.Add(720*time.Hour))

	var err error

	pki.otherKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return pki
}

func (p *testPKI) keys() *testKeys {
	return &testKeys{key: p.leafKey, alg: jose.ES256, chain: []*x509.Certificate{p.leaf, p.intermediate}}
}

func (p *testPKI) verifier(c *testClock) *Verifier {
	return &Verifier{Anchors: &testAnchors{anchors: []*x509.Certificate{p.root}}, Clock: c}
}

func newTestCertificate(t *testing.T, name string, parent *x509.Certificate, parentKey crypto.Signer, ca bool, notBefore, notAfter time.Time) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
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

func newTestClock() *testClock {
	return &testClock{now: testNow}
}

func loadTestVectors(t testing.TB) map[string]*testVector {
	t.Helper()

	paths, err := filepath.Glob(filepath.Join(testFixtures, "*.json"))
	require.NoError(t, err)
	require.Len(t, paths, 4)

	vectors := make(map[string]*testVector, len(paths))

	for _, path := range paths {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)

		vector := &testVector{}
		require.NoError(t, json.Unmarshal(raw, vector))

		vectors[strings.TrimSuffix(filepath.Base(path), ".json")] = vector
	}

	return vectors
}

func testClaims(t *testing.T, list *List) map[string]any {
	t.Helper()

	lst, err := list.Encode()
	require.NoError(t, err)

	return map[string]any{
		"sub": testURI,
		"iat": testNow.Unix(),
		"exp": testNow.Add(24 * time.Hour).Unix(),
		"ttl": 3600,
		"status_list": map[string]any{
			"bits": list.Bits(),
			"lst":  lst,
		},
	}
}

func signTestToken(t *testing.T, key any, alg jose.SignatureAlgorithm, header map[string]any, claims map[string]any) string {
	t.Helper()

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	return signTestTokenPayload(t, key, alg, header, payload)
}

func signTestTokenPayload(t *testing.T, key any, alg jose.SignatureAlgorithm, header map[string]any, payload []byte) string {
	t.Helper()

	opts := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{}}

	for k, v := range header {
		opts.ExtraHeaders[jose.HeaderKey(k)] = v
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err := signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func testChainHeader(certificates ...*x509.Certificate) []string {
	encoded := make([]string, len(certificates))

	for i, certificate := range certificates {
		encoded[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return encoded
}

func decodeTestSegment(t *testing.T, compact string, index int) map[string]any {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[index])
	require.NoError(t, err)

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()

	object := map[string]any{}
	require.NoError(t, decoder.Decode(&object))

	return object
}

func newTestList(t *testing.T, bits int, size uint64, set map[uint64]uint8) *List {
	t.Helper()

	list, err := NewList(bits, size)
	require.NoError(t, err)

	for index, status := range set {
		require.NoError(t, list.Set(index, status))
	}

	return list
}

type testCountingReader struct {
	n int
}

func (r *testCountingReader) Read(p []byte) (int, error) {
	clear(p)
	r.n += len(p)

	return len(p), nil
}

type testErrorReader struct{}

func (r *testErrorReader) Read(_ []byte) (int, error) {
	return 0, errTestRead
}

func testDeflate(t testing.TB, data []byte) []byte {
	t.Helper()

	buf := &bytes.Buffer{}

	w, err := zlib.NewWriterLevel(buf, zlib.BestCompression)
	require.NoError(t, err)

	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return buf.Bytes()
}

func issueTestToken(t *testing.T, pki *testPKI, uri string, list *List, ttl, exp time.Duration) string {
	t.Helper()

	return issueTestTokenAt(t, pki, uri, list, testNow, ttl, exp)
}

func issueTestTokenAt(t *testing.T, pki *testPKI, uri string, list *List, iat time.Time, ttl, exp time.Duration) string {
	t.Helper()

	compact, err := Issue(t.Context(), pki.keys(), &Token{URI: uri, IssuedAt: iat, ExpiresAt: iat.Add(exp), TTL: ttl, List: list})
	require.NoError(t, err)

	return compact
}

type testSigner struct {
	crypto.Signer
}

type testChecker struct {
	status     uint8
	err        error
	references []*Reference
}

func (c *testChecker) CheckStatus(_ context.Context, reference *Reference) (uint8, error) {
	c.references = append(c.references, reference)

	return c.status, c.err
}
