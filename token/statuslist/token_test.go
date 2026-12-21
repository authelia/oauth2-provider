// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestIssue(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 2, 16, map[uint64]uint8{3: StatusSuspended, 9: StatusInvalid})

	testCases := []struct {
		name     string
		token    *Token
		expected map[string]any
	}{
		{
			"ShouldIssueAllClaims",
			&Token{URI: testURI, IssuedAt: testNow, ExpiresAt: testNow.Add(24 * time.Hour), TTL: time.Hour, List: list},
			map[string]any{"sub": testURI, "iat": json.Number("1797724800"), "exp": json.Number("1797811200"), "ttl": json.Number("3600")},
		},
		{
			"ShouldIssueAggregationURI",
			&Token{URI: testURI, IssuedAt: testNow, ExpiresAt: testNow.Add(24 * time.Hour), TTL: time.Hour, List: list, AggregationURI: testAggregationURI},
			map[string]any{"sub": testURI, "iat": json.Number("1797724800"), "exp": json.Number("1797811200"), "ttl": json.Number("3600")},
		},
		{
			"ShouldOmitZeroExpiryAndTTL",
			&Token{URI: testURI, IssuedAt: testNow, List: list},
			map[string]any{"sub": testURI, "iat": json.Number("1797724800")},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			keys := pki.keys()

			compact, err := Issue(t.Context(), keys, tc.token)
			require.NoError(t, err)

			assert.Equal(t, []string{testURI}, keys.uris)

			header := decodeTestSegment(t, compact, 0)
			assert.Equal(t, TokenType, header["typ"])
			assert.Equal(t, "ES256", header["alg"])
			assert.Equal(t, []any{testChainHeader(pki.leaf)[0], testChainHeader(pki.intermediate)[0]}, header["x5c"])

			claims := decodeTestSegment(t, compact, 1)

			statusList, ok := claims["status_list"].(map[string]any)
			require.True(t, ok)

			delete(claims, "status_list")
			assert.Equal(t, tc.expected, claims)

			assert.Equal(t, json.Number("2"), statusList["bits"])

			if tc.token.AggregationURI == "" {
				assert.NotContains(t, statusList, "aggregation_uri")
			} else {
				assert.Equal(t, testAggregationURI, statusList["aggregation_uri"])
			}

			lst, ok := statusList["lst"].(string)
			require.True(t, ok)

			decoded, err := Decode(2, lst, 0)
			require.NoError(t, err)
			assert.Equal(t, list.Bytes(), decoded.Bytes())
		})
	}
}

func TestIssue_SelfChecks(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)
	token := &Token{URI: testURI, IssuedAt: testNow, ExpiresAt: testNow.Add(time.Hour), TTL: time.Hour, List: list}

	testCases := []struct {
		name  string
		keys  KeyProvider
		token *Token
	}{
		{"ShouldRejectNilKeyProvider", nil, token},
		{"ShouldRejectKeyProviderError", &testKeys{err: errTestRead}, token},
		{"ShouldRejectKeyNotMatchingLeaf", &testKeys{key: pki.otherKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, token},
		{"ShouldRejectNilKey", &testKeys{alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, token},
		{"ShouldRejectSymmetricKey", &testKeys{key: []byte("0123456789abcdef0123456789abcdef"), alg: jose.HS256, chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, token},
		{"ShouldRejectSymmetricAlgorithm", &testKeys{key: pki.leafKey, alg: jose.HS256, chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, token},
		{"ShouldRejectNoneAlgorithm", &testKeys{key: pki.leafKey, alg: "none", chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, token},
		{"ShouldRejectSelfSignedLeaf", &testKeys{key: pki.selfSignedKey, alg: jose.ES256, chain: []*x509.Certificate{pki.selfSigned}}, token},
		{"ShouldRejectAnchorInChain", &testKeys{key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}}, token},
		{"ShouldRejectExpiredLeaf", &testKeys{key: pki.leafExpiredKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leafExpired, pki.intermediate}}, token},
		{"ShouldRejectLeafNotYetValid", pki.keys(), &Token{URI: testURI, IssuedAt: testNow.Add(-48 * time.Hour), List: list}},
		{"ShouldRejectEmptyChain", &testKeys{key: pki.leafKey, alg: jose.ES256}, token},
		{"ShouldRejectNilCertificate", &testKeys{key: pki.leafKey, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, nil}}, token},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := Issue(t.Context(), tc.keys, tc.token)
			assert.ErrorIs(t, err, ErrSigningKey)
			assert.Empty(t, compact)
		})
	}
}

func TestIssue_Rejects(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)

	testCases := []struct {
		name  string
		token *Token
	}{
		{"ShouldRejectNilToken", nil},
		{"ShouldRejectNilList", &Token{URI: testURI, IssuedAt: testNow}},
		{"ShouldRejectRelativeURI", &Token{URI: "/statuslists/1", IssuedAt: testNow, List: list}},
		{"ShouldRejectEmptyURI", &Token{IssuedAt: testNow, List: list}},
		{"ShouldRejectRelativeAggregationURI", &Token{URI: testURI, IssuedAt: testNow, List: list, AggregationURI: "/statuslists"}},
		{"ShouldRejectZeroIssuedAt", &Token{URI: testURI, List: list}},
		{"ShouldRejectExpiryNotAfterIssuedAt", &Token{URI: testURI, IssuedAt: testNow, ExpiresAt: testNow, List: list}},
		{"ShouldRejectExpiryInIssuedAtSecond", &Token{URI: testURI, IssuedAt: testNow.Truncate(time.Second).Add(100 * time.Millisecond), ExpiresAt: testNow.Truncate(time.Second).Add(900 * time.Millisecond), List: list}},
		{"ShouldRejectNegativeTTL", &Token{URI: testURI, IssuedAt: testNow, TTL: -time.Second, List: list}},
		{"ShouldRejectFractionalTTL", &Token{URI: testURI, IssuedAt: testNow, TTL: 1500 * time.Millisecond, List: list}},
		{"ShouldRejectEmptyList", &Token{URI: testURI, IssuedAt: testNow, List: &List{bits: 1}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := Issue(t.Context(), pki.keys(), tc.token)
			assert.ErrorIs(t, err, ErrTokenInvalid)
			assert.Empty(t, compact)
		})
	}
}

func TestSigningPublicKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	edPublic, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	var (
		nilEC  *ecdsa.PrivateKey
		nilRSA *rsa.PrivateKey
		nilJWK *jose.JSONWebKey
	)

	testCases := []struct {
		name     string
		key      any
		expected crypto.PublicKey
	}{
		{"ShouldDeriveECDSA", ecKey, ecKey.Public()},
		{"ShouldDeriveRSA", rsaKey, rsaKey.Public()},
		{"ShouldDeriveEd25519", edKey, edPublic},
		{"ShouldDeriveJWKPointer", &jose.JSONWebKey{Key: ecKey}, ecKey.Public()},
		{"ShouldDeriveJWK", jose.JSONWebKey{Key: ecKey}, ecKey.Public()},
		{"ShouldDeriveSigner", testSigner{ecKey}, ecKey.Public()},
		{"ShouldRejectNilECDSA", nilEC, nil},
		{"ShouldRejectNilRSA", nilRSA, nil},
		{"ShouldRejectNilJWK", nilJWK, nil},
		{"ShouldRejectShortEd25519", ed25519.PrivateKey{0x01}, nil},
		{"ShouldRejectPublicJWK", &jose.JSONWebKey{Key: ecKey.Public()}, nil},
		{"ShouldRejectBytes", []byte("secret"), nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, signingPublicKey(tc.key))
		})
	}

	pki := newTestPKI(t)

	compact, err := Issue(t.Context(), &testKeys{key: &jose.JSONWebKey{Key: pki.leafKey}, alg: jose.ES256, chain: []*x509.Certificate{pki.leaf, pki.intermediate}}, &Token{URI: testURI, IssuedAt: testNow, List: newTestList(t, 1, 8, nil)})
	require.NoError(t, err)

	_, err = pki.verifier(newTestClock()).Verify(t.Context(), compact, testURI)
	assert.NoError(t, err)
}
