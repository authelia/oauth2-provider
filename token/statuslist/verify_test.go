// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/x5c"
)

func TestVerify(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 2, 16, map[uint64]uint8{3: StatusSuspended, 9: StatusInvalid})

	compact, err := Issue(t.Context(), pki.keys(), &Token{URI: testURI, IssuedAt: testNow, ExpiresAt: testNow.Add(24 * time.Hour), TTL: time.Hour, List: list, AggregationURI: testAggregationURI})
	require.NoError(t, err)

	token, err := pki.verifier(newTestClock()).Verify(t.Context(), compact, testURI)
	require.NoError(t, err)

	assert.Equal(t, testURI, token.URI)
	assert.True(t, testNow.Equal(token.IssuedAt))
	assert.True(t, testNow.Add(24*time.Hour).Equal(token.ExpiresAt))
	assert.Equal(t, time.Hour, token.TTL)
	assert.Equal(t, testAggregationURI, token.AggregationURI)
	assert.Equal(t, list.Bytes(), token.List.Bytes())
	assert.Equal(t, 2, token.List.Bits())

	minimal, err := Issue(t.Context(), pki.keys(), &Token{URI: testURI, IssuedAt: testNow, List: list})
	require.NoError(t, err)

	token, err = pki.verifier(newTestClock()).Verify(t.Context(), minimal, testURI)
	require.NoError(t, err)
	assert.True(t, token.ExpiresAt.IsZero())
	assert.Zero(t, token.TTL)

	claims := testClaims(t, list)
	claims["ttl"] = 1.5
	claims["iat"] = float64(testNow.Unix()) + 0.5
	claims["nbf"] = testNow.Unix()

	fractional := signTestToken(t, pki.leafKey, jose.ES256, map[string]any{"typ": "application/statuslist+jwt", "x5c": testChainHeader(pki.leaf, pki.intermediate)}, claims)

	token, err = pki.verifier(newTestClock()).Verify(t.Context(), fractional, testURI)
	require.NoError(t, err)
	assert.Equal(t, 1500*time.Millisecond, token.TTL)
	assert.True(t, testNow.Add(500*time.Millisecond).Equal(token.IssuedAt))

	es384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	verifier := pki.verifier(newTestClock())
	verifier.Policy.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384}

	_, err = verifier.Verify(t.Context(), signTestToken(t, es384Key, jose.ES384, map[string]any{"typ": TokenType, "x5c": testChainHeader(pki.leaf, pki.intermediate)}, testClaims(t, list)), testURI)
	assert.ErrorIs(t, err, ErrTokenInvalid)
	assert.ErrorIs(t, err, x5c.ErrSignature)
}

func TestVerify_Rejects(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, map[uint64]uint8{1: StatusInvalid})

	es384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	type mutation struct {
		key        any
		alg        jose.SignatureAlgorithm
		header     map[string]any
		claims     map[string]any
		policy     Policy
		revocation x5c.RevocationChecker
		raw        string
		trailing   string
	}

	chain := testChainHeader(pki.leaf, pki.intermediate)

	testCases := []struct {
		name     string
		mutate   func(m *mutation)
		expected []error
	}{
		{"ShouldRejectTypeJWT", func(m *mutation) { m.header["typ"] = "JWT" }, []error{ErrTokenInvalid, x5c.ErrType}},
		{"ShouldRejectMissingType", func(m *mutation) { delete(m.header, "typ") }, []error{ErrTokenInvalid, x5c.ErrType}},
		{"ShouldRejectES384ByDefault", func(m *mutation) { m.key, m.alg = es384Key, jose.ES384 }, []error{ErrTokenInvalid, x5c.ErrAlgorithm}},
		{"ShouldRejectAnchorInChain", func(m *mutation) { m.header["x5c"] = testChainHeader(pki.leaf, pki.intermediate, pki.root) }, []error{ErrTokenInvalid, x5c.ErrAnchorInChain}},
		{"ShouldRejectSelfSignedLeaf", func(m *mutation) {
			m.key, m.header["x5c"] = pki.selfSignedKey, testChainHeader(pki.selfSigned)
		}, []error{ErrTokenInvalid, x5c.ErrSelfSignedLeaf}},
		{"ShouldRejectUntrustedAnchor", func(m *mutation) {
			m.key, m.header["x5c"] = pki.otherLeafKey, testChainHeader(pki.otherLeaf)
		}, []error{ErrTokenInvalid, x5c.ErrChainInvalid}},
		{"ShouldRejectMissingChain", func(m *mutation) { delete(m.header, "x5c") }, []error{ErrTokenInvalid, x5c.ErrMissingChain}},
		{"ShouldRejectForgedSignature", func(m *mutation) { m.key = pki.otherKey }, []error{ErrTokenInvalid, x5c.ErrSignature}},
		{"ShouldRejectRevokedAfterSignature", func(m *mutation) { m.revocation = &testRevocation{err: errTestRead} }, []error{ErrTokenInvalid, x5c.ErrRevoked}},
		{"ShouldRejectNotCompact", func(m *mutation) { m.raw = "a.b" }, []error{ErrTokenInvalid}},
		{"ShouldRejectPayloadNotObject", func(m *mutation) { m.raw = "array" }, []error{ErrTokenInvalid}},
		{"ShouldRejectClosingBraceAfterClaims", func(m *mutation) { m.trailing = "}" }, []error{ErrTokenInvalid}},
		{"ShouldRejectClosingBracketAfterClaims", func(m *mutation) { m.trailing = "]" }, []error{ErrTokenInvalid}},
		{"ShouldRejectValueAfterClaims", func(m *mutation) { m.trailing = " x" }, []error{ErrTokenInvalid}},
		{"ShouldRejectObjectAfterClaims", func(m *mutation) { m.trailing = "{}" }, []error{ErrTokenInvalid}},
		{"ShouldRejectRepeatedMember", func(m *mutation) { m.raw = "repeated" }, []error{ErrTokenInvalid}},
		{"ShouldRejectMissingIssuedAt", func(m *mutation) { delete(m.claims, "iat") }, []error{ErrTokenInvalid}},
		{"ShouldRejectStringIssuedAt", func(m *mutation) { m.claims["iat"] = "1797724800" }, []error{ErrTokenInvalid}},
		{"ShouldRejectStringExpiry", func(m *mutation) { m.claims["exp"] = "1797811200" }, []error{ErrTokenInvalid}},
		{"ShouldRejectNotBeforeInFuture", func(m *mutation) { m.claims["nbf"] = testNow.Add(time.Minute).Unix() }, []error{ErrTokenInvalid}},
		{"ShouldRejectStringNotBefore", func(m *mutation) { m.claims["nbf"] = "0" }, []error{ErrTokenInvalid}},
		{"ShouldRejectZeroTTL", func(m *mutation) { m.claims["ttl"] = 0 }, []error{ErrTokenInvalid}},
		{"ShouldRejectNegativeTTL", func(m *mutation) { m.claims["ttl"] = -1 }, []error{ErrTokenInvalid}},
		{"ShouldRejectStringTTL", func(m *mutation) { m.claims["ttl"] = "3600" }, []error{ErrTokenInvalid}},
		{"ShouldRejectNullTTL", func(m *mutation) { m.claims["ttl"] = nil }, []error{ErrTokenInvalid}},
		{"ShouldRejectMissingSubject", func(m *mutation) { delete(m.claims, "sub") }, []error{ErrTokenInvalid}},
		{"ShouldRejectNumberSubject", func(m *mutation) { m.claims["sub"] = 1 }, []error{ErrTokenInvalid}},
		{"ShouldRejectBitsThree", func(m *mutation) { m.claims["status_list"].(map[string]any)["bits"] = 3 }, []error{ErrTokenInvalid, ErrInvalidBits}},
		{"ShouldRejectBitsString", func(m *mutation) { m.claims["status_list"].(map[string]any)["bits"] = "1" }, []error{ErrTokenInvalid, ErrInvalidBits}},
		{"ShouldRejectBitsFraction", func(m *mutation) { m.claims["status_list"].(map[string]any)["bits"] = 1.5 }, []error{ErrTokenInvalid, ErrInvalidBits}},
		{"ShouldRejectMissingBits", func(m *mutation) { delete(m.claims["status_list"].(map[string]any), "bits") }, []error{ErrTokenInvalid, ErrInvalidBits}},
		{"ShouldRejectMissingList", func(m *mutation) { delete(m.claims["status_list"].(map[string]any), "lst") }, []error{ErrTokenInvalid, ErrInvalidList}},
		{"ShouldRejectNumberList", func(m *mutation) { m.claims["status_list"].(map[string]any)["lst"] = 1 }, []error{ErrTokenInvalid, ErrInvalidList}},
		{"ShouldRejectMalformedList", func(m *mutation) { m.claims["status_list"].(map[string]any)["lst"] = "eNrbuRgAAhcBXQ==" }, []error{ErrTokenInvalid, ErrInvalidList}},
		{"ShouldRejectNumberAggregationURI", func(m *mutation) { m.claims["status_list"].(map[string]any)["aggregation_uri"] = 1 }, []error{ErrTokenInvalid}},
		{"ShouldRejectRelativeAggregationURI", func(m *mutation) { m.claims["status_list"].(map[string]any)["aggregation_uri"] = "/statuslists" }, []error{ErrTokenInvalid}},
		{"ShouldRejectMissingStatusList", func(m *mutation) { delete(m.claims, "status_list") }, []error{ErrTokenInvalid}},
		{"ShouldRejectStatusListString", func(m *mutation) { m.claims["status_list"] = "x" }, []error{ErrTokenInvalid}},
		{"ShouldRejectSubjectMismatch", func(m *mutation) { m.claims["sub"] = testURIOther }, []error{ErrSubjectMismatch}},
		{"ShouldRejectSubjectTrailingSlash", func(m *mutation) { m.claims["sub"] = testURI + "/" }, []error{ErrSubjectMismatch}},
		{"ShouldRejectExpiredWithSkew", func(m *mutation) {
			m.policy.ClockSkew = 30 * time.Second
			m.claims["exp"] = testNow.Add(-30 * time.Second).Unix()
		}, []error{ErrExpired}},
		{"ShouldRejectExpiredAtClock", func(m *mutation) { m.claims["exp"] = testNow.Unix() }, []error{ErrExpired}},
		{"ShouldRejectStale", func(m *mutation) {
			m.policy.MaxAge = time.Hour
			m.claims["iat"] = testNow.Add(-2 * time.Hour).Unix()
		}, []error{ErrStale}},
		{"ShouldRejectListOverLimit", func(m *mutation) {
			m.policy.MaxListBytes = 16

			lst, err := newTestList(t, 1, 17*8, nil).Encode()
			require.NoError(t, err)

			m.claims["status_list"].(map[string]any)["lst"] = lst
		}, []error{ErrTokenInvalid, ErrListTooLarge}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := &mutation{
				key:    pki.leafKey,
				alg:    jose.ES256,
				header: map[string]any{"typ": TokenType, "x5c": chain},
				claims: testClaims(t, list),
			}

			tc.mutate(m)

			compact := signTestToken(t, m.key, m.alg, m.header, m.claims)

			switch m.raw {
			case "":
			case "array":
				compact = signTestTokenPayload(t, pki.leafKey, jose.ES256, m.header, []byte(`[1]`))
			case "repeated":
				payload, err := json.Marshal(m.claims)
				require.NoError(t, err)

				compact = signTestTokenPayload(t, pki.leafKey, jose.ES256, m.header, append([]byte(`{"ttl":1,"ttl":2,`), payload[1:]...))
			default:
				compact = m.raw
			}

			if m.trailing != "" {
				payload, err := json.Marshal(m.claims)
				require.NoError(t, err)

				compact = signTestTokenPayload(t, m.key, m.alg, m.header, append(payload, m.trailing...))
			}

			verifier := pki.verifier(newTestClock())
			verifier.Revocation = m.revocation
			verifier.Policy = m.policy

			token, err := verifier.Verify(t.Context(), compact, testURI)
			assert.Nil(t, token)

			for _, expected := range tc.expected {
				assert.ErrorIs(t, err, expected)
			}
		})
	}
}

func TestVerify_Policy(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)

	anchorInChain := signTestToken(t, pki.leafKey, jose.ES256, map[string]any{"typ": TokenType, "x5c": testChainHeader(pki.leaf, pki.intermediate, pki.root)}, testClaims(t, list))

	verifier := pki.verifier(newTestClock())
	verifier.Policy.AllowAnchorInChain = true

	_, err := verifier.Verify(t.Context(), anchorInChain, testURI)
	assert.NoError(t, err)

	selfSigned := signTestToken(t, pki.selfSignedKey, jose.ES256, map[string]any{"typ": TokenType, "x5c": testChainHeader(pki.selfSigned)}, testClaims(t, list))

	verifier = &Verifier{Anchors: &testAnchors{anchors: []*x509.Certificate{pki.selfSigned}}, Clock: newTestClock(), Policy: Policy{AllowAnchorInChain: true, AllowSelfSignedLeaf: true}}

	_, err = verifier.Verify(t.Context(), selfSigned, testURI)
	assert.NoError(t, err)

	compact := signTestToken(t, pki.leafKey, jose.ES256, map[string]any{"typ": TokenType, "x5c": testChainHeader(pki.leaf, pki.intermediate)}, testClaims(t, list))

	var nilVerifier *Verifier

	_, err = nilVerifier.Verify(t.Context(), compact, testURI)
	assert.ErrorIs(t, err, ErrTokenInvalid)

	_, err = (&Verifier{Clock: newTestClock()}).Verify(t.Context(), compact, testURI)
	assert.ErrorIs(t, err, ErrTokenInvalid)
	assert.ErrorIs(t, err, x5c.ErrNoAnchors)

	_, err = pki.verifier(newTestClock()).Verify(t.Context(), compact, "/statuslists/1")
	assert.ErrorIs(t, err, ErrInvalidReference)

	fresh := pki.verifier(newTestClock())
	fresh.Policy.MaxAge = time.Hour

	_, err = fresh.Verify(t.Context(), compact, testURI)
	assert.NoError(t, err)
}
