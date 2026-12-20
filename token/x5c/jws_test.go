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
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestVerifyCompactJWS(t *testing.T) {
	pki := newTestJWSPKI(t)

	anchors := &testAnchors{anchors: []*x509.Certificate{pki.root}}

	payload := []byte(`{"sub":"https://wallet.example"}`)

	token := signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": encodeTestChain(pki.leaf, pki.intermediate)}, payload)

	actual, err := VerifyCompactJWS(t.Context(), token, pki.policy(anchors, nil))

	require.NoError(t, err)
	assert.Equal(t, payload, actual.Payload)
	assert.Equal(t, testJWSType, actual.Header["typ"])
	require.NotNil(t, actual.Chain)
	assert.Equal(t, []*x509.Certificate{pki.leaf, pki.intermediate, pki.root}, actual.Chain.Chain)
	assert.Equal(t, pki.leaf.PublicKey, actual.Key)
	require.Len(t, anchors.requests, 1)
	assert.Equal(t, &AnchorRequest{Purpose: PurposeWalletAttestation, Subject: "https://wallet.example"}, anchors.requests[0])
}

func TestVerifyCompactJWS_Rejects(t *testing.T) {
	pki := newTestJWSPKI(t)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	chain := encodeTestChain(pki.leaf, pki.intermediate)
	payload := []byte(`{}`)

	testCases := []struct {
		name    string
		token   string
		anchors []*x509.Certificate
		err     error
	}{
		{"ShouldFailWrongType", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": "JWT", "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrType},
		{"ShouldFailMissingType", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrType},
		{"ShouldFailAlgorithmOutsideList", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES384", "typ": testJWSType, "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrAlgorithm},
		{"ShouldFailAlgorithmHS256", signTestJWS(t, []byte("secret"), map[string]any{"alg": "HS256", "typ": testJWSType, "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrAlgorithm},
		{"ShouldFailAlgorithmNone", signTestJWS(t, nil, map[string]any{"alg": "none", "typ": testJWSType, "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrAlgorithm},
		{"ShouldFailMissingChain", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType}, payload), []*x509.Certificate{pki.root}, ErrMissingChain},
		{"ShouldFailAnchorInChain", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": encodeTestChain(pki.leaf, pki.intermediate, pki.root)}, payload), []*x509.Certificate{pki.root}, ErrAnchorInChain},
		{"ShouldFailSelfSignedLeaf", signTestJWS(t, pki.selfSignedKey, map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": encodeTestChain(pki.selfSigned)}, payload), []*x509.Certificate{pki.root}, ErrSelfSignedLeaf},
		{"ShouldFailUnknownAnchor", signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": chain}, payload), []*x509.Certificate{pki.otherRoot}, ErrChainInvalid},
		{"ShouldFailSignatureByAnotherKey", signTestJWS(t, otherKey, map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": chain}, payload), []*x509.Certificate{pki.root}, ErrSignature},
		{"ShouldFailTwoSegments", "eyJhbGciOiJFUzI1NiJ9.e30", []*x509.Certificate{pki.root}, ErrMalformedChain},
		{"ShouldFailFiveSegments", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln.c2ln.c2ln", []*x509.Certificate{pki.root}, ErrMalformedChain},
		{"ShouldFailEmptySegment", "eyJhbGciOiJFUzI1NiJ9..c2ln", []*x509.Certificate{pki.root}, ErrMalformedChain},
		{"ShouldFailHeaderNotBase64URL", "eyJhbGc+OiJFUzI1NiJ9.e30.c2ln", []*x509.Certificate{pki.root}, ErrMalformedChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := VerifyCompactJWS(t.Context(), tc.token, pki.policy(&testAnchors{anchors: tc.anchors}, nil))

			assert.ErrorIs(t, err, tc.err)
			assert.Nil(t, actual)
		})
	}
}

func TestVerifyCompactJWS_SymmetricOnly(t *testing.T) {
	pki := newTestJWSPKI(t)

	policy := pki.policy(&testAnchors{anchors: []*x509.Certificate{pki.root}}, nil)
	policy.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.HS256, "none"}

	actual, err := VerifyCompactJWS(t.Context(), signTestJWS(t, []byte("secret"), map[string]any{"alg": "HS256", "typ": testJWSType}, []byte(`{}`)), policy)

	assert.ErrorIs(t, err, ErrAlgorithm)
	assert.Nil(t, actual)
}

func TestVerifyCompactJWS_Resolver(t *testing.T) {
	pki := newTestJWSPKI(t)

	payload := []byte(`{"sub":"https://wallet.example"}`)

	var calls int

	resolver := func(_ context.Context, header map[string]any, raw []byte) (any, error) {
		calls++

		assert.Equal(t, "attester-1", header["kid"])
		assert.Equal(t, payload, raw)

		return pki.leaf.PublicKey, nil
	}

	actual, err := VerifyCompactJWS(t.Context(), signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType, "kid": "attester-1"}, payload), pki.policy(&testAnchors{anchors: []*x509.Certificate{pki.root}}, resolver))

	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.Nil(t, actual.Chain)
	assert.Equal(t, pki.leaf.PublicKey, actual.Key)
	assert.Equal(t, payload, actual.Payload)

	actual, err = VerifyCompactJWS(t.Context(), signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType, "kid": "attester-1", "x5c": encodeTestChain(pki.leaf, pki.intermediate)}, payload), pki.policy(&testAnchors{anchors: []*x509.Certificate{pki.root}}, resolver))

	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.NotNil(t, actual.Chain)

	failing := func(context.Context, map[string]any, []byte) (any, error) {
		return nil, errors.New("unknown attester")
	}

	actual, err = VerifyCompactJWS(t.Context(), signTestJWS(t, pki.leafKey, map[string]any{"alg": "ES256", "typ": testJWSType}, payload), pki.policy(&testAnchors{anchors: []*x509.Certificate{pki.root}}, failing))

	assert.ErrorContains(t, err, "unknown attester")
	assert.Nil(t, actual)
}

func TestVerifyCompactJWS_RevocationAfterSignature(t *testing.T) {
	pki := newTestJWSPKI(t)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	header := map[string]any{"alg": "ES256", "typ": testJWSType, "x5c": encodeTestChain(pki.leaf, pki.intermediate)}

	revocation := &testRevocation{}

	policy := pki.policy(&testAnchors{anchors: []*x509.Certificate{pki.root}}, nil)
	policy.Revocation = revocation

	actual, err := VerifyCompactJWS(t.Context(), signTestJWS(t, otherKey, header, []byte(`{}`)), policy)

	assert.ErrorIs(t, err, ErrSignature)
	assert.Nil(t, actual)
	assert.Empty(t, revocation.chains)

	actual, err = VerifyCompactJWS(t.Context(), signTestJWS(t, pki.leafKey, header, []byte(`{}`)), policy)

	require.NoError(t, err)
	require.NotNil(t, actual)
	require.Len(t, revocation.chains, 1)
	assert.Equal(t, pki.root, revocation.chains[0][len(revocation.chains[0])-1])

	policy.Revocation = &testRevocation{err: errors.New("revoked by test")}

	actual, err = VerifyCompactJWS(t.Context(), signTestJWS(t, pki.leafKey, header, []byte(`{}`)), policy)

	assert.ErrorIs(t, err, ErrRevoked)
	assert.Nil(t, actual)
}

func TestVerifyCompactJWS_NilPolicy(t *testing.T) {
	actual, err := VerifyCompactJWS(t.Context(), "eyJhbGciOiJFUzI1NiJ9.e30.c2ln", nil)

	assert.ErrorIs(t, err, ErrNoAnchors)
	assert.Nil(t, actual)
}

type testJWSPKI struct {
	now           time.Time
	root          *x509.Certificate
	intermediate  *x509.Certificate
	leaf          *x509.Certificate
	leafKey       crypto.Signer
	selfSigned    *x509.Certificate
	selfSignedKey crypto.Signer
	otherRoot     *x509.Certificate
}

func (p *testJWSPKI) policy(anchors TrustAnchorProvider, resolver func(ctx context.Context, header map[string]any, payload []byte) (any, error)) *JWSPolicy {
	return &JWSPolicy{
		Policy: Policy{
			Anchors: anchors,
			Purpose: PurposeWalletAttestation,
			Subject: "https://wallet.example",
			Clock:   testClock{now: p.now},
		},
		Type:                testJWSType,
		SignatureAlgorithms: []jose.SignatureAlgorithm{jose.ES256},
		Resolver:            resolver,
	}
}

const testJWSType = "oauth-client-attestation+jwt"

func newTestJWSPKI(t *testing.T) *testJWSPKI {
	t.Helper()

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	rootKey, root := newTestCertificate(t, "Root", nil, nil, true, now.Add(-72*time.Hour), now.Add(87600*time.Hour), nil)
	intermediateKey, intermediate := newTestCertificate(t, "Intermediate", root, rootKey, true, now.Add(-72*time.Hour), now.Add(8760*time.Hour), nil)
	leafKey, leaf := newTestCertificate(t, "Leaf", intermediate, intermediateKey, false, now.Add(-time.Hour), now.Add(time.Hour), nil)
	selfSignedKey, selfSigned := newTestCertificate(t, "Self Signed", nil, nil, false, now.Add(-time.Hour), now.Add(time.Hour), nil)
	_, otherRoot := newTestCertificate(t, "Other Root", nil, nil, true, now.Add(-time.Hour), now.Add(time.Hour), nil)

	return &testJWSPKI{
		now:           now,
		root:          root,
		intermediate:  intermediate,
		leaf:          leaf,
		leafKey:       leafKey,
		selfSigned:    selfSigned,
		selfSignedKey: selfSignedKey,
		otherRoot:     otherRoot,
	}
}

func signTestJWS(t *testing.T, key any, header map[string]any, payload []byte) string {
	t.Helper()

	encoded, err := json.Marshal(header)
	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(encoded) + "." + base64.RawURLEncoding.EncodeToString(payload)

	signature := []byte("sig")

	if k, ok := key.(*ecdsa.PrivateKey); ok && header["alg"] == "ES256" {
		digest := sha256.Sum256([]byte(input))

		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		require.NoError(t, err)

		signature = append(padTestInt(r, 32), padTestInt(s, 32)...)
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func padTestInt(value *big.Int, size int) []byte {
	out := make([]byte, size)

	return value.FillBytes(out)
}
