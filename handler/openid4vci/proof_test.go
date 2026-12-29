// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestValidateCredentialProofs(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestProofConfig(clock)
	strategy := &DefaultStrategy{Config: config}
	configuration := config.CredentialIssuer.Configurations[0]
	client := &oauth2.DefaultClient{ID: "wallet"}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	keyA := newTestProofKey(t, elliptic.P256())
	keyB := newTestProofKey(t, elliptic.P256())
	keyP384 := newTestProofKey(t, elliptic.P384())

	certificate := newTestProofCertificate(t, keyA)

	claims := func(mutate func(claims map[string]any)) map[string]any {
		c := map[string]any{"aud": config.Issuer, "iat": clock.now.Unix(), "nonce": nonce, "iss": client.ID}

		if mutate != nil {
			mutate(c)
		}

		return c
	}

	valid := func(key *ecdsa.PrivateKey) string {
		return mintTestProof(t, jose.ES256, key, publicTestJWK(key), nil, claims(nil))
	}

	testCases := []struct {
		name   string
		client oauth2.Client
		proofs []string
		keys   []*ecdsa.PrivateKey
		err    error
	}{
		{
			name:   "ShouldPassWithAValidProof",
			client: client,
			proofs: []string{valid(keyA)},
			keys:   []*ecdsa.PrivateKey{keyA},
		},
		{
			name:   "ShouldPassWithTheMediaTypeForm",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"typ": "application/openid4vci-proof+jwt"}, claims(nil))},
			keys:   []*ecdsa.PrivateKey{keyA},
		},
		{
			name:   "ShouldPassWithoutIssuer",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { delete(c, "iss") }))},
			keys:   []*ecdsa.PrivateKey{keyA},
		},
		{
			name:   "ShouldPassWithoutClientOrIssuer",
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { delete(c, "iss") }))},
			keys:   []*ecdsa.PrivateKey{keyA},
		},
		{
			name:   "ShouldPassWithTwoDistinctKeysInOrder",
			client: client,
			proofs: []string{valid(keyB), valid(keyA)},
			keys:   []*ecdsa.PrivateKey{keyB, keyA},
		},
		{
			name:   "ShouldFailWithTheDPoPType",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"typ": "dpop+jwt"}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithoutType",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"typ": nil}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAlgNone",
			client: client,
			proofs: []string{mintUnsignedTestProof(t, publicTestJWK(keyA), claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithHS256",
			client: client,
			proofs: []string{mintTestProof(t, jose.HS256, []byte(strings.Repeat("k", 32)), publicTestJWK(keyA), nil, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAnAlgorithmOutsideTheConfiguration",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES384, keyP384, publicTestJWK(keyP384), nil, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAPrivateKey",
			client: client,
			proofs: []string{mintRawTestProof(t, keyA, map[string]any{"alg": "ES256", "typ": jwt.JSONWebTokenTypeOpenID4VCIProof, "jwk": &jose.JSONWebKey{Key: keyA}}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithoutAKey",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, nil, nil, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithKeyIDAndNoKey",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, nil, map[string]any{"kid": "did:example:123#0"}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithKeyAndKeyID",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"kid": "0"}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithKeyAndCertificateChain",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(certificate)}}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAKeyAttestation",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"key_attestation": "eyJ.eyJ.sig"}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithATrustChain",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), map[string]any{"trust_chain": []string{"eyJ.eyJ.sig"}}, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithABadSignature",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyB, publicTestJWK(keyA), nil, claims(nil))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAudienceArray",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["aud"] = []string{config.Issuer} }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAnotherIssuerAudience",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["aud"] = "https://other.example.com" }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithoutAudience",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { delete(c, "aud") }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAnOldIssuedAt",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["iat"] = clock.now.Add(-10 * time.Minute).Unix() }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAFutureIssuedAt",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["iat"] = clock.now.Add(time.Hour).Unix() }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAStringIssuedAt",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["iat"] = "1700000000" }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAnotherClientIssuer",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["iss"] = "other" }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithIssuerAndNoClient",
			proofs: []string{valid(keyA)},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldPassWithAnAnonymousClientAndNoIssuer",
			client: &oauth2.DefaultClient{},
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { delete(c, "iss") }))},
			keys:   []*ecdsa.PrivateKey{keyA},
		},
		{
			name:   "ShouldFailWithAnEmptyIssuerAndAnAnonymousClient",
			client: &oauth2.DefaultClient{},
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["iss"] = "" }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithoutNonce",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { delete(c, "nonce") }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithANumericNonce",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["nonce"] = 1 }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithATamperedNonce",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(c map[string]any) { c["nonce"] = tamperTestNonce(t, nonce) }))},
			err:    oauth2.ErrInvalidNonce,
		},
		{
			name:   "ShouldFailWithTwoProofsOfTheSameKey",
			client: client,
			proofs: []string{valid(keyA), valid(keyA)},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithARepeatedMember",
			client: client,
			proofs: []string{mintTestProof(t, jose.ES256, keyA, publicTestJWK(keyA), nil, claims(func(claims map[string]any) { claims["extra"] = json.RawMessage(`{"a":1,"a":2}`) }))},
			err:    oauth2.ErrInvalidProof,
		},
		{
			name:   "ShouldFailWithAMalformedProof",
			client: client,
			proofs: []string{"not-a-jwt"},
			err:    oauth2.ErrInvalidProof,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := strategy.ValidateCredentialProofs(t.Context(), tc.client, configuration, &oauth2.CredentialProofs{Type: oauth2.CredentialProofTypeJWT, Values: tc.proofs})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			require.Len(t, result.Keys, len(tc.keys))

			for i, key := range tc.keys {
				assert.True(t, result.Keys[i].IsPublic())
				assert.True(t, key.PublicKey.Equal(result.Keys[i].Key))
				assert.Nil(t, result.Attestations[i])
			}
		})
	}
}

func TestValidateCredentialProofsSecurityProfile(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestProofConfig(clock)
	config.CredentialIssuer.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256, jose.RS256}
	strategy := &DefaultStrategy{Config: config}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)

	require.NoError(t, err)

	proof := mintTestProof(t, jose.RS256, rsaKey, &jose.JSONWebKey{Key: &rsaKey.PublicKey}, nil, map[string]any{"aud": config.Issuer, "iat": clock.now.Unix(), "nonce": nonce})

	result, err := strategy.ValidateCredentialProofs(t.Context(), nil, config.CredentialIssuer.Configurations[0], jwtProofs(proof))

	require.NoError(t, err)
	require.Len(t, result.Keys, 1)

	config.FAPI2SecurityProfile = true

	result, err = strategy.ValidateCredentialProofs(t.Context(), nil, config.CredentialIssuer.Configurations[0], jwtProofs(proof))

	assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
	assert.Nil(t, result)
}

func TestValidateCredentialProofsFractionalIssuedAt(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 750_000_000)}
	config := newTestProofConfig(clock)
	config.DPoPClockSkew = 10 * time.Second
	config.CredentialIssuer.NonceLifespan = 5 * time.Minute
	strategy := &DefaultStrategy{Config: config}
	configuration := config.CredentialIssuer.Configurations[0]

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	key := newTestProofKey(t, elliptic.P256())

	testCases := []struct {
		name string
		iat  float64
		err  error
	}{
		{name: "ShouldPassWithAFractionalIssuedAtInsideTheFutureSkew", iat: 1_700_000_010.5},
		{name: "ShouldFailWithAFractionalIssuedAtBeyondTheFutureSkew", iat: 1_700_000_010.875, err: oauth2.ErrInvalidProof},
		{name: "ShouldPassWithAFractionalIssuedAtInsideTheLifespan", iat: 1_699_999_690.875},
		{name: "ShouldFailWithAFractionalIssuedAtBeyondTheLifespan", iat: 1_699_999_690.5, err: oauth2.ErrInvalidProof},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			proof := mintTestProof(t, jose.ES256, key, publicTestJWK(key), nil, map[string]any{"aud": config.Issuer, "iat": tc.iat, "nonce": nonce})

			result, err := strategy.ValidateCredentialProofs(t.Context(), nil, configuration, jwtProofs(proof))

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			assert.Len(t, result.Keys, 1)
		})
	}
}

func TestValidateCredentialProofsWeakRSAKey(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestProofConfig(clock)
	config.CredentialIssuer.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.RS256}
	strategy := &DefaultStrategy{Config: config}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)

	require.NoError(t, err)

	proof := mintRawTestProof(t, rsaKey, map[string]any{"alg": "RS256", "typ": jwt.JSONWebTokenTypeOpenID4VCIProof, "jwk": weakTestJWK(t, rsaKey)}, map[string]any{"aud": config.Issuer, "iat": clock.now.Unix(), "nonce": nonce})

	result, err := strategy.ValidateCredentialProofs(t.Context(), nil, config.CredentialIssuer.Configurations[0], jwtProofs(proof))

	assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
	assert.ErrorIs(t, err, jose.ErrInvalidKeySize)
	assert.Contains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), "could not be parsed")
	assert.Nil(t, result)
}

func TestValidateCredentialProofsServerErrors(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestProofConfig(clock)
	strategy := &DefaultStrategy{Config: config}

	_, errConfiguration := strategy.ValidateCredentialProofs(t.Context(), nil, nil, jwtProofs("x"))

	config.CredentialIssuer = nil

	_, errIssuer := strategy.ValidateCredentialProofs(t.Context(), nil, &oauth2.CredentialConfiguration{ID: "pid"}, jwtProofs("x"))

	assert.ErrorIs(t, errConfiguration, oauth2.ErrServerError)
	assert.ErrorIs(t, errIssuer, oauth2.ErrServerError)
}

func TestValidateCredentialProofsErrorDescription(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestProofConfig(clock)
	strategy := &DefaultStrategy{Config: config}
	key := newTestProofKey(t, elliptic.P256())

	testCases := []struct {
		name  string
		proof string
	}{
		{
			name:  "ShouldNotReflectTheType",
			proof: mintTestProof(t, jose.ES256, key, publicTestJWK(key), map[string]any{"typ": "x\"\\\u00e9\n"}, map[string]any{"aud": config.Issuer, "iat": clock.now.Unix()}),
		},
		{
			name:  "ShouldNotReflectTheParseError",
			proof: "x\\\u00e9\n.e30.e30",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := strategy.ValidateCredentialProofs(t.Context(), nil, config.CredentialIssuer.Configurations[0], jwtProofs(tc.proof))

			assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
			assert.Regexp(t, regexp.MustCompile(`^[\x20-\x21\x23-\x5B\x5D-\x7E]*$`), oauth2.ErrorToRFC6749Error(err).GetDescription())
		})
	}
}

func TestJWTProof_KeyAttestation(t *testing.T) {
	h := newTestKeyAttestationHarness(t)
	other := newTestProofKey(t, elliptic.P256())
	third := newTestProofKey(t, elliptic.P256())
	token := h.attestation(h.claims(nil))

	crossed := h.attestation(h.claims(func(claims map[string]any) {
		claims["attested_keys"] = []any{publicTestJWK(h.holder), publicTestJWK(other)}
	}))
	unrelated := h.attestation(h.claims(func(claims map[string]any) {
		claims["attested_keys"] = []any{publicTestJWK(third)}
		claims["key_storage"] = []any{"iso_18045_high"}
	}))

	testCases := []struct {
		name      string
		configure func(config *oauth2.CredentialIssuerConfig)
		proof     string
		extra     []string
		hint      string
	}{
		{
			name:      "ShouldFailWithoutKeyAttestationsConfigured",
			configure: func(config *oauth2.CredentialIssuerConfig) { config.KeyAttestations = nil },
			proof:     h.proof(h.holder, token, nil),
			hint:      "'key_attestation'",
		},
		{
			name:  "ShouldFailWithAProofKeyWhichIsNotAttested",
			proof: h.proof(other, token, nil),
			hint:  "attests",
		},
		{
			name:  "ShouldFailWithAProofKeyAttestedOnlyByAnotherProofsAttestation",
			proof: h.proof(h.holder, crossed, nil),
			extra: []string{h.proof(other, unrelated, nil)},
			hint:  "attests",
		},
		{
			name:  "ShouldFailWithAKeyID",
			proof: h.proof(h.holder, token, map[string]any{"kid": "0"}),
			hint:  "'kid'",
		},
		{
			name:  "ShouldFailWithACertificateChain",
			proof: h.proof(h.holder, token, map[string]any{"x5c": testX5C(h.pki.leaf)}),
			hint:  "'x5c'",
		},
		{
			name:  "ShouldFailWithATrustChain",
			proof: h.proof(h.holder, token, map[string]any{"trust_chain": []string{"eyJ.eyJ.sig"}}),
			hint:  "'trust_chain'",
		},
		{
			name:  "ShouldFailWithAnEmptyKeyAttestation",
			proof: h.proof(h.holder, "", map[string]any{"key_attestation": ""}),
			hint:  "'key_attestation'",
		},
		{
			name:  "ShouldFailWithANonStringKeyAttestation",
			proof: h.proof(h.holder, "", map[string]any{"key_attestation": map[string]any{}}),
			hint:  "'key_attestation'",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			settings := h.config.CredentialIssuer.KeyAttestations

			defer func() { h.config.CredentialIssuer.KeyAttestations = settings }()

			if tc.configure != nil {
				tc.configure(h.config.CredentialIssuer)
			}

			result, err := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), jwtProofs(append([]string{tc.proof}, tc.extra...)...))

			assert.Nil(t, result)
			assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
			assert.Contains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), tc.hint)
		})
	}
}

func TestJWTProof_SharedAttestation(t *testing.T) {
	h := newTestKeyAttestationHarness(t)
	second := newTestProofKey(t, elliptic.P256())
	third := newTestProofKey(t, elliptic.P256())

	token := h.attestation(h.claims(func(claims map[string]any) {
		claims["attested_keys"] = []any{publicTestJWK(third), publicTestJWK(second), publicTestJWK(h.holder)}
	}))

	result, err := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), jwtProofs(h.proof(h.holder, token, nil), h.proof(second, token, nil)))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.Len(t, result.Keys, 3)
	require.Len(t, result.Attestations, 3)

	assert.True(t, h.holder.PublicKey.Equal(result.Keys[0].Key))
	assert.True(t, second.PublicKey.Equal(result.Keys[1].Key))
	assert.True(t, third.PublicKey.Equal(result.Keys[2].Key))
	assert.NotNil(t, result.Attestations[0])
	assert.Same(t, result.Attestations[0], result.Attestations[1])
	assert.Same(t, result.Attestations[0], result.Attestations[2])

	for i, key := range result.Keys {
		assert.True(t, testAttests(t, result.Attestations[i], key))
	}
}

func TestAttestationProof(t *testing.T) {
	h := newTestKeyAttestationHarness(t)
	second := newTestProofKey(t, elliptic.P256())
	third := newTestProofKey(t, elliptic.P256())

	attestation := func(keys ...*ecdsa.PrivateKey) *oauth2.CredentialProofs {
		attested := make([]any, len(keys))

		for i, key := range keys {
			attested[i] = publicTestJWK(key)
		}

		return &oauth2.CredentialProofs{Type: oauth2.CredentialProofTypeAttestation, Values: []string{h.attestation(h.claims(func(claims map[string]any) { claims["attested_keys"] = attested }))}}
	}

	result, err := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), attestation(third, h.holder, second))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.Len(t, result.Keys, 3)

	deduplicated, errDeduplicated := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), attestation(second, third, second, h.holder))

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(errDeduplicated))
	require.Len(t, deduplicated.Keys, 3)

	h.configuration().AttestationProofSigningAlgValuesSupported = nil

	disabled, errDisabled := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), attestation(h.holder))

	assert.True(t, third.PublicKey.Equal(result.Keys[0].Key))
	assert.True(t, h.holder.PublicKey.Equal(result.Keys[1].Key))
	assert.True(t, second.PublicKey.Equal(result.Keys[2].Key))
	assert.Same(t, result.Attestations[0], result.Attestations[1])
	assert.Same(t, result.Attestations[0], result.Attestations[2])
	assert.True(t, second.PublicKey.Equal(deduplicated.Keys[0].Key))
	assert.True(t, third.PublicKey.Equal(deduplicated.Keys[1].Key))
	assert.True(t, h.holder.PublicKey.Equal(deduplicated.Keys[2].Key))
	assert.Nil(t, disabled)
	assert.ErrorIs(t, errDisabled, oauth2.ErrInvalidProof)
}

func testAttests(t *testing.T, attestation *oauth2.KeyAttestation, key *jose.JSONWebKey) bool {
	t.Helper()

	thumbprint, err := jwt.ThumbprintJWK(key)

	require.NoError(t, err)

	for _, attested := range attestation.AttestedKeys {
		value, err := jwt.ThumbprintJWK(attested)

		require.NoError(t, err)

		if value == thumbprint {
			return true
		}
	}

	return false
}

func jwtProofs(proofs ...string) *oauth2.CredentialProofs {
	return &oauth2.CredentialProofs{Type: oauth2.CredentialProofTypeJWT, Values: proofs}
}

func newTestProofConfig(clock oauth2.Clock) *oauth2.Config {
	config := newTestNonceConfig(clock, testNonceSecretA)
	config.CredentialIssuer.Configurations[0].CryptographicBindingMethodsSupported = []string{"jwk"}
	config.CredentialIssuer.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}

	return config
}

func newTestProofKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)

	require.NoError(t, err)

	return key
}

func newTestProofCertificate(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "holder"},
		NotBefore:    time.Unix(1_600_000_000, 0),
		NotAfter:     time.Unix(1_900_000_000, 0),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)

	require.NoError(t, err)

	return der
}

func publicTestJWK(key *ecdsa.PrivateKey) *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: &key.PublicKey}
}

func weakTestJWK(t *testing.T, key *rsa.PrivateKey) json.RawMessage {
	t.Helper()

	data, err := jose.MarshalJSONWebKey(jose.JSONWebKey{Key: &key.PublicKey}, jose.WithLimits(jose.Limits{MinRSAModulusBits: 1024}))

	require.NoError(t, err)

	return data
}

func mintTestProof(t *testing.T, alg jose.SignatureAlgorithm, key any, jwk *jose.JSONWebKey, headers map[string]any, claims map[string]any) string {
	t.Helper()

	options := (&jose.SignerOptions{}).WithType(jose.ContentType(jwt.JSONWebTokenTypeOpenID4VCIProof))

	if jwk != nil {
		options = options.WithHeader("jwk", jwk)
	}

	for name, value := range headers {
		if value == nil {
			delete(options.ExtraHeaders, jose.HeaderKey(name))

			continue
		}

		options = options.WithHeader(jose.HeaderKey(name), value)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, options)

	require.NoError(t, err)

	payload, err := json.Marshal(claims)

	require.NoError(t, err)

	jws, err := signer.Sign(payload)

	require.NoError(t, err)

	compact, err := jws.CompactSerialize()

	require.NoError(t, err)

	return compact
}

func tamperTestNonce(t *testing.T, nonce string) string {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(nonce)

	require.NoError(t, err)

	raw[len(raw)-1] ^= 0x01

	return base64.RawURLEncoding.EncodeToString(raw)
}

func mintRawTestProof(t *testing.T, key any, header map[string]any, claims map[string]any) string {
	t.Helper()

	rawHeader, err := json.Marshal(header)

	require.NoError(t, err)

	payload, err := json.Marshal(claims)

	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(rawHeader) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))

	var signature []byte

	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, sig, err := ecdsa.Sign(rand.Reader, k, digest[:])

		require.NoError(t, err)

		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		sig.FillBytes(signature[32:])
	case *rsa.PrivateKey:
		signature, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])

		require.NoError(t, err)
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func mintUnsignedTestProof(t *testing.T, jwk *jose.JSONWebKey, claims map[string]any) string {
	t.Helper()

	header, err := json.Marshal(map[string]any{"alg": "none", "typ": jwt.JSONWebTokenTypeOpenID4VCIProof, "jwk": jwk})

	require.NoError(t, err)

	payload, err := json.Marshal(claims)

	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}
