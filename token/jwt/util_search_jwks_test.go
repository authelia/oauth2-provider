// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestSearchJWKSOptionalMembers(t *testing.T) {
	rsaKey := &mustRSAKey(t, 2048).PublicKey
	ecKey := func(curve elliptic.Curve) *ecdsa.PublicKey {
		key := mustECDSAKey(t, curve)

		return &key.PublicKey
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	p256 := ecKey(elliptic.P256())

	var x25519 jose.JSONWebKey

	// RFC 8037 Appendix A.6.
	require.NoError(t, x25519.UnmarshalJSON([]byte(`{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}`)))
	require.IsType(t, &ecdh.PublicKey{}, x25519.Key)

	var integrated jose.JSONWebKey

	require.NoError(t, integrated.UnmarshalJSON([]byte(draftHPKEEncryptAppendixA1JWK)))

	var post jose.JSONWebKey

	require.NoError(t, post.UnmarshalJSON([]byte(draftHPKEPostQuantumAppendixA4JWK)))

	var signature jose.JSONWebKey

	require.NoError(t, signature.UnmarshalJSON([]byte(rfc9964AppendixA1JWK)))

	testCases := []struct {
		name     string
		keys     []jose.JSONWebKey
		alg      string
		use      string
		strict   bool
		expected string
	}{
		{name: "ShouldMatchABareRSAKeyForRS256", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "RS256", use: "sig", expected: "a"},
		{name: "ShouldMatchABareRSAKeyForPS512", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "PS512", use: "sig", expected: "a"},
		{name: "ShouldMatchABareRSAKeyForEncryption", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "RSA-OAEP-256", use: "enc", expected: "a"},
		{name: "ShouldMatchABareP256KeyForES256", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}}, alg: "ES256", use: "sig", expected: "a"},
		{name: "ShouldMatchABareP384KeyForES384", keys: []jose.JSONWebKey{{KeyID: "a", Key: ecKey(elliptic.P384())}}, alg: "ES384", use: "sig", expected: "a"},
		{name: "ShouldMatchABareP521KeyForES512", keys: []jose.JSONWebKey{{KeyID: "a", Key: ecKey(elliptic.P521())}}, alg: "ES512", use: "sig", expected: "a"},
		{name: "ShouldMatchABareECKeyForEncryption", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}}, alg: "ECDH-ES", use: "enc", expected: "a"},
		{name: "ShouldMatchABareX25519KeyForDirectKeyAgreement", keys: []jose.JSONWebKey{x25519}, alg: "ECDH-ES", use: "enc", expected: "Bob"},
		{name: "ShouldMatchABareX25519KeyForKeyAgreementWithKeyWrapping", keys: []jose.JSONWebKey{x25519}, alg: "ECDH-ES+A128KW", use: "enc", expected: "Bob"},
		{name: "ShouldMatchTheKeyOfTheDraftForIntegratedEncryption", keys: []jose.JSONWebKey{integrated}, alg: "HPKE-0", use: "enc", strict: true, expected: "KfvD-eYaynUKba0ow-v9uoEV-twV6mYDyiAOWO6LoPM"},
		{name: "ShouldMatchTheKeyOfRFC9964", keys: []jose.JSONWebKey{signature}, alg: "ML-DSA-44", use: "sig", strict: true, expected: "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"},
		{name: "ShouldRejectTheKeyOfRFC9964ForAnotherAlgorithm", keys: []jose.JSONWebKey{signature}, alg: "ML-DSA-65", use: "sig"},
		{name: "ShouldMatchTheKeyOfTheDraftForPostQuantumKeyEncryption", keys: []jose.JSONWebKey{post}, alg: "HPKE-9-KE", use: "enc", strict: true, expected: "I8THo1KoAq9OG96cJTyk2WF8abZqb3kKKHgdfajHUb8"},
		{name: "ShouldRejectThePostQuantumKeyForAnotherAlgorithm", keys: []jose.JSONWebKey{post}, alg: "HPKE-8-KE", use: "enc"},
		{name: "ShouldMatchABareP256KeyForIntegratedEncryption", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}}, alg: "HPKE-7", use: "enc", expected: "a"},
		{name: "ShouldMatchABareX25519KeyForIntegratedEncryption", keys: []jose.JSONWebKey{x25519}, alg: "HPKE-4", use: "enc", expected: "Bob"},
		{name: "ShouldMatchAKeyPermittingEncryptForIntegratedEncryption", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"encrypt"}, Key: p256}}, alg: "HPKE-0", use: "enc", expected: "a"},
		{name: "ShouldRejectWrapKeyForIntegratedEncryption", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"wrapKey"}, Key: p256}}, alg: "HPKE-0", use: "enc"},
		{name: "ShouldRejectAP384KeyForHPKE0", keys: []jose.JSONWebKey{{KeyID: "a", Key: ecKey(elliptic.P384())}}, alg: "HPKE-0", use: "enc"},
		{name: "ShouldMatchABareEd25519KeyForEdDSA", keys: []jose.JSONWebKey{{KeyID: "a", Key: edKey}}, alg: "EdDSA", use: "sig", expected: "a"},
		{name: "ShouldMatchAKeyWithOnlyUse", keys: []jose.JSONWebKey{{KeyID: "a", Use: "sig", Key: p256}}, alg: "ES256", use: "sig", expected: "a"},
		{name: "ShouldMatchAKeyWithOnlyAlg", keys: []jose.JSONWebKey{{KeyID: "a", Algorithm: "ES256", Key: p256}}, alg: "ES256", use: "sig", expected: "a"},
		{name: "ShouldPreferAKeyNamingBothMembers", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}, {KeyID: "b", Use: "sig", Algorithm: "ES256", Key: p256}}, alg: "ES256", use: "sig", strict: true, expected: "b"},
		{name: "ShouldMatchTheFirstOfSeveralBareKeys", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}, {KeyID: "b", Key: p256}}, alg: "ES256", use: "sig", expected: "a"},
		{name: "ShouldRejectSeveralBareKeysWhenStrict", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}, {KeyID: "b", Key: p256}}, alg: "ES256", use: "sig", strict: true},
		{name: "ShouldMatchAKeyPermittingVerify", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"verify"}, Key: rsaKey}}, alg: "RS256", use: "sig", expected: "a"},
		{name: "ShouldMatchAKeyPermittingWrapKey", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"wrapKey"}, Key: rsaKey}}, alg: "RSA-OAEP", use: "enc", expected: "a"},
		{name: "ShouldMatchAKeyPermittingDeriveKey", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"deriveKey"}, Key: p256}}, alg: "ECDH-ES", use: "enc", expected: "a"},
		{name: "ShouldSkipAKeyForAnotherOperationWhenStrict", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"wrapKey"}, Key: rsaKey}, {KeyID: "b", KeyOps: []string{"verify"}, Key: rsaKey}}, alg: "RS256", use: "sig", strict: true, expected: "b"},
		{name: "ShouldSkipAKeyForAnotherOperation", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"verify"}, Key: rsaKey}, {KeyID: "b", KeyOps: []string{"wrapKey"}, Key: rsaKey}}, alg: "RSA-OAEP", use: "enc", expected: "b"},
		{name: "ShouldRejectAnEncryptionOperationForSignature", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"wrapKey"}, Key: rsaKey}}, alg: "RS256", use: "sig"},
		{name: "ShouldRejectASignatureOperationForEncryption", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"verify"}, Key: rsaKey}}, alg: "RSA-OAEP", use: "enc"},
		{name: "ShouldRejectWrapKeyForKeyAgreement", keys: []jose.JSONWebKey{{KeyID: "a", KeyOps: []string{"wrapKey"}, Key: p256}}, alg: "ECDH-ES", use: "enc"},
		{name: "ShouldRejectARSAKeyForHS256", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "HS256", use: "sig"},
		{name: "ShouldRejectASymmetricKeyForHS256", keys: []jose.JSONWebKey{{KeyID: "a", Key: []byte("secret")}}, alg: "HS256", use: "sig"},
		{name: "ShouldRejectARSAKeyForES256", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "ES256", use: "sig"},
		{name: "ShouldRejectAP256KeyForES384", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}}, alg: "ES384", use: "sig"},
		{name: "ShouldRejectAnECKeyForRS256", keys: []jose.JSONWebKey{{KeyID: "a", Key: p256}}, alg: "RS256", use: "sig"},
		{name: "ShouldRejectAnEd25519KeyForES256", keys: []jose.JSONWebKey{{KeyID: "a", Key: edKey}}, alg: "ES256", use: "sig"},
		{name: "ShouldRejectAnX25519KeyForEdDSA", keys: []jose.JSONWebKey{x25519}, alg: "EdDSA", use: "sig"},
		{name: "ShouldRejectAnX25519KeyForRSAOAEP", keys: []jose.JSONWebKey{x25519}, alg: "RSA-OAEP", use: "enc"},
		{name: "ShouldRejectAnEd25519KeyForKeyAgreement", keys: []jose.JSONWebKey{{KeyID: "a", Key: edKey}}, alg: "ECDH-ES", use: "enc"},
		{name: "ShouldRejectASignatureAlgForEncryption", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "RS256", use: "enc"},
		{name: "ShouldRejectAnEncryptionAlgForSignature", keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}, alg: "RSA-OAEP", use: "sig"},
		{name: "ShouldRejectADifferentUse", keys: []jose.JSONWebKey{{KeyID: "a", Use: "enc", Key: p256}}, alg: "ES256", use: "sig"},
		{name: "ShouldRejectADifferentAlg", keys: []jose.JSONWebKey{{KeyID: "a", Algorithm: "ES384", Key: p256}}, alg: "ES256", use: "sig"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := SearchJWKS(&jose.JSONWebKeySet{Keys: tc.keys}, "", tc.alg, tc.use, tc.strict)

			if tc.expected == "" {
				assert.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, key.KeyID)
		})
	}

	t.Run("ShouldReturnABareKeyWithTheAlgAndUse", func(t *testing.T) {
		jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}}

		key, err := SearchJWKS(jwks, "", "RSA-OAEP-256", "enc", false)

		require.NoError(t, err)
		assert.Equal(t, "RSA-OAEP-256", key.Algorithm)
		assert.Equal(t, "enc", key.Use)
		assert.Empty(t, jwks.Keys[0].Algorithm)
		assert.Empty(t, jwks.Keys[0].Use)
	})

	t.Run("ShouldEncryptToABareKey", func(t *testing.T) {
		keyEnc, err := SearchJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}}, "", "RSA-OAEP-256", "enc", false)
		require.NoError(t, err)

		keySig := &jose.JSONWebKey{KeyID: "s", Use: "sig", Algorithm: "RS256", Key: mustRSAKey(t, 2048)}

		_, _, err = EncodeNestedCompactEncrypted(t.Context(), MapClaims{"sub": "peter"}, &Headers{}, &Headers{}, keySig, keyEnc, jose.A128CBC_HS256)

		assert.NoError(t, err)
	})

	t.Run("ShouldNotUseABareKeyOfTheIssuer", func(t *testing.T) {
		issuer := NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "a", Key: rsaKey}}})

		_, err := issuer.GetIssuerJWK(t.Context(), "", "RS256", "sig")
		assert.Error(t, err)

		_, err = issuer.GetIssuerStrictJWK(t.Context(), "", "RS256", "sig")
		assert.Error(t, err)
	})
}
