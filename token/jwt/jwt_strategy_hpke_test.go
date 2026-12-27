// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestHPKEKeyManagement(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimSubject: "hpke-subject"}

	disabled, enabled := &DefaultStrategy{Config: &testConfig{}, Issuer: MustGenDefaultIssuer()}, f.strategy

	keyEncryption := []jose.KeyAlgorithm{jose.HPKE_0_KE, jose.HPKE_1_KE, jose.HPKE_2_KE, jose.HPKE_3_KE, jose.HPKE_7_KE}
	integrated := []jose.KeyAlgorithm{jose.HPKE_0, jose.HPKE_1, jose.HPKE_2, jose.HPKE_3, jose.HPKE_4, jose.HPKE_7}

	post := []jose.KeyAlgorithm{jose.HPKE_8_KE, jose.HPKE_9_KE, jose.HPKE_10_KE, jose.HPKE_12_KE, jose.HPKE_13_KE}

	keyID := func(alg jose.KeyAlgorithm) string {
		if slices.Contains(post, alg) {
			return encKID(alg, "")
		}

		return encKID(alg, encryptionCurves(alg)[0])
	}

	t.Run("ShouldPinAlgorithms", func(t *testing.T) {
		assert.Equal(t, keyEncryption, HPKEEncryptionKeyAlgorithms)
		assert.Equal(t, integrated, HPKEIntegratedEncryptionAlgorithms)
		assert.Equal(t, post, HPKEPostQuantumEncryptionKeyAlgorithms)
	})

	for _, alg := range slices.Concat(keyEncryption, integrated, post) {
		t.Run(string(alg), func(t *testing.T) {
			client := f.client(jose.ES256, alg, keyID(alg), "")

			assert.NotContains(t, GetEncryptionKeyAlgorithms(t.Context(), &rsa15TestConfig{}), alg)
			assert.True(t, IsKeyAlgorithmPermitted(t.Context(), nil, string(alg)))

			assert.NotContains(t, OptInKeyAlgorithms(t.Context(), disabled), alg)
			assert.Contains(t, OptInKeyAlgorithms(t.Context(), enabled), alg)

			tokenString, _, err := enabled.Encode(t.Context(), claims, WithClient(client))
			require.NoError(t, err)

			_, err = enabled.Decode(t.Context(), tokenString, WithClient(client))
			assert.NoError(t, err)

			_, err = disabled.Decode(t.Context(), tokenString, WithClient(client))
			assertValidationError(t, err, ValidationErrorUnverifiable)

			_, err = enabled.Decode(t.Context(), tokenString, WithClient(client), WithKeyAlgorithm(EncryptionKeyAlgorithms...))
			assertValidationError(t, err, ValidationErrorMalformed)
		})
	}

	t.Run("ShouldOptInToTheAlgorithmOfEachKeySeparately", func(t *testing.T) {
		key := jose.JSONWebKey{Key: f.keys.p256, KeyID: "a", Algorithm: string(jose.HPKE_0_KE), Use: JSONWebTokenUseEncryption}

		assert.Equal(t, []jose.KeyAlgorithm{jose.HPKE_0_KE}, OptInKeyAlgorithms(t.Context(), &DefaultStrategy{Issuer: NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})}))
		assert.Equal(t, []jose.KeyAlgorithm{jose.HPKE_0_KE}, OptInKeyAlgorithms(t.Context(), &DefaultStrategy{Issuer: MustGenDefaultIssuer().WithVerificationOnlyKeys(key)}))
		assert.Empty(t, OptInKeyAlgorithms(t.Context(), &DefaultStrategy{}))
		assert.Empty(t, OptInKeyAlgorithms(t.Context(), nil))
	})
}

func TestIntegratedEncryptionContentEncryption(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimSubject: "hpke-subject"}

	kid := encKID(jose.HPKE_0, "P-256")

	t.Run("ShouldNotDefaultContentEncryption", func(t *testing.T) {
		assert.Empty(t, DefaultContentEncryption(string(jose.HPKE_0)))
		assert.Equal(t, jose.A128CBC_HS256, DefaultContentEncryption(string(jose.HPKE_0_KE)))
		assert.Equal(t, jose.A128CBC_HS256, DefaultContentEncryption(string(jose.RSA_OAEP_256)))
		assert.Equal(t, jose.A128CBC_HS256, DefaultContentEncryption(""))
	})

	t.Run("ShouldRefuseToEncryptWithARegisteredContentEncryption", func(t *testing.T) {
		_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(f.client(jose.ES256, jose.HPKE_0, kid, jose.A128GCM)))
		assert.ErrorContains(t, err, "the JWE key management algorithm 'HPKE-0' can not be used with the content encryption 'A128GCM' as it has none")
	})

	t.Run("ShouldRejectATokenWithoutTheExpectedContentEncryption", func(t *testing.T) {
		client := f.client(jose.ES256, jose.HPKE_0, kid, "")

		tokenString, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
		require.NoError(t, err)

		token, err := f.strategy.Decode(t.Context(), tokenString, WithClient(client))
		require.NoError(t, err)

		assert.NoError(t, token.Valid(ValidateKeyAlgorithm(string(jose.HPKE_0))))
		assertValidationError(t, token.Valid(ValidateContentEncryption(string(jose.A128GCM))), ValidationErrorHeaderContentEncryptionInvalid)
	})

	t.Run("ShouldEncryptAnUnsignedToken", func(t *testing.T) {
		key := f.clientKeys.Key(kid)
		require.Len(t, key, 1)

		tokenString, _, err := EncodeCompactEncrypted(t.Context(), claims, nil, &key[0], "")
		require.NoError(t, err)
		require.True(t, IsEncryptedJWT(tokenString))

		assert.JSONEq(t, `{"sub":"hpke-subject"}`, string(decryptIndependently(t, tokenString, f.keys.p256, nil)))
	})
}

func allSignatureAlgorithms() []jose.SignatureAlgorithm {
	return slices.Concat(SignatureAlgorithms, MLDSASignatureAlgorithms)
}

func allEncryptionKeyAlgorithms() []jose.KeyAlgorithm {
	return slices.Concat([]jose.KeyAlgorithm{jose.RSA1_5}, EncryptionKeyAlgorithms, hpkeKeyAlgorithms())
}
