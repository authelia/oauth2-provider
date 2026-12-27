// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestMLDSASignatures(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimSubject: "mldsa-subject"}

	disabled, enabled := &DefaultStrategy{Config: &testConfig{}, Issuer: MustGenDefaultIssuer()}, f.strategy

	algs := []jose.SignatureAlgorithm{jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87}

	t.Run("ShouldPinAlgorithms", func(t *testing.T) {
		assert.Equal(t, algs, MLDSASignatureAlgorithms)

		for _, alg := range algs {
			assert.NotContains(t, SignatureAlgorithms, alg)
			assert.NotContains(t, SignatureAlgorithmsNone, alg)
		}
	})

	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			client := f.client(alg, "", "", "")

			own := f.client(alg, "", "", "")
			own.csigned = false

			tokenString, _, err := enabled.Encode(t.Context(), claims, WithClient(client))
			require.NoError(t, err)

			verification := &DefaultStrategy{Config: &testConfig{}, Issuer: MustGenDefaultIssuer().WithVerificationOnlyKeys(jose.JSONWebKey{Key: f.keys.mldsa[alg].PublicKey(), KeyID: f.signKID(alg), Algorithm: string(alg), Use: JSONWebTokenUseSignature})}

			t.Run("ShouldNotSignWithoutAKey", func(t *testing.T) {
				for _, strategy := range []*DefaultStrategy{disabled, verification} {
					_, _, err := strategy.Encode(t.Context(), claims, WithClient(client))
					assert.Error(t, err)

					_, _, err = strategy.Encode(t.Context(), claims, WithIssuerSigningAlg(string(alg)))
					assert.Error(t, err)
				}
			})

			t.Run("ShouldNotVerifyWithoutAKey", func(t *testing.T) {
				_, err := disabled.Decode(t.Context(), tokenString, WithClient(own))
				assertValidationError(t, err, ValidationErrorUnverifiable)
			})

			t.Run("ShouldVerifyWithAVerificationOnlyKey", func(t *testing.T) {
				token, err := verification.Decode(t.Context(), tokenString, WithClient(own))
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
			})

			t.Run("ShouldNotVerifyAClientWhenNotListed", func(t *testing.T) {
				_, err := enabled.Decode(t.Context(), tokenString, WithClient(client), WithSigAlgorithm(SignatureAlgorithms...))
				assertValidationError(t, err, ValidationErrorMalformed)
			})

			t.Run("ShouldVerifyAClientWhenListed", func(t *testing.T) {
				token, err := disabled.Decode(t.Context(), tokenString, WithClient(client), WithSigAlgorithm(alg))
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
			})

			t.Run("ShouldOptInByKey", func(t *testing.T) {
				assert.Empty(t, OptInSignatureAlgorithms(t.Context(), disabled))
				assert.Contains(t, OptInSignatureAlgorithms(t.Context(), enabled), alg)
				assert.Equal(t, []jose.SignatureAlgorithm{alg}, OptInSignatureAlgorithms(t.Context(), verification))
			})

			t.Run("ShouldNotAdvertiseSigningWithAVerificationOnlyKey", func(t *testing.T) {
				assert.Equal(t, []string{"RS256"}, verification.SigningAlgValues(t.Context()))
				assert.Equal(t, []string{string(alg), "RS256"}, verification.VerificationAlgValues(t.Context()))
				assert.Contains(t, enabled.SigningAlgValues(t.Context()), string(alg))
			})
		})
	}

	t.Run("ShouldNotOptInWithoutAnIssuer", func(t *testing.T) {
		assert.Empty(t, OptInSignatureAlgorithms(t.Context(), nil))
		assert.Empty(t, OptInSignatureAlgorithms(t.Context(), &DefaultStrategy{}))
	})
}
