// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"
)

func TestSupportedAlgorithmsAreCovered(t *testing.T) {
	t.Run("ShouldPinSignatureAlgorithms", func(t *testing.T) {
		assert.ElementsMatch(t, []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.Ed25519}, SignatureAlgorithms)
		assert.ElementsMatch(t, append([]jose.SignatureAlgorithm{SigningMethodNone}, SignatureAlgorithms...), SignatureAlgorithmsNone)
	})

	t.Run("ShouldPinKeyAlgorithms", func(t *testing.T) {
		assert.ElementsMatch(t, []jose.KeyAlgorithm{jose.RSA_OAEP, jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512, jose.A128KW, jose.A192KW, jose.A256KW, jose.DIRECT, jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW, jose.A128GCMKW, jose.A192GCMKW, jose.A256GCMKW, jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW}, EncryptionKeyAlgorithms)
	})

	t.Run("ShouldPinContentEncryptionAlgorithms", func(t *testing.T) {
		assert.ElementsMatch(t, []jose.ContentEncryption{jose.A128CBC_HS256, jose.A192CBC_HS384, jose.A256CBC_HS512, jose.A128GCM, jose.A192GCM, jose.A256GCM}, ContentEncryptionAlgorithms)
	})

	t.Run("ShouldHaveSignatureFixture", func(t *testing.T) {
		for _, alg := range SignatureAlgorithms {
			assert.NotZero(t, algHash(alg), "no hash for %s", alg)
		}
	})

	t.Run("ShouldClassifyClientSecretAlgorithms", func(t *testing.T) {
		for _, alg := range SignatureAlgorithms {
			assert.Equal(t, strings.HasPrefix(string(alg), "HS"), IsSignedJWTClientSecretAlg(alg), "%s", alg)
		}

		for _, alg := range allEncryptionKeyAlgorithms() {
			asymmetric := strings.HasPrefix(string(alg), "RSA") || strings.HasPrefix(string(alg), "ECDH") || strings.HasPrefix(string(alg), "HPKE")

			assert.Equal(t, !asymmetric, IsEncryptedJWTClientSecretAlg(alg), "%s", alg)
			assert.Equal(t, strings.HasPrefix(string(alg), "PBES2"), IsEncryptedJWTPasswordBasedAlg(alg), "%s", alg)
		}
	})
}

func TestSignatureAlgorithmsMatrix(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimIssuer: "example.com", ClaimSubject: "john"}

	for _, alg := range allSignatureAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			kid := f.signKID(alg)
			issuer := f.client(alg, "", "", "")

			t.Run("ShouldSignUsingTheClientConfiguration", func(t *testing.T) {
				tokenString, signature, err := f.strategy.Encode(t.Context(), claims, WithClient(issuer))
				require.NoError(t, err)
				require.True(t, IsSignedJWT(tokenString))

				parts := strings.Split(tokenString, ".")
				assert.Equal(t, parts[2], signature)

				header := decodeJOSEHeader(t, parts[0])
				assert.Equal(t, string(alg), header[JSONWebTokenHeaderAlgorithm])
				assert.Equal(t, JSONWebTokenTypeJWT, header[JSONWebTokenHeaderType])

				if kid == "" {
					assert.NotContains(t, header, JSONWebTokenHeaderKeyIdentifier)
				} else {
					assert.Equal(t, kid, header[JSONWebTokenHeaderKeyIdentifier])
				}

				verifySignatureIndependently(t, f, alg, tokenString)

				token, err := f.strategy.Decode(t.Context(), tokenString, WithClient(issuer))
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
				assert.NoError(t, token.Valid(ValidateAlgorithm(string(alg))))
				assert.Equal(t, alg, token.SignatureAlgorithm)
				assert.Equal(t, kid, token.KeyID)
				assert.Equal(t, "john", token.Claims.ToMapClaims()[ClaimSubject])
			})

			t.Run("ShouldSignUsingTheIssuerWithoutAClient", func(t *testing.T) {
				if IsSignedJWTClientSecretAlg(alg) {
					t.Skip("a symmetric algorithm always uses the client secret")
				}

				tokenString, _, err := f.strategy.Encode(t.Context(), claims, WithIssuerSigningAlg(string(alg)))
				require.NoError(t, err)

				verifySignatureIndependently(t, f, alg, tokenString)

				token, err := f.strategy.Decode(t.Context(), tokenString)
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
				assert.Equal(t, alg, token.SignatureAlgorithm)
			})

			tokenString, _, err := f.strategy.Encode(t.Context(), claims, WithClient(issuer))
			require.NoError(t, err)

			parts := strings.Split(tokenString, ".")

			t.Run("ShouldVerifySignatureFromAnotherImplementation", func(t *testing.T) {
				foreign := signIndependently(t, f, alg, kid, `{"iss":"foreign","sub":"jane"}`)

				token, err := f.strategy.Decode(t.Context(), foreign, WithClient(issuer))
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
				assert.Equal(t, "jane", token.Claims.ToMapClaims()[ClaimSubject])
			})

			t.Run("ShouldRejectTamperedSignature", func(t *testing.T) {
				token, err := f.strategy.Decode(t.Context(), joinSegments(parts[0], parts[1], flipSegment(t, parts[2])), WithClient(issuer))
				assertValidationError(t, err, ValidationErrorSignatureInvalid)

				if token != nil {
					assert.False(t, token.IsSignatureValid())
				}
			})

			t.Run("ShouldRejectTamperedPayload", func(t *testing.T) {
				payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"example.com","sub":"mallory"}`))

				_, err := f.strategy.Decode(t.Context(), joinSegments(parts[0], payload, parts[2]), WithClient(issuer))
				assertValidationError(t, err, ValidationErrorSignatureInvalid)
			})

			t.Run("ShouldRejectSignatureFromAnotherKey", func(t *testing.T) {
				_, err := f.strategy.Decode(t.Context(), tokenString, WithClient(f.clientWithOtherKeys(alg)))
				assertValidationError(t, err, ValidationErrorSignatureInvalid)
			})

			t.Run("ShouldRejectWhenTheAlgorithmIsNotPermitted", func(t *testing.T) {
				permitted := slices.DeleteFunc(allSignatureAlgorithms(), func(other jose.SignatureAlgorithm) bool { return other == alg })

				_, err := f.strategy.Decode(t.Context(), tokenString, WithClient(issuer), WithSigAlgorithm(permitted...))
				assertValidationError(t, err, ValidationErrorMalformed)
			})

			t.Run("ShouldRejectStrippedSignature", func(t *testing.T) {
				_, err := f.strategy.Decode(t.Context(), joinSegments(parts[0], parts[1], ""), WithClient(issuer))
				require.Error(t, err)
			})

			t.Run("ShouldRejectAlgorithmSubstitution", func(t *testing.T) {
				for _, other := range allSignatureAlgorithms() {
					if other == alg {
						continue
					}

					t.Run(string(other), func(t *testing.T) {
						header := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"alg":%q,"kid":%q,"typ":"JWT"}`, other, kid))
						key := f.verificationKey(alg)

						_, err := f.strategy.Decode(t.Context(), joinSegments(header, parts[1], parts[2]), WithKeyFunc(func(_ context.Context, _ *josejwt.JSONWebToken, _ MapClaims) (*jose.JSONWebKey, error) {
							return &jose.JSONWebKey{Key: key, KeyID: kid, Use: JSONWebTokenUseSignature}, nil
						}))
						require.Error(t, err)
					})
				}
			})
		})
	}

	t.Run("ShouldRejectSymmetricSigningWithAnRSAPublicKeyAsTheSecret", func(t *testing.T) {
		secret := f.keys.rsa.N.Bytes()

		tokenString, err := NewWithClaims(jose.HS256, claims).CompactSignedString(secret)
		require.NoError(t, err)

		_, err = f.strategy.Decode(t.Context(), tokenString)
		assertValidationError(t, err, ValidationErrorUnverifiable)
	})

	t.Run("ShouldRejectUnsignedTokenWhenAnAlgorithmIsRegistered", func(t *testing.T) {
		tokenString, err := NewWithClaims(SigningMethodNone, claims).CompactSignedString(UnsafeAllowNoneSignatureType)
		require.NoError(t, err)

		_, err = f.strategy.Decode(t.Context(), tokenString, WithClient(f.client(jose.RS256, "", "", "")))
		assertValidationError(t, err, ValidationErrorMalformed)
	})

	t.Run("ShouldRejectClientSecretShorterThanTheMACKey", func(t *testing.T) {
		for alg, octets := range map[jose.SignatureAlgorithm]int{jose.HS256: 32, jose.HS384: 48, jose.HS512: 64} {
			t.Run(string(alg), func(t *testing.T) {
				client := f.client(alg, "", "", "")
				client.secret = client.secret[:octets-1]

				_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
				require.ErrorContains(t, err, fmt.Sprintf("requires a MAC key of at least %d octets", octets))

				client.secret = f.secret[:octets]

				_, _, err = f.strategy.Encode(t.Context(), claims, WithClient(client))
				require.NoError(t, err)
			})
		}
	})

	t.Run("ShouldRejectPublicClientUsingSymmetricSignature", func(t *testing.T) {
		for _, alg := range []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512} {
			client := f.client(alg, "", "", "")
			client.public = true

			_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
			require.ErrorContains(t, err, descriptionPublicClientSymmetric, "%s", alg)
		}
	})

	t.Run("ShouldRejectKeyWhichCannotUseTheAlgorithm", func(t *testing.T) {
		testCases := []struct {
			alg jose.SignatureAlgorithm
			key any
		}{
			{jose.RS256, f.keys.p256},
			{jose.PS256, f.keys.ed25519},
			{jose.ES256, f.keys.p384},
			{jose.ES384, f.keys.p521},
			{jose.ES512, f.keys.p256},
			{jose.ES256, f.keys.rsa},
			{jose.EdDSA, f.keys.rsa},
			{jose.Ed25519, f.keys.p256},
			{jose.ML_DSA_44, f.keys.mldsa[jose.ML_DSA_65]},
			{jose.ML_DSA_65, f.keys.ed25519},
		}

		for _, tc := range testCases {
			t.Run(fmt.Sprintf("%s/%T", tc.alg, tc.key), func(t *testing.T) {
				_, _, err := EncodeCompactSigned(t.Context(), claims, &Headers{}, &jose.JSONWebKey{Key: tc.key, KeyID: "mismatch", Algorithm: string(tc.alg), Use: JSONWebTokenUseSignature})
				require.Error(t, err)
			})
		}
	})
}

func TestEncryptionAlgorithmsMatrix(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimIssuer: "example.com", ClaimSubject: "john"}

	for _, tc := range f.encryptionCases() {
		for _, enc := range contentEncryptions(tc.alg) {
			t.Run(tc.name+"/"+string(enc), func(t *testing.T) {
				t.Parallel()

				client := f.client(jose.ES256, tc.alg, tc.kid, enc)

				tokenString, signature, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
				require.NoError(t, err)
				require.True(t, IsEncryptedJWT(tokenString))
				assert.NotEmpty(t, signature)

				assertJWEStructure(t, tokenString, tc.alg, tc.kid, enc)

				inner := decryptIndependently(t, tokenString, tc.private, f.secret)

				verifySignatureIndependently(t, f, jose.ES256, string(inner))

				decrypted, innerSignature, jwe, err := f.strategy.Decrypt(t.Context(), tokenString, WithClient(client))
				require.NoError(t, err)
				require.NotNil(t, jwe)
				assert.Equal(t, string(inner), decrypted)
				assert.Equal(t, signature, innerSignature)

				token, err := f.strategy.Decode(t.Context(), tokenString, WithClient(client))
				require.NoError(t, err)
				assert.True(t, token.IsSignatureValid())
				assert.NoError(t, token.Valid(ValidateAlgorithm(string(jose.ES256)), ValidateKeyAlgorithm(string(tc.alg)), ValidateContentEncryption(string(enc)), ValidateEncryptionKeyID(tc.kid)))
				assert.Equal(t, tc.alg, token.KeyAlgorithm)
				assert.Equal(t, enc, token.ContentEncryption)
				assert.Equal(t, tc.kid, token.EncryptionKeyID)
				assert.Equal(t, "john", token.Claims.ToMapClaims()[ClaimSubject])

				t.Run("ShouldRejectWhenTheKeyAlgorithmIsNotPermitted", func(t *testing.T) {
					permitted := slices.DeleteFunc(allEncryptionKeyAlgorithms(), func(other jose.KeyAlgorithm) bool { return other == tc.alg })

					_, _, _, err := f.strategy.Decrypt(t.Context(), tokenString, WithClient(client), WithKeyAlgorithm(permitted...))
					assertValidationError(t, err, ValidationErrorMalformed)
				})

				t.Run("ShouldRejectWhenTheContentEncryptionIsNotPermitted", func(t *testing.T) {
					if enc == "" {
						t.Skip("the key algorithm has no content encryption")
					}

					permitted := slices.DeleteFunc(slices.Clone(ContentEncryptionAlgorithms), func(other jose.ContentEncryption) bool { return other == enc })

					_, _, _, err := f.strategy.Decrypt(t.Context(), tokenString, WithClient(client), WithContentEncryption(permitted...))
					assertValidationError(t, err, ValidationErrorMalformed)
				})

				if IsEncryptedJWTPasswordBasedAlg(tc.alg) && enc != jose.A128GCM {
					return
				}

				parts := strings.Split(tokenString, ".")

				for i, segment := range []string{"Header", "EncryptedKey", "InitializationVector", "Ciphertext", "AuthenticationTag"} {
					t.Run("ShouldRejectTampered"+segment, func(t *testing.T) {
						if parts[i] == "" {
							t.Skip("the segment is empty for this key algorithm")
						}

						tampered := slices.Clone(parts)

						if i == 0 {
							tampered[i] = addHeaderMember(t, parts[i])
						} else {
							tampered[i] = flipSegment(t, parts[i])
						}

						_, _, _, err := f.strategy.Decrypt(t.Context(), joinSegments(tampered...), WithClient(client))
						assertValidationError(t, err, ValidationErrorMalformed)
					})
				}

				t.Run("ShouldRejectUnexpectedEncryptedKey", func(t *testing.T) {
					if parts[1] != "" {
						t.Skip("the segment is not empty for this key algorithm")
					}

					tampered := slices.Clone(parts)
					tampered[1] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))

					_, _, _, err := f.strategy.Decrypt(t.Context(), joinSegments(tampered...), WithClient(client))
					assertValidationError(t, err, ValidationErrorMalformed)
				})

				t.Run("ShouldRejectAnotherKey", func(t *testing.T) {
					other := f.client(jose.ES256, tc.alg, tc.kid, enc)
					other.secret = f.otherSecret

					_, _, _, err := f.otherStrategy.Decrypt(t.Context(), tokenString, WithClient(other))
					assertValidationError(t, err, ValidationErrorMalformed)
				})
			})
		}
	}

	t.Run("ShouldDefaultContentEncryption", func(t *testing.T) {
		tokenString, _, err := f.strategy.Encode(t.Context(), claims, WithClient(f.client(jose.ES256, jose.A128KW, "", "")))
		require.NoError(t, err)

		assertJWEStructure(t, tokenString, jose.A128KW, "", jose.A128CBC_HS256)
	})

	t.Run("ShouldRejectPublicClientUsingSymmetricEncryption", func(t *testing.T) {
		for _, alg := range EncryptionKeyAlgorithms {
			if !IsEncryptedJWTClientSecretAlg(alg) {
				continue
			}

			client := f.client(jose.ES256, alg, "", jose.A128GCM)
			client.public = true

			_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
			require.ErrorContains(t, err, descriptionPublicClientSymmetric, "%s", alg)
		}
	})

	t.Run("ShouldRejectUnsupportedContentEncryption", func(t *testing.T) {
		_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(f.client(jose.ES256, jose.DIRECT, "", "A128GCM-BAD")))
		require.ErrorContains(t, err, "Unsupported content encryption")
	})

	t.Run("ShouldRejectKeyWhichCannotUseTheAlgorithm", func(t *testing.T) {
		testCases := []struct {
			alg jose.KeyAlgorithm
			key any
		}{
			{jose.RSA_OAEP_256, &f.keys.p256.PublicKey},
			{jose.RSA_OAEP_384, &f.keys.p256.PublicKey},
			{jose.RSA_OAEP_512, &f.keys.p256.PublicKey},
			{jose.RSA1_5, f.keys.ed25519.Public()},
			{jose.ECDH_ES, &f.keys.rsa.PublicKey},
			{jose.ECDH_ES_A256KW, f.keys.ed25519.Public()},
			{jose.RSA_OAEP_256, f.keys.x25519.PublicKey()},
			{jose.HPKE_0_KE, &f.keys.p384.PublicKey},
			{jose.HPKE_1_KE, &f.keys.p256.PublicKey},
			{jose.HPKE_2_KE, f.keys.x25519.PublicKey()},
			{jose.HPKE_3_KE, &f.keys.p256.PublicKey},
			{jose.HPKE_7_KE, &f.keys.rsa.PublicKey},
			{jose.HPKE_8_KE, f.keys.kem[jose.HPKE_9_KE].PublicKey()},
			{jose.HPKE_9_KE, f.keys.kem[jose.HPKE_8_KE].PublicKey()},
			{jose.HPKE_10_KE, f.keys.kem[jose.HPKE_13_KE].PublicKey()},
			{jose.HPKE_12_KE, f.keys.kem[jose.HPKE_13_KE].PublicKey()},
			{jose.HPKE_13_KE, &f.keys.p384.PublicKey},
			{jose.HPKE_0, &f.keys.p384.PublicKey},
			{jose.HPKE_1, &f.keys.p256.PublicKey},
			{jose.HPKE_2, f.keys.x25519.PublicKey()},
			{jose.HPKE_4, &f.keys.p256.PublicKey},
			{jose.HPKE_7, &f.keys.rsa.PublicKey},
		}

		for _, tc := range testCases {
			t.Run(fmt.Sprintf("%s/%T", tc.alg, tc.key), func(t *testing.T) {
				client := f.client(jose.ES256, tc.alg, "mismatch", jose.A128GCM)
				client.jwks = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: tc.key, KeyID: "mismatch"}}}

				_, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
				require.Error(t, err)
			})
		}
	})
}

func TestSignatureAndEncryptionAlgorithmsCombined(t *testing.T) {
	f := getAlgorithmFixtures(t)

	claims := MapClaims{ClaimIssuer: "example.com", ClaimSubject: "john"}

	for _, alg := range allSignatureAlgorithms() {
		for _, tc := range f.encryptionCases() {
			encs := contentEncryptions(tc.alg)

			if IsEncryptedJWTPasswordBasedAlg(tc.alg) {
				encs = []jose.ContentEncryption{jose.A128GCM}
			}

			for _, enc := range encs {
				t.Run(string(alg)+"/"+tc.name+"/"+string(enc), func(t *testing.T) {
					t.Parallel()

					client := f.client(alg, tc.alg, tc.kid, enc)

					tokenString, _, err := f.strategy.Encode(t.Context(), claims, WithClient(client))
					require.NoError(t, err)

					token, err := f.strategy.Decode(t.Context(), tokenString, WithClient(client))
					require.NoError(t, err)
					assert.True(t, token.IsSignatureValid())
					assert.Equal(t, alg, token.SignatureAlgorithm)
					assert.Equal(t, tc.alg, token.KeyAlgorithm)
					assert.Equal(t, enc, token.ContentEncryption)
					assert.Equal(t, "john", token.Claims.ToMapClaims()[ClaimSubject])
				})
			}
		}
	}
}

type algorithmKeys struct {
	rsa              *rsa.PrivateKey
	p256, p384, p521 *ecdsa.PrivateKey
	x25519           *ecdh.PrivateKey
	ed25519          ed25519.PrivateKey
	kem              map[jose.KeyAlgorithm]hpke.PrivateKey
	mldsa            map[jose.SignatureAlgorithm]*mldsa.PrivateKey
}

type encryptionCase struct {
	name    string
	alg     jose.KeyAlgorithm
	kid     string
	private any
}

type algorithmFixtures struct {
	keys, other         *algorithmKeys
	secret, otherSecret []byte

	strategy, otherStrategy *DefaultStrategy

	clientKeys, otherClientKeys *jose.JSONWebKeySet
}

func getAlgorithmFixtures(t *testing.T) *algorithmFixtures {
	t.Helper()

	f, err := getAlgorithmFixturesOnce()
	require.NoError(t, err)

	return f
}

func newAlgorithmFixtures() (f *algorithmFixtures, err error) {
	f = &algorithmFixtures{
		secret:      bytes.Repeat([]byte("client-secret-0123456789"), 3),
		otherSecret: bytes.Repeat([]byte("another-secret-987654321"), 3),
	}

	if f.keys, err = newAlgorithmKeys(); err != nil {
		return nil, err
	}

	if f.other, err = newAlgorithmKeys(); err != nil {
		return nil, err
	}

	var issuer *jose.JSONWebKeySet

	issuer, f.clientKeys = f.keySets(f.keys)
	f.strategy = &DefaultStrategy{Config: &rsa15TestConfig{}, Issuer: NewDefaultIssuerUnverifiedFromJWKS(issuer)}

	issuer, f.otherClientKeys = f.keySets(f.other)
	f.otherStrategy = &DefaultStrategy{Config: &rsa15TestConfig{}, Issuer: NewDefaultIssuerUnverifiedFromJWKS(issuer)}

	return f, nil
}

func newAlgorithmKeys() (keys *algorithmKeys, err error) {
	keys = &algorithmKeys{}

	if keys.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}

	if keys.p256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}

	if keys.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return nil, err
	}

	if keys.p521, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader); err != nil {
		return nil, err
	}

	if keys.x25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}

	if _, keys.ed25519, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}

	keys.mldsa = map[jose.SignatureAlgorithm]*mldsa.PrivateKey{}

	// RFC 9964 Section 5.
	for alg, params := range map[jose.SignatureAlgorithm]mldsa.Parameters{jose.ML_DSA_44: mldsa.MLDSA44(), jose.ML_DSA_65: mldsa.MLDSA65(), jose.ML_DSA_87: mldsa.MLDSA87()} {
		if keys.mldsa[alg], err = mldsa.GenerateKey(params); err != nil {
			return nil, err
		}
	}

	keys.kem = map[jose.KeyAlgorithm]hpke.PrivateKey{}

	// draft-ietf-jose-hpke-pq-pqt-02 Section 4.
	for alg, kem := range map[jose.KeyAlgorithm]hpke.KEM{jose.HPKE_8_KE: hpke.MLKEM768P256(), jose.HPKE_9_KE: hpke.MLKEM768X25519(), jose.HPKE_10_KE: hpke.MLKEM1024P384(), jose.HPKE_12_KE: hpke.MLKEM768(), jose.HPKE_13_KE: hpke.MLKEM1024()} {
		if keys.kem[alg], err = kem.GenerateKey(); err != nil {
			return nil, err
		}
	}

	return keys, nil
}

func (f *algorithmFixtures) keySets(keys *algorithmKeys) (issuer, client *jose.JSONWebKeySet) {
	issuer, client = &jose.JSONWebKeySet{}, &jose.JSONWebKeySet{}

	add := func(private any, kid, alg, use string) {
		key := jose.JSONWebKey{Key: private, KeyID: kid, Algorithm: alg, Use: use}

		issuer.Keys = append(issuer.Keys, key)
		client.Keys = append(client.Keys, key.Public())
	}

	for _, alg := range allSignatureAlgorithms() {
		if !IsSignedJWTClientSecretAlg(alg) {
			add(keys.signer(alg), f.signKID(alg), string(alg), JSONWebTokenUseSignature)
		}
	}

	for _, alg := range allEncryptionKeyAlgorithms() {
		switch {
		case IsEncryptedJWTClientSecretAlg(alg):
		case strings.HasPrefix(string(alg), "RSA"):
			add(keys.rsa, encKID(alg, ""), string(alg), JSONWebTokenUseEncryption)
		case keys.kem[alg] != nil:
			add(keys.kem[alg], encKID(alg, ""), string(alg), JSONWebTokenUseEncryption)
		default:
			for _, curve := range encryptionCurves(alg) {
				add(keys.curves()[curve], encKID(alg, curve), string(alg), JSONWebTokenUseEncryption)
			}
		}
	}

	return issuer, client
}

func (k *algorithmKeys) curves() map[string]any {
	return map[string]any{"P-256": k.p256, "P-384": k.p384, "P-521": k.p521, "X25519": k.x25519}
}

func (k *algorithmKeys) signer(alg jose.SignatureAlgorithm) crypto.Signer {
	switch alg {
	case jose.ES256:
		return k.p256
	case jose.ES384:
		return k.p384
	case jose.ES512:
		return k.p521
	case jose.EdDSA, jose.Ed25519:
		return k.ed25519
	case jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87:
		return k.mldsa[alg]
	default:
		return k.rsa
	}
}

func (f *algorithmFixtures) signKID(alg jose.SignatureAlgorithm) string {
	if IsSignedJWTClientSecretAlg(alg) {
		return ""
	}

	return "sig-" + string(alg)
}

func encryptionCurves(alg jose.KeyAlgorithm) []string {
	switch alg {
	case jose.HPKE_0, jose.HPKE_7, jose.HPKE_0_KE, jose.HPKE_7_KE:
		return []string{"P-256"}
	case jose.HPKE_1, jose.HPKE_1_KE:
		return []string{"P-384"}
	case jose.HPKE_2, jose.HPKE_2_KE:
		return []string{"P-521"}
	case jose.HPKE_3, jose.HPKE_4, jose.HPKE_3_KE:
		return []string{"X25519"}
	default:
		return []string{"P-256", "P-384", "P-521", "X25519"}
	}
}

func contentEncryptions(alg jose.KeyAlgorithm) []jose.ContentEncryption {
	if IsIntegratedEncryptionAlgStr(string(alg)) {
		return []jose.ContentEncryption{""}
	}

	return ContentEncryptionAlgorithms
}

func encKID(alg jose.KeyAlgorithm, curve string) string {
	if curve == "" {
		return "enc-" + string(alg)
	}

	return "enc-" + string(alg) + "-" + curve
}

func (f *algorithmFixtures) client(alg jose.SignatureAlgorithm, encAlg jose.KeyAlgorithm, kid string, enc jose.ContentEncryption) *testClient {
	return &testClient{
		id:      "client",
		secret:  f.secret,
		kid:     f.signKID(alg),
		alg:     string(alg),
		encKID:  kid,
		encAlg:  string(encAlg),
		enc:     string(enc),
		csigned: true,
		jwks:    f.clientKeys,
	}
}

func (f *algorithmFixtures) clientWithOtherKeys(alg jose.SignatureAlgorithm) *testClient {
	client := f.client(alg, "", "", "")
	client.secret = f.otherSecret
	client.jwks = f.otherClientKeys

	return client
}

func (f *algorithmFixtures) verificationKey(alg jose.SignatureAlgorithm) any {
	if IsSignedJWTClientSecretAlg(alg) {
		return f.secret
	}

	return f.keys.signer(alg).Public()
}

func (f *algorithmFixtures) encryptionCases() (cases []encryptionCase) {
	for _, alg := range allEncryptionKeyAlgorithms() {
		switch {
		case IsEncryptedJWTClientSecretAlg(alg):
			cases = append(cases, encryptionCase{name: string(alg), alg: alg})
		case strings.HasPrefix(string(alg), "RSA"):
			cases = append(cases, encryptionCase{name: string(alg), alg: alg, kid: encKID(alg, ""), private: f.keys.rsa})
		case f.keys.kem[alg] != nil:
			cases = append(cases, encryptionCase{name: string(alg), alg: alg, kid: encKID(alg, ""), private: f.keys.kem[alg]})
		default:
			for _, curve := range encryptionCurves(alg) {
				cases = append(cases, encryptionCase{name: string(alg) + "/" + curve, alg: alg, kid: encKID(alg, curve), private: f.keys.curves()[curve]})
			}
		}
	}

	return cases
}

func algHash(alg jose.SignatureAlgorithm) crypto.Hash {
	switch alg {
	case jose.HS256, jose.RS256, jose.PS256, jose.ES256:
		return crypto.SHA256
	case jose.HS384, jose.RS384, jose.PS384, jose.ES384:
		return crypto.SHA384
	case jose.HS512, jose.RS512, jose.PS512, jose.ES512, jose.EdDSA, jose.Ed25519:
		return crypto.SHA512
	default:
		return 0
	}
}

func digest(alg jose.SignatureAlgorithm, input string) []byte {
	h := algHash(alg).New()
	h.Write([]byte(input))

	return h.Sum(nil)
}

func verifySignatureIndependently(t *testing.T, f *algorithmFixtures, alg jose.SignatureAlgorithm, tokenString string) {
	t.Helper()

	parts := strings.Split(tokenString, ".")
	require.Len(t, parts, 3)

	input := parts[0] + "." + parts[1]

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)

	switch alg {
	case jose.HS256, jose.HS384, jose.HS512:
		mac := hmac.New(algHash(alg).New, f.secret)
		mac.Write([]byte(input))
		assert.True(t, hmac.Equal(mac.Sum(nil), signature))
		assert.Len(t, signature, algHash(alg).Size())
	case jose.RS256, jose.RS384, jose.RS512:
		assert.Len(t, signature, f.keys.rsa.Size())
		assert.NoError(t, rsa.VerifyPKCS1v15(&f.keys.rsa.PublicKey, algHash(alg), digest(alg, input), signature))
	case jose.PS256, jose.PS384, jose.PS512:
		assert.Len(t, signature, f.keys.rsa.Size())
		assert.NoError(t, rsa.VerifyPSS(&f.keys.rsa.PublicKey, algHash(alg), digest(alg, input), signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}))
	case jose.ES256, jose.ES384, jose.ES512:
		key := f.keys.signer(alg).(*ecdsa.PrivateKey)
		size := (key.Curve.Params().BitSize + 7) / 8

		require.Len(t, signature, size*2)
		assert.True(t, ecdsa.Verify(&key.PublicKey, digest(alg, input), new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])))
	case jose.EdDSA, jose.Ed25519:
		assert.Len(t, signature, ed25519.SignatureSize)
		assert.True(t, ed25519.Verify(f.keys.ed25519.Public().(ed25519.PublicKey), []byte(input), signature))
	case jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87:
		// RFC 9964 Section 5.
		assert.NoError(t, mldsa.Verify(f.keys.mldsa[alg].PublicKey(), []byte(input), signature, nil))
	default:
		require.FailNow(t, "no independent verification", "%s", alg)
	}
}

func signIndependently(t *testing.T, f *algorithmFixtures, alg jose.SignatureAlgorithm, kid, payload string) string {
	t.Helper()

	header := map[string]string{JSONWebTokenHeaderAlgorithm: string(alg), JSONWebTokenHeaderType: JSONWebTokenTypeJWT}

	if kid != "" {
		header[JSONWebTokenHeaderKeyIdentifier] = kid
	}

	raw, err := json.Marshal(header)
	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))

	var signature []byte

	switch alg {
	case jose.HS256, jose.HS384, jose.HS512:
		mac := hmac.New(algHash(alg).New, f.secret)
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	case jose.RS256, jose.RS384, jose.RS512:
		signature, err = rsa.SignPKCS1v15(rand.Reader, f.keys.rsa, algHash(alg), digest(alg, input))
	case jose.PS256, jose.PS384, jose.PS512:
		signature, err = rsa.SignPSS(rand.Reader, f.keys.rsa, algHash(alg), digest(alg, input), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case jose.ES256, jose.ES384, jose.ES512:
		key := f.keys.signer(alg).(*ecdsa.PrivateKey)
		size := (key.Curve.Params().BitSize + 7) / 8

		var r, s *big.Int

		r, s, err = ecdsa.Sign(rand.Reader, key, digest(alg, input))
		require.NoError(t, err)

		signature = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	case jose.EdDSA, jose.Ed25519:
		signature = ed25519.Sign(f.keys.ed25519, []byte(input))
	case jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87:
		signature, err = f.keys.mldsa[alg].Sign(nil, []byte(input), &mldsa.Options{})
	default:
		require.FailNow(t, "no independent signer", "%s", alg)
	}

	require.NoError(t, err)

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func contentEncryptionSizes(t *testing.T, enc jose.ContentEncryption) (cek, iv, tag int) {
	t.Helper()

	switch enc {
	case jose.A128CBC_HS256:
		return 32, 16, 16
	case jose.A192CBC_HS384:
		return 48, 16, 24
	case jose.A256CBC_HS512:
		return 64, 16, 32
	case jose.A128GCM:
		return 16, 12, 16
	case jose.A192GCM:
		return 24, 12, 16
	case jose.A256GCM:
		return 32, 12, 16
	default:
		require.FailNow(t, "no sizes", "%s", enc)

		return 0, 0, 0
	}
}

func keyWrapSize(alg jose.KeyAlgorithm) int {
	switch alg {
	case jose.A128KW, jose.A128GCMKW, jose.ECDH_ES_A128KW, jose.PBES2_HS256_A128KW:
		return 16
	case jose.A192KW, jose.A192GCMKW, jose.ECDH_ES_A192KW, jose.PBES2_HS384_A192KW:
		return 24
	default:
		return 32
	}
}

func assertJWEStructure(t *testing.T, tokenString string, alg jose.KeyAlgorithm, kid string, enc jose.ContentEncryption) {
	t.Helper()

	parts := strings.Split(tokenString, ".")
	require.Len(t, parts, 5)

	header := decodeJOSEHeader(t, parts[0])

	assert.Equal(t, string(alg), header[JSONWebTokenHeaderAlgorithm])
	assert.Equal(t, JSONWebTokenTypeJWT, header[JSONWebTokenHeaderContentType])
	assert.Equal(t, JSONWebTokenTypeJWT, header[JSONWebTokenHeaderType])

	if kid == "" {
		assert.NotContains(t, header, JSONWebTokenHeaderKeyIdentifier)
	} else {
		assert.Equal(t, kid, header[JSONWebTokenHeaderKeyIdentifier])
	}

	// draft-ietf-jose-hpke-encrypt-22 Section 5.
	if enc == "" {
		assert.NotContains(t, header, JSONWebTokenHeaderEncryptionAlgorithm)
		assert.NotContains(t, header, "ek")
		assert.NotEmpty(t, parts[1])
		assert.Empty(t, parts[2])
		assert.NotEmpty(t, parts[3])
		assert.Empty(t, parts[4])

		return
	}

	assert.Equal(t, string(enc), header[JSONWebTokenHeaderEncryptionAlgorithm])

	cekSize, ivSize, tagSize := contentEncryptionSizes(t, enc)

	encryptedKey := mustDecodeSegment(t, parts[1])

	switch {
	case alg == jose.DIRECT, alg == jose.ECDH_ES:
		assert.Empty(t, encryptedKey)
	case strings.HasPrefix(string(alg), "RSA"):
		assert.Len(t, encryptedKey, 256)
	case alg == jose.A128GCMKW, alg == jose.A192GCMKW, alg == jose.A256GCMKW:
		assert.Len(t, encryptedKey, cekSize)
	case strings.HasPrefix(string(alg), "HPKE"):
		assert.Len(t, encryptedKey, cekSize+16)
	default:
		assert.Len(t, encryptedKey, cekSize+8)
	}

	assert.Len(t, mustDecodeSegment(t, parts[2]), ivSize)
	assert.Len(t, mustDecodeSegment(t, parts[4]), tagSize)

	gcmkw := alg == jose.A128GCMKW || alg == jose.A192GCMKW || alg == jose.A256GCMKW
	ecdhes := strings.HasPrefix(string(alg), "ECDH")
	pbes2 := IsEncryptedJWTPasswordBasedAlg(alg)

	for member, expected := range map[string]bool{"iv": gcmkw, "tag": gcmkw, "epk": ecdhes, "ek": strings.HasPrefix(string(alg), "HPKE"), "p2s": pbes2, "p2c": pbes2} {
		if expected {
			assert.Contains(t, header, member)
		} else {
			assert.NotContains(t, header, member)
		}
	}

	if pbes2 {
		assert.GreaterOrEqual(t, len(mustDecodeSegment(t, header["p2s"].(string))), 8)
		assert.GreaterOrEqual(t, header["p2c"], float64(DefaultJWEPBES2CountMinimum))
		assert.LessOrEqual(t, header["p2c"], float64(DefaultJWEPBES2CountMaximum))
	}
}

func decryptIndependently(t *testing.T, tokenString string, private any, secret []byte) []byte {
	t.Helper()

	parts := strings.Split(tokenString, ".")
	require.Len(t, parts, 5)

	header := decodeJOSEHeader(t, parts[0])

	alg := jose.KeyAlgorithm(header[JSONWebTokenHeaderAlgorithm].(string))

	if IsIntegratedEncryptionAlgStr(string(alg)) {
		return openHPKE(t, alg, mustDecodeSegment(t, parts[1]), nil, []byte(parts[0]), mustDecodeSegment(t, parts[3]), private)
	}

	enc := jose.ContentEncryption(header[JSONWebTokenHeaderEncryptionAlgorithm].(string))

	cek := unwrapCEKIndependently(t, header, alg, enc, mustDecodeSegment(t, parts[1]), private, secret)

	cekSize, _, _ := contentEncryptionSizes(t, enc)
	require.Len(t, cek, cekSize)

	iv, ciphertext, tag := mustDecodeSegment(t, parts[2]), mustDecodeSegment(t, parts[3]), mustDecodeSegment(t, parts[4])
	aad := []byte(parts[0])

	if enc == jose.A128GCM || enc == jose.A192GCM || enc == jose.A256GCM {
		return openGCM(t, cek, iv, append(ciphertext, tag...), aad)
	}

	macKey, encKey := cek[:len(cek)/2], cek[len(cek)/2:]

	h := map[jose.ContentEncryption]func() hash.Hash{jose.A128CBC_HS256: sha256.New, jose.A192CBC_HS384: sha512.New384, jose.A256CBC_HS512: sha512.New}[enc]

	mac := hmac.New(h, macKey)
	mac.Write(aad)
	mac.Write(iv)
	mac.Write(ciphertext)
	require.NoError(t, binary.Write(mac, binary.BigEndian, uint64(len(aad))*8))
	require.True(t, hmac.Equal(mac.Sum(nil)[:len(macKey)], tag), "authentication tag mismatch")

	block, err := aes.NewCipher(encKey)
	require.NoError(t, err)

	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

	padding := int(plaintext[len(plaintext)-1])
	require.True(t, padding > 0 && padding <= aes.BlockSize)

	return plaintext[:len(plaintext)-padding]
}

func unwrapCEKIndependently(t *testing.T, header map[string]any, alg jose.KeyAlgorithm, enc jose.ContentEncryption, encryptedKey []byte, private any, secret []byte) (cek []byte) {
	t.Helper()

	var err error

	switch alg {
	case jose.RSA1_5:
		cek, err = rsa.DecryptPKCS1v15(rand.Reader, private.(*rsa.PrivateKey), encryptedKey) //nolint:staticcheck
	case jose.RSA_OAEP:
		cek, err = rsa.DecryptOAEP(sha1.New(), rand.Reader, private.(*rsa.PrivateKey), encryptedKey, nil)
	case jose.RSA_OAEP_256:
		cek, err = rsa.DecryptOAEP(sha256.New(), rand.Reader, private.(*rsa.PrivateKey), encryptedKey, nil)
	case jose.RSA_OAEP_384:
		cek, err = rsa.DecryptOAEP(sha512.New384(), rand.Reader, private.(*rsa.PrivateKey), encryptedKey, nil)
	case jose.RSA_OAEP_512:
		cek, err = rsa.DecryptOAEP(sha512.New(), rand.Reader, private.(*rsa.PrivateKey), encryptedKey, nil)
	case jose.DIRECT:
		cek = deriveClientSecretKey(t, alg, enc, secret)
	case jose.A128KW, jose.A192KW, jose.A256KW:
		cek = aesKeyUnwrap(t, deriveClientSecretKey(t, alg, enc, secret), encryptedKey)
	case jose.A128GCMKW, jose.A192GCMKW, jose.A256GCMKW:
		iv, tag := mustDecodeSegment(t, header["iv"].(string)), mustDecodeSegment(t, header["tag"].(string))
		cek = openGCM(t, deriveClientSecretKey(t, alg, enc, secret), iv, append(slices.Clone(encryptedKey), tag...), nil)
	case jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW:
		h := map[jose.KeyAlgorithm]func() hash.Hash{jose.PBES2_HS256_A128KW: sha256.New, jose.PBES2_HS384_A192KW: sha512.New384, jose.PBES2_HS512_A256KW: sha512.New}[alg]

		salt := append(append([]byte(alg), 0), mustDecodeSegment(t, header["p2s"].(string))...)

		var kek []byte

		kek, err = pbkdf2.Key(h, string(deriveClientSecretKey(t, alg, enc, secret)), salt, int(header["p2c"].(float64)), keyWrapSize(alg))
		require.NoError(t, err)

		cek = aesKeyUnwrap(t, kek, encryptedKey)
	case jose.ECDH_ES:
		size, _, _ := contentEncryptionSizes(t, enc)
		cek = concatKDF(t, header, private, string(enc), size)
	case jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW:
		cek = aesKeyUnwrap(t, concatKDF(t, header, private, string(alg), keyWrapSize(alg)), encryptedKey)
	case jose.HPKE_0_KE, jose.HPKE_1_KE, jose.HPKE_2_KE, jose.HPKE_3_KE, jose.HPKE_7_KE, jose.HPKE_8_KE, jose.HPKE_9_KE, jose.HPKE_10_KE, jose.HPKE_12_KE, jose.HPKE_13_KE:
		// draft-ietf-jose-hpke-encrypt-22 Section 6.1.
		cek = openHPKE(t, alg, mustDecodeSegment(t, header["ek"].(string)), []byte("JOSE-HPKE rcpt\xff"+string(enc)+"\xff"), nil, encryptedKey, private)
	default:
		require.FailNow(t, "no independent key unwrap", "%s", alg)
	}

	require.NoError(t, err)

	return cek
}

func deriveClientSecretKey(t *testing.T, alg jose.KeyAlgorithm, enc jose.ContentEncryption, secret []byte) []byte {
	t.Helper()

	var size int

	switch alg {
	case jose.DIRECT:
		size, _, _ = contentEncryptionSizes(t, enc)
	default:
		size = keyWrapSize(alg)
	}

	var sum []byte

	switch {
	case alg == jose.PBES2_HS384_A192KW:
		v := sha512.Sum384(secret)
		sum = v[:]
	case alg == jose.PBES2_HS512_A256KW:
		v := sha512.Sum512(secret)
		sum = v[:]
	case size <= 32:
		v := sha256.Sum256(secret)
		sum = v[:]
	case size <= 48:
		v := sha512.Sum384(secret)
		sum = v[:]
	default:
		v := sha512.Sum512(secret)
		sum = v[:]
	}

	return sum[:size]
}

func openGCM(t *testing.T, key, iv, sealed, aad []byte) []byte {
	t.Helper()

	block, err := aes.NewCipher(key)
	require.NoError(t, err)

	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)

	plaintext, err := aead.Open(nil, iv, sealed, aad)
	require.NoError(t, err)

	return plaintext
}

func aesKeyUnwrap(t *testing.T, kek, wrapped []byte) []byte {
	t.Helper()

	require.Zero(t, len(wrapped)%8)

	block, err := aes.NewCipher(kek)
	require.NoError(t, err)

	n := len(wrapped)/8 - 1

	a := binary.BigEndian.Uint64(wrapped[:8])
	r := slices.Clone(wrapped[8:])

	buffer := make([]byte, aes.BlockSize)

	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			binary.BigEndian.PutUint64(buffer[:8], a^uint64(n*j+i))
			copy(buffer[8:], r[(i-1)*8:i*8])
			block.Decrypt(buffer, buffer)

			a = binary.BigEndian.Uint64(buffer[:8])
			copy(r[(i-1)*8:i*8], buffer[8:])
		}
	}

	expected := make([]byte, 8)
	binary.BigEndian.PutUint64(expected, a)

	require.Equal(t, 1, subtle.ConstantTimeCompare(expected, bytes.Repeat([]byte{0xA6}, 8)), "key unwrap integrity check failed")

	return r
}

func concatKDF(t *testing.T, header map[string]any, private any, algorithmID string, size int) []byte {
	t.Helper()

	z := sharedSecret(t, header["epk"].(map[string]any), private)

	otherInfo := lengthPrefixed([]byte(algorithmID))

	for _, member := range []string{"apu", "apv"} {
		var value []byte

		if encoded, ok := header[member].(string); ok {
			value = mustDecodeSegment(t, encoded)
		}

		otherInfo = append(otherInfo, lengthPrefixed(value)...)
	}

	otherInfo = binary.BigEndian.AppendUint32(otherInfo, uint32(size)*8)

	var output []byte

	for counter := uint32(1); len(output) < size; counter++ {
		h := sha256.New()
		require.NoError(t, binary.Write(h, binary.BigEndian, counter))
		h.Write(z)
		h.Write(otherInfo)
		output = h.Sum(output)
	}

	return output[:size]
}

func sharedSecret(t *testing.T, epk map[string]any, private any) []byte {
	t.Helper()

	if key, ok := private.(*ecdh.PrivateKey); ok {
		assert.Equal(t, "OKP", epk["kty"])
		assert.Equal(t, "X25519", epk["crv"])
		assert.NotContains(t, epk, "y")

		public, err := key.Curve().NewPublicKey(mustDecodeSegment(t, epk["x"].(string)))
		require.NoError(t, err)

		z, err := key.ECDH(public)
		require.NoError(t, err)

		return z
	}

	key := private.(*ecdsa.PrivateKey)

	byteLen := (key.Curve.Params().BitSize + 7) / 8

	uncompressed := make([]byte, 1, 1+byteLen*2)
	uncompressed[0] = 4
	uncompressed = append(uncompressed, leftPad(mustDecodeSegment(t, epk["x"].(string)), byteLen)...)
	uncompressed = append(uncompressed, leftPad(mustDecodeSegment(t, epk["y"].(string)), byteLen)...)

	curve := map[int]ecdh.Curve{256: ecdh.P256(), 384: ecdh.P384(), 521: ecdh.P521()}[key.Curve.Params().BitSize]

	public, err := curve.NewPublicKey(uncompressed)
	require.NoError(t, err)

	own, err := key.ECDH()
	require.NoError(t, err)

	z, err := own.ECDH(public)
	require.NoError(t, err)

	return z
}

func openHPKE(t *testing.T, alg jose.KeyAlgorithm, encapsulated, info, aad, sealed []byte, private any) []byte {
	t.Helper()

	key, post := private.(hpke.PrivateKey)

	if !post {
		exchanger, ok := private.(*ecdh.PrivateKey)

		if !ok {
			var err error

			exchanger, err = private.(*ecdsa.PrivateKey).ECDH()
			require.NoError(t, err)
		}

		var err error

		key, err = hpke.NewDHKEMPrivateKey(exchanger)
		require.NoError(t, err)
	}

	// draft-ietf-jose-hpke-encrypt-22 Section 5.1 and Section 6.2.
	kdf := map[jose.KeyAlgorithm]hpke.KDF{jose.HPKE_0_KE: hpke.HKDFSHA256(), jose.HPKE_1_KE: hpke.HKDFSHA384(), jose.HPKE_2_KE: hpke.HKDFSHA512(), jose.HPKE_3_KE: hpke.HKDFSHA256(), jose.HPKE_7_KE: hpke.HKDFSHA256(), jose.HPKE_0: hpke.HKDFSHA256(), jose.HPKE_1: hpke.HKDFSHA384(), jose.HPKE_2: hpke.HKDFSHA512(), jose.HPKE_3: hpke.HKDFSHA256(), jose.HPKE_4: hpke.HKDFSHA256(), jose.HPKE_7: hpke.HKDFSHA256()}[alg]
	aead := map[jose.KeyAlgorithm]hpke.AEAD{jose.HPKE_0_KE: hpke.AES128GCM(), jose.HPKE_1_KE: hpke.AES256GCM(), jose.HPKE_2_KE: hpke.AES256GCM(), jose.HPKE_3_KE: hpke.AES128GCM(), jose.HPKE_7_KE: hpke.AES256GCM(), jose.HPKE_0: hpke.AES128GCM(), jose.HPKE_1: hpke.AES256GCM(), jose.HPKE_2: hpke.AES256GCM(), jose.HPKE_3: hpke.AES128GCM(), jose.HPKE_4: hpke.ChaCha20Poly1305(), jose.HPKE_7: hpke.AES256GCM()}[alg]

	// draft-ietf-jose-hpke-pq-pqt-02 Section 4.
	if post {
		kdf, aead = hpke.SHAKE256(), hpke.AES256GCM()
	}

	recipient, err := hpke.NewRecipient(encapsulated, key, kdf, aead, info)
	require.NoError(t, err)

	plaintext, err := recipient.Open(aad, sealed)
	require.NoError(t, err)

	return plaintext
}

func lengthPrefixed(value []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...)
}

func leftPad(value []byte, size int) []byte {
	return append(make([]byte, size-len(value)), value...)
}

func decodeJOSEHeader(t *testing.T, segment string) (header map[string]any) {
	t.Helper()

	require.NoError(t, json.Unmarshal(mustDecodeSegment(t, segment), &header))

	return header
}

func mustDecodeSegment(t *testing.T, segment string) []byte {
	t.Helper()

	value, err := base64.RawURLEncoding.DecodeString(segment)
	require.NoError(t, err)

	return value
}

func flipSegment(t *testing.T, segment string) string {
	t.Helper()

	value := mustDecodeSegment(t, segment)
	value[0] ^= 0x01

	return base64.RawURLEncoding.EncodeToString(value)
}

func addHeaderMember(t *testing.T, segment string) string {
	t.Helper()

	header := decodeJOSEHeader(t, segment)
	header["tampered"] = true

	raw, err := json.Marshal(header)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(raw)
}

func joinSegments(segments ...string) string {
	return strings.Join(segments, ".")
}

func assertValidationError(t *testing.T, err error, flag uint32) {
	t.Helper()

	var verr *ValidationError

	require.ErrorAs(t, err, &verr)
	assert.True(t, verr.Has(flag), "expected validation error flag %d, got %d: %v", flag, verr.Errors, err)
}
