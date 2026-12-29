// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestSign(t *testing.T) {
	testCases := []struct {
		name string
		key  jose.JSONWebKey
		alg  string
	}{
		{"ShouldSignRS256WithRSAKey", jose.JSONWebKey{Key: testRSAKey(t), KeyID: "rsa"}, "RS256"},
		{"ShouldSignPS256WithRSAKeyNamingPS256", jose.JSONWebKey{Key: testRSAKey(t), KeyID: "rsa-pss", Algorithm: "PS256"}, "PS256"},
		{"ShouldSignES256WithP256Key", jose.JSONWebKey{Key: testECKey(t, elliptic.P256()), KeyID: "p256"}, "ES256"},
		{"ShouldSignES384WithP384Key", jose.JSONWebKey{Key: testECKey(t, elliptic.P384()), KeyID: "p384"}, "ES384"},
		{"ShouldSignES512WithP521Key", jose.JSONWebKey{Key: testECKey(t, elliptic.P521()), KeyID: "p521"}, "ES512"},
		{"ShouldSignEdDSAWithEd25519Key", jose.JSONWebKey{Key: testEdKey(t), KeyID: "ed"}, "EdDSA"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := NewStaticSigner(tc.key)
			require.NoError(t, err)

			compact, err := Sign(t.Context(), signer, TypeEntityStatement, map[string]any{"iss": "https://rp.example"}, map[string]any{"trust_chain": []string{"a", "b"}})
			require.NoError(t, err)

			header := testDecodeSegment(t, compact, 0)

			assert.Equal(t, map[string]any{"typ": TypeEntityStatement, "kid": tc.key.KeyID, "alg": tc.alg, "trust_chain": []any{"a", "b"}}, header)
			assert.Equal(t, map[string]any{"iss": "https://rp.example"}, testDecodeSegment(t, compact, 1))

			parsed, err := parseJWS(compact, TypeEntityStatement, nil)
			require.NoError(t, err)

			keys, err := signer.PublicKeys(t.Context())
			require.NoError(t, err)

			assert.NoError(t, parsed.verify(keys))
		})
	}
}

func TestSignDoesNotEscapeHTML(t *testing.T) {
	signer, err := NewStaticSigner(jose.JSONWebKey{Key: testEdKey(t), KeyID: "ed"})
	require.NoError(t, err)

	compact, err := Sign(t.Context(), signer, TypeEntityStatement, map[string]any{"a": "<&>", "b": json.RawMessage(`{"c":"<&>"}`)}, nil)
	require.NoError(t, err)

	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[1])
	require.NoError(t, err)

	assert.Equal(t, `{"a":"<&>","b":{"c":"<&>"}}`, string(payload))
}

func TestCompactLength(t *testing.T) {
	testCases := []struct {
		name string
		key  any
		alg  jose.SignatureAlgorithm
	}{
		{"ShouldPredictRS256", testRSAKey(t), jose.RS256},
		{"ShouldPredictES256", testECKey(t, elliptic.P256()), jose.ES256},
		{"ShouldPredictES384", testECKey(t, elliptic.P384()), jose.ES384},
		{"ShouldPredictES512", testECKey(t, elliptic.P521()), jose.ES512},
		{"ShouldPredictEdDSA", testEdKey(t), jose.EdDSA},
		{"ShouldPredictMLDSA44", testMLDSAKey(t, mldsa.MLDSA44()), jose.ML_DSA_44},
		{"ShouldPredictMLDSA65", testMLDSAKey(t, mldsa.MLDSA65()), jose.ML_DSA_65},
		{"ShouldPredictMLDSA87", testMLDSAKey(t, mldsa.MLDSA87()), jose.ML_DSA_87},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := jose.JSONWebKey{Key: tc.key, KeyID: "a<b>&c"}

			signer, err := NewStaticSigner(key)
			require.NoError(t, err)

			for _, size := range []int{0, 1, 2, 3, 100} {
				claims := map[string]any{"pad": strings.Repeat("a", size)}

				payload, err := json.Marshal(claims)
				require.NoError(t, err)

				header := map[string]any{"other": "<&>"}

				compact, err := Sign(t.Context(), signer, TypeEntityStatement, claims, header)
				require.NoError(t, err)

				assert.Equal(t, tc.alg, jose.SignatureAlgorithm(testDecodeSegment(t, compact, 0)[headerAlgorithm].(string)))
				assert.Len(t, compact, compactLength(&key, tc.alg, map[jose.HeaderKey]any{headerType: TypeEntityStatement, "other": "<&>"}, len(payload)))

				bounded, err := signBounded(t.Context(), signer, TypeEntityStatement, claims, header, len(compact))
				require.NoError(t, err)
				assert.Len(t, bounded, len(compact))

				bounded, err = signBounded(t.Context(), signer, TypeEntityStatement, claims, header, len(compact)-1)
				assert.Empty(t, bounded)
				require.ErrorIs(t, err, ErrServerError)
				assert.Contains(t, err.Error(), "larger than is permitted")
			}
		})
	}
}

func TestCompactLengthOfAKeyWhichIsNotKnown(t *testing.T) {
	assert.Equal(t, math.MaxInt, compactLength(&jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "a"}, jose.HS256, nil, 2))
	assert.Equal(t, math.MaxInt, compactLength(&jose.JSONWebKey{KeyID: "a"}, jose.ES256, nil, 2))
}

func TestSignRefusals(t *testing.T) {
	signer, err := NewStaticSigner(jose.JSONWebKey{Key: testEdKey(t), KeyID: "ed"})
	require.NoError(t, err)

	claims := map[string]any{"iss": "https://rp.example"}

	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	testCases := []struct {
		name   string
		signer Signer
		typ    string
		claims any
		header map[string]any
		err    string
	}{
		{"ShouldRefuseCallerHeaderTyp", signer, TypeEntityStatement, claims, map[string]any{"typ": "JWT"}, "header parameter 'typ'"},
		{"ShouldRefuseCallerHeaderAlg", signer, TypeEntityStatement, claims, map[string]any{"alg": "none"}, "header parameter 'alg'"},
		{"ShouldRefuseCallerHeaderKid", signer, TypeEntityStatement, claims, map[string]any{"kid": "other"}, "header parameter 'kid'"},
		{"ShouldRefuseCallerHeaderJWK", signer, TypeEntityStatement, claims, map[string]any{"jwk": map[string]any{}}, "header parameter 'jwk'"},
		{"ShouldRefuseCallerHeaderCrit", signer, TypeEntityStatement, claims, map[string]any{"crit": []string{"x"}, "x": 1}, "header parameter 'crit'"},
		{"ShouldRefuseCallerHeaderB64", signer, TypeEntityStatement, claims, map[string]any{"b64": false}, "header parameter 'b64'"},
		{"ShouldRefuseEmptyTyp", signer, "", claims, nil, "'typ'"},
		{"ShouldRefuseNilSigner", nil, TypeEntityStatement, claims, nil, "signer"},
		{"ShouldRefuseClaimsWhichAreNotAnObject", signer, TypeEntityStatement, []string{"a"}, nil, "JSON object"},
		{"ShouldRefuseNilClaims", signer, TypeEntityStatement, nil, nil, "JSON object"},
		{"ShouldRefuseClaimsWithADuplicateMember", signer, TypeEntityStatement, json.RawMessage(`{"iss":"a","iss":"b"}`), nil, "JSON object"},
		{"ShouldRefuseClaimsWithANestedDuplicateMember", signer, TypeEntityStatement, map[string]any{"metadata": json.RawMessage(`{"a":1,"a":2}`)}, nil, "JSON object"},
		{"ShouldRefuseClaimsWithALoneSurrogate", signer, TypeEntityStatement, json.RawMessage(`{"iss":"\ud800"}`), nil, "JSON object"},
		{"ShouldRefuseClaimsNestedTooDeep", signer, TypeEntityStatement, json.RawMessage(`{"a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`), nil, "JSON object"},
		{"ShouldRefuseClaimsWhichAreAString", signer, TypeEntityStatement, "{", nil, "JSON object"},
		{"ShouldRefuseSmallRSASigningKey", testSigner{key: &jose.JSONWebKey{Key: small, KeyID: "rsa"}}, TypeEntityStatement, claims, nil, "the signing key could not be used: go-jose/go-jose: unsupported key type/format: go-jose/go-jose: invalid key size for algorithm"},
		{"ShouldRefuseEncryptionSigningKey", testSigner{key: &jose.JSONWebKey{Key: testEdKey(t), KeyID: "ed", Use: "enc"}}, TypeEntityStatement, claims, nil, "the signing key could not be used: go-jose/go-jose: key use or algorithm does not permit the operation"},
		{"ShouldRefuseSigningKeyWhichDoesNotPermitSign", testSigner{key: &jose.JSONWebKey{Key: testEdKey(t), KeyID: "ed", KeyOps: []string{"verify"}}}, TypeEntityStatement, claims, nil, "the signing key could not be used: go-jose/go-jose: key use or algorithm does not permit the operation"},
		{"ShouldRefuseHeaderValueWhichDoesNotMarshal", signer, TypeEntityStatement, claims, map[string]any{"x": make(chan int)}, "federation: the JWS could not be signed: json: unsupported type: chan int"},
		{"ShouldRefuseClaimsWhichDoNotMarshal", signer, TypeEntityStatement, map[string]any{"a": make(chan int)}, nil, "claims"},
		{"ShouldRefuseSignerError", testSigner{err: errors.New("hsm offline")}, TypeEntityStatement, claims, nil, "hsm offline"},
		{"ShouldRefuseSignerWithNilKey", testSigner{}, TypeEntityStatement, claims, nil, "signing key"},
		{"ShouldRefuseSigningKeyWithoutKid", testSigner{key: &jose.JSONWebKey{Key: testEdKey(t)}}, TypeEntityStatement, claims, nil, "'kid'"},
		{"ShouldRefusePublicSigningKey", testSigner{key: &jose.JSONWebKey{Key: testEdKey(t).Public(), KeyID: "ed"}}, TypeEntityStatement, claims, nil, "private"},
		{"ShouldRefuseSymmetricSigningKey", testSigner{key: &jose.JSONWebKey{Key: []byte(strings.Repeat("k", 32)), KeyID: "oct", Algorithm: "HS256"}}, TypeEntityStatement, claims, nil, "private"},
		{"ShouldRefuseKeyNamingAnotherAlgorithm", testSigner{key: &jose.JSONWebKey{Key: testECKey(t, elliptic.P256()), KeyID: "ec", Algorithm: "RS256"}}, TypeEntityStatement, claims, nil, "'alg'"},
		{"ShouldRefuseKeyNamingAnotherCurve", testSigner{key: &jose.JSONWebKey{Key: testECKey(t, elliptic.P256()), KeyID: "ec", Algorithm: "ES384"}}, TypeEntityStatement, claims, nil, "'alg'"},
		{"ShouldRefuseRSAKeyNamingHS256", testSigner{key: &jose.JSONWebKey{Key: testRSAKey(t), KeyID: "rsa", Algorithm: "HS256"}}, TypeEntityStatement, claims, nil, "'alg'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := Sign(t.Context(), tc.signer, tc.typ, tc.claims, tc.header)

			assert.Empty(t, compact)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrServerError)
			assert.ErrorContains(t, err, tc.err)
			assert.Equal(t, ErrServerError.Description, testErrorDescription(t, err))
		})
	}
}

func TestNewStaticSigner(t *testing.T) {
	ec := testECKey(t, elliptic.P256())

	// RFC 7638 Section 3: the members 'crv', 'kty', 'x' and 'y' in lexicographic order without whitespace.
	size := (ec.Curve.Params().BitSize + 7) / 8
	sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(ec.X.FillBytes(make([]byte, size))),
		base64.RawURLEncoding.EncodeToString(ec.Y.FillBytes(make([]byte, size)))))
	thumbprint := base64.RawURLEncoding.EncodeToString(sum[:])

	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	t.Run("ShouldDefaultKidToThumbprint", func(t *testing.T) {
		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec})
		require.NoError(t, err)

		key, err := signer.SigningKey(t.Context())
		require.NoError(t, err)

		assert.Equal(t, thumbprint, key.KeyID)
		assert.False(t, key.IsPublic())

		compact, err := Sign(t.Context(), signer, TypeEntityStatement, map[string]any{}, nil)
		require.NoError(t, err)

		assert.Equal(t, thumbprint, testDecodeSegment(t, compact, 0)["kid"])

		keys, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)
		require.Len(t, keys.Keys, 1)

		assert.Equal(t, thumbprint, keys.Keys[0].KeyID)
	})

	t.Run("ShouldKeepKid", func(t *testing.T) {
		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec, KeyID: "mine"})
		require.NoError(t, err)

		key, err := signer.SigningKey(t.Context())
		require.NoError(t, err)

		assert.Equal(t, "mine", key.KeyID)
	})

	t.Run("ShouldPublishOnlyPublicKeys", func(t *testing.T) {
		// RFC 7638 Section 3.1: the example key and its thumbprint.
		var example jose.JSONWebKey

		require.NoError(t, json.Unmarshal([]byte(`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB"}`), &example))

		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec, KeyID: "current"}, example, jose.JSONWebKey{Key: testEdKey(t), KeyID: "next"})
		require.NoError(t, err)

		keys, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)
		require.Len(t, keys.Keys, 3)

		for _, key := range keys.Keys {
			assert.True(t, key.IsPublic(), key.KeyID)
		}

		assert.Equal(t, "current", keys.Keys[0].KeyID)
		assert.Equal(t, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", keys.Keys[1].KeyID)
		assert.Equal(t, "next", keys.Keys[2].KeyID)
	})

	t.Run("ShouldPublishTheSigningKeyOnce", func(t *testing.T) {
		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec, KeyID: "current"}, jose.JSONWebKey{Key: ec.Public(), KeyID: "current"})
		require.NoError(t, err)

		keys, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)

		assert.Len(t, keys.Keys, 1)
	})

	t.Run("ShouldReturnCopies", func(t *testing.T) {
		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec, KeyID: "current"})
		require.NoError(t, err)

		key, err := signer.SigningKey(t.Context())
		require.NoError(t, err)

		key.KeyID = "changed"

		keys, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)

		keys.Keys[0].KeyID = "changed"
		keys.Keys = append(keys.Keys, jose.JSONWebKey{})

		key, err = signer.SigningKey(t.Context())
		require.NoError(t, err)

		keys, err = signer.PublicKeys(t.Context())
		require.NoError(t, err)

		assert.Equal(t, "current", key.KeyID)
		require.Len(t, keys.Keys, 1)
		assert.Equal(t, "current", keys.Keys[0].KeyID)
	})

	t.Run("ShouldAcceptPublishedKeysWhichCannotSign", func(t *testing.T) {
		signer, err := NewStaticSigner(jose.JSONWebKey{Key: ec, KeyID: "a", Use: "sig", KeyOps: []string{"sign"}},
			jose.JSONWebKey{Key: testRSAKey(t).Public(), KeyID: "b", KeyOps: []string{"encrypt"}},
			jose.JSONWebKey{Key: testEdKey(t).Public(), KeyID: "c", Use: "enc"},
			jose.JSONWebKey{Key: testEdKey(t).Public(), KeyID: "d", KeyOps: []string{"verify"}},
		)
		require.NoError(t, err)

		keys, err := signer.PublicKeys(t.Context())
		require.NoError(t, err)

		assert.Len(t, keys.Keys, 4)
	})

	testCases := []struct {
		name      string
		signing   jose.JSONWebKey
		published []jose.JSONWebKey
		err       string
	}{
		{"ShouldRefuseSigningKeyWithoutKey", jose.JSONWebKey{KeyID: "a"}, nil, "private"},
		{"ShouldRefusePublicSigningKey", jose.JSONWebKey{Key: ec.Public(), KeyID: "a"}, nil, "private"},
		{"ShouldRefuseSymmetricSigningKey", jose.JSONWebKey{Key: []byte(strings.Repeat("k", 32)), KeyID: "a"}, nil, "private"},
		{"ShouldRefuseSigningKeyNamingAnotherAlgorithm", jose.JSONWebKey{Key: ec, KeyID: "a", Algorithm: "EdDSA"}, nil, "'alg'"},
		{"ShouldRefusePublishedSymmetricKey", jose.JSONWebKey{Key: ec, KeyID: "a"}, []jose.JSONWebKey{{Key: []byte(strings.Repeat("k", 32)), KeyID: "b"}}, "published key at index 0"},
		{"ShouldRefusePublishedKeyWithoutKey", jose.JSONWebKey{Key: ec, KeyID: "a"}, []jose.JSONWebKey{{Key: testEdKey(t), KeyID: "b"}, {KeyID: "c"}}, "published key at index 1"},
		{"ShouldRefuseSmallRSAPublishedKey", jose.JSONWebKey{Key: ec, KeyID: "a"}, []jose.JSONWebKey{{Key: small.Public(), KeyID: "b"}}, "federation: the published key at index 0 is not usable: the JSON Web Key is a 1024 bit RSA key"},
		{"ShouldRefuseSmallRSASigningKey", jose.JSONWebKey{Key: small, KeyID: "a"}, nil, "federation: the signing key could not be used: go-jose/go-jose: unsupported key type/format: go-jose/go-jose: invalid key size for algorithm"},
		{"ShouldRefuseEncryptionSigningKey", jose.JSONWebKey{Key: ec, KeyID: "a", Use: "enc"}, nil, "federation: the signing key could not be used: go-jose/go-jose: key use or algorithm does not permit the operation"},
		{"ShouldRefuseSigningKeyWhichDoesNotPermitSign", jose.JSONWebKey{Key: ec, KeyID: "a", KeyOps: []string{"verify"}}, nil, "federation: the signing key could not be used: go-jose/go-jose: key use or algorithm does not permit the operation"},
		{"ShouldRefuseAnotherKeyWithTheSameKid", jose.JSONWebKey{Key: ec, KeyID: "a"}, []jose.JSONWebKey{{Key: testEdKey(t), KeyID: "a"}}, "unique"},
		{"ShouldRefuseTwoPublishedKeysWithTheSameKid", jose.JSONWebKey{Key: ec, KeyID: "a"}, []jose.JSONWebKey{{Key: testEdKey(t), KeyID: "b"}, {Key: testEdKey(t), KeyID: "b"}}, "unique"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := NewStaticSigner(tc.signing, tc.published...)

			assert.Nil(t, signer)
			require.ErrorContains(t, err, tc.err)
			assert.Equal(t, 1, strings.Count(err.Error(), "federation: "))
		})
	}
}

func TestCauseOf(t *testing.T) {
	cause := errors.New("the cause")

	testCases := []struct {
		name     string
		have     error
		expected error
	}{
		{"ShouldReturnTheCauseOfAnErrorWithACode", ErrServerError.WithCause(cause), cause},
		{"ShouldReturnTheErrorWithACodeWithoutACause", ErrServerError, ErrServerError},
		{"ShouldReturnTheErrorWithoutACause", cause, cause},
		{"ShouldReturnNilForNil", nil, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := causeOf(tc.have)

			assert.Equal(t, tc.expected, actual)
			assert.Equal(t, tc.have == nil, actual == nil)
		})
	}
}

type testSigner struct {
	key *jose.JSONWebKey
	err error
}

func (s testSigner) SigningKey(_ context.Context) (key *jose.JSONWebKey, err error) {
	return s.key, s.err
}

func (s testSigner) PublicKeys(_ context.Context) (keys *jose.JSONWebKeySet, err error) {
	return nil, s.err
}

func testRSAKey(t *testing.T) (key *rsa.PrivateKey) {
	t.Helper()

	key, err := testRSAKeyOnce()
	require.NoError(t, err)

	return key
}

func testECKey(t *testing.T, curve elliptic.Curve) (key *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return key
}

func testMLDSAKey(t *testing.T, params mldsa.Parameters) (key *mldsa.PrivateKey) {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)

	return key
}

func testEdKey(t *testing.T) (key ed25519.PrivateKey) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	return key
}

func testDecodeSegment(t *testing.T, compact string, index int) (object map[string]any) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	raw, err := base64.RawURLEncoding.DecodeString(segments[index])
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(raw, &object))

	return object
}

func testErrorDescription(t *testing.T, err error) (description string) {
	t.Helper()

	var e *Error

	require.ErrorAs(t, err, &e)

	return e.Description
}
