// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDecodeJWKS(t *testing.T) {
	marshal := func(v any) string {
		data, err := json.Marshal(v)
		require.NoError(t, err)

		return string(data)
	}

	with := func(jwk map[string]any, values map[string]any) string {
		for name, value := range values {
			if value == nil {
				delete(jwk, name)
			} else {
				jwk[name] = value
			}
		}

		return marshal(jwk)
	}

	ec := func(kid string) map[string]any { return testJWK(t, testECKey(t, elliptic.P256()).Public(), kid) }

	var (
		a, b      = marshal(ec("a")), marshal(ec("b"))
		rsaKey    = marshal(testJWK(t, testRSAKey(t).Public(), "r"))
		edKey     = marshal(testJWK(t, testEdKey(t).Public(), "e"))
		privEC    = marshal(testJWK(t, testECKey(t, elliptic.P256()), "p"))
		privRSA   = marshal(testJWK(t, testRSAKey(t), "p"))
		privEd    = marshal(testJWK(t, testEdKey(t), "p"))
		symmetric = `{"kty":"oct","kid":"s","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
		unknown   = `{"kty":"FUTURE","kid":"u","d":"AAAA"}`
		secp256k1 = with(ec("k"), map[string]any{"crv": "secp256k1"})
		x25519    = `{"kty":"OKP","kid":"x","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}`
	)

	testCases := []struct {
		name string
		raw  string
		kids []string
		err  string
	}{
		{"ShouldDecodeOneKey", `{"keys":[` + a + `]}`, []string{"a"}, ""},
		{"ShouldDecodeEveryKnownKeyType", `{"keys":[` + a + `,` + rsaKey + `,` + edKey + `]}`, []string{"a", "r", "e"}, ""},
		{"ShouldIgnoreOtherMembersOfTheSet", `{"keys":[` + a + `],"other":1}`, []string{"a"}, ""},
		{"ShouldIgnoreOtherMembersOfAKey", `{"keys":[` + with(ec("a"), map[string]any{"other": []any{1}}) + `]}`, []string{"a"}, ""},
		{"ShouldSkipAnUnknownKeyType", `{"keys":[` + unknown + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAnUnsupportedCurve", `{"keys":[` + secp256k1 + `,` + x25519 + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWithoutAKeyType", `{"keys":[` + with(ec("b"), map[string]any{"kty": nil}) + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWithAKeyTypeWhichIsNotAString", `{"keys":[` + with(ec("b"), map[string]any{"kty": 1}) + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWhichIsNotOnItsCurve", `{"keys":[` + a + `,` + with(ec("b"), map[string]any{"x": "AAAA"}) + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWithoutACoordinate", `{"keys":[` + with(ec("b"), map[string]any{"y": nil}) + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWithACoordinateWhichIsNotAString", `{"keys":[` + with(ec("b"), map[string]any{"y": 1}) + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAnRSAKeyWithoutAModulus", `{"keys":[{"kty":"RSA","kid":"r","e":"AQAB"},` + a + `]}`, []string{"a"}, ""},
		{"ShouldSkipAKeyWithACertificateChainWhichIsNotValid", `{"keys":[` + with(ec("b"), map[string]any{"x5c": []string{"AAAA"}}) + `,` + a + `]}`, []string{"a"}, ""},
		{"ShouldMatchMemberNamesExactly", `{"keys":[` + with(ec("a"), map[string]any{"KID": "b", "Kid": "c", "D": "AAAA", "Use": "enc"}) + `]}`, []string{"a"}, ""},

		{"ShouldRefuseNull", `null`, nil, "JSON object"},
		{"ShouldRefuseAnArray", `[` + a + `]`, nil, "JSON object"},
		{"ShouldRefuseASetWithoutKeys", `{}`, nil, "'keys'"},
		{"ShouldRefuseKeysInAnotherCaseOfTheName", `{"Keys":[` + a + `]}`, nil, "'keys'"},
		{"ShouldRefuseKeysNull", `{"keys":null}`, nil, "'keys'"},
		{"ShouldRefuseKeysWhichIsNotAnArray", `{"keys":` + a + `}`, nil, "'keys'"},
		{"ShouldRefuseAnEmptySet", `{"keys":[]}`, nil, "no key"},
		{"ShouldRefuseASetOfUnknownKeyTypesOnly", `{"keys":[` + unknown + `]}`, nil, "no key"},
		{"ShouldRefuseAKeyWhichIsNotAnObject", `{"keys":[` + a + `,"a"]}`, nil, "index 1"},
		{"ShouldRefuseAKeyNull", `{"keys":[null]}`, nil, "index 0"},
		{"ShouldRefuseAKeyWithoutAKid", `{"keys":[` + with(ec("a"), map[string]any{"kid": nil}) + `]}`, nil, "'kid'"},
		{"ShouldRefuseAKeyWithAnEmptyKid", `{"keys":[` + with(ec("a"), map[string]any{"kid": ""}) + `]}`, nil, "'kid'"},
		{"ShouldRefuseAKeyWithAKidWhichIsNotAString", `{"keys":[` + with(ec("a"), map[string]any{"kid": 1}) + `]}`, nil, "'kid'"},
		{"ShouldRefuseAKeyWithAKidInAnotherCaseOfTheName", `{"keys":[` + with(ec("a"), map[string]any{"kid": nil, "KID": "a"}) + `]}`, nil, "'kid'"},
		{"ShouldRefuseAnUnknownKeyTypeWithoutAKid", `{"keys":[{"kty":"FUTURE"},` + a + `]}`, nil, "'kid'"},
		{"ShouldRefuseTwoKeysSharingAKid", `{"keys":[` + a + `,` + marshal(ec("a")) + `]}`, nil, "unique"},
		{"ShouldRefuseTheSameKeyTwice", `{"keys":[` + a + `,` + a + `]}`, nil, "unique"},
		{"ShouldRefuseAKidSharedWithASkippedKey", `{"keys":[{"kty":"FUTURE","kid":"a"},` + a + `]}`, nil, "unique"},
		{"ShouldRefuseASetOfKeysWithoutAKeyTypeOnly", `{"keys":[` + with(ec("a"), map[string]any{"kty": nil}) + `]}`, nil, "no key"},
		{"ShouldRefuseASetOfKeysWhichDoNotParseOnly", `{"keys":[` + with(ec("a"), map[string]any{"x": "AAAA"}) + `,{"kty":"RSA","kid":"r","e":"AQAB"}]}`, nil, "no key"},
		{"ShouldRefuseAKidSharedWithAKeyWhichDoesNotParse", `{"keys":[` + with(ec("a"), map[string]any{"x": "AAAA"}) + `,` + a + `]}`, nil, "unique"},
		{"ShouldRefuseAPrivateMemberOnAKeyWithoutAKeyType", `{"keys":[` + a + `,` + with(ec("b"), map[string]any{"kty": nil, "d": "AAAA"}) + `]}`, nil, "private"},
		{"ShouldRefuseASymmetricMemberOnAKeyWithoutAKeyType", `{"keys":[` + a + `,{"kid":"s","k":"AAAA"}]}`, nil, "private"},
		{"ShouldRefuseAPrivateMemberOnAKeyWhichDoesNotParse", `{"keys":[` + a + `,` + with(ec("b"), map[string]any{"x": "AAAA", "d": "AAAA"}) + `]}`, nil, "private"},
		{"ShouldRefuseAnECPrivateKey", `{"keys":[` + b + `,` + privEC + `]}`, nil, "private"},
		{"ShouldRefuseAnRSAPrivateKey", `{"keys":[` + privRSA + `]}`, nil, "private"},
		{"ShouldRefuseAnEdPrivateKey", `{"keys":[` + privEd + `]}`, nil, "private"},
		{"ShouldRefuseAPrivateKeyOfAnUnsupportedCurve", `{"keys":[` + a + `,` + with(ec("k"), map[string]any{"crv": "secp256k1", "d": "AAAA"}) + `]}`, nil, "private"},
		{"ShouldRefuseAPublicKeyWithAPrivateMember", `{"keys":[` + with(ec("a"), map[string]any{"p": "AAAA"}) + `]}`, nil, "private"},
		{"ShouldRefuseASymmetricKey", `{"keys":[` + a + `,` + symmetric + `]}`, nil, "symmetric"},
		{"ShouldRefuseAKeyWhichIsNestedTooDeep", `{"keys":[` + with(ec("a"), map[string]any{"other": json.RawMessage(strings.Repeat("[", 64) + strings.Repeat("]", 64))}) + `]}`, nil, "JSON object"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			keys, _, err := decodeJWKS(json.RawMessage(tc.raw), nil)

			if tc.err != "" {
				assert.Nil(t, keys)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.err)

				var e *Error

				assert.NotErrorAs(t, err, &e)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, keys)
			require.Len(t, keys.Keys, len(tc.kids))

			for i, kid := range tc.kids {
				assert.Equal(t, kid, keys.Keys[i].KeyID)
				assert.True(t, keys.Keys[i].IsPublic())
				assert.True(t, keys.Keys[i].Valid())
			}
		})
	}

	t.Run("ShouldNotReadAMemberInAnotherCaseOfTheName", func(t *testing.T) {
		keys, _, err := decodeJWKS(json.RawMessage(`{"keys":[`+with(ec("a"), map[string]any{"USE": "enc", "Alg": "ES512"})+`]}`), nil)
		require.NoError(t, err)

		assert.Empty(t, keys.Keys[0].Use)
		assert.Empty(t, keys.Keys[0].Algorithm)
	})
}

func TestParseJWKS(t *testing.T) {
	const now int64 = 1618410883

	jwk := func(kid string, values map[string]any) map[string]any {
		key := testJWK(t, testECKey(t, elliptic.P256()).Public(), kid)

		maps.Copy(key, values)

		return key
	}

	testCases := []struct {
		name    string
		keys    any
		kids    []string
		expires int64
		err     *Error
	}{
		{"ShouldReturnKeysWhichDoNotExpire", []any{jwk("a", nil), jwk("", nil)}, []string{"a", ""}, 0, nil},
		{"ShouldReturnEarliestExpiry", []any{jwk("a", map[string]any{"exp": now + 20}), jwk("b", map[string]any{"exp": now + 10})}, []string{"a", "b"}, now + 10, nil},
		{"ShouldLeaveOutKeyWhichIsExpired", []any{jwk("a", nil), jwk("b", map[string]any{"exp": now})}, []string{"a"}, 0, nil},
		{"ShouldReturnKeysWithAUse", []any{jwk("a", map[string]any{"use": "sig"}), jwk("b", map[string]any{"use": "enc"})}, []string{"a", "b"}, 0, nil},
		{"ShouldRefuseEncryptionKeyBesideKeyWithoutAUse", []any{jwk("a", nil), jwk("b", map[string]any{"use": "enc"})}, nil, 0, ErrInvalidMetadata},
		{"ShouldRefusePrivateKey", []any{testJWK(t, testECKey(t, elliptic.P256()), "a")}, nil, 0, ErrInvalidMetadata},
		{"ShouldRefuseSetWithoutAKey", []any{}, nil, 0, ErrInvalidMetadata},
		{"ShouldRefuseKeysWhichAreNotAnArray", "a", nil, 0, ErrInvalidMetadata},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"keys": tc.keys})
			require.NoError(t, err)

			jwks, expires, err := ParseJWKS(raw, testOptions(now))

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, jwks)
				assert.True(t, expires.IsZero())

				return
			}

			require.NoError(t, err)
			require.Len(t, jwks.Keys, len(tc.kids))

			for i, kid := range tc.kids {
				assert.Equal(t, kid, jwks.Keys[i].KeyID)
			}

			if tc.expires == 0 {
				assert.True(t, expires.IsZero())
			} else {
				assert.Equal(t, tc.expires, expires.Unix())
			}
		})
	}
}

func TestSignedJWKS(t *testing.T) {
	const (
		entityID       = "https://example.org/op"
		now      int64 = 1618410883
	)

	entity, attacker := testNewEntity(t, entityID), testNewEntity(t, testAttacker)

	jwk := func(kid string, values map[string]any) map[string]any {
		key := testJWK(t, testECKey(t, elliptic.P256()).Public(), kid)

		for name, value := range values {
			if value == nil {
				delete(key, name)
			} else {
				key[name] = value
			}
		}

		return key
	}

	base := func(mutate ...func(claims map[string]any)) map[string]any {
		claims := map[string]any{
			jwkSetKeys:     []any{jwk("a", nil)},
			claimIssuer:    entityID,
			claimSubject:   entityID,
			claimIssuedAt:  now - 10,
			claimExpiresAt: now + 100,
		}

		for _, m := range mutate {
			m(claims)
		}

		return claims
	}

	keys := func(keys ...any) func(claims map[string]any) { return testSet(jwkSetKeys, append([]any{}, keys...)) }

	t.Run("ShouldRoundTripFigure8", func(t *testing.T) {
		figure := testFigureClaims(t, testFigure8)

		jwks, expires, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, figure), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)

		assert.True(t, expires.IsZero())
		require.Len(t, jwks.Keys, 2)

		assert.Equal(t, "SUdtUndEWVY2cUFDeDV5NVlBWDhvOXJodVl2am1mNGNtR0pmd", jwks.Keys[0].KeyID)
		assert.Equal(t, "MFYycG1raTI4SkZvVDBIMF9CNGw3VEZYUmxQLVN2T21nSWlkd3", jwks.Keys[1].KeyID)

		modulus, ok := jwks.Keys[0].Key.(*rsa.PublicKey)
		require.True(t, ok)
		assert.Equal(t, 2048, modulus.N.BitLen())
		assert.Equal(t, 65537, modulus.E)

		point, ok := jwks.Keys[1].Key.(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.Equal(t, elliptic.P256(), point.Curve)

		compact, err := SignJWKS(t.Context(), testEntitySigner(t, entity), entityID, jwks, time.Hour, nil)
		require.NoError(t, err)

		assert.Equal(t, map[string]any{headerAlgorithm: "ES256", headerType: TypeJWKSet, headerKeyID: entity.kid}, testDecodeSegment(t, compact, 0))

		payload := testDecodeSegment(t, compact, 1)

		assert.ElementsMatch(t, []string{jwkSetKeys, claimIssuer, claimSubject, claimIssuedAt, claimExpiresAt}, slices.Collect(maps.Keys(payload)))
		assert.Equal(t, entityID, payload[claimIssuer])
		assert.Equal(t, entityID, payload[claimSubject])
		assert.InDelta(t, 3600, payload[claimExpiresAt].(float64)-payload[claimIssuedAt].(float64), 0)
		assert.JSONEq(t, encodeJSON(t, figure[jwkSetKeys]), encodeJSON(t, payload[jwkSetKeys]))

		again, expires, err := VerifySignedJWKS(compact, entityID, entity.public(), nil)
		require.NoError(t, err)

		assert.Equal(t, int64(payload[claimExpiresAt].(float64)), expires.Unix())
		assert.JSONEq(t, encodeJSON(t, jwks), encodeJSON(t, again))
	})

	testCases := []struct {
		name   string
		typ    string
		claims map[string]any
		kids   []string
		err    string
	}{
		{"ShouldAcceptTheSet", TypeJWKSet, base(), []string{"a"}, ""},
		{"ShouldAcceptASetWithoutTimes", TypeJWKSet, base(testDelete(claimIssuedAt), testDelete(claimExpiresAt)), []string{"a"}, ""},
		{"ShouldIgnoreOtherClaims", TypeJWKSet, base(testSet("other", []any{1}), testSet(claimAudience, "https://rp.example.org")), []string{"a"}, ""},
		{"ShouldAcceptAKeyWithoutAKid", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyID: nil}))), []string{""}, ""},
		{"ShouldAcceptKeysWhichShareAKid", TypeJWKSet, base(keys(jwk("a", nil), jwk("a", nil))), []string{"a", "a"}, ""},
		{"ShouldSkipAKeyWhichIsNotUnderstood", TypeJWKSet, base(keys(map[string]any{jwkKeyType: "FUTURE", jwkKeyID: "f"}, jwk("a", nil), map[string]any{jwkKeyType: keyTypeOKP, "crv": "X25519", "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"})), []string{"a"}, ""},
		{"ShouldAcceptSigningAndEncryptionKeysWhichAllHaveAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", map[string]any{jwkUse: "enc"}))), []string{"a", "b"}, ""},
		{"ShouldAcceptSigningKeysOfWhichOneHasNoUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", nil))), []string{"a", "b"}, ""},
		{"ShouldAcceptAnEncryptionKeyBesideAKeyWithAUseWhichIsNotKnown", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "other"}), jwk("b", map[string]any{jwkUse: "enc"}))), []string{"a", "b"}, ""},
		{"ShouldAcceptOneEncryptionKeyByOperationsWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyOperations: []string{"deriveKey"}}))), []string{"a"}, ""},
		{"ShouldAcceptOneEncryptionKeyByAlgorithmWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkAlgorithm: "ECDH-ES"}))), []string{"a"}, ""},
		{"ShouldAcceptTwoEncryptionKeysByOperationsWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyOperations: []string{"deriveKey"}}), jwk("b", map[string]any{jwkKeyOperations: []string{"deriveBits"}}))), []string{"a", "b"}, ""},
		{"ShouldAcceptTwoEncryptionKeysByAlgorithmWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkAlgorithm: "ECDH-ES"}), jwk("b", map[string]any{jwkAlgorithm: "ECDH-ES"}))), []string{"a", "b"}, ""},
		{"ShouldSkipAnRSAKeyOfFewerThan2048Bits", TypeJWKSet, base(keys(testJWK(t, testSmallRSAKey(t).Public(), "small"), jwk("a", nil))), []string{"a"}, ""},
		{"ShouldReturnTheLiveKeyOfAHistoricalKeysJWTWithASubject", TypeJWKSet, base(keys(jwk("old", map[string]any{claimExpiresAt: now - 1}), jwk("gone", map[string]any{claimExpiresAt: now + 100, claimRevoked: map[string]any{claimRevokedAt: now - 5, claimReason: ReasonCompromised}}), jwk("a", map[string]any{claimExpiresAt: now + 100}))), []string{"a"}, ""},
		{"ShouldAcceptAnExpiryNow", TypeJWKSet, base(testSet(claimExpiresAt, now+1)), []string{"a"}, ""},
		{"ShouldAcceptATimeIssuedNow", TypeJWKSet, base(testSet(claimIssuedAt, now)), []string{"a"}, ""},

		{"ShouldRefuseTheTypeOfAnEntityStatement", TypeEntityStatement, base(), nil, "'typ'"},
		{"ShouldRefuseTheTypeOfAResolveResponse", TypeResolveResponse, base(), nil, "'typ'"},
		{"ShouldRefuseTheTypeInAnotherCase", "JWK-SET+JWT", base(), nil, "'typ'"},
		{"ShouldRefuseTheMediaType", MediaTypeJWKSet, base(), nil, "'typ'"},
		{"ShouldRefuseASetWithoutKeys", TypeJWKSet, base(testDelete(jwkSetKeys)), nil, "'keys' of the signed JWK Set is absent"},
		{"ShouldRefuseASetWithoutAnIssuer", TypeJWKSet, base(testDelete(claimIssuer)), nil, "'iss' of the signed JWK Set is absent"},
		{"ShouldRefuseASetWithoutASubject", TypeJWKSet, base(testDelete(claimSubject)), nil, "'sub' of the signed JWK Set is absent"},
		{"ShouldRefuseAnIssuerWhichIsAnotherEntity", TypeJWKSet, base(testSet(claimIssuer, testAttacker)), nil, "'iss'"},
		{"ShouldRefuseASubjectWhichIsAnotherEntity", TypeJWKSet, base(testSet(claimSubject, testAttacker)), nil, "'sub'"},
		{"ShouldRefuseASubjectWhichDiffersByATrailingSlash", TypeJWKSet, base(testSet(claimSubject, entityID+"/")), nil, "'sub'"},
		{"ShouldRefuseAnIssuerWhichIsNotAString", TypeJWKSet, base(testSet(claimIssuer, []string{entityID})), nil, "'iss'"},
		{"ShouldRefuseKeysWhichAreNotAnArray", TypeJWKSet, base(testSet(jwkSetKeys, jwk("a", nil))), nil, "'keys'"},
		{"ShouldRefuseAnEmptySet", TypeJWKSet, base(keys()), nil, "'keys'"},
		{"ShouldRefuseASetOfKeysWhichAreNotUnderstoodOnly", TypeJWKSet, base(keys(map[string]any{jwkKeyType: "FUTURE"})), nil, "'keys'"},
		{"ShouldRefuseAPrivateKey", TypeJWKSet, base(keys(jwk("a", nil), testJWK(t, testECKey(t, elliptic.P256()), "p"))), nil, "'keys'"},
		{"ShouldRefuseASymmetricKey", TypeJWKSet, base(keys(jwk("a", nil), map[string]any{jwkKeyType: keyTypeOctets, "k": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})), nil, "'keys'"},
		{"ShouldRefuseSigningAndEncryptionKeysOfWhichOneHasNoUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", map[string]any{jwkUse: "enc"}), jwk("c", nil))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyByOperationsBesideASigningKey", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", map[string]any{jwkKeyOperations: []string{"deriveKey"}}))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyByAlgorithmBesideASigningKeyByAlgorithm", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkAlgorithm: "ES256"}), jwk("b", map[string]any{jwkAlgorithm: "ECDH-ES+A128KW"}))), nil, "'use'"},
		{"ShouldRefuseAKeyOfBothOperationsWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyOperations: []string{"verify", "encrypt"}}))), nil, "'use'"},
		{"ShouldRefuseAKeyWhichIsNotUnderstoodWithoutAUseBesideBoth", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", map[string]any{jwkUse: "enc"}), map[string]any{jwkKeyType: "FUTURE"})), nil, "'use'"},
		{"ShouldRefuseAUseWhichIsNotAStringBesideBoth", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "sig"}), jwk("b", map[string]any{jwkUse: "enc"}), jwk("c", map[string]any{jwkUse: 1}))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "enc"}), jwk("b", nil))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutAUseWhichSignsByAlgorithm", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "enc"}), jwk("b", map[string]any{jwkAlgorithm: "ES256"}))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutAUseWhichSignsByOperations", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "enc"}), jwk("b", map[string]any{jwkKeyOperations: []string{"verify"}}))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithAUseWhichIsEmpty", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "enc"}), jwk("b", map[string]any{jwkUse: ""}))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyByAlgorithmBesideAKeyWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkAlgorithm: "RSA-OAEP"}), jwk("b", nil))), nil, "'use'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWhichIsNotUnderstoodWithoutAUse", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkUse: "enc"}), map[string]any{jwkKeyType: "FUTURE"})), nil, "'use'"},
		{"ShouldRefuseAReplayedHistoricalKeysJWTWithASubject", TypeJWKSet, map[string]any{claimIssuer: entityID, claimSubject: entityID, claimIssuedAt: now, jwkSetKeys: []any{jwk("old", map[string]any{claimExpiresAt: now - 1}), jwk("gone", map[string]any{claimExpiresAt: now + 100, claimRevoked: map[string]any{claimRevokedAt: now - 5, claimReason: ReasonCompromised}})}}, nil, "'keys'"},
		{"ShouldRefuseASetOfSmallRSAKeysOnly", TypeJWKSet, base(keys(testJWK(t, testSmallRSAKey(t).Public(), "small"))), nil, "'keys'"},
		{"ShouldRefuseAPrivateKeyWhichIsLeftOut", TypeJWKSet, base(keys(jwk("a", nil), testKeyWith(t, testECKey(t, elliptic.P256()), "p", map[string]any{claimRevoked: map[string]any{claimRevokedAt: 1}}))), nil, "'keys'"},
		{"ShouldRefuseATimeIssuedOfZero", TypeJWKSet, base(testSet(claimIssuedAt, 0)), nil, "'iat'"},
		{"ShouldRefuseAnExpiredSet", TypeJWKSet, base(testSet(claimExpiresAt, now)), nil, "'exp' of the signed JWK Set is in the past"},
		{"ShouldRefuseAnExpiryWhichIsNotANumber", TypeJWKSet, base(testSet(claimExpiresAt, "soon")), nil, "'exp'"},
		{"ShouldRefuseASetIssuedInTheFuture", TypeJWKSet, base(testSet(claimIssuedAt, now+11)), nil, "'iat' of the signed JWK Set is in the future"},
		{"ShouldRefuseASetWhichIsNotYetValid", TypeJWKSet, base(testSet(claimNotBefore, now+11)), nil, "'nbf' of the signed JWK Set is in the future"},
		{"ShouldRefuseAHistoricalKeysJWT", TypeJWKSet, map[string]any{claimIssuer: entityID, claimIssuedAt: now, jwkSetKeys: []any{jwk("a", map[string]any{claimExpiresAt: now - 1})}}, nil, "'sub' of the signed JWK Set is absent"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwks, expires, err := VerifySignedJWKS(testSignToken(t, entity, tc.typ, tc.claims), entityID, entity.public(), testOptions(now))

			if tc.err != "" {
				assert.Nil(t, jwks)
				assert.True(t, expires.IsZero())
				testAssertRefused(t, err, ErrInvalidMetadata, tc.err)

				return
			}

			require.NoError(t, err)
			require.Len(t, jwks.Keys, len(tc.kids))

			for i, kid := range tc.kids {
				assert.Equal(t, kid, jwks.Keys[i].KeyID)
				assert.True(t, jwks.Keys[i].IsPublic())
			}
		})
	}

	t.Run("ShouldUseTheClockSkew", func(t *testing.T) {
		opts := &Options{ClockSkew: time.Minute, Clock: testClockFunc(func() time.Time { return time.Unix(now, 0) })}

		_, expires, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, base(testSet(claimIssuedAt, now+60), testSet(claimExpiresAt, now-59))), entityID, entity.public(), opts)
		require.NoError(t, err)
		assert.Equal(t, now-59, expires.Unix())

		_, _, err = VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, base(testSet(claimExpiresAt, now-60))), entityID, entity.public(), opts)
		testAssertRefused(t, err, ErrInvalidMetadata, "in the past")

		_, _, err = VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, base(testSet(claimIssuedAt, now+61))), entityID, entity.public(), opts)
		testAssertRefused(t, err, ErrInvalidMetadata, "in the future")
	})

	t.Run("ShouldTakeTheTimeOnce", func(t *testing.T) {
		calls := 0

		opts := &Options{Clock: testClockFunc(func() time.Time {
			calls++

			return time.Unix(now, 0)
		})}

		_, _, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, base(keys(jwk("a", map[string]any{claimExpiresAt: now + 1, claimNotBefore: now}), jwk("b", map[string]any{claimExpiresAt: now + 1})))), entityID, entity.public(), opts)
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
	})

	t.Run("ShouldRefuseASetSignedWithAKeyWhichOnlyTheSetCarries", func(t *testing.T) {
		carried := testNewEntity(t, entityID)

		carried.kid = "carried"

		compact := testSignToken(t, carried, TypeJWKSet, base(keys(testJWK(t, carried.key.Public(), carried.kid))))

		_, _, err := VerifySignedJWKS(compact, entityID, entity.public(), testOptions(now))
		testAssertRefused(t, err, ErrInvalidMetadata, "signed with a key which is not known")

		_, _, err = VerifySignedJWKS(compact, entityID, carried.public(), testOptions(now))
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseASetSignedWithACarriedKeyWhichHasTheKidOfAFederationEntityKey", func(t *testing.T) {
		carried := testNewEntity(t, entityID)

		compact := testSignToken(t, carried, TypeJWKSet, base(keys(testJWK(t, carried.key.Public(), carried.kid))))

		_, _, err := VerifySignedJWKS(compact, entityID, entity.public(), testOptions(now))
		testAssertRefused(t, err, ErrInvalidMetadata, "signature is not valid")
	})

	t.Run("ShouldRefuseFederationEntityKeysWhichShareTheKid", func(t *testing.T) {
		shared := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{entity.public().Keys[0], {Key: attacker.key.Public(), KeyID: entity.kid}}}

		for _, signing := range []*testEntity{entity, {id: entityID, kid: entity.kid, key: attacker.key}} {
			_, _, err := VerifySignedJWKS(testSignToken(t, signing, TypeJWKSet, base()), entityID, shared, testOptions(now))
			testAssertRefused(t, err, ErrInvalidMetadata, "signed with a key which is not known")
		}
	})

	t.Run("ShouldRefuseTheKeysOfAnotherEntity", func(t *testing.T) {
		compact := testSignToken(t, attacker, TypeJWKSet, base())

		_, _, err := VerifySignedJWKS(compact, entityID, entity.public(), testOptions(now))
		testAssertRefused(t, err, ErrInvalidMetadata, "signed with a key which is not known")

		_, _, err = VerifySignedJWKS(testSignToken(t, attacker, TypeJWKSet, base()), testAttacker, attacker.public(), testOptions(now))
		testAssertRefused(t, err, ErrInvalidMetadata, "'iss'")
	})

	t.Run("ShouldRefuseBeforeTheContentIsRead", func(t *testing.T) {
		_, _, err := VerifySignedJWKS(testSignToken(t, attacker, TypeJWKSet, base(testDelete(jwkSetKeys))), entityID, entity.public(), testOptions(now))
		testAssertRefused(t, err, ErrInvalidMetadata, "signed with a key which is not known")
	})

	t.Run("ShouldRefuseAHeaderWhichIsNotPermitted", func(t *testing.T) {
		payload := encodeJSON(t, base())
		kid := encodeJSON(t, entity.kid)

		testCases := []struct {
			name   string
			header string
			err    string
		}{
			{"ShouldRefuseAHeaderWithoutAType", `{"alg":"ES256","kid":` + kid + `}`, "'typ'"},
			{"ShouldRefuseAHeaderWithoutAKid", `{"alg":"ES256","typ":"jwk-set+jwt"}`, "'kid'"},
			{"ShouldRefuseAHeaderWithAnEmptyKid", `{"alg":"ES256","typ":"jwk-set+jwt","kid":""}`, "'kid'"},
			{"ShouldRefuseTheAlgorithmNone", `{"alg":"none","typ":"jwk-set+jwt","kid":` + kid + `}`, "'alg'"},
			{"ShouldRefuseAHeaderWithAKey", `{"alg":"ES256","typ":"jwk-set+jwt","kid":` + kid + `,"jwk":` + testPublicJWK(t, entity.key) + `}`, "'jwk'"},
			{"ShouldRefuseAHeaderWithADuplicateMember", `{"alg":"ES256","typ":"entity-statement+jwt","typ":"jwk-set+jwt","kid":` + kid + `}`, "member"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := VerifySignedJWKS(testCompact(t, entity.key, tc.header, payload), entityID, entity.public(), testOptions(now))
				testAssertRefused(t, err, ErrInvalidMetadata, "")
				assert.Contains(t, err.Error(), tc.err)
			})
		}

		_, _, err := VerifySignedJWKS(testCompact(t, entity.key, `{"alg":"ES256","typ":"jwk-set+jwt","kid":`+kid+`}`, payload), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseDuplicateMembers", func(t *testing.T) {
		header := `{"alg":"ES256","typ":"jwk-set+jwt","kid":` + encodeJSON(t, entity.kid) + `}`
		key := encodeJSON(t, jwk("a", nil))

		for _, payload := range []string{
			`{"iss":"` + testAttacker + `","iss":"` + entityID + `","sub":"` + entityID + `","keys":[` + key + `]}`,
			`{"iss":"` + entityID + `","sub":"` + entityID + `","keys":[],"keys":[` + key + `]}`,
			`{"iss":"` + entityID + `","sub":"` + entityID + `","keys":[` + strings.Replace(key, `{`, `{"kty":"oct",`, 1) + `]}`,
		} {
			_, _, err := VerifySignedJWKS(testCompact(t, entity.key, header, payload), entityID, entity.public(), testOptions(now))
			testAssertRefused(t, err, ErrInvalidMetadata, "duplicate member")
		}
	})

	t.Run("ShouldRefuseToVerifyWithoutADecisionAboutTrust", func(t *testing.T) {
		compact := testSignToken(t, entity, TypeJWKSet, base())

		for _, set := range []*jose.JSONWebKeySet{nil, {}} {
			jwks, _, err := VerifySignedJWKS(compact, entityID, set, testOptions(now))
			testAssertCode(t, err, ErrServerError)
			assert.Nil(t, jwks)
		}

		for _, id := range []string{"", "example.org", "http://example.org/op"} {
			jwks, _, err := VerifySignedJWKS(compact, id, entity.public(), testOptions(now))
			testAssertCode(t, err, ErrServerError)
			assert.Nil(t, jwks)
		}
	})

	t.Run("ShouldRefuseToSign", func(t *testing.T) {
		signer := testEntitySigner(t, entity)
		public := func(kid, use string) jose.JSONWebKey {
			return jose.JSONWebKey{Key: testECKey(t, elliptic.P256()).Public(), KeyID: kid, Use: use}
		}

		one := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "")}}

		testCases := []struct {
			name     string
			issuer   string
			keys     *jose.JSONWebKeySet
			lifespan time.Duration
		}{
			{"ShouldRefuseNoSet", entityID, nil, time.Hour},
			{"ShouldRefuseAnEmptySet", entityID, &jose.JSONWebKeySet{}, time.Hour},
			{"ShouldRefuseAPrivateKey", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", ""), {Key: testECKey(t, elliptic.P256()), KeyID: "p"}}}, time.Hour},
			{"ShouldRefuseASymmetricKey", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "s"}}}, time.Hour},
			{"ShouldRefuseAKeyWithoutAKey", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "n"}}}, time.Hour},
			{"ShouldRefuseBothUsesAndNoUse", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "sig"), public("b", "enc"), public("c", "")}}, time.Hour},
			{"ShouldRefuseAnIssuer", "example.org", &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "")}}, time.Hour},
			{"ShouldRefuseANegativeLifespan", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "")}}, -time.Hour},
			{"ShouldRefuseAShortLifespan", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "")}}, time.Nanosecond},
			{"ShouldRefuseALifespanJustBelowASecond", entityID, one, time.Second - time.Nanosecond},
			{"ShouldRefuseAnRSAKeyOfFewerThan2048Bits", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", ""), {Key: testSmallRSAKey(t).Public(), KeyID: "small"}}}, time.Hour},
			{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutAUse", entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "enc"), public("b", "")}}, time.Hour},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignJWKS(t.Context(), signer, tc.issuer, tc.keys, tc.lifespan, nil)

				assert.Empty(t, compact)
				testAssertCode(t, err, ErrServerError)
			})
		}

		compact, err := SignJWKS(t.Context(), nil, entityID, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("a", "")}}, time.Hour, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
	})

	t.Run("ShouldSignWithoutAnExpiryAndNotChangeTheKeys", func(t *testing.T) {
		set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: testECKey(t, elliptic.P256()).Public(), KeyID: "a", Use: "sig"}}}
		before := encodeJSON(t, set)

		compact, err := SignJWKS(t.Context(), testEntitySigner(t, entity), entityID, set, 0, nil)
		require.NoError(t, err)

		assert.Equal(t, before, encodeJSON(t, set))
		assert.NotContains(t, testDecodeSegment(t, compact, 1), claimExpiresAt)

		jwks, expires, err := VerifySignedJWKS(compact, entityID, entity.public(), nil)
		require.NoError(t, err)

		assert.True(t, expires.IsZero())
		assert.Equal(t, before, encodeJSON(t, jwks))
		assert.NotSame(t, set.Keys[0].Key, jwks.Keys[0].Key)
	})
}

func TestSignedJWKSKeyTimes(t *testing.T) {
	const (
		entityID       = "https://example.org/op"
		now      int64 = 1618410883
	)

	entity := testNewEntity(t, entityID)

	jwk := func(kid string, members map[string]any) map[string]any {
		return testKeyWith(t, testECKey(t, elliptic.P256()).Public(), kid, members)
	}

	base := func() map[string]any {
		return map[string]any{claimIssuer: entityID, claimSubject: entityID, claimIssuedAt: now - 10, claimExpiresAt: now + 100, jwkSetKeys: []any{jwk("a", nil)}}
	}

	keys := func(keys ...any) func(claims map[string]any) map[string]any {
		return func(claims map[string]any) map[string]any {
			claims[jwkSetKeys] = keys

			return claims
		}
	}

	for _, tc := range testKeyValidityCases(now) {
		t.Run(tc.name, func(t *testing.T) {
			jwks, _, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, keys(jwk("a", nil), jwk("b", tc.members))(base())), entityID, entity.public(), testOptions(now))
			require.NoError(t, err)

			if tc.kept {
				require.Len(t, jwks.Keys, 2)
				assert.Equal(t, "b", jwks.Keys[1].KeyID)
			} else {
				require.Len(t, jwks.Keys, 1)
			}

			assert.Equal(t, "a", jwks.Keys[0].KeyID)

			jwks, _, err = VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, keys(jwk("b", tc.members))(base())), entityID, entity.public(), testOptions(now))

			if tc.kept {
				require.NoError(t, err)
				assert.Len(t, jwks.Keys, 1)
			} else {
				assert.Nil(t, jwks)
				testAssertRefused(t, err, ErrInvalidMetadata, "'keys'")
			}
		})
	}

	t.Run("ShouldExpireWithTheKeysWhichAreReturned", func(t *testing.T) {
		gone := map[string]any{claimExpiresAt: now + 5, claimRevoked: map[string]any{claimRevokedAt: now - 1}}

		testCases := []struct {
			name     string
			set      any
			keys     []any
			expected int64
		}{
			{"ShouldExpireWithTheSetWhenNoKeyExpires", now + 100, []any{jwk("a", nil)}, now + 100},
			{"ShouldExpireWithTheSetWhenTheKeysExpireLater", now + 100, []any{jwk("a", map[string]any{claimExpiresAt: now + 101})}, now + 100},
			{"ShouldExpireWithAKeyWhichExpiresBeforeTheSet", now + 100, []any{jwk("a", nil), jwk("b", map[string]any{claimExpiresAt: now + 50})}, now + 50},
			{"ShouldExpireWithTheEarliestKey", now + 100, []any{jwk("a", map[string]any{claimExpiresAt: now + 60}), jwk("b", map[string]any{claimExpiresAt: now + 50}), jwk("c", map[string]any{claimExpiresAt: now + 70})}, now + 50},
			{"ShouldExpireWithAKeyWhenTheSetDoesNotExpire", nil, []any{jwk("a", nil), jwk("b", map[string]any{claimExpiresAt: now + 50})}, now + 50},
			{"ShouldRoundAKeyExpiryWithAFractionDown", now + 100, []any{jwk("a", map[string]any{claimExpiresAt: float64(now) + 50.5})}, now + 50},
			{"ShouldNotCountAKeyWhichIsLeftOut", now + 100, []any{jwk("a", nil), jwk("b", gone)}, now + 100},
			{"ShouldNotCountAKeyWhichDoesNotParse", now + 100, []any{jwk("a", nil), jwk("b", map[string]any{"x": "AAAA", claimExpiresAt: now + 5})}, now + 100},
			{"ShouldNotCountAKeyWhichIsNotUnderstood", now + 100, []any{jwk("a", nil), map[string]any{jwkKeyType: "FUTURE", claimExpiresAt: now + 5}}, now + 100},
			{"ShouldNotExpireWhenNeitherTheSetNorAKeyExpires", nil, []any{jwk("a", nil)}, 0},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				claims := keys(tc.keys...)(base())

				if tc.set == nil {
					delete(claims, claimExpiresAt)
				} else {
					claims[claimExpiresAt] = tc.set
				}

				_, expires, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, claims), entityID, entity.public(), testOptions(now))
				require.NoError(t, err)

				if tc.expected == 0 {
					assert.True(t, expires.IsZero())
				} else {
					assert.Equal(t, tc.expected, expires.Unix())
				}
			})
		}
	})

	t.Run("ShouldUseTheClockSkewForTheTimesOfAKey", func(t *testing.T) {
		opts := &Options{ClockSkew: time.Minute, Clock: testClockFunc(func() time.Time { return time.Unix(now, 0) })}

		for _, tc := range []struct {
			members map[string]any
			kept    bool
		}{
			{map[string]any{claimExpiresAt: now - 59}, true},
			{map[string]any{claimExpiresAt: now - 60}, false},
			{map[string]any{claimNotBefore: now + 60}, true},
			{map[string]any{claimNotBefore: now + 61}, false},
		} {
			jwks, _, err := VerifySignedJWKS(testSignToken(t, entity, TypeJWKSet, keys(jwk("a", nil), jwk("b", tc.members))(base())), entityID, entity.public(), opts)
			require.NoError(t, err)

			assert.Equal(t, tc.kept, len(jwks.Keys) == 2, tc.members)
		}
	})
}

func TestSignedJWKSSize(t *testing.T) {
	const (
		entityID       = "https://example.org/op"
		now      int64 = 1618410883
	)

	entity := testNewEntity(t, entityID)

	base := func() map[string]any {
		return map[string]any{claimIssuer: entityID, claimSubject: entityID, claimIssuedAt: now - 10, claimExpiresAt: now + 100, jwkSetKeys: []any{testJWK(t, testECKey(t, elliptic.P256()).Public(), "a")}}
	}

	t.Run("ShouldAcceptASetOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		for _, length := range []int{262144, 262145} {
			compact, signer := testTokenOfLength(t, entity, TypeJWKSet, base(), length)

			jwks, _, err := VerifySignedJWKS(compact, entityID, signer.public(), testOptions(now))

			if length == 262144 {
				require.NoError(t, err)
				assert.Len(t, jwks.Keys, 1)
			} else {
				assert.Nil(t, jwks)
				testAssertRefused(t, err, ErrInvalidMetadata, "larger than is permitted")
			}
		}
	})

	t.Run("ShouldSignASetOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		key := testECKey(t, elliptic.P256()).Public()

		sign := func(kid, pad int) (string, error) {
			set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "a" + strings.Repeat("a", pad)}}}

			return SignJWKS(t.Context(), testEntitySigner(t, testEntityWithKid(entity, kid)), entityID, set, 0, nil)
		}

		compact, kid, pad := testPadToLength(t, 262144, sign)

		jwks, _, err := VerifySignedJWKS(compact, entityID, testEntityWithKid(entity, kid).public(), nil)
		require.NoError(t, err)
		assert.Len(t, jwks.Keys, 1)

		compact, err = sign(kid, pad+1)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "larger than is permitted")
	})

	t.Run("ShouldSignALifespanInWholeSeconds", func(t *testing.T) {
		set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: testECKey(t, elliptic.P256()).Public(), KeyID: "a"}}}

		testCases := []struct {
			name     string
			lifespan time.Duration
			seconds  float64
		}{
			{"ShouldSignOneSecond", time.Second, 1},
			{"ShouldSignJustBelowTwoSeconds", 2*time.Second - time.Nanosecond, 1},
			{"ShouldSignNinetySeconds", 90 * time.Second, 90},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignJWKS(t.Context(), testEntitySigner(t, entity), entityID, set, tc.lifespan, nil)
				require.NoError(t, err)

				payload := testDecodeSegment(t, compact, 1)

				assert.InDelta(t, tc.seconds, payload[claimExpiresAt].(float64)-payload[claimIssuedAt].(float64), 0)
			})
		}
	})
}

func testEntitySigner(t *testing.T, entity *testEntity) (signer Signer) {
	t.Helper()

	signer, err := NewStaticSigner(jose.JSONWebKey{Key: entity.key, KeyID: entity.kid})
	require.NoError(t, err)

	return signer
}

func testSignToken(t *testing.T, entity *testEntity, typ string, claims any) (compact string) {
	t.Helper()

	compact, err := Sign(t.Context(), testEntitySigner(t, entity), typ, claims, nil)
	require.NoError(t, err)

	return compact
}

func testFigureClaims(t *testing.T, figure string) (claims map[string]any) {
	t.Helper()

	decoder := json.NewDecoder(strings.NewReader(figure))

	decoder.UseNumber()

	require.NoError(t, decoder.Decode(&claims))

	return claims
}

func testAssertRefused(t *testing.T, err error, code *Error, description string) {
	t.Helper()

	testAssertCode(t, err, code)

	assert.Contains(t, testErrorDescription(t, err), description)
}

func testEntityWithKid(entity *testEntity, length int) (named *testEntity) {
	return &testEntity{id: entity.id, kid: strings.Repeat("k", length), key: entity.key}
}

func testPadToLength(t *testing.T, length int, sign func(kid, pad int) (compact string, err error)) (compact string, kid, pad int) {
	t.Helper()

	for kid = 1; kid <= 8; kid++ {
		empty, err := sign(kid, 0)
		require.NoError(t, err)

		guess := (length - len(empty)) * 3 / 4

		for pad = max(guess-4, 0); pad <= guess+4; pad++ {
			if compact, err = sign(kid, pad); err == nil && len(compact) == length {
				return compact, kid, pad
			}
		}
	}

	require.FailNow(t, "no JWT of the length could be signed")

	return "", 0, 0
}

func testTokenOfLength(t *testing.T, entity *testEntity, typ string, claims map[string]any, length int) (compact string, signer *testEntity) {
	t.Helper()

	compact, kid, _ := testPadToLength(t, length, func(kid, pad int) (string, error) {
		padded := maps.Clone(claims)

		padded["pad"] = strings.Repeat("a", pad)

		return Sign(t.Context(), testEntitySigner(t, testEntityWithKid(entity, kid)), typ, padded, nil)
	})

	return compact, testEntityWithKid(entity, kid)
}

type testKeyValidity struct {
	name    string
	members map[string]any
	kept    bool
}

func testKeyValidityCases(now int64) (cases []testKeyValidity) {
	revoked := func(members map[string]any) map[string]any { return map[string]any{claimRevoked: members} }

	return []testKeyValidity{
		{"ShouldKeepAKeyWithoutTimes", nil, true},
		{"ShouldKeepAKeyWhichExpiresLater", map[string]any{claimExpiresAt: now + 1}, true},
		{"ShouldKeepAKeyWhichIsValidFromNow", map[string]any{claimNotBefore: now}, true},
		{"ShouldKeepAKeyWhichWasValidBefore", map[string]any{claimNotBefore: now - 1, claimIssuedAt: now - 1, claimExpiresAt: now + 1}, true},
		{"ShouldKeepAKeyWhateverItsTimeIssued", map[string]any{claimIssuedAt: now + 100}, true},
		{"ShouldLeaveOutAKeyWhichExpiresNow", map[string]any{claimExpiresAt: now}, false},
		{"ShouldLeaveOutAKeyWhichExpired", map[string]any{claimExpiresAt: now - 1}, false},
		{"ShouldLeaveOutAKeyWithAnExpiryWhichIsNotANumber", map[string]any{claimExpiresAt: "9999999999"}, false},
		{"ShouldLeaveOutAKeyWithAnExpiryWhichIsNull", map[string]any{claimExpiresAt: json.RawMessage("null")}, false},
		{"ShouldLeaveOutAKeyWhichIsNotYetValid", map[string]any{claimNotBefore: now + 11}, false},
		{"ShouldLeaveOutAKeyWithATimeBeforeWhichIsNotANumber", map[string]any{claimNotBefore: true}, false},
		{"ShouldLeaveOutAKeyWhichIsRevokedAsCompromised", revoked(map[string]any{claimRevokedAt: now - 1, claimReason: ReasonCompromised}), false},
		{"ShouldLeaveOutAKeyWhichIsRevokedAsSuperseded", revoked(map[string]any{claimRevokedAt: now - 1, claimReason: ReasonSuperseded}), false},
		{"ShouldLeaveOutAKeyWhichIsRevokedForAReasonWhichIsNotKnown", revoked(map[string]any{claimRevokedAt: now - 1, claimReason: "other"}), false},
		{"ShouldLeaveOutAKeyWhichIsRevokedWithoutAReason", revoked(map[string]any{claimRevokedAt: now - 1}), false},
		{"ShouldLeaveOutAKeyWhichIsRevokedInTheFuture", revoked(map[string]any{claimRevokedAt: now + 1000}), false},
		{"ShouldLeaveOutAKeyWithARevocationWithoutATime", revoked(map[string]any{}), false},
		{"ShouldLeaveOutAKeyWithARevocationWhichIsNotAnObject", map[string]any{claimRevoked: false}, false},
		{"ShouldLeaveOutAKeyWithARevocationWhichIsNull", map[string]any{claimRevoked: json.RawMessage("null")}, false},
	}
}

func testKeyWith(t *testing.T, key any, kid string, members map[string]any) (jwk map[string]any) {
	t.Helper()

	jwk = testJWK(t, key, kid)

	for name, value := range members {
		if value == nil {
			delete(jwk, name)
		} else {
			jwk[name] = value
		}
	}

	return jwk
}

var testSmallRSAKeyOnce = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
})

func testSmallRSAKey(t *testing.T) (key *rsa.PrivateKey) {
	t.Helper()

	key, err := testSmallRSAKeyOnce()
	require.NoError(t, err)

	return key
}

// testFigure8 is Figure 8 of OpenID Federation 1.0, with the line breaks within its strings removed. The text is split
// where the spell checker of the commit hook would rewrite it.
const testFigure8 = `{
  "keys": [
    {
      "kty": "RSA",
      "kid": "SUdtUndEWVY2cUFDeDV5NVlBWDhvOXJodVl2am1mNGNtR0pmd",
      "n": "y_Zc8rByfeRIC9fFZrDZ2MGH2ZnxLrc0ZNNwkNet5rwCPYeRF3Sv5nihZA9NHkDTEX97dN8hG6ACfeSo6JB2P7heJtmzM8oOBZbmQ90nEA_JCHszkejHaOtDDfxPH6bQLrMlItF4JSUKua301uLB7C8nzTxmtF3eAhGCKn8LotEseccxsmzApKRNWhfKDLpKPe9i9PZQhhJaurwDkMwbWTAeZbqCScU1o09piuK1JDf2PaDFevioHncZcQO74Obe4nN3oNPNAxrMClkZ9s9GMEd5vMqOD4huXlRpHwm9V3oJ3LRutOTxqQLVyPucu7eHA7her4FO` + `FAiUk-5Si` + `eXL9Q",
      "e": "AQAB"
    },
    {
      "kty": "EC",
      "kid": "MFYycG1raTI4SkZvVDBIMF9CNGw3VEZYUmxQLVN2T21nSWlkd3",
      "crv": "P-256",
      "x": "qAOdPQROkHfZY1daGofOmSNQWpYK8c9G2m2Rbkpbd4c",
      "y": "G_7fF-T8n2vONKM15Mzj4KR_shvHBxKGjMosF6FdoPY"
    }
  ],
  "iss": "https://example.org/op",
  "sub": "https://example.org/op",
  "iat": 1618410883
}`
