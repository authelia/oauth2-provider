// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/elliptic"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestHistoricalKeys(t *testing.T) {
	const (
		entityID       = "https://trust-anchor.federation.example.com"
		now      int64 = 1666335600
	)

	entity, attacker := testNewEntity(t, entityID), testNewEntity(t, testAttacker)

	jwk := func(kid string, values map[string]any) map[string]any {
		key := testJWK(t, testECKey(t, elliptic.P256()).Public(), kid)

		key[claimExpiresAt] = now - 100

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
		claims := map[string]any{jwkSetKeys: []any{jwk("a", nil)}, claimIssuer: entityID, claimIssuedAt: now}

		for _, m := range mutate {
			m(claims)
		}

		return claims
	}

	keys := func(keys ...any) func(claims map[string]any) { return testSet(jwkSetKeys, append([]any{}, keys...)) }

	t.Run("ShouldRoundTripFigure43", func(t *testing.T) {
		require.False(t, json.Valid([]byte(testFigure43)))

		corrected := strings.Replace(testFigure43, `"reason": "compromised",`, `"reason": "compromised"`, 1)

		historical, err := VerifyHistoricalKeys(testSignToken(t, entity, TypeJWKSet, testFigureClaims(t, corrected)), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)
		require.Len(t, historical, 2)

		assert.Equal(t, HistoricalKey{Key: jose.JSONWebKey{KeyID: "2HnoFS3YnC9tjiCaivhWLVUJ3AxwGGz_98uRFaqMEEs"}, IssuedAt: 1661151600, ExpiresAt: 1677052800}, historical[0])
		assert.Equal(t, HistoricalKey{
			Key:      jose.JSONWebKey{KeyID: "8Kn" + "oFS3YnC9tjiCaivhWLVUJ3AxwGGz_98uRFaqMJJr"},
			IssuedAt: 1647932400, ExpiresAt: 1663830000,
			Revoked: &KeyRevocation{RevokedAt: 1661151600, Reason: ReasonCompromised},
		}, historical[1])

		compact, err := SignHistoricalKeys(t.Context(), testEntitySigner(t, entity), entityID, historical, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)

		historical[0].Key.Key, historical[1].Key.Key = testRSAKey(t).Public(), testECKey(t, elliptic.P256()).Public()

		compact, err = SignHistoricalKeys(t.Context(), testEntitySigner(t, entity), entityID, historical, nil)
		require.NoError(t, err)

		assert.Equal(t, map[string]any{headerAlgorithm: "ES256", headerType: TypeJWKSet, headerKeyID: entity.kid}, testDecodeSegment(t, compact, 0))

		payload := testDecodeSegment(t, compact, 1)

		assert.ElementsMatch(t, []string{jwkSetKeys, claimIssuer, claimIssuedAt}, slices.Collect(maps.Keys(payload)))
		assert.Equal(t, entityID, payload[claimIssuer])

		again, err := VerifyHistoricalKeys(compact, entityID, entity.public(), nil)
		require.NoError(t, err)
		require.Len(t, again, 2)

		for i := range historical {
			assert.Equal(t, encodeJSON(t, historical[i].Key), encodeJSON(t, again[i].Key))

			again[i].Key = historical[i].Key

			assert.Equal(t, historical[i], again[i])
		}
	})

	t.Run("ShouldPreserveEveryMember", func(t *testing.T) {
		historical := []HistoricalKey{
			{Key: jose.JSONWebKey{Key: testECKey(t, elliptic.P256()).Public(), KeyID: "a"}, IssuedAt: now - 300, NotBefore: now - 200, ExpiresAt: now - 100},
			{Key: jose.JSONWebKey{Key: testEdKey(t).Public(), KeyID: "b"}, ExpiresAt: now + 100, Revoked: &KeyRevocation{RevokedAt: now - 50, Reason: "retired-by-policy"}},
			{Key: jose.JSONWebKey{Key: testECKey(t, elliptic.P384()).Public(), KeyID: "c"}, ExpiresAt: now - 1, Revoked: &KeyRevocation{RevokedAt: now - 2}},
		}

		compact, err := SignHistoricalKeys(t.Context(), testEntitySigner(t, entity), entityID, historical, nil)
		require.NoError(t, err)

		published, ok := testDecodeSegment(t, compact, 1)[jwkSetKeys].([]any)
		require.True(t, ok)
		require.Len(t, published, 3)

		assert.InDelta(t, now-200, published[0].(map[string]any)[claimNotBefore], 0)
		assert.NotContains(t, published[0], claimRevoked)
		assert.NotContains(t, published[1], claimIssuedAt)
		assert.NotContains(t, published[1], claimNotBefore)
		assert.Equal(t, map[string]any{claimRevokedAt: float64(now - 50), claimReason: "retired-by-policy"}, published[1].(map[string]any)[claimRevoked])
		assert.Equal(t, map[string]any{claimRevokedAt: float64(now - 2)}, published[2].(map[string]any)[claimRevoked])

		parsed, err := VerifyHistoricalKeys(compact, entityID, entity.public(), nil)
		require.NoError(t, err)
		require.Len(t, parsed, 3)

		for i := range historical {
			assert.True(t, parsed[i].Key.IsPublic())
			assert.Equal(t, encodeJSON(t, historical[i].Key), encodeJSON(t, parsed[i].Key))
			assert.Equal(t, historical[i].IssuedAt, parsed[i].IssuedAt)
			assert.Equal(t, historical[i].NotBefore, parsed[i].NotBefore)
			assert.Equal(t, historical[i].ExpiresAt, parsed[i].ExpiresAt)
			assert.Equal(t, historical[i].Revoked, parsed[i].Revoked)

			if historical[i].Revoked != nil {
				assert.NotSame(t, historical[i].Revoked, parsed[i].Revoked)
			}
		}

		assert.NotEqual(t, ReasonUnspecified, parsed[1].Revoked.Reason)
		assert.NotEqual(t, ReasonSuperseded, parsed[1].Revoked.Reason)
	})

	testCases := []struct {
		name   string
		typ    string
		claims map[string]any
		kids   []string
		err    string
	}{
		{"ShouldAcceptTheKeys", TypeJWKSet, base(), []string{"a"}, ""},
		{"ShouldAcceptNoKeys", TypeJWKSet, base(keys()), []string{}, ""},
		{"ShouldIgnoreOtherClaimsAndMembers", TypeJWKSet, base(testSet("other", 1), keys(jwk("a", map[string]any{"other": 1, claimRevoked: map[string]any{claimRevokedAt: now, "other": 1}}))), []string{"a"}, ""},
		{"ShouldKeepAKeyWhichIsNotUnderstood", TypeJWKSet, base(keys(map[string]any{jwkKeyType: "FUTURE", jwkKeyID: "f", claimExpiresAt: now, claimRevoked: map[string]any{claimRevokedAt: now}}, jwk("a", nil))), []string{"f", "a"}, ""},
		{"ShouldKeepAKeyWhichDoesNotParse", TypeJWKSet, base(keys(jwk("a", map[string]any{"x": "AAAA"}))), []string{"a"}, ""},
		{"ShouldAcceptAnExpiryOfTheJWTWhichIsNotPast", TypeJWKSet, base(testSet(claimExpiresAt, now+1)), []string{"a"}, ""},

		{"ShouldRefuseTheTypeOfAnEntityStatement", TypeEntityStatement, base(), nil, "'typ'"},
		{"ShouldRefuseTheTypeOfATrustMarkStatusResponse", TypeTrustMarkStatusResponse, base(), nil, "'typ'"},
		{"ShouldRefuseWithoutAnIssuer", TypeJWKSet, base(testDelete(claimIssuer)), nil, "'iss' of the historical keys JWT is absent"},
		{"ShouldRefuseAnIssuerWhichIsAnotherEntity", TypeJWKSet, base(testSet(claimIssuer, testAttacker)), nil, "'iss'"},
		{"ShouldRefuseWithoutATimeIssued", TypeJWKSet, base(testDelete(claimIssuedAt)), nil, "'iat' of the historical keys JWT is absent"},
		{"ShouldRefuseATimeIssuedInTheFuture", TypeJWKSet, base(testSet(claimIssuedAt, now+11)), nil, "in the future"},
		{"ShouldRefuseATimeIssuedWhichIsNotANumber", TypeJWKSet, base(testSet(claimIssuedAt, "now")), nil, "'iat'"},
		{"ShouldRefuseATimeIssuedOfZero", TypeJWKSet, base(testSet(claimIssuedAt, 0)), nil, "'iat'"},
		{"ShouldRefuseAnExpiredJWT", TypeJWKSet, base(testSet(claimExpiresAt, now)), nil, "in the past"},
		{"ShouldRefuseWithoutKeys", TypeJWKSet, base(testDelete(jwkSetKeys)), nil, "'keys' of the historical keys JWT is absent"},
		{"ShouldRefuseKeysWhichAreNotAnArray", TypeJWKSet, base(testSet(jwkSetKeys, jwk("a", nil))), nil, "'keys'"},
		{"ShouldRefuseASubject", TypeJWKSet, base(testSet(claimSubject, entityID)), nil, "'sub'"},
		{"ShouldRefuseASignedJWKSet", TypeJWKSet, map[string]any{claimIssuer: entityID, claimSubject: entityID, claimIssuedAt: now, jwkSetKeys: []any{testJWK(t, attacker.key.Public(), "a")}}, nil, "'sub'"},
		{"ShouldRefuseAKeyWithoutAKid", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyID: nil}))), nil, "index 0"},
		{"ShouldRefuseAKeyWithAnEmptyKid", TypeJWKSet, base(keys(jwk("a", map[string]any{jwkKeyID: ""}))), nil, "index 0"},
		{"ShouldRefuseAKeyWhichIsNotUnderstoodWithoutAKid", TypeJWKSet, base(keys(jwk("a", nil), map[string]any{jwkKeyType: "FUTURE", claimExpiresAt: now})), nil, "index 1"},
		{"ShouldRefuseKeysWhichShareAKid", TypeJWKSet, base(keys(jwk("a", nil), jwk("b", nil), jwk("a", nil))), nil, "index 2"},
		{"ShouldRefuseAKidSharedWithAKeyWhichIsNotUnderstood", TypeJWKSet, base(keys(map[string]any{jwkKeyType: "FUTURE", jwkKeyID: "a", claimExpiresAt: now}, jwk("a", nil))), nil, "index 1"},
		{"ShouldRefuseAKeyWithoutAnExpiry", TypeJWKSet, base(keys(jwk("a", map[string]any{claimExpiresAt: nil}))), nil, "'exp'"},
		{"ShouldRefuseAKeyWhichIsNotUnderstoodWithoutAnExpiry", TypeJWKSet, base(keys(map[string]any{jwkKeyType: "FUTURE", jwkKeyID: "f"})), nil, "'exp'"},
		{"ShouldRefuseAKeyWithAnExpiryWhichIsNotANumber", TypeJWKSet, base(keys(jwk("a", map[string]any{claimExpiresAt: "1"}))), nil, "'exp'"},
		{"ShouldRefuseAKeyWithAnExpiryOfZero", TypeJWKSet, base(keys(jwk("a", map[string]any{claimExpiresAt: 0}))), nil, "'exp'"},
		{"ShouldRefuseAKeyWithATimeIssuedWhichIsNotANumber", TypeJWKSet, base(keys(jwk("a", map[string]any{claimIssuedAt: true}))), nil, "'iat'"},
		{"ShouldRefuseAKeyWithATimeBeforeWhichIsNotANumber", TypeJWKSet, base(keys(jwk("a", map[string]any{claimNotBefore: "1"}))), nil, "'nbf'"},
		{"ShouldRefuseARevocationWithoutATime", TypeJWKSet, base(keys(jwk("a", map[string]any{claimRevoked: map[string]any{claimReason: ReasonCompromised}}))), nil, "'revoked_at'"},
		{"ShouldRefuseARevocationWithATimeWhichIsNotANumber", TypeJWKSet, base(keys(jwk("a", map[string]any{claimRevoked: map[string]any{claimRevokedAt: "1"}}))), nil, "'revoked_at'"},
		{"ShouldRefuseARevocationWhichIsNotAnObject", TypeJWKSet, base(keys(jwk("a", map[string]any{claimRevoked: true}))), nil, "'revoked'"},
		{"ShouldRefuseARevocationWhichIsNull", TypeJWKSet, base(keys(jwk("a", map[string]any{claimRevoked: json.RawMessage("null")}))), nil, "'revoked'"},
		{"ShouldRefuseAReasonWhichIsNotAString", TypeJWKSet, base(keys(jwk("a", map[string]any{claimRevoked: map[string]any{claimRevokedAt: now, claimReason: 1}}))), nil, "'reason'"},
		{"ShouldRefuseAPrivateKey", TypeJWKSet, base(keys(jwk("a", map[string]any{"d": "AAAA"}))), nil, "index 0"},
		{"ShouldRefuseASymmetricKey", TypeJWKSet, base(keys(map[string]any{jwkKeyType: keyTypeOctets, jwkKeyID: "s", "k": "AAAA", claimExpiresAt: now})), nil, "index 0"},
		{"ShouldRefuseAKeyWhichIsNotAnObject", TypeJWKSet, base(keys(jwk("a", nil), "b")), nil, "index 1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			historical, err := VerifyHistoricalKeys(testSignToken(t, entity, tc.typ, tc.claims), entityID, entity.public(), testOptions(now))

			if tc.err != "" {
				assert.Nil(t, historical)
				testAssertRefused(t, err, ErrInvalidTrustChain, tc.err)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, historical)
			require.Len(t, historical, len(tc.kids))

			for i, kid := range tc.kids {
				assert.Equal(t, kid, historical[i].Key.KeyID)
			}
		})
	}

	t.Run("ShouldKeepTheRevocationOfAKeyWhichIsNotUnderstood", func(t *testing.T) {
		claims := base(keys(map[string]any{jwkKeyType: "FUTURE", jwkKeyID: "f", "d": "AAAA", claimExpiresAt: now + 5, claimRevoked: map[string]any{claimRevokedAt: now - 5, claimReason: ReasonCompromised}}))

		historical, err := VerifyHistoricalKeys(testSignToken(t, entity, TypeJWKSet, claims), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)

		assert.Equal(t, []HistoricalKey{{Key: jose.JSONWebKey{KeyID: "f"}, ExpiresAt: now + 5, Revoked: &KeyRevocation{RevokedAt: now - 5, Reason: ReasonCompromised}}}, historical)
		assert.False(t, historical[0].Key.Valid())
	})

	t.Run("ShouldRoundTimesAgainstTheKey", func(t *testing.T) {
		claims := base(keys(jwk("a", map[string]any{claimIssuedAt: 10.5, claimNotBefore: 20.5, claimExpiresAt: 30.5, claimRevoked: map[string]any{claimRevokedAt: 25.5}})))

		historical, err := VerifyHistoricalKeys(testSignToken(t, entity, TypeJWKSet, claims), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)
		require.Len(t, historical, 1)

		assert.Equal(t, int64(11), historical[0].IssuedAt)
		assert.Equal(t, int64(21), historical[0].NotBefore)
		assert.Equal(t, int64(30), historical[0].ExpiresAt)
		assert.Equal(t, int64(25), historical[0].Revoked.RevokedAt)
	})

	t.Run("ShouldRefuseKeysSignedWithAHistoricalKeyWhichOnlyTheyCarry", func(t *testing.T) {
		old := testNewEntity(t, entityID)

		old.kid = "old"

		compact := testSignToken(t, old, TypeJWKSet, base(keys(jwk("a", nil), func() map[string]any {
			key := testJWK(t, old.key.Public(), old.kid)

			key[claimExpiresAt] = now + 100

			return key
		}())))

		historical, err := VerifyHistoricalKeys(compact, entityID, entity.public(), testOptions(now))
		assert.Nil(t, historical)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signed with a key which is not known")
	})

	t.Run("ShouldRefuseTheKeysOfAnotherEntity", func(t *testing.T) {
		historical, err := VerifyHistoricalKeys(testSignToken(t, attacker, TypeJWKSet, base()), entityID, entity.public(), testOptions(now))
		assert.Nil(t, historical)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signed with a key which is not known")

		historical, err = VerifyHistoricalKeys(testSignToken(t, attacker, TypeJWKSet, base()), testAttacker, attacker.public(), testOptions(now))
		assert.Nil(t, historical)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'iss'")
	})

	t.Run("ShouldAcceptKeysOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		for _, length := range []int{262144, 262145} {
			compact, signer := testTokenOfLength(t, entity, TypeJWKSet, base(), length)

			historical, err := VerifyHistoricalKeys(compact, entityID, signer.public(), testOptions(now))

			if length == 262144 {
				require.NoError(t, err)
				assert.Len(t, historical, 1)
			} else {
				assert.Nil(t, historical)
				testAssertRefused(t, err, ErrInvalidTrustChain, "larger than is permitted")
			}
		}
	})

	t.Run("ShouldSignKeysOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		sign := func(kid, pad int) (string, error) {
			keys := []HistoricalKey{{Key: jose.JSONWebKey{Key: testECKey(t, elliptic.P256()).Public(), KeyID: "a" + strings.Repeat("a", pad)}, ExpiresAt: now}}

			return SignHistoricalKeys(t.Context(), testEntitySigner(t, testEntityWithKid(entity, kid)), entityID, keys, nil)
		}

		compact, kid, pad := testPadToLength(t, 262144, sign)

		historical, err := VerifyHistoricalKeys(compact, entityID, testEntityWithKid(entity, kid).public(), nil)
		require.NoError(t, err)
		assert.Len(t, historical, 1)

		compact, err = sign(kid, pad+1)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "larger than is permitted")
	})

	t.Run("ShouldKeepEveryKeyWhateverItsTimes", func(t *testing.T) {
		for _, members := range []map[string]any{
			{claimExpiresAt: now - 1},
			{claimExpiresAt: now},
			{claimExpiresAt: now + 100, claimNotBefore: now + 1},
			{claimRevoked: map[string]any{claimRevokedAt: now - 1, claimReason: ReasonCompromised}},
			{claimRevoked: map[string]any{claimRevokedAt: now - 1, claimReason: "other"}},
			{claimExpiresAt: now + 100, claimRevoked: map[string]any{claimRevokedAt: now + 1000}},
		} {
			historical, err := VerifyHistoricalKeys(testSignToken(t, entity, TypeJWKSet, base(keys(jwk("a", members)))), entityID, entity.public(), testOptions(now))
			require.NoError(t, err, members)
			require.Len(t, historical, 1, members)

			assert.True(t, historical[0].Key.Valid(), members)
		}
	})

	t.Run("ShouldReturnAnRSAKeyOfFewerThan2048BitsWithoutKeyMaterial", func(t *testing.T) {
		small := testJWK(t, testSmallRSAKey(t).Public(), "small")

		small[claimExpiresAt] = now

		historical, err := VerifyHistoricalKeys(testSignToken(t, entity, TypeJWKSet, base(keys(small))), entityID, entity.public(), testOptions(now))
		require.NoError(t, err)

		assert.Equal(t, []HistoricalKey{{Key: jose.JSONWebKey{KeyID: "small"}, ExpiresAt: now}}, historical)

		compact, err := SignHistoricalKeys(t.Context(), testEntitySigner(t, entity), entityID, []HistoricalKey{{Key: jose.JSONWebKey{Key: testSmallRSAKey(t).Public(), KeyID: "small"}, ExpiresAt: now}}, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
	})

	t.Run("ShouldRefuseToParseWithoutADecisionAboutTrust", func(t *testing.T) {
		compact := testSignToken(t, entity, TypeJWKSet, base())

		for _, set := range []*jose.JSONWebKeySet{nil, {}} {
			historical, err := VerifyHistoricalKeys(compact, entityID, set, testOptions(now))
			testAssertCode(t, err, ErrServerError)
			assert.Nil(t, historical)
		}

		historical, err := VerifyHistoricalKeys(compact, "", entity.public(), testOptions(now))
		testAssertCode(t, err, ErrServerError)
		assert.Nil(t, historical)
	})

	t.Run("ShouldRefuseToSign", func(t *testing.T) {
		signer := testEntitySigner(t, entity)
		public := func(kid string) jose.JSONWebKey {
			return jose.JSONWebKey{Key: testECKey(t, elliptic.P256()).Public(), KeyID: kid}
		}

		testCases := []struct {
			name   string
			issuer string
			keys   []HistoricalKey
		}{
			{"ShouldRefuseAnIssuer", "example.com", []HistoricalKey{{Key: public("a"), ExpiresAt: now}}},
			{"ShouldRefuseAPrivateKey", entityID, []HistoricalKey{{Key: jose.JSONWebKey{Key: testECKey(t, elliptic.P256()), KeyID: "p"}, ExpiresAt: now}}},
			{"ShouldRefuseASymmetricKey", entityID, []HistoricalKey{{Key: jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "s"}, ExpiresAt: now}}},
			{"ShouldRefuseAKeyWithoutAKey", entityID, []HistoricalKey{{Key: jose.JSONWebKey{KeyID: "n"}, ExpiresAt: now}}},
			{"ShouldRefuseAKeyWithoutAKid", entityID, []HistoricalKey{{Key: public(""), ExpiresAt: now}}},
			{"ShouldRefuseAKeyWithoutAnExpiry", entityID, []HistoricalKey{{Key: public("a")}}},
			{"ShouldRefuseARevocationWithoutATime", entityID, []HistoricalKey{{Key: public("a"), ExpiresAt: now, Revoked: &KeyRevocation{Reason: ReasonSuperseded}}}},
			{"ShouldRefuseKeysWhichShareAKid", entityID, []HistoricalKey{{Key: public("a"), ExpiresAt: now}, {Key: public("a"), ExpiresAt: now}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignHistoricalKeys(t.Context(), signer, tc.issuer, tc.keys, nil)

				assert.Empty(t, compact)
				testAssertCode(t, err, ErrServerError)
			})
		}

		compact, err := SignHistoricalKeys(t.Context(), nil, entityID, nil, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
	})

	t.Run("ShouldSignNoKeys", func(t *testing.T) {
		compact, err := SignHistoricalKeys(t.Context(), testEntitySigner(t, entity), entityID, nil, nil)
		require.NoError(t, err)

		assert.Equal(t, []any{}, testDecodeSegment(t, compact, 1)[jwkSetKeys])

		historical, err := VerifyHistoricalKeys(compact, entityID, entity.public(), nil)
		require.NoError(t, err)
		assert.Empty(t, historical)
	})
}

// testFigure43 is Figure 43 of OpenID Federation 1.0 as it is printed, which is not JSON. The text is split where the
// spell checker of the commit hook would rewrite it.
const testFigure43 = `{
    "iss": "https://trust-anchor.federation.example.com",
    "iat": 1666335600,
    "keys":
        [
            {
                "kty": "RSA",
                "n": "5s4qi ...",
                "e": "AQAB",
                "kid": "2HnoFS3YnC9tjiCaivhWLVUJ3AxwGGz_98uRFaqMEEs",
                "iat": 1661151600,
                "exp": 1677052800
            },
            {
                "kty": "RSA",
                "n": "ng5jr ...",
                "e": "AQAB",
                "kid": "8Kn` + `oFS3YnC9tjiCaivhWLVUJ3AxwGGz_98uRFaqMJJr",
                "iat": 1647932400,
                "exp": 1663830000,
                "revoked": {
                  "revoked_at": 1661151600,
                  "reason": "compromised",
                }
            }
        ]
}`
