// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestParseJWS(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	const (
		header  = `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1"}`
		payload = `{"iss":"https://rp.example","n":12345678901234567890}`
	)

	t.Run("ShouldParse", func(t *testing.T) {
		parsed, err := parseJWS(testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","trust_chain":["a"]}`, payload), TypeEntityStatement, nil)
		require.NoError(t, err)

		assert.Equal(t, "k1", parsed.kid)
		assert.Equal(t, jose.ES256, parsed.alg)
		assert.Equal(t, payload, string(parsed.payload))
		assert.JSONEq(t, `["a"]`, string(parsed.header["trust_chain"]))
		assert.JSONEq(t, `"k1"`, string(parsed.header["kid"]))
	})

	general, err := json.Marshal(map[string]any{
		"payload": base64.RawURLEncoding.EncodeToString([]byte(payload)),
		"signatures": []map[string]string{
			{"protected": base64.RawURLEncoding.EncodeToString([]byte(header)), "signature": "AAAA"},
			{"protected": base64.RawURLEncoding.EncodeToString([]byte(header)), "signature": "AAAA"},
		},
	})
	require.NoError(t, err)

	flattened, err := json.Marshal(map[string]any{
		"payload":   base64.RawURLEncoding.EncodeToString([]byte(payload)),
		"protected": base64.RawURLEncoding.EncodeToString([]byte(header)),
		"signature": "AAAA",
	})
	require.NoError(t, err)

	valid := testCompact(t, key, header, payload)

	testCases := []struct {
		name    string
		compact string
		opts    *Options
		err     string
	}{
		{"ShouldRefuseWrongTyp", testCompact(t, key, `{"alg":"ES256","typ":"trust-mark+jwt","kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseMissingTyp", testCompact(t, key, `{"alg":"ES256","kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseTypWithMediaTypePrefix", testCompact(t, key, `{"alg":"ES256","typ":"application/entity-statement+jwt","kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseTypInAnotherCase", testCompact(t, key, `{"alg":"ES256","typ":"Entity-Statement+JWT","kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseTypWhichIsNotAString", testCompact(t, key, `{"alg":"ES256","typ":["entity-statement+jwt"],"kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseTypNull", testCompact(t, key, `{"alg":"ES256","typ":null,"kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseTypInAnotherCaseOfTheName", testCompact(t, key, `{"alg":"ES256","TYP":"entity-statement+jwt","kid":"k1"}`, payload), nil, "'typ'"},
		{"ShouldRefuseAlgNone", testEncode(`{"alg":"none","typ":"entity-statement+jwt","kid":"k1"}`) + "." + testEncode(payload) + ".", nil, "'alg'"},
		{"ShouldRefuseAlgNoneInAnotherCase", testEncode(`{"alg":"NoNe","typ":"entity-statement+jwt","kid":"k1"}`) + "." + testEncode(payload) + ".", nil, "'alg'"},
		{"ShouldRefuseAlgHS256", testCompact(t, key, `{"alg":"HS256","typ":"entity-statement+jwt","kid":"k1"}`, payload), nil, "'alg'"},
		{"ShouldRefuseAlgHS256WhenTheOptionsNameIt", testCompact(t, key, `{"alg":"HS256","typ":"entity-statement+jwt","kid":"k1"}`, payload), &Options{Algorithms: []jose.SignatureAlgorithm{jose.HS256, jose.ES256}}, "'alg'"},
		{"ShouldRefuseAlgNoneWhenTheOptionsNameIt", testEncode(`{"alg":"none","typ":"entity-statement+jwt","kid":"k1"}`) + "." + testEncode(payload) + ".", &Options{Algorithms: []jose.SignatureAlgorithm{"none"}}, "'alg'"},
		{"ShouldRefuseAlgOutsideTheOptions", valid, &Options{Algorithms: []jose.SignatureAlgorithm{jose.RS256}}, "'alg'"},
		{"ShouldRefuseAlgOutsideTheDefaults", testCompact(t, key, `{"alg":"RS512","typ":"entity-statement+jwt","kid":"k1"}`, payload), nil, "'alg'"},
		{"ShouldRefuseMissingAlg", testCompact(t, key, `{"typ":"entity-statement+jwt","kid":"k1"}`, payload), nil, "'alg'"},
		{"ShouldRefuseAlgWhichIsNotAString", testCompact(t, key, `{"alg":["ES256"],"typ":"entity-statement+jwt","kid":"k1"}`, payload), nil, "'alg'"},
		{"ShouldRefuseEmptyKid", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":""}`, payload), nil, "'kid'"},
		{"ShouldRefuseMissingKid", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt"}`, payload), nil, "'kid'"},
		{"ShouldRefuseKidWhichIsNotAString", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":1}`, payload), nil, "'kid'"},
		{"ShouldRefuseKidNull", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":null}`, payload), nil, "'kid'"},
		{"ShouldRefuseFlattenedJSONSerialization", string(flattened), nil, "Compact Serialization"},
		{"ShouldRefuseTwoSignatures", string(general), nil, "Compact Serialization"},
		{"ShouldRefuseHeaderJWK", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","jwk":`+testPublicJWK(t, key)+`}`, payload), nil, "'jwk'"},
		{"ShouldRefuseHeaderCrit", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","crit":["exp"],"exp":1}`, payload), nil, "'crit'"},
		{"ShouldRefuseHeaderCritB64", testEncode(`{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","crit":["b64"],"b64":false}`) + "." + payload + ".AAAA", nil, "Compact Serialization"},
		{"ShouldRefuseHeaderCritB64True", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","crit":["b64"],"b64":true}`, payload), nil, "'crit'"},
		{"ShouldRefuseHeaderB64", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","b64":true}`, payload), nil, "'b64'"},
		{"ShouldRefuseHeaderWithDuplicateMember", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1","kid":"k2"}`, payload), nil, "header"},
		{"ShouldRefuseHeaderWithDuplicateTyp", testCompact(t, key, `{"alg":"ES256","typ":"trust-mark+jwt","typ":"entity-statement+jwt","kid":"k1"}`, payload), nil, "header"},
		{"ShouldRefuseHeaderWhichIsNotAnObject", testCompact(t, key, `["ES256"]`, payload), nil, "header"},
		{"ShouldRefuseHeaderNull", testCompact(t, key, `null`, payload), nil, "header"},
		{"ShouldRefuseEmptyHeader", "." + testEncode(payload) + ".AAAA", nil, "header"},
		{"ShouldRefuseHeaderWhichIsNotBase64URL", "!!!." + testEncode(payload) + ".AAAA", nil, "header"},
		{"ShouldRefusePayloadWithDuplicateMember", testCompact(t, key, header, `{"iss":"https://a.example","iss":"https://b.example"}`), nil, "payload"},
		{"ShouldRefusePayloadWithNestedDuplicateMember", testCompact(t, key, header, `{"metadata":{"openid_relying_party":[{"a":1,"a":2}]}}`), nil, "payload"},
		{"ShouldRefusePayloadArray", testCompact(t, key, header, `["a"]`), nil, "payload"},
		{"ShouldRefusePayloadString", testCompact(t, key, header, `"a"`), nil, "payload"},
		{"ShouldRefusePayloadNull", testCompact(t, key, header, `null`), nil, "payload"},
		{"ShouldRefusePayloadWithALoneSurrogate", testCompact(t, key, header, `{"iss":"https://rp.example/\ud800"}`), nil, "payload"},
		{"ShouldRefuseHeaderWithALoneSurrogate", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k\udc00"}`, payload), nil, "header"},
		{"ShouldRefuseTypWithALoneSurrogate", testCompact(t, key, `{"alg":"ES256","typ":"entity-statement+jwt\ud800","kid":"k1"}`, payload), nil, "header"},
		{"ShouldRefuseEmptyPayload", testCompact(t, key, header, ``), nil, "payload"},
		{"ShouldRefusePayloadWithTrailingData", testCompact(t, key, header, `{"a":1}{"b":2}`), nil, "payload"},
		{"ShouldRefusePayloadWhichIsNotJSON", testCompact(t, key, header, `{"a":`), nil, "payload"},
		{"ShouldRefusePayloadWhichIsNotUTF8", testCompact(t, key, header, "{\"a\":\"\xff\"}"), nil, "payload"},
		{"ShouldRefusePayloadNestedTooDeep", testCompact(t, key, header, `{"a":`+strings.Repeat("[", 100000)+strings.Repeat("]", 100000)+`}`), nil, "payload"},
		{"ShouldRefusePayloadWhichIsNotBase64URL", testEncode(header) + ".!!!.AAAA", nil, "Compact Serialization"},
		{"ShouldRefuseEmpty", "", nil, "Compact Serialization"},
		{"ShouldRefuseTwoSegments", valid[:strings.LastIndex(valid, ".")], nil, "Compact Serialization"},
		{"ShouldRefuseFourSegments", valid + ".AAAA", nil, "Compact Serialization"},
		{"ShouldRefuseFiveSegments", valid + ".AAAA.AAAA", nil, "Compact Serialization"},
		{"ShouldRefuseLeadingWhitespace", " " + valid, nil, "header"},
		{"ShouldRefuseTrailingNewline", valid + "\n", nil, "Compact Serialization"},
		{"ShouldRefusePaddedSegment", testEncode(header) + "=." + testEncode(payload) + ".AAAA", nil, "header"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseJWS(tc.compact, TypeEntityStatement, tc.opts)

			assert.Nil(t, parsed)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidRequest)
			assert.Contains(t, testErrorDescription(t, err), tc.err)
		})
	}

	t.Run("ShouldRefuseAnEmptyExpectedTyp", func(t *testing.T) {
		parsed, err := parseJWS(testCompact(t, key, `{"alg":"ES256","typ":"","kid":"k1"}`, payload), "", nil)

		assert.Nil(t, parsed)
		assert.ErrorIs(t, err, ErrInvalidRequest)
	})
}

func TestVerify(t *testing.T) {
	const payload = `{"iss":"https://rp.example"}`

	signing, other := testECKey(t, elliptic.P256()), testECKey(t, elliptic.P256())

	compact := testCompact(t, signing, `{"alg":"ES256","typ":"entity-statement+jwt","kid":"k1"}`, payload)

	oversized := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), 16384, 1), E: 65537}
	require.Equal(t, 16385, oversized.N.BitLen())

	rs256, err := Sign(t.Context(), testSigner{key: &jose.JSONWebKey{Key: testRSAKey(t), KeyID: "k1"}}, TypeEntityStatement, map[string]any{}, nil)
	require.NoError(t, err)

	testCases := []struct {
		name    string
		compact string
		keys    *jose.JSONWebKeySet
		err     string
	}{
		{"ShouldVerifyWithTheKeyNamedByKid", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k0"}, {Key: signing.Public(), KeyID: "k1"}}}, ""},
		{"ShouldVerifyWithASignatureKey", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1", Use: "sig", Algorithm: "ES256"}}}, ""},
		{"ShouldVerifyRS256", rs256, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: testRSAKey(t).Public(), KeyID: "k1"}}}, ""},
		{"ShouldFailWhenKidIsAbsentFromTheSet", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k2"}}}, "no key"},
		{"ShouldFailWhenTheSigningKeyHasNoKid", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public()}}}, "no key"},
		{"ShouldFailWhenKidNamesAnotherKey", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k1"}}}, "signature"},
		{"ShouldNotTryOtherKeysInTheSet", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k1"}, {Key: signing.Public(), KeyID: "k2"}}}, "signature"},
		{"ShouldFailWhenTwoKeysShareTheKid", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k1"}, {Key: signing.Public(), KeyID: "k1"}}}, "more than one key"},
		{"ShouldFailForAnOversizedRSAKey", rs256, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: oversized, KeyID: "k1"}}}, "16385 bit RSA key"},
		{"ShouldFailForAnEncryptionKey", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1", Use: "enc"}}}, "signature"},
		{"ShouldFailForAKeyOfAnotherAlgorithm", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1", Algorithm: "ES384"}}}, "signature"},
		{"ShouldFailForAKeyOfAnotherType", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: testRSAKey(t).Public(), KeyID: "k1"}}}, "signature"},
		{"ShouldFailForASymmetricKey", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: []byte(strings.Repeat("k", 32)), KeyID: "k1"}}}, "public"},
		{"ShouldFailForAKeyWithoutKeyMaterial", compact, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "k1"}}}, "public"},
		{"ShouldFailForANilSet", compact, nil, "no key"},
		{"ShouldFailForAnEmptySet", compact, &jose.JSONWebKeySet{}, "no key"},
		{"ShouldFailForATamperedPayload", testTamper(t, compact), &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}}}, "signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseJWS(tc.compact, TypeEntityStatement, nil)
			require.NoError(t, err)

			err = parsed.verify(tc.keys)

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidRequest)
			assert.ErrorContains(t, err, tc.err)
		})
	}

	t.Run("ShouldKeepThePayloadVerifiedOnceAVerifySucceeded", func(t *testing.T) {
		parsed, err := parseJWS(compact, TypeEntityStatement, nil)
		require.NoError(t, err)

		assert.False(t, parsed.verified.Load())

		require.Error(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k1"}}}))
		assert.False(t, parsed.verified.Load())

		require.NoError(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}}}))
		assert.True(t, parsed.verified.Load())

		for _, keys := range []*jose.JSONWebKeySet{
			nil,
			{Keys: []jose.JSONWebKey{{Key: other.Public(), KeyID: "k1"}}},
			{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}, {Key: signing.Public(), KeyID: "k1"}}},
			{Keys: []jose.JSONWebKey{{Key: oversized, KeyID: "k1"}}},
			{Keys: []jose.JSONWebKey{{KeyID: "k1"}}},
		} {
			require.Error(t, parsed.verify(keys))
			assert.True(t, parsed.verified.Load())
		}
	})

	t.Run("ShouldNeverMarkVerifiedAPayloadWhichTheSignatureIsNotOver", func(t *testing.T) {
		parsed, err := parseJWS(compact, TypeEntityStatement, nil)
		require.NoError(t, err)

		parsed.payload = []byte(`{"iss":"https://evil.example"}`)

		require.Error(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}}}))
		assert.False(t, parsed.verified.Load())
	})

	t.Run("ShouldVerifyWithAPrivateKeyInTheSet", func(t *testing.T) {
		parsed, err := parseJWS(compact, TypeEntityStatement, nil)
		require.NoError(t, err)

		assert.NoError(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing, KeyID: "k1"}}}))
	})

	t.Run("ShouldFailForAValueNotReturnedByParseJWS", func(t *testing.T) {
		var parsed *parsedJWS

		assert.ErrorIs(t, parsed.verify(&jose.JSONWebKeySet{}), ErrInvalidRequest)
		assert.ErrorIs(t, (&parsedJWS{kid: "k1"}).verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}}}), ErrInvalidRequest)
	})

	t.Run("ShouldFailWhenThePayloadIsReplacedAfterParsing", func(t *testing.T) {
		parsed, err := parseJWS(compact, TypeEntityStatement, nil)
		require.NoError(t, err)

		parsed.payload = []byte(`{"iss":"https://evil.example"}`)

		assert.ErrorIs(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: signing.Public(), KeyID: "k1"}}}), ErrInvalidRequest)
	})
}

func TestVerifyRSAKeySize(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	parsed, err := parseJWS(testSignStatement(t, key, TypeEntityStatement, map[string]any{"iss": "https://rp.example"}, nil), TypeEntityStatement, nil)
	require.NoError(t, err)

	err = parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: testSmallRSAKey(t).Public(), KeyID: "k1"}}})

	require.ErrorIs(t, err, ErrInvalidRequest)
	assert.Equal(t, "The JWT is signed with a key which is not usable.", testErrorDescription(t, err))
	assert.Contains(t, err.Error(), "2048")
	assert.False(t, parsed.verified.Load())
}

func TestDefaultAlgorithms(t *testing.T) {
	testCases := []struct {
		name string
		key  jose.JSONWebKey
		alg  jose.SignatureAlgorithm
	}{
		{"ShouldAcceptRS256", jose.JSONWebKey{Key: testRSAKey(t), KeyID: "k", Algorithm: "RS256"}, jose.RS256},
		{"ShouldAcceptPS256", jose.JSONWebKey{Key: testRSAKey(t), KeyID: "k", Algorithm: "PS256"}, jose.PS256},
		{"ShouldAcceptES256", jose.JSONWebKey{Key: testECKey(t, elliptic.P256()), KeyID: "k"}, jose.ES256},
		{"ShouldAcceptES384", jose.JSONWebKey{Key: testECKey(t, elliptic.P384()), KeyID: "k"}, jose.ES384},
		{"ShouldAcceptES512", jose.JSONWebKey{Key: testECKey(t, elliptic.P521()), KeyID: "k"}, jose.ES512},
		{"ShouldAcceptEdDSA", jose.JSONWebKey{Key: testEdKey(t), KeyID: "k"}, jose.EdDSA},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, err := Sign(t.Context(), testSigner{key: &tc.key}, TypeTrustMark, map[string]any{}, nil)
			require.NoError(t, err)

			public := tc.key.Public()

			for _, opts := range []*Options{nil, {}, {Algorithms: []jose.SignatureAlgorithm{}}} {
				parsed, err := parseJWS(compact, TypeTrustMark, opts)
				require.NoError(t, err)

				assert.Equal(t, tc.alg, parsed.alg)
				assert.NoError(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}))
			}
		})
	}

	t.Run("ShouldAcceptAnotherAsymmetricAlgorithmNamedByTheOptions", func(t *testing.T) {
		key := jose.JSONWebKey{Key: testRSAKey(t), KeyID: "k", Algorithm: "PS512"}

		compact, err := Sign(t.Context(), testSigner{key: &key}, TypeTrustMark, map[string]any{}, nil)
		require.NoError(t, err)

		_, err = parseJWS(compact, TypeTrustMark, nil)
		assert.ErrorIs(t, err, ErrInvalidRequest)

		parsed, err := parseJWS(compact, TypeTrustMark, &Options{Algorithms: []jose.SignatureAlgorithm{jose.PS512}})
		require.NoError(t, err)

		public := key.Public()

		assert.NoError(t, parsed.verify(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}))
	})
}

func TestDecodeStrict(t *testing.T) {
	t.Run("ShouldDecodeNumbersAsNumber", func(t *testing.T) {
		var have map[string]any

		require.NoError(t, decodeStrict([]byte(`{"a":9007199254740993,"b":1.0,"c":[1e2,{"d":-0}],"e":"x","f":null,"g":true}`), &have))

		assert.Equal(t, map[string]any{
			"a": json.Number("9007199254740993"),
			"b": json.Number("1.0"),
			"c": []any{json.Number("1e2"), map[string]any{"d": json.Number("-0")}},
			"e": "x",
			"f": nil,
			"g": true,
		}, have)
	})

	t.Run("ShouldDecodeRawMembers", func(t *testing.T) {
		var have map[string]json.RawMessage

		require.NoError(t, decodeStrict([]byte(`{"a":{"b":1.0},"A":2}`), &have))

		assert.Equal(t, `{"b":1.0}`, string(have["a"]))
		assert.Equal(t, `2`, string(have["A"]))
	})

	accepted := []struct {
		name string
		have string
	}{
		{"ShouldAcceptTheSameNameInDifferentObjects", `{"a":{"a":[{"a":1},{"a":2}]},"b":{"a":1}}`},
		{"ShouldAcceptSurroundingWhitespace", " \n{\"a\":1}\t\n "},
	}

	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			var have any

			assert.NoError(t, decodeStrict([]byte(tc.have), &have))
		})
	}

	t.Run("ShouldAcceptNestingAtTheLimit", func(t *testing.T) {
		var have any

		assert.NoError(t, decodeStrict([]byte(strings.Repeat("[", maxJSONDepth)+strings.Repeat("]", maxJSONDepth)), &have))
	})

	testCases := []struct {
		name string
		have string
		err  string
	}{
		{"ShouldRefuseDuplicateMember", `{"a":1,"a":2}`, "duplicate member name 'a'"},
		{"ShouldRefuseDuplicateMemberWithEqualValues", `{"a":1,"a":1}`, "duplicate member name 'a'"},
		{"ShouldRefuseNestedDuplicateMember", `{"a":{"b":{"c":1,"d":2,"c":3}}}`, "duplicate member name 'c'"},
		{"ShouldRefuseDuplicateMemberInAnArray", `[1,[{"a":1},{"b":1,"b":{}}]]`, "duplicate member name 'b'"},
		{"ShouldRefuseDuplicateMemberAfterANestedValue", `{"a":{"x":[1,2]},"b":[],"a":1}`, "duplicate member name 'a'"},
		{"ShouldRefuseDuplicateMemberWrittenWithAnEscape", `{"a":1,"a":2}`, "duplicate member name 'a'"},
		{"ShouldRefuseDuplicateEmptyMemberName", `{"":1,"":2}`, "duplicate member name ''"},
		{"ShouldRefuseTrailingValue", `{"a":1} {"a":2}`, "more than one JSON value"},
		{"ShouldRefuseTrailingGarbage", `{"a":1}x`, "JSON"},
		{"ShouldRefuseEmpty", ``, "no JSON value"},
		{"ShouldRefuseWhitespace", ` `, "no JSON value"},
		{"ShouldRefuseTruncatedObject", `{"a":1`, "JSON"},
		{"ShouldRefuseTruncatedArray", `[1,`, "JSON"},
		{"ShouldRefuseMissingComma", `{"a":1 "b":2}`, "JSON"},
		{"ShouldRefuseMissingColon", `{"a" 1}`, "JSON"},
		{"ShouldRefuseTrailingComma", `{"a":1,}`, "JSON"},
		{"ShouldRefuseMismatchedDelimiter", `{"a":[1}`, "JSON"},
		{"ShouldRefuseUnopenedArray", `]`, "JSON"},
		{"ShouldRefuseUnopenedObject", `}`, "JSON"},
		{"ShouldRefuseObjectClosedTwice", `{"a":1}}`, "JSON"},
		{"ShouldRefuseArrayClosedTwice", `[1]]`, "JSON"},
		{"ShouldRefuseMemberNameWhichIsNotAString", `{1:2}`, "JSON"},
		{"ShouldRefuseMemberWithoutValue", `{"a":}`, "JSON"},
		{"ShouldRefuseMemberNameWithoutValue", `{"a"}`, "JSON"},
		{"ShouldRefuseInvalidUTF8", "{\"a\":\"\xff\"}", "UTF-8"},
		{"ShouldRefuseNull", `null`, "null"},
		{"ShouldRefuseNullWithWhitespace", " null\n", "null"},
		{"ShouldRefuseLoneHighSurrogateInAValue", `{"a":"\ud800"}`, "surrogate"},
		{"ShouldRefuseLoneLowSurrogateInAValue", `{"a":"x\udc00y"}`, "surrogate"},
		{"ShouldRefuseLoneSurrogateInAName", `{"\uD800":1}`, "surrogate"},
		{"ShouldRefuseHighSurrogateBeforeAnotherEscape", `["\ud83d\u0041"]`, "surrogate"},
		{"ShouldRefuseHighSurrogateBeforeACharacter", `["\ud83dA"]`, "surrogate"},
		{"ShouldRefuseHighSurrogateBeforeAHighSurrogate", `["\ud83d\ud83d\ude00"]`, "surrogate"},
		{"ShouldRefuseSurrogatesInTheWrongOrder", `["\ude00\ud83d"]`, "surrogate"},
		{"ShouldRefuseHighSurrogateAtTheEnd", `"\ud83d"`, "surrogate"},
		{"ShouldRefuseLoneSurrogateAfterAnEscapedBackslash", `"\\\ud800"`, "surrogate"},
		{"ShouldRefuseTopLevelLoneSurrogate", `"\uDFFF"`, "surrogate"},
		{"ShouldRefuseInvalidUTF8InAName", "{\"\xff\":1,\"\xfe\":2}", "UTF-8"},
		{"ShouldRefuseNestingOverTheLimit", strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1), "nested"},
		{"ShouldRefuseVeryDeepNesting", strings.Repeat(`{"a":`, 1000000), "nested"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var have any

			err := decodeStrict([]byte(tc.have), &have)

			assert.ErrorContains(t, err, tc.err)
			assert.Nil(t, have)
		})
	}

	t.Run("ShouldAcceptSurrogatePairsAndEscapedBackslashes", func(t *testing.T) {
		var have map[string]any

		require.NoError(t, decodeStrict([]byte(`{"a":"\ud83d\ude00","b":"\\ud800","c":"\uD83D\uDE00\ud83d\ude00","\ud83d\ude00":"\ufffd","d":"\\\\\ud83d\ude00","e":"\u00e9\""}`), &have))

		assert.Equal(t, map[string]any{"a": "\U0001F600", "b": `\ud800`, "c": "\U0001F600\U0001F600", "\U0001F600": "\uFFFD", "d": `\\` + "\U0001F600", "e": "\u00e9\""}, have)
	})

	t.Run("ShouldAcceptNestedNull", func(t *testing.T) {
		var have any

		require.NoError(t, decodeStrict([]byte(`[null,{"a":null}]`), &have))

		assert.Equal(t, []any{nil, map[string]any{"a": nil}}, have)
	})

	t.Run("ShouldAcceptNamesWhichDifferByCaseInAMap", func(t *testing.T) {
		var have map[string]json.Number

		require.NoError(t, decodeStrict([]byte(`{"a":1,"A":2}`), &have))

		assert.Equal(t, map[string]json.Number{"a": "1", "A": "2"}, have)
	})

	t.Run("ShouldAcceptTargetsWithoutStructs", func(t *testing.T) {
		assert.NoError(t, decodeStrict([]byte(`{"keys":[]}`), new(jose.JSONWebKeySet)))
		assert.NoError(t, decodeStrict([]byte(`{"keys":[]}`), new(*jose.JSONWebKeySet)))
		assert.NoError(t, decodeStrict([]byte(`{"a":{"keys":[]}}`), new(map[string]jose.JSONWebKeySet)))
		assert.NoError(t, decodeStrict([]byte(`{"a":{"b":{}}}`), new(testRecursive)))
		assert.NoError(t, decodeStrict([]byte(`[["a"]]`), new([][]string)))
		assert.NoError(t, decodeStrict([]byte(`1.50`), new(json.Number)))
		assert.NoError(t, decodeStrict([]byte(`{"a":[1]}`), new(map[string][1]json.RawMessage)))
	})

	type claims struct {
		Issuer string `json:"iss"`
	}

	t.Run("ShouldNotDecodeIntoAStructHeldByTheTarget", func(t *testing.T) {
		held := &claims{Issuer: "kept"}

		var target any = held

		require.NoError(t, decodeStrict([]byte(`{"iss":"good","ISS":"evil"}`), &target))

		assert.Equal(t, map[string]any{"iss": "good", "ISS": "evil"}, target)
		assert.Equal(t, "kept", held.Issuer)

		elements := []any{held}

		require.NoError(t, decodeStrict([]byte(`[{"iss":"good","ISS":"evil"}]`), &elements))

		assert.Equal(t, []any{map[string]any{"iss": "good", "ISS": "evil"}}, elements)
		assert.Equal(t, "kept", held.Issuer)

		members := map[string]any{"a": held}

		require.NoError(t, decodeStrict([]byte(`{"a":{"iss":"good","ISS":"evil"}}`), &members))

		assert.Equal(t, map[string]any{"a": map[string]any{"iss": "good", "ISS": "evil"}}, members)
		assert.Equal(t, "kept", held.Issuer)
	})

	t.Run("ShouldReplaceTheTargetInsteadOfMergingIntoIt", func(t *testing.T) {
		target := map[string]any{"old": true}

		require.NoError(t, decodeStrict([]byte(`{"new":true}`), &target))

		assert.Equal(t, map[string]any{"new": true}, target)
	})

	t.Run("ShouldLeaveTheTargetUnchangedWhenTheDecodeFails", func(t *testing.T) {
		held := &claims{Issuer: "kept"}

		for _, have := range []string{`{"a":"b","c":1}`, `{"a":"b"} x`, `{"a":"b","a":"c"}`, `["a"]`, `null`} {
			target := map[string]string{"old": "value"}

			assert.Error(t, decodeStrict([]byte(have), &target), have)
			assert.Equal(t, map[string]string{"old": "value"}, target, have)

			elements := []any{held, "old"}

			assert.Error(t, decodeStrict([]byte(`[{"iss":"evil"},1,`), &elements))
			assert.Equal(t, []any{held, "old"}, elements)
			assert.Equal(t, "kept", held.Issuer)
		}
	})

	t.Run("ShouldMatchTheMembersOfAJWKSetExactly", func(t *testing.T) {
		const jwk = `{"kty":"EC","crv":"P-256","kid":"real","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`

		var set jose.JSONWebKeySet

		assert.Error(t, decodeStrict([]byte(`{"KEYS":[`+jwk+`]}`), &set))
		assert.Empty(t, set.Keys)

		require.NoError(t, decodeStrict([]byte(`{"keys":[],"KEYS":[`+jwk+`]}`), &set))
		assert.Empty(t, set.Keys)

		var real, have jose.JSONWebKey

		require.NoError(t, decodeStrict([]byte(jwk), &real))
		require.NoError(t, decodeStrict([]byte(`{"kty":"EC","KTY":"RSA","crv":"P-256","kid":"real","KID":"evil","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","X":"AAAA","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`), &have))

		assert.Equal(t, "real", have.KeyID)
		assert.Equal(t, real.Key, have.Key)
		assert.IsType(t, &ecdsa.PublicKey{}, have.Key)

		assert.Error(t, decodeStrict([]byte(`{"KTY":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`), &have))
	})

	structs := []struct {
		name string
		have func() any
	}{
		{"ShouldRefuseStruct", func() any { return new(claims) }},
		{"ShouldRefuseAnonymousStruct", func() any { return new(struct{}) }},
		{"ShouldRefusePointerToPointerToStruct", func() any { return new(*claims) }},
		{"ShouldRefuseSliceOfStructs", func() any { return new([]claims) }},
		{"ShouldRefuseSliceOfPointersToStructs", func() any { return new([]*claims) }},
		{"ShouldRefuseArrayOfStructs", func() any { return new([2]claims) }},
		{"ShouldRefuseMapOfStructs", func() any { return new(map[string]claims) }},
		{"ShouldRefuseMapOfSlicesOfPointersToStructs", func() any { return new(map[string][]*claims) }},
		{"ShouldRefuseRecursiveTypeWithAStruct", func() any { return new(testRecursiveStruct) }},
		{"ShouldRefuseStructWhichIsNotAPointer", func() any { return claims{} }},
		{"ShouldRefuseStructWithAnUnmarshaler", func() any { return new(time.Time) }},
		{"ShouldRefuseStructEmbeddingAJWKSet", func() any { return new(testEmbeddedSet) }},
		{"ShouldRefuseMapOfStructsEmbeddingAJWK", func() any { return new(map[string]testEmbeddedKey) }},
	}

	for _, tc := range structs {
		for _, have := range []string{`{"iss":"good","ISS":"evil"}`, `{"ISS":"evil"}`, `{}`, `[]`, `"a"`, `1`, `null`, ``, `{`} {
			t.Run(tc.name+"/"+have, func(t *testing.T) {
				target := tc.have()

				err := decodeStrict([]byte(have), target)

				assert.ErrorContains(t, err, "struct")
				assert.Equal(t, tc.have(), target)
			})
		}
	}

	t.Run("ShouldRefuseATargetWhichIsNotAPointer", func(t *testing.T) {
		assert.Error(t, decodeStrict([]byte(`{}`), map[string]any{}))
		assert.Error(t, decodeStrict([]byte(`{}`), nil))
		assert.Error(t, decodeStrict([]byte(`{}`), (*map[string]any)(nil)))
	})

	t.Run("ShouldRefuseAValueOfAnotherType", func(t *testing.T) {
		var have map[string]string

		assert.Error(t, decodeStrict([]byte(`{"a":1}`), &have))
	})
}

type testRecursive map[string]testRecursive

type testEmbeddedSet struct {
	jose.JSONWebKeySet

	Issuer string `json:"iss"`
}

type testEmbeddedKey struct {
	*jose.JSONWebKey

	Issuer string `json:"iss"`
}

type testRecursiveStruct map[string][]struct {
	Next testRecursiveStruct
}

func testEncode(value string) (encoded string) {
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}

func testCompact(t *testing.T, key *ecdsa.PrivateKey, header, payload string) (compact string) {
	t.Helper()

	input := testEncode(header) + "." + testEncode(payload)

	sum := sha256.Sum256([]byte(input))

	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	require.NoError(t, err)

	signature := make([]byte, 64)

	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func testPublicJWK(t *testing.T, key *ecdsa.PrivateKey) (encoded string) {
	t.Helper()

	data, err := json.Marshal(jose.JSONWebKey{Key: key.Public()})
	require.NoError(t, err)

	return string(data)
}

func testTamper(t *testing.T, compact string) (tampered string) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	segments[1] = testEncode(`{"iss":"https://evil.example"}`)

	return strings.Join(segments, ".")
}
