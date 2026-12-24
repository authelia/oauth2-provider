// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/claimspath"
)

func TestVerifyRFCExample(t *testing.T) {
	actual, err := Verify(t.Context(), testRFCSDJWT, &VerifyOptions{IssuerKey: rfcIssuerKey(), Clock: testClock{now: time.Unix(testRFCIssuedAt+60, 0)}})

	require.NoError(t, err)
	assert.Equal(t, decodeTestObject(t, testRFCProcessedPayload), actual.Payload)
	assert.Equal(t, "example+sd-jwt", actual.Header["typ"])
	assert.Equal(t, "ES256", actual.Header["alg"])
	assert.Len(t, actual.Disclosures, 10)
	assert.Nil(t, actual.HolderKey)
	assert.Nil(t, actual.KeyBinding)
	assert.Equal(t, testRFCSDJWT, actual.SDJWT.String())
}

func TestVerifyRecordsPaths(t *testing.T) {
	actual, err := Verify(t.Context(), testRFCSDJWT, &VerifyOptions{IssuerKey: rfcIssuerKey(), Clock: testClock{now: time.Unix(testRFCIssuedAt+60, 0)}})

	require.NoError(t, err)

	paths := map[string]string{}

	for _, disclosure := range actual.Disclosures {
		require.NotEmpty(t, disclosure.Digest)

		paths[disclosure.Salt] = disclosure.Path.String()
	}

	assert.Equal(t, `["address"]`, paths["AJx-095VPrpTtN4QMOqROA"])
	assert.Equal(t, `["given_name"]`, paths["2GLC42sKQveCfGfryNRN9w"])
	assert.Equal(t, `["nationalities",0]`, paths["lklxF5jMYlGTPUovMNIvCA"])
	assert.Equal(t, `["nationalities",1]`, paths["nPuoQnkRFq3BIeAm7AnXFA"])
}

func TestVerifyRFCPresentation(t *testing.T) {
	policy := &KeyBindingPolicy{Audience: testRFCKeyBindingAudience, Nonce: testRFCKeyBindingNonce}

	actual, err := Verify(t.Context(), testRFCPresentation, &VerifyOptions{IssuerKey: rfcIssuerKey(), KeyBinding: policy, Clock: testClock{now: time.Unix(testRFCKeyBindingIssuedAt+30, 0)}})

	require.NoError(t, err)
	assert.Equal(t, decodeTestObject(t, testRFCPresentationPayload), actual.Payload)
	require.NotNil(t, actual.HolderKey)
	assert.True(t, actual.HolderKey.IsPublic())
	assert.Equal(t, testRFCKeyBindingNonce, actual.KeyBinding["nonce"])
	assert.Equal(t, "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY", actual.KeyBinding[ClaimSDHash])

	_, err = Verify(t.Context(), testRFCPresentation, &VerifyOptions{IssuerKey: rfcIssuerKey(), KeyBinding: policy, Clock: testClock{now: time.Unix(testRFCKeyBindingIssuedAt+3600, 0)}})

	assert.ErrorIs(t, err, ErrKeyBindingInvalid)
}

func TestVerify(t *testing.T) {
	keys := newTestKeys(t)

	now := time.Unix(1767225600, 0)

	given, givenDigest := testDisclosure(t, "salt-given", "given_name", "John")
	element, elementDigest := testDisclosure(t, "salt-element", "DE")
	sdName, sdNameDigest := testDisclosure(t, "salt-sd", "_sd", "x")
	dots, dotsDigest := testDisclosure(t, "salt-dots", "...", "x")
	conflict, conflictDigest := testDisclosure(t, "salt-conflict", "iss", "https://evil.example.com")
	nestedAlg, nestedAlgDigest := testDisclosure(t, "salt-alg", "nested", map[string]any{"_sd_alg": "sha-256"})

	base := func(extra map[string]any) map[string]any {
		payload := map[string]any{"iss": "https://issuer.example.com", "iat": now.Unix()}

		for k, v := range extra {
			payload[k] = v
		}

		return payload
	}

	hmac := signTestJWT(t, []byte("01234567890123456789012345678901"), jose.HS256, map[string]any{"typ": "example+sd-jwt"}, base(nil)) + "~"

	testCases := []struct {
		name  string
		have  string
		setup func(opts *VerifyOptions)
		err   error
	}{
		{"ShouldPass", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{givenDigest}}), given), nil, nil},
		{"ShouldPassDecoy", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{givenDigest, "decoy"}}), given), nil, nil},
		{"ShouldFailHMAC", hmac, func(opts *VerifyOptions) { opts.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.HS256} }, ErrSignature},
		{"ShouldFailHMACNotAllowed", hmac, nil, ErrSignature},
		{"ShouldFailNone", "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ4In0.c2ln~", nil, ErrSignature},
		{"ShouldFailWrongKey", signTestSDJWT(t, keys.other, base(nil)), nil, ErrSignature},
		{"ShouldFailNoIssuerKey", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) { opts.IssuerKey = nil }, ErrIssuerKey},
		{"ShouldFailIssuerKeyError", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) {
			opts.IssuerKey = func(context.Context, map[string]any, map[string]any) (any, error) {
				return nil, errors.New("unknown issuer")
			}
		}, ErrIssuerKey},
		{"ShouldFailAlgorithmNotAllowed", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) { opts.SignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES384} }, ErrSignature},
		{"ShouldPassType", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) { opts.Types = []string{"example+sd-jwt"} }, nil},
		{"ShouldFailType", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) { opts.Types = []string{"dc+sd-jwt"} }, ErrType},
		{"ShouldFailHashAlgorithmNotAllowed", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd_alg": "sha-512"})), nil, ErrHashAlgorithm},
		{"ShouldPassHashAlgorithmAllowed", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd_alg": "sha-512"})), func(opts *VerifyOptions) { opts.HashAlgorithms = []string{HashSHA512} }, nil},
		{"ShouldFailHashAlgorithmUnknown", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd_alg": "md5"})), func(opts *VerifyOptions) { opts.HashAlgorithms = []string{"md5"} }, ErrHashAlgorithm},
		{"ShouldFailHashAlgorithmNotString", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd_alg": 1})), nil, ErrHashAlgorithm},
		{"ShouldFailNestedHashAlgorithm", signTestSDJWT(t, keys.issuer, base(map[string]any{"address": map[string]any{"_sd_alg": "sha-256"}})), nil, ErrMalformed},
		{"ShouldFailNestedHashAlgorithmInDisclosure", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{nestedAlgDigest}}), nestedAlg), nil, ErrMalformed},
		{"ShouldFailSDString", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": givenDigest}), given), nil, ErrMalformed},
		{"ShouldFailSDNumber", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{1}})), nil, ErrMalformed},
		{"ShouldFailEllipsisExtraKey", signTestSDJWT(t, keys.issuer, base(map[string]any{"list": []any{map[string]any{"...": elementDigest, "a": 1}}}), element), nil, ErrMalformed},
		{"ShouldFailEllipsisNumber", signTestSDJWT(t, keys.issuer, base(map[string]any{"list": []any{map[string]any{"...": 1}}})), nil, ErrMalformed},
		{"ShouldFailEllipsisInObject", signTestSDJWT(t, keys.issuer, base(map[string]any{"...": elementDigest}), element), nil, ErrMalformed},
		{"ShouldFailDuplicateDigestInSD", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{givenDigest, givenDigest}}), given), nil, ErrDuplicateDigest},
		{"ShouldFailDuplicateDecoy", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{"decoy", "decoy"}})), nil, ErrDuplicateDigest},
		{"ShouldFailDuplicateDigestAcrossArray", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{elementDigest}, "list": []any{map[string]any{"...": elementDigest}}}), element), nil, ErrDuplicateDigest},
		{"ShouldFailDuplicateDisclosure", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{givenDigest}}), given, given), nil, ErrDuplicateDigest},
		{"ShouldFailObjectDisclosureInArray", signTestSDJWT(t, keys.issuer, base(map[string]any{"list": []any{map[string]any{"...": givenDigest}}}), given), nil, ErrInvalidDisclosure},
		{"ShouldFailArrayDisclosureInSD", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{elementDigest}}), element), nil, ErrInvalidDisclosure},
		{"ShouldFailReservedSD", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{sdNameDigest}}), sdName), nil, ErrReservedClaimName},
		{"ShouldFailReservedEllipsis", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{dotsDigest}}), dots), nil, ErrReservedClaimName},
		{"ShouldFailClaimNameConflict", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{conflictDigest}}), conflict), nil, ErrClaimNameConflict},
		{"ShouldFailUnreferencedDisclosure", signTestSDJWT(t, keys.issuer, base(nil), given), nil, ErrUnreferencedDisclosure},
		{"ShouldFailExpired", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": now.Add(-time.Minute).Unix()})), nil, ErrClaimsInvalid},
		{"ShouldFailExpiredWithoutSkew", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": now.Add(-5 * time.Second).Unix()})), func(opts *VerifyOptions) { opts.ClockSkew = -1 }, ErrClaimsInvalid},
		{"ShouldPassFractionalExp", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": json.Number("4102444800.5")})), nil, nil},
		{"ShouldFailExpInfinite", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": json.Number("1e400")})), nil, ErrClaimsInvalid},
		{"ShouldPassExpiredWithinSkew", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": now.Add(-5 * time.Second).Unix()})), nil, nil},
		{"ShouldFailNotBefore", signTestSDJWT(t, keys.issuer, base(map[string]any{"nbf": now.Add(time.Minute).Unix()})), nil, ErrClaimsInvalid},
		{"ShouldFailIssuedInFuture", signTestSDJWT(t, keys.issuer, base(map[string]any{"iat": now.Add(time.Minute).Unix()})), nil, ErrClaimsInvalid},
		{"ShouldFailExpNotNumber", signTestSDJWT(t, keys.issuer, base(map[string]any{"exp": "tomorrow"})), nil, ErrClaimsInvalid},
		{"ShouldFailRequiredClaim", signTestSDJWT(t, keys.issuer, base(nil)), func(opts *VerifyOptions) { opts.RequiredClaims = []string{"exp"} }, ErrRequiredClaim},
		{"ShouldPassRequiredClaimDisclosed", signTestSDJWT(t, keys.issuer, base(map[string]any{"_sd": []any{givenDigest}}), given), func(opts *VerifyOptions) { opts.RequiredClaims = []string{"given_name"} }, nil},
		{"ShouldFailAudienceUnexpected", signTestSDJWT(t, keys.issuer, base(map[string]any{"aud": "https://verifier.example.org"})), nil, ErrClaimsInvalid},
		{"ShouldFailAudienceMismatch", signTestSDJWT(t, keys.issuer, base(map[string]any{"aud": []any{"https://a.example.org"}})), func(opts *VerifyOptions) { opts.Audience = "https://verifier.example.org" }, ErrClaimsInvalid},
		{"ShouldFailAudienceArrayNonString", signTestSDJWT(t, keys.issuer, base(map[string]any{"aud": []any{"https://verifier.example.org", 1}})), func(opts *VerifyOptions) { opts.Audience = "https://verifier.example.org" }, ErrClaimsInvalid},
		{"ShouldPassAudienceArray", signTestSDJWT(t, keys.issuer, base(map[string]any{"aud": []any{"https://a.example.org", "https://verifier.example.org"}})), func(opts *VerifyOptions) { opts.Audience = "https://verifier.example.org" }, nil},
		{"ShouldFailKeyBindingUnexpected", testKeyBinding(t, keys.holder, nil, signTestSDJWT(t, keys.issuer, base(nil)), map[string]any{"iat": now.Unix(), "aud": "a", "nonce": "n"}), nil, ErrKeyBindingUnexpected},
		{"ShouldFailKeyBindingRequired", signTestSDJWT(t, keys.issuer, base(map[string]any{"cnf": map[string]any{"jwk": keys.holderJWK}})), func(opts *VerifyOptions) { opts.KeyBinding = &KeyBindingPolicy{Audience: "a", Nonce: "n"} }, ErrKeyBindingRequired},
		{"ShouldFailPayloadNotObject", signTestJWT(t, keys.issuer, jose.ES256, nil, []any{1}) + "~", nil, ErrMalformed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &VerifyOptions{IssuerKey: keys.issuerKeyFn, Clock: testClock{now: now}}

			if tc.setup != nil {
				tc.setup(opts)
			}

			actual, err := Verify(t.Context(), tc.have, opts)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Nil(t, actual)

				return
			}

			require.NoError(t, err)
			assert.NotContains(t, actual.Payload, ClaimSD)
			assert.NotContains(t, actual.Payload, ClaimSDAlg)
		})
	}
}

func TestVerify_IssuerKeyError(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name      string
		have      string
		issuerKey func(ctx context.Context, header, payload map[string]any) (any, error)
		err       error
		notErr    error
	}{
		{"ShouldFailLookupError", signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com"}), func(context.Context, map[string]any, map[string]any) (any, error) {
			return nil, errors.New("lookup")
		}, ErrIssuerKey, ErrSignature},
		{"ShouldFailNilIssuerKey", signTestSDJWT(t, keys.issuer, map[string]any{"iss": "https://issuer.example.com"}), nil, ErrIssuerKey, ErrSignature},
		{"ShouldFailWrongKey", signTestSDJWT(t, keys.other, map[string]any{"iss": "https://issuer.example.com"}), keys.issuerKeyFn, ErrSignature, ErrIssuerKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), tc.have, &VerifyOptions{IssuerKey: tc.issuerKey})

			assert.ErrorIs(t, err, tc.err)
			assert.NotErrorIs(t, err, tc.notErr)
			assert.Nil(t, actual)
		})
	}
}

func TestVerifyRejectsSelfReferentialDisclosure(t *testing.T) {
	keys := newTestKeys(t)

	inner, innerDigest := testDisclosure(t, "salt-inner", "x")
	outer, outerDigest := testDisclosure(t, "salt-outer", "list", []any{map[string]any{"...": innerDigest}, map[string]any{"...": innerDigest}})

	have := signTestSDJWT(t, keys.issuer, map[string]any{"_sd": []any{outerDigest}}, outer, inner)

	actual, err := Verify(t.Context(), have, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	assert.ErrorIs(t, err, ErrDuplicateDigest)
	assert.Nil(t, actual)

	loop, loopDigest := testDisclosure(t, "salt-loop", "self", map[string]any{"_sd": []any{"placeholder"}})
	have = signTestSDJWT(t, keys.issuer, map[string]any{"_sd": []any{loopDigest, loopDigest}}, loop)

	actual, err = Verify(t.Context(), have, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	assert.ErrorIs(t, err, ErrDuplicateDigest)
	assert.Nil(t, actual)
}

func TestVerifyRejectsDeepNesting(t *testing.T) {
	keys := newTestKeys(t)

	nested := func(depth int) map[string]any {
		var value any = "x"

		for range depth {
			value = map[string]any{"a": value}
		}

		return map[string]any{"n": []any{value}}
	}

	chained := func(t *testing.T, depth int) string {
		encoded, digest := testDisclosure(t, "salt-0", "leaf", "x")
		disclosures := []string{encoded}

		for i := 1; i < depth; i++ {
			encoded, digest = testDisclosure(t, fmt.Sprintf("salt-%d", i), "k", map[string]any{"_sd": []any{digest}})
			disclosures = append(disclosures, encoded)
		}

		return signTestSDJWT(t, keys.issuer, map[string]any{"_sd": []any{digest}}, disclosures...)
	}

	testCases := []struct {
		name     string
		have     func(t *testing.T) string
		expected error
	}{
		{"ShouldPassShallowPayload", func(t *testing.T) string { return signTestSDJWT(t, keys.issuer, nested(50)) }, nil},
		{"ShouldFailDeepPayload", func(t *testing.T) string { return signTestSDJWT(t, keys.issuer, nested(100)) }, ErrMalformed},
		{"ShouldFailVeryDeepPayload", func(t *testing.T) string { return signTestSDJWT(t, keys.issuer, nested(9000)) }, ErrMalformed},
		{"ShouldPassShallowDisclosureChain", func(t *testing.T) string { return chained(t, 50) }, nil},
		{"ShouldFailDeepDisclosureChain", func(t *testing.T) string { return chained(t, 100) }, ErrMalformed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), tc.have(t), &VerifyOptions{IssuerKey: keys.issuerKeyFn})

			if tc.expected == nil {
				assert.NoError(t, err)
				assert.NotNil(t, actual)
			} else {
				assert.ErrorIs(t, err, tc.expected)
				assert.Nil(t, actual)
			}
		})
	}
}

func TestVerifyRejectsDisclosedSDAlg(t *testing.T) {
	keys := newTestKeys(t)

	encoded, digest := testDisclosure(t, "salt", "_sd_alg", "sha-512")

	actual, err := Verify(t.Context(), signTestSDJWT(t, keys.issuer, map[string]any{"_sd": []any{digest}}, encoded), &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	assert.ErrorIs(t, err, ErrReservedClaimName)
	assert.Nil(t, actual)
}

func TestVerifyPreservesNumbers(t *testing.T) {
	keys := newTestKeys(t)

	big, bigDigest := testDisclosure(t, "salt-big", "big", json.Number("12345678901234567890"))

	have := signTestSDJWT(t, keys.issuer, map[string]any{"exp": json.Number("4102444800"), "_sd": []any{bigDigest}}, big)

	actual, err := Verify(t.Context(), have, &VerifyOptions{IssuerKey: keys.issuerKeyFn})

	require.NoError(t, err)
	assert.Equal(t, json.Number("4102444800"), actual.Payload["exp"])
	assert.Equal(t, json.Number("12345678901234567890"), actual.Payload["big"])

	selected, err := claimspath.Pointer{claimspath.Key("big")}.Select(actual.Payload)

	require.NoError(t, err)
	assert.Equal(t, []any{json.Number("12345678901234567890")}, selected)
}

func TestVerifyMalformedInput(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldRejectEmpty", ""},
		{"ShouldRejectAJWTWithoutATilde", "a.b.c"},
		{"ShouldRejectAnUnterminatedDisclosure", "a.b.c~x"},
		{"ShouldRejectOnlyTildes", strings.Repeat("~", 10)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := Verify(t.Context(), tc.have, nil)

			assert.Error(t, err)
			assert.Nil(t, actual)
		})
	}
}
