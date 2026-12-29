// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestParseEntityStatement(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	mark := testSignStatement(t, key, TypeTrustMark, map[string]any{"iss": "https://tmi.example", "sub": "https://rp.sunet.se", "iat": 1516239022, "trust_mark_type": "https://tm.example/a"}, nil)

	testCases := []struct {
		name   string
		base   func(t *testing.T, key *ecdsa.PrivateKey) map[string]any
		mutate func(claims map[string]any)
		header map[string]any
		opts   Options
		err    string
	}{
		{name: "ShouldAcceptFigure6", base: testFigure6},
		{name: "ShouldAcceptFigure29", base: testFigure29},

		// Step 5.
		{name: "ShouldRefuseMissingIss", base: testFigure6, mutate: testDelete("iss"), err: "'iss'"},
		{name: "ShouldRefuseIssWhichIsNotAnEntityIdentifier", base: testFigure29, mutate: testSet("iss", "http://edugain.org"), err: "'iss'"},
		{name: "ShouldRefuseIssWhichIsNotAString", base: testFigure29, mutate: testSet("iss", []string{"https://edugain.org"}), err: "'iss'"},
		{name: "ShouldRefuseIssNull", base: testFigure29, mutate: testSet("iss", nil), err: "'iss'"},
		{name: "ShouldRefuseIssInAnotherCaseOfTheName", base: testFigure29, mutate: testRename("iss", "ISS"), err: "'iss'"},

		// Step 4.
		{name: "ShouldRefuseMissingSub", base: testFigure6, mutate: testDelete("sub"), err: "'sub'"},
		{name: "ShouldRefuseSubWhichIsNotAnEntityIdentifier", base: testFigure29, mutate: testSet("sub", "sunet.se"), err: "'sub'"},

		// Step 7.
		{name: "ShouldRefuseMissingIat", base: testFigure6, mutate: testDelete("iat"), err: "'iat'"},
		{name: "ShouldRefuseIatInTheFuture", base: testFigure6, mutate: testSet("iat", 1516239022+105), opts: Options{ClockSkew: -1}, err: "'iat'"},
		{name: "ShouldAcceptIatInTheFutureWithinTheDefaultClockSkew", base: testFigure6, mutate: testSet("iat", 1516239022+110)},
		{name: "ShouldRefuseIatInTheFutureBeyondTheDefaultClockSkew", base: testFigure6, mutate: testSet("iat", 1516239022+111), err: "'iat'"},
		{name: "ShouldAcceptIatInTheFutureWithinTheClockSkew", base: testFigure6, mutate: testSet("iat", 1516239022+105), opts: Options{ClockSkew: 10 * time.Second}},
		{name: "ShouldRefuseIatInTheFutureBeyondTheClockSkew", base: testFigure6, mutate: testSet("iat", 1516239022+111), opts: Options{ClockSkew: 10 * time.Second}, err: "'iat'"},
		{name: "ShouldRefuseIatWhichIsAString", base: testFigure6, mutate: testSet("iat", "1516239022"), err: "'iat'"},
		{name: "ShouldRefuseIatNull", base: testFigure6, mutate: testSet("iat", nil), err: "'iat'"},
		{name: "ShouldRefuseIatBeyondTheRange", base: testFigure6, mutate: testSet("iat", json.RawMessage(`1e400`)), err: "'iat'"},
		{name: "ShouldRefuseFractionalIatInTheFuture", base: testFigure6, mutate: testSet("iat", json.RawMessage(`1516239132.5`)), err: "'iat'"},
		{name: "ShouldAcceptFractionalIat", base: testFigure6, mutate: testSet("iat", json.RawMessage(`1516239021.5`))},

		// Step 8.
		{name: "ShouldRefuseMissingExp", base: testFigure6, mutate: testDelete("exp"), err: "'exp'"},
		{name: "ShouldRefuseExpInThePast", base: testFigure6, mutate: testSet("exp", 1516239022+99), err: "'exp'"},
		{name: "ShouldRefuseExpNow", base: testFigure6, mutate: testSet("exp", 1516239022+100), err: "'exp'"},
		{name: "ShouldAcceptExpInThePastWithinTheClockSkew", base: testFigure6, mutate: testSet("exp", 1516239022+95), opts: Options{ClockSkew: 10 * time.Second}},
		{name: "ShouldRefuseExpWhichIsAString", base: testFigure6, mutate: testSet("exp", "1516843822"), err: "'exp'"},
		{name: "ShouldRefuseExpBeyondTheRange", base: testFigure6, mutate: testSet("exp", json.RawMessage(`99999999999999999999999`)), err: "'exp'"},

		// Step 9.
		{name: "ShouldRefuseMissingJWKS", base: testFigure6, mutate: testDelete("jwks"), err: "'jwks'"},
		{name: "ShouldRefuseJWKSWithTwoKeysSharingAKid", base: testFigure6, mutate: func(claims map[string]any) {
			claims["jwks"] = map[string]any{"keys": []any{testJWK(t, testECKey(t, elliptic.P256()).Public(), "a"), testJWK(t, testECKey(t, elliptic.P256()).Public(), "a")}}
		}, err: "'jwks'"},
		{name: "ShouldRefuseJWKSWithAnEmptyKid", base: testFigure6, mutate: func(claims map[string]any) {
			claims["jwks"] = map[string]any{"keys": []any{testJWK(t, testECKey(t, elliptic.P256()).Public(), "")}}
		}, err: "'jwks'"},
		{name: "ShouldRefuseJWKSWithAPrivateKey", base: testFigure6, mutate: func(claims map[string]any) {
			claims["jwks"] = map[string]any{"keys": []any{testJWK(t, testECKey(t, elliptic.P256()), "a")}}
		}, err: "'jwks'"},
		{name: "ShouldRefuseJWKSWithoutKeys", base: testFigure6, mutate: testSet("jwks", map[string]any{"keys": []any{}}), err: "'jwks'"},
		{name: "ShouldRefuseJWKSNull", base: testFigure6, mutate: testSet("jwks", nil), err: "'jwks'"},
		{name: "ShouldRefuseJWKSArray", base: testFigure6, mutate: testSet("jwks", []any{}), err: "'jwks'"},

		// Step 13 and Section 13.4.
		{name: "ShouldRefuseEmptyCrit", base: testFigure6, mutate: testSet("crit", []string{}), err: "'crit'"},
		{name: "ShouldRefuseCritNamingJWKS", base: testFigure6, mutate: testSet("crit", []string{"jwks"}), err: "'crit'"},
		{name: "ShouldRefuseCritNamingJWKSWhenTheOptionsNameIt", base: testFigure6, mutate: testSet("crit", []string{"jwks"}), opts: Options{CriticalClaims: []string{"jwks"}}, err: "'crit'"},
		{name: "ShouldRefuseCritNamingAnAbsentClaim", base: testFigure6, mutate: testSet("crit", []string{"x"}), opts: Options{CriticalClaims: []string{"x"}}, err: "'crit'"},
		{name: "ShouldRefuseCritNamingAClaimWhichIsNotUnderstood", base: testFigure6, mutate: testSetAll(map[string]any{"crit": []string{"x"}, "x": 1}), err: "'crit'"},
		{name: "ShouldAcceptCritNamingAClaimWhichIsUnderstood", base: testFigure6, mutate: testSetAll(map[string]any{"crit": []string{"x"}, "x": 1}), opts: Options{CriticalClaims: []string{"x"}}},
		{name: "ShouldRefuseCritWithADuplicate", base: testFigure6, mutate: testSetAll(map[string]any{"crit": []string{"x", "x"}, "x": 1}), opts: Options{CriticalClaims: []string{"x"}}, err: "'crit'"},
		{name: "ShouldRefuseCritWhichIsNotAnArray", base: testFigure6, mutate: testSetAll(map[string]any{"crit": "x", "x": 1}), opts: Options{CriticalClaims: []string{"x"}}, err: "'crit'"},
		{name: "ShouldRefuseCritWithAnElementWhichIsNotAString", base: testFigure6, mutate: testSet("crit", []any{1}), err: "'crit'"},
		{name: "ShouldRefuseCritNull", base: testFigure6, mutate: testSet("crit", nil), err: "'crit'"},

		// Step 14.
		{name: "ShouldRefuseEmptyAuthorityHints", base: testFigure6, mutate: testSet("authority_hints", []string{}), err: "'authority_hints'"},
		{name: "ShouldRefuseAuthorityHintsOnASubordinateStatement", base: testFigure29, mutate: testSet("authority_hints", []string{"https://edugain.org"}), err: "'authority_hints'"},
		{name: "ShouldRefuseAuthorityHintsWhichIsNotAnArray", base: testFigure6, mutate: testSet("authority_hints", "https://edugain.org/federation"), err: "'authority_hints'"},
		{name: "ShouldRefuseAuthorityHintsWithAHintWhichIsNotAnEntityIdentifier", base: testFigure6, mutate: testSet("authority_hints", []string{"https://edugain.org/federation", "edugain"}), err: "'authority_hints'"},
		{name: "ShouldRefuseAuthorityHintsNull", base: testFigure6, mutate: testSet("authority_hints", nil), err: "'authority_hints'"},
		{name: "ShouldAcceptAnEntityConfigurationWithoutAuthorityHints", base: testFigure6, mutate: testDelete("authority_hints")},

		// Step 15.
		{name: "ShouldRefuseEmptyTrustAnchorHints", base: testFigure6, mutate: testSet("trust_anchor_hints", []string{}), err: "'trust_anchor_hints'"},
		{name: "ShouldRefuseTrustAnchorHintsOnASubordinateStatement", base: testFigure29, mutate: testSet("trust_anchor_hints", []string{"https://edugain.org"}), err: "'trust_anchor_hints'"},
		{name: "ShouldAcceptTrustAnchorHints", base: testFigure6, mutate: testSet("trust_anchor_hints", []string{"https://edugain.org"})},

		// Step 16.
		{name: "ShouldRefuseMetadataWithATypeWhichIsNotAnObject", base: testFigure6, mutate: testSet("metadata", map[string]any{"openid_relying_party": []any{}}), err: "'metadata'"},
		{name: "ShouldRefuseMetadataWithATypeWhichIsNull", base: testFigure6, mutate: testSet("metadata", map[string]any{"openid_relying_party": nil}), err: "'metadata'"},
		{name: "ShouldRefuseMetadataWithANullParameter", base: testFigure6, mutate: testSet("metadata", map[string]any{"openid_relying_party": map[string]any{"jwks_uri": nil}}), err: "'metadata'"},
		{name: "ShouldRefuseMetadataWhichIsNotAnObject", base: testFigure6, mutate: testSet("metadata", "openid_relying_party"), err: "'metadata'"},
		{name: "ShouldRefuseMetadataNull", base: testFigure6, mutate: testSet("metadata", nil), err: "'metadata'"},
		{name: "ShouldAcceptMetadataWithAnEmptyType", base: testFigure6, mutate: testSet("metadata", map[string]any{"federation_entity": map[string]any{}})},
		{name: "ShouldAcceptMetadataWithANestedNull", base: testFigure6, mutate: testSet("metadata", map[string]any{"openid_relying_party": map[string]any{"a": map[string]any{"b": nil}}})},

		// Step 17.
		{name: "ShouldRefuseMetadataPolicyOnAnEntityConfiguration", base: testFigure6, mutate: testSet("metadata_policy", map[string]any{}), err: "'metadata_policy'"},
		{name: "ShouldRefuseMetadataPolicyWhichIsNotAnObject", base: testFigure29, mutate: testSet("metadata_policy", []any{}), err: "'metadata_policy'"},
		{name: "ShouldRefuseMetadataPolicyWithATypeWhichIsNotAnObject", base: testFigure29, mutate: testSet("metadata_policy", map[string]any{"openid_provider": "a"}), err: "'metadata_policy'"},
		{name: "ShouldRefuseMetadataPolicyWithAParameterWhichIsNotAnObject", base: testFigure29, mutate: testSet("metadata_policy", map[string]any{"openid_provider": map[string]any{"scope": nil}}), err: "'metadata_policy'"},

		// Step 18.
		{name: "ShouldRefuseMetadataPolicyCritOnAnEntityConfiguration", base: testFigure6, mutate: testSet("metadata_policy_crit", []string{"regexp"}), err: "'metadata_policy_crit'"},
		{name: "ShouldRefuseEmptyMetadataPolicyCrit", base: testFigure29, mutate: testSet("metadata_policy_crit", []string{}), err: "'metadata_policy_crit'"},
		{name: "ShouldRefuseMetadataPolicyCritNamingAStandardOperator", base: testFigure29, mutate: testSet("metadata_policy_crit", []string{"subset_of"}), err: "'metadata_policy_crit'"},
		{name: "ShouldRefuseMetadataPolicyCritWhichIsNotAnArrayOfStrings", base: testFigure29, mutate: testSet("metadata_policy_crit", []any{1}), err: "'metadata_policy_crit'"},
		{name: "ShouldAcceptMetadataPolicyCrit", base: testFigure29, mutate: testSet("metadata_policy_crit", []string{"regexp"})},

		// Step 19.
		{name: "ShouldRefuseConstraintsOnAnEntityConfiguration", base: testFigure6, mutate: testSet("constraints", map[string]any{"max_path_length": 1}), err: "'constraints'"},
		{name: "ShouldRefuseConstraintsWithANegativeMaxPathLength", base: testFigure29, mutate: testSet("constraints", map[string]any{"max_path_length": -1}), err: "'constraints'"},
		{name: "ShouldRefuseConstraintsWhichIsNotAnObject", base: testFigure29, mutate: testSet("constraints", []any{}), err: "'constraints'"},
		{name: "ShouldAcceptConstraints", base: testFigure29, mutate: testSet("constraints", map[string]any{"max_path_length": 2})},

		// Step 20.
		{name: "ShouldAcceptTrustMarks", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": mark}})},
		{name: "ShouldRefuseTrustMarksOnASubordinateStatement", base: testFigure29, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": mark}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATypeWhichDiffersFromTheJWT", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/b", "trust_mark": mark}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithoutAType", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark": mark}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithoutATrustMark", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWhichIsNotAJWT", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": "a.!.c"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithoutAPayloadObject", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`{"alg":"ES256"}`) + "." + testEncode(`["a"]`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithAnEmptyHeader", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithAHeaderWhichIsNotBase64URL", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": "e30=." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithAHeaderWhichIsNotAnObject", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`["ES256"]`) + "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithoutAnAlg", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`{"typ":"trust-mark+jwt"}`) + "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithTheAlgNone", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`{"alg":"none"}`) + "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AAAA"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithAnEmptySignature", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`{"alg":"ES256"}`) + "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + "."}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithATrustMarkWithASignatureWhichIsNotBase64URL", base: testFigure6, mutate: testSet("trust_marks", []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": testEncode(`{"alg":"ES256"}`) + "." + testEncode(`{"trust_mark_type":"https://tm.example/a"}`) + ".AA+A"}}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWithAnElementWhichIsNotAnObject", base: testFigure6, mutate: testSet("trust_marks", []any{mark}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksWhichIsNotAnArray", base: testFigure6, mutate: testSet("trust_marks", map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": mark}), err: "'trust_marks'"},
		{name: "ShouldRefuseTrustMarksNull", base: testFigure6, mutate: testSet("trust_marks", nil), err: "'trust_marks'"},

		// Step 21.
		{name: "ShouldAcceptTrustMarkIssuers", base: testFigure6, mutate: testSet("trust_mark_issuers", map[string]any{"https://tm.example/a": []string{"https://tmi.example"}, "https://tm.example/b": []string{}})},
		{name: "ShouldRefuseTrustMarkIssuersWithAValueWhichIsNotAnArray", base: testFigure6, mutate: testSet("trust_mark_issuers", map[string]any{"https://tm.example/a": "https://tmi.example"}), err: "'trust_mark_issuers'"},
		{name: "ShouldRefuseTrustMarkIssuersWithANullValue", base: testFigure6, mutate: testSet("trust_mark_issuers", map[string]any{"https://tm.example/a": nil}), err: "'trust_mark_issuers'"},
		{name: "ShouldRefuseTrustMarkIssuersWithAnIssuerWhichIsNotAnEntityIdentifier", base: testFigure6, mutate: testSet("trust_mark_issuers", map[string]any{"https://tm.example/a": []string{"tmi"}}), err: "'trust_mark_issuers'"},
		{name: "ShouldRefuseTrustMarkIssuersWhichIsNotAnObject", base: testFigure6, mutate: testSet("trust_mark_issuers", []any{}), err: "'trust_mark_issuers'"},
		{name: "ShouldRefuseTrustMarkIssuersOnASubordinateStatement", base: testFigure29, mutate: testSet("trust_mark_issuers", map[string]any{"https://tm.example/a": []string{}}), err: "'trust_mark_issuers'"},

		// Step 22.
		{name: "ShouldAcceptTrustMarkOwners", base: testFigure6, mutate: func(claims map[string]any) {
			claims["trust_mark_owners"] = map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example", "jwks": claims["jwks"], "other": 1}}
		}},
		{name: "ShouldRefuseTrustMarkOwnersWithoutSub", base: testFigure6, mutate: func(claims map[string]any) {
			claims["trust_mark_owners"] = map[string]any{"https://tm.example/a": map[string]any{"jwks": claims["jwks"]}}
		}, err: "'trust_mark_owners'"},
		{name: "ShouldRefuseTrustMarkOwnersWithoutJWKS", base: testFigure6, mutate: testSet("trust_mark_owners", map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example"}}), err: "'trust_mark_owners'"},
		{name: "ShouldRefuseTrustMarkOwnersWithASubWhichIsNotAnEntityIdentifier", base: testFigure6, mutate: func(claims map[string]any) {
			claims["trust_mark_owners"] = map[string]any{"https://tm.example/a": map[string]any{"sub": "tmo", "jwks": claims["jwks"]}}
		}, err: "'trust_mark_owners'"},
		{name: "ShouldAcceptTrustMarkOwnersWithAJWKSWithoutKeys", base: testFigure6, mutate: testSet("trust_mark_owners", map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example", "jwks": map[string]any{"keys": []any{}}}})},
		{name: "ShouldRefuseTrustMarkOwnersWithAJWKSWhichIsNotAJWKSet", base: testFigure6, mutate: testSet("trust_mark_owners", map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example", "jwks": map[string]any{"keys": map[string]any{}}}}), err: "'trust_mark_owners'"},
		{name: "ShouldRefuseTrustMarkOwnersWithAValueWhichIsNotAnObject", base: testFigure6, mutate: testSet("trust_mark_owners", map[string]any{"https://tm.example/a": nil}), err: "'trust_mark_owners'"},
		{name: "ShouldRefuseTrustMarkOwnersOnASubordinateStatement", base: testFigure29, mutate: func(claims map[string]any) {
			claims["trust_mark_owners"] = map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example", "jwks": claims["jwks"]}}
		}, err: "'trust_mark_owners'"},

		// Step 23.
		{name: "ShouldRefuseSourceEndpointOnAnEntityConfiguration", base: testFigure6, mutate: testSet("source_endpoint", "https://rp.sunet.se/fetch"), err: "'source_endpoint'"},
		{name: "ShouldRefuseSourceEndpointWhichIsNotAURL", base: testFigure29, mutate: testSet("source_endpoint", "federation_fetch_endpoint"), err: "'source_endpoint'"},
		{name: "ShouldRefuseSourceEndpointWhichDoesNotUseHTTPS", base: testFigure29, mutate: testSet("source_endpoint", "http://edugain.org/federation_fetch_endpoint"), err: "'source_endpoint'"},
		{name: "ShouldRefuseSourceEndpointWhichIsNotAString", base: testFigure29, mutate: testSet("source_endpoint", 1), err: "'source_endpoint'"},

		// Sections 4.3 and 4.4.
		{name: "ShouldRefuseTheTrustChainHeader", base: testFigure6, header: map[string]any{"trust_chain": []string{"a.b.c"}}, err: "'trust_chain'"},
		{name: "ShouldRefuseThePeerTrustChainHeader", base: testFigure6, header: map[string]any{"peer_trust_chain": []string{"a.b.c"}}, err: "'peer_trust_chain'"},

		// Steps 26 and 27.
		{name: "ShouldRefuseAud", base: testFigure6, mutate: testSet("aud", "https://op.example"), err: "'aud'"},
		{name: "ShouldRefuseTrustAnchor", base: testFigure29, mutate: testSet("trust_anchor", "https://edugain.org"), err: "'trust_anchor'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := tc.base(t, key)

			now := time.Unix(int64(claims["iat"].(int))+100, 0)

			if tc.mutate != nil {
				tc.mutate(claims)
			}

			opts := tc.opts
			opts.Clock = testClockFunc(func() time.Time { return now })

			compact := testSignStatement(t, key, TypeEntityStatement, claims, tc.header)

			statement, err := ParseEntityStatement(compact, KindEntityStatement, &opts)

			if tc.err == "" {
				require.NoError(t, err)
				require.NotNil(t, statement)

				assert.Equal(t, compact, statement.Compact())
				assert.False(t, statement.verified())

				return
			}

			assert.Nil(t, statement)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidTrustChain)
			assert.NotErrorIs(t, err, ErrInvalidRequest)
			assert.Contains(t, testErrorDescription(t, err), tc.err)
		})
	}
}

func TestParseEntityStatementValues(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	t.Run("ShouldDecodeFigure6", func(t *testing.T) {
		claims := testFigure6(t, key)
		claims["jti"] = "7l2lncFdY6SlhNia"

		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, claims, nil), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		assert.True(t, statement.IsEntityConfiguration())
		assert.Equal(t, "https://rp.sunet.se", statement.Issuer)
		assert.Equal(t, "https://rp.sunet.se", statement.Subject)
		assert.Equal(t, int64(1516239022), statement.IssuedAt)
		assert.Equal(t, int64(1516843822), statement.ExpiresAt)
		assert.Equal(t, []string{"https://edugain.org/federation"}, statement.AuthorityHints)
		assert.Equal(t, "web", statement.Metadata[EntityTypeOpenIDRelyingParty]["application_type"])
		assert.Equal(t, []any{"https://rp.sunet.se/callback"}, statement.Metadata[EntityTypeOpenIDRelyingParty]["redirect_uris"])
		assert.JSONEq(t, `"7l2lncFdY6SlhNia"`, string(statement.Extra["jti"]))
		assert.Len(t, statement.Extra, 1)
		assert.Nil(t, statement.TrustChainHeader())
		assert.Nil(t, statement.PeerTrustChainHeader())

		require.NotNil(t, statement.JWKS)
		require.Len(t, statement.JWKS.Keys, 1)
		assert.Equal(t, "k1", statement.JWKS.Keys[0].KeyID)
	})

	t.Run("ShouldDecodeFigure29", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, testFigure29(t, key), nil), KindEntityStatement, testOptions(1568310947))
		require.NoError(t, err)

		assert.False(t, statement.IsEntityConfiguration())
		assert.Equal(t, "https://edugain.org", statement.Issuer)
		assert.Equal(t, "https://sunet.se", statement.Subject)
		assert.Equal(t, "https://edugain.org/federation_fetch_endpoint", statement.SourceEndpoint)
		assert.Equal(t, "SUNET", statement.Metadata[EntityTypeFederationEntity]["organization_name"])
		assert.JSONEq(t, `["pairwise"]`, string(statement.MetadataPolicy[EntityTypeOpenIDProvider]["subject_types_supported"]["value"]))
		assert.Len(t, statement.MetadataPolicy[EntityTypeOpenIDProvider]["token_endpoint_auth_methods_supported"], 3)
		assert.Nil(t, statement.Extra)
	})

	t.Run("ShouldDecodeMetadataNumbersAsNumber", func(t *testing.T) {
		claims := testFigure6(t, key)
		claims["metadata"] = map[string]any{EntityTypeOpenIDRelyingParty: map[string]any{"default_max_age": json.RawMessage(`12345678901234567890`)}}

		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, claims, nil), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		assert.Equal(t, json.Number("12345678901234567890"), statement.Metadata[EntityTypeOpenIDRelyingParty]["default_max_age"])
	})

	t.Run("ShouldNotEchoTheClaimValueInTheDescription", func(t *testing.T) {
		claims := testFigure6(t, key)
		claims["iss"] = "HTTPS://attacker.example/<script>"
		claims["sub"] = claims["iss"]

		_, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, claims, nil), KindEntityStatement, testOptions(1516239122))
		require.Error(t, err)

		assert.NotContains(t, testErrorDescription(t, err), "attacker")
	})

	t.Run("ShouldRefuseAnUnknownKind", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, testFigure6(t, key), nil), StatementKind(99), testOptions(1516239122))

		assert.Nil(t, statement)
		assert.Error(t, err)
	})

	t.Run("ShouldRefuseWhatIsNotAJWSAsAnInvalidTrustChain", func(t *testing.T) {
		for _, compact := range []string{"", "a.b", "a.b.c", strings.Repeat(".", 2)} {
			statement, err := ParseEntityStatement(compact, KindEntityStatement, nil)

			assert.Nil(t, statement)
			assert.ErrorIs(t, err, ErrInvalidTrustChain)
			assert.NotErrorIs(t, err, ErrInvalidRequest)
		}
	})

	t.Run("ShouldRefuseTheTypOfATrustMark", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeTrustMark, testFigure6(t, key), nil), KindEntityStatement, testOptions(1516239122))

		assert.Nil(t, statement)
		assert.ErrorIs(t, err, ErrInvalidTrustChain)
		assert.NotErrorIs(t, err, ErrInvalidRequest)
		assert.Contains(t, testErrorDescription(t, err), "'typ'")
	})

	t.Run("ShouldNotPanicOnAZeroValue", func(t *testing.T) {
		var statement *EntityStatement

		assert.False(t, statement.IsEntityConfiguration())
		assert.Empty(t, statement.Compact())
		assert.Nil(t, statement.TrustChainHeader())
		assert.Nil(t, statement.PeerTrustChainHeader())
		assert.False(t, statement.verified())
		assert.ErrorIs(t, statement.VerifySignature(nil), ErrInvalidTrustChain)
		assert.Empty(t, statement.claims())

		statement = &EntityStatement{}

		assert.False(t, statement.IsEntityConfiguration())
		assert.Empty(t, statement.Compact())
		assert.False(t, statement.verified())
		assert.ErrorIs(t, statement.VerifySignature(nil), ErrInvalidTrustChain)
		assert.NotErrorIs(t, statement.VerifySignature(nil), ErrInvalidRequest)
	})
}

func TestParseEntityStatementTimes(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	const (
		past   = "1"
		future = "99999999999"
	)

	now := time.Unix(1516239122, 500000000)

	const none = -time.Second

	testCases := []struct {
		name     string
		iat, exp string
		now      time.Time
		skew     time.Duration
		issued   int64
		expires  int64
		err      string
	}{
		// Step 7.
		{name: "ShouldAcceptIatEqualToNow", iat: "1516239122.5", exp: future, now: now, skew: none, issued: 1516239123, expires: 99999999999},
		{name: "ShouldAcceptIatEqualToNowInWholeSeconds", iat: "1516239122", exp: future, now: time.Unix(1516239122, 0), skew: none, issued: 1516239122, expires: 99999999999},
		{name: "ShouldAcceptIatBeforeNowWithinTheSameSecond", iat: "1516239122.4", exp: future, now: now, skew: none, issued: 1516239123, expires: 99999999999},
		{name: "ShouldRefuseIatANanosecondAfterNow", iat: "1516239122.500000001", exp: future, now: now, skew: none, err: "'iat'"},
		{name: "ShouldRefuseIatLessThanANanosecondAfterNow", iat: "1516239122.50000000000000000001", exp: future, now: now, skew: none, err: "'iat'"},
		{name: "ShouldAcceptIatEqualToNowWithAnExponent", iat: "15162391225e-1", exp: future, now: now, skew: none, issued: 1516239123, expires: 99999999999},
		{name: "ShouldAcceptIatEqualToNowWithAnUpperCaseExponent", iat: "1.5162391225E+9", exp: future, now: now, skew: none, issued: 1516239123, expires: 99999999999},
		{name: "ShouldAcceptIatAtTheClockSkew", iat: "1516239132.5", exp: future, now: now, skew: 10 * time.Second, issued: 1516239133, expires: 99999999999},
		{name: "ShouldRefuseIatANanosecondBeyondTheClockSkew", iat: "1516239132.500000001", exp: future, now: now, skew: 10 * time.Second, err: "'iat'"},
		{name: "ShouldAcceptIatAtTheDefaultClockSkew", iat: "1516239132.5", exp: future, now: now, issued: 1516239133, expires: 99999999999},
		{name: "ShouldRefuseIatANanosecondBeyondTheDefaultClockSkew", iat: "1516239132.500000001", exp: future, now: now, err: "'iat'"},
		{name: "ShouldAcceptIatOfOneSecondAfterTheEpoch", iat: "1", exp: future, now: now, skew: none, issued: 1, expires: 99999999999},
		{name: "ShouldRefuseIatOfZero", iat: "0", exp: future, now: now, skew: none, err: "'iat' is not a time after the epoch"},
		{name: "ShouldRefuseIatOfNegativeZero", iat: "-0.0e5", exp: future, now: now, skew: none, err: "'iat' is not a time after the epoch"},
		{name: "ShouldRefuseIatWithinTheFirstSecond", iat: "0.999999999", exp: future, now: now, skew: none, err: "'iat' is not a time after the epoch"},
		{name: "ShouldRefuseANegativeIat", iat: "-1.5", exp: future, now: now, skew: none, err: "'iat' is not a time after the epoch"},
		{name: "ShouldRefuseAnIatWithAHostileNegativeExponent", iat: "1e-1000000000", exp: future, now: now, skew: none, err: "'iat' is not a time after the epoch"},
		{name: "ShouldRefuseAnIatWithAHostileExponent", iat: "1e1000000000", exp: future, now: now, skew: none, err: "'iat'"},
		{name: "ShouldRefuseAnIatWithAnExponentBeyondTheRangeOfAnInteger", iat: "1e99999999999999999999", exp: future, now: now, skew: none, err: "'iat'"},
		{name: "ShouldAcceptAnIatBeyondTheIntegersOfADouble", iat: "9007199254740993.0", exp: "1e17", now: time.Unix(9007199254740993, 0), skew: none, issued: 9007199254740993, expires: 100000000000000000},
		{name: "ShouldRefuseAnIatBeyondTheIntegersOfADoubleInTheFuture", iat: "9007199254740993.0", exp: "1e17", now: time.Unix(9007199254740992, 0), skew: none, err: "'iat'"},

		// Step 8.
		{name: "ShouldRefuseExpEqualToNow", iat: past, exp: "1516239122.5", now: now, skew: none, err: "'exp'"},
		{name: "ShouldRefuseExpEqualToNowInWholeSeconds", iat: past, exp: "1516239122", now: time.Unix(1516239122, 0), skew: none, err: "'exp'"},
		{name: "ShouldRefuseExpBeforeNowWithinTheSameSecond", iat: past, exp: "1516239122.4", now: now, skew: none, err: "'exp'"},
		{name: "ShouldAcceptExpANanosecondAfterNow", iat: past, exp: "1516239122.500000001", now: now, skew: none, issued: 1, expires: 1516239122},
		{name: "ShouldAcceptExpLessThanANanosecondAfterNow", iat: past, exp: "1516239122.50000000000000000001", now: now, skew: none, issued: 1, expires: 1516239122},
		{name: "ShouldRefuseExpAtTheClockSkew", iat: past, exp: "1516239112.5", now: now, skew: 10 * time.Second, err: "'exp'"},
		{name: "ShouldAcceptExpANanosecondWithinTheClockSkew", iat: past, exp: "1516239112.500000001", now: now, skew: 10 * time.Second, issued: 1, expires: 1516239112},
		{name: "ShouldRefuseExpEqualToNowWithTheDefaultClockSkew", iat: past, exp: "1516239122.5", now: now, err: "'exp'"},
		{name: "ShouldAcceptExpANanosecondAfterNowWithTheDefaultClockSkew", iat: past, exp: "1516239122.500000001", now: now, issued: 1, expires: 1516239122},
		{name: "ShouldAcceptAnExpWithAnExponent", iat: past, exp: "1e17", now: now, skew: none, issued: 1, expires: 100000000000000000},
		{name: "ShouldRefuseAnExpWithAHostileExponent", iat: past, exp: "1e1000000000", now: now, skew: none, err: "'exp'"},
		{name: "ShouldRefuseAnExpWithAHostileNegativeExponent", iat: past, exp: "1e-1000000000", now: now, skew: none, err: "'exp'"},
		{name: "ShouldRefuseAnExpBeyondTheRange", iat: past, exp: "9223372036854775808", now: now, skew: none, err: "'exp'"},
		{name: "ShouldRefuseANegativeExp", iat: past, exp: "-1.5", now: now, skew: none, err: "'exp'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := testFigure6(t, key)
			claims["iat"] = json.RawMessage(tc.iat)
			claims["exp"] = json.RawMessage(tc.exp)

			opts := &Options{Clock: testClockFunc(func() time.Time { return tc.now }), ClockSkew: tc.skew}

			statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, claims, nil), KindEntityStatement, opts)

			if tc.err == "" {
				require.NoError(t, err)

				assert.Equal(t, tc.issued, statement.IssuedAt)
				assert.Equal(t, tc.expires, statement.ExpiresAt)

				return
			}

			assert.Nil(t, statement)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidTrustChain)
			assert.Contains(t, testErrorDescription(t, err), tc.err)
		})
	}
}

func TestOptionsClockSkew(t *testing.T) {
	testCases := []struct {
		name          string
		opts          *Options
		skew, overdue time.Duration
	}{
		{"ShouldUseTheDefaultForATimeInTheFutureWithoutOptions", nil, DefaultClockSkew, 0},
		{"ShouldUseTheDefaultForATimeInTheFutureWithoutAValue", &Options{}, DefaultClockSkew, 0},
		{"ShouldUseNoneForANegativeValue", &Options{ClockSkew: -1}, 0, 0},
		{"ShouldUseTheValueForBoth", &Options{ClockSkew: time.Minute}, time.Minute, time.Minute},
		{"ShouldUseNoneToSign", (&Options{ClockSkew: time.Minute}).signing(), 0, 0},
		{"ShouldUseNoneToSignWithoutOptions", (*Options)(nil).signing(), 0, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.skew, tc.opts.skew())
			assert.Equal(t, tc.overdue, tc.opts.overdue())
		})
	}

	assert.Equal(t, 10*time.Second, DefaultClockSkew)
}

func TestParseEntityStatementKeys(t *testing.T) {
	const ownedType = "https://ta.example.org/marks/owned"

	entity := testNewEntity(t, testAnchor)
	signing := testJWK(t, entity.key.Public(), entity.kid)

	keys := func(keys ...any) func(claims map[string]any) {
		return testSet(claimJWKS, map[string]any{jwkSetKeys: keys})
	}

	owner := func(keys ...any) func(claims map[string]any) {
		return testSet(claimTrustMarkOwners, map[string]any{ownedType: map[string]any{claimSubject: testOtherAnchor, claimJWKS: map[string]any{jwkSetKeys: keys}}})
	}

	kids := func(set *jose.JSONWebKeySet) (kids []string) {
		for _, key := range set.Keys {
			kids = append(kids, key.KeyID)
		}

		return kids
	}

	for _, tc := range testKeyValidityCases(testChainNow) {
		t.Run(tc.name, func(t *testing.T) {
			other := testKeyWith(t, testECKey(t, elliptic.P256()).Public(), "other", tc.members)

			statement, err := ParseEntityStatement(entity.configuration(t, nil, keys(signing, other), owner(signing, other)), KindEntityStatement, testOptions(testChainNow))
			require.NoError(t, err)

			expected := []string{entity.kid}

			if tc.kept {
				expected = append(expected, "other")
			}

			assert.Equal(t, expected, kids(statement.JWKS))
			assert.Equal(t, expected, kids(statement.TrustMarkOwners[ownedType].JWKS))
			assert.NoError(t, statement.VerifySignature(statement.JWKS))

			marked := testKeyWith(t, entity.key.Public(), entity.kid, tc.members)

			statement, err = ParseEntityStatement(entity.configuration(t, nil, keys(marked, testJWK(t, testECKey(t, elliptic.P256()).Public(), "other"))), KindEntityStatement, testOptions(testChainNow))
			require.NoError(t, err)

			if tc.kept {
				assert.NoError(t, statement.VerifySignature(statement.JWKS))
			} else {
				assert.Equal(t, []string{"other"}, kids(statement.JWKS))
				testAssertCode(t, statement.VerifySignature(statement.JWKS), ErrInvalidTrustChain)
			}
		})
	}

	testCases := []struct {
		name   string
		mutate func(claims map[string]any)
		opts   *Options
		kids   []string
		err    string
	}{
		{"ShouldKeepAKeyWhichExpiredWithinTheClockSkew", keys(signing, testKeyWith(t, entity.key.Public(), "other", map[string]any{claimExpiresAt: testChainNow - 59})), &Options{ClockSkew: time.Minute}, []string{entity.kid, "other"}, ""},
		{"ShouldLeaveOutAKeyWhichExpiredBeforeTheClockSkew", keys(signing, testKeyWith(t, entity.key.Public(), "other", map[string]any{claimExpiresAt: testChainNow - 60})), &Options{ClockSkew: time.Minute}, []string{entity.kid}, ""},
		{"ShouldKeepAKeyWhichIsValidWithinTheClockSkew", keys(signing, testKeyWith(t, entity.key.Public(), "other", map[string]any{claimNotBefore: testChainNow + 60})), &Options{ClockSkew: time.Minute}, []string{entity.kid, "other"}, ""},
		{"ShouldLeaveOutAKeyWhichIsValidAfterTheClockSkew", keys(signing, testKeyWith(t, entity.key.Public(), "other", map[string]any{claimNotBefore: testChainNow + 61})), &Options{ClockSkew: time.Minute}, []string{entity.kid}, ""},
		{"ShouldLeaveOutAnRSAKeyOfFewerThan2048Bits", keys(signing, testJWK(t, testSmallRSAKey(t).Public(), "small"), testJWK(t, testRSAKey(t).Public(), "large")), nil, []string{entity.kid, "large"}, ""},
		{"ShouldRefuseAStatementWithoutAKeyWhichRemains", keys(testKeyWith(t, entity.key.Public(), entity.kid, map[string]any{claimRevoked: map[string]any{claimRevokedAt: 1}})), nil, nil, "The Claim 'jwks' has no key which is usable."},
		{"ShouldRefuseAStatementWithSmallRSAKeysOnly", keys(testJWK(t, testSmallRSAKey(t).Public(), "small")), nil, nil, "'jwks' has no key which is usable"},
		{"ShouldRefuseAStatementWithoutKeys", testSet(claimJWKS, map[string]any{jwkSetKeys: []any{}}), nil, nil, "'jwks' has no key which is usable"},
		{"ShouldKeepAnOwnerWithoutAKeyWhichRemains", owner(testKeyWith(t, entity.key.Public(), "other", map[string]any{claimExpiresAt: testChainNow})), nil, []string{entity.kid}, ""},
		{"ShouldRefuseAMalformedSetAsMalformed", testSet(claimJWKS, map[string]any{jwkSetKeys: "a"}), nil, nil, "is not a JWK Set of public keys"},
		{"ShouldRefuseAPrivateKeyWhichIsLeftOut", keys(signing, testKeyWith(t, testECKey(t, elliptic.P256()), "other", map[string]any{claimRevoked: map[string]any{claimRevokedAt: 1}})), nil, nil, "'jwks'"},
		{"ShouldRefuseAKidSharedWithAKeyWhichIsLeftOut", keys(signing, testKeyWith(t, testECKey(t, elliptic.P256()).Public(), entity.kid, map[string]any{claimExpiresAt: 1})), nil, nil, "'jwks'"},
		{"ShouldRefuseAKeyWhichIsLeftOutWithoutAKid", keys(signing, testKeyWith(t, testECKey(t, elliptic.P256()).Public(), "other", map[string]any{jwkKeyID: nil, claimExpiresAt: 1})), nil, nil, "'jwks'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &Options{Clock: testClockFunc(func() time.Time { return time.Unix(testChainNow, 0) })}

			if tc.opts != nil {
				opts.ClockSkew = tc.opts.ClockSkew
			}

			statement, err := ParseEntityStatement(entity.configuration(t, nil, tc.mutate), KindEntityStatement, opts)

			if tc.err != "" {
				assert.Nil(t, statement)
				testAssertCode(t, err, ErrInvalidTrustChain)
				assert.Contains(t, testErrorDescription(t, err), tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.kids, kids(statement.JWKS))

			if owned, ok := statement.TrustMarkOwners[ownedType]; ok {
				require.NotNil(t, owned.JWKS)
				assert.Empty(t, owned.JWKS.Keys)
			}
		})
	}

	t.Run("ShouldTakeTheTimeOnce", func(t *testing.T) {
		calls := 0

		opts := &Options{Clock: testClockFunc(func() time.Time {
			calls++

			return time.Unix(testChainNow, 0)
		})}

		other := testKeyWith(t, testECKey(t, elliptic.P256()).Public(), "other", map[string]any{claimExpiresAt: testChainNow + 1, claimNotBefore: testChainNow})

		statement, err := ParseEntityStatement(entity.configuration(t, nil, keys(signing, other), owner(signing, other)), KindEntityStatement, opts)
		require.NoError(t, err)

		assert.Equal(t, []string{entity.kid, "other"}, kids(statement.JWKS))
		assert.Equal(t, 1, calls)
	})
}

func TestParseExplicitRegistrationKinds(t *testing.T) {
	key := testECKey(t, elliptic.P256())

	const (
		request  = KindExplicitRegistrationRequest
		response = KindExplicitRegistrationResponse
	)

	chain := map[string]any{"trust_chain": []string{"a.b.c", "d.e.f"}, "peer_trust_chain": []string{"g.h.i"}}

	testCases := []struct {
		name   string
		kind   StatementKind
		typ    string
		mutate func(claims map[string]any)
		header map[string]any
		err    string
	}{
		{name: "ShouldAcceptARequest", kind: request, typ: TypeEntityStatement},
		{name: "ShouldAcceptARequestWithBothChainHeaders", kind: request, typ: TypeEntityStatement, header: chain},
		{name: "ShouldAcceptARequestWithAnAudArrayOfOne", kind: request, typ: TypeEntityStatement, mutate: testSet("aud", []string{"https://op.example"})},
		{name: "ShouldRefuseARequestWithTheTypOfAResponse", kind: request, typ: TypeExplicitRegistrationResponse, err: "'typ'"},
		{name: "ShouldRefuseARequestWhichIsNotAnEntityConfiguration", kind: request, typ: TypeEntityStatement, mutate: testSet("iss", "https://other.example"), err: "'iss'"},
		{name: "ShouldRefuseARequestWithoutAud", kind: request, typ: TypeEntityStatement, mutate: testDelete("aud"), err: "'aud'"},
		{name: "ShouldRefuseARequestWithTwoAudValues", kind: request, typ: TypeEntityStatement, mutate: testSet("aud", []string{"https://op.example", "https://other.example"}), err: "'aud'"},
		{name: "ShouldRefuseARequestWithAnEmptyAudArray", kind: request, typ: TypeEntityStatement, mutate: testSet("aud", []string{}), err: "'aud'"},
		{name: "ShouldRefuseARequestWithAnAudWhichIsNotAnEntityIdentifier", kind: request, typ: TypeEntityStatement, mutate: testSet("aud", "op"), err: "'aud'"},
		{name: "ShouldRefuseARequestWithAnAudWhichIsNotAString", kind: request, typ: TypeEntityStatement, mutate: testSet("aud", 1), err: "'aud'"},
		{name: "ShouldRefuseARequestWithoutAuthorityHints", kind: request, typ: TypeEntityStatement, mutate: testDelete("authority_hints"), err: "'authority_hints'"},
		{name: "ShouldRefuseARequestWithoutMetadata", kind: request, typ: TypeEntityStatement, mutate: testDelete("metadata"), err: "'metadata'"},
		{name: "ShouldRefuseARequestWithoutRelyingPartyMetadata", kind: request, typ: TypeEntityStatement, mutate: testSet("metadata", map[string]any{"federation_entity": map[string]any{}}), err: "'metadata'"},
		{name: "ShouldRefuseARequestWithoutJWKS", kind: request, typ: TypeEntityStatement, mutate: testDelete("jwks"), err: "'jwks'"},
		{name: "ShouldRefuseARequestWithATrustAnchor", kind: request, typ: TypeEntityStatement, mutate: testSet("trust_anchor", "https://edugain.org"), err: "'trust_anchor'"},
		{name: "ShouldRefuseARequestWithATrustChainHeaderWhichIsNotAnArray", kind: request, typ: TypeEntityStatement, header: map[string]any{"trust_chain": "a.b.c"}, err: "'trust_chain'"},
		{name: "ShouldRefuseARequestWithAnEmptyTrustChainHeader", kind: request, typ: TypeEntityStatement, header: map[string]any{"trust_chain": []string{}}, err: "'trust_chain'"},
		{name: "ShouldRefuseARequestWithAnEmptyPeerTrustChainHeader", kind: request, typ: TypeEntityStatement, header: map[string]any{"peer_trust_chain": []string{}}, err: "'peer_trust_chain'"},
		{name: "ShouldRefuseARequestWithATrustChainHeaderOfNumbers", kind: request, typ: TypeEntityStatement, header: map[string]any{"trust_chain": []int{1}}, err: "'trust_chain'"},

		{name: "ShouldAcceptAResponse", kind: response, typ: TypeExplicitRegistrationResponse},
		{name: "ShouldAcceptAResponseWithoutJWKS", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testDelete("jwks")},
		{name: "ShouldAcceptAResponseWithAJWKSWithoutKeys", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("jwks", map[string]any{"keys": []any{}})},
		{name: "ShouldRefuseAResponseWithAJWKSWhichIsNotValid", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("jwks", map[string]any{"keys": "a"}), err: "'jwks'"},
		{name: "ShouldRefuseAResponseWithTheTypOfARequest", kind: response, typ: TypeEntityStatement, err: "'typ'"},
		{name: "ShouldRefuseAResponseWithoutAud", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testDelete("aud"), err: "'aud'"},
		{name: "ShouldRefuseAResponseWithTwoAudValues", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("aud", []string{"https://rp.sunet.se", "https://other.example"}), err: "'aud'"},
		{name: "ShouldRefuseAResponseWithAnAudWhichIsNotTheSubject", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("aud", "https://other.example"), err: "'aud'"},
		{name: "ShouldRefuseAResponseWithoutATrustAnchor", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testDelete("trust_anchor"), err: "'trust_anchor'"},
		{name: "ShouldRefuseAResponseWithATrustAnchorWhichDoesNotUseHTTPS", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_anchor", "http://edugain.org"), err: "'trust_anchor'"},
		{name: "ShouldRefuseAResponseWithATrustAnchorWhichIsNotAString", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_anchor", []string{"https://edugain.org"}), err: "'trust_anchor'"},
		{name: "ShouldRefuseAResponseWithoutAuthorityHints", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testDelete("authority_hints"), err: "'authority_hints'"},
		{name: "ShouldRefuseAResponseWithTwoAuthorityHints", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("authority_hints", []string{"https://edugain.org/federation", "https://other.example"}), err: "'authority_hints'"},
		{name: "ShouldRefuseAResponseWithoutMetadata", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testDelete("metadata"), err: "'metadata'"},
		{name: "ShouldRefuseAResponseWithoutRelyingPartyMetadata", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("metadata", map[string]any{"federation_entity": map[string]any{}}), err: "'metadata'"},
		{name: "ShouldAcceptAResponseWithBothChainHeaders", kind: response, typ: TypeExplicitRegistrationResponse, header: chain},
		{name: "ShouldRefuseAResponseWithTrustMarks", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_marks", []any{}), err: "'trust_marks'"},
		{name: "ShouldRefuseAResponseWithTrustAnchorHints", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_anchor_hints", []string{"https://edugain.org"}), err: "'trust_anchor_hints'"},
		{name: "ShouldRefuseAResponseWithTrustMarkIssuers", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_mark_issuers", map[string]any{}), err: "'trust_mark_issuers'"},
		{name: "ShouldRefuseAResponseWithTrustMarkOwners", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("trust_mark_owners", map[string]any{}), err: "'trust_mark_owners'"},
		{name: "ShouldRefuseAResponseWithConstraints", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("constraints", map[string]any{"max_path_length": 1}), err: "'constraints'"},
		{name: "ShouldRefuseAResponseWithAMetadataPolicy", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("metadata_policy", map[string]any{}), err: "'metadata_policy'"},
		{name: "ShouldRefuseAResponseWithMetadataPolicyCrit", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("metadata_policy_crit", []string{"regexp"}), err: "'metadata_policy_crit'"},
		{name: "ShouldRefuseAResponseWithASourceEndpoint", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSet("source_endpoint", "https://op.example/fetch"), err: "'source_endpoint'"},
		{name: "ShouldRefuseAResponseOfAnIssuerAboutItselfWithTrustMarks", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSetAll(map[string]any{"iss": "https://rp.sunet.se", "trust_marks": []any{}}), err: "'trust_marks'"},
		{name: "ShouldRefuseAResponseOfAnIssuerAboutItselfWithASourceEndpoint", kind: response, typ: TypeExplicitRegistrationResponse, mutate: testSetAll(map[string]any{"iss": "https://rp.sunet.se", "source_endpoint": "https://op.example/fetch"}), err: "'source_endpoint'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := testFigure6(t, key)

			if tc.kind == request {
				claims["aud"] = "https://op.example"
			} else {
				claims["iss"] = "https://op.example"
				claims["aud"] = "https://rp.sunet.se"
				claims["trust_anchor"] = "https://edugain.org"
			}

			if tc.mutate != nil {
				tc.mutate(claims)
			}

			compact := testSignStatement(t, key, tc.typ, claims, tc.header)

			statement, err := ParseEntityStatement(compact, tc.kind, testOptions(1516239122))

			if tc.err == "" {
				require.NoError(t, err)
				require.NotNil(t, statement)

				assert.Len(t, statement.Audience, 1)

				if tc.header != nil {
					assert.Equal(t, []string{"a.b.c", "d.e.f"}, statement.TrustChainHeader())
					assert.Equal(t, []string{"g.h.i"}, statement.PeerTrustChainHeader())
				}

				if tc.kind == response {
					assert.Equal(t, "https://edugain.org", statement.TrustAnchor)
				}

				return
			}

			assert.Nil(t, statement)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidTrustChain)
			assert.NotErrorIs(t, err, ErrInvalidRequest)
			assert.Contains(t, testErrorDescription(t, err), tc.err)
		})
	}

	t.Run("ShouldRefuseAnEntityStatementAsEitherKindOfRegistration", func(t *testing.T) {
		compact := testSignStatement(t, key, TypeEntityStatement, testFigure6(t, key), nil)

		for _, kind := range []StatementKind{request, response} {
			statement, err := ParseEntityStatement(compact, kind, testOptions(1516239122))

			assert.Nil(t, statement)
			assert.ErrorIs(t, err, ErrInvalidTrustChain)
		}
	})

	t.Run("ShouldReturnACopyOfTheChainHeaders", func(t *testing.T) {
		claims := testFigure6(t, key)
		claims["aud"] = "https://op.example"

		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, claims, chain), request, testOptions(1516239122))
		require.NoError(t, err)

		statement.TrustChainHeader()[0] = "x"
		statement.PeerTrustChainHeader()[0] = "x"

		assert.Equal(t, []string{"a.b.c", "d.e.f"}, statement.TrustChainHeader())
		assert.Equal(t, []string{"g.h.i"}, statement.PeerTrustChainHeader())
	})
}

func TestVerifySignature(t *testing.T) {
	subject, issuer := testECKey(t, elliptic.P256()), testECKey(t, elliptic.P256())

	t.Run("ShouldVerifyAnEntityConfigurationWithItsOwnJWKS", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, subject, TypeEntityStatement, testFigure6(t, subject), nil), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		assert.False(t, statement.verified())
		require.NoError(t, statement.VerifySignature(statement.JWKS))
		assert.True(t, statement.verified())
	})

	t.Run("ShouldVerifyASubordinateStatementWithTheSetOfTheIssuer", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, issuer, TypeEntityStatement, testFigure29(t, subject), nil), KindEntityStatement, testOptions(1568310947))
		require.NoError(t, err)

		err = statement.VerifySignature(statement.JWKS)

		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidTrustChain)
		assert.NotErrorIs(t, err, ErrInvalidRequest)
		assert.False(t, statement.verified())

		require.NoError(t, statement.VerifySignature(testJWKS(t, issuer)))
		assert.True(t, statement.verified())

		require.Error(t, statement.VerifySignature(statement.JWKS))
		assert.True(t, statement.verified())
	})

	t.Run("ShouldRefuseAKeyUnderAnotherKid", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, subject, TypeEntityStatement, testFigure6(t, subject), nil), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		keys := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: subject.Public(), KeyID: "k2"}}}

		assert.ErrorIs(t, statement.VerifySignature(keys), ErrInvalidTrustChain)
		assert.ErrorIs(t, statement.VerifySignature(nil), ErrInvalidTrustChain)
		assert.False(t, statement.verified())
	})

	t.Run("ShouldRefuseATamperedPayload", func(t *testing.T) {
		claims := testFigure6(t, subject)

		compact := testSignStatement(t, subject, TypeEntityStatement, claims, nil)

		claims["authority_hints"] = []string{"https://evil.example"}

		tampered := testSignStatement(t, issuer, TypeEntityStatement, claims, nil)

		segments, other := strings.Split(compact, "."), strings.Split(tampered, ".")
		segments[1] = other[1]

		statement, err := ParseEntityStatement(strings.Join(segments, "."), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		assert.Equal(t, []string{"https://evil.example"}, statement.AuthorityHints)
		assert.ErrorIs(t, statement.VerifySignature(statement.JWKS), ErrInvalidTrustChain)
		assert.False(t, statement.verified())
	})
}

func TestEntityStatementClaims(t *testing.T) {
	key, owner := testECKey(t, elliptic.P256()), testECKey(t, elliptic.P256())

	mark := testSignStatement(t, key, TypeTrustMark, map[string]any{"trust_mark_type": "https://tm.example/a"}, nil)

	configuration := testFigure6(t, key)
	configuration["trust_anchor_hints"] = []string{"https://edugain.org"}
	configuration["trust_marks"] = []any{map[string]any{"trust_mark_type": "https://tm.example/a", "trust_mark": mark}}
	configuration["trust_mark_issuers"] = map[string]any{"https://tm.example/a": []string{"https://tmi.example"}, "https://tm.example/b": []string{}}
	configuration["trust_mark_owners"] = map[string]any{"https://tm.example/a": map[string]any{"sub": "https://tmo.example", "jwks": map[string]any{"keys": []any{testJWK(t, owner.Public(), "o1")}}}}
	configuration["crit"] = []string{"x"}
	configuration["x"] = map[string]any{"a": []any{1, "b", nil}}
	configuration["jti"] = "7l2lncFdY6SlhNia"

	subordinate := testFigure29(t, key)
	subordinate["constraints"] = map[string]any{
		"max_path_length":      0,
		"naming_constraints":   map[string]any{"permitted": []string{".example.com"}, "excluded": []string{}},
		"allowed_entity_types": []string{},
	}
	subordinate["metadata_policy_crit"] = []string{"regexp"}
	subordinate["metadata"] = map[string]any{"federation_entity": map[string]any{}, "openid_provider": map[string]any{"n": json.RawMessage(`1.50`)}}

	empty := testFigure6(t, key)
	empty["trust_marks"] = []any{}
	empty["metadata"] = map[string]any{}

	epoch := testFigure6(t, key)
	epoch["iat"] = 1

	request := testFigure6(t, key)
	request["aud"] = []string{"https://op.example"}

	response := testFigure6(t, key)
	response["iss"] = "https://op.example"
	response["aud"] = "https://rp.sunet.se"
	response["trust_anchor"] = "https://edugain.org"

	delete(response, "jwks")

	testCases := []struct {
		name   string
		kind   StatementKind
		typ    string
		claims map[string]any
		now    int64
	}{
		{"ShouldRoundTripAnEntityConfiguration", KindEntityStatement, TypeEntityStatement, configuration, 1516239122},
		{"ShouldRoundTripASubordinateStatement", KindEntityStatement, TypeEntityStatement, subordinate, 1568310947},
		{"ShouldRoundTripEmptyValues", KindEntityStatement, TypeEntityStatement, empty, 1516239122},
		{"ShouldRoundTripAnIatOfOne", KindEntityStatement, TypeEntityStatement, epoch, 1516239122},
		{"ShouldRoundTripARequest", KindExplicitRegistrationRequest, TypeEntityStatement, request, 1516239122},
		{"ShouldRoundTripAResponse", KindExplicitRegistrationResponse, TypeExplicitRegistrationResponse, response, 1516239122},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions(tc.now)
			opts.CriticalClaims = []string{"x"}

			first, err := ParseEntityStatement(testSignStatement(t, key, tc.typ, tc.claims, nil), tc.kind, opts)
			require.NoError(t, err)

			second, err := ParseEntityStatement(testSignStatement(t, key, tc.typ, first.claims(), nil), tc.kind, opts)
			require.NoError(t, err)

			assert.Contains(t, first.claims(), "iat")
			assert.Contains(t, first.claims(), "exp")

			a, b := *first, *second
			a.compact, a.jws, a.raw, b.compact, b.jws, b.raw = "", nil, nil, "", nil, nil

			assert.Equal(t, a, b)
		})
	}

	t.Run("ShouldNotLetExtraOverrideADefinedClaim", func(t *testing.T) {
		statement, err := ParseEntityStatement(testSignStatement(t, key, TypeEntityStatement, testFigure6(t, key), nil), KindEntityStatement, testOptions(1516239122))
		require.NoError(t, err)

		statement.Extra = map[string]json.RawMessage{
			"iss":             json.RawMessage(`"https://evil.example"`),
			"exp":             json.RawMessage(`9999999999`),
			"metadata_policy": json.RawMessage(`{}`),
			"trust_anchor":    json.RawMessage(`"https://evil.example"`),
			"aud":             json.RawMessage(`"https://evil.example"`),
			"jti":             json.RawMessage(`"a"`),
		}

		claims := statement.claims()

		assert.Equal(t, "https://rp.sunet.se", claims["iss"])
		assert.Equal(t, int64(1516843822), claims["exp"])
		assert.NotContains(t, claims, "metadata_policy")
		assert.NotContains(t, claims, "trust_anchor")
		assert.NotContains(t, claims, "aud")
		assert.Equal(t, json.RawMessage(`"a"`), claims["jti"])
	})
}

func testFigure6(t *testing.T, key *ecdsa.PrivateKey) (claims map[string]any) {
	t.Helper()

	return map[string]any{
		"iss": "https://rp.sunet.se",
		"sub": "https://rp.sunet.se",
		"iat": 1516239022,
		"exp": 1516843822,
		"metadata": map[string]any{
			"openid_relying_party": map[string]any{
				"application_type":          "web",
				"redirect_uris":             []string{"https://rp.sunet.se/callback"},
				"organization_name":         "SUNET",
				"logo_uri":                  "https://www.sunet.se/sunet/images/32x32.png",
				"grant_types":               []string{"authorization_code", "implicit"},
				"signed_jwks_uri":           "https://rp.sunet.se/signed_jwks.jose",
				"jwks_uri":                  "https://rp.sunet.se/jwks.json",
				"client_registration_types": []string{"automatic"},
			},
		},
		"jwks":            map[string]any{"keys": []any{testJWK(t, key.Public(), "k1")}},
		"authority_hints": []string{"https://edugain.org/federation"},
	}
}

func testFigure29(t *testing.T, key *ecdsa.PrivateKey) (claims map[string]any) {
	t.Helper()

	return map[string]any{
		"iss":             "https://edugain.org",
		"sub":             "https://sunet.se",
		"exp":             1568397247,
		"iat":             1568310847,
		"source_endpoint": "https://edugain.org/federation_fetch_endpoint",
		"jwks":            map[string]any{"keys": []any{testJWK(t, key.Public(), "k1")}},
		"metadata": map[string]any{
			"federation_entity": map[string]any{"organization_name": "SUNET"},
		},
		"metadata_policy": map[string]any{
			"openid_provider": map[string]any{
				"subject_types_supported": map[string]any{"value": []string{"pairwise"}},
				"token_endpoint_auth_methods_supported": map[string]any{
					"default":     []string{"private_key_jwt"},
					"subset_of":   []string{"private_key_jwt", "client_secret_jwt"},
					"superset_of": []string{"private_key_jwt"},
				},
			},
		},
	}
}

func testOptions(now int64) (opts *Options) {
	return &Options{Clock: testClockFunc(func() time.Time { return time.Unix(now, 0) })}
}

func testSet(name string, value any) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) { claims[name] = value }
}

func testSetAll(values map[string]any) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) {
		maps.Copy(claims, values)
	}
}

func testDelete(name string) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) { delete(claims, name) }
}

func testRename(name, to string) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) {
		claims[to] = claims[name]

		delete(claims, name)
	}
}

func testSignStatement(t *testing.T, key *ecdsa.PrivateKey, typ string, claims any, header map[string]any) (compact string) {
	t.Helper()

	signer, err := NewStaticSigner(jose.JSONWebKey{Key: key, KeyID: "k1"})
	require.NoError(t, err)

	compact, err = Sign(t.Context(), signer, typ, claims, header)
	require.NoError(t, err)

	return compact
}

func testJWK(t *testing.T, key any, kid string) (jwk map[string]any) {
	t.Helper()

	data, err := jose.MarshalJSONWebKey(jose.JSONWebKey{Key: key, KeyID: kid}, jose.WithLimits(jose.Limits{MinRSAModulusBits: 1024}))
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(data, &jwk))

	return jwk
}

func testJWKS(t *testing.T, key *ecdsa.PrivateKey) (keys *jose.JSONWebKeySet) {
	t.Helper()

	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1"}}}
}
