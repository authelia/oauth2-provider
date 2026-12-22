// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/elliptic"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestTrustMarkStatusResponse(t *testing.T) {
	const (
		issuerID       = "https://www.agid.gov.it"
		now      int64 = 1759897995
	)

	issuer, attacker := testNewEntity(t, issuerID), testNewEntity(t, testAttacker)

	issued := func(by string) string {
		return testSignToken(t, issuer, TypeTrustMark, map[string]any{claimIssuer: by, claimSubject: "https://rp.example.it/spid", claimTrustMarkType: "https://www.spid.gov.it/certification/rp", claimIssuedAt: now - 100})
	}

	mark := issued(issuerID)

	base := func(mutate ...func(claims map[string]any)) map[string]any {
		claims := map[string]any{claimIssuer: issuerID, claimIssuedAt: now, claimTrustMark: mark, claimStatus: StatusActive}

		for _, m := range mutate {
			m(claims)
		}

		return claims
	}

	for _, figure := range []struct {
		name   string
		text   string
		issued int64
		status string
	}{
		{"ShouldRoundTripFigure36", testFigure36, 1759897995, StatusActive},
		{"ShouldRoundTripFigure37", testFigure37, 1759898057, StatusRevoked},
	} {
		t.Run(figure.name, func(t *testing.T) {
			claims := testFigureClaims(t, figure.text)

			figureMark, ok := claims[claimTrustMark].(string)
			require.True(t, ok)
			require.Len(t, strings.Split(figureMark, "."), 3)

			response, err := VerifyTrustMarkStatusResponse(testSignToken(t, issuer, TypeTrustMarkStatusResponse, claims), issuerID, figureMark, issuer.public(), testOptions(figure.issued))
			require.NoError(t, err)

			assert.Equal(t, &TrustMarkStatusResponse{Issuer: issuerID, IssuedAt: figure.issued, TrustMark: figureMark, Status: figure.status}, response)

			compact, err := SignTrustMarkStatusResponse(t.Context(), testEntitySigner(t, issuer), response.Issuer, response.TrustMark, response.Status, nil)
			require.NoError(t, err)

			assert.Equal(t, map[string]any{headerAlgorithm: "ES256", headerType: TypeTrustMarkStatusResponse, headerKeyID: issuer.kid}, testDecodeSegment(t, compact, 0))
			assert.ElementsMatch(t, []string{claimIssuer, claimIssuedAt, claimTrustMark, claimStatus}, slices.Collect(maps.Keys(testDecodeSegment(t, compact, 1))))

			again, err := VerifyTrustMarkStatusResponse(compact, issuerID, figureMark, issuer.public(), nil)
			require.NoError(t, err)

			assert.InDelta(t, time.Now().Unix(), again.IssuedAt, 5)

			again.IssuedAt = response.IssuedAt

			assert.Equal(t, response, again)
		})
	}

	testCases := []struct {
		name   string
		typ    string
		claims map[string]any
		status string
		err    string
	}{
		{"ShouldAcceptTheResponse", TypeTrustMarkStatusResponse, base(), StatusActive, ""},
		{"ShouldPreserveEveryStatusOfTheSpecification", TypeTrustMarkStatusResponse, base(testSet(claimStatus, StatusInvalid)), "invalid", ""},
		{"ShouldPreserveTheStatusExpired", TypeTrustMarkStatusResponse, base(testSet(claimStatus, StatusExpired)), "expired", ""},
		{"ShouldPreserveAStatusWhichIsNotKnown", TypeTrustMarkStatusResponse, base(testSet(claimStatus, "suspended")), "suspended", ""},
		{"ShouldPreserveTheCaseOfAStatus", TypeTrustMarkStatusResponse, base(testSet(claimStatus, "Active")), "Active", ""},
		{"ShouldPreserveTheSpaceOfAStatus", TypeTrustMarkStatusResponse, base(testSet(claimStatus, "active ")), "active ", ""},
		{"ShouldAcceptATrustMarkWhichIsNotAJWT", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, "mark"), testSet(claimStatus, StatusInvalid)), StatusInvalid, ""},
		{"ShouldIgnoreOtherClaims", TypeTrustMarkStatusResponse, base(testSet("other", 1), testSet(claimSubject, testAttacker)), StatusActive, ""},
		{"ShouldAcceptAnExpiryWhichIsNotPast", TypeTrustMarkStatusResponse, base(testSet(claimExpiresAt, now+1)), StatusActive, ""},

		{"ShouldRefuseTheTypeOfATrustMark", TypeTrustMark, base(), "", "'typ'"},
		{"ShouldRefuseTheTypeOfAResolveResponse", TypeResolveResponse, base(), "", "'typ'"},
		{"ShouldRefuseTheTypeOfASignedJWKSet", TypeJWKSet, base(), "", "'typ'"},
		{"ShouldRefuseTheMediaType", MediaTypeTrustMarkStatusResponse, base(), "", "'typ'"},
		{"ShouldRefuseWithoutAStatus", TypeTrustMarkStatusResponse, base(testDelete(claimStatus)), "", "'status' of the Trust Mark status response is absent"},
		{"ShouldRefuseAStatusWhichIsEmpty", TypeTrustMarkStatusResponse, base(testSet(claimStatus, "")), "", "'status'"},
		{"ShouldRefuseAStatusWhichIsNotAString", TypeTrustMarkStatusResponse, base(testSet(claimStatus, true)), "", "'status'"},
		{"ShouldRefuseAStatusWhichIsAnArray", TypeTrustMarkStatusResponse, base(testSet(claimStatus, []string{StatusActive})), "", "'status'"},
		{"ShouldRefuseWithoutATrustMark", TypeTrustMarkStatusResponse, base(testDelete(claimTrustMark)), "", "'trust_mark' of the Trust Mark status response is absent"},
		{"ShouldRefuseATrustMarkWhichIsEmpty", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, "")), "", "'trust_mark'"},
		{"ShouldRefuseATrustMarkWhichIsNotAString", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, []string{mark})), "", "'trust_mark'"},
		{"ShouldRefuseWithoutAnIssuer", TypeTrustMarkStatusResponse, base(testDelete(claimIssuer)), "", "'iss' of the Trust Mark status response is absent"},
		{"ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", TypeTrustMarkStatusResponse, base(testSet(claimIssuer, "issuer")), "", "'iss'"},
		{"ShouldRefuseAnIssuerWhichIsAnotherEntity", TypeTrustMarkStatusResponse, base(testSet(claimIssuer, testAttacker)), "", "'iss' of the Trust Mark status response is not the Entity Identifier of the issuer"},
		{"ShouldRefuseAnIssuerWhichDiffersByATrailingSlash", TypeTrustMarkStatusResponse, base(testSet(claimIssuer, issuerID+"/")), "", "'iss'"},
		{"ShouldRefuseAnIssuerWhichIsAnArray", TypeTrustMarkStatusResponse, base(testSet(claimIssuer, []string{issuerID})), "", "'iss'"},
		{"ShouldRefuseAnotherTrustMarkOfTheIssuer", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, issued(issuerID))), "", "'trust_mark' of the Trust Mark status response is not the Trust Mark"},
		{"ShouldRefuseATrustMarkWithOneMoreCharacter", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, mark+"A")), "", "'trust_mark'"},
		{"ShouldRefuseATrustMarkCutShort", TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, mark[:len(mark)-1])), "", "'trust_mark'"},
		{"ShouldRefuseATimeIssuedOfZero", TypeTrustMarkStatusResponse, base(testSet(claimIssuedAt, 0)), "", "'iat'"},
		{"ShouldRefuseATimeIssuedBeforeTheEpoch", TypeTrustMarkStatusResponse, base(testSet(claimIssuedAt, -1)), "", "'iat'"},
		{"ShouldRefuseWithoutATimeIssued", TypeTrustMarkStatusResponse, base(testDelete(claimIssuedAt)), "", "'iat' of the Trust Mark status response is absent"},
		{"ShouldRefuseATimeIssuedInTheFuture", TypeTrustMarkStatusResponse, base(testSet(claimIssuedAt, now+11)), "", "in the future"},
		{"ShouldRefuseAnExpiredResponse", TypeTrustMarkStatusResponse, base(testSet(claimExpiresAt, now)), "", "in the past"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			asked := mark

			if tc.err == "" {
				asked = tc.claims[claimTrustMark].(string)
			}

			response, err := VerifyTrustMarkStatusResponse(testSignToken(t, issuer, tc.typ, tc.claims), issuerID, asked, issuer.public(), testOptions(now))

			if tc.err != "" {
				assert.Nil(t, response)
				testAssertRefused(t, err, ErrInvalidTrustChain, tc.err)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, &TrustMarkStatusResponse{Issuer: issuerID, IssuedAt: now, TrustMark: tc.claims[claimTrustMark].(string), Status: tc.status}, response)
			assert.Equal(t, tc.status == "active", response.Status == StatusActive)
		})
	}

	t.Run("ShouldRefuseAResponseAboutAnotherTrustMarkOrFromAnotherIssuer", func(t *testing.T) {
		other := issued(issuerID)
		require.NotEqual(t, mark, other)

		compact := testSignToken(t, issuer, TypeTrustMarkStatusResponse, base(testSet(claimTrustMark, other)))

		response, err := VerifyTrustMarkStatusResponse(compact, issuerID, mark, issuer.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'trust_mark'")

		response, err = VerifyTrustMarkStatusResponse(compact, issuerID, other, issuer.public(), testOptions(now))
		require.NoError(t, err)
		assert.Equal(t, other, response.TrustMark)

		response, err = VerifyTrustMarkStatusResponse(testSignToken(t, attacker, TypeTrustMarkStatusResponse, base()), testAttacker, mark, attacker.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'iss'")
	})

	t.Run("ShouldRefuseParametersWhichAreNotUsable", func(t *testing.T) {
		compact := testSignToken(t, issuer, TypeTrustMarkStatusResponse, base())

		testCases := []struct {
			name   string
			issuer string
			mark   string
		}{
			{"ShouldRefuseNoIssuer", "", mark},
			{"ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", "issuer", mark},
			{"ShouldRefuseAnIssuerWithAFragment", issuerID + "#a", mark},
			{"ShouldRefuseNoTrustMark", issuerID, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				response, err := VerifyTrustMarkStatusResponse(compact, tc.issuer, tc.mark, issuer.public(), testOptions(now))

				assert.Nil(t, response)
				testAssertCode(t, err, ErrServerError)
			})
		}
	})

	t.Run("ShouldRefuseAResponseWhichTheIssuerDidNotSign", func(t *testing.T) {
		response, err := VerifyTrustMarkStatusResponse(testSignToken(t, attacker, TypeTrustMarkStatusResponse, base()), issuerID, mark, issuer.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signed with a key which is not known")

		named := &testEntity{id: issuerID, kid: issuer.kid, key: attacker.key}

		response, err = VerifyTrustMarkStatusResponse(testSignToken(t, named, TypeTrustMarkStatusResponse, base()), issuerID, mark, issuer.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signature is not valid")

		for _, set := range []*jose.JSONWebKeySet{nil, {}} {
			response, err = VerifyTrustMarkStatusResponse(testSignToken(t, issuer, TypeTrustMarkStatusResponse, base()), issuerID, mark, set, testOptions(now))
			assert.Nil(t, response)
			testAssertCode(t, err, ErrServerError)
		}
	})

	t.Run("ShouldAcceptAResponseOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		for _, length := range []int{262144, 262145} {
			compact, signer := testTokenOfLength(t, issuer, TypeTrustMarkStatusResponse, base(), length)

			response, err := VerifyTrustMarkStatusResponse(compact, issuerID, mark, signer.public(), testOptions(now))

			if length == 262144 {
				require.NoError(t, err)
				assert.Equal(t, StatusActive, response.Status)
			} else {
				assert.Nil(t, response)
				testAssertRefused(t, err, ErrInvalidTrustChain, "larger than is permitted")
			}
		}
	})

	t.Run("ShouldSignAResponseOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		sign := func(kid, pad int) (string, error) {
			return SignTrustMarkStatusResponse(t.Context(), testEntitySigner(t, testEntityWithKid(issuer, kid)), issuerID, mark+strings.Repeat("A", pad), StatusActive, nil)
		}

		compact, kid, pad := testPadToLength(t, 262144, sign)

		response, err := VerifyTrustMarkStatusResponse(compact, issuerID, mark+strings.Repeat("A", pad), testEntityWithKid(issuer, kid).public(), nil)
		require.NoError(t, err)
		assert.Equal(t, StatusActive, response.Status)

		compact, err = sign(kid, pad+1)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "larger than is permitted")
	})

	t.Run("ShouldRefuseToSign", func(t *testing.T) {
		signer := testEntitySigner(t, issuer)

		testCases := []struct{ name, issuer, mark, status string }{
			{"ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", "issuer", mark, StatusActive},
			{"ShouldRefuseNoTrustMark", issuerID, "", StatusActive},
			{"ShouldRefuseATrustMarkWhichIsNotAJWT", issuerID, "mark", StatusInvalid},
			{"ShouldRefuseATrustMarkOfAnotherIssuer", issuerID, issued(testAttacker), StatusActive},
			{"ShouldRefuseNoStatus", issuerID, mark, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignTrustMarkStatusResponse(t.Context(), signer, tc.issuer, tc.mark, tc.status, nil)

				assert.Empty(t, compact)
				testAssertCode(t, err, ErrServerError)
			})
		}

		compact, err := SignTrustMarkStatusResponse(t.Context(), nil, issuerID, mark, StatusActive, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)

		compact, err = SignTrustMarkStatusResponse(t.Context(), signer, issuerID, mark, "suspended", nil)
		require.NoError(t, err)

		response, err := VerifyTrustMarkStatusResponse(compact, issuerID, mark, issuer.public(), nil)
		require.NoError(t, err)
		assert.Equal(t, "suspended", response.Status)
	})

	t.Run("ShouldRefuseEveryOtherJWT", func(t *testing.T) {
		entity := testNewEntity(t, issuerID)
		opts := testOptions(now)
		at := testSetAll(map[string]any{claimIssuedAt: now, claimExpiresAt: now + 100})
		key := testJWK(t, testECKey(t, elliptic.P256()).Public(), "a")
		expiring := maps.Clone(key)

		expiring[claimExpiresAt] = now + 100

		configuration := entity.configuration(t, nil, at)
		trustMark := testSignToken(t, entity, TypeTrustMark, map[string]any{claimIssuer: issuerID, claimSubject: issuerID, claimTrustMarkType: "https://www.agid.gov.it/mark", claimIssuedAt: now})

		tokens := map[string]string{
			"Entity Statement":    configuration,
			"Trust Mark":          trustMark,
			"delegation":          testSignToken(t, entity, TypeTrustMarkDelegation, map[string]any{claimIssuer: issuerID, claimSubject: issuerID, claimTrustMarkType: "https://www.agid.gov.it/mark", claimIssuedAt: now}),
			"signed JWK Set":      testSignToken(t, entity, TypeJWKSet, map[string]any{claimIssuer: issuerID, claimSubject: issuerID, claimIssuedAt: now, jwkSetKeys: []any{key}}),
			"historical keys JWT": testSignToken(t, entity, TypeJWKSet, map[string]any{claimIssuer: issuerID, claimIssuedAt: now, jwkSetKeys: []any{expiring}}),
			"resolve response": testSignToken(t, entity, TypeResolveResponse, map[string]any{
				claimIssuer: issuerID, claimSubject: issuerID, claimIssuedAt: now, claimExpiresAt: now + 100,
				claimMetadata: map[string]any{}, claimTrustChain: []string{configuration},
			}),
			"Trust Mark status response": testSignToken(t, entity, TypeTrustMarkStatusResponse, map[string]any{claimIssuer: issuerID, claimIssuedAt: now, claimTrustMark: trustMark, claimStatus: StatusActive}),
		}

		parsers := map[string]func(compact string) error{
			"Entity Statement": func(compact string) error {
				_, err := ParseEntityStatement(compact, KindEntityStatement, opts)

				return err
			},
			"Trust Mark": func(compact string) error {
				_, err := ParseTrustMark(compact, opts)

				return err
			},
			"signed JWK Set": func(compact string) error {
				_, _, err := VerifySignedJWKS(compact, issuerID, entity.public(), opts)

				return err
			},
			"historical keys JWT": func(compact string) error {
				_, err := VerifyHistoricalKeys(compact, issuerID, entity.public(), opts)

				return err
			},
			"resolve response": func(compact string) error {
				_, err := VerifyResolveResponse(compact, issuerID, issuerID, "", entity.public(), opts)

				return err
			},
			"Trust Mark status response": func(compact string) error {
				_, err := VerifyTrustMarkStatusResponse(compact, issuerID, trustMark, entity.public(), opts)

				return err
			},
		}

		for parser, parse := range parsers {
			for token, compact := range tokens {
				if err := parse(compact); token == parser {
					assert.NoError(t, err, "the %s is refused as itself", token)
				} else {
					assert.Error(t, err, "the %s is accepted as a %s", token, parser)
				}
			}
		}
	})
}

// testFigure36 is Figure 36 of OpenID Federation 1.0, with the line breaks within its strings removed.
const testFigure36 = `{
  "iss": "https://www.agid.gov.it",
  "trust_mark": "eyJ0eXAiOiJ0cnVzdC1tYXJrK2p3dCIsImFsZyI6IlJTMjU2Iiwia2lkIjoia29zR20yd3VaaDlER21OeEF0a3VPNDBwUGpwTDMtakNmMU4tcVBPLVllVSJ9.eyJpc3MiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdCIsInN1YiI6Imh0dHBzOi8vcnAuZXhhbXBsZS5pdC9zcGlkIiwiaWF0IjoxNTc5NjIxMTYwLCJ0cnVzdF9tYXJrX3R5cGUiOiJodHRwczovL3d3dy5zcGlkLmdvdi5pdC9jZXJ0aWZpY2F0aW9uL3JwIiwibG9nb191cmkiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdC90aGVtZXMvY3VzdG9tL2FnaWQvbG9nby5zdmciLCJyZWYiOiJodHRwczovL2RvY3MuaXRhbGlhLml0L2RvY3Mvc3BpZC1jaWUtb2lkYy1kb2NzL2l0L3ZlcnNpb25lLWNvcnJlbnRlLyJ9.L_pSh1InEiFAcs3E-1HBM7fNZYwF5ru3UGA_8yc80dGS3sszfA_sbj4AoW_zAJWQBdZpjxnHBBmybYXFrfZBcqxcedsrvUYrmbt1nPYxbUE54fRRoZK-sJmVqh1GzSan5nOmkxuAtMinU8k_-aWnPWj83sYe2AzT2mMgkXiz8zhda3jZm8hoxZ4jR6B0YAvbMlq2pPWO5OWKdZhiFRMSprwh0GYluQkK0j1aLNMGXD3keMJd2zEoWX9D7w2fXShAA48W3cNhuXyBVnCoum1K4IWK3s_fx4nIkp6W-V4jCBOpxp7Yo8LZ30o_xpEOzGTIECGWVR86azOAlwVC8XSiAA",
  "iat": 1759897995,
  "status": "active"
}`

// testFigure37 is Figure 37 of OpenID Federation 1.0, with the line breaks within its strings removed.
const testFigure37 = `{
  "iss": "https://www.agid.gov.it",
  "trust_mark": "eyJ0eXAiOiJ0cnVzdC1tYXJrK2p3dCIsImFsZyI6IlJTMjU2Iiwia2lkIjoia29zR20yd3VaaDlER21OeEF0a3VPNDBwUGpwTDMtakNmMU4tcVBPLVllVSJ9.eyJpc3MiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdCIsInN1YiI6Imh0dHBzOi8vcnAuZXhhbXBsZS5pdC9zcGlkIiwiaWF0IjoxNTc5NjIxMTYwLCJ0cnVzdF9tYXJrX3R5cGUiOiJodHRwczovL3d3dy5zcGlkLmdvdi5pdC9jZXJ0aWZpY2F0aW9uL3JwIiwibG9nb191cmkiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdC90aGVtZXMvY3VzdG9tL2FnaWQvbG9nby5zdmciLCJyZWYiOiJodHRwczovL2RvY3MuaXRhbGlhLml0L2RvY3Mvc3BpZC1jaWUtb2lkYy1kb2NzL2l0L3ZlcnNpb25lLWNvcnJlbnRlLyJ9.L_pSh1InEiFAcs3E-1HBM7fNZYwF5ru3UGA_8yc80dGS3sszfA_sbj4AoW_zAJWQBdZpjxnHBBmybYXFrfZBcqxcedsrvUYrmbt1nPYxbUE54fRRoZK-sJmVqh1GzSan5nOmkxuAtMinU8k_-aWnPWj83sYe2AzT2mMgkXiz8zhda3jZm8hoxZ4jR6B0YAvbMlq2pPWO5OWKdZhiFRMSprwh0GYluQkK0j1aLNMGXD3keMJd2zEoWX9D7w2fXShAA48W3cNhuXyBVnCoum1K4IWK3s_fx4nIkp6W-V4jCBOpxp7Yo8LZ30o_xpEOzGTIECGWVR86azOAlwVC8XSiAA",
  "iat": 1759898057,
  "status": "revoked"
}`
