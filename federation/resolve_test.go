// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestResolveResponse(t *testing.T) {
	const (
		resolverID       = "https://resolver.spid.gov.it"
		subjectID        = "https://op.example.it/spid"
		anchorID         = "https://swamid.se"
		markType         = "https://www.spid.gov.it/certification/op/"
		selfID           = "https://rp.example.org"
		now        int64 = 1516239022
		expires    int64 = 1516843822
	)

	wall := time.Now().Unix()

	resolver, subject, anchor, attacker := testNewEntity(t, resolverID), testNewEntity(t, subjectID), testNewEntity(t, anchorID), testNewEntity(t, testAttacker)

	at := func(exp int64) func(claims map[string]any) {
		return testSetAll(map[string]any{claimIssuedAt: now - 100, claimExpiresAt: exp})
	}

	chain := func(exp int64) []string {
		return []string{subject.configuration(t, anchor, at(exp)), anchor.subordinate(t, subject, at(exp))}
	}

	mark := func(sub, embedded string, exp int64, mutate ...func(claims map[string]any)) map[string]any {
		claims := map[string]any{claimIssuer: testAttacker, claimSubject: sub, claimTrustMarkType: embedded, claimIssuedAt: now - 100}

		if exp != 0 {
			claims[claimExpiresAt] = exp
		}

		for _, m := range mutate {
			m(claims)
		}

		return map[string]any{claimTrustMarkType: markType, claimTrustMark: testSignToken(t, attacker, TypeTrustMark, claims)}
	}

	delegated := func(exp int64) func(claims map[string]any) {
		claims := map[string]any{claimIssuer: anchorID, claimSubject: testAttacker, claimTrustMarkType: markType, claimIssuedAt: now - 100}

		if exp != 0 {
			claims[claimExpiresAt] = exp
		}

		return testSet(claimDelegation, testSignToken(t, anchor, TypeTrustMarkDelegation, claims))
	}

	valid := func(mutate ...func(r *ResolveResponse)) *ResolveResponse {
		r := &ResolveResponse{
			Issuer: resolverID, Subject: subjectID, IssuedAt: wall - 10, ExpiresAt: wall + 600,
			Metadata:   Metadata{EntityTypeOpenIDProvider: {"issuer": subjectID}},
			TrustChain: chain(wall + 600),
		}

		for _, m := range mutate {
			m(r)
		}

		return r
	}

	base := func(mutate ...func(claims map[string]any)) map[string]any {
		claims := map[string]any{
			claimIssuer:     resolverID,
			claimSubject:    subjectID,
			claimIssuedAt:   now,
			claimExpiresAt:  expires,
			claimMetadata:   map[string]any{EntityTypeOpenIDProvider: map[string]any{"issuer": subjectID}},
			claimTrustChain: chain(expires),
		}

		for _, m := range mutate {
			m(claims)
		}

		return claims
	}

	parse := func(claims map[string]any) (*ResolveResponse, error) {
		return VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, claims), resolverID, subjectID, "", resolver.public(), testOptions(now))
	}

	t.Run("ShouldRoundTripFigure34", func(t *testing.T) {
		figure := testFigureClaims(t, testFigure34)

		response, err := parse(figure)
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'trust_chain'")

		figure[claimTrustChain] = chain(expires)

		response, err = parse(figure)
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'trust_marks'")

		marks, ok := figure[claimTrustMarks].([]any)
		require.True(t, ok)
		require.Len(t, marks, 1)

		entry, ok := marks[0].(map[string]any)
		require.True(t, ok)

		cut, ok := entry[claimTrustMark].(string)
		require.True(t, ok)
		require.True(t, strings.HasSuffix(cut, "..."))

		entry[claimTrustMark] = strings.TrimSuffix(cut, "...")

		response, err = parse(figure)
		require.NoError(t, err)

		assert.Equal(t, resolverID, response.Issuer)
		assert.Equal(t, subjectID, response.Subject)
		assert.Equal(t, now, response.IssuedAt)
		assert.Equal(t, expires, response.ExpiresAt)
		assert.Equal(t, figure[claimTrustChain], response.TrustChain)
		assert.Equal(t, []TrustMarkEntry{{Type: markType, TrustMark: strings.TrimSuffix(cut, "...")}}, response.TrustMarks)
		assert.Nil(t, response.Audience)
		assert.JSONEq(t, encodeJSON(t, figure[claimMetadata]), encodeJSON(t, response.Metadata))
		assert.Equal(t, []any{"legal@example.it", "technical@example.it"}, response.Metadata[EntityTypeOpenIDProvider]["contacts"])

		compact, err := SignResolveResponse(t.Context(), testEntitySigner(t, resolver), response, nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "expired")

		response.IssuedAt, response.ExpiresAt, response.TrustChain = wall-10, wall+600, chain(wall+600)

		compact, err = SignResolveResponse(t.Context(), testEntitySigner(t, resolver), response, nil)
		require.NoError(t, err)

		assert.Equal(t, map[string]any{headerAlgorithm: "ES256", headerType: TypeResolveResponse, headerKeyID: resolver.kid}, testDecodeSegment(t, compact, 0))
		assert.ElementsMatch(t,
			[]string{claimIssuer, claimSubject, claimIssuedAt, claimExpiresAt, claimMetadata, claimTrustChain, claimTrustMarks},
			slices.Collect(maps.Keys(testDecodeSegment(t, compact, 1))))

		again, err := VerifyResolveResponse(compact, resolverID, subjectID, "", resolver.public(), nil)
		require.NoError(t, err)

		assert.Equal(t, response, again)
	})

	testCases := []struct {
		name   string
		typ    string
		claims map[string]any
		err    string
	}{
		{"ShouldAcceptTheResponse", TypeResolveResponse, base(), ""},
		{"ShouldAcceptAnExpiryBeforeTheTrustChainExpires", TypeResolveResponse, base(testSet(claimTrustChain, chain(expires+1))), ""},
		{"ShouldAcceptTheEntityConfigurationOfTheTrustAnchorInTheTrustChain", TypeResolveResponse, base(testSet(claimTrustChain, append(chain(expires), anchor.configuration(t, nil, at(expires))))), ""},
		{"ShouldAcceptATrustMarkWhichDoesNotExpire", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(subjectID, markType, 0)})), ""},
		{"ShouldAcceptATrustMarkWhichExpiresWithTheResponse", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(subjectID, markType, expires)})), ""},
		{"ShouldAcceptATrustMarkWhoseDelegationExpiresBeforeTheResponse", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(subjectID, markType, 0, delegated(expires-1))})), ""},
		{"ShouldAcceptNoTrustMarks", TypeResolveResponse, base(testSet(claimTrustMarks, []any{})), ""},
		{"ShouldAcceptEmptyMetadata", TypeResolveResponse, base(testSet(claimMetadata, map[string]any{})), ""},
		{"ShouldIgnoreOtherClaims", TypeResolveResponse, base(testSet("other", 1)), ""},

		{"ShouldRefuseTheTypeOfAnEntityStatement", TypeEntityStatement, base(), "'typ'"},
		{"ShouldRefuseTheTypeOfATrustMarkStatusResponse", TypeTrustMarkStatusResponse, base(), "'typ'"},
		{"ShouldRefuseTheTypeOfAnExplicitRegistrationResponse", TypeExplicitRegistrationResponse, base(), "'typ'"},
		{"ShouldRefuseTheMediaType", MediaTypeResolveResponse, base(), "'typ'"},
		{"ShouldRefuseWithoutAnIssuer", TypeResolveResponse, base(testDelete(claimIssuer)), "'iss' of the resolve response is absent"},
		{"ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", TypeResolveResponse, base(testSet(claimIssuer, "resolver")), "'iss'"},
		{"ShouldRefuseAnIssuerWhichIsAnotherResolver", TypeResolveResponse, base(testSet(claimIssuer, testAttacker)), "'iss' of the resolve response is not the Entity Identifier of the resolver"},
		{"ShouldRefuseAnIssuerWhichDiffersByATrailingSlash", TypeResolveResponse, base(testSet(claimIssuer, resolverID+"/")), "'iss'"},
		{"ShouldRefuseAnIssuerWhichIsAnArray", TypeResolveResponse, base(testSet(claimIssuer, []string{resolverID})), "'iss'"},
		{"ShouldRefuseATimeIssuedOfZero", TypeResolveResponse, base(testSet(claimIssuedAt, 0)), "'iat'"},
		{"ShouldRefuseATimeIssuedBeforeTheEpoch", TypeResolveResponse, base(testSet(claimIssuedAt, -1)), "'iat'"},
		{"ShouldRefuseAnAudienceWhenTheRequestWasNotAuthenticated", TypeResolveResponse, base(testSet(claimAudience, selfID)), "'aud' of the resolve response is present"},
		{"ShouldRefuseWithoutASubject", TypeResolveResponse, base(testDelete(claimSubject)), "'sub' of the resolve response is absent"},
		{"ShouldRefuseWithoutATimeIssued", TypeResolveResponse, base(testDelete(claimIssuedAt)), "'iat' of the resolve response is absent"},
		{"ShouldRefuseATimeIssuedInTheFuture", TypeResolveResponse, base(testSet(claimIssuedAt, now+11)), "in the future"},
		{"ShouldRefuseWithoutAnExpiry", TypeResolveResponse, base(testDelete(claimExpiresAt)), "'exp' of the resolve response is absent"},
		{"ShouldRefuseAnExpiredResponse", TypeResolveResponse, base(testSet(claimExpiresAt, now)), "in the past"},
		{"ShouldRefuseWithoutMetadata", TypeResolveResponse, base(testDelete(claimMetadata)), "'metadata' of the resolve response is absent"},
		{"ShouldRefuseMetadataWhichIsNotAnObject", TypeResolveResponse, base(testSet(claimMetadata, []any{})), "'metadata'"},
		{"ShouldRefuseMetadataWithAParameterWhichIsNull", TypeResolveResponse, base(testSet(claimMetadata, map[string]any{EntityTypeOpenIDProvider: map[string]any{"issuer": nil}})), "'metadata'"},
		{"ShouldRefuseWithoutATrustChain", TypeResolveResponse, base(testDelete(claimTrustChain)), "'trust_chain' of the resolve response is absent"},
		{"ShouldRefuseATrustChainWhichIsNotAnArrayOfStrings", TypeResolveResponse, base(testSet(claimTrustChain, []any{1})), "'trust_chain'"},
		{"ShouldRefuseATrustChainWithoutStatements", TypeResolveResponse, base(testSet(claimTrustChain, []string{})), "'trust_chain'"},
		{"ShouldRefuseATrustChainWithMoreStatementsThanArePermitted", TypeResolveResponse, base(testSet(claimTrustChain, slices.Repeat([]string{"a"}, 14))), "'trust_chain'"},
		{"ShouldRefuseATrustChainWithAStatementWhichDoesNotParse", TypeResolveResponse, base(testSet(claimTrustChain, []string{chain(expires)[0], "a.b.c"})), "'trust_chain'"},
		{"ShouldRefuseATrustChainWithATrustMarkInPlaceOfAStatement", TypeResolveResponse, base(testSet(claimTrustChain, []string{mark(subjectID, markType, 0)[claimTrustMark].(string)})), "'trust_chain'"},
		{"ShouldRefuseATrustChainWhichDoesNotBeginWithAnEntityConfiguration", TypeResolveResponse, base(testSet(claimTrustChain, chain(expires)[1:])), "'trust_chain'"},
		{"ShouldRefuseATrustChainWhichIsNotLinked", TypeResolveResponse, base(testSet(claimTrustChain, []string{chain(expires)[0], anchor.subordinate(t, attacker, at(expires))})), "'trust_chain'"},
		{"ShouldRefuseASubjectWhichIsAnotherEntity", TypeResolveResponse, base(testSet(claimSubject, testAttacker)), "'sub' of the resolve response is not the Entity Identifier of the Entity"},
		{"ShouldRefuseASubjectAndATrustChainWhichAreBothOfAnotherEntity", TypeResolveResponse, base(testSet(claimSubject, testAttacker), testSet(claimTrustChain, []string{attacker.configuration(t, anchor, at(expires)), anchor.subordinate(t, attacker, at(expires))})), "'sub'"},
		{"ShouldRefuseATrustChainOfAnotherSubject", TypeResolveResponse, base(testSet(claimTrustChain, []string{attacker.configuration(t, anchor, at(expires)), anchor.subordinate(t, attacker, at(expires))})), "'trust_chain' of the resolve response is not the Trust Chain of the Entity of its Claim 'sub'"},
		{"ShouldRefuseAnExpiryAfterTheTrustChainExpires", TypeResolveResponse, base(testSet(claimTrustChain, chain(expires-1))), "'exp' of the resolve response is later"},
		{"ShouldRefuseAnExpiryAfterOneStatementOfTheTrustChainExpires", TypeResolveResponse, base(testSet(claimTrustChain, []string{chain(expires)[0], chain(expires - 1)[1]})), "'exp' of the resolve response is later"},
		{"ShouldRefuseAnExpiryAfterATrustMarkExpires", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(subjectID, markType, 0), mark(subjectID, markType, expires-1)})), "'exp' of the resolve response is later"},
		{"ShouldRefuseATrustMarkOfAnotherSubject", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(testAttacker, markType, 0)})), "'trust_marks'"},
		{"ShouldRefuseATrustMarkOfAnotherTypeThanItsEntry", TypeResolveResponse, base(testSet(claimTrustMarks, []any{mark(subjectID, markType+"other", 0)})), "'trust_marks'"},
		{"ShouldRefuseATrustMarkWhichIsNotAJWT", TypeResolveResponse, base(testSet(claimTrustMarks, []any{map[string]any{claimTrustMarkType: markType, claimTrustMark: "mark"}})), "'trust_marks'"},
		{"ShouldRefuseTrustMarksWhichAreNotAnArray", TypeResolveResponse, base(testSet(claimTrustMarks, mark(subjectID, markType, 0))), "'trust_marks'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			response, err := VerifyResolveResponse(testSignToken(t, resolver, tc.typ, tc.claims), resolverID, subjectID, "", resolver.public(), testOptions(now))

			if tc.err != "" {
				assert.Nil(t, response)
				testAssertRefused(t, err, ErrInvalidTrustChain, tc.err)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, resolverID, response.Issuer)
			assert.Equal(t, subjectID, response.Subject)
			assert.Equal(t, tc.claims[claimTrustChain], response.TrustChain)
		})
	}

	t.Run("ShouldNotValidateTheTrustChain", func(t *testing.T) {
		forged := &testEntity{id: anchorID, kid: anchor.kid, key: attacker.key}

		raw := []string{subject.configuration(t, anchor, at(expires)), forged.subordinate(t, subject, at(expires))}

		response, err := parse(base(testSet(claimTrustChain, raw), testSet(claimMetadata, map[string]any{EntityTypeOpenIDProvider: map[string]any{"issuer": testAttacker}})))
		require.NoError(t, err)

		assert.Equal(t, raw, response.TrustChain)

		validated, err := ValidateTrustChain(response.TrustChain, []TrustAnchor{anchor.trusted()}, testOptions(now))
		assert.Nil(t, validated)
		testAssertCode(t, err, ErrInvalidTrustChain)
	})

	t.Run("ShouldRefuseAResponseWhichTheResolverDidNotSign", func(t *testing.T) {
		response, err := VerifyResolveResponse(testSignToken(t, attacker, TypeResolveResponse, base()), resolverID, subjectID, "", resolver.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signed with a key which is not known")

		named := &testEntity{id: resolverID, kid: resolver.kid, key: attacker.key}

		response, err = VerifyResolveResponse(testSignToken(t, named, TypeResolveResponse, base()), resolverID, subjectID, "", resolver.public(), testOptions(now))
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "signature is not valid")

		response, err = VerifyResolveResponse(testSignToken(t, subject, TypeResolveResponse, base()), resolverID, subjectID, "", subject.public(), testOptions(now))
		require.NoError(t, err)
		assert.Equal(t, resolverID, response.Issuer)

		for _, set := range []*jose.JSONWebKeySet{nil, {}} {
			response, err = VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, base()), resolverID, subjectID, "", set, testOptions(now))
			assert.Nil(t, response)
			testAssertCode(t, err, ErrServerError)
		}
	})

	t.Run("ShouldAcceptAResponseOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		for _, length := range []int{1048576, 1048577} {
			compact, signer := testTokenOfLength(t, resolver, TypeResolveResponse, base(), length)

			response, err := VerifyResolveResponse(compact, resolverID, subjectID, "", signer.public(), testOptions(now))

			if length == 1048576 {
				require.NoError(t, err)
				assert.Equal(t, subjectID, response.Subject)
			} else {
				assert.Nil(t, response)
				testAssertRefused(t, err, ErrInvalidTrustChain, "larger than is permitted")
			}
		}
	})

	t.Run("ShouldSignAResponseOfTheSizeWhichIsPermittedAndRefuseOneByteMore", func(t *testing.T) {
		response := valid()

		sign := func(kid, pad int) (string, error) {
			response.Metadata[EntityTypeOpenIDProvider]["pad"] = strings.Repeat("a", pad)

			return SignResolveResponse(t.Context(), testEntitySigner(t, testEntityWithKid(resolver, kid)), response, nil)
		}

		compact, kid, pad := testPadToLength(t, 1048576, sign)

		parsed, err := VerifyResolveResponse(compact, resolverID, subjectID, "", testEntityWithKid(resolver, kid).public(), nil)
		require.NoError(t, err)
		assert.Equal(t, subjectID, parsed.Subject)

		compact, err = sign(kid, pad+1)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "larger than is permitted")
	})

	t.Run("ShouldUseTheClockSkewAndTakeTheTimeOnce", func(t *testing.T) {
		calls := 0

		opts := &Options{ClockSkew: time.Minute, Clock: testClockFunc(func() time.Time {
			calls++

			return time.Unix(expires+59, 0)
		})}

		response, err := VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, base()), resolverID, subjectID, "", resolver.public(), opts)
		require.NoError(t, err)

		assert.Equal(t, expires, response.ExpiresAt)
		assert.Equal(t, 1, calls)

		opts.Clock = testClockFunc(func() time.Time { return time.Unix(expires+60, 0) })

		response, err = VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, base()), resolverID, subjectID, "", resolver.public(), opts)
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "in the past")
	})

	t.Run("ShouldNotShareMemory", func(t *testing.T) {
		response := valid(func(r *ResolveResponse) {
			r.TrustMarks, r.Audience = []TrustMarkEntry{testMarkEntry(t, mark(subjectID, markType, 0))}, []string{selfID}
		})

		before := encodeJSON(t, response)

		compact, err := SignResolveResponse(t.Context(), testEntitySigner(t, resolver), response, nil)
		require.NoError(t, err)

		assert.Equal(t, before, encodeJSON(t, response))

		again, err := VerifyResolveResponse(compact, resolverID, subjectID, selfID, resolver.public(), nil)
		require.NoError(t, err)

		assert.Equal(t, response, again)

		again.TrustChain[0], again.TrustMarks[0].Type, again.Audience[0] = "", "", ""
		again.Metadata[EntityTypeOpenIDProvider]["issuer"] = ""

		assert.Equal(t, before, encodeJSON(t, response))

		third, err := VerifyResolveResponse(compact, resolverID, subjectID, selfID, resolver.public(), nil)
		require.NoError(t, err)

		assert.Equal(t, response, third)
	})

	t.Run("ShouldSignTheAudienceAsAString", func(t *testing.T) {
		compact, err := SignResolveResponse(t.Context(), testEntitySigner(t, resolver), valid(func(r *ResolveResponse) { r.Audience = []string{selfID} }), nil)
		require.NoError(t, err)

		assert.Equal(t, selfID, testDecodeSegment(t, compact, 1)[claimAudience])

		response, err := VerifyResolveResponse(compact, resolverID, subjectID, selfID, resolver.public(), nil)
		require.NoError(t, err)
		assert.Equal(t, []string{selfID}, response.Audience)

		response, err = VerifyResolveResponse(compact, resolverID, subjectID, "", resolver.public(), nil)
		assert.Nil(t, response)
		testAssertRefused(t, err, ErrInvalidTrustChain, "'aud'")
	})

	t.Run("ShouldBoundTheExpiryByTheKeysOfTheTrustChainWhenSigningOnly", func(t *testing.T) {
		listed := func(exp int64) func(claims map[string]any) {
			return testSet(claimJWKS, map[string]any{jwkSetKeys: []any{testKeyWith(t, subject.key.Public(), subject.kid, map[string]any{claimExpiresAt: exp})}})
		}

		raw := func(exp int64) []string {
			return []string{subject.configuration(t, anchor, at(wall+600)), anchor.subordinate(t, subject, at(wall+600), listed(exp))}
		}

		signer := testEntitySigner(t, resolver)

		compact, err := SignResolveResponse(t.Context(), signer, valid(func(r *ResolveResponse) { r.TrustChain = raw(wall + 600) }), nil)
		require.NoError(t, err)
		assert.NotEmpty(t, compact)

		compact, err = SignResolveResponse(t.Context(), signer, valid(func(r *ResolveResponse) { r.TrustChain = raw(wall + 599) }), nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
		assert.Contains(t, err.Error(), "later than the expiry")

		claims := map[string]any{
			claimIssuer: resolverID, claimSubject: subjectID, claimIssuedAt: wall - 10, claimExpiresAt: wall + 600,
			claimMetadata: map[string]any{}, claimTrustChain: raw(wall + 599),
		}

		response, err := VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, claims), resolverID, subjectID, "", resolver.public(), nil)
		require.NoError(t, err)
		assert.Equal(t, wall+600, response.ExpiresAt)
	})

	t.Run("ShouldSign", func(t *testing.T) {
		signer := testEntitySigner(t, resolver)

		testCases := []struct {
			name     string
			response *ResolveResponse
		}{
			{"ShouldSignTheResponse", valid()},
			{"ShouldSignAResponseIssuedNow", valid(func(r *ResolveResponse) { r.IssuedAt = wall })},
			{"ShouldSignATrustMarkWhichExpiresWithTheResponse", valid(func(r *ResolveResponse) {
				r.TrustMarks = []TrustMarkEntry{testMarkEntry(t, mark(subjectID, markType, wall+600))}
			})},
			{"ShouldSignATrustMarkWhoseDelegationExpiresWithTheResponse", valid(func(r *ResolveResponse) {
				r.TrustMarks = []TrustMarkEntry{testMarkEntry(t, mark(subjectID, markType, 0, delegated(wall+600)))}
			})},
			{"ShouldSignATrustMarkWhoseDelegationDoesNotExpire", valid(func(r *ResolveResponse) {
				r.TrustMarks = []TrustMarkEntry{testMarkEntry(t, mark(subjectID, markType, 0, delegated(0)))}
			})},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignResolveResponse(t.Context(), signer, tc.response, nil)
				require.NoError(t, err)

				response, err := VerifyResolveResponse(compact, resolverID, subjectID, "", resolver.public(), nil)
				require.NoError(t, err)

				assert.Equal(t, tc.response, response)
			})
		}
	})

	t.Run("ShouldRefuseToSign", func(t *testing.T) {
		signer := testEntitySigner(t, resolver)

		marked := func(entry map[string]any) func(r *ResolveResponse) {
			return func(r *ResolveResponse) { r.TrustMarks = []TrustMarkEntry{testMarkEntry(t, entry)} }
		}

		listed := func(members map[string]any) func(claims map[string]any) {
			return testSet(claimJWKS, map[string]any{jwkSetKeys: []any{
				testKeyWith(t, subject.key.Public(), subject.kid, members), testJWK(t, attacker.key.Public(), attacker.kid),
			}})
		}

		testCases := []struct {
			name     string
			response *ResolveResponse
			err      string
		}{
			{"ShouldRefuseNoResponse", nil, "nil"},
			{"ShouldRefuseATrustChainWhoseVerifyingKeyExpired", valid(func(r *ResolveResponse) {
				r.TrustChain[1] = anchor.subordinate(t, subject, at(wall+600), listed(map[string]any{claimExpiresAt: wall - 60}))
			}), "names no key"},
			{"ShouldRefuseATrustChainWhoseVerifyingKeyIsRevoked", valid(func(r *ResolveResponse) {
				r.TrustChain[1] = anchor.subordinate(t, subject, at(wall+600), listed(map[string]any{claimRevoked: map[string]any{claimRevokedAt: wall - 60}}))
			}), "names no key"},
			{"ShouldRefuseATrustChainWhoseTrustAnchorDoesNotPublishTheVerifyingKey", valid(func(r *ResolveResponse) {
				r.TrustChain = append(r.TrustChain, anchor.configuration(t, nil, at(wall+600), testSet(claimJWKS, attacker.jwks(t))))
			}), "names no key"},
			{"ShouldRefuseAnExpiryAfterTheTrustChainExpires", valid(func(r *ResolveResponse) { r.ExpiresAt = wall + 601 }), "later than the expiry"},
			{"ShouldRefuseAnExpiryAfterAStatementExpires", valid(func(r *ResolveResponse) { r.TrustChain[1] = chain(wall + 599)[1] }), "later than the expiry"},
			{"ShouldRefuseAnExpiryAfterATrustMarkExpires", valid(marked(mark(subjectID, markType, wall+599))), "later than the expiry"},
			{"ShouldRefuseAnExpiryAfterTheDelegationOfATrustMarkExpires", valid(marked(mark(subjectID, markType, 0, delegated(wall+599)))), "later than the expiry"},
			{"ShouldRefuseAnExpiryAfterTheDelegationOfATrustMarkWhichExpiresLater", valid(marked(mark(subjectID, markType, wall+600, delegated(wall+599)))), "later than the expiry"},
			{"ShouldRefuseADelegationWhichIsNotAJWT", valid(marked(mark(subjectID, markType, 0, testSet(claimDelegation, "delegation")))), "'delegation'"},
			{"ShouldRefuseADelegationWhichIsNotAString", valid(marked(mark(subjectID, markType, 0, testSet(claimDelegation, 1)))), "'delegation'"},
			{"ShouldRefuseATrustMarkOfAnotherSubject", valid(marked(mark(testAttacker, markType, 0))), "'trust_marks'"},
			{"ShouldRefuseATrustMarkOfAnotherTypeThanItsEntry", valid(marked(mark(subjectID, markType+"other", 0))), "'trust_marks'"},
			{"ShouldRefuseATrustChainOfAnotherSubject", valid(func(r *ResolveResponse) { r.Subject = testAttacker }), "'trust_chain'"},
			{"ShouldRefuseATrustChainWhichDoesNotParse", valid(func(r *ResolveResponse) { r.TrustChain[1] = "a.b.c" }), "'trust_chain'"},
			{"ShouldRefuseATrustChainWhichIsCutShort", valid(func(r *ResolveResponse) { r.TrustChain = r.TrustChain[1:] }), "'trust_chain'"},
			{"ShouldRefuseNoTrustChain", valid(func(r *ResolveResponse) { r.TrustChain = nil }), "'trust_chain'"},
			{"ShouldRefuseAnExpiredResponse", valid(func(r *ResolveResponse) { r.ExpiresAt = wall - 1 }), "expired"},
			{"ShouldRefuseAResponseWhichExpiresNow", valid(func(r *ResolveResponse) { r.ExpiresAt = wall }), "expired"},
			{"ShouldRefuseAnExpiredResponseOfAnExpiredTrustChain", valid(func(r *ResolveResponse) {
				r.IssuedAt, r.ExpiresAt, r.TrustChain = now, expires, chain(expires)
			}), "expired"},
			{"ShouldRefuseATimeIssuedInTheFuture", valid(func(r *ResolveResponse) { r.IssuedAt = wall + 300 }), "issued in the future"},
			{"ShouldRefuseNoTimeIssued", valid(func(r *ResolveResponse) { r.IssuedAt = 0 }), "issued"},
			{"ShouldRefuseATimeIssuedBeforeTheEpoch", valid(func(r *ResolveResponse) { r.IssuedAt = -1 }), "issued"},
			{"ShouldRefuseAnExpiryWhichIsNotAfterTheTimeIssued", valid(func(r *ResolveResponse) { r.IssuedAt, r.ExpiresAt = wall-10, wall-10 }), "expires no later"},
			{"ShouldRefuseNoMetadata", valid(func(r *ResolveResponse) { r.Metadata = nil }), "metadata"},
			{"ShouldRefuseMetadataWithAParameterWhichIsNull", valid(func(r *ResolveResponse) { r.Metadata[EntityTypeOpenIDProvider]["issuer"] = nil }), "'metadata'"},
			{"ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", valid(func(r *ResolveResponse) { r.Issuer = "resolver" }), "Entity Identifier"},
			{"ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", valid(func(r *ResolveResponse) { r.Subject = "" }), "Entity Identifier"},
			{"ShouldRefuseTwoAudiences", valid(func(r *ResolveResponse) { r.Audience = []string{selfID, testAttacker} }), "audience"},
			{"ShouldRefuseAnAudienceWhichIsNotAnEntityIdentifier", valid(func(r *ResolveResponse) { r.Audience = []string{"rp"} }), "'aud'"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := SignResolveResponse(t.Context(), signer, tc.response, nil)

				assert.Empty(t, compact)
				testAssertCode(t, err, ErrServerError)
				assert.Contains(t, err.Error(), tc.err)
			})
		}

		compact, err := SignResolveResponse(t.Context(), nil, valid(), nil)
		assert.Empty(t, compact)
		testAssertCode(t, err, ErrServerError)
	})
}

func TestResolveResponseExpected(t *testing.T) {
	const (
		resolverID       = "https://resolver.spid.gov.it"
		subjectID        = "https://op.example.it/spid"
		selfID           = "https://rp.example.org"
		now        int64 = 1516239022
		expires    int64 = 1516843822
	)

	resolver, subject, anchor := testNewEntity(t, resolverID), testNewEntity(t, subjectID), testNewEntity(t, "https://swamid.se")

	at := testSetAll(map[string]any{claimIssuedAt: now - 100, claimExpiresAt: expires})

	base := func() map[string]any {
		return map[string]any{
			claimIssuer:     resolverID,
			claimSubject:    subjectID,
			claimIssuedAt:   now,
			claimExpiresAt:  expires,
			claimMetadata:   map[string]any{},
			claimTrustChain: []string{subject.configuration(t, anchor, at), anchor.subordinate(t, subject, at)},
		}
	}

	t.Run("ShouldCompareTheAudienceWithTheCaller", func(t *testing.T) {
		testCases := []struct {
			name     string
			self     string
			audience any
			err      string
		}{
			{"ShouldAcceptNoAudienceForARequestWhichWasNotAuthenticated", "", nil, ""},
			{"ShouldAcceptNoAudienceForARequestWhichWasAuthenticated", selfID, nil, ""},
			{"ShouldAcceptTheCallerAsAString", selfID, selfID, ""},
			{"ShouldAcceptTheCallerAsAnArrayOfOne", selfID, []string{selfID}, ""},
			{"ShouldRefuseAnAudienceForARequestWhichWasNotAuthenticated", "", selfID, "'aud' of the resolve response is present"},
			{"ShouldRefuseAnAudienceWhichIsNotValidForARequestWhichWasNotAuthenticated", "", 1, "'aud'"},
			{"ShouldRefuseAnotherAudience", selfID, testAttacker, "'aud' of the resolve response is not the Entity Identifier of the party which made the request"},
			{"ShouldRefuseAnAudienceWhichDiffersByATrailingSlash", selfID, selfID + "/", "'aud'"},
			{"ShouldRefuseTheCallerBesideAnotherAudience", selfID, []string{selfID, testAttacker}, "'aud'"},
			{"ShouldRefuseTheCallerTwice", selfID, []string{selfID, selfID}, "'aud'"},
			{"ShouldRefuseNoAudiences", selfID, []string{}, "'aud'"},
			{"ShouldRefuseAnAudienceWhichIsNotAnEntityIdentifier", selfID, "rp", "'aud'"},
			{"ShouldRefuseAnAudienceWhichIsNotAString", selfID, 1, "'aud'"},
			{"ShouldRefuseAnAudienceWhichIsNull", selfID, json.RawMessage("null"), "'aud'"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				claims := base()

				if tc.audience != nil {
					claims[claimAudience] = tc.audience
				}

				response, err := VerifyResolveResponse(testSignToken(t, resolver, TypeResolveResponse, claims), resolverID, subjectID, tc.self, resolver.public(), testOptions(now))

				if tc.err != "" {
					assert.Nil(t, response)
					testAssertRefused(t, err, ErrInvalidTrustChain, tc.err)

					return
				}

				require.NoError(t, err)

				if tc.audience == nil {
					assert.Nil(t, response.Audience)
				} else {
					assert.Equal(t, []string{selfID}, response.Audience)
				}
			})
		}
	})

	t.Run("ShouldCompareTheResolverAndTheSubjectWithThoseWhichAreExpected", func(t *testing.T) {
		compact := testSignToken(t, resolver, TypeResolveResponse, base())

		testCases := []struct {
			name     string
			resolver string
			subject  string
			self     string
			code     *Error
			err      string
		}{
			{"ShouldRefuseAnotherResolver", testAttacker, subjectID, "", ErrInvalidTrustChain, "'iss'"},
			{"ShouldRefuseAnotherSubject", resolverID, testAttacker, "", ErrInvalidTrustChain, "'sub'"},
			{"ShouldRefuseTheResolverAndTheSubjectExchanged", subjectID, resolverID, "", ErrInvalidTrustChain, "'iss'"},
			{"ShouldRefuseNoResolver", "", subjectID, "", ErrServerError, ""},
			{"ShouldRefuseAResolverWhichIsNotAnEntityIdentifier", "resolver", subjectID, "", ErrServerError, ""},
			{"ShouldRefuseNoSubject", resolverID, "", "", ErrServerError, ""},
			{"ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", resolverID, "http://op.example.it/spid", "", ErrServerError, ""},
			{"ShouldRefuseACallerWhichIsNotAnEntityIdentifier", resolverID, subjectID, "rp", ErrServerError, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				response, err := VerifyResolveResponse(compact, tc.resolver, tc.subject, tc.self, resolver.public(), testOptions(now))

				assert.Nil(t, response)
				testAssertCode(t, err, tc.code)

				if tc.err != "" {
					assert.Contains(t, testErrorDescription(t, err), tc.err)
				}
			})
		}
	})
}

func testMarkEntry(t *testing.T, entry map[string]any) (mark TrustMarkEntry) {
	t.Helper()

	var ok bool

	mark.Type, ok = entry[claimTrustMarkType].(string)
	require.True(t, ok)

	mark.TrustMark, ok = entry[claimTrustMark].(string)
	require.True(t, ok)

	return mark
}

// testFigure34 is Figure 34 of OpenID Federation 1.0, with the line breaks within its strings removed.
const testFigure34 = `{
  "iss": "https://resolver.spid.gov.it",
  "sub": "https://op.example.it/spid",
  "iat": 1516239022,
  "exp": 1516843822,
  "metadata": {
    "openid_provider": {
      "contacts": ["legal@example.it", "technical@example.it"],
      "logo_uri":
        "https://op.example.it/static/img/op-logo.svg",
      "op_policy_uri":
        "https://op.example.it/en/about-the-website/legal-information",
      "federation_registration_endpoint": "https://op.example.it/spid/fedreg",
      "authorization_endpoint":
        "https://op.example.it/spid/authorization",
      "token_endpoint": "https://op.example.it/spid/token",
      "response_types_supported": [
        "code",
        "code id_token",
        "token"
      ],
      "grant_types_supported": [
        "authorization_code",
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
      ],
      "subject_types_supported": ["pairwise"],
      "id_token_signing_alg_values_supported": ["RS256"],
      "issuer": "https://op.example.it/spid",
      "jwks": {
        "keys": [
          {
            "kty": "RSA",
            "use": "sig",
            "n": "1Ta-sE ...",
            "e": "AQAB",
            "kid": "FANFS3YnC9tjiCaivhWLVUJ3AxwGGz_98uRFaqMEEs"
          }
        ]
      }
    }
  },
  "trust_marks": [
    {"trust_mark_type": "https://www.spid.gov.it/certification/op/",
     "trust_mark":
       "eyJ0eXAiOiJ0cnVzdC1tYXJrK2p3dCIsImFsZyI6IlJTMjU2Iiwia2lkIjoiOHhzdUtXaVZmd1NnSG9mMVRlNE9VZGN5NHE3ZEpyS2ZGUmxPNXhoSElhMCJ9.eyJpc3MiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdCIsInN1YiI6Imh0dHBzOi8vb3AuZXhhbXBsZS5pdC9zcGlkIiwiaWF0IjoxNTc5NjIxMTYwLCJ0cnVzdF9tYXJrX3R5cGUiOiJodHRwczovL3d3dy5zcGlkLmdvdi5pdC9jZXJ0aWZpY2F0aW9uL29wLyIsImxvZ29fdXJpIjoiaHR0cHM6Ly93d3cuYWdpZC5nb3YuaXQvdGhlbWVzL2N1c3RvbS9hZ2lkL2xvZ28uc3ZnIiwicmVmIjoiaHR0cHM6Ly9kb2NzLml0YWxpYS5pdC9pdGFsaWEvc3BpZC9zcGlkLXJlZ29sZS10ZWNuaWNoZS1vaWRjL2l0L3N0YWJpbGUvaW5kZXguaHRtbCJ9.xyz-PDQ_..."
    }
  ],
  "trust_chain" : [
    "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims1NEhRdERpYnlHY3M5WldWTWZ2aUhm ...",
    "eyJhbGciOiJSUzI1NiIsImtpZCI6IkJYdmZybG5oQU11SFIwN2FqVW1BY0JS ...",
    "eyJhbGciOiJSUzI1NiIsImtpZCI6IkJYdmZybG5oQU11SFIwN2FqVW1BY0JS ..."
  ]
}`
