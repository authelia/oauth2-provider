// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testMarkIssuerID   = "https://tmi.example"
	testMarkIssuerHost = "tmi.example"
	testMarkOwnerID    = "https://tmo.example"
	testMarkListed     = "https://ta.example/marks/listed"
	testMarkOpen       = "https://ta.example/marks/open"
	testMarkUnlisted   = "https://ta.example/marks/unlisted"
	testMarkOwned      = "https://ta.example/marks/owned"
	testMarkFigure20   = "https://mushrooms.federation.example.com/openid_relying_party/private/under-age"
)

func TestParseTrustMark(t *testing.T) {
	f := federationtest.New(t)

	issuer := f.AddEntity("https://trustissuer.pinarolo.example.it")

	custom := &federation.Options{TrustMarkTypes: map[string][]string{testMarkFigure20: {"x+jwt"}}}

	testCases := []struct {
		name    string
		typ     string
		mutate  func(claims map[string]any)
		compact func(compact string) string
		opts    *federation.Options
		err     *federation.Error
		text    string
	}{
		{name: "ShouldAcceptFigure20"},
		{name: "ShouldAcceptOptionalClaims", mutate: func(claims map[string]any) {
			claims["exp"] = 1579624760
			claims["logo_uri"] = "https://vavuso.example.com/logo.svg"
			claims["ref"] = "https://vavuso.example.com/ref"
			claims["delegation"] = "a.b.c"
		}},
		{name: "ShouldRefuseMissingIssuer", mutate: testDelete("iss"), err: federation.ErrInvalidTrustChain, text: "'iss'"},
		{name: "ShouldRefuseMissingSubject", mutate: testDelete("sub"), err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseMissingType", mutate: testDelete("trust_mark_type"), err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseMissingIssuedAt", mutate: testDelete("iat"), err: federation.ErrInvalidTrustChain, text: "'iat'"},
		{name: "ShouldRefuseIssuerWhichIsNotAnEntityIdentifier", mutate: testPut("iss", "trustissuer"), err: federation.ErrInvalidTrustChain, text: "'iss'"},
		{name: "ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", mutate: testPut("sub", "http://vavuso.example.com/rp"), err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseTypeWhichIsEmpty", mutate: testPut("trust_mark_type", ""), err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseTypeWhichIsNotAString", mutate: testPut("trust_mark_type", []string{testMarkFigure20}), err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseIssuedAtWhichIsNotANumber", mutate: testPut("iat", "1579621160"), err: federation.ErrInvalidTrustChain, text: "'iat'"},
		{name: "ShouldRefuseExpiresAtWhichIsNotANumber", mutate: testPut("exp", "1579621160"), err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldRefuseExpiresAtWhichIsZero", mutate: testPut("exp", 0), err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldRefuseExpiresAtWhichIsNegative", mutate: testPut("exp", -5), err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldRefuseLogoWhichIsNotAString", mutate: testPut("logo_uri", 1), err: federation.ErrInvalidTrustChain, text: "'logo_uri'"},
		{name: "ShouldRefuseLogoWhichIsAScript", mutate: testPut("logo_uri", "javascript:alert(1)"), err: federation.ErrInvalidTrustChain, text: "'logo_uri'"},
		{name: "ShouldRefuseRefWhichIsNotAString", mutate: testPut("ref", []string{"https://vavuso.example.com/ref"}), err: federation.ErrInvalidTrustChain, text: "'ref'"},
		{name: "ShouldRefuseRefWhichIsAScript", mutate: testPut("ref", "javascript:alert(1)"), err: federation.ErrInvalidTrustChain, text: "'ref'"},
		{name: "ShouldRefuseDelegationWhichIsNotAString", mutate: testPut("delegation", map[string]any{"iss": testMarkOwnerID}), err: federation.ErrInvalidTrustChain, text: "'delegation'"},
		{name: "ShouldRefuseDelegationWhichIsEmpty", mutate: testPut("delegation", ""), err: federation.ErrInvalidTrustChain, text: "'delegation'"},
		{name: "ShouldRefuseTypeOfAnEntityStatement", typ: federation.TypeEntityStatement, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseTypeOfADelegation", typ: federation.TypeTrustMarkDelegation, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseMissingHeaderType", typ: "-", err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseOtherHeaderTypeWithoutOption", typ: "x+jwt", err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseHeaderTypeInAnotherCase", typ: "Trust-Mark+JWT", err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseHeaderTypeWithMediaTypePrefix", typ: "application/trust-mark+jwt", err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldAcceptOtherHeaderTypeWhichTheOptionListsForTheType", typ: "x+jwt", opts: custom},
		{name: "ShouldAcceptStandardHeaderTypeBesideTheOption", opts: custom},
		{name: "ShouldRefuseOtherHeaderTypeWhichTheOptionListsForAnotherType", typ: "x+jwt", opts: &federation.Options{TrustMarkTypes: map[string][]string{testMarkListed: {"x+jwt"}}}, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseOtherHeaderTypeWhichTheOptionDoesNotListForTheType", typ: "y+jwt", opts: custom, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseOtherHeaderTypeWithoutATypeOfTheTrustMark", typ: "x+jwt", opts: custom, mutate: testDelete("trust_mark_type"), err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseAlgorithmNone", compact: func(compact string) string {
			return testEncodeSegment(`{"alg":"none","typ":"trust-mark+jwt","kid":"k"}`) + "." + strings.Split(compact, ".")[1] + "."
		}, err: federation.ErrInvalidTrustChain, text: "'alg'"},
		{name: "ShouldRefuseAlgorithmWhichIsSymmetric", compact: func(compact string) string {
			return testEncodeSegment(`{"alg":"HS256","typ":"trust-mark+jwt","kid":"k"}`) + "." + strings.Split(compact, ".")[1] + ".AAAA"
		}, err: federation.ErrInvalidTrustChain, text: "'alg'"},
		{name: "ShouldRefuseTextWhichIsNotAJWS", compact: func(string) string { return "a.b" }, err: federation.ErrInvalidTrustChain},
		{name: "ShouldRefuseJWSWhichIsLargerThanIsPermitted", compact: func(compact string) string {
			return compact + strings.Repeat("A", 65536)
		}, err: federation.ErrInvalidTrustChain, text: "larger"},
		{name: "ShouldRefusePayloadWithADuplicateMemberName", compact: func(compact string) string {
			segments := strings.Split(compact, ".")

			return segments[0] + "." + testEncodeSegment(`{"iss":"https://a.example","iss":"https://b.example"}`) + "." + segments[2]
		}, err: federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := testFigure20Claims()

			if tc.mutate != nil {
				tc.mutate(claims)
			}

			var compact string

			switch tc.typ {
			case "":
				compact = testSignTyped(t, issuer, federation.TypeTrustMark, claims)
			case "-":
				compact = testSignUntyped(t, issuer, claims)
			default:
				compact = testSignTyped(t, issuer, tc.typ, claims)
			}

			if tc.compact != nil {
				compact = tc.compact(compact)
			}

			mark, err := federation.ParseTrustMark(compact, tc.opts)

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.ErrorContains(t, err, tc.text)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, "https://trustissuer.pinarolo.example.it", mark.Issuer)
			assert.Equal(t, "https://vavuso.example.com/rp", mark.Subject)
			assert.Equal(t, testMarkFigure20, mark.Type)
			assert.Equal(t, int64(1579621160), mark.IssuedAt)
			assert.Len(t, mark.Extra, 3)
			assert.JSONEq(t, `"Pinarolo Suillus luteus"`, string(mark.Extra["organization_name"]))
			assert.JSONEq(t, `"https://vavuso.example.com/policy"`, string(mark.Extra["policy_uri"]))
			assert.JSONEq(t, `"https://vavuso.example.com/tos"`, string(mark.Extra["tos_uri"]))

			if claims["exp"] == nil {
				assert.Equal(t, &federation.TrustMark{Issuer: mark.Issuer, Subject: mark.Subject, Type: mark.Type, IssuedAt: mark.IssuedAt, Extra: mark.Extra}, mark)

				return
			}

			assert.Equal(t, int64(1579624760), mark.ExpiresAt)
			assert.Equal(t, "https://vavuso.example.com/logo.svg", mark.LogoURI)
			assert.Equal(t, "https://vavuso.example.com/ref", mark.Ref)
			assert.Equal(t, "a.b.c", mark.Delegation)
		})
	}

	t.Run("ShouldRefuseOptionWhichAcceptsTheHeaderTypeOfAnotherJWT", func(t *testing.T) {
		compact := testSignTyped(t, issuer, federation.TypeTrustMark, testFigure20Claims())

		for _, typ := range []string{
			federation.TypeEntityStatement, federation.TypeTrustMarkDelegation, federation.TypeResolveResponse, federation.TypeJWKSet,
			federation.TypeTrustMarkStatusResponse, federation.TypeExplicitRegistrationResponse, "Entity-Statement+JWT", "application/entity-statement+jwt",
			"APPLICATION/resolve-response+jwt", "", "JWT", "jwt", "application/jwt",
		} {
			mark, err := federation.ParseTrustMark(compact, &federation.Options{TrustMarkTypes: map[string][]string{testMarkListed: {"x+jwt", typ}}})

			testAssertError(t, err, federation.ErrServerError)
			assert.Nil(t, mark, typ)
		}

		_, err := federation.ParseTrustMark(compact, &federation.Options{TrustMarkTypes: map[string][]string{testMarkListed: {"x+jwt", federation.TypeTrustMark, "y+jwt"}}})
		require.NoError(t, err)
	})

	t.Run("ShouldNotCompareTheTimesWithTheCurrentTime", func(t *testing.T) {
		claims := testFigure20Claims()

		claims["iat"], claims["exp"] = f.Now().Add(time.Hour).Unix(), f.Now().Add(2*time.Hour).Unix()

		_, err := federation.ParseTrustMark(testSignTyped(t, issuer, federation.TypeTrustMark, claims), f.Options())
		require.NoError(t, err)

		claims["iat"], claims["exp"] = 1579621160, 1579621161

		_, err = federation.ParseTrustMark(testSignTyped(t, issuer, federation.TypeTrustMark, claims), f.Options())
		require.NoError(t, err)
	})

	t.Run("ShouldNotShareMemoryBetweenResults", func(t *testing.T) {
		compact := testSignTyped(t, issuer, federation.TypeTrustMark, testFigure20Claims())

		first, err := federation.ParseTrustMark(compact, nil)
		require.NoError(t, err)

		copy(first.Extra["organization_name"], `"x"`)
		delete(first.Extra, "tos_uri")

		second, err := federation.ParseTrustMark(compact, nil)
		require.NoError(t, err)

		assert.JSONEq(t, `"Pinarolo Suillus luteus"`, string(second.Extra["organization_name"]))
		assert.Len(t, second.Extra, 3)
	})
}

func TestValidateTrustMark(t *testing.T) {
	m := testNewMarks(t)

	sibling := m.f.AddEntity("https://rp2.example", testAnchorID)

	skewed := func() *federation.Options {
		return &federation.Options{Clock: m.f, ClockSkew: 10 * time.Second}
	}

	testCases := []struct {
		name    string
		compact func(t *testing.T) string
		subject string
		opts    func() *federation.Options
		local   bool
		err     *federation.Error
		text    string
	}{
		{name: "ShouldAcceptTrustMarkOfAnIssuerWhichTheTrustAnchorLists", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed)
		}},
		{name: "ShouldAcceptTrustMarkWithoutAnExpiration", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))
		}},
		{name: "ShouldAcceptTypeWhichEveryEntityIssuesFromAnotherEntity", compact: func(t *testing.T) string {
			return m.mark(t, sibling, testLeafID, testMarkOpen)
		}},
		{name: "ShouldAcceptTrustMarkWhichTheTrustAnchorIssues", compact: func(t *testing.T) string {
			return m.mark(t, m.ta, testLeafID, testMarkOpen)
		}},
		{name: "ShouldRefuseTrustMarkOfAnotherSubject", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testIntermediateID, testMarkListed)
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseTrustMarkOfThePresenterForAnotherSubject", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed)
		}, subject: "https://rp2.example", local: true, err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseSubjectWhichDiffersByATrailingSlash", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID+"/", testMarkListed)
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseTrustMarkWhichExpired", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", m.f.Now().Add(-time.Hour).Unix()), testPut("exp", m.f.Now().Unix()))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldAcceptTrustMarkWhichExpiredWithinTheClockSkew", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", m.f.Now().Add(-5*time.Second).Unix()))
		}, opts: skewed},
		{name: "ShouldRefuseTrustMarkWhichExpiredBeforeTheClockSkew", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", m.f.Now().Add(-10*time.Second).Unix()))
		}, opts: skewed, local: true, err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldRefuseTrustMarkWhichIsIssuedInTheFuture", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", m.f.Now().Add(11*time.Second).Unix()))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iat'"},
		{name: "ShouldAcceptTrustMarkWhichIsIssuedInTheFutureWithinTheClockSkew", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", m.f.Now().Add(5*time.Second).Unix()))
		}, opts: skewed},
		{name: "ShouldRefuseIssuerWhichIsNotInTheFederation", compact: func(t *testing.T) string {
			return m.mark(t, m.evil, testLeafID, testMarkOpen)
		}, err: federation.ErrInvalidTrustChain, text: "issuer"},
		{name: "ShouldRefuseIssuerWhichTheTrustAnchorDoesNotListForTheType", compact: func(t *testing.T) string {
			return m.mark(t, sibling, testLeafID, testMarkListed)
		}, local: true, err: federation.ErrInvalidTrustChain, text: "issuer"},
		{name: "ShouldRefuseIssuerWhichDiffersFromTheListedIssuerByATrailingSlash", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, federation.TypeTrustMark, m.claims(testMarkIssuerID+"/", testLeafID, testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "issuer"},
		{name: "ShouldRefuseSignatureOfAKeyWhichIsNotOfTheIssuer", compact: func(t *testing.T) string {
			return testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, err: federation.ErrInvalidTrustChain, text: "key"},
		{name: "ShouldRefuseSignatureOfAnotherKeyWithTheKeyIdentifierOfTheIssuer", compact: func(t *testing.T) string {
			compact, err := federation.Sign(t.Context(), testImpersonate(t, m.evil, m.tmi), federation.TypeTrustMark, m.claims(testMarkIssuerID, testLeafID, testMarkListed), nil)
			require.NoError(t, err)

			return compact
		}, err: federation.ErrInvalidTrustChain, text: "signature"},
		{name: "ShouldRefuseSignatureOfTheSubjectForAnotherIssuer", compact: func(t *testing.T) string {
			return testSignTyped(t, m.rp, federation.TypeTrustMark, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, err: federation.ErrInvalidTrustChain, text: "key"},
		{name: "ShouldRefusePayloadWhichWasChangedAfterItWasSigned", compact: func(t *testing.T) string {
			segments := strings.Split(m.mark(t, m.tmi, testIntermediateID, testMarkListed), ".")

			payload, err := json.Marshal(m.claims(testMarkIssuerID, testLeafID, testMarkListed))
			require.NoError(t, err)

			return segments[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + segments[2]
		}, err: federation.ErrInvalidTrustChain, text: "signature"},
		{name: "ShouldRefuseSelfSignedTrustMarkWhichAnotherKeySigned", compact: func(t *testing.T) string {
			return testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testLeafID, testLeafID, testMarkOpen))
		}, err: federation.ErrInvalidTrustChain, text: "key"},
		{name: "ShouldRefuseSelfSignedTrustMarkOfASubjectWhichIsNotInTheFederation", compact: func(t *testing.T) string {
			return m.mark(t, m.evil, testEvilID, testMarkOpen)
		}, subject: testEvilID, err: federation.ErrInvalidTrustChain, text: "issuer"},
		{name: "ShouldRefuseEntityConfigurationAsATrustMark", compact: func(*testing.T) string {
			return m.tmi.Configuration()
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseSubordinateStatementWithTheClaimsOfATrustMark", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, federation.TypeEntityStatement, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseDelegationAsATrustMark", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, federation.TypeTrustMarkDelegation, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseOtherTokensOfTheIssuerAsATrustMark", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, federation.TypeTrustMarkStatusResponse, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseTrustMarkWithoutAHeaderType", compact: func(t *testing.T) string {
			return testSignUntyped(t, m.tmi, m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseTrustMarkWhichIsLargerThanIsPermitted", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("padding", strings.Repeat("a", 65536)))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "larger"},
		{name: "ShouldAcceptOtherHeaderTypeWhichTheOptionListsForTheType", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, "x+jwt", m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, opts: func() *federation.Options {
			return &federation.Options{Clock: m.f, TrustMarkTypes: map[string][]string{testMarkListed: {"x+jwt"}}}
		}},
		{name: "ShouldRefuseOtherHeaderTypeWhichTheOptionListsForAnotherType", compact: func(t *testing.T) string {
			return testSignTyped(t, m.tmi, "x+jwt", m.claims(testMarkIssuerID, testLeafID, testMarkListed))
		}, opts: func() *federation.Options {
			return &federation.Options{Clock: m.f, TrustMarkTypes: map[string][]string{testMarkOpen: {"x+jwt"}}}
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseOptionWhichAcceptsTheHeaderTypeOfAnEntityStatement", compact: func(*testing.T) string {
			return m.tmi.Configuration()
		}, opts: func() *federation.Options {
			return &federation.Options{Clock: m.f, TrustMarkTypes: map[string][]string{testMarkListed: {federation.TypeEntityStatement}}}
		}, local: true, err: federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options()}

			if tc.opts != nil {
				validator.Options = tc.opts()
			}

			subject := testLeafID

			if tc.subject != "" {
				subject = tc.subject
			}

			compact, anchor, requests := tc.compact(t), m.anchor(t), m.f.Requests("")

			mark, err := validator.Validate(t.Context(), compact, subject, anchor)

			if tc.local {
				assert.Equal(t, requests, m.f.Requests(""))
			}

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.ErrorContains(t, err, tc.text)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			parsed, err := federation.ParseTrustMark(compact, validator.Options)
			require.NoError(t, err)

			assert.Equal(t, parsed, testWithoutValidUntil(mark))
			assert.Equal(t, subject, mark.Subject)
			assert.Greater(t, m.f.Requests(""), requests)
		})
	}

	t.Run("ShouldTakeTheTimeOnce", func(t *testing.T) {
		calls := 0

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: &federation.Options{Clock: testClockFunc(func() time.Time {
			calls++

			return m.f.Now()
		})}}

		_, err := validator.Validate(t.Context(), m.delegated(t, testMarkOwned), testLeafID, m.anchor(t))
		require.NoError(t, err)

		assert.Equal(t, 1, calls)
	})

	t.Run("ShouldUseTheOptionsOfTheChainResolverWithoutOptions", func(t *testing.T) {
		validator := &federation.TrustMarkValidator{Chains: m.resolver(t, func(config *federation.ChainResolverConfig) {
			config.Options = &federation.Options{Clock: testClockFunc(func() time.Time { return m.f.Now().Add(30 * time.Minute) })}
		})}

		compact := m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", m.f.Now().Add(20*time.Minute).Unix()))

		_, err := validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'exp'")
	})

	t.Run("ShouldNotShareMemoryBetweenResults", func(t *testing.T) {
		compact := m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("organization_name", "Example"))

		first, err := m.validate(t, compact)
		require.NoError(t, err)

		copy(first.Extra["organization_name"], `"x"`)
		delete(first.Extra, "organization_name")

		second, err := m.validate(t, compact)
		require.NoError(t, err)

		assert.JSONEq(t, `"Example"`, string(second.Extra["organization_name"]))
	})

	t.Run("ShouldRefuseValidatorWithoutAChainResolver", func(t *testing.T) {
		compact, anchor := m.mark(t, m.tmi, testLeafID, testMarkListed), m.anchor(t)

		var validator *federation.TrustMarkValidator

		_, err := validator.Validate(t.Context(), compact, testLeafID, anchor)
		testAssertError(t, err, federation.ErrServerError)

		_, err = (&federation.TrustMarkValidator{}).Validate(t.Context(), compact, testLeafID, anchor)
		testAssertError(t, err, federation.ErrServerError)

		_, err = (&federation.TrustMarkValidator{Chains: &federation.ChainResolver{}}).Validate(t.Context(), compact, testLeafID, anchor)
		testAssertError(t, err, federation.ErrServerError)
	})
}

func TestValidateTrustMarkIssuers(t *testing.T) {
	const (
		named    = "https://ta.example/marks/named"
		notNamed = "https://ta.example/marks/not-named"
	)

	m := testNewMarks(t)

	m.ta.SetClaim("trust_mark_issuers", map[string][]string{
		testMarkOpen: {}, named: {testMarkIssuerID, testLeafID, testAnchorID}, notNamed: {"https://rp2.example"}, testMarkOwned: {},
	})

	issuers := []struct {
		name    string
		issuer  *federationtest.Entity
		subject string
	}{
		{name: "AnotherEntity", issuer: m.tmi, subject: testLeafID},
		{name: "TheSubject", issuer: m.rp, subject: testLeafID},
		{name: "TheTrustAnchorForAnotherEntity", issuer: m.ta, subject: testLeafID},
		{name: "TheTrustAnchorForItself", issuer: m.ta, subject: testAnchorID},
	}

	testCases := []struct {
		name     string
		markType string
		unlisted bool
		text     string
	}{
		{name: "ShouldAcceptTypeListedWithTheEmptyArray", markType: testMarkOpen},
		{name: "ShouldAcceptTypeListedWithTheEmptyArrayWithUnlistedTypesAccepted", markType: testMarkOpen, unlisted: true},
		{name: "ShouldAcceptTypeListedWithTheIssuer", markType: named},
		{name: "ShouldAcceptTypeListedWithTheIssuerWithUnlistedTypesAccepted", markType: named, unlisted: true},
		{name: "ShouldRefuseTypeListedWithoutTheIssuer", markType: notNamed, text: "issuer"},
		{name: "ShouldRefuseTypeListedWithoutTheIssuerWithUnlistedTypesAccepted", markType: notNamed, unlisted: true, text: "issuer"},
		{name: "ShouldRefuseTypeWhichIsNotListed", markType: testMarkUnlisted, text: "does not list"},
		{name: "ShouldAcceptTypeWhichIsNotListedWithUnlistedTypesAccepted", markType: testMarkUnlisted, unlisted: true},
	}

	for _, tc := range testCases {
		for _, issuer := range issuers {
			t.Run(tc.name+"/"+issuer.name, func(t *testing.T) {
				validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options(), AcceptUnlistedTypes: tc.unlisted}

				compact, anchor, requests := m.mark(t, issuer.issuer, issuer.subject, tc.markType), m.anchor(t), m.f.Requests("")

				mark, err := validator.Validate(t.Context(), compact, issuer.subject, anchor)

				if tc.text != "" {
					testAssertError(t, err, federation.ErrInvalidTrustChain)
					assert.ErrorContains(t, err, tc.text)
					assert.Nil(t, mark)
					assert.Equal(t, requests, m.f.Requests(""))

					return
				}

				require.NoError(t, err)

				assert.Equal(t, issuer.issuer.ID(), mark.Issuer)
				assert.Equal(t, issuer.subject, mark.Subject)
				assert.Equal(t, tc.markType, mark.Type)
			})
		}
	}

	t.Run("ShouldStillRequireTheIssuerOfAnUnlistedTypeToResolveAndToSign", func(t *testing.T) {
		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options(), AcceptUnlistedTypes: true}

		_, err := validator.Validate(t.Context(), m.mark(t, m.evil, testLeafID, testMarkUnlisted), testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		_, err = validator.Validate(t.Context(), m.mark(t, m.evil, testEvilID, testMarkUnlisted), testEvilID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		_, err = validator.Validate(t.Context(), testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testLeafID, testLeafID, testMarkUnlisted)), testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")
	})

	t.Run("ShouldCompareTheTypeAsAnExactString", func(t *testing.T) {
		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options(), AcceptUnlistedTypes: true}

		for _, markType := range []string{strings.ToUpper(testMarkOpen), testMarkOpen + "/", strings.ToUpper(testMarkOwned)} {
			compact := m.mark(t, m.tmi, testLeafID, markType)

			_, err := m.validate(t, compact)

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.ErrorContains(t, err, "does not list")

			_, err = validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))
			require.NoError(t, err)
		}
	})

	t.Run("ShouldNotRequireATypeWhichHasAnOwnerToBeListed", func(t *testing.T) {
		m := testNewMarks(t)

		m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {testMarkIssuerID}})

		compact := m.delegated(t, testMarkOwned)

		_, err := m.validate(t, compact)
		require.NoError(t, err)

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options(), AcceptUnlistedTypes: true}

		_, err = validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))
		require.NoError(t, err)

		_, err = validator.Validate(t.Context(), m.mark(t, m.tmi, testLeafID, testMarkOwned), testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "no 'delegation'")
	})
}

func TestValidateTrustMarkAnchor(t *testing.T) {
	t.Run("ShouldRefuseEntityStatementWhichIsNotTheVerifiedEntityConfigurationOfTheTrustAnchor", func(t *testing.T) {
		m := testNewMarks(t)

		issuers := map[string][]string{testMarkListed: {testEvilID}}

		m.im.SetClaim("trust_mark_issuers", issuers)
		m.evil.SetClaim("trust_mark_issuers", issuers)

		forged, err := federation.Sign(t.Context(), m.evil.Signer(), federation.TypeEntityStatement, map[string]any{
			"iss": testAnchorID, "sub": testAnchorID, "iat": m.f.Now().Unix(), "exp": m.f.Now().Add(time.Hour).Unix(), "jwks": m.evil.TrustAnchor().Keys, "trust_mark_issuers": issuers,
		}, nil)
		require.NoError(t, err)

		impersonated, err := federation.Sign(t.Context(), testImpersonate(t, m.evil, m.ta), federation.TypeEntityStatement, map[string]any{
			"iss": testAnchorID, "sub": testAnchorID, "iat": m.f.Now().Unix(), "exp": m.f.Now().Add(time.Hour).Unix(), "jwks": m.ta.TrustAnchor().Keys, "trust_mark_issuers": issuers,
		}, nil)
		require.NoError(t, err)

		expired := m.ta.Configuration()

		m.ta.SetLifetime(2 * time.Hour)

		compact := m.mark(t, m.evil, testLeafID, testMarkListed)

		testCases := []struct {
			name      string
			statement string
			keys      *jose.JSONWebKeySet
			forged    bool
			at        time.Duration
		}{
			{name: "ShouldRefuseEntityConfigurationOfAnIntermediate", statement: m.im.Configuration()},
			{name: "ShouldRefuseEntityConfigurationOfTheIssuer", statement: m.evil.Configuration()},
			{name: "ShouldRefuseEntityConfigurationOfTheSubject", statement: m.rp.Configuration()},
			{name: "ShouldRefuseSubordinateStatementOfTheTrustAnchor", statement: m.ta.SubordinateStatement(testIntermediateID), keys: m.ta.TrustAnchor().Keys},
			{name: "ShouldRefuseEntityConfigurationWhichTheKeysOfItsOwnClaimSigned", statement: forged},
			{name: "ShouldRefuseEntityConfigurationWhichAnotherKeyWithTheKeyIdentifierSigned", statement: impersonated, forged: true},
			{name: "ShouldRefuseEntityConfigurationWhichExpired", statement: expired, at: 90 * time.Minute},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				statement, err := federation.ParseEntityStatement(tc.statement, federation.KindEntityStatement, m.f.Options())
				require.NoError(t, err)

				switch {
				case tc.forged:
					require.Error(t, statement.VerifySignature(statement.JWKS))
				case tc.keys != nil:
					require.NoError(t, statement.VerifySignature(tc.keys))
				default:
					require.NoError(t, statement.VerifySignature(statement.JWKS))
				}

				opts := &federation.Options{Clock: testClockFunc(func() time.Time { return m.f.Now().Add(tc.at) })}

				requests := m.f.Requests("")

				_, err = (&federation.TrustMarkValidator{Chains: m.validator.Chains, Options: opts}).Validate(t.Context(), compact, testLeafID, statement)

				testAssertError(t, err, federation.ErrInvalidTrustAnchor)
				assert.Equal(t, requests, m.f.Requests(""))
			})
		}

		_, err = m.validator.Validate(t.Context(), compact, testLeafID, nil)
		testAssertError(t, err, federation.ErrServerError)

		_, err = m.validator.Validate(t.Context(), compact, testLeafID, &federation.EntityStatement{Issuer: testAnchorID, Subject: testAnchorID, TrustMarkIssuers: issuers})
		testAssertError(t, err, federation.ErrServerError)

		_, err = m.validate(t, compact)
		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")
	})

	t.Run("ShouldNotTrustClaimsWhichTheCallerChangedInTheEntityConfiguration", func(t *testing.T) {
		m := testNewMarks(t)

		anchor := m.anchor(t)

		anchor.TrustMarkIssuers[testMarkListed] = []string{testEvilID, "https://rp2.example"}
		delete(anchor.TrustMarkOwners, testMarkOwned)

		m.f.AddEntity("https://rp2.example", testAnchorID)

		_, err := m.validator.Validate(t.Context(), m.mark(t, m.f.Entity("https://rp2.example"), testLeafID, testMarkListed), testLeafID, anchor)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		_, err = m.validator.Validate(t.Context(), m.mark(t, m.tmi, testLeafID, testMarkOwned), testLeafID, anchor)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'delegation'")
	})

	t.Run("ShouldIgnoreClaimsOfEntitiesWhichAreNotTheTrustAnchor", func(t *testing.T) {
		m := testNewMarks(t)

		sibling := m.f.AddEntity("https://rp2.example", testIntermediateID)

		for _, entity := range []*federationtest.Entity{m.im, m.rp, sibling} {
			entity.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {"https://rp2.example"}, testMarkUnlisted: {}})
			entity.SetClaim("trust_mark_owners", map[string]any{
				testMarkOwned:  map[string]any{"sub": "https://rp2.example", "jwks": sibling.TrustAnchor().Keys},
				testMarkListed: map[string]any{"sub": testEvilID, "jwks": m.evil.TrustAnchor().Keys},
			})
		}

		_, err := m.validate(t, m.mark(t, sibling, testLeafID, testMarkListed))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		_, err = m.validate(t, m.mark(t, m.rp, testLeafID, testMarkUnlisted))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "does not list")

		delegation := testSignTyped(t, sibling, federation.TypeTrustMarkDelegation, m.claims("https://rp2.example", "https://rp2.example", testMarkOwned))

		_, err = m.validate(t, m.mark(t, sibling, testLeafID, testMarkOwned, testPut("delegation", delegation)))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "owner")

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed))
		require.NoError(t, err)
	})

	t.Run("ShouldResolveTheIssuerToTheTrustAnchorOfTheEntityConfiguration", func(t *testing.T) {
		m := testNewMarks(t)

		other := m.f.AddEntity("https://ta2.example")
		foreign := m.f.AddEntity("https://tmi2.example", "https://ta2.example")

		other.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {"https://tmi2.example"}, testMarkOpen: {}})

		validator := &federation.TrustMarkValidator{Chains: testNewResolver(t, m.f, nil, m.ta, other), Options: m.f.Options()}

		compact := m.mark(t, foreign, testLeafID, testMarkOpen)

		_, err := validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		anchor, err := federation.ParseEntityStatement(other.Configuration(), federation.KindEntityStatement, m.f.Options())
		require.NoError(t, err)

		mark, err := validator.Validate(t.Context(), compact, testLeafID, anchor)
		require.NoError(t, err)

		assert.Equal(t, "https://tmi2.example", mark.Issuer)

		_, err = validator.Validate(t.Context(), m.mark(t, foreign, testLeafID, testMarkListed), testLeafID, m.anchor(t))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		_, err = m.validator.Validate(t.Context(), compact, testLeafID, anchor)

		testAssertError(t, err, federation.ErrInvalidTrustAnchor)
	})

	t.Run("ShouldUseTheEntityConfigurationOfTheTrustAnchorWhichIsNewer", func(t *testing.T) {
		m := testNewMarks(t)

		replayed := m.anchor(t)

		m.f.SetNow(m.f.Now().Add(time.Minute))
		m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {"https://rp2.example"}})

		compact := m.mark(t, m.tmi, testLeafID, testMarkListed)

		_, err := m.validator.Validate(t.Context(), compact, testLeafID, replayed)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")

		m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {testMarkIssuerID}})

		_, err = m.validator.Validate(t.Context(), compact, testLeafID, replayed)
		require.NoError(t, err)
	})
}

func TestValidateTrustMarkIssuer(t *testing.T) {
	t.Run("ShouldRefuseKeyOfTheMetadataOfTheIssuer", func(t *testing.T) {
		m := testNewMarks(t)

		m.tmi.SetMetadata(federation.Metadata{
			federation.EntityTypeOpenIDRelyingParty: {"jwks": m.evil.TrustAnchor().Keys},
			federation.EntityTypeFederationEntity:   {"organization_name": "Example"},
		})

		_, err := m.validate(t, testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testMarkIssuerID, testLeafID, testMarkListed)))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed))
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseKeyWhichTheIssuerNoLongerPublishes", func(t *testing.T) {
		m := testNewMarks(t)

		compact := m.mark(t, m.tmi, testLeafID, testMarkListed)

		_, err := m.validate(t, compact)
		require.NoError(t, err)

		m.tmi.RotateKey()

		_, err = m.validate(t, compact)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")
	})

	t.Run("ShouldRefuseKeyOfTheEntityConfigurationOfTheTrustAnchorWhichIsNotConfigured", func(t *testing.T) {
		m := testNewMarks(t)

		keys := m.ta.TrustAnchor().Keys

		keys.Keys = append(keys.Keys, m.evil.TrustAnchor().Keys.Keys...)

		m.ta.SetClaim("jwks", keys)

		_, err := m.validate(t, testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testAnchorID, testLeafID, testMarkOpen)))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")

		_, err = m.validate(t, m.mark(t, m.ta, testLeafID, testMarkOpen))
		require.NoError(t, err)
	})

	t.Run("ShouldReturnTemporarilyUnavailableWhenTheIssuerDoesNotAnswer", func(t *testing.T) {
		m := testNewMarks(t)

		compact := m.mark(t, m.tmi, testLeafID, testMarkListed)

		m.f.Fail(testMarkIssuerHost, http.StatusServiceUnavailable)

		_, err := m.validate(t, compact)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)

		m.f.Fail(testMarkIssuerHost, 0)

		_, err = m.validate(t, compact)
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseIssuerWhichPublishesNoEntityConfiguration", func(t *testing.T) {
		m := testNewMarks(t)

		compact := m.mark(t, m.tmi, testLeafID, testMarkListed)

		m.f.Fail(testMarkIssuerHost, http.StatusNotFound)

		_, err := m.validate(t, compact)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")
	})

	t.Run("ShouldReturnContextErrorWithoutCode", func(t *testing.T) {
		m := testNewMarks(t)

		compact, anchor := m.mark(t, m.tmi, testLeafID, testMarkListed), m.anchor(t)

		ctx, cancel := context.WithCancel(t.Context())

		m.f.Handle(testMarkIssuerHost, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			cancel()

			<-r.Context().Done()
		}))

		_, err := m.validator.Validate(ctx, compact, testLeafID, anchor)

		testAssertContextError(t, err, context.Canceled)
	})
}

func TestValidateDelegation(t *testing.T) {
	m := testNewMarks(t)

	testCases := []struct {
		name    string
		compact func(t *testing.T) string
		local   bool
		err     *federation.Error
		text    string
	}{
		{name: "ShouldAcceptDelegationOfTheOwner", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned)
		}},
		{name: "ShouldAcceptDelegationWhichExpiresAfterTheTrustMark", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("exp", m.f.Now().Add(2*time.Hour).Unix()))
		}},
		{name: "ShouldRefuseOwnedTypeWithoutADelegation", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkOwned)
		}, local: true, err: federation.ErrInvalidTrustChain, text: "no 'delegation'"},
		{name: "ShouldRefuseDelegationForAnotherIssuer", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("sub", "https://rp2.example"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseDelegationForAnIssuerWhichDiffersByATrailingSlash", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("sub", testMarkIssuerID+"/"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'sub'"},
		{name: "ShouldRefuseDelegationOfAnIssuerWhichIsNotTheOwner", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("iss", testEvilID))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iss'"},
		{name: "ShouldRefuseDelegationWhichTheIssuerOfTheTrustMarkSignedForItself", compact: func(t *testing.T) string {
			delegation := testSignTyped(t, m.tmi, federation.TypeTrustMarkDelegation, m.claims(testMarkIssuerID, testMarkIssuerID, testMarkOwned))

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iss'"},
		{name: "ShouldRefuseDelegationOfAnIssuerWhichIsNotAnEntityIdentifier", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("iss", "owner"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iss' of the Trust Mark delegation is not an Entity Identifier"},
		{name: "ShouldRefuseDelegationForAnIssuerWhichIsNotAnEntityIdentifier", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("sub", "issuer"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'sub' of the Trust Mark delegation is not an Entity Identifier"},
		{name: "ShouldRefuseDelegationForAnotherType", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("trust_mark_type", testMarkListed))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseDelegationForATypeWhichDiffersByCase", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("trust_mark_type", strings.ToUpper(testMarkOwned)))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseDelegationWhichExpired", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("iat", m.f.Now().Add(-time.Hour).Unix()), testPut("exp", m.f.Now().Unix()))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'exp'"},
		{name: "ShouldRefuseDelegationWhichIsIssuedInTheFuture", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testPut("iat", m.f.Now().Add(time.Minute).Unix()))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iat'"},
		{name: "ShouldRefuseDelegationWithoutIssuedAt", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testDelete("iat"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'iat'"},
		{name: "ShouldRefuseDelegationWithoutAType", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkOwned, testDelete("trust_mark_type"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'trust_mark_type'"},
		{name: "ShouldRefuseDelegationWhichAKeyOutsideTheKeysOfTheOwnerSigned", compact: func(t *testing.T) string {
			delegation := testSignTyped(t, m.evil, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "key"},
		{name: "ShouldRefuseDelegationWhichAnotherKeyWithTheKeyIdentifierOfTheOwnerSigned", compact: func(t *testing.T) string {
			delegation, err := federation.Sign(t.Context(), testImpersonate(t, m.evil, m.owner), federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned), nil)
			require.NoError(t, err)

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "signature"},
		{name: "ShouldRefuseDelegationWhichTheIssuerOfTheTrustMarkSignedAsTheOwner", compact: func(t *testing.T) string {
			delegation := testSignTyped(t, m.tmi, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "key"},
		{name: "ShouldRefuseDelegationWithTheHeaderTypeOfATrustMark", compact: func(t *testing.T) string {
			delegation := testSignTyped(t, m.owner, federation.TypeTrustMark, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseDelegationWithoutAHeaderType", compact: func(t *testing.T) string {
			delegation := testSignUntyped(t, m.owner, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "'typ'"},
		{name: "ShouldRefuseDelegationWhichIsNotAJWS", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", testMarkOwnerID))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "delegation"},
		{name: "ShouldRefuseDelegationOnATypeWhichHasNoOwner", compact: func(t *testing.T) string {
			return m.delegated(t, testMarkListed)
		}, local: true, err: federation.ErrInvalidTrustChain, text: "no owner"},
		{name: "ShouldRefuseDelegationWhichIsNotValidOnATypeWhichHasNoOwner", compact: func(t *testing.T) string {
			return m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("delegation", "a.b.c"))
		}, local: true, err: federation.ErrInvalidTrustChain, text: "no owner"},
		{name: "ShouldRefuseOwnedTypeOfAnIssuerWhichIsNotInTheFederation", compact: func(t *testing.T) string {
			delegation := testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testEvilID, testMarkOwned))

			return m.mark(t, m.evil, testLeafID, testMarkOwned, testPut("delegation", delegation))
		}, err: federation.ErrInvalidTrustChain, text: "issuer"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			compact, anchor, requests := tc.compact(t), m.anchor(t), m.f.Requests("")

			mark, err := m.validator.Validate(t.Context(), compact, testLeafID, anchor)

			if tc.local {
				assert.Equal(t, requests, m.f.Requests(""))
			}

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.ErrorContains(t, err, tc.text)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, testMarkOwned, mark.Type)
			assert.Equal(t, m.f.Now().Add(time.Hour).Unix(), mark.ExpiresAt)
			assert.NotEmpty(t, mark.Delegation)
		})
	}

	t.Run("ShouldBoundTheExpirationByTheDelegation", func(t *testing.T) {
		expires := m.f.Now().Add(time.Minute).Unix()

		mark, err := m.validate(t, m.delegated(t, testMarkOwned, testPut("exp", expires)))
		require.NoError(t, err)

		assert.Equal(t, expires, mark.ExpiresAt)

		delegation := testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned, testPut("exp", expires)))

		mark, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation), testDelete("exp")))
		require.NoError(t, err)

		assert.Equal(t, expires, mark.ExpiresAt)
	})

	t.Run("ShouldRequireADelegationOfAnIssuerWhichIsTheOwner", func(t *testing.T) {
		m := testNewMarks(t)

		owner := m.f.AddEntity("https://tmo2.example", testAnchorID)

		m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": "https://tmo2.example", "jwks": owner.TrustAnchor().Keys}})

		_, err := m.validate(t, m.mark(t, owner, testLeafID, testMarkOwned))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "no 'delegation'")

		delegation := testSignTyped(t, owner, federation.TypeTrustMarkDelegation, m.claims("https://tmo2.example", "https://tmo2.example", testMarkOwned))

		_, err = m.validate(t, m.mark(t, owner, testLeafID, testMarkOwned, testPut("delegation", delegation)))
		require.NoError(t, err)
	})

	t.Run("ShouldRefuseDelegationWhichIsReplayedAfterTheKeysOfTheOwnerChange", func(t *testing.T) {
		m := testNewMarks(t)

		compact, replayed := m.delegated(t, testMarkOwned), m.anchor(t)

		_, err := m.validate(t, compact)
		require.NoError(t, err)

		m.owner.RotateKey()

		_, err = m.validate(t, m.delegated(t, testMarkOwned))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")

		m.f.SetNow(m.f.Now().Add(time.Minute))
		m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": testMarkOwnerID, "jwks": m.owner.TrustAnchor().Keys}})

		_, err = m.validate(t, compact)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")

		_, err = m.validator.Validate(t.Context(), compact, testLeafID, replayed)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "key")

		_, err = m.validate(t, m.delegated(t, testMarkOwned))
		require.NoError(t, err)
	})

	t.Run("ShouldAcceptTypeWhichIsOwnedAndNotListedOnlyWithADelegationOfTheOwner", func(t *testing.T) {
		m := testNewMarks(t)

		m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {testMarkIssuerID}})

		mark, err := m.validate(t, m.delegated(t, testMarkOwned))
		require.NoError(t, err)

		assert.Equal(t, testMarkOwned, mark.Type)

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkOwned))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "no 'delegation'")

		delegation := testSignTyped(t, m.evil, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation)))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "delegation")

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkUnlisted))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "does not list")
	})

	t.Run("ShouldRefuseTypeWhichIsOwnedAndHasListedIssuersUnlessBothAreFulfilled", func(t *testing.T) {
		m := testNewMarks(t)

		sibling := m.f.AddEntity("https://rp2.example", testAnchorID)

		m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkOwned: {testMarkIssuerID}})

		_, err := m.validate(t, m.delegated(t, testMarkOwned))
		require.NoError(t, err)

		_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkOwned))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "no 'delegation'")

		delegation := testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, "https://rp2.example", testMarkOwned))

		_, err = m.validate(t, m.mark(t, sibling, testLeafID, testMarkOwned, testPut("delegation", delegation)))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "issuer")
	})

	t.Run("ShouldAcceptFigures25To27", func(t *testing.T) {
		const (
			issuerID = "https://tmi.example.org"
			entityID = "https://entity.example.org"
			ownerID  = "https://tm_owner.example.org"
			markType = "https://refeds.org/sirtfi"
		)

		f := federationtest.New(t)

		f.SetNow(time.Unix(1725176400, 0))

		anchor := f.AddEntity(testAnchorID)
		issuer := f.AddEntity(issuerID, testAnchorID)
		owner := f.AddEntity(ownerID)

		f.AddEntity(entityID, testAnchorID)

		anchor.SetClaim("trust_mark_issuers", map[string][]string{markType: {}})
		anchor.SetClaim("trust_mark_owners", map[string]any{markType: map[string]any{"sub": ownerID, "jwks": owner.TrustAnchor().Keys}})

		delegation := testSignTyped(t, owner, federation.TypeTrustMarkDelegation, map[string]any{
			"sub": issuerID, "trust_mark_type": markType, "iss": ownerID, "iat": 1725176302,
		})

		compact := testSignTyped(t, issuer, federation.TypeTrustMark, map[string]any{
			"delegation": delegation, "iat": 1725176302, "trust_mark_type": markType, "sub": entityID, "exp": 1727768302, "iss": issuerID,
		})

		statement, err := federation.ParseEntityStatement(anchor.Configuration(), federation.KindEntityStatement, f.Options())
		require.NoError(t, err)

		validator := &federation.TrustMarkValidator{Chains: testNewResolver(t, f, nil, anchor), Options: f.Options()}

		mark, err := validator.Validate(t.Context(), compact, entityID, statement)
		require.NoError(t, err)

		assert.Equal(t, &federation.TrustMark{Issuer: issuerID, Subject: entityID, Type: markType, IssuedAt: 1725176302, ExpiresAt: 1727768302, Delegation: delegation}, testWithoutValidUntil(mark))
	})
}

func TestValidateTrustMarkOwnerKeys(t *testing.T) {
	owners := func(m *testMarks, jwks any) {
		m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": testMarkOwnerID, "jwks": jwks}})
	}

	key := func(t *testing.T, m *testMarks, mutate func(jwk map[string]any)) (jwks map[string]any) {
		t.Helper()

		data, err := json.Marshal(m.owner.TrustAnchor().Keys.Keys[0])
		require.NoError(t, err)

		var jwk map[string]any

		require.NoError(t, json.Unmarshal(data, &jwk))

		mutate(jwk)

		return map[string]any{"keys": []any{jwk}}
	}

	unusable := []struct {
		name string
		jwks func(t *testing.T, m *testMarks) any
	}{
		{"ShouldKeepOwnerWhoseOnlyKeyExpired", func(t *testing.T, m *testMarks) any {
			return key(t, m, func(jwk map[string]any) { jwk["exp"] = m.f.Now().Add(-time.Hour).Unix() })
		}},
		{"ShouldKeepOwnerWhoseOnlyKeyIsRevoked", func(t *testing.T, m *testMarks) any {
			return key(t, m, func(jwk map[string]any) { jwk["revoked"] = map[string]any{"revoked_at": m.f.Now().Unix()} })
		}},
		{"ShouldKeepOwnerWhoseOnlyKeyIsOfATypeWhichIsNotKnown", func(_ *testing.T, _ *testMarks) any {
			return map[string]any{"keys": []any{map[string]any{"kty": "XYZ", "kid": "k"}}}
		}},
		{"ShouldKeepOwnerWithoutAKey", func(_ *testing.T, _ *testMarks) any {
			return map[string]any{"keys": []any{}}
		}},
	}

	for _, tc := range unusable {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			owners(m, tc.jwks(t, m))

			anchor := m.anchor(t)

			require.Contains(t, anchor.TrustMarkOwners, testMarkOwned)
			assert.Equal(t, testMarkOwnerID, anchor.TrustMarkOwners[testMarkOwned].Subject)
			require.NotNil(t, anchor.TrustMarkOwners[testMarkOwned].JWKS)
			assert.Empty(t, anchor.TrustMarkOwners[testMarkOwned].JWKS.Keys)

			chain, err := m.resolver(t, nil).Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			assert.Equal(t, testAnchorID, chain.TrustAnchor)

			_, err = m.validate(t, m.delegated(t, testMarkOwned))

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.ErrorContains(t, err, "not signed by the owner")

			_, err = m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed))

			assert.NoError(t, err)
		})
	}

	refused := []struct {
		name string
		jwks func(t *testing.T, m *testMarks) any
	}{
		{"ShouldRefuseOwnerWhoseKeysAreNotAJWKSet", func(_ *testing.T, _ *testMarks) any { return "keys" }},
		{"ShouldRefuseOwnerWhoseKeysAreNotAnArray", func(_ *testing.T, _ *testMarks) any { return map[string]any{"keys": "k"} }},
		{"ShouldRefuseOwnerWhoseKeysHaveNoKeysMember", func(_ *testing.T, _ *testMarks) any { return map[string]any{} }},
		{"ShouldRefuseOwnerWithAKeyWithoutAKeyIdentifier", func(t *testing.T, m *testMarks) any {
			return key(t, m, func(jwk map[string]any) { delete(jwk, "kid") })
		}},
		{"ShouldRefuseOwnerWithASymmetricKey", func(_ *testing.T, _ *testMarks) any {
			return map[string]any{"keys": []any{map[string]any{"kty": "oct", "kid": "k", "k": "AAAA"}}}
		}},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			m := testNewMarks(t)

			owners(m, tc.jwks(t, m))

			_, err := federation.ParseEntityStatement(m.ta.Configuration(), federation.KindEntityStatement, m.f.Options())

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.ErrorContains(t, err, "trust_mark_owners")
		})
	}
}

func TestIssuedAtOfEveryToken(t *testing.T) {
	m := testNewMarks(t)

	now := m.f.Now()

	keys := m.tmi.TrustAnchor().Keys

	entity := func(iat any) map[string]any {
		return map[string]any{"iss": testMarkIssuerID, "sub": testMarkIssuerID, "iat": iat, "exp": now.Add(time.Hour).Unix(), "jwks": keys}
	}

	tokens := []struct {
		name  string
		check func(t *testing.T, iat any) error
	}{
		{"EntityStatement", func(t *testing.T, iat any) error {
			_, err := federation.ParseEntityStatement(testSignTyped(t, m.tmi, federation.TypeEntityStatement, entity(iat)), federation.KindEntityStatement, m.f.Options())

			return err
		}},
		{"TrustMark", func(t *testing.T, iat any) error {
			_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("iat", iat)))

			return err
		}},
		{"TrustMarkDelegation", func(t *testing.T, iat any) error {
			_, err := m.validate(t, m.delegated(t, testMarkOwned, testPut("iat", iat)))

			return err
		}},
		{"SignedJWKS", func(t *testing.T, iat any) error {
			compact := testSignTyped(t, m.tmi, federation.TypeJWKSet, map[string]any{"iss": testMarkIssuerID, "sub": testMarkIssuerID, "iat": iat, "keys": keys.Keys})

			_, _, err := federation.VerifySignedJWKS(compact, testMarkIssuerID, keys, m.f.Options())

			return err
		}},
		{"ClientAssertion", func(t *testing.T, iat any) error {
			compact := testSignTyped(t, m.tmi, "JWT", map[string]any{"iss": testMarkIssuerID, "sub": testMarkIssuerID, "aud": testAnchorID, "jti": "a", "iat": iat, "exp": now.Add(time.Minute).Unix()})

			_, _, _, err := federation.VerifyEndpointClientAssertion(compact, testAnchorID, keys, m.f.Options())

			return err
		}},
	}

	values := []struct {
		name string
		iat  any
		ok   bool
	}{
		{"ShouldAcceptTheCurrentTime", now.Unix(), true},
		{"ShouldAcceptOneSecondAfterTheEpoch", 1, true},
		{"ShouldRefuseTheEpoch", 0, false},
		{"ShouldRefuseAFractionOfTheFirstSecond", 0.5, false},
		{"ShouldRefuseATimeBeforeTheEpoch", -1, false},
		{"ShouldAcceptTheDefaultClockSkewInTheFuture", now.Unix() + 10, true},
		{"ShouldRefuseBeyondTheDefaultClockSkewInTheFuture", now.Unix() + 11, false},
		{"ShouldRefuseAString", "1", false},
	}

	for _, token := range tokens {
		for _, value := range values {
			t.Run(token.name+"/"+value.name, func(t *testing.T) {
				err := token.check(t, value.iat)

				if value.ok {
					assert.NoError(t, err)
				} else {
					require.Error(t, err)
					assert.ErrorContains(t, err, "'iat'")
				}
			})
		}
	}
}

func TestValidateStatusWithEndpointClient(t *testing.T) {
	for _, tc := range testStatusAuthenticationCases() {
		t.Run(tc.name, func(t *testing.T) {
			s := testNewStatusIssuer(t, tc)

			s.m.validator.Status = s.client

			compact := s.m.mark(t, s.m.tmi, testLeafID, testMarkListed, testDelete("exp"))

			mark, err := s.m.validate(t, compact)

			s.assertCallerClient(t, tc)

			if tc.err != nil {
				testAssertError(t, err, federation.ErrTemporarilyUnavailable)
				assert.Nil(t, mark)
				assert.Equal(t, 0, s.m.f.Requests(testStatusHost))

				return
			}

			require.NoError(t, err)

			assert.Equal(t, testMarkListed, mark.Type)
			assert.Equal(t, 1, s.m.f.Requests(testStatusHost))

			s.assertRequest(t, tc, compact)
		})
	}

	t.Run("ShouldRefuseTrustMarkWhichTheIssuerDoesNotKnowWithAnyErrorCode", func(t *testing.T) {
		s := testNewStatusIssuer(t, testStatusAuthentication{})

		s.m.f.Handle(testStatusHost, testStatusBody(http.StatusNotFound, "application/json", `{"error":"server_error","error_description":"x"}`))
		s.m.validator.Status = s.client

		_, err := s.m.validate(t, s.m.mark(t, s.m.tmi, testLeafID, testMarkListed, testDelete("exp")))

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 1, s.m.f.Requests(testStatusHost))
	})
}

func TestValidateStatus(t *testing.T) {
	m := testNewMarks(t)

	unexpiring := m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))

	testCases := []struct {
		name   string
		status string
		fail   error
		err    *federation.Error
		text   string
	}{
		{name: "ShouldAcceptStatusActive", status: federation.StatusActive},
		{name: "ShouldRefuseStatusRevoked", status: federation.StatusRevoked, err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseStatusExpired", status: federation.StatusExpired, err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseStatusInvalid", status: federation.StatusInvalid, err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseStatusWhichIsNotKnown", status: "suspended", err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseStatusActiveInAnotherCase", status: "Active", err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseStatusWhichIsEmpty", err: federation.ErrInvalidTrustChain, text: "status"},
		{name: "ShouldRefuseTrustMarkWhichTheIssuerDoesNotKnow", fail: federation.ErrNotFound.WithDescription("The Trust Mark is not known."), err: federation.ErrInvalidTrustChain, text: "does not know"},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusIsNotObtained", fail: errors.New("the connection was refused"), err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusIsNotObtainedBesideAStatusActive", status: federation.StatusActive, fail: errors.New("the connection was refused"), err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusResponseIsNotValid", fail: federation.ErrInvalidRequest.WithDescription("The JWT signature is not valid."), err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusEndpointFails", fail: federation.ErrServerError, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusEndpointIsUnavailable", fail: federation.ErrTemporarilyUnavailable, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusClientTimesOut", fail: context.DeadlineExceeded, err: federation.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			status := &testStatus{status: tc.status, err: tc.fail}

			validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Status: status, Options: m.f.Options()}

			mark, err := validator.Validate(t.Context(), unexpiring, testLeafID, m.anchor(t))

			require.Equal(t, 1, status.calls)
			assert.Equal(t, unexpiring, status.mark)
			require.NotNil(t, status.issuer)
			assert.Equal(t, testMarkIssuerID, status.issuer.Subject)
			assert.Equal(t, testAnchorID, status.issuer.TrustAnchor)

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.ErrorContains(t, err, tc.text)
				assert.Nil(t, mark)

				return
			}

			require.NoError(t, err)

			assert.Zero(t, mark.ExpiresAt)
		})
	}

	t.Run("ShouldNotAskForTheStatusOfATrustMarkWhichExpires", func(t *testing.T) {
		status := &testStatus{status: federation.StatusRevoked}

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Status: status, Options: m.f.Options()}

		_, err := validator.Validate(t.Context(), m.mark(t, m.tmi, testLeafID, testMarkListed), testLeafID, m.anchor(t))
		require.NoError(t, err)

		assert.Equal(t, 0, status.calls)
	})

	t.Run("ShouldAskForTheStatusOfATrustMarkWhichExpiresWithAlwaysCheckStatus", func(t *testing.T) {
		expiring := m.mark(t, m.tmi, testLeafID, testMarkListed)

		for _, tc := range []struct {
			name   string
			status string
			fail   error
			err    *federation.Error
		}{
			{name: "ShouldAcceptStatusActive", status: federation.StatusActive},
			{name: "ShouldRefuseStatusRevoked", status: federation.StatusRevoked, err: federation.ErrInvalidTrustChain},
			{name: "ShouldRefuseTrustMarkWhichTheIssuerDoesNotKnow", fail: federation.ErrNotFound, err: federation.ErrInvalidTrustChain},
			{name: "ShouldReturnTemporarilyUnavailableWhenTheStatusIsNotObtained", fail: errors.New("the connection was refused"), err: federation.ErrTemporarilyUnavailable},
		} {
			t.Run(tc.name, func(t *testing.T) {
				status := &testStatus{status: tc.status, err: tc.fail}

				validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Status: status, Options: m.f.Options(), AlwaysCheckStatus: true}

				mark, err := validator.Validate(t.Context(), expiring, testLeafID, m.anchor(t))

				require.Equal(t, 1, status.calls)
				assert.Equal(t, expiring, status.mark)

				if tc.err != nil {
					testAssertError(t, err, tc.err)
					assert.NotContains(t, err.Error(), "does not expire")
					assert.Nil(t, mark)

					return
				}

				require.NoError(t, err)

				assert.NotZero(t, mark.ExpiresAt)
			})
		}
	})

	t.Run("ShouldNotAskForAStatusWithAlwaysCheckStatusAndNoStatusClient", func(t *testing.T) {
		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: m.f.Options(), AlwaysCheckStatus: true}

		_, err := validator.Validate(t.Context(), m.mark(t, m.tmi, testLeafID, testMarkListed), testLeafID, m.anchor(t))

		assert.NoError(t, err)
	})

	t.Run("ShouldNotAskForTheStatusOfATrustMarkWhichIsRefused", func(t *testing.T) {
		status := &testStatus{status: federation.StatusActive}

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Status: status, Options: m.f.Options()}

		for _, compact := range []string{
			testSignTyped(t, m.evil, federation.TypeTrustMark, m.claims(testMarkIssuerID, testLeafID, testMarkListed, testDelete("exp"))),
			m.mark(t, m.evil, testLeafID, testMarkOpen, testDelete("exp")),
			m.mark(t, m.tmi, testLeafID, testMarkOwned, testDelete("exp")),
			m.mark(t, m.tmi, testIntermediateID, testMarkListed, testDelete("exp")),
		} {
			_, err := validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))

			testAssertError(t, err, federation.ErrInvalidTrustChain)
		}

		assert.Equal(t, 0, status.calls)
	})

	t.Run("ShouldReturnContextErrorWithoutCode", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())

		status := &testStatus{status: federation.StatusActive, err: federation.ErrTemporarilyUnavailable, hook: cancel}

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Status: status, Options: m.f.Options()}

		_, err := validator.Validate(ctx, unexpiring, testLeafID, m.anchor(t))

		testAssertContextError(t, err, context.Canceled)
	})
}

func TestSignTrustMark(t *testing.T) {
	m := testNewMarks(t)

	valid := func() *federation.TrustMark {
		return &federation.TrustMark{
			Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkListed, IssuedAt: m.f.Now().Unix(), ExpiresAt: m.f.Now().Add(time.Hour).Unix(),
			LogoURI: "https://tmi.example/logo.svg", Ref: "https://tmi.example/ref", Extra: map[string]json.RawMessage{"organization_name": json.RawMessage(`"Example"`)},
		}
	}

	t.Run("ShouldSignTrustMarkWhichTheValidatorAccepts", func(t *testing.T) {
		mark := valid()

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, "", nil)
		require.NoError(t, err)

		validated, err := m.validate(t, compact)
		require.NoError(t, err)

		assert.Equal(t, mark, testWithoutValidUntil(validated))
		assert.Equal(t, valid(), mark)

		mark.ExpiresAt, mark.LogoURI, mark.Ref, mark.Extra = 0, "", "", nil

		compact, err = federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, federation.TypeTrustMark, nil)
		require.NoError(t, err)

		validated, err = m.validate(t, compact)
		require.NoError(t, err)

		assert.Equal(t, mark, testWithoutValidUntil(validated))
		assert.JSONEq(t, `{"iss":"https://tmi.example","sub":"https://rp.example","trust_mark_type":"https://ta.example/marks/listed","iat":`+testNumber(mark.IssuedAt)+`}`, testPayload(t, compact))
	})

	// The size of a Trust Mark is that of its Claims, whatever characters they have.
	t.Run("ShouldNotCountAnEscapeOfTheCharactersOfHTML", func(t *testing.T) {
		mark := valid()

		name := strings.Repeat("<", 40000)

		mark.Extra = map[string]json.RawMessage{"organization_name": json.RawMessage(`"` + name + `"`)}

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, "", nil)
		require.NoError(t, err)

		assert.Contains(t, testPayload(t, compact), name)
	})

	t.Run("ShouldSignTrustMarkWithADelegationWhichTheValidatorAccepts", func(t *testing.T) {
		mark := valid()

		mark.Type = testMarkOwned
		mark.Delegation = testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkOwned))

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), mark, "", nil)
		require.NoError(t, err)

		validated, err := m.validate(t, compact)
		require.NoError(t, err)

		assert.Equal(t, mark, testWithoutValidUntil(validated))
	})

	t.Run("ShouldSignTrustMarkWithAnotherHeaderType", func(t *testing.T) {
		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), valid(), "x+jwt", nil)
		require.NoError(t, err)

		_, err = m.validate(t, compact)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "'typ'")

		validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: &federation.Options{Clock: m.f, TrustMarkTypes: map[string][]string{testMarkListed: {"x+jwt"}}}}

		_, err = validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))
		require.NoError(t, err)
	})

	delegation := func(mutate ...func(claims map[string]any)) string {
		return testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkListed, mutate...))
	}

	testCases := []struct {
		name   string
		mutate func(mark *federation.TrustMark)
		typ    string
		signer federation.Signer
	}{
		{name: "ShouldRefuseIssuerWhichIsNotAnEntityIdentifier", mutate: func(mark *federation.TrustMark) { mark.Issuer = "tmi" }},
		{name: "ShouldRefuseIssuerWhichIsEmpty", mutate: func(mark *federation.TrustMark) { mark.Issuer = "" }},
		{name: "ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", mutate: func(mark *federation.TrustMark) { mark.Subject = "https://rp.example?a=b" }},
		{name: "ShouldRefuseSubjectWhichIsEmpty", mutate: func(mark *federation.TrustMark) { mark.Subject = "" }},
		{name: "ShouldRefuseTypeWhichIsEmpty", mutate: func(mark *federation.TrustMark) { mark.Type = "" }},
		{name: "ShouldRefuseIssuedAtWhichIsZero", mutate: func(mark *federation.TrustMark) { mark.IssuedAt = 0 }},
		{name: "ShouldRefuseExpiresAtWhichIsIssuedAt", mutate: func(mark *federation.TrustMark) { mark.ExpiresAt = mark.IssuedAt }},
		{name: "ShouldRefuseExpiresAtWhichIsNegative", mutate: func(mark *federation.TrustMark) { mark.ExpiresAt = -1 }},
		{name: "ShouldRefuseTrustMarkWhichIsLargerThanIsPermitted", mutate: func(mark *federation.TrustMark) {
			mark.Extra = map[string]json.RawMessage{"padding": json.RawMessage(`"` + strings.Repeat("a", 65536) + `"`)}
		}},
		{name: "ShouldRefuseLogoWhichIsNotAURL", mutate: func(mark *federation.TrustMark) { mark.LogoURI = "javascript:alert(1)" }},
		{name: "ShouldRefuseRefWhichIsNotAURL", mutate: func(mark *federation.TrustMark) { mark.Ref = "ref" }},
		{name: "ShouldRefuseExtraClaimWhichIsDefined", mutate: func(mark *federation.TrustMark) {
			mark.Extra = map[string]json.RawMessage{"exp": json.RawMessage(`1`)}
		}},
		{name: "ShouldRefuseExtraClaimWhichIsTheDelegation", mutate: func(mark *federation.TrustMark) {
			mark.Extra = map[string]json.RawMessage{"delegation": json.RawMessage(`"a.b.c"`)}
		}},
		{name: "ShouldRefuseExtraClaimWhichIsNotJSON", mutate: func(mark *federation.TrustMark) {
			mark.Extra = map[string]json.RawMessage{"organization_name": json.RawMessage(`{`)}
		}},
		{name: "ShouldRefuseDelegationWhichIsNotAJWS", mutate: func(mark *federation.TrustMark) { mark.Delegation = "a.b.c" }},
		{name: "ShouldRefuseDelegationWhichIsATrustMark", mutate: func(mark *federation.TrustMark) {
			mark.Delegation = testSignTyped(t, m.owner, federation.TypeTrustMark, m.claims(testMarkOwnerID, testMarkIssuerID, testMarkListed))
		}},
		{name: "ShouldRefuseDelegationForAnotherIssuer", mutate: func(mark *federation.TrustMark) {
			mark.Delegation = delegation(testPut("sub", testEvilID))
		}},
		{name: "ShouldRefuseDelegationForAnotherType", mutate: func(mark *federation.TrustMark) {
			mark.Delegation = delegation(testPut("trust_mark_type", testMarkOwned))
		}},
		{name: "ShouldRefuseDelegationWhichExpiresBeforeTheTrustMarkIsIssued", mutate: func(mark *federation.TrustMark) {
			mark.Delegation = delegation(testPut("iat", mark.IssuedAt-10), testPut("exp", mark.IssuedAt))
		}},
		{name: "ShouldRefuseHeaderTypeOfAnEntityStatement", typ: federation.TypeEntityStatement},
		{name: "ShouldRefuseHeaderTypeOfADelegation", typ: federation.TypeTrustMarkDelegation},
		{name: "ShouldRefuseHeaderTypeOfAStatusResponse", typ: "application/Trust-Mark-Status-Response+jwt"},
		{name: "ShouldRefuseSignerWhichIsNil", signer: testNoSigner{}},
		{name: "ShouldRefuseSignerWhichDoesNotPublishTheKeyWhichSigns", signer: &testSigner{Signer: m.tmi.Signer(), keys: m.evil.TrustAnchor().Keys}},
		{name: "ShouldRefuseSignerWhichPublishesAnotherKeyWithTheKeyIdentifier", signer: &testSigner{Signer: testImpersonate(t, m.evil, m.tmi), keys: m.tmi.TrustAnchor().Keys}},
		{name: "ShouldRefuseSignerWhichDoesNotReturnItsKeys", signer: &testSigner{Signer: m.tmi.Signer(), err: errors.New("the keys are not available")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mark := valid()

			if tc.mutate != nil {
				tc.mutate(mark)
			}

			counted := &testSigner{Signer: m.tmi.Signer()}

			signer := tc.signer

			switch signer.(type) {
			case nil:
				signer = counted
			case testNoSigner:
				signer = nil
			}

			compact, err := federation.SignTrustMark(t.Context(), signer, mark, tc.typ, nil)

			testAssertError(t, err, federation.ErrServerError)
			assert.Empty(t, compact)
			assert.Equal(t, 0, counted.signs)
		})
	}

	t.Run("ShouldRefuseTrustMarkWhichIsNil", func(t *testing.T) {
		_, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), nil, "", nil)

		testAssertError(t, err, federation.ErrServerError)
	})
}

func TestSignTrustMarkDelegation(t *testing.T) {
	m := testNewMarks(t)

	validator := &federation.TrustMarkValidator{Chains: m.validator.Chains, Options: &federation.Options{}}

	t.Run("ShouldSignDelegationWhichTheValidatorAccepts", func(t *testing.T) {
		before := time.Now().Unix()

		delegation, err := federation.SignTrustMarkDelegation(t.Context(), m.owner.Signer(), testMarkOwnerID, testMarkIssuerID, testMarkOwned, time.Hour, nil)
		require.NoError(t, err)

		var claims map[string]any

		require.NoError(t, json.Unmarshal([]byte(testPayload(t, delegation)), &claims))

		assert.Len(t, claims, 5)
		assert.Equal(t, testMarkOwnerID, claims["iss"])
		assert.Equal(t, testMarkIssuerID, claims["sub"])
		assert.Equal(t, testMarkOwned, claims["trust_mark_type"])
		assert.GreaterOrEqual(t, claims["iat"], float64(before))
		assert.InDelta(t, 3600, claims["exp"].(float64)-claims["iat"].(float64), 0)

		header, err := base64.RawURLEncoding.DecodeString(strings.Split(delegation, ".")[0])
		require.NoError(t, err)

		assert.Contains(t, string(header), `"typ":"trust-mark-delegation+jwt"`)

		compact, err := federation.SignTrustMark(t.Context(), m.tmi.Signer(), &federation.TrustMark{
			Issuer: testMarkIssuerID, Subject: testLeafID, Type: testMarkOwned, IssuedAt: m.f.Now().Unix(), Delegation: delegation,
		}, "", nil)
		require.NoError(t, err)

		mark, err := validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))
		require.NoError(t, err)

		assert.InDelta(t, 3600, float64(mark.ExpiresAt)-claims["iat"].(float64), 0)
	})

	t.Run("ShouldSignDelegationWhichDoesNotExpire", func(t *testing.T) {
		delegation, err := federation.SignTrustMarkDelegation(t.Context(), m.owner.Signer(), testMarkOwnerID, testMarkIssuerID, testMarkOwned, 0, nil)
		require.NoError(t, err)

		assert.NotContains(t, testPayload(t, delegation), `"exp"`)

		_, err = validator.Validate(t.Context(), m.mark(t, m.tmi, testLeafID, testMarkOwned, testPut("delegation", delegation)), testLeafID, m.anchor(t))
		require.NoError(t, err)
	})

	testCases := []struct {
		name     string
		signer   federation.Signer
		owner    string
		issuer   string
		markType string
		lifespan time.Duration
	}{
		{name: "ShouldRefuseSignerWhichIsNil", signer: testNoSigner{}, owner: testMarkOwnerID, issuer: testMarkIssuerID, markType: testMarkOwned},
		{name: "ShouldRefuseOwnerWhichIsNotAnEntityIdentifier", owner: "tmo", issuer: testMarkIssuerID, markType: testMarkOwned},
		{name: "ShouldRefuseOwnerWhichIsEmpty", issuer: testMarkIssuerID, markType: testMarkOwned},
		{name: "ShouldRefuseIssuerWhichIsNotAnEntityIdentifier", owner: testMarkOwnerID, issuer: "https://tmi.example#a", markType: testMarkOwned},
		{name: "ShouldRefuseIssuerWhichIsEmpty", owner: testMarkOwnerID, markType: testMarkOwned},
		{name: "ShouldRefuseTypeWhichIsEmpty", owner: testMarkOwnerID, issuer: testMarkIssuerID},
		{name: "ShouldRefuseLifespanWhichIsNegative", owner: testMarkOwnerID, issuer: testMarkIssuerID, markType: testMarkOwned, lifespan: -time.Hour},
		{name: "ShouldRefuseLifespanWhichIsLessThanASecond", owner: testMarkOwnerID, issuer: testMarkIssuerID, markType: testMarkOwned, lifespan: time.Nanosecond},
		{name: "ShouldRefuseLifespanWhichIsJustLessThanASecond", owner: testMarkOwnerID, issuer: testMarkIssuerID, markType: testMarkOwned, lifespan: time.Second - time.Nanosecond},
		{name: "ShouldRefuseSignerWhichDoesNotPublishTheKeyWhichSigns", signer: &testSigner{Signer: m.owner.Signer(), keys: m.evil.TrustAnchor().Keys}, owner: testMarkOwnerID, issuer: testMarkIssuerID, markType: testMarkOwned},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer := tc.signer

			switch signer.(type) {
			case nil:
				signer = m.owner.Signer()
			case testNoSigner:
				signer = nil
			}

			delegation, err := federation.SignTrustMarkDelegation(t.Context(), signer, tc.owner, tc.issuer, tc.markType, tc.lifespan, nil)

			testAssertError(t, err, federation.ErrServerError)
			assert.Empty(t, delegation)
		})
	}
}

type testMarks struct {
	*testSimple

	tmi       *federationtest.Entity
	owner     *federationtest.Entity
	evil      *federationtest.Entity
	validator *federation.TrustMarkValidator
}

type testStatus struct {
	status string
	err    error
	hook   func()
	calls  int
	issuer *federation.TrustChain
	mark   string
	opts   *federation.Options
}

type testSigner struct {
	federation.Signer

	keys  *jose.JSONWebKeySet
	err   error
	signs int
}

type testNoSigner struct {
	federation.Signer
}

func (s *testStatus) TrustMarkStatus(_ context.Context, issuer *federation.TrustChain, mark string, opts *federation.Options) (status string, err error) {
	s.calls++

	s.issuer, s.mark, s.opts = issuer, mark, opts

	if s.hook != nil {
		s.hook()
	}

	return s.status, s.err
}

func (s *testSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.signs++

	return s.Signer.SigningKey(ctx)
}

func (s *testSigner) PublicKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	if s.keys == nil && s.err == nil {
		return s.Signer.PublicKeys(ctx)
	}

	return s.keys, s.err
}

func testNewMarks(t *testing.T) (m *testMarks) {
	t.Helper()

	m = &testMarks{testSimple: testNewSimple(t)}

	m.tmi = m.f.AddEntity(testMarkIssuerID, testAnchorID)
	m.owner = m.f.AddEntity(testMarkOwnerID)
	m.evil = m.f.AddEntity(testEvilID)

	m.evil.SetAuthorityHints(testAnchorID)

	m.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkListed: {testMarkIssuerID}, testMarkOpen: {}, testMarkOwned: {}})
	m.ta.SetClaim("trust_mark_owners", map[string]any{testMarkOwned: map[string]any{"sub": testMarkOwnerID, "jwks": m.owner.TrustAnchor().Keys}})

	m.validator = &federation.TrustMarkValidator{Chains: m.resolver(t, nil), Options: m.f.Options()}

	return m
}

func (m *testMarks) anchor(t *testing.T) (anchor *federation.EntityStatement) {
	t.Helper()

	anchor, err := federation.ParseEntityStatement(m.ta.Configuration(), federation.KindEntityStatement, m.f.Options())
	require.NoError(t, err)

	return anchor
}

func (m *testMarks) claims(issuer, subject, markType string, mutate ...func(claims map[string]any)) (claims map[string]any) {
	claims = map[string]any{"iss": issuer, "sub": subject, "trust_mark_type": markType, "iat": m.f.Now().Unix()}

	for _, change := range mutate {
		change(claims)
	}

	return claims
}

func (m *testMarks) mark(t *testing.T, issuer *federationtest.Entity, subject, markType string, mutate ...func(claims map[string]any)) (compact string) {
	t.Helper()

	claims := m.claims(issuer.ID(), subject, markType, testPut("exp", m.f.Now().Add(time.Hour).Unix()))

	for _, change := range mutate {
		change(claims)
	}

	return testSignTyped(t, issuer, federation.TypeTrustMark, claims)
}

func (m *testMarks) delegated(t *testing.T, markType string, mutate ...func(claims map[string]any)) (compact string) {
	t.Helper()

	delegation := testSignTyped(t, m.owner, federation.TypeTrustMarkDelegation, m.claims(testMarkOwnerID, testMarkIssuerID, markType, mutate...))

	return m.mark(t, m.tmi, testLeafID, markType, testPut("delegation", delegation))
}

func (m *testMarks) validate(t *testing.T, compact string) (mark *federation.TrustMark, err error) {
	t.Helper()

	return m.validator.Validate(t.Context(), compact, testLeafID, m.anchor(t))
}

func testFigure20Claims() (claims map[string]any) {
	return map[string]any{
		"trust_mark_type":   testMarkFigure20,
		"iss":               "https://trustissuer.pinarolo.example.it",
		"sub":               "https://vavuso.example.com/rp",
		"iat":               1579621160,
		"organization_name": "Pinarolo Suillus luteus",
		"policy_uri":        "https://vavuso.example.com/policy",
		"tos_uri":           "https://vavuso.example.com/tos",
	}
}

func testPut(name string, value any) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) {
		claims[name] = value
	}
}

func testDelete(name string) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) {
		delete(claims, name)
	}
}

func testWithoutValidUntil(mark *federation.TrustMark) (without *federation.TrustMark) {
	if mark == nil {
		return nil
	}

	c := *mark

	c.ValidUntil = time.Time{}

	return &c
}

func testSignTyped(t *testing.T, entity *federationtest.Entity, typ string, claims map[string]any) (compact string) {
	t.Helper()

	compact, err := federation.Sign(t.Context(), entity.Signer(), typ, claims, nil)
	require.NoError(t, err)

	return compact
}

func testSignUntyped(t *testing.T, entity *federationtest.Entity, claims map[string]any) (compact string) {
	t.Helper()

	key, err := entity.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: *key}, nil)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func testImpersonate(t *testing.T, signing, named *federationtest.Entity) (signer federation.Signer) {
	t.Helper()

	key, err := signing.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	target, err := named.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	key.KeyID = target.KeyID

	signer, err = federation.NewStaticSigner(*key)
	require.NoError(t, err)

	return signer
}

func testEncodeSegment(text string) (segment string) {
	return base64.RawURLEncoding.EncodeToString([]byte(text))
}

func testPayload(t *testing.T, compact string) (payload string) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	decoded, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)

	return string(decoded)
}

func testNumber(value int64) (text string) {
	encoded, _ := json.Marshal(value)

	return string(encoded)
}

func testKeysWhichExpire(t *testing.T, keys *jose.JSONWebKeySet, expires time.Time) (set map[string]any) {
	t.Helper()

	data, err := json.Marshal(keys)
	require.NoError(t, err)

	require.NoError(t, json.Unmarshal(data, &set))

	for _, key := range set["keys"].([]any) {
		key.(map[string]any)["exp"] = expires.Unix()
	}

	return set
}
