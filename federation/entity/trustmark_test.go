// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestNewTrustMarkIssuer(t *testing.T) {
	f := federationtest.New(t)

	owner := f.AddEntity(testOwnerID)
	signer := f.AddEntity(testIssuerID).Signer()

	delegate := func(issuer, markType string) string {
		delegation, err := federation.SignTrustMarkDelegation(t.Context(), owner.Signer(), testOwnerID, issuer, markType, time.Hour, f.Options())
		require.NoError(t, err)

		return delegation
	}

	base := func() entity.Config {
		return entity.Config{
			EntityID:       testIssuerID,
			Signer:         signer,
			AuthorityHints: testHints(testAnchorID),
			Endpoints:      entity.Endpoints{TrustMarkStatus: testIssuerID + "/status"},
			TrustMarkIssuer: &entity.TrustMarkIssuerConfig{
				Storage: entity.NewMemoryTrustMarkStorage(),
				Types:   map[string]entity.TrustMarkType{testMarkType: {}},
			},
			Options: f.Options(),
		}
	}

	one := func(markType entity.TrustMarkType) func(c *entity.Config) {
		return func(c *entity.Config) {
			c.TrustMarkIssuer.Types = map[string]entity.TrustMarkType{testMarkType: markType}
		}
	}

	testCases := []struct {
		name   string
		mutate func(c *entity.Config)
		err    string
	}{
		{"ShouldAcceptAnIssuerWithTheStatusEndpoint", func(*entity.Config) {}, ""},
		{"ShouldAcceptAnIssuerWithEveryEndpoint", func(c *entity.Config) {
			c.Endpoints.TrustMark, c.Endpoints.TrustMarkList = testIssuerID+"/mark", testIssuerID+"/marked"
		}, ""},
		{"ShouldAcceptEveryMemberOfAType", one(entity.TrustMarkType{
			Lifespan: time.Hour, LogoURI: testLogoURI, Ref: "http://tmi.example/member", Typ: testMarkHeaderType, Delegation: delegate(testIssuerID, testMarkType),
		}), ""},
		{"ShouldAcceptAnIdentifierWhichIsNotAURL", func(c *entity.Config) { c.TrustMarkIssuer.Types["urn:example:m\u00e9mber"] = entity.TrustMarkType{} }, ""},
		{"ShouldAcceptADelegationWhichIsExpiredAsItHasNoClock", func(c *entity.Config) {
			delegation := delegate(testIssuerID, testMarkType)

			c.Options = &federation.Options{Clock: testClockFunc(func() time.Time { return f.Now().Add(48 * time.Hour) })}
			c.TrustMarkIssuer.Types = map[string]entity.TrustMarkType{testMarkType: {Delegation: delegation}}
		}, ""},
		{"ShouldAcceptADelegationOfAnOwnerWhichIsTheIssuer", func(c *entity.Config) {
			delegation, err := federation.SignTrustMarkDelegation(t.Context(), signer, testIssuerID, testIssuerID, testMarkType, 0, f.Options())
			require.NoError(t, err)

			c.TrustMarkIssuer.Types = map[string]entity.TrustMarkType{testMarkType: {Delegation: delegation}}
		}, ""},
		{"ShouldRefuseAnIssuerWithoutTheStatusEndpoint", func(c *entity.Config) {
			c.Endpoints.TrustMarkStatus, c.Metadata = "", testFederationEntity("organization_name", "TMI")
		}, "Endpoints.TrustMarkStatus"},
		{"ShouldRefuseAnIssuerWithTheOtherEndpointsAndWithoutTheStatusEndpoint", func(c *entity.Config) {
			c.Endpoints = entity.Endpoints{TrustMark: testIssuerID + "/mark", TrustMarkList: testIssuerID + "/marked"}
		}, "Endpoints.TrustMarkStatus"},
		{"ShouldRefuseTheTrustMarkEndpointWithoutAnIssuer", func(c *entity.Config) {
			c.TrustMarkIssuer, c.Endpoints = nil, entity.Endpoints{TrustMark: testIssuerID + "/mark"}
		}, "Endpoints.TrustMark is"},
		{"ShouldRefuseTheStatusEndpointWithoutAnIssuer", func(c *entity.Config) { c.TrustMarkIssuer = nil }, "Endpoints.TrustMarkStatus is"},
		{"ShouldRefuseTheListEndpointWithoutAnIssuer", func(c *entity.Config) {
			c.TrustMarkIssuer, c.Endpoints = nil, entity.Endpoints{TrustMarkList: testIssuerID + "/marked"}
		}, "Endpoints.TrustMarkList is"},
		{"ShouldRefuseAnIssuerWithoutStorage", func(c *entity.Config) { c.TrustMarkIssuer.Storage = nil }, "Storage"},
		{"ShouldRefuseAnIssuerWithoutAType", func(c *entity.Config) { c.TrustMarkIssuer.Types = nil }, "Types"},
		{"ShouldRefuseAnIssuerWithAnEmptyMapOfTypes", func(c *entity.Config) { c.TrustMarkIssuer.Types = map[string]entity.TrustMarkType{} }, "Types"},
		{"ShouldRefuseATypeWithoutAnIdentifier", func(c *entity.Config) { c.TrustMarkIssuer.Types[""] = entity.TrustMarkType{} }, `""`},
		{"ShouldRefuseALifespanWhichIsNegative", one(entity.TrustMarkType{Lifespan: -time.Second}), "Lifespan"},
		{"ShouldRefuseALifespanWhichIsNotAWholeNumberOfSeconds", one(entity.TrustMarkType{Lifespan: 1500 * time.Millisecond}), "Lifespan"},
		{"ShouldRefuseALogoWhichIsNotAURL", one(entity.TrustMarkType{LogoURI: "logo.svg"}), "logo_uri"},
		{"ShouldRefuseALogoWithAnotherScheme", one(entity.TrustMarkType{LogoURI: "data:image/png;base64,AAAA"}), "logo_uri"},
		{"ShouldRefuseAReferenceWhichIsNotAURL", one(entity.TrustMarkType{Ref: "member"}), "ref"},
		{"ShouldRefuseTheTypeOfAnEntityStatement", one(entity.TrustMarkType{Typ: federation.TypeEntityStatement}), "typ"},
		{"ShouldRefuseTheTypeOfAStatusResponseAsAMediaType", one(entity.TrustMarkType{Typ: "application/Trust-Mark-Status-Response+jwt"}), "typ"},
		{"ShouldRefuseADelegationWhichIsNotAJWT", one(entity.TrustMarkType{Delegation: "a.b.c"}), "delegation"},
		{"ShouldRefuseADelegationWhichIsATrustMark", one(entity.TrustMarkType{Delegation: testMark(t, f, signer, testIssuerID, testMarkType, 0)}), "delegation"},
		{"ShouldRefuseADelegationForAnotherIssuer", one(entity.TrustMarkType{Delegation: delegate(testOtherID, testMarkType)}), "not for its issuer"},
		{"ShouldRefuseADelegationForAnotherType", one(entity.TrustMarkType{Delegation: delegate(testIssuerID, testOtherMarkType)}), "not for its type"},
		{"ShouldRefuseTheTypeOfAnAccessToken", one(entity.TrustMarkType{Typ: "at+jwt"}), "typ"},
		{"ShouldRefuseTheTypeOfALogoutTokenAsAMediaType", one(entity.TrustMarkType{Typ: "application/logout+jwt"}), "typ"},
		{"ShouldRefuseATypeWhichIsASpace", one(entity.TrustMarkType{Typ: " "}), "typ"},
		{"ShouldRefuseATypeWithALineFeed", one(entity.TrustMarkType{Typ: "a\nb+jwt"}), "typ"},
		{"ShouldRefuseATypeWhichDoesNotEndInJWT", one(entity.TrustMarkType{Typ: "member"}), "typ"},
		{"ShouldRefuseAnIdentifierWithASpace", func(c *entity.Config) {
			c.TrustMarkIssuer.Types["https://ta.example/marks/a b"] = entity.TrustMarkType{}
		}, "identifier"},
		{"ShouldRefuseAnIdentifierWhichIsASpace", func(c *entity.Config) { c.TrustMarkIssuer.Types[" "] = entity.TrustMarkType{} }, "identifier"},
		{"ShouldRefuseAnIdentifierWithALineFeed", func(c *entity.Config) {
			c.TrustMarkIssuer.Types["https://ta.example/marks/a\n"] = entity.TrustMarkType{}
		}, "identifier"},
		{"ShouldRefuseAnIdentifierWithANullCharacter", func(c *entity.Config) { c.TrustMarkIssuer.Types["member\x00"] = entity.TrustMarkType{} }, "identifier"},
		{"ShouldRefuseAnIdentifierWithANoBreakSpace", func(c *entity.Config) { c.TrustMarkIssuer.Types["member\u00a0"] = entity.TrustMarkType{} }, "identifier"},
		{"ShouldRefuseAnIdentifierWhichIsNotUTF8", func(c *entity.Config) { c.TrustMarkIssuer.Types["member\xff"] = entity.TrustMarkType{} }, "identifier"},
		{"ShouldRefuseALogoWithASpace", one(entity.TrustMarkType{LogoURI: "https://tmi.example/a logo.svg"}), "LogoURI"},
		{"ShouldRefuseALogoWithALineFeed", one(entity.TrustMarkType{LogoURI: "https://tmi.example/logo.svg\n"}), "LogoURI"},
		{"ShouldRefuseALogoWithUserinfo", one(entity.TrustMarkType{LogoURI: "https://user:secret@tmi.example/logo.svg"}), "LogoURI"},
		{"ShouldRefuseALogoWithAUser", one(entity.TrustMarkType{LogoURI: "https://tmi.example@evil.example/logo.svg"}), "LogoURI"},
		{"ShouldRefuseAReferenceWithATab", one(entity.TrustMarkType{Ref: "https://tmi.example/member\t"}), "Ref"},
		{"ShouldRefuseAReferenceWithUserinfo", one(entity.TrustMarkType{Ref: "https://user@tmi.example/member"}), "Ref"},
		{"ShouldRefuseTheSecondTypeWhichIsNotValid", func(c *entity.Config) {
			c.TrustMarkIssuer.Types[testOtherMarkType] = entity.TrustMarkType{Ref: "member"}
		}, testOtherMarkType},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := base()

			tc.mutate(&config)

			e, err := entity.New(config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, e)

				return
			}

			require.Error(t, err)

			assert.Nil(t, e)
			assert.Contains(t, err.Error(), tc.err)
		})
	}

	t.Run("ShouldCopyTheTypes", func(t *testing.T) {
		config := base()

		storage := entity.NewMemoryTrustMarkStorage()
		storage.Grant(testMarkType, testLeafID)
		storage.Grant(testOtherMarkType, testLeafID)

		config.TrustMarkIssuer.Storage = storage

		e, err := entity.New(config)
		require.NoError(t, err)

		config.TrustMarkIssuer.Types[testMarkType] = entity.TrustMarkType{Lifespan: time.Hour}
		config.TrustMarkIssuer.Types[testOtherMarkType] = entity.TrustMarkType{}

		compact, err := e.IssueTrustMark(t.Context(), testMarkType, testLeafID)
		require.NoError(t, err)

		assert.NotContains(t, testSegment(t, compact, 1), "exp")

		_, err = e.IssueTrustMark(t.Context(), testOtherMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})
}

func TestServeTrustMark(t *testing.T) {
	t.Run("ShouldIssueTheTrustMarkWhichIsGranted", func(t *testing.T) {
		i := testNewIssuer(t)

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, testLeafID))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, []string{"application/trust-mark+jwt"}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		compact := recorder.Body.String()

		header := testSegment(t, compact, 0)

		assert.Equal(t, "trust-mark+jwt", header["typ"])
		assert.NotEmpty(t, header["kid"])
		assert.Len(t, header, 3)

		now := float64(i.f.Now().Unix())

		assert.Equal(t, map[string]any{
			"iss": testIssuerID, "sub": testLeafID, "trust_mark_type": testMarkType, "iat": now, "exp": now + 3600, "logo_uri": testLogoURI, "ref": testReference,
		}, testWithoutGrant(t, testSegment(t, compact, 1)))

		// Section 7.3: the Trust Mark is one which a consumer validates with the Trust Chain of the issuer.
		mark, err := i.validate(t, compact, testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testMarkType, mark.Type)
		assert.Equal(t, []string{"grant " + testMarkType + " " + testLeafID}, i.store.Calls())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldIssueTheSameWithTheExportedMethod", func(t *testing.T) {
		i := testNewIssuer(t)

		compact, err := i.e.IssueTrustMark(t.Context(), testMarkType, testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, testLeafID)).Body.String(), compact)
	})

	t.Run("ShouldIssueATrustMarkWhichDoesNotExpire", func(t *testing.T) {
		i := testNewIssuer(t)

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOtherMarkType, testLeafID))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, map[string]any{
			"iss": testIssuerID, "sub": testLeafID, "trust_mark_type": testOtherMarkType, "iat": float64(i.f.Now().Unix()),
		}, testWithoutGrant(t, testSegment(t, recorder.Body.String(), 1)))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldIssueATrustMarkAboutTheIssuer", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testMarkType, testIssuerID)

		compact, err := i.e.IssueTrustMark(t.Context(), testMarkType, testIssuerID)
		require.NoError(t, err)

		_, err = i.validate(t, compact, testIssuerID)

		assert.NoError(t, err)
	})

	t.Run("ShouldNotPermitACacheToKeepTheTrustMarkPastItsExpiry", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testShortMarkType, testLeafID)

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testShortMarkType, testLeafID))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, []string{"max-age=30"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldSignWithTheTypeOfTheFederation", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testTypedMarkType, testLeafID)

		compact, err := i.e.IssueTrustMark(t.Context(), testTypedMarkType, testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testMarkHeaderType, testSegment(t, compact, 0)["typ"])
	})

	t.Run("ShouldAnswerHead", func(t *testing.T) {
		i := testNewIssuer(t)

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodHead, testMarkTarget(testMarkType, testLeafID))

		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Equal(t, []string{"application/trust-mark+jwt"}, recorder.Header().Values("Content-Type"))
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		i := testNewIssuer(t)

		testCases := []struct {
			name   string
			query  string
			status int
			code   string
		}{
			{"ShouldRefuseASubjectWhichIsNotGranted", "?trust_mark_type=" + url.QueryEscape(testMarkType) + "&sub=" + url.QueryEscape(testOtherID), http.StatusNotFound, "not_found"},
			{"ShouldRefuseATypeWhichIsNotGrantedToTheSubject", "?trust_mark_type=" + url.QueryEscape(testShortMarkType) + "&sub=" + url.QueryEscape(testLeafID), http.StatusNotFound, "not_found"},
			{"ShouldRefuseATypeWhichIsNotConfigured", "?trust_mark_type=" + url.QueryEscape(testUnknownType) + "&sub=" + url.QueryEscape(testLeafID), http.StatusNotFound, "not_found"},
			{"ShouldRefuseARequestWithoutParameters", "", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARequestWithoutTheType", "?sub=" + url.QueryEscape(testLeafID), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARequestWithoutTheSubject", "?trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptyType", "?trust_mark_type=&sub=" + url.QueryEscape(testLeafID), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptySubject", "?sub=&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", "?sub=rp&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedSubject", "?sub=" + url.QueryEscape(testLeafID) + "&sub=" + url.QueryEscape(testLeafID) + "&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedType", "?sub=" + url.QueryEscape(testLeafID) + "&trust_mark_type=a&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnotherMethod", "", http.StatusMethodNotAllowed, "invalid_request"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				method := http.MethodGet

				if tc.status == http.StatusMethodNotAllowed {
					method = http.MethodPost
				}

				recorder := testRequest(t, i.e.ServeTrustMark, method, "/mark"+tc.query)

				testAssertError(t, recorder, tc.status, tc.code)

				if tc.status == http.StatusMethodNotAllowed {
					assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
				}
			})
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldRefuseWithTheExportedMethod", func(t *testing.T) {
		i := testNewIssuer(t)

		testCases := []struct {
			name     string
			markType string
			subject  string
			err      *federation.Error
		}{
			{"ShouldRefuseASubjectWhichIsNotGranted", testMarkType, testOtherID, federation.ErrNotFound},
			{"ShouldRefuseATypeWhichIsNotConfigured", testUnknownType, testLeafID, federation.ErrNotFound},
			{"ShouldRefuseAnEmptyType", "", testLeafID, federation.ErrNotFound},
			{"ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", testMarkType, "https://rp.example#fragment", federation.ErrInvalidRequest},
			{"ShouldRefuseAnEmptySubject", testMarkType, "", federation.ErrInvalidRequest},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				compact, err := i.e.IssueTrustMark(t.Context(), tc.markType, tc.subject)

				testAssertCoded(t, err, tc.err)
				assert.Empty(t, compact)
			})
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldNotAskTheStorageForATypeWhichIsNotConfiguredOrASubjectWhichIsNotValid", func(t *testing.T) {
		i := testNewIssuer(t)

		testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testUnknownType, testLeafID))
		testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, "rp"))

		assert.Empty(t, i.store.Calls())
	})

	t.Run("ShouldAnswerNotFoundWhenTheEntityIsNotAnIssuer", func(t *testing.T) {
		f := federationtest.New(t)

		e, err := entity.New(testLeafConfig(f))
		require.NoError(t, err)

		testAssertError(t, testRequest(t, e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, testLeafID)), http.StatusNotFound, "not_found")
		testAssertError(t, testStatus(t, e, "a.b.c"), http.StatusNotFound, "not_found")
		testAssertError(t, testRequest(t, e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type=a"), http.StatusNotFound, "not_found")

		_, err = e.IssueTrustMark(t.Context(), testMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldReportAnErrorOfTheStorage", func(t *testing.T) {
		i := testNewIssuer(t)

		for _, cause := range []error{errTestFault, federation.ErrServerError.WithCause(errTestFault), federation.ErrInvalidRequest.WithCause(errTestFault)} {
			i.store.Set(func(s *testMarkStore) {
				s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) {
					return &entity.TrustMarkGrant{}, cause
				}
			})

			recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, testLeafID))

			description := testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

			assert.NotContains(t, description, errTestFault.Error())
		}

		reported := i.errs.Wait(t, 3)

		require.Len(t, reported, 3)

		assert.ErrorIs(t, reported[0], errTestFault)
	})

	t.Run("ShouldNotReportARequestWhichWasCancelled", func(t *testing.T) {
		i := testNewIssuer(t)

		ctx, cancel := context.WithCancel(t.Context())

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(ctx context.Context, _, _ string) (*entity.TrustMarkGrant, error) {
				cancel()

				return &entity.TrustMarkGrant{}, ctx.Err()
			}
		})

		recorder := httptest.NewRecorder()

		i.e.ServeTrustMark(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, testMarkTarget(testMarkType, testLeafID), nil))

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldReportASignerWhichFails", func(t *testing.T) {
		i := testNewIssuer(t)

		i.signer.Set(nil)

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testMarkType, testLeafID))

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

		assert.Len(t, i.errs.Wait(t, 1), 1)
	})
}

func TestServeTrustMarkDelegation(t *testing.T) {
	testCases := []struct {
		name       string
		lifespan   time.Duration
		delegation time.Duration
		expires    time.Duration
		control    string
	}{
		{"ShouldExpireWithTheLifespanWhenTheDelegationDoesNotExpire", time.Hour, 0, time.Hour, "max-age=60"},
		{"ShouldExpireWithTheLifespanWhenItIsTheEarlier", time.Hour, 2 * time.Hour, time.Hour, "max-age=60"},
		{"ShouldExpireWithTheDelegationWhenItIsTheEarlier", time.Hour, 30 * time.Minute, 30 * time.Minute, "max-age=60"},
		{"ShouldExpireWithTheDelegationWhenTheLifespanIsZero", 0, 30 * time.Minute, 30 * time.Minute, "max-age=60"},
		{"ShouldNotExpireWhenNeitherDoes", 0, 0, 0, "max-age=60"},
		{"ShouldNotBeCachedPastTheDelegation", time.Hour, 20 * time.Second, 20 * time.Second, "max-age=20"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			i := testNewIssuer(t, testWithDelegation(tc.lifespan, tc.delegation))

			recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOwnedMarkType, testLeafID))

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			claims := testSegment(t, recorder.Body.String(), 1)

			assert.Equal(t, i.config.TrustMarkIssuer.Types[testOwnedMarkType].Delegation, claims["delegation"])
			assert.Equal(t, []string{tc.control}, recorder.Header().Values("Cache-Control"))

			if tc.expires == 0 {
				assert.NotContains(t, claims, "exp")
			} else {
				assert.Equal(t, float64(i.f.Now().Add(tc.expires).Unix()), claims["exp"])
			}

			// Section 7.2.2: the delegation is one which the keys of the owner in the Trust Anchor validate.
			mark, err := i.validate(t, recorder.Body.String(), testLeafID)
			require.NoError(t, err)

			assert.Equal(t, testOwnedMarkType, mark.Type)
			assert.Empty(t, i.errs.Errors())
		})
	}

	t.Run("ShouldIssueNothingWithADelegationWhichIsExpired", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 30*time.Minute))

		i.store.Reset()

		for _, after := range []time.Duration{30 * time.Minute, 31 * time.Minute} {
			i.f.SetNow(i.f.Now().Add(after))

			signed := i.signer.Signed()

			for range 3 {
				recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOwnedMarkType, testLeafID))

				assert.NotContains(t, testAssertError(t, recorder, http.StatusNotFound, "not_found"), "delegation")
			}

			_, err := i.e.IssueTrustMark(t.Context(), testOwnedMarkType, testLeafID)

			testAssertCoded(t, err, federation.ErrNotFound)
			assert.ErrorContains(t, err, "delegation")

			assert.Equal(t, signed, i.signer.Signed())

			// Section 8.5.2: the listing of the type has no Entity, and the two endpoints agree.
			assert.Equal(t, "[]", testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOwnedMarkType)).Body.String())
		}

		assert.Empty(t, i.store.Calls())

		reported := i.errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.Contains(t, reported[0].Error(), "delegation")
		assert.ErrorIs(t, reported[0], federation.ErrServerError)
	})

	t.Run("ShouldIssueUntilTheSecondBeforeTheDelegationExpires", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 30*time.Minute))

		expires := i.f.Now().Add(30 * time.Minute)

		i.f.SetNow(expires.Add(-time.Second))

		recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOwnedMarkType, testLeafID))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, float64(expires.Unix()), testSegment(t, recorder.Body.String(), 1)["exp"])
		assert.Equal(t, []string{"max-age=1"}, recorder.Header().Values("Cache-Control"))
	})
}

func TestServeTrustMarkCacheControl(t *testing.T) {
	testCases := []struct {
		name     string
		have     time.Time
		expected string
	}{
		{"ShouldLimitTheAge", time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC), "max-age=60"},
		{"ShouldLimitTheAgeWhenTheExpiryExceedsADuration", time.Date(2350, time.January, 1, 0, 0, 0, 0, time.UTC), "max-age=60"},
		{"ShouldLimitTheAgeWhenTheExpiryIsTheLastYear", time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC), "max-age=60"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			i := testNewIssuer(t, func(t *testing.T, i *testIssuer) {
				t.Helper()

				testWithDelegation(0, 0)(t, i)

				compact, err := federation.Sign(t.Context(), i.owner.Signer(), "trust-mark-delegation+jwt", map[string]any{
					"iss": testOwnerID, "sub": testIssuerID, "trust_mark_type": testOwnedMarkType, "iat": i.f.Now().Unix(), "exp": tc.have.Unix(),
				}, nil)
				require.NoError(t, err)

				i.config.TrustMarkIssuer.Types[testOwnedMarkType] = entity.TrustMarkType{Delegation: compact}
			})

			recorder := testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOwnedMarkType, testLeafID))

			require.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, []string{tc.expected}, recorder.Header().Values("Cache-Control"))
		})
	}
}

func TestServeTrustMarkStatus(t *testing.T) {
	t.Run("ShouldAnswerActive", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		recorder := testStatus(t, i.e, mark)

		i.assertStatus(t, recorder, mark, federation.StatusActive)

		header := testSegment(t, recorder.Body.String(), 0)

		assert.Equal(t, "trust-mark-status-response+jwt", header["typ"])
		assert.NotEmpty(t, header["kid"])
		assert.Equal(t, map[string]any{
			"iss": testIssuerID, "iat": float64(i.f.Now().Unix()), "trust_mark": mark, "status": "active",
		}, testSegment(t, recorder.Body.String(), 1))
		assert.Equal(t, []string{"grant " + testMarkType + " " + testLeafID, "status " + testMarkType + " " + testLeafID}, i.store.Calls())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldAnswerRevoked", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testOtherMarkType)

		i.storage.Revoke(testOtherMarkType, testLeafID)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusRevoked)
	})

	t.Run("ShouldAnswerExpired", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		i.f.SetNow(i.f.Now().Add(time.Hour - time.Second))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(time.Second))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusExpired)
	})

	t.Run("ShouldAnswerRevokedForATrustMarkWhichIsRevokedAndExpired", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		i.storage.Revoke(testMarkType, testLeafID)
		i.f.SetNow(i.f.Now().Add(2 * time.Hour))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusRevoked)
	})

	t.Run("ShouldAnswerInvalid", func(t *testing.T) {
		i := testNewIssuer(t)

		other := i.f.AddEntity(testOtherID).Signer()

		configuration, err := i.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		rotated := i.issue(t, testOtherMarkType)

		i.tmi.RotateKey()
		i.signer.Set(i.tmi.Signer())

		future := testMarkAt(t, i.f.Now().Add(time.Minute), i.signer, testLeafID, testMarkType, 0)

		current := i.issue(t, testOtherMarkType)

		i.store.Reset()

		testCases := []struct {
			name string
			mark string
		}{
			{"ShouldAnswerInvalidForASignatureWhichIsChanged", testTamper(current)},
			{"ShouldAnswerInvalidForATrustMarkWhichAnotherKeySignsWithTheIssuer", testMarkAt(t, i.f.Now(), other, testLeafID, testMarkType, 0)},
			{"ShouldAnswerInvalidForATrustMarkWhichAnotherKeySignsAndWhichIsExpired", testMarkAt(t, i.f.Now().Add(-2*time.Hour), other, testLeafID, testMarkType, time.Hour)},
			{"ShouldAnswerInvalidForAnEntityConfigurationOfTheIssuer", configuration},
			{"ShouldAnswerInvalidForATrustMarkWhichIsIssuedInTheFuture", future},
			{"ShouldAnswerInvalidForATrustMarkOfAKeyWhichIsRotatedOut", rotated},
			{"ShouldAnswerInvalidForAnUnsignedJWTWithTheIssuer", testUnsigned(`{"alg":"none","typ":"trust-mark+jwt"}`, `{"iss":"`+testIssuerID+`","sub":"`+testLeafID+`","trust_mark_type":"`+testMarkType+`","iat":1}`)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i.assertStatus(t, testStatus(t, i.e, tc.mark), tc.mark, federation.StatusInvalid)
			})
		}

		// Section 8.4.2: the storage is not asked about a Trust Mark whose signature does not validate.
		assert.Empty(t, i.store.Calls())

		i.assertStatus(t, testStatus(t, i.e, current), current, federation.StatusActive)

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		i := testNewIssuer(t)

		other := i.f.AddEntity(testOtherID).Signer()

		foreign, err := federation.SignTrustMark(t.Context(), other, &federation.TrustMark{Issuer: testOtherID, Subject: testLeafID, Type: testMarkType, IssuedAt: i.f.Now().Unix()}, "", nil)
		require.NoError(t, err)

		impersonated, err := federation.SignTrustMark(t.Context(), i.signer, &federation.TrustMark{Issuer: testOtherID, Subject: testLeafID, Type: testMarkType, IssuedAt: i.f.Now().Unix()}, "", nil)
		require.NoError(t, err)

		testCases := []struct {
			name   string
			mark   string
			status int
			code   string
		}{
			{"ShouldAnswerNotFoundForATrustMarkOfAnotherIssuer", foreign, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForATrustMarkOfAnotherIssuerWhichThisEntitySigned", impersonated, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForAnotherJWTOfAnotherIssuer", i.ta.Configuration(), http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForATrustMarkWhichTheStorageDoesNotKnow", testMarkAt(t, i.f.Now(), i.signer, testOtherID, testMarkType, 0), http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForATrustMarkOfATypeWhichIsNotConfigured", testMarkAt(t, i.f.Now(), i.signer, testLeafID, testUnknownType, 0), http.StatusNotFound, "not_found"},
			{"ShouldRefuseTextWhichIsNotAJWT", "trust-mark", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAJWTWithoutAPayload", "a.b.c", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAJWTWithoutAnIssuer", testUnsigned(`{"alg":"none"}`, `{"sub":"`+testLeafID+`"}`), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAJWTWhichNamesTheIssuerTwice", testUnsigned(`{"alg":"none"}`, `{"iss":"`+testOtherID+`","iss":"`+testIssuerID+`"}`), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseATrustMarkWhichIsLargerThanTheResponseIsPermitted", testUnsigned(`{"alg":"none"}`, `{"iss":"`+testIssuerID+`","pad":"`+strings.Repeat("a", 60000)+`"}`), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptyTrustMark", "", http.StatusBadRequest, "invalid_request"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				testAssertError(t, testStatus(t, i.e, tc.mark), tc.status, tc.code)
			})
		}

		i.store.Reset()

		testAssertError(t, testStatus(t, i.e, testMarkAt(t, i.f.Now(), i.signer, testLeafID, testUnknownType, 0)), http.StatusNotFound, "not_found")

		// Section 8.4.2: the storage is not asked about a type of Trust Mark which the Entity does not issue.
		assert.Empty(t, i.store.Calls())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldRefuseARequestWhichIsNotAFormWhichIsPosted", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		form := url.Values{"trust_mark": {mark}}.Encode()

		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut} {
			recorder := testRequest(t, i.e.ServeTrustMarkStatus, method, "/status?"+form)

			assert.Equal(t, http.StatusMethodNotAllowed, recorder.Code)
			assert.Equal(t, []string{"POST"}, recorder.Header().Values("Allow"))
			assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
		}

		testAssertError(t, testRequest(t, i.e.ServeTrustMarkStatus, http.MethodGet, "/status?"+form), http.StatusMethodNotAllowed, "invalid_request")

		testCases := []struct {
			name        string
			target      string
			contentType string
			body        string
			status      int
		}{
			{"ShouldRefuseAFormWithoutTheTrustMark", "/status", "application/x-www-form-urlencoded", "mark=" + mark, http.StatusBadRequest},
			{"ShouldRefuseATrustMarkInTheQuery", "/status?" + form, "application/x-www-form-urlencoded", "", http.StatusBadRequest},
			{"ShouldRefuseARepeatedTrustMark", "/status", "application/x-www-form-urlencoded", form + "&" + form, http.StatusBadRequest},
			{"ShouldRefuseAnotherContentType", "/status", "application/json", form, http.StatusBadRequest},
			{"ShouldRefuseNoContentType", "/status", "", form, http.StatusBadRequest},
			{"ShouldRefuseABodyWhichIsLargerThanIsPermitted", "/status", "application/x-www-form-urlencoded", "trust_mark=" + strings.Repeat("a", 131072), http.StatusRequestEntityTooLarge},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, strings.NewReader(tc.body))

				if tc.contentType != "" {
					request.Header.Set("Content-Type", tc.contentType)
				}

				recorder := httptest.NewRecorder()

				i.e.ServeTrustMarkStatus(recorder, request)

				testAssertError(t, recorder, tc.status, "invalid_request")
			})
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldAcceptAFormWithACharset", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/status", strings.NewReader(url.Values{"trust_mark": {mark}, "unknown": {"1"}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")

		recorder := httptest.NewRecorder()

		i.e.ServeTrustMarkStatus(recorder, request)

		i.assertStatus(t, recorder, mark, federation.StatusActive)
	})

	t.Run("ShouldGiveTheStorageTheTrustMark", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		var asked *federation.TrustMark

		i.store.Set(func(s *testMarkStore) {
			s.status = func(_ context.Context, mark *federation.TrustMark) (string, error) {
				asked = mark

				return federation.StatusActive, nil
			}
		})

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		now := i.f.Now().Unix()

		require.NotNil(t, asked)

		// Section 7.1: the storage finds the additional Claims of its grant in the Trust Mark.
		grant, err := i.storage.GetTrustMarkGrant(t.Context(), testMarkType, testLeafID)
		require.NoError(t, err)

		identifier, err := json.Marshal(grant.Claims[entity.ClaimTrustMarkGrant])
		require.NoError(t, err)

		assert.Equal(t, &federation.TrustMark{
			Issuer: testIssuerID, Subject: testLeafID, Type: testMarkType, IssuedAt: now, ExpiresAt: now + 3600, LogoURI: testLogoURI, Ref: testReference,
			Extra: map[string]json.RawMessage{entity.ClaimTrustMarkGrant: identifier},
		}, asked)

		// Section 8.4.2: a Trust Mark which is expired is one which the storage is asked about, as one it does not know
		// is answered with the status code 404.
		i.f.SetNow(i.f.Now().Add(2 * time.Hour))

		asked = nil

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusExpired)

		require.NotNil(t, asked)

		assert.Equal(t, testLeafID, asked.Subject)
	})

	t.Run("ShouldAnswerTheStatusOfTheStorage", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		expired := testMarkAt(t, i.f.Now().Add(-2*time.Hour), i.signer, testLeafID, testMarkType, time.Hour)

		testCases := []struct {
			name     string
			mark     string
			status   string
			expected string
		}{
			{"ShouldAnswerActive", mark, "active", "active"},
			{"ShouldAnswerRevoked", mark, "revoked", "revoked"},
			{"ShouldAnswerExpiredOfTheStorage", mark, "expired", "expired"},
			{"ShouldAnswerInvalidOfTheStorage", mark, "invalid", "invalid"},
			{"ShouldAnswerAStatusWhichAFederationDefines", mark, "suspended", "suspended"},
			{"ShouldAnswerExpiredForATrustMarkWhichIsExpiredAndTheStorageHasAsActive", expired, "active", "expired"},
			{"ShouldAnswerRevokedForATrustMarkWhichIsExpired", expired, "revoked", "revoked"},
			{"ShouldAnswerAStatusWhichAFederationDefinesForATrustMarkWhichIsExpired", expired, "suspended", "suspended"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i.store.Set(func(s *testMarkStore) {
					s.status = func(context.Context, *federation.TrustMark) (string, error) { return tc.status, nil }
				})

				i.assertStatus(t, testStatus(t, i.e, tc.mark), tc.mark, tc.expected)
			})
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldNeverAnswerActiveWhenTheStorageFails", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		testCases := []struct {
			name   string
			status string
			err    error
		}{
			{"ShouldReportAnError", "", errTestFault},
			{"ShouldReportAnErrorWithTheStatusActive", "active", errTestFault},
			{"ShouldReportAnErrorWithAnotherCode", "active", federation.ErrInvalidRequest.WithCause(errTestFault)},
			{"ShouldReportAStatusWhichIsEmpty", "", nil},
		}

		for n, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i.store.Set(func(s *testMarkStore) {
					s.status = func(context.Context, *federation.TrustMark) (string, error) { return tc.status, tc.err }
				})

				description := testAssertError(t, testStatus(t, i.e, mark), http.StatusInternalServerError, "server_error")

				assert.NotContains(t, description, errTestFault.Error())
				assert.Len(t, i.errs.Wait(t, n+1), n+1)
			})
		}

		i.store.Set(func(s *testMarkStore) {
			s.status = func(context.Context, *federation.TrustMark) (string, error) {
				return "active", fmt.Errorf("wrapped: %w", federation.ErrNotFound)
			}
		})

		testAssertError(t, testStatus(t, i.e, mark), http.StatusNotFound, "not_found")

		assert.Len(t, i.errs.Wait(t, len(testCases)), len(testCases))
	})

	t.Run("ShouldReportKeysWhichAreNotObtained", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		i.signer.FailKeys(errTestFault)

		testAssertError(t, testStatus(t, i.e, mark), http.StatusInternalServerError, "server_error")

		reported := i.errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.ErrorIs(t, reported[0], errTestFault)
	})

	t.Run("ShouldNotReportARequestWhichWasCancelled", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		ctx, cancel := context.WithCancel(t.Context())

		i.store.Set(func(s *testMarkStore) {
			s.status = func(ctx context.Context, _ *federation.TrustMark) (string, error) {
				cancel()

				return "active", nil
			}
		})

		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/status", strings.NewReader(url.Values{"trust_mark": {mark}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		recorder := httptest.NewRecorder()

		i.e.ServeTrustMarkStatus(recorder, request)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldAnswerForATrustMarkWithTheTypeOfTheFederation", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testTypedMarkType, testLeafID)

		mark := i.issue(t, testTypedMarkType)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		// Section 7: a 'typ' which is not that of the type of the Trust Mark is not recognized.
		other, err := federation.SignTrustMark(t.Context(), i.signer, &federation.TrustMark{Issuer: testIssuerID, Subject: testLeafID, Type: testMarkType, IssuedAt: i.f.Now().Unix()}, testMarkHeaderType, nil)
		require.NoError(t, err)

		i.assertStatus(t, testStatus(t, i.e, other), other, federation.StatusInvalid)
	})

	t.Run("ShouldAnswerForATrustMarkWithADelegationWhichIsExpired", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 30*time.Minute))

		mark := i.issue(t, testOwnedMarkType)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(30 * time.Minute))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusExpired)

		assert.Empty(t, i.errs.Errors())
	})
}

func TestServeTrustMarkList(t *testing.T) {
	t.Run("ShouldListTheSubjectsOfAType", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testMarkType, testOtherID)
		i.storage.Grant(testMarkType, testIssuerID)
		i.storage.Grant(testOtherMarkType, testBothID)
		i.store.Reset()

		recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?unknown=1&trust_mark_type="+url.QueryEscape(testMarkType))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
		assert.Equal(t, `["https://other.example","https://rp.example","https://tmi.example"]`, recorder.Body.String())
		assert.Equal(t, []string{"list " + testMarkType}, i.store.Calls())

		recorder = testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOtherMarkType))

		assert.Equal(t, `["https://both.example","https://rp.example"]`, recorder.Body.String())

		i.storage.Revoke(testOtherMarkType, testLeafID)

		recorder = testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOtherMarkType))

		assert.Equal(t, `["https://both.example"]`, recorder.Body.String())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldFilterBySubject", func(t *testing.T) {
		i := testNewIssuer(t)

		i.storage.Grant(testMarkType, testOtherID)
		i.store.Reset()

		testCases := []struct {
			name     string
			markType string
			subject  string
			expected string
			calls    []string
		}{
			{"ShouldListTheSubjectWhichHasTheTrustMark", testMarkType, testLeafID, `["https://rp.example"]`, []string{"grant " + testMarkType + " " + testLeafID}},
			{"ShouldListNoneForASubjectWithoutTheTrustMark", testMarkType, testBothID, `[]`, []string{"grant " + testMarkType + " " + testBothID}},
			{"ShouldListNoneForASubjectWithAnotherTrustMark", testOtherMarkType, testOtherID, `[]`, []string{"grant " + testOtherMarkType + " " + testOtherID}},
			{"ShouldListNoneForATypeWhichIsNotConfigured", testUnknownType, testLeafID, `[]`, nil},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i.store.Reset()

				recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(tc.markType)+"&sub="+url.QueryEscape(tc.subject))

				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

				assert.Equal(t, tc.expected, recorder.Body.String())
				assert.Equal(t, tc.calls, i.store.Calls())
			})
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldListNoneOfATypeWhichIsNotConfiguredWithoutTheStorage", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Reset()

		recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testUnknownType))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, "[]", recorder.Body.String())
		assert.Empty(t, i.store.Calls())
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Reset()

		testCases := []struct {
			name   string
			query  string
			status int
		}{
			{"ShouldRefuseARequestWithoutTheType", "", http.StatusBadRequest},
			{"ShouldRefuseARequestWithOnlyTheSubject", "?sub=" + url.QueryEscape(testLeafID), http.StatusBadRequest},
			{"ShouldRefuseAnEmptyType", "?trust_mark_type=", http.StatusBadRequest},
			{"ShouldRefuseARepeatedType", "?trust_mark_type=a&trust_mark_type=b", http.StatusBadRequest},
			{"ShouldRefuseAnEmptySubject", "?sub=&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest},
			{"ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", "?sub=rp&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest},
			{"ShouldRefuseARepeatedSubject", "?sub=" + url.QueryEscape(testLeafID) + "&sub=" + url.QueryEscape(testOtherID) + "&trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusBadRequest},
			{"ShouldRefuseAnotherMethod", "?trust_mark_type=" + url.QueryEscape(testMarkType), http.StatusMethodNotAllowed},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				method := http.MethodGet

				if tc.status == http.StatusMethodNotAllowed {
					method = http.MethodPost
				}

				recorder := testRequest(t, i.e.ServeTrustMarkList, method, "/marked"+tc.query)

				testAssertError(t, recorder, tc.status, "invalid_request")
			})
		}

		assert.Empty(t, i.store.Calls())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldCheckWhatTheStorageReturns", func(t *testing.T) {
		testCases := []struct {
			name     string
			subjects []string
			err      error
			expected string
		}{
			{"ShouldListAnEmptyArrayForNil", nil, nil, `[]`},
			{"ShouldListAnEmptyArrayForNone", []string{}, nil, `[]`},
			{"ShouldListInTheOrderOfTheCodePoints", []string{"https://b.example", "https://a.example/z", "https://a.example"}, nil, `["https://a.example","https://a.example/z","https://b.example"]`},
			{"ShouldReportASubjectWhichIsNotAnEntityIdentifier", []string{testLeafID, "rp"}, nil, ""},
			{"ShouldReportASubjectWhichIsEmpty", []string{""}, nil, ""},
			{"ShouldReportASubjectWhichIsReturnedTwice", []string{testLeafID, testOtherID, testLeafID}, nil, ""},
			{"ShouldReportAnError", []string{testLeafID}, errTestFault, ""},
			{"ShouldReportAnErrorWhichIsNotFound", nil, federation.ErrNotFound, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i := testNewIssuer(t)

				returned := slices.Clone(tc.subjects)

				i.store.Set(func(s *testMarkStore) {
					s.list = func(context.Context, string) ([]string, error) { return returned, tc.err }
				})

				recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testMarkType))

				assert.Equal(t, tc.subjects, returned)

				if tc.expected != "" {
					require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

					assert.Equal(t, tc.expected, recorder.Body.String())
					assert.Empty(t, i.errs.Errors())

					return
				}

				testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

				assert.Len(t, i.errs.Wait(t, 1), 1)
			})
		}
	})

	t.Run("ShouldReportAnErrorOfTheStorageForASubject", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) {
				return &entity.TrustMarkGrant{}, errTestFault
			}
		})

		recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testMarkType)+"&sub="+url.QueryEscape(testLeafID))

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

		assert.Len(t, i.errs.Wait(t, 1), 1)
	})

	t.Run("ShouldListNoneOfATypeWhoseDelegationIsExpired", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 30*time.Minute))

		target := "/marked?trust_mark_type=" + url.QueryEscape(testOwnedMarkType)

		assert.Equal(t, `["https://rp.example"]`, testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target).Body.String())
		assert.Equal(t, `["https://rp.example"]`, testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target+"&sub="+url.QueryEscape(testLeafID)).Body.String())

		i.f.SetNow(i.f.Now().Add(30 * time.Minute))
		i.store.Reset()

		for _, query := range []string{"", "&sub=" + url.QueryEscape(testLeafID)} {
			recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target+query)

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			assert.Equal(t, "[]", recorder.Body.String())
		}

		assert.Empty(t, i.store.Calls())

		reported := i.errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.Contains(t, reported[0].Error(), "delegation")
	})
}

func TestListTrustMarkFilters(t *testing.T) {
	setup := func(t *testing.T) (e *entity.Entity, storage *entity.MemoryTrustMarkStorage, store *testMarkStore, subordinates *testStore, errs *testErrors) {
		t.Helper()

		f := federationtest.New(t)

		storage = entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)
		storage.Grant(testMarkType, testProviderID)
		storage.Grant(testMarkType, testOtherID)
		storage.Grant(testOtherMarkType, testIntermediateID)
		storage.Grant(testOtherMarkType, testLeafID)

		store, subordinates, errs = &testMarkStore{inner: storage}, &testStore{inner: entity.NewMemorySubordinateStorage(testListed()...)}, &testErrors{}

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour
		config.Subordinates = subordinates
		config.Endpoints.TrustMarkStatus = testAnchorID + "/status"
		config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: store, Types: map[string]entity.TrustMarkType{testMarkType: {}, testOtherMarkType: {}, testShortMarkType: {}}}
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		return e, storage, store, subordinates, errs
	}

	t.Run("ShouldFilter", func(t *testing.T) {
		e, _, store, subordinates, errs := setup(t)

		all := []string{testBothID, testIntermediateID, testProviderID, testLeafID}

		testCases := []struct {
			name     string
			query    string
			expected []string
			calls    []string
		}{
			{"ShouldListTheSubordinatesWithATrustMark", "?trust_marked=true", []string{testIntermediateID, testProviderID, testLeafID}, []string{"list " + testMarkType, "list " + testOtherMarkType, "list " + testShortMarkType}},
			{"ShouldNotFilterWhenTrustMarkedIsFalse", "?trust_marked=false", all, nil},
			{"ShouldListTheSubordinatesWithTheType", "?trust_mark_type=" + url.QueryEscape(testMarkType), []string{testProviderID, testLeafID}, []string{"list " + testMarkType}},
			{"ShouldListTheSubordinatesWithTheOtherType", "?trust_mark_type=" + url.QueryEscape(testOtherMarkType), []string{testIntermediateID, testLeafID}, []string{"list " + testOtherMarkType}},
			{"ShouldListNoneOfATypeWhichNoSubordinateHas", "?trust_mark_type=" + url.QueryEscape(testShortMarkType), []string{}, []string{"list " + testShortMarkType}},
			{"ShouldListNoneOfATypeWhichIsNotConfigured", "?trust_mark_type=" + url.QueryEscape(testUnknownType), []string{}, nil},
			{"ShouldListTheSubordinatesWithTheTypeWhenBothAreGiven", "?trust_marked=true&trust_mark_type=" + url.QueryEscape(testOtherMarkType), []string{testIntermediateID, testLeafID}, []string{"list " + testOtherMarkType}},
			{"ShouldListTheSubordinatesWithTheTypeWhenTrustMarkedIsFalse", "?trust_marked=false&trust_mark_type=" + url.QueryEscape(testMarkType), []string{testProviderID, testLeafID}, []string{"list " + testMarkType}},
			{"ShouldApplyTheEntityTypeAndTheTrustMark", "?entity_type=openid_provider&trust_marked=true", []string{testProviderID}, []string{"list " + testMarkType, "list " + testOtherMarkType, "list " + testShortMarkType}},
			{"ShouldApplyIntermediateAndTheType", "?intermediate=true&trust_mark_type=" + url.QueryEscape(testOtherMarkType), []string{testIntermediateID}, []string{"list " + testOtherMarkType}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				store.Reset()

				lists := subordinates.Lists()

				recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+tc.query)

				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

				expected, err := json.Marshal(tc.expected)
				require.NoError(t, err)

				assert.Equal(t, string(expected), recorder.Body.String())
				assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

				// Section 8.2.1: the storage is asked once for a type, and never once for a Subordinate.
				assert.Equal(t, tc.calls, store.Calls())
				assert.Equal(t, lists+1, subordinates.Lists())
			})
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldNotListASubordinateWhoseTrustMarkIsRevoked", func(t *testing.T) {
		e, storage, _, _, errs := setup(t)

		storage.Revoke(testMarkType, testProviderID)
		storage.Revoke(testOtherMarkType, testLeafID)

		assert.Equal(t, `["https://int.example","https://rp.example"]`, testRequest(t, e.ServeList, http.MethodGet, "/list?trust_marked=true").Body.String())
		assert.Equal(t, `["https://rp.example"]`, testRequest(t, e.ServeList, http.MethodGet, "/list?trust_mark_type="+url.QueryEscape(testMarkType)).Body.String())
		assert.Equal(t, `["https://int.example"]`, testRequest(t, e.ServeList, http.MethodGet, "/list?trust_mark_type="+url.QueryEscape(testOtherMarkType)).Body.String())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		e, _, store, subordinates, errs := setup(t)

		store.Reset()

		for _, query := range []string{"?trust_marked=maybe", "?trust_marked=true&trust_marked=true", "?trust_mark_type=", "?trust_mark_type=a&trust_mark_type=b"} {
			testAssertError(t, testRequest(t, e.ServeList, http.MethodGet, "/list"+query), http.StatusBadRequest, "invalid_request")
		}

		assert.Empty(t, store.Calls())
		assert.Equal(t, 0, subordinates.Lists())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldReportWhatTheStorageReturns", func(t *testing.T) {
		testCases := []struct {
			name     string
			subjects []string
			err      error
		}{
			{"ShouldReportAnError", nil, errTestFault},
			{"ShouldReportASubjectWhichIsNotAnEntityIdentifier", []string{"rp"}, nil},
			{"ShouldReportASubjectWhichIsReturnedTwice", []string{testLeafID, testLeafID}, nil},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, _, store, _, errs := setup(t)

				store.Set(func(s *testMarkStore) {
					s.list = func(_ context.Context, markType string) ([]string, error) {
						if markType == testOtherMarkType {
							return tc.subjects, tc.err
						}

						return nil, nil
					}
				})

				for n, query := range []string{"?trust_marked=true", "?trust_mark_type=" + url.QueryEscape(testOtherMarkType)} {
					testAssertError(t, testRequest(t, e.ServeList, http.MethodGet, "/list"+query), http.StatusInternalServerError, "server_error")

					assert.Len(t, errs.Wait(t, n+1), n+1)
				}

				assert.Equal(t, http.StatusOK, testRequest(t, e.ServeList, http.MethodGet, "/list?trust_mark_type="+url.QueryEscape(testMarkType)).Code)
			})
		}
	})

	t.Run("ShouldRefuseAFilterOfTheSubordinatesBeforeTheStorageOfTheTrustMarks", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testMarkStore{inner: entity.NewMemoryTrustMarkStorage()}

		config := testAnchorConfig(f)
		config.Subordinates = entity.NewMemorySubordinateStorage(&entity.Subordinate{EntityID: testLeafID})
		config.Endpoints.TrustMarkStatus = testAnchorID + "/status"
		config.TrustMarkIssuer = &entity.TrustMarkIssuerConfig{Storage: store, Types: map[string]entity.TrustMarkType{testMarkType: {}}}

		e, err := entity.New(config)
		require.NoError(t, err)

		testAssertError(t, testRequest(t, e.ServeList, http.MethodGet, "/list?entity_type=openid_provider&trust_marked=true"), http.StatusBadRequest, "unsupported_parameter")

		assert.Empty(t, store.Calls())
	})
}

func TestMemoryTrustMarkStorage(t *testing.T) {
	grant := func(t *testing.T, storage *entity.MemoryTrustMarkStorage, markType, subject string) string {
		t.Helper()

		granted, err := storage.GetTrustMarkGrant(t.Context(), markType, subject)
		require.NoError(t, err)
		require.NotNil(t, granted)
		require.Len(t, granted.Claims, 1)

		identifier, ok := granted.Claims[entity.ClaimTrustMarkGrant].(string)
		require.True(t, ok)

		return identifier
	}

	mark := func(markType, subject, identifier string) *federation.TrustMark {
		issued := &federation.TrustMark{Issuer: testIssuerID, Subject: subject, Type: markType, IssuedAt: 1}

		if identifier != "" {
			issued.Extra = map[string]json.RawMessage{entity.ClaimTrustMarkGrant: json.RawMessage(strconv.Quote(identifier))}
		}

		return issued
	}

	list := func(t *testing.T, storage *entity.MemoryTrustMarkStorage, markType string) []string {
		t.Helper()

		subjects, err := storage.ListTrustMarkSubjects(t.Context(), markType)
		require.NoError(t, err)

		return subjects
	}

	status := func(t *testing.T, storage *entity.MemoryTrustMarkStorage, issued *federation.TrustMark) string {
		t.Helper()

		value, err := storage.GetTrustMarkStatus(t.Context(), issued)
		require.NoError(t, err)

		return value
	}

	unknown := func(t *testing.T, storage *entity.MemoryTrustMarkStorage, issued *federation.TrustMark) {
		t.Helper()

		value, err := storage.GetTrustMarkStatus(t.Context(), issued)

		testAssertCoded(t, err, federation.ErrNotFound)
		assert.Empty(t, value)
	}

	t.Run("ShouldHaveNoTrustMarkWhenItIsNew", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		granted, err := storage.GetTrustMarkGrant(t.Context(), testMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
		assert.Nil(t, granted)
		assert.Equal(t, []string{}, list(t, storage, testMarkType))

		unknown(t, storage, mark(testMarkType, testLeafID, ""))
		unknown(t, storage, mark(testMarkType, testLeafID, "AAAAAAAAAAAAAAAAAAAAAAAAAA"))
	})

	t.Run("ShouldGrantWithARandomIdentifier", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)
		storage.Grant(testMarkType, testBothID)
		storage.Grant(testOtherMarkType, testLeafID)

		identifiers := []string{grant(t, storage, testMarkType, testLeafID), grant(t, storage, testMarkType, testBothID), grant(t, storage, testOtherMarkType, testLeafID)}

		for n, identifier := range identifiers {
			assert.GreaterOrEqual(t, len(identifier), 26)
			assert.NotContains(t, identifiers[:n], identifier)
		}

		assert.Equal(t, []string{testBothID, testLeafID}, list(t, storage, testMarkType))
		assert.Equal(t, []string{testLeafID}, list(t, storage, testOtherMarkType))
		assert.Equal(t, "active", status(t, storage, mark(testMarkType, testLeafID, identifiers[0])))

		_, err := storage.GetTrustMarkGrant(t.Context(), testOtherMarkType, testBothID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldKeepTheGrantWhenItIsGrantedAgain", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)

		identifier := grant(t, storage, testMarkType, testLeafID)

		storage.Grant(testMarkType, testLeafID)

		assert.Equal(t, identifier, grant(t, storage, testMarkType, testLeafID))
		assert.Equal(t, []string{testLeafID}, list(t, storage, testMarkType))
	})

	t.Run("ShouldNotKnowATrustMarkWithoutTheIdentifierOfTheGrant", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)
		storage.Grant(testMarkType, testBothID)
		storage.Grant(testOtherMarkType, testLeafID)

		identifier := grant(t, storage, testMarkType, testLeafID)

		number := mark(testMarkType, testLeafID, "")
		number.Extra = map[string]json.RawMessage{entity.ClaimTrustMarkGrant: json.RawMessage(`1`)}

		unknown(t, storage, mark(testMarkType, testLeafID, ""))
		unknown(t, storage, mark(testMarkType, testLeafID, identifier+"A"))
		unknown(t, storage, mark(testMarkType, testLeafID, grant(t, storage, testMarkType, testBothID)))
		unknown(t, storage, mark(testMarkType, testBothID, identifier))
		unknown(t, storage, mark(testOtherMarkType, testLeafID, identifier))
		unknown(t, storage, number)
	})

	t.Run("ShouldRevokeTheGrantForGood", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)
		storage.Grant(testMarkType, testBothID)

		first := grant(t, storage, testMarkType, testLeafID)

		storage.Revoke(testMarkType, testLeafID)

		_, err := storage.GetTrustMarkGrant(t.Context(), testMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
		assert.Equal(t, []string{testBothID}, list(t, storage, testMarkType))
		assert.Equal(t, "revoked", status(t, storage, mark(testMarkType, testLeafID, first)))
		assert.Equal(t, "active", status(t, storage, mark(testMarkType, testBothID, grant(t, storage, testMarkType, testBothID))))

		unknown(t, storage, mark(testMarkType, testBothID, first))

		storage.Grant(testMarkType, testLeafID)

		second := grant(t, storage, testMarkType, testLeafID)

		assert.NotEqual(t, first, second)
		assert.Equal(t, []string{testBothID, testLeafID}, list(t, storage, testMarkType))
		assert.Equal(t, "revoked", status(t, storage, mark(testMarkType, testLeafID, first)))
		assert.Equal(t, "active", status(t, storage, mark(testMarkType, testLeafID, second)))

		storage.Revoke(testMarkType, testLeafID)
		storage.Revoke(testMarkType, testLeafID)
		storage.Grant(testMarkType, testLeafID)

		third := grant(t, storage, testMarkType, testLeafID)

		assert.Equal(t, "revoked", status(t, storage, mark(testMarkType, testLeafID, first)))
		assert.Equal(t, "revoked", status(t, storage, mark(testMarkType, testLeafID, second)))
		assert.Equal(t, "active", status(t, storage, mark(testMarkType, testLeafID, third)))
	})

	t.Run("ShouldRevokeNothingOfASubjectWithoutAGrant", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Revoke(testMarkType, testLeafID)

		unknown(t, storage, mark(testMarkType, testLeafID, ""))

		storage.Grant(testMarkType, testLeafID)

		assert.Equal(t, "active", status(t, storage, mark(testMarkType, testLeafID, grant(t, storage, testMarkType, testLeafID))))
	})

	t.Run("ShouldNotShareTheClaimsOfTheGrant", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		storage.Grant(testMarkType, testLeafID)

		granted, err := storage.GetTrustMarkGrant(t.Context(), testMarkType, testLeafID)
		require.NoError(t, err)

		identifier := granted.Claims[entity.ClaimTrustMarkGrant]

		granted.Claims[entity.ClaimTrustMarkGrant] = "changed"

		assert.Equal(t, identifier, grant(t, storage, testMarkType, testLeafID))
	})

	t.Run("ShouldReportATrustMarkWhichIsNil", func(t *testing.T) {
		value, err := entity.NewMemoryTrustMarkStorage().GetTrustMarkStatus(t.Context(), nil)

		require.Error(t, err)

		assert.Empty(t, value)
		assert.NotErrorIs(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldNeverHaveARevokedTrustMarkAsActiveInParallel", func(t *testing.T) {
		storage := entity.NewMemoryTrustMarkStorage()

		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			revoked  = map[string]string{}
			failures []string
		)

		check := func(subject, identifier string) {
			mu.Lock()
			_, was := revoked[identifier]
			mu.Unlock()

			value, err := storage.GetTrustMarkStatus(context.Background(), mark(testMarkType, subject, identifier))

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err != nil:
				failures = append(failures, err.Error())
			case value == "revoked":
				revoked[identifier] = subject
			case was:
				failures = append(failures, "a Trust Mark which was revoked is "+value)
			}
		}

		for n := range 8 {
			wg.Add(1)

			go func() {
				defer wg.Done()

				subject := fmt.Sprintf("https://rp-%d.example", n%4)

				for range 50 {
					storage.Grant(testMarkType, subject)

					var identifier string

					if granted, err := storage.GetTrustMarkGrant(context.Background(), testMarkType, subject); err == nil {
						identifier = granted.Claims[entity.ClaimTrustMarkGrant].(string)

						check(subject, identifier)
					}

					_, _ = storage.ListTrustMarkSubjects(context.Background(), testMarkType)

					storage.Revoke(testMarkType, subject)

					if identifier != "" {
						check(subject, identifier)
					}

					mu.Lock()
					seen := maps.Clone(revoked)
					mu.Unlock()

					for identifier, of := range seen {
						check(of, identifier)
					}
				}
			}()
		}

		wg.Wait()

		assert.Empty(t, failures)
		assert.NotEmpty(t, revoked)
		assert.Equal(t, []string{}, list(t, storage, testMarkType))
	})
}

func TestTrustMarkGrant(t *testing.T) {
	t.Run("ShouldAddTheClaimsOfTheGrant", func(t *testing.T) {
		i := testNewIssuer(t)

		claims := map[string]any{"organization_name": "RP", "level": 2, "tags": []string{"a"}}

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) {
				return &entity.TrustMarkGrant{Claims: claims}, nil
			}
		})

		compact := i.issue(t, testOtherMarkType)

		// Section 7.1 permits them: "Additional Claims MAY be defined and used in conjunction with the Claims above".
		assert.Equal(t, map[string]any{
			"iss": testIssuerID, "sub": testLeafID, "trust_mark_type": testOtherMarkType, "iat": float64(i.f.Now().Unix()),
			"organization_name": "RP", "level": float64(2), "tags": []any{"a"},
		}, testSegment(t, compact, 1))
		assert.Equal(t, map[string]any{"organization_name": "RP", "level": 2, "tags": []string{"a"}}, claims)

		var asked *federation.TrustMark

		i.store.Set(func(s *testMarkStore) {
			s.status = func(_ context.Context, mark *federation.TrustMark) (string, error) {
				asked = mark

				return federation.StatusActive, nil
			}
		})

		i.assertStatus(t, testStatus(t, i.e, compact), compact, federation.StatusActive)

		require.NotNil(t, asked)

		assert.Equal(t, map[string]json.RawMessage{
			"organization_name": json.RawMessage(`"RP"`), "level": json.RawMessage(`2`), "tags": json.RawMessage(`["a"]`),
		}, asked.Extra)

		_, err := i.validate(t, compact, testLeafID)

		assert.NoError(t, err)
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldIssueWithAGrantWithoutClaims", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) {
				return &entity.TrustMarkGrant{}, nil
			}
		})

		assert.Len(t, testSegment(t, i.issue(t, testOtherMarkType), 1), 4)
	})

	t.Run("ShouldReportAGrantWhichIsNotValid", func(t *testing.T) {
		testCases := []struct {
			name  string
			grant *entity.TrustMarkGrant
		}{
			{"ShouldReportNoGrantWithoutAnError", nil},
			{"ShouldReportTheClaimOfTheIssuer", &entity.TrustMarkGrant{Claims: map[string]any{"iss": testOtherID}}},
			{"ShouldReportTheClaimOfTheSubject", &entity.TrustMarkGrant{Claims: map[string]any{"sub": testOtherID}}},
			{"ShouldReportTheClaimOfTheType", &entity.TrustMarkGrant{Claims: map[string]any{"trust_mark_type": testMarkType}}},
			{"ShouldReportTheClaimOfTheTimeOfIssue", &entity.TrustMarkGrant{Claims: map[string]any{"iat": 1}}},
			{"ShouldReportTheClaimOfTheExpiry", &entity.TrustMarkGrant{Claims: map[string]any{"exp": 4102444800}}},
			{"ShouldReportTheClaimOfTheLogo", &entity.TrustMarkGrant{Claims: map[string]any{"logo_uri": testLogoURI}}},
			{"ShouldReportTheClaimOfTheReference", &entity.TrustMarkGrant{Claims: map[string]any{"ref": testReference}}},
			{"ShouldReportTheClaimOfTheDelegation", &entity.TrustMarkGrant{Claims: map[string]any{"delegation": "a.b.c"}}},
			{"ShouldReportAClaimWithoutAName", &entity.TrustMarkGrant{Claims: map[string]any{"": "a"}}},
			{"ShouldReportAClaimWithWhitespaceInItsName", &entity.TrustMarkGrant{Claims: map[string]any{"a b": "a"}}},
			{"ShouldReportAClaimWithAControlCharacterInItsName", &entity.TrustMarkGrant{Claims: map[string]any{"a\x00": "a"}}},
			{"ShouldReportAClaimWithALineBreakInItsName", &entity.TrustMarkGrant{Claims: map[string]any{"a\n": "a"}}},
			{"ShouldReportAClaimWhoseNameIsNotUTF8", &entity.TrustMarkGrant{Claims: map[string]any{"a\xff": "a"}}},
			{"ShouldReportTheClaimOfTheIssuerInAnotherCase", &entity.TrustMarkGrant{Claims: map[string]any{"Iss": testOtherID}}},
			{"ShouldReportTheClaimOfTheSubjectInAnotherCase", &entity.TrustMarkGrant{Claims: map[string]any{"SUB": testOtherID}}},
			{"ShouldReportTheClaimOfTheTypeInAnotherCase", &entity.TrustMarkGrant{Claims: map[string]any{"Trust_Mark_Type": testMarkType}}},
			{"ShouldReportTheClaimOfTheExpiryInAnotherCase", &entity.TrustMarkGrant{Claims: map[string]any{"eXp": 4102444800}}},
			{"ShouldReportTheClaimOfTheDelegationInAnotherCase", &entity.TrustMarkGrant{Claims: map[string]any{"DELEGATION": "a.b.c"}}},
			{"ShouldReportAClaimWhichIsNotMarshaled", &entity.TrustMarkGrant{Claims: map[string]any{"a": func() {}}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				i := testNewIssuer(t)

				i.store.Set(func(s *testMarkStore) {
					s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) { return tc.grant, nil }
				})

				signed := i.signer.Signed()

				testAssertError(t, testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOtherMarkType, testLeafID)), http.StatusInternalServerError, "server_error")

				_, err := i.e.IssueTrustMark(t.Context(), testOtherMarkType, testLeafID)

				testAssertCoded(t, err, federation.ErrServerError)

				assert.Equal(t, signed, i.signer.Signed())
				assert.Len(t, i.errs.Wait(t, 1), 1)

				recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOtherMarkType)+"&sub="+url.QueryEscape(testLeafID))

				if tc.grant == nil {
					testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

					return
				}

				assert.Equal(t, `["https://rp.example"]`, recorder.Body.String())
			})
		}
	})

	t.Run("ShouldAnswerNotFoundForAnErrorWhichWrapsNotFound", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(context.Context, string, string) (*entity.TrustMarkGrant, error) {
				return &entity.TrustMarkGrant{}, fmt.Errorf("wrapped: %w", federation.ErrNotFound)
			}
		})

		testAssertError(t, testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOtherMarkType, testLeafID)), http.StatusNotFound, "not_found")

		recorder := testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOtherMarkType)+"&sub="+url.QueryEscape(testLeafID))

		assert.Equal(t, "[]", recorder.Body.String())
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldKeepARevokedTrustMarkRevokedWhenTheClockGoesBack", func(t *testing.T) {
		i := testNewIssuer(t)

		first := i.issue(t, testOtherMarkType)

		i.storage.Revoke(testOtherMarkType, testLeafID)

		i.assertStatus(t, testStatus(t, i.e, first), first, federation.StatusRevoked)

		i.f.SetNow(i.f.Now().Add(-time.Hour))
		i.storage.Grant(testOtherMarkType, testLeafID)

		second := i.issue(t, testOtherMarkType)

		steps := []struct {
			forward time.Duration
			first   string
		}{
			{0, federation.StatusInvalid},
			{30 * time.Minute, federation.StatusInvalid},
			{2 * time.Hour, federation.StatusRevoked},
		}

		for _, step := range steps {
			i.f.SetNow(i.f.Now().Add(step.forward))

			i.assertStatus(t, testStatus(t, i.e, first), first, step.first)
			i.assertStatus(t, testStatus(t, i.e, second), second, federation.StatusActive)
		}

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldRevokeATrustMarkWhoseGrantIsRevokedWhileItIsIssued", func(t *testing.T) {
		i := testNewIssuer(t)

		i.store.Set(func(s *testMarkStore) {
			s.grant = func(ctx context.Context, markType, subject string) (*entity.TrustMarkGrant, error) {
				grant, err := i.storage.GetTrustMarkGrant(ctx, markType, subject)

				i.storage.Revoke(markType, subject)
				i.storage.Grant(markType, subject)

				return grant, err
			}
		})

		raced := i.issue(t, testOtherMarkType)

		i.store.Set(func(s *testMarkStore) { s.grant = nil })

		i.assertStatus(t, testStatus(t, i.e, raced), raced, federation.StatusRevoked)

		fresh := i.issue(t, testOtherMarkType)

		i.assertStatus(t, testStatus(t, i.e, fresh), fresh, federation.StatusActive)
		i.assertStatus(t, testStatus(t, i.e, raced), raced, federation.StatusRevoked)

		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldNotKnowATrustMarkWithoutTheIdentifierOfTheGrant", func(t *testing.T) {
		i := testNewIssuer(t)

		testAssertError(t, testStatus(t, i.e, testMarkAt(t, i.f.Now(), i.signer, testLeafID, testOtherMarkType, 0)), http.StatusNotFound, "not_found")
	})
}

func TestTrustMarkDelegationTimes(t *testing.T) {
	setup := func(t *testing.T, skew time.Duration) (i *testIssuer, delegation string) {
		t.Helper()

		i = testNewIssuer(t, func(t *testing.T, i *testIssuer) {
			t.Helper()

			i.config.Options = &federation.Options{Clock: i.f, ClockSkew: skew}

			testWithDelegation(0, 0)(t, i)
		})

		i.f.SetNow(i.f.Now().Add(-time.Minute))

		return i, i.config.TrustMarkIssuer.Types[testOwnedMarkType].Delegation
	}

	t.Run("ShouldIssueNothingWithADelegationWhichIsIssuedInTheFuture", func(t *testing.T) {
		i, _ := setup(t, 0)

		signed := i.signer.Signed()

		// Section 7.2.2 step 6: "The current time MUST be after the time represented by the iat (issued at) Claim".
		for range 3 {
			testAssertError(t, testRequest(t, i.e.ServeTrustMark, http.MethodGet, testMarkTarget(testOwnedMarkType, testLeafID)), http.StatusNotFound, "not_found")
		}

		_, err := i.e.IssueTrustMark(t.Context(), testOwnedMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)

		assert.Equal(t, signed, i.signer.Signed())

		target := "/marked?trust_mark_type=" + url.QueryEscape(testOwnedMarkType)

		i.store.Reset()

		for range 3 {
			assert.Equal(t, "[]", testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target).Body.String())
			assert.Equal(t, "[]", testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target+"&sub="+url.QueryEscape(testLeafID)).Body.String())
		}

		assert.Empty(t, i.store.Calls())

		reported := i.errs.Wait(t, 1)

		require.Len(t, reported, 1)

		assert.Contains(t, reported[0].Error(), "delegation")

		i.f.SetNow(i.f.Now().Add(time.Minute))

		assert.Equal(t, `["https://rp.example"]`, testRequest(t, i.e.ServeTrustMarkList, http.MethodGet, target).Body.String())

		mark := i.issue(t, testOwnedMarkType)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)
	})

	t.Run("ShouldPermitTheClockSkew", func(t *testing.T) {
		i, _ := setup(t, time.Minute)

		mark := i.issue(t, testOwnedMarkType)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(-time.Second))

		_, err := i.e.IssueTrustMark(t.Context(), testOwnedMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldPermitTheDefaultClockSkew", func(t *testing.T) {
		i, _ := setup(t, 0)

		i.f.SetNow(i.f.Now().Add(time.Minute - federation.DefaultClockSkew))

		mark := i.issue(t, testOwnedMarkType)

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(-time.Second))

		_, err := i.e.IssueTrustMark(t.Context(), testOwnedMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldPermitNoClockSkewWhichIsNegative", func(t *testing.T) {
		i, _ := setup(t, -1)

		i.f.SetNow(i.f.Now().Add(time.Minute - time.Second))

		_, err := i.e.IssueTrustMark(t.Context(), testOwnedMarkType, testLeafID)

		testAssertCoded(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldNotAnswerActiveForATrustMarkWithADelegationWhichIsIssuedInTheFuture", func(t *testing.T) {
		i, delegation := setup(t, 0)

		mark, err := federation.SignTrustMark(t.Context(), i.signer, &federation.TrustMark{
			Issuer: testIssuerID, Subject: testLeafID, Type: testOwnedMarkType, IssuedAt: i.f.Now().Unix(), Delegation: delegation,
		}, "", nil)
		require.NoError(t, err)

		i.store.Set(func(s *testMarkStore) {
			s.status = func(context.Context, *federation.TrustMark) (string, error) { return federation.StatusActive, nil }
		})

		i.store.Reset()

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusInvalid)

		assert.Empty(t, i.store.Calls())

		i.f.SetNow(i.f.Now().Add(time.Minute))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)
	})

	t.Run("ShouldAnswerExpiredForATrustMarkWhichOutlivesItsDelegation", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 30*time.Minute))

		mark, err := federation.SignTrustMark(t.Context(), i.signer, &federation.TrustMark{
			Issuer: testIssuerID, Subject: testLeafID, Type: testOwnedMarkType, IssuedAt: i.f.Now().Unix(), Delegation: i.config.TrustMarkIssuer.Types[testOwnedMarkType].Delegation,
		}, "", nil)
		require.NoError(t, err)

		i.store.Set(func(s *testMarkStore) {
			s.status = func(context.Context, *federation.TrustMark) (string, error) { return federation.StatusActive, nil }
		})

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(30 * time.Minute))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusExpired)
	})
}

func TestServeTrustMarkStatusValues(t *testing.T) {
	t.Run("ShouldAnswerActiveForItsOwnTrustMarkSignedWithAnAlgorithmWhichTheOptionsDoNotAccept", func(t *testing.T) {
		i := testNewIssuer(t, func(_ *testing.T, i *testIssuer) {
			opts := *i.f.Options()
			opts.Algorithms = []jose.SignatureAlgorithm{jose.ES256}
			i.config.Options = &opts
		})

		mark := i.issue(t, testMarkType)

		require.NotEqual(t, string(jose.ES256), testSegment(t, mark, 0)["alg"])

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldPublishItsOwnTrustMarkSignedWithAnAlgorithmWhichTheOptionsDoNotAccept", func(t *testing.T) {
		var held []federation.TrustMarkEntry

		i := testNewIssuer(t, func(_ *testing.T, i *testIssuer) {
			opts := *i.f.Options()
			opts.Algorithms = []jose.SignatureAlgorithm{jose.ES256}
			i.config.Options = &opts
			i.config.TrustMarks = func(context.Context) ([]federation.TrustMarkEntry, error) { return held, nil }
		})

		i.storage.Grant(testMarkType, testIssuerID)

		mark, err := i.e.IssueTrustMark(t.Context(), testMarkType, testIssuerID)
		require.NoError(t, err)

		held = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}

		require.NoError(t, i.e.Refresh(t.Context()))

		compact, err := i.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []any{map[string]any{"trust_mark_type": testMarkType, "trust_mark": mark}}, testSegment(t, compact, 1)["trust_marks"])
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldPublishItsOwnTrustMarkOfATypeWithTheTypeOfTheFederation", func(t *testing.T) {
		var held []federation.TrustMarkEntry

		i := testNewIssuer(t, func(_ *testing.T, i *testIssuer) {
			i.config.TrustMarks = func(context.Context) ([]federation.TrustMarkEntry, error) { return held, nil }
		})

		i.storage.Grant(testTypedMarkType, testIssuerID)

		mark, err := i.e.IssueTrustMark(t.Context(), testTypedMarkType, testIssuerID)
		require.NoError(t, err)

		held = []federation.TrustMarkEntry{{Type: testTypedMarkType, TrustMark: mark}}

		require.NoError(t, i.e.Refresh(t.Context()))

		compact, err := i.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		assert.Equal(t, []any{map[string]any{"trust_mark_type": testTypedMarkType, "trust_mark": mark}}, testSegment(t, compact, 1)["trust_marks"])
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldNotPermitTheClockSkewForTheExpiryOfItsOwnTrustMark", func(t *testing.T) {
		i := testNewIssuer(t, func(_ *testing.T, i *testIssuer) {
			i.config.Options = &federation.Options{Clock: i.f, ClockSkew: time.Minute}
		})

		mark := i.issue(t, testMarkType)

		i.f.SetNow(i.f.Now().Add(time.Hour - time.Second))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusActive)

		i.f.SetNow(i.f.Now().Add(time.Second))

		i.assertStatus(t, testStatus(t, i.e, mark), mark, federation.StatusExpired)

		// Section 7.3 step 5: the leeway is that of the 'iat' Claim of a Trust Mark of another instance of the issuer.
		i.store.Set(func(s *testMarkStore) {
			s.status = func(context.Context, *federation.TrustMark) (string, error) { return federation.StatusActive, nil }
		})

		ahead := testMarkAt(t, i.f.Now().Add(time.Minute), i.signer, testLeafID, testMarkType, 0)

		i.assertStatus(t, testStatus(t, i.e, ahead), ahead, federation.StatusActive)

		beyond := testMarkAt(t, i.f.Now().Add(time.Minute+time.Second), i.signer, testLeafID, testMarkType, 0)

		i.assertStatus(t, testStatus(t, i.e, beyond), beyond, federation.StatusInvalid)
	})

	t.Run("ShouldReportAStatusOfTheStorageWhichIsNotAValue", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.issue(t, testMarkType)

		for n, value := range []string{" ", "sus pended", "suspended\n", "sus\tpended", "a\x00b", "\u00a0", "\xff", strings.Repeat("a", 65)} {
			i.store.Set(func(s *testMarkStore) {
				s.status = func(context.Context, *federation.TrustMark) (string, error) { return value, nil }
			})

			testAssertError(t, testStatus(t, i.e, mark), http.StatusInternalServerError, "server_error")

			assert.Len(t, i.errs.Wait(t, n+1), n+1)
		}

		i.store.Set(func(s *testMarkStore) {
			s.status = func(context.Context, *federation.TrustMark) (string, error) { return strings.Repeat("a", 64), nil }
		})

		i.assertStatus(t, testStatus(t, i.e, mark), mark, strings.Repeat("a", 64))
	})
}

func TestTrustMarkIssuerFederation(t *testing.T) {
	t.Run("ShouldValidateATrustMarkWithTheStatusEndpointAndRefuseItAfterItIsRevoked", func(t *testing.T) {
		i := testNewIssuer(t)

		mark := i.fetch(t, testOtherMarkType, testLeafID)

		assert.NotContains(t, testSegment(t, mark, 1), "exp")

		before := i.f.Requests("tmi.example")

		// Section 7.3: a Trust Mark without an expiration time is validated with the Trust Mark status endpoint.
		validated, err := i.validate(t, mark, testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testOtherMarkType, validated.Type)
		assert.Equal(t, testLeafID, validated.Subject)
		assert.Greater(t, i.f.Requests("tmi.example"), before)
		assert.Contains(t, i.store.Calls(), "status "+testOtherMarkType+" "+testLeafID)

		i.storage.Revoke(testOtherMarkType, testLeafID)

		validated, err = i.validate(t, mark, testLeafID)

		testAssertCoded(t, err, federation.ErrInvalidTrustChain)
		assert.Nil(t, validated)

		i.storage.Grant(testOtherMarkType, testLeafID)

		_, err = i.validate(t, mark, testLeafID)

		testAssertCoded(t, err, federation.ErrInvalidTrustChain)

		again := i.fetch(t, testOtherMarkType, testLeafID)

		_, err = i.validate(t, again, testLeafID)

		assert.NoError(t, err)
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldValidateATrustMarkWithADelegationOfTheOwnerWhichTheTrustAnchorNames", func(t *testing.T) {
		i := testNewIssuer(t, testWithDelegation(0, 0))

		mark := i.fetch(t, testOwnedMarkType, testLeafID)

		validated, err := i.validate(t, mark, testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testOwnedMarkType, validated.Type)
		assert.NotEmpty(t, validated.Delegation)
		assert.Contains(t, i.store.Calls(), "status "+testOwnedMarkType+" "+testLeafID)

		i.storage.Revoke(testOwnedMarkType, testLeafID)

		_, err = i.validate(t, mark, testLeafID)

		testAssertCoded(t, err, federation.ErrInvalidTrustChain)
		assert.Empty(t, i.errs.Errors())
	})

	t.Run("ShouldRefuseATrustMarkWhichAnotherKeySignsWithTheIssuer", func(t *testing.T) {
		i := testNewIssuer(t)

		forged := testMarkAt(t, i.f.Now(), i.f.AddEntity(testOtherID).Signer(), testLeafID, testOtherMarkType, 0)

		_, err := i.validate(t, forged, testLeafID)

		testAssertCoded(t, err, federation.ErrInvalidTrustChain)

		i.assertStatus(t, testStatus(t, i.e, forged), forged, federation.StatusInvalid)
	})

	t.Run("ShouldRefuseAnotherTypeOfToken", func(t *testing.T) {
		i := testNewIssuer(t)

		configuration, err := i.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		_, err = i.validate(t, configuration, testIssuerID)

		testAssertCoded(t, err, federation.ErrInvalidTrustChain)

		i.assertStatus(t, testStatus(t, i.e, configuration), configuration, federation.StatusInvalid)
	})
}

func TestTrustMarkIssuerInParallel(t *testing.T) {
	i := testNewIssuer(t)

	p := &testParallel{client: i.f.HTTPClient().HTTPClient, statuses: map[string]int{}, revoked: map[string]struct{}{}}

	for n := range 4 {
		i.storage.Grant(testOtherMarkType, testParallelSubject(n))
	}

	var wg sync.WaitGroup

	for n := range 8 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for range 10 {
				p.round(testParallelSubject(n % 4))

				if n%2 == 0 {
					i.storage.Revoke(testOtherMarkType, testParallelSubject(n%4))
					i.f.SetNow(i.f.Now().Add(time.Duration(n-3) * time.Second))
					i.storage.Grant(testOtherMarkType, testParallelSubject(n%4))
				}
			}
		}()
	}

	wg.Wait()

	assert.Empty(t, p.failures)
	assert.Empty(t, i.errs.Errors())
	assert.NotEmpty(t, p.statuses)
	assert.NotEmpty(t, p.revoked)

	for value := range p.statuses {
		assert.Contains(t, []string{"active", "revoked", "invalid"}, value)
	}
}

type testParallel struct {
	client *http.Client

	mu       sync.Mutex
	statuses map[string]int
	revoked  map[string]struct{}
	failures []string
}

func (p *testParallel) fail(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.failures = append(p.failures, fmt.Sprintf(format, args...))
}

func (p *testParallel) do(method, target, form string) (status int, body string) {
	request, err := http.NewRequestWithContext(context.Background(), method, testIssuerID+target, strings.NewReader(form))
	if err != nil {
		p.fail("request: %v", err)

		return 0, ""
	}

	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	response, err := p.client.Do(request)
	if err != nil {
		p.fail("do: %v", err)

		return 0, ""
	}

	defer response.Body.Close()

	data, err := io.ReadAll(response.Body)
	if err != nil {
		p.fail("read: %v", err)
	}

	return response.StatusCode, string(data)
}

func (p *testParallel) round(subject string) {
	code, mark := p.do(http.MethodGet, testMarkTarget(testOtherMarkType, subject), "")

	switch code {
	case http.StatusOK:
		p.status(mark)
	case http.StatusNotFound:
	default:
		p.fail("mark: %d %s", code, mark)
	}

	if code, body := p.do(http.MethodGet, "/marked?trust_mark_type="+url.QueryEscape(testOtherMarkType), ""); code != http.StatusOK || !strings.HasPrefix(body, "[") {
		p.fail("marked: %d %s", code, body)
	}

	p.mu.Lock()
	revoked := slices.Collect(maps.Keys(p.revoked))
	p.mu.Unlock()

	for _, mark := range revoked[:min(len(revoked), 3)] {
		p.status(mark)
	}
}

func (p *testParallel) status(mark string) {
	code, body := p.do(http.MethodPost, "/status", url.Values{"trust_mark": {mark}}.Encode())
	if code != http.StatusOK {
		p.fail("status: %d %s", code, body)

		return
	}

	var claims struct {
		Status string `json:"status"`
	}

	if payload, err := base64.RawURLEncoding.DecodeString(strings.Split(body, ".")[1]); err != nil || json.Unmarshal(payload, &claims) != nil {
		p.fail("status response: %s", body)

		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.statuses[claims.Status]++

	switch _, was := p.revoked[mark]; {
	case claims.Status == federation.StatusRevoked:
		p.revoked[mark] = struct{}{}
	case was && claims.Status == federation.StatusActive:
		p.failures = append(p.failures, "a Trust Mark which was revoked is active")
	}
}

func testParallelSubject(n int) (subject string) {
	return fmt.Sprintf("https://rp-%d.example", n)
}

type testIssuer struct {
	f       *federationtest.Federation
	ta      *federationtest.Entity
	tmi     *federationtest.Entity
	owner   *federationtest.Entity
	signer  *testIssuerSigner
	storage *entity.MemoryTrustMarkStorage
	store   *testMarkStore
	errs    *testErrors
	config  entity.Config
	e       *entity.Entity
}

func (i *testIssuer) issue(t *testing.T, markType string) (compact string) {
	t.Helper()

	compact, err := i.e.IssueTrustMark(t.Context(), markType, testLeafID)
	require.NoError(t, err)

	return compact
}

func (i *testIssuer) fetch(t *testing.T, markType, subject string) (compact string) {
	t.Helper()

	client := &federation.EndpointClient{Client: i.f.HTTPClient()}

	compact, err := client.TrustMark(t.Context(), testIssuerID, i.config.Endpoints.TrustMark, markType, subject)
	require.NoError(t, err)

	return compact
}

func (i *testIssuer) validate(t *testing.T, compact, subject string) (mark *federation.TrustMark, err error) {
	t.Helper()

	resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: i.f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{i.ta.TrustAnchor()},
		Options:      i.f.Options(),
	})
	require.NoError(t, err)

	anchor, err := federation.ParseEntityStatement(i.ta.Configuration(), federation.KindEntityStatement, i.f.Options())
	require.NoError(t, err)

	validator := &federation.TrustMarkValidator{
		Chains:  resolver,
		Status:  &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: i.f.HTTPClient()}},
		Options: i.f.Options(),
	}

	return validator.Validate(t.Context(), compact, subject, anchor)
}

func (i *testIssuer) assertStatus(t *testing.T, recorder *httptest.ResponseRecorder, mark, expected string) {
	t.Helper()

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	assert.Equal(t, []string{"application/trust-mark-status-response+jwt"}, recorder.Header().Values("Content-Type"))
	assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))

	keys, err := i.tmi.Signer().PublicKeys(t.Context())
	require.NoError(t, err)

	response, err := federation.VerifyTrustMarkStatusResponse(recorder.Body.String(), testIssuerID, mark, keys, i.f.Options())
	require.NoError(t, err)

	assert.Equal(t, expected, response.Status)
	assert.Equal(t, i.f.Now().Unix(), response.IssuedAt)
}

type testIssuerSigner struct {
	testSigner

	signed int
}

func (s *testIssuerSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.mu.Lock()

	s.signed++

	s.mu.Unlock()

	return s.testSigner.SigningKey(ctx)
}

func (s *testIssuerSigner) Signed() (signed int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.signed
}

type testMarkStore struct {
	mu     sync.Mutex
	inner  entity.TrustMarkStorage
	grant  func(ctx context.Context, markType, subject string) (grant *entity.TrustMarkGrant, err error)
	list   func(ctx context.Context, markType string) (subjects []string, err error)
	status func(ctx context.Context, mark *federation.TrustMark) (status string, err error)
	calls  []string
}

func (s *testMarkStore) GetTrustMarkGrant(ctx context.Context, markType, subject string) (grant *entity.TrustMarkGrant, err error) {
	s.mu.Lock()

	s.calls = append(s.calls, "grant "+markType+" "+subject)

	hook := s.grant

	s.mu.Unlock()

	if hook != nil {
		return hook(ctx, markType, subject)
	}

	return s.inner.GetTrustMarkGrant(ctx, markType, subject)
}

func (s *testMarkStore) ListTrustMarkSubjects(ctx context.Context, markType string) (subjects []string, err error) {
	s.mu.Lock()

	s.calls = append(s.calls, "list "+markType)

	hook := s.list

	s.mu.Unlock()

	if hook != nil {
		return hook(ctx, markType)
	}

	return s.inner.ListTrustMarkSubjects(ctx, markType)
}

func (s *testMarkStore) GetTrustMarkStatus(ctx context.Context, mark *federation.TrustMark) (status string, err error) {
	s.mu.Lock()

	s.calls = append(s.calls, "status "+mark.Type+" "+mark.Subject)

	hook := s.status

	s.mu.Unlock()

	if hook != nil {
		return hook(ctx, mark)
	}

	return s.inner.GetTrustMarkStatus(ctx, mark)
}

func (s *testMarkStore) Set(change func(s *testMarkStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	change(s)
}

func (s *testMarkStore) Calls() (calls []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.calls)
}

func (s *testMarkStore) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = nil
}

func testNewIssuer(t *testing.T, mutate ...func(t *testing.T, i *testIssuer)) (i *testIssuer) {
	t.Helper()

	f := federationtest.New(t)

	i = &testIssuer{f: f, ta: f.AddEntity(testAnchorID), tmi: f.AddEntity(testIssuerID, testAnchorID), owner: f.AddEntity(testOwnerID), errs: &testErrors{}}

	f.AddEntity(testLeafID, testAnchorID)

	i.signer = &testIssuerSigner{testSigner: testSigner{signer: i.tmi.Signer()}}

	i.storage = entity.NewMemoryTrustMarkStorage()
	i.storage.Grant(testMarkType, testLeafID)
	i.storage.Grant(testOtherMarkType, testLeafID)

	i.store = &testMarkStore{inner: i.storage}

	i.config = entity.Config{
		EntityID:       testIssuerID,
		Signer:         i.signer,
		Lifespan:       time.Hour,
		AuthorityHints: testHints(testAnchorID),
		Endpoints:      entity.Endpoints{TrustMark: testIssuerID + "/mark", TrustMarkStatus: testIssuerID + "/status", TrustMarkList: testIssuerID + "/marked"},
		TrustMarkIssuer: &entity.TrustMarkIssuerConfig{
			Storage: i.store,
			Types: map[string]entity.TrustMarkType{
				testMarkType:      {Lifespan: time.Hour, LogoURI: testLogoURI, Ref: testReference},
				testOtherMarkType: {},
				testShortMarkType: {Lifespan: 30 * time.Second},
				testTypedMarkType: {Typ: testMarkHeaderType},
			},
		},
		OnError: i.errs.OnError,
		Options: f.Options(),
	}

	issuers := map[string][]string{testMarkType: {testIssuerID}, testOtherMarkType: {testIssuerID}, testOwnedMarkType: {testIssuerID}}

	i.ta.SetClaim("trust_mark_issuers", issuers)

	for _, change := range mutate {
		change(t, i)
	}

	e, err := entity.New(i.config)
	require.NoError(t, err)

	i.e = e

	mux := http.NewServeMux()

	mux.HandleFunc(federation.WellKnownPath, e.ServeEntityConfiguration)
	mux.HandleFunc("/mark", e.ServeTrustMark)
	mux.HandleFunc("/status", e.ServeTrustMarkStatus)
	mux.HandleFunc("/marked", e.ServeTrustMarkList)

	f.Handle(strings.TrimPrefix(testIssuerID, "https://"), mux)

	return i
}

func testWithDelegation(lifespan, delegation time.Duration) (mutate func(t *testing.T, i *testIssuer)) {
	return func(t *testing.T, i *testIssuer) {
		t.Helper()

		compact, err := federation.SignTrustMarkDelegation(t.Context(), i.owner.Signer(), testOwnerID, testIssuerID, testOwnedMarkType, delegation, i.f.Options())
		require.NoError(t, err)

		i.config.TrustMarkIssuer.Types[testOwnedMarkType] = entity.TrustMarkType{Lifespan: lifespan, Delegation: compact}

		i.storage.Grant(testOwnedMarkType, testLeafID)

		i.ta.SetClaim("trust_mark_owners", map[string]any{testOwnedMarkType: map[string]any{"sub": testOwnerID, "jwks": i.owner.TrustAnchor().Keys}})
	}
}

func testWithoutGrant(t *testing.T, claims map[string]any) (without map[string]any) {
	t.Helper()

	identifier, ok := claims[entity.ClaimTrustMarkGrant].(string)

	require.True(t, ok)
	require.GreaterOrEqual(t, len(identifier), 26)

	without = maps.Clone(claims)

	delete(without, entity.ClaimTrustMarkGrant)

	return without
}

func testMarkTarget(markType, subject string) (target string) {
	return "/mark?trust_mark_type=" + url.QueryEscape(markType) + "&sub=" + url.QueryEscape(subject)
}

func testStatus(t *testing.T, e *entity.Entity, mark string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/status", strings.NewReader(url.Values{"trust_mark": {mark}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	recorder = httptest.NewRecorder()

	e.ServeTrustMarkStatus(recorder, request)

	return recorder
}

func testTamper(compact string) (tampered string) {
	index := strings.LastIndex(compact, ".") + 1

	replacement := "A"

	if compact[index] == 'A' {
		replacement = "B"
	}

	return compact[:index] + replacement + compact[index+1:]
}

func testUnsigned(header, payload string) (compact string) {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".AA"
}

func testAssertCoded(t *testing.T, err error, expected *federation.Error) {
	t.Helper()

	var actual *federation.Error

	require.ErrorAs(t, err, &actual)

	assert.Equal(t, expected.Code, actual.Code, "%v", err)
}
