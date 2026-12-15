// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testProviderID = "https://op.example"
	testBothID     = "https://both.example"
)

func TestServeList(t *testing.T) {
	t.Run("ShouldListEverySubordinate", func(t *testing.T) {
		f := federationtest.New(t)

		e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(testListed()...))

		recorder := testRequest(t, e.ServeList, http.MethodGet, "/list")

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
		assert.Equal(t, []string{strconv.Itoa(recorder.Body.Len())}, recorder.Header().Values("Content-Length"))
		assert.Equal(t, `["https://both.example","https://int.example","https://op.example","https://rp.example"]`, recorder.Body.String())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldFilter", func(t *testing.T) {
		f := federationtest.New(t)

		e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(testListed()...))

		testCases := []struct {
			name     string
			query    string
			expected []string
		}{
			{"ShouldIgnoreAParameterWhichIsNotDefined", "?unknown=1&sub=x&unknown=2", []string{testBothID, testIntermediateID, testProviderID, testLeafID}},
			{"ShouldFilterByEntityType", "?entity_type=openid_provider", []string{testBothID, testProviderID}},
			{"ShouldFilterByAnotherEntityType", "?entity_type=federation_entity", []string{testIntermediateID}},
			{"ShouldListNoneOfAnEntityTypeWhichNoneHas", "?entity_type=oauth_resource", []string{}},
			{"ShouldListTheSubordinatesWithEitherEntityType", "?entity_type=openid_provider&entity_type=openid_relying_party", []string{testBothID, testProviderID, testLeafID}},
			{"ShouldListTheSubordinatesWithEitherEntityTypeInTheOtherOrder", "?entity_type=openid_relying_party&entity_type=openid_provider", []string{testBothID, testProviderID, testLeafID}},
			{"ShouldPermitAnEntityTypeWhichIsRepeated", "?entity_type=openid_provider&entity_type=openid_provider", []string{testBothID, testProviderID}},
			{"ShouldCompareTheEntityTypeByItsCase", "?entity_type=OpenID_Provider", []string{}},
			{"ShouldFilterForIntermediates", "?intermediate=true", []string{testIntermediateID}},
			{"ShouldNotFilterWhenIntermediateIsFalse", "?intermediate=false", []string{testBothID, testIntermediateID, testProviderID, testLeafID}},
			{"ShouldApplyEveryFilter", "?entity_type=federation_entity&entity_type=openid_provider&intermediate=true", []string{testIntermediateID}},
			{"ShouldApplyEveryFilterToNone", "?entity_type=openid_provider&intermediate=true", []string{}},
			{"ShouldApplyTheEntityTypeWhenIntermediateIsFalse", "?intermediate=false&entity_type=openid_relying_party", []string{testBothID, testLeafID}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+tc.query)

				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

				expected, err := json.Marshal(tc.expected)
				require.NoError(t, err)

				assert.Equal(t, string(expected), recorder.Body.String())
			})
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		f := federationtest.New(t)

		unknown := append(testListed(), &entity.Subordinate{EntityID: testOtherID})

		known, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(testListed()...))
		partial, partialErrs := testSuperior(t, f, entity.NewMemorySubordinateStorage(unknown...))

		testCases := []struct {
			name   string
			e      *entity.Entity
			query  string
			status int
			code   string
		}{
			{"ShouldRefuseAnEmptyEntityType", known, "?entity_type=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptyEntityTypeAmongOthers", known, "?entity_type=openid_provider&entity_type=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseIntermediateInUpperCase", known, "?intermediate=TRUE", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseIntermediateAsANumber", known, "?intermediate=1", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptyIntermediate", known, "?intermediate=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseIntermediateAsAWord", known, "?intermediate=yes", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseIntermediateWithASpace", known, "?intermediate=true%20", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedIntermediate", known, "?intermediate=true&intermediate=true", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedIntermediateWithAnotherValue", known, "?intermediate=true&intermediate=false", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseTrustMarkedAsAWord", known, "?trust_marked=maybe", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedTrustMarked", known, "?trust_marked=true&trust_marked=true", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedTrustMarkType", known, "?trust_mark_type=a&trust_mark_type=b", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptyTrustMarkType", known, "?trust_mark_type=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAQueryWhichIsNotEncoded", known, "?x=%zz", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAMalformedValueBeforeAFilterWhichIsNotSupported", partial, "?entity_type=openid_provider&intermediate=maybe", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedValueBeforeAFilterWhichIsNotSupported", known, "?trust_marked=true&intermediate=true&intermediate=true", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseTrustMarked", known, "?trust_marked=true", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseTrustMarkedWhenItIsFalse", known, "?trust_marked=false", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseTrustMarkType", known, "?trust_mark_type=" + testMarkType, http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseTrustMarkedWithAFilterWhichIsSupported", known, "?entity_type=openid_provider&trust_marked=true", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseEntityTypeWhenOneSubordinateIsNotKnown", partial, "?entity_type=openid_provider", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseIntermediateWhenOneSubordinateIsNotKnown", partial, "?intermediate=true", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseIntermediateFalseWhenOneSubordinateIsNotKnown", partial, "?intermediate=false", http.StatusBadRequest, "unsupported_parameter"},
			{"ShouldRefuseAnotherMethod", known, "", http.StatusMethodNotAllowed, "invalid_request"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				method := http.MethodGet

				if tc.status == http.StatusMethodNotAllowed {
					method = http.MethodPost
				}

				recorder := testRequest(t, tc.e.ServeList, method, "/list"+tc.query)

				testAssertError(t, recorder, tc.status, tc.code)

				if tc.status == http.StatusMethodNotAllowed {
					assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
				}
			})
		}

		recorder := testRequest(t, partial.ServeList, http.MethodGet, "/list")

		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Contains(t, recorder.Body.String(), testOtherID)

		assert.Empty(t, errs.Errors())
		assert.Empty(t, partialErrs.Errors())
	})

	t.Run("ShouldListAnEmptyArray", func(t *testing.T) {
		f := federationtest.New(t)

		stores := []entity.SubordinateStorage{
			entity.NewMemorySubordinateStorage(),
			&testStore{list: func(context.Context) ([]entity.SubordinateListing, error) { return nil, nil }},
			&testStore{list: func(context.Context) ([]entity.SubordinateListing, error) { return []entity.SubordinateListing{}, nil }},
		}

		for _, store := range stores {
			e, errs := testSuperior(t, f, store)

			for _, query := range []string{"", "?entity_type=openid_provider", "?intermediate=true", "?intermediate=false&entity_type=a&entity_type=b"} {
				recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+query)

				assert.Equal(t, http.StatusOK, recorder.Code)
				assert.Equal(t, "[]", recorder.Body.String())
			}

			assert.Empty(t, errs.Errors())
		}
	})

	t.Run("ShouldListTenThousandSubordinates", func(t *testing.T) {
		f := federationtest.New(t)

		subordinates, expected := make([]*entity.Subordinate, 10000), make([]string, 10000)

		for i := range subordinates {
			expected[i] = fmt.Sprintf("https://rp-%05d.example", i)
			subordinates[len(subordinates)-1-i] = &entity.Subordinate{EntityID: expected[i], EntityTypes: []string{federation.EntityTypeOpenIDRelyingParty}}
		}

		e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(subordinates...))

		for _, query := range []string{"", "?entity_type=openid_relying_party"} {
			recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+query)

			require.Equal(t, http.StatusOK, recorder.Code)

			var listed []string

			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &listed))

			assert.Equal(t, expected, listed)
		}

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldListInAnOrderWhichIsNotThatOfTheStorage", func(t *testing.T) {
		f := federationtest.New(t)

		held := testListings()

		slices.Reverse(held)

		order := func() (ids []string) {
			for _, s := range held {
				ids = append(ids, s.EntityID)
			}

			return ids
		}

		before := order()

		e, _ := testSuperior(t, f, &testStore{list: func(context.Context) ([]entity.SubordinateListing, error) { return held, nil }})

		first := testRequest(t, e.ServeList, http.MethodGet, "/list").Body.String()

		assert.Equal(t, `["https://both.example","https://int.example","https://op.example","https://rp.example"]`, first)
		assert.Equal(t, before, order())

		slices.Reverse(held)

		assert.Equal(t, first, testRequest(t, e.ServeList, http.MethodGet, "/list?entity_type=openid_provider&entity_type=openid_relying_party&entity_type=federation_entity&intermediate=false").Body.String())
		assert.Equal(t, testListings(), held)
	})

	t.Run("ShouldRefuseAFilterWhichIsNeverSupportedBeforeTheStorage", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testStore{inner: entity.NewMemorySubordinateStorage(testListed()...)}

		e, errs := testSuperior(t, f, store)

		for _, query := range []string{"?trust_marked=true", "?trust_marked=false", "?trust_mark_type=a", "?intermediate=maybe", "?entity_type=", "?x=%zz"} {
			recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+query)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
		}

		assert.Equal(t, http.StatusMethodNotAllowed, testRequest(t, e.ServeList, http.MethodPost, "/list").Code)

		assert.Zero(t, store.Lists())
		assert.Empty(t, errs.Errors())

		assert.Equal(t, http.StatusOK, testRequest(t, e.ServeList, http.MethodGet, "/list?intermediate=true").Code)
		assert.Equal(t, 1, store.Lists())
	})

	t.Run("ShouldNotReportARequestWhichEnded", func(t *testing.T) {
		f := federationtest.New(t)

		for _, failed := range []error{nil, context.Canceled, errors.New(testCause)} {
			ctx, cancel := context.WithCancel(t.Context())

			e, errs := testSuperior(t, f, &testStore{list: func(context.Context) ([]entity.SubordinateListing, error) {
				cancel()

				return testListings(), failed
			}})

			recorder := httptest.NewRecorder()

			e.ServeList(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, "/list", nil))

			testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

			assert.Empty(t, errs.Errors())
		}
	})

	t.Run("ShouldAnswerAFaultOfTheStorageWithoutItsCause", func(t *testing.T) {
		f := federationtest.New(t)

		valid := testListings()

		and := func(listing entity.SubordinateListing) func() ([]entity.SubordinateListing, error) {
			return func() ([]entity.SubordinateListing, error) { return append(slices.Clone(valid), listing), nil }
		}

		testCases := []struct {
			name     string
			list     func() ([]entity.SubordinateListing, error)
			contains string
		}{
			{"ShouldRefuseAnError", func() ([]entity.SubordinateListing, error) { return nil, errors.New(testCause) }, testCause},
			{"ShouldRefuseAnErrorWithSubordinates", func() ([]entity.SubordinateListing, error) { return valid, errors.New(testCause) }, testCause},
			{"ShouldRefuseACancelledContext", func() ([]entity.SubordinateListing, error) { return nil, context.Canceled }, "context canceled"},
			{"ShouldRefuseNotFound", func() ([]entity.SubordinateListing, error) {
				return nil, federation.ErrNotFound.WithDescription(testCause)
			}, testCause},
			{"ShouldRefuseInvalidRequest", func() ([]entity.SubordinateListing, error) {
				return nil, federation.ErrInvalidRequest.WithDescription(testCause)
			}, testCause},
			{"ShouldRefuseUnsupportedParameter", func() ([]entity.SubordinateListing, error) {
				return nil, fmt.Errorf("%s: %w", testCause, federation.ErrUnsupportedParameter)
			}, testCause},
			{"ShouldRefuseTemporarilyUnavailable", func() ([]entity.SubordinateListing, error) {
				return nil, federation.ErrTemporarilyUnavailable.WithDescription(testCause)
			}, testCause},
			{"ShouldRefuseAnIdentifierWhichIsEmpty", and(entity.SubordinateListing{}), "Entity Identifier"},
			{"ShouldRefuseAnIdentifierWhichIsNotValid", and(entity.SubordinateListing{EntityID: "http://insecure.example"}), "http://insecure.example"},
			{"ShouldRefuseAnIdentifierWithAFragment", and(entity.SubordinateListing{EntityID: testOtherID + "#a"}), "Entity Identifier"},
			{"ShouldRefuseTheEntityItself", and(entity.SubordinateListing{EntityID: testAnchorID}), "the Entity itself"},
			{"ShouldRefuseAnIdentifierWhichIsRepeated", and(entity.SubordinateListing{EntityID: testLeafID}), "more than once"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, errs := testSuperior(t, f, &testStore{list: func(context.Context) ([]entity.SubordinateListing, error) { return tc.list() }})

				for i, query := range []string{"", "?entity_type=oauth_resource"} {
					recorder := testRequest(t, e.ServeList, http.MethodGet, "/list"+query)

					description := testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

					assert.Equal(t, "The server encountered an unexpected condition that prevented it from fulfilling the request.", description)
					assert.NotContains(t, recorder.Body.String(), testCause)
					assert.NotContains(t, recorder.Body.String(), "example")

					reported := errs.Wait(t, i+1)

					require.Len(t, reported, i+1)

					assert.ErrorIs(t, reported[i], federation.ErrServerError)
					assert.Contains(t, reported[i].Error(), tc.contains)
				}
			})
		}
	})

	t.Run("ShouldServeHead", func(t *testing.T) {
		f := federationtest.New(t)

		e, _ := testSuperior(t, f, entity.NewMemorySubordinateStorage(testListed()...))

		server := httptest.NewServer(http.HandlerFunc(e.ServeList))
		defer server.Close()

		request, err := http.NewRequestWithContext(t.Context(), http.MethodHead, server.URL+"/list", nil)
		require.NoError(t, err)

		response, err := server.Client().Do(request)
		require.NoError(t, err)

		defer response.Body.Close()

		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, response.StatusCode)
		assert.Equal(t, "application/json", response.Header.Get("Content-Type"))
		assert.Positive(t, response.ContentLength)
		assert.Empty(t, body)
	})

	t.Run("ShouldAnswerTheEndpointClient", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.Subordinates = entity.NewMemorySubordinateStorage(testListed()...)

		e, err := entity.New(config)
		require.NoError(t, err)

		testMount(f, testAnchorID, e)

		client := &federation.EndpointClient{Client: f.HTTPClient()}

		intermediate := true

		ids, err := client.ListSubordinates(t.Context(), testAnchorID, testAnchorID+"/list", federation.ListFilter{})
		require.NoError(t, err)

		assert.Equal(t, []string{testBothID, testIntermediateID, testProviderID, testLeafID}, ids)

		ids, err = client.ListSubordinates(t.Context(), testAnchorID, testAnchorID+"/list", federation.ListFilter{
			EntityTypes:  []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeFederationEntity},
			Intermediate: &intermediate,
		})
		require.NoError(t, err)

		assert.Equal(t, []string{testIntermediateID}, ids)

		_, err = client.ListSubordinates(t.Context(), testAnchorID, testAnchorID+"/list", federation.ListFilter{TrustMarked: &intermediate})

		var refused *federation.EndpointError

		require.ErrorAs(t, err, &refused)
		assert.Contains(t, refused.Error(), "unsupported_parameter")
	})
}

func testListed() (subordinates []*entity.Subordinate) {
	yes, no, other := true, false, false

	return []*entity.Subordinate{
		{EntityID: testLeafID, EntityTypes: []string{federation.EntityTypeOpenIDRelyingParty}, Intermediate: &no},
		{EntityID: testProviderID, EntityTypes: []string{federation.EntityTypeOpenIDProvider}, Intermediate: &other},
		{EntityID: testIntermediateID, EntityTypes: []string{federation.EntityTypeFederationEntity}, Intermediate: &yes},
		{EntityID: testBothID, EntityTypes: []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeOpenIDRelyingParty}, Intermediate: &no},
	}
}

func testListings() (listings []entity.SubordinateListing) {
	for _, subordinate := range testListed() {
		listings = append(listings, entity.SubordinateListing{EntityID: subordinate.EntityID, EntityTypes: subordinate.EntityTypes, Intermediate: subordinate.Intermediate})
	}

	return listings
}
