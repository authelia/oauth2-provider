// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testResolverID     = "https://resolver.example"
	testSecondAnchorID = "https://ta2.example"
	testDualID         = "https://dual.example"
	testConflictID     = "https://conflict.example"
	testOrphanID       = "https://orphan.example"
	testAbsentID       = "https://absent.example"
	testUnlistedType   = "https://ta.example/marks/unlisted"

	testIssuerHost = "tmi.example"
	testLeafHost   = "rp.example"
)

func TestServeResolve(t *testing.T) {
	t.Run("ShouldServeTheResolveResponseWhichAClientVerifies", func(t *testing.T) {
		r := testNewResolver(t)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		assert.Equal(t, []string{"application/resolve-response+jwt"}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		header, claims := testSegment(t, recorder.Body.String(), 0), testSegment(t, recorder.Body.String(), 1)

		assert.Equal(t, "resolve-response+jwt", header["typ"])
		assert.NotEmpty(t, header["kid"])
		assert.NotContains(t, header, "trust_chain")
		assert.Equal(t, testResolverID, claims["iss"])
		assert.Equal(t, testLeafID, claims["sub"])
		assert.NotContains(t, claims, "aud")
		assert.NotContains(t, claims, "trust_marks")

		response := r.verify(t, recorder, testLeafID)

		chain, err := federation.ValidateTrustChain(response.TrustChain, []federation.TrustAnchor{r.ta.TrustAnchor()}, r.f.Options())
		require.NoError(t, err)

		assert.Equal(t, testLeafID, chain.Subject)
		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Equal(t, r.leaf.Chain(testAnchorID), response.TrustChain)
		assert.Equal(t, r.f.Now().Unix(), response.IssuedAt)
		assert.Equal(t, chain.ExpiresAt.Unix(), response.ExpiresAt)
		assert.JSONEq(t, testJSON(t, chain.Metadata), testJSON(t, response.Metadata))
		assert.Equal(t, []any{"ops@int.example"}, response.Metadata[federation.EntityTypeOpenIDRelyingParty]["contacts"])
		assert.Equal(t, "RP", response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_name"])
		assert.Empty(t, response.Audience)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldAnswerHeadWithoutBody", func(t *testing.T) {
		r := testNewResolver(t)

		recorder := testRequest(t, r.e.ServeResolve, http.MethodHead, testResolveTarget(testLeafID, testAnchorID))

		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Equal(t, []string{"application/resolve-response+jwt"}, recorder.Header().Values("Content-Type"))
	})

	t.Run("ShouldRefuseOtherMethods", func(t *testing.T) {
		r := testNewResolver(t)

		recorder := testRequest(t, r.e.ServeResolve, http.MethodPost, testResolveTarget(testLeafID, testAnchorID))

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")
		assert.Equal(t, "GET, HEAD", recorder.Header().Get("Allow"))
		assert.Zero(t, r.f.Requests(""))
	})

	t.Run("ShouldAnswerNotFoundWithoutResolver", func(t *testing.T) {
		f := federationtest.New(t)

		e, err := entity.New(testLeafConfig(f))
		require.NoError(t, err)

		testAssertError(t, testRequest(t, e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)), http.StatusNotFound, "not_found")
		assert.Zero(t, f.Requests(""))
	})

	t.Run("ShouldRestrictTheMetadataToTheEntityTypes", func(t *testing.T) {
		r := testNewResolver(t)

		testCases := []struct {
			name     string
			types    []string
			expected []string
		}{
			{"ShouldReturnEveryTypeWithoutParameter", nil, []string{federation.EntityTypeFederationEntity, federation.EntityTypeOpenIDRelyingParty}},
			{"ShouldReturnOneType", []string{federation.EntityTypeOpenIDRelyingParty}, []string{federation.EntityTypeOpenIDRelyingParty}},
			{"ShouldReturnEachTypeWhichIsNamed", []string{federation.EntityTypeOpenIDRelyingParty, federation.EntityTypeFederationEntity}, []string{federation.EntityTypeFederationEntity, federation.EntityTypeOpenIDRelyingParty}},
			{"ShouldReturnOneTypeWhichIsRepeated", []string{federation.EntityTypeOpenIDRelyingParty, federation.EntityTypeOpenIDRelyingParty}, []string{federation.EntityTypeOpenIDRelyingParty}},
			{"ShouldReturnTheTypesWhichThePresentAmongThoseNamed", []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeFederationEntity}, []string{federation.EntityTypeFederationEntity}},
			{"ShouldReturnEmptyMetadataWhenNoTypeIsPresent", []string{federation.EntityTypeOpenIDProvider}, []string{}},
			{"ShouldReturnEmptyMetadataForAnEmptyType", []string{""}, []string{}},
		}

		r.setMarks(t, r.issue(t, testMarkType))

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				recorder := testRequest(t, r.e.ServeResolve, http.MethodGet, "/resolve?"+url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID}, "entity_type": tc.types}.Encode())

				response := r.verify(t, recorder, testLeafID)

				assert.ElementsMatch(t, tc.expected, slices.Collect(maps.Keys(response.Metadata)))
				assert.Equal(t, r.leaf.Chain(testAnchorID), response.TrustChain)
				assert.Len(t, response.TrustMarks, 1)

				claims := testSegment(t, recorder.Body.String(), 1)

				assert.IsType(t, map[string]any{}, claims["metadata"])
			})
		}

		assert.Equal(t, []string{"application/resolve-response+jwt"}, r.resolve(t, testLeafID, testAnchorID).Header().Values("Content-Type"))
	})

	t.Run("ShouldIgnoreParametersWhichAreNotDefined", func(t *testing.T) {
		r := testNewResolver(t)

		recorder := testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)+"&unknown=1&unknown=2")

		r.verify(t, recorder, testLeafID)
	})

	t.Run("ShouldRefuseRequestWhichIsNotValid", func(t *testing.T) {
		r := testNewResolver(t)

		anchors := make([]string, 11)

		for i := range anchors {
			anchors[i] = fmt.Sprintf("https://ta%d.example", i+10)
		}

		testCases := []struct {
			name   string
			query  string
			status int
			code   string
			text   string
		}{
			{"ShouldRefuseMissingSubject", url.Values{"trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseEmptySubject", url.Values{"sub": {""}, "trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseSubjectTwice", url.Values{"sub": {testLeafID, testOtherID}, "trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", url.Values{"sub": {"http://rp.example"}, "trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseSubjectWithFragment", url.Values{"sub": {testLeafID + "#a"}, "trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseMissingTrustAnchor", url.Values{"sub": {testLeafID}}.Encode(), http.StatusBadRequest, "invalid_request", "'trust_anchor'"},
			{"ShouldRefuseEmptyTrustAnchor", url.Values{"sub": {testLeafID}, "trust_anchor": {""}}.Encode(), http.StatusBadRequest, "invalid_request", "'trust_anchor'"},
			{"ShouldRefuseSubjectWhichIsLongerThanTheLimit", url.Values{"sub": {testLeafID + "/" + strings.Repeat("a", entity.MaxResolveIdentifierLength-len(testLeafID))}, "trust_anchor": {testAnchorID}}.Encode(), http.StatusBadRequest, "invalid_request", "'sub'"},
			{"ShouldRefuseTrustAnchorWhichIsLongerThanTheLimit", url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID, testAnchorID + "/" + strings.Repeat("a", entity.MaxResolveIdentifierLength-len(testAnchorID))}}.Encode(), http.StatusBadRequest, "invalid_request", "'trust_anchor'"},
			{"ShouldRefuseMoreTrustAnchorsThanTheLimit", url.Values{"sub": {testLeafID}, "trust_anchor": anchors}.Encode(), http.StatusBadRequest, "invalid_request", "10"},
			{"ShouldRefuseParametersWhichAreNotEncoded", "sub=%zz", http.StatusBadRequest, "invalid_request", "encoded"},
			{"ShouldRefuseTrustAnchorWhichIsNotConfigured", url.Values{"sub": {testLeafID}, "trust_anchor": {testOtherID}}.Encode(), http.StatusNotFound, "invalid_trust_anchor", "Trust Anchor"},
			{"ShouldRefuseTrustAnchorsOfWhichNoneIsConfigured", url.Values{"sub": {testLeafID}, "trust_anchor": {testOtherID, testIntermediateID, "", "not a url"}}.Encode(), http.StatusNotFound, "invalid_trust_anchor", "Trust Anchor"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				description := testAssertError(t, testRequest(t, r.e.ServeResolve, http.MethodGet, "/resolve?"+tc.query), tc.status, tc.code)

				assert.Contains(t, description, tc.text)
			})
		}

		assert.Zero(t, r.f.Requests(""))
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldAnswerTheErrorOfTheResolution", func(t *testing.T) {
		testCases := []struct {
			name    string
			subject string
			setup   func(r *testResolver)
			status  int
			code    string
		}{
			{"ShouldAnswerNotFoundForUnknownSubject", testAbsentID, nil, http.StatusNotFound, "not_found"},
			{"ShouldAnswerInvalidMetadataForPolicyConflict", testConflictID, nil, http.StatusBadRequest, "invalid_metadata"},
			{"ShouldAnswerInvalidTrustChainWithoutPath", testOrphanID, nil, http.StatusBadRequest, "invalid_trust_chain"},
			{"ShouldAnswerInvalidTrustChainForSubjectWhichTheSuperiorDoesNotKnow", testLeafID, func(r *testResolver) { r.intermediate.RemoveSubordinate(testLeafID) }, http.StatusBadRequest, "invalid_trust_chain"},
			{"ShouldAnswerTemporarilyUnavailableWhenASuperiorFails", testLeafID, func(r *testResolver) { r.f.Fail("int.example", http.StatusServiceUnavailable) }, http.StatusServiceUnavailable, "temporarily_unavailable"},
			{"ShouldAnswerTemporarilyUnavailableWhenTheSubjectFails", testLeafID, func(r *testResolver) { r.f.Fail(testLeafHost, http.StatusBadGateway) }, http.StatusServiceUnavailable, "temporarily_unavailable"},
			{"ShouldAnswerTemporarilyUnavailableWhenTheTrustAnchorFails", testLeafID, func(r *testResolver) { r.f.Fail("ta.example", http.StatusTooManyRequests) }, http.StatusServiceUnavailable, "temporarily_unavailable"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				r := testNewResolver(t)

				if tc.setup != nil {
					tc.setup(r)
				}

				recorder := r.resolve(t, tc.subject, testAnchorID)

				testAssertError(t, recorder, tc.status, tc.code)

				for _, host := range []string{"int.example", "ta.example", "federation_fetch", "status code", "authority_hints"} {
					assert.NotContains(t, recorder.Body.String(), host)
				}

				_, ok := r.cache.Get(t.Context(), tc.subject, testAnchorID)

				assert.False(t, ok)

				before, failed := r.f.Requests(""), r.f.Now()

				for _, age := range []time.Duration{0, entity.ResolveFailureAge - time.Second} {
					r.f.SetNow(failed.Add(age))

					testAssertError(t, r.resolve(t, tc.subject, testAnchorID), tc.status, tc.code)

					assert.Equal(t, before, r.f.Requests(""))
				}

				r.f.SetNow(failed.Add(entity.ResolveFailureAge))

				testAssertError(t, r.resolve(t, tc.subject, testAnchorID), tc.status, tc.code)

				assert.Greater(t, r.f.Requests(""), before)
				assert.Empty(t, r.errs.Errors())
			})
		}
	})

	t.Run("ShouldUseTheFirstTrustAnchorWhichResolves", func(t *testing.T) {
		testCases := []struct {
			name     string
			subject  string
			anchors  []string
			expected string
		}{
			{"ShouldUseTheSecondWhenTheFirstHasNoPath", testLeafID, []string{testSecondAnchorID, testAnchorID}, testAnchorID},
			{"ShouldUseTheFirstInTheOrderOfTheRequest", testDualID, []string{testSecondAnchorID, testAnchorID}, testSecondAnchorID},
			{"ShouldUseTheFirstInTheOtherOrderOfTheRequest", testDualID, []string{testAnchorID, testSecondAnchorID}, testAnchorID},
			{"ShouldSkipTrustAnchorsWhichAreNotConfigured", testDualID, []string{testOtherID, "", testSecondAnchorID, testAnchorID}, testSecondAnchorID},
			{"ShouldUseATrustAnchorWhichIsRepeatedOnce", testLeafID, []string{testSecondAnchorID, testSecondAnchorID, testAnchorID, testAnchorID}, testAnchorID},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				r := testNewResolver(t)

				response := r.verify(t, r.resolve(t, tc.subject, tc.anchors...), tc.subject)

				chain, err := federation.ValidateTrustChain(response.TrustChain, []federation.TrustAnchor{r.ta.TrustAnchor(), r.ta2.TrustAnchor()}, r.f.Options())
				require.NoError(t, err)

				assert.Equal(t, tc.expected, chain.TrustAnchor)
				assert.Empty(t, r.errs.Errors())
			})
		}
	})

	t.Run("ShouldPreferTheTrustAnchorWhichIsCached", func(t *testing.T) {
		r := testNewResolver(t)

		first := r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID)

		before := r.f.Requests("")

		second := r.verify(t, r.resolve(t, testDualID, testSecondAnchorID, testAnchorID), testDualID)

		assert.Equal(t, first.TrustChain, second.TrustChain)
		assert.Equal(t, before, r.f.Requests(""))
	})

	t.Run("ShouldAnswerTemporarilyUnavailableWhenOneTrustAnchorFailsTemporarily", func(t *testing.T) {
		r := testNewResolver(t)

		r.f.Fail("ta.example", http.StatusServiceUnavailable)

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID, testSecondAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")
		testAssertError(t, r.resolve(t, testLeafID, testSecondAnchorID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")
	})

	t.Run("ShouldAnswerTemporarilyUnavailableBesideATrustAnchorWithoutPath", func(t *testing.T) {
		r := testNewResolver(t)

		r.ta2.RemoveSubordinate(testDualID)
		r.f.FailEndpoint(testAnchorID+federationtest.FetchPath, http.StatusServiceUnavailable)

		testAssertError(t, r.resolve(t, testDualID, testSecondAnchorID), http.StatusBadRequest, "invalid_trust_chain")
		testAssertError(t, r.resolve(t, testDualID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")
		testAssertError(t, r.resolve(t, testDualID, testSecondAnchorID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")
		testAssertError(t, r.resolve(t, testDualID, testAnchorID, testSecondAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		r.f.FailEndpoint(testAnchorID+federationtest.FetchPath, 0)
		r.f.SetNow(r.f.Now().Add(entity.ResolveFailureAge))

		r.verify(t, r.resolve(t, testDualID, testSecondAnchorID, testAnchorID), testDualID)

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldResolveTheEntityItselfWithoutRequestToItself", func(t *testing.T) {
		r := testNewResolver(t)

		response := r.verify(t, r.resolve(t, testResolverID, testAnchorID), testResolverID)

		own, err := r.e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		require.Len(t, response.TrustChain, 3)
		assert.Equal(t, own, response.TrustChain[0])
		assert.Contains(t, response.Metadata, federation.EntityTypeFederationEntity)
		assert.Zero(t, r.f.Requests("resolver.example"))

		_, err = federation.ValidateTrustChain(response.TrustChain, []federation.TrustAnchor{r.ta.TrustAnchor()}, r.f.Options())
		assert.NoError(t, err)
	})

	t.Run("ShouldResolveATrustAnchor", func(t *testing.T) {
		r := testNewResolver(t)

		r.ta.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "TA"}})

		response := r.verify(t, r.resolve(t, testAnchorID, testAnchorID), testAnchorID)

		assert.Equal(t, []string{r.ta.Configuration()}, response.TrustChain)
		assert.Equal(t, "TA", response.Metadata[federation.EntityTypeFederationEntity]["organization_name"])
		assert.Equal(t, 1, r.f.Requests(""))

		testAssertError(t, r.resolve(t, testAnchorID, testSecondAnchorID), http.StatusBadRequest, "invalid_trust_chain")
	})

	t.Run("ShouldNotSignAnAnswerWhichHasExpired", func(t *testing.T) {
		skewed := func(r *testResolver) {
			opts := r.f.Options()

			opts.ClockSkew = time.Minute

			chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
				Fetcher:      &federation.HTTPFetcher{Client: r.f.HTTPClient()},
				TrustAnchors: []federation.TrustAnchor{r.ta.TrustAnchor()},
				Options:      opts,
			})
			require.NoError(t, err)

			r.config.Options, r.config.Resolver.Chains = opts, chains
			r.config.Resolver.TrustMarks.Chains, r.config.Resolver.TrustMarks.Options = chains, opts
		}

		t.Run("ShouldRefuseTrustChainWhichIsAcceptedWithinTheClockSkew", func(t *testing.T) {
			r := testNewResolver(t, skewed)

			chain, err := r.config.Resolver.Chains.Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			r.f.SetNow(chain.ExpiresAt.Add(30 * time.Second))

			for _, e := range []*federationtest.Entity{r.ta, r.intermediate} {
				e.SetLifetime(3 * time.Hour)
			}

			r.f.Handle(testLeafHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

				_, _ = rw.Write([]byte(chain.Statements[0].Compact()))
			}))

			_, err = r.config.Resolver.Chains.Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusBadRequest, "invalid_trust_chain")

			_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

			assert.False(t, ok)
			assert.Empty(t, r.errs.Errors())
		})

		t.Run("ShouldLeaveOutTrustMarkWhichIsAcceptedWithinTheClockSkew", func(t *testing.T) {
			status := &testActiveStatus{}

			r := testNewResolver(t, skewed, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = status })

			lapsed := testSignMark(t, r.f.Now().Add(-time.Hour), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, time.Hour-30*time.Second)

			r.setMarks(t, lapsed)

			response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

			assert.Empty(t, response.TrustMarks)
			assert.Equal(t, r.f.Now().Add(time.Hour).Unix(), response.ExpiresAt)
			assert.Equal(t, int64(1), status.calls.Load())
		})

		t.Run("ShouldAnswerTemporarilyUnavailableForStatementWhichIsNotValidYet", func(t *testing.T) {
			r := testNewResolver(t, skewed)

			issued := r.f.Now()

			r.f.SetNow(issued.Add(30 * time.Second))

			early := r.leaf.Configuration()

			r.f.SetNow(issued)

			r.f.Handle(testLeafHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

				_, _ = rw.Write([]byte(early))
			}))

			_, err := r.config.Resolver.Chains.Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			before := r.f.Requests("")

			testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

			assert.Greater(t, r.f.Requests(""), before)

			_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

			assert.False(t, ok)

			before = r.f.Requests("")

			testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

			assert.Equal(t, before, r.f.Requests(""))

			r.f.SetNow(issued.Add(30 * time.Second))

			r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

			assert.Empty(t, r.errs.Errors())
		})

		t.Run("ShouldLeaveOutTrustMarkWhichIsNotValidYet", func(t *testing.T) {
			r := testNewResolver(t, skewed, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = &testActiveStatus{} })

			issued := r.f.Now()

			r.setMarks(t, testSignMark(t, issued.Add(30*time.Second), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, time.Hour))

			response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

			assert.Empty(t, response.TrustMarks)
			assert.Equal(t, issued.Add(time.Hour).Unix(), response.ExpiresAt)

			requests := r.f.Requests("")

			r.f.SetNow(issued.Add(time.Minute - time.Second))

			assert.Empty(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks)
			assert.Equal(t, requests, r.f.Requests(""))

			r.f.SetNow(issued.Add(time.Minute))

			assert.Len(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks, 1)
			assert.Empty(t, r.errs.Errors())
		})
	})

	t.Run("ShouldAnswerServerErrorWhenTheSignerFails", func(t *testing.T) {
		signer := &testSigner{}

		r := testNewResolver(t, func(r *testResolver) {
			signer.signer = r.config.Signer
			r.config.Signer = signer
		})

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		signer.mu.Lock()
		signer.signErr = fmt.Errorf("%s", testCause)
		signer.mu.Unlock()

		recorder := r.resolve(t, testLeafID, testAnchorID)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
		assert.NotContains(t, recorder.Body.String(), testCause)

		errs := r.errs.Wait(t, 1)

		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], testCause)
	})

	t.Run("ShouldAnswerServerErrorWhenTheClockPanicsInTheDiscovery", func(t *testing.T) {
		var panics atomic.Bool

		r := testNewResolver(t, func(r *testResolver) {
			opts := r.f.Options()

			opts.Clock = testClockFunc(func() time.Time {
				if panics.Load() {
					panic(testCause)
				}

				return r.f.Now()
			})

			r.config.Options = opts
		})

		configuration := r.leaf.Configuration()

		r.f.Handle(testLeafHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			panics.Store(true)

			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

			_, _ = rw.Write([]byte(configuration))
		}))

		recorder := r.resolve(t, testLeafID, testAnchorID)

		panics.Store(false)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
		assert.NotContains(t, recorder.Body.String(), testCause)

		errs := r.errs.Wait(t, 1)

		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], testCause)

		r.f.Handle(testLeafHost, nil)

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)
	})

	t.Run("ShouldAnswerServerErrorWhenTheCachePanics", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.Cache = &testResolveCache{inner: r.config.Resolver.Cache, set: func() { panic(testCause) }}
		})

		recorder := r.resolve(t, testLeafID, testAnchorID)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
		assert.NotContains(t, recorder.Body.String(), testCause)

		errs := r.errs.Wait(t, 1)

		require.Len(t, errs, 1)
		assert.ErrorContains(t, errs[0], testCause)
	})
}

func TestServeResolveFailures(t *testing.T) {
	t.Run("ShouldResolveAgainWhenTheFailureIsForgotten", func(t *testing.T) {
		r := testNewResolver(t)

		r.f.Fail("int.example", http.StatusServiceUnavailable)

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		r.f.Fail("int.example", 0)

		failed, before := r.f.Now(), r.f.Requests("")

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.Equal(t, before, r.f.Requests(""))

		r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID)

		r.f.SetNow(failed.Add(-time.Second))

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldNotRememberAServerError", func(t *testing.T) {
		signer := &testSigner{}

		r := testNewResolver(t, func(r *testResolver) {
			signer.signer = r.config.Signer
			r.config.Signer = signer
		})

		signer.mu.Lock()
		signer.signErr = fmt.Errorf("%s", testCause)
		signer.mu.Unlock()

		for i := range 2 {
			before := r.f.Requests("")

			recorder := r.resolve(t, testLeafID, testAnchorID)

			testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
			assert.NotContains(t, recorder.Body.String(), testCause)
			assert.Greater(t, r.f.Requests(""), before)

			errs := r.errs.Wait(t, i+1)

			require.Len(t, errs, i+1)
			assert.ErrorIs(t, errs[i], federation.ErrServerError)
			assert.ErrorContains(t, errs[i], testCause)

			_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

			assert.False(t, ok)
		}

		signer.mu.Lock()
		signer.signErr = nil
		signer.mu.Unlock()

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)
	})

	t.Run("ShouldTryEveryTrustAnchorAndAnswerTheFirstFailure", func(t *testing.T) {
		r := testNewResolver(t)

		testAssertError(t, r.resolve(t, testAbsentID, testAnchorID, testSecondAnchorID), http.StatusNotFound, "not_found")

		assert.Equal(t, 2, r.f.Requests(""))

		testAssertError(t, r.resolve(t, testConflictID, testSecondAnchorID, testAnchorID), http.StatusBadRequest, "invalid_trust_chain")

		r.f.SetNow(r.f.Now().Add(entity.ResolveFailureAge))

		testAssertError(t, r.resolve(t, testConflictID, testAnchorID, testSecondAnchorID), http.StatusBadRequest, "invalid_metadata")

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldNotAnswerNotFoundAfterATrustAnchorFailedTemporarily", func(t *testing.T) {
		r := testNewResolver(t)

		var requests atomic.Int64

		r.f.Handle(testLeafHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			if requests.Add(1) == 1 {
				rw.WriteHeader(http.StatusServiceUnavailable)
			} else {
				rw.WriteHeader(http.StatusNotFound)
			}
		}))

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID, testSecondAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.Equal(t, int64(2), requests.Load())
		assert.Empty(t, r.errs.Errors())

		r.f.SetNow(r.f.Now().Add(entity.ResolveFailureAge))

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID, testSecondAnchorID), http.StatusNotFound, "not_found")
	})

	t.Run("ShouldTryTheNextTrustAnchorAfterAServerError", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) {
			chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
				Fetcher: &federation.HTTPFetcher{Client: r.f.HTTPClient()},
				TrustAnchors: []federation.TrustAnchor{
					{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}},
					r.ta2.TrustAnchor(),
				},
				Options: r.f.Options(),
			})
			require.NoError(t, err)

			r.config.Resolver.TrustMarks.Chains = chains
		})

		dual := r.f.Entity(testDualID)

		dual.SetClaim("trust_marks", []map[string]string{{"trust_mark_type": testMarkType, "trust_mark": testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testDualID, testMarkType, time.Hour)}})

		response := r.verify(t, r.resolve(t, testDualID, testAnchorID, testSecondAnchorID), testDualID)

		chain, err := federation.ValidateTrustChain(response.TrustChain, []federation.TrustAnchor{r.ta2.TrustAnchor()}, r.f.Options())
		require.NoError(t, err)

		assert.Equal(t, testSecondAnchorID, chain.TrustAnchor)
		assert.Len(t, r.errs.Wait(t, 1), 1)

		r.ta2.RemoveSubordinate(testDualID)
		r.cache.Set(t.Context(), testDualID, testSecondAnchorID, nil)

		for _, anchors := range [][]string{{testAnchorID, testSecondAnchorID}, {testSecondAnchorID, testAnchorID}} {
			testAssertError(t, r.resolve(t, testDualID, anchors...), http.StatusInternalServerError, "server_error")
		}

		r.f.FailEndpoint(testSecondAnchorID+federationtest.FetchPath, http.StatusServiceUnavailable)
		r.f.SetNow(r.f.Now().Add(entity.ResolveFailureAge))

		testAssertError(t, r.resolve(t, testDualID, testSecondAnchorID, testAnchorID), http.StatusInternalServerError, "server_error")

		for _, err = range r.errs.Errors() {
			assert.ErrorIs(t, err, federation.ErrServerError)
		}
	})

	t.Run("ShouldAnswerTemporarilyUnavailableWhenTheClockStepsBackDuringTheDiscovery", func(t *testing.T) {
		var once sync.Once

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.Cache = &testResolveCache{inner: r.config.Resolver.Cache, set: func() {
				once.Do(func() { r.f.SetNow(r.f.Now().Add(-3 * time.Second)) })
			}}
		})

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldRefuseSubjectWhoseAnswerIsLargerThanTheLimit", func(t *testing.T) {
		const (
			values = 985
			large  = "https://large.example"
		)

		contacts := func(prefix string) (list []any, raw json.RawMessage) {
			for i := range values {
				list = append(list, fmt.Sprintf("%s-%04d-%s@x.example", prefix, i, strings.Repeat("p", 24)))
			}

			raw, err := json.Marshal(list)
			require.NoError(t, err)

			return list, raw
		}

		r := testNewResolver(t)

		path := make([]string, 0, 7)

		path = append(path, testAnchorID)

		for i := range 5 {
			path = append(path, fmt.Sprintf("https://superior%d.example", i))

			r.f.AddEntity(path[i+1], path[i])
		}

		own, _ := contacts("leaf")

		r.f.AddEntity(large, path[len(path)-1]).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP", "contacts": own}})

		path = append(path, large)

		for i, superior := range path[:len(path)-1] {
			_, added := contacts(fmt.Sprintf("u%d", i))

			r.f.Entity(superior).SetPolicyFor(path[i+1], federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"contacts": {"add": added}}})
		}

		padding, _ := contacts("ta")

		r.ta.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"contacts": padding}})

		chain, err := r.config.Resolver.Chains.Resolve(t.Context(), large, federation.WithTrustAnchors(testAnchorID))
		require.NoError(t, err)

		size := len(testJSON(t, chain.Metadata))

		for _, statement := range chain.Raw() {
			size += len(statement)
		}

		require.Greater(t, size, entity.MaxResolveResponseBytes)
		require.Less(t, size, 800000)

		before := r.f.Requests("")

		recorder := r.resolve(t, large, testAnchorID)

		description := testAssertError(t, recorder, http.StatusNotFound, "invalid_subject")

		assert.Contains(t, description, "larger")
		assert.Greater(t, r.f.Requests(""), before)

		_, ok := r.cache.Get(t.Context(), large, testAnchorID)

		assert.False(t, ok)

		before = r.f.Requests("")

		testAssertError(t, r.resolve(t, large, testAnchorID), http.StatusNotFound, "invalid_subject")
		testAssertError(t, testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(large, testAnchorID)+"&entity_type=federation_entity"), http.StatusNotFound, "invalid_subject")

		assert.Equal(t, before, r.f.Requests(""))
		assert.Empty(t, r.errs.Errors())
	})
}

func TestServeResolveTrustMarks(t *testing.T) {
	t.Run("ShouldIncludeOnlyTheTrustMarksWhichAreVerifiedAndActive", func(t *testing.T) {
		r := testNewResolver(t)

		valid, unexpiring := r.issue(t, testMarkType), r.issue(t, testOtherMarkType)

		revoked := r.issue(t, testShortMarkType)

		r.storage.Revoke(testShortMarkType, testLeafID)

		expired := testSignMark(t, r.f.Now().Add(-2*time.Hour), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, time.Hour)
		forged := testSignMark(t, r.f.Now(), r.leaf.Signer(), testIssuerID, testLeafID, testMarkType, time.Hour)
		unlisted := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testUnlistedType, time.Hour)
		unknown := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, 2*time.Hour)
		selfIssued := testSignMark(t, r.f.Now(), r.leaf.Signer(), testLeafID, testLeafID, testMarkType, time.Hour)
		foreign := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testDualID, testMarkType, time.Hour)

		r.setMarks(t, revoked, expired, valid, forged, unlisted, valid, unknown, selfIssued, foreign, unexpiring)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: valid}, {Type: testOtherMarkType, TrustMark: unexpiring}}, response.TrustMarks)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldOmitTheClaimWhenNoTrustMarkIsVerified", func(t *testing.T) {
		r := testNewResolver(t)

		revoked := r.issue(t, testMarkType)

		r.storage.Revoke(testMarkType, testLeafID)
		r.setMarks(t, revoked)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		r.verify(t, recorder, testLeafID)

		assert.NotContains(t, testSegment(t, recorder.Body.String(), 1), "trust_marks")
	})

	t.Run("ShouldLeaveOutTrustMarkWhoseStatusIsNotObtained", func(t *testing.T) {
		for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusBadRequest} {
			r := testNewResolver(t)

			r.setMarks(t, r.issue(t, testMarkType), r.issue(t, testOtherMarkType))
			r.f.FailEndpoint(testIssuerID+"/status", status)

			response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

			assert.Empty(t, response.TrustMarks)
			assert.Equal(t, r.f.Now().Add(time.Hour).Unix(), response.ExpiresAt)
			assert.Empty(t, r.errs.Errors())
		}
	})

	t.Run("ShouldLeaveOutTrustMarkWhoseIssuerIsNotReached", func(t *testing.T) {
		r := testNewResolver(t)

		r.setMarks(t, r.issue(t, testMarkType))
		r.f.Fail(testIssuerHost, http.StatusServiceUnavailable)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Empty(t, response.TrustMarks)
	})

	t.Run("ShouldAskForTheStatusOfATrustMarkWhichExpires", func(t *testing.T) {
		r := testNewResolver(t)

		r.setMarks(t, r.issue(t, testMarkType))

		before := r.f.Requests(testIssuerHost)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		require.Len(t, response.TrustMarks, 1)

		// The Entity Configuration of the issuer and the status of the Trust Mark.
		assert.Equal(t, before+2, r.f.Requests(testIssuerHost))
	})

	t.Run("ShouldIncludeNoTrustMarkWithoutValidator", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.TrustMarks = nil })

		r.setMarks(t, r.issue(t, testMarkType))

		before := r.f.Requests(testIssuerHost)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		response := r.verify(t, recorder, testLeafID)

		assert.Empty(t, response.TrustMarks)
		assert.NotContains(t, testSegment(t, recorder.Body.String(), 1), "trust_marks")
		assert.Equal(t, before, r.f.Requests(testIssuerHost))
	})

	t.Run("ShouldSetTheExpiryToTheMinimumOfTheChainAndTheTrustMarks", func(t *testing.T) {
		testCases := []struct {
			name     string
			setup    func(t *testing.T, r *testResolver)
			expected time.Duration
		}{
			{"ShouldUseTheChainWithoutTrustMark", func(*testing.T, *testResolver) {}, time.Hour},
			{"ShouldUseTheStatementWhichExpiresFirst", func(_ *testing.T, r *testResolver) { r.intermediate.SetLifetime(20 * time.Minute) }, 20 * time.Minute},
			{"ShouldUseTheTrustAnchorWhichExpiresFirst", func(_ *testing.T, r *testResolver) { r.ta.SetLifetime(25 * time.Minute) }, 25 * time.Minute},
			{"ShouldUseTheTrustMarkWhichExpiresFirst", func(t *testing.T, r *testResolver) {
				r.setMarks(t, r.issue(t, testMarkType), r.issue(t, testShortMarkType), r.issue(t, testOtherMarkType))
			}, 30 * time.Second},
			{"ShouldUseTheChainWhichExpiresBeforeTheTrustMark", func(t *testing.T, r *testResolver) {
				r.leaf.SetLifetime(10 * time.Second)
				r.setMarks(t, r.issue(t, testShortMarkType))
			}, 10 * time.Second},
			{"ShouldNotUseTheChainOfTheIssuerOfATrustMark", func(t *testing.T, r *testResolver) {
				r.setMarks(t, r.issue(t, testOtherMarkType))
			}, time.Hour},
			{"ShouldNotUseATrustMarkWhichIsLeftOut", func(t *testing.T, r *testResolver) {
				r.setMarks(t, r.issue(t, testShortMarkType))
				r.storage.Revoke(testShortMarkType, testLeafID)
			}, time.Hour},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				r := testNewResolver(t, func(r *testResolver) {
					if tc.name == "ShouldNotUseTheChainOfTheIssuerOfATrustMark" {
						r.issuerConfig.Lifespan = 40 * time.Minute
					}
				})

				tc.setup(t, r)

				recorder := r.resolve(t, testLeafID, testAnchorID)

				response := r.verify(t, recorder, testLeafID)

				assert.Equal(t, r.f.Now().Add(tc.expected).Unix(), response.ExpiresAt)

				if tc.expected < time.Minute {
					assert.Equal(t, []string{fmt.Sprintf("max-age=%d", int(tc.expected/time.Second))}, recorder.Header().Values("Cache-Control"))
				} else {
					assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
				}
			})
		}
	})

	t.Run("ShouldLeaveOutTrustMarkWhichExpiresWhileItIsVerified", func(t *testing.T) {
		status := &testAdvancingStatus{by: 31 * time.Second}

		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = status })

		status.f = r.f

		r.setMarks(t, r.issue(t, testShortMarkType))

		start := r.f.Now()

		recorder := r.resolve(t, testLeafID, testAnchorID)

		response := r.verify(t, recorder, testLeafID)

		assert.Equal(t, start.Add(31*time.Second), r.f.Now())
		assert.Empty(t, response.TrustMarks)
		assert.Equal(t, start.Add(time.Hour).Unix(), response.ExpiresAt)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldVerifyARecognizedTrustMarkAfterMoreThanTheLimit", func(t *testing.T) {
		r := testNewResolver(t)

		marks := make([]string, 12)

		for i := range marks {
			marks[i] = testSignMark(t, r.f.Now().Add(-time.Duration(len(marks)-i)*time.Second), r.tmi.Signer(), testIssuerID, testLeafID, testUnlistedType, time.Hour)
		}

		marks[10] = r.issue(t, testMarkType)

		r.setMarks(t, marks...)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: marks[10]}}, response.TrustMarks)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldRefuseMoreRecognizedTrustMarksThanTheLimit", func(t *testing.T) {
		r := testNewResolver(t)

		r.setMarks(t, testIssueMarks(t, r, entity.MaxResolveTrustMarks+1)...)

		before, all := r.f.Requests(testIssuerHost), r.f.Requests("")

		description := testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "invalid_subject")

		assert.Equal(t, "The subject has more Trust Marks which the Trust Anchor recognizes than the resolver verifies.", description)
		assert.Equal(t, before, r.f.Requests(testIssuerHost))
		assert.Empty(t, r.errs.Errors())

		_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

		assert.False(t, ok)

		// The refusal is remembered for the ResolveFailureAge as every other refusal of a subject.
		requests := r.f.Requests("")

		assert.Greater(t, requests, all)

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "invalid_subject")
		assert.Equal(t, requests, r.f.Requests(""))

		r.f.SetNow(r.f.Now().Add(entity.ResolveFailureAge))

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "invalid_subject")
		assert.Greater(t, r.f.Requests(""), requests)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldRefuseMoreTrustMarksOfListedAndOwnedTypesThanTheLimit", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = &testActiveStatus{} })

		r.setMarks(t, append(testIssueMarks(t, r, 6), testOwnedMarks(t, r, 5)...)...)

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "invalid_subject")
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldVerifyTrustMarksOfListedAndOwnedTypes", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = &testActiveStatus{} })

		marks := append(testIssueMarks(t, r, 5), testOwnedMarks(t, r, 5)...)

		r.setMarks(t, marks...)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		require.Len(t, response.TrustMarks, entity.MaxResolveTrustMarks)

		for i, mark := range response.TrustMarks {
			assert.Equal(t, marks[i], mark.TrustMark)
		}

		assert.Equal(t, testOwnedMarkType, response.TrustMarks[9].Type)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldVerifyAsManyRecognizedTrustMarksAsTheLimit", func(t *testing.T) {
		r := testNewResolver(t)

		recognized := testIssueMarks(t, r, entity.MaxResolveTrustMarks)

		marks := make([]string, 0, 40)

		for i, mark := range recognized {
			unlisted := testSignMark(t, r.f.Now().Add(-time.Duration(i+1)*time.Second), r.tmi.Signer(), testIssuerID, testLeafID, testUnlistedType, time.Hour)

			marks = append(marks, unlisted, mark, mark, unlisted)
		}

		r.setMarks(t, marks...)

		before, all := r.f.Requests(testIssuerHost), r.f.Requests("")

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		require.Len(t, response.TrustMarks, entity.MaxResolveTrustMarks)

		for i, mark := range response.TrustMarks {
			assert.Equal(t, recognized[i], mark.TrustMark)
		}

		// For each Trust Mark the Entity Configuration of the issuer and the status, with the two statements of the
		// Trust Anchor, and five statements for the Trust Chain of the subject.
		assert.Equal(t, before+20, r.f.Requests(testIssuerHost))
		assert.Equal(t, all+45, r.f.Requests(""))
	})

	t.Run("ShouldNotCountATrustMarkWhichIsRepeated", func(t *testing.T) {
		r := testNewResolver(t)

		valid, other := r.issue(t, testMarkType), r.issue(t, testOtherMarkType)

		marks := slices.Repeat([]string{valid}, 30)

		r.setMarks(t, append(marks, other)...)

		before := r.f.Requests(testIssuerHost)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: valid}, {Type: testOtherMarkType, TrustMark: other}}, response.TrustMarks)
		assert.Equal(t, before+4, r.f.Requests(testIssuerHost))
	})

	t.Run("ShouldNotIncludeTrustMarkOfATypeWhichTheTrustAnchorDoesNotList", func(t *testing.T) {
		status := &testActiveStatus{}

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.TrustMarks.Status, r.config.Resolver.TrustMarks.AcceptUnlistedTypes = status, true
		})

		unlisted := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testUnlistedType, time.Hour)
		listed := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, time.Hour)

		_, err := r.config.Resolver.TrustMarks.Validate(t.Context(), unlisted, testLeafID, testAnchorStatement(t, r))
		require.NoError(t, err)

		r.setMarks(t, unlisted, listed)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: listed}}, response.TrustMarks)
		assert.True(t, r.config.Resolver.TrustMarks.AcceptUnlistedTypes)
	})

	t.Run("ShouldAnswerServerErrorWhenTheValidatorDoesNotAcceptTheTrustAnchor", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) {
			chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
				Fetcher: &federation.HTTPFetcher{Client: r.f.HTTPClient()},
				TrustAnchors: []federation.TrustAnchor{
					{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}},
					r.ta2.TrustAnchor(),
				},
				Options: r.f.Options(),
			})
			require.NoError(t, err)

			r.config.Resolver.TrustMarks.Chains = chains
		})

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		r.cache.Set(t.Context(), testLeafID, testAnchorID, nil)
		r.setMarks(t, r.issue(t, testMarkType))

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusInternalServerError, "server_error")

		errs := r.errs.Wait(t, 1)

		require.Len(t, errs, 1)
		assert.ErrorIs(t, errs[0], federation.ErrServerError)
		assert.ErrorContains(t, errs[0], "TrustMarks of the Resolver")

		_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

		assert.False(t, ok)
	})

	t.Run("ShouldUseAnAnswerNoLongerThanTheChainOfTheIssuerOfATrustMark", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.issuerConfig.Lifespan = 40 * time.Minute })

		r.setMarks(t, r.issue(t, testOtherMarkType))

		first := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		require.Len(t, first.TrustMarks, 1)

		issued, requests := r.f.Now(), r.f.Requests("")

		assert.Equal(t, issued.Add(time.Hour).Unix(), first.ExpiresAt)

		r.f.SetNow(issued.Add(40*time.Minute - time.Second))

		recorder := r.resolve(t, testLeafID, testAnchorID)

		assert.Equal(t, first, r.verify(t, recorder, testLeafID))
		assert.Equal(t, requests, r.f.Requests(""))
		assert.Equal(t, []string{"max-age=1"}, recorder.Header().Values("Cache-Control"))

		r.f.SetNow(issued.Add(40 * time.Minute))

		assert.Equal(t, issued.Add(40*time.Minute).Unix(), r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).IssuedAt)
	})

	t.Run("ShouldSetTheExpiryToTheDelegationWhichExpiresFirst", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.TrustMarks.Status = &testActiveStatus{} })

		owner := r.f.AddEntity(testOwnerID)

		r.ta.SetClaim("trust_mark_owners", map[string]any{testOwnedMarkType: map[string]any{"sub": testOwnerID, "jwks": owner.TrustAnchor().Keys}})
		r.ta.SetClaim("trust_mark_issuers", map[string][]string{testOwnedMarkType: {testIssuerID}})

		delegation, err := federation.SignTrustMarkDelegation(t.Context(), owner.Signer(), testOwnerID, testIssuerID, testOwnedMarkType, 15*time.Minute, r.f.Options())
		require.NoError(t, err)

		issued := r.f.Now()

		for _, expires := range []int64{0, issued.Add(time.Hour).Unix()} {
			mark := &federation.TrustMark{Issuer: testIssuerID, Subject: testLeafID, Type: testOwnedMarkType, IssuedAt: issued.Unix(), ExpiresAt: expires, Delegation: delegation}

			compact, err := federation.SignTrustMark(t.Context(), r.tmi.Signer(), mark, "", r.f.Options())
			require.NoError(t, err)

			r.setMarks(t, compact)
			r.cache.Set(t.Context(), testLeafID, testAnchorID, nil)

			response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

			require.Len(t, response.TrustMarks, 1)
			assert.Equal(t, issued.Add(15*time.Minute).Unix(), response.ExpiresAt)
		}

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldUseAnAnswerWhichLacksATrustMarkForATemporaryReasonForOneMinute", func(t *testing.T) {
		r := testNewResolver(t)

		r.setMarks(t, r.issue(t, testMarkType))
		r.f.FailEndpoint(testIssuerID+"/status", http.StatusServiceUnavailable)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		assert.Empty(t, r.verify(t, recorder, testLeafID).TrustMarks)
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		r.f.FailEndpoint(testIssuerID+"/status", 0)

		issued, requests := r.f.Now(), r.f.Requests("")

		r.f.SetNow(issued.Add(time.Minute - time.Second))

		recorder = r.resolve(t, testLeafID, testAnchorID)

		assert.Empty(t, r.verify(t, recorder, testLeafID).TrustMarks)
		assert.Equal(t, requests, r.f.Requests(""))
		assert.Equal(t, []string{"max-age=1"}, recorder.Header().Values("Cache-Control"))

		r.f.SetNow(issued.Add(time.Minute))

		assert.Len(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks, 1)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldUseAnAnswerWhichLacksATrustMarkWhichIsRefusedForTheMaxAge", func(t *testing.T) {
		r := testNewResolver(t)

		r.setMarks(t, r.issue(t, testMarkType))
		r.storage.Revoke(testMarkType, testLeafID)

		assert.Empty(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks)

		issued, requests := r.f.Now(), r.f.Requests("")

		r.f.SetNow(issued.Add(time.Hour - time.Second))

		assert.Empty(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks)
		assert.Equal(t, requests, r.f.Requests(""))
	})

	t.Run("ShouldValidateTheTrustMarksOfATrustAnchor", func(t *testing.T) {
		r := testNewResolver(t)

		r.storage.Grant(testMarkType, testAnchorID)

		mark, err := r.issuer.IssueTrustMark(t.Context(), testMarkType, testAnchorID)
		require.NoError(t, err)

		r.ta.SetClaim("trust_marks", []map[string]string{{"trust_mark_type": testMarkType, "trust_mark": mark}})

		response := r.verify(t, r.resolve(t, testAnchorID, testAnchorID), testAnchorID)

		assert.Equal(t, []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}, response.TrustMarks)
	})
}

func TestServeResolveCache(t *testing.T) {
	t.Run("ShouldAnswerFromTheCacheWithoutRequest", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxAge = 10 * time.Minute })

		r.setMarks(t, r.issue(t, testMarkType))

		first := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		require.Len(t, first.TrustMarks, 1)

		issued, requests := r.f.Now(), r.f.Requests("")

		// A Trust Mark which is revoked is in the answer until the answer is resolved again.
		r.storage.Revoke(testMarkType, testLeafID)
		r.f.SetNow(issued.Add(10*time.Minute - time.Second))

		recorder := r.resolve(t, testLeafID, testAnchorID)

		second := r.verify(t, recorder, testLeafID)

		assert.Equal(t, first, second)
		assert.Equal(t, requests, r.f.Requests(""))
		assert.Equal(t, []string{"max-age=1"}, recorder.Header().Values("Cache-Control"))

		filtered := r.verify(t, testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)+"&entity_type=openid_provider"), testLeafID)

		assert.Empty(t, filtered.Metadata)

		assert.Equal(t, first, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID))
		assert.Equal(t, requests, r.f.Requests(""))

		r.f.SetNow(issued.Add(10 * time.Minute))

		third := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, issued.Add(10*time.Minute).Unix(), third.IssuedAt)
		assert.Empty(t, third.TrustMarks)
		assert.Greater(t, r.f.Requests(""), requests)
	})

	t.Run("ShouldNotAnswerFromTheCachePastTheExpiry", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxAge = 24 * time.Hour })

		r.leaf.SetLifetime(5 * time.Minute)

		first := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		issued, requests := r.f.Now(), r.f.Requests("")

		assert.Equal(t, issued.Add(5*time.Minute).Unix(), first.ExpiresAt)

		r.f.SetNow(issued.Add(5*time.Minute - time.Second))

		assert.Equal(t, first, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID))
		assert.Equal(t, requests, r.f.Requests(""))

		r.f.SetNow(issued.Add(5 * time.Minute))

		second := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, issued.Add(5*time.Minute).Unix(), second.IssuedAt)
		assert.Greater(t, r.f.Requests(""), requests)
	})

	t.Run("ShouldUseTheDefaultMaxAgeOfOneHour", func(t *testing.T) {
		r := testNewResolver(t)

		for _, e := range []*federationtest.Entity{r.ta, r.intermediate, r.leaf} {
			e.SetLifetime(3 * time.Hour)
		}

		first := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		issued, requests := r.f.Now(), r.f.Requests("")

		r.f.SetNow(issued.Add(time.Hour - time.Second))

		assert.Equal(t, first, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID))
		assert.Equal(t, requests, r.f.Requests(""))

		r.f.SetNow(issued.Add(time.Hour))

		assert.Equal(t, issued.Add(time.Hour).Unix(), r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).IssuedAt)
	})

	t.Run("ShouldKeepTheAnswerOfEachTrustAnchor", func(t *testing.T) {
		r := testNewResolver(t)

		first := r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID)
		second := r.verify(t, r.resolve(t, testDualID, testSecondAnchorID), testDualID)

		assert.NotEqual(t, first.TrustChain, second.TrustChain)

		requests := r.f.Requests("")

		assert.Equal(t, first, r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID))
		assert.Equal(t, second, r.verify(t, r.resolve(t, testDualID, testSecondAnchorID), testDualID))
		assert.Equal(t, requests, r.f.Requests(""))
	})

	t.Run("ShouldKeepTheWholeAnswerOfARequestWithEntityType", func(t *testing.T) {
		r := testNewResolver(t)

		filtered := r.verify(t, testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)+"&entity_type=openid_provider"), testLeafID)

		assert.Empty(t, filtered.Metadata)

		requests := r.f.Requests("")

		whole := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Len(t, whole.Metadata, 2)
		assert.Equal(t, requests, r.f.Requests(""))
	})
}

func TestServeResolveCacheOnly(t *testing.T) {
	t.Run("ShouldSendNoRequestWithoutDiscovery", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.AllowDiscovery = false })

		anchors := make([]string, 11)

		for i := range anchors {
			anchors[i] = testAnchorID
		}

		testCases := []struct {
			name   string
			method string
			query  url.Values
			status int
			code   string
		}{
			{"ShouldAnswerNotFoundForSubject", http.MethodGet, url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForHead", http.MethodHead, url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, ""},
			{"ShouldAnswerNotFoundForSubjectWithEntityType", http.MethodGet, url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID}, "entity_type": {"openid_relying_party"}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForSeveralTrustAnchors", http.MethodGet, url.Values{"sub": {testDualID}, "trust_anchor": {testSecondAnchorID, testOtherID, testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForUnknownSubject", http.MethodGet, url.Values{"sub": {testAbsentID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForSubjectWithoutPath", http.MethodGet, url.Values{"sub": {testOrphanID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForSubjectWithPolicyConflict", http.MethodGet, url.Values{"sub": {testConflictID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForTheEntityItself", http.MethodGet, url.Values{"sub": {testResolverID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForATrustAnchor", http.MethodGet, url.Values{"sub": {testAnchorID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForTheIssuerOfATrustMark", http.MethodGet, url.Values{"sub": {testIssuerID}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForSubjectWithPortPathAndUnusualCharacters", http.MethodGet, url.Values{"sub": {"https://127.0.0.1:8443/a/../b%2F?"}, "trust_anchor": {testAnchorID}}, http.StatusBadRequest, "invalid_request"},
			{"ShouldAnswerNotFoundForSubjectWithPath", http.MethodGet, url.Values{"sub": {"https://rp.example/tenant/a"}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerNotFoundForSubjectWithAddress", http.MethodGet, url.Values{"sub": {"https://169.254.169.254"}, "trust_anchor": {testAnchorID}}, http.StatusNotFound, "not_found"},
			{"ShouldAnswerInvalidTrustAnchor", http.MethodGet, url.Values{"sub": {testLeafID}, "trust_anchor": {testOtherID}}, http.StatusNotFound, "invalid_trust_anchor"},
			{"ShouldAnswerInvalidRequestWithoutSubject", http.MethodGet, url.Values{"trust_anchor": {testAnchorID}}, http.StatusBadRequest, "invalid_request"},
			{"ShouldAnswerInvalidRequestWithoutTrustAnchor", http.MethodGet, url.Values{"sub": {testLeafID}}, http.StatusBadRequest, "invalid_request"},
			{"ShouldAnswerInvalidRequestForTooManyTrustAnchors", http.MethodGet, url.Values{"sub": {testLeafID}, "trust_anchor": anchors}, http.StatusBadRequest, "invalid_request"},
			{"ShouldAnswerInvalidRequestForSubjectWhichIsNotAnEntityIdentifier", http.MethodGet, url.Values{"sub": {"http://rp.example"}, "trust_anchor": {testAnchorID}}, http.StatusBadRequest, "invalid_request"},
			{"ShouldRefusePost", http.MethodPost, url.Values{"sub": {testLeafID}, "trust_anchor": {testAnchorID}}, http.StatusMethodNotAllowed, "invalid_request"},
		}

		r.setMarks(t, r.issue(t, testMarkType))

		before := r.f.Requests("")

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				recorder := testRequest(t, r.e.ServeResolve, tc.method, "/resolve?"+tc.query.Encode())

				if tc.method == http.MethodHead {
					assert.Equal(t, tc.status, recorder.Code)
				} else {
					testAssertError(t, recorder, tc.status, tc.code)
				}

				assert.Equal(t, before, r.f.Requests(""))
			})
		}

		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldAnswerFromTheCacheWhichWasSet", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.AllowDiscovery = false })

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "not_found")

		stored := r.answer(t, testLeafID, testAnchorID)

		r.cache.Set(t.Context(), testLeafID, testAnchorID, stored)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		response := r.verify(t, recorder, testLeafID)

		assert.Equal(t, stored.Response, response)
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		filtered := r.verify(t, testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)+"&entity_type=openid_relying_party"), testLeafID)

		assert.Equal(t, []string{federation.EntityTypeOpenIDRelyingParty}, slices.Collect(maps.Keys(filtered.Metadata)))

		testAssertError(t, r.resolve(t, testLeafID, testSecondAnchorID), http.StatusNotFound, "not_found")
		testAssertError(t, r.resolve(t, testDualID, testAnchorID), http.StatusNotFound, "not_found")

		r.verify(t, r.resolve(t, testLeafID, testSecondAnchorID, testAnchorID), testLeafID)

		assert.Zero(t, r.f.Requests(""))
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldNotServeACacheEntryWhichIsNotCurrent", func(t *testing.T) {
		testCases := []struct {
			name    string
			subject string
			change  func(t *testing.T, r *testResolver, resolution *entity.Resolution)
			served  bool
		}{
			{"ShouldServeEntryWhichIsCurrent", testLeafID, func(*testing.T, *testResolver, *entity.Resolution) {}, true},
			{"ShouldServeEntryInItsLastSecond", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				r.f.SetNow(time.Unix(resolution.Response.ExpiresAt-1, 0))
			}, true},
			{"ShouldNotServeEntryWhichIsExpired", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				r.f.SetNow(time.Unix(resolution.Response.ExpiresAt, 0))
			}, false},
			{"ShouldNotServeEntryLongAfterItExpired", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				r.f.SetNow(time.Unix(resolution.Response.ExpiresAt, 0).Add(24 * time.Hour))
			}, false},
			{"ShouldNotServeEntryWhichIsOlderThanTheMaxAge", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.IssuedAt -= int64(90 * time.Minute / time.Second)
			}, false},
			{"ShouldNotServeEntryWhichIsIssuedInTheFuture", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.IssuedAt += 5
			}, false},
			{"ShouldNotServeEntryAboutAnotherSubject", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.Subject = testDualID
			}, false},
			{"ShouldNotServeEntryOfAnotherResolver", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.Issuer = testOtherID
			}, false},
			{"ShouldNotServeEntryWhichIsExpiredBeforeItsTrustChain", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				resolution.Response.ExpiresAt = r.f.Now().Unix() + 10

				r.f.SetNow(r.f.Now().Add(10 * time.Second))
			}, false},
			{"ShouldServeEntryInTheLastSecondOfItsUse", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				resolution.UsableUntil = r.f.Now().Add(time.Second)
			}, true},
			{"ShouldNotServeEntryPastTheTimeOfItsUse", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				resolution.UsableUntil = r.f.Now()
			}, false},
			{"ShouldNotServeEntryWithoutTimeOfItsUse", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.UsableUntil = time.Time{}
			}, false},
			{"ShouldNotServeEntryWithoutResponse", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response = nil
			}, false},
			{"ShouldNotServeEntryWithoutMetadata", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.Metadata = nil
			}, false},
			{"ShouldNotServeEntryWithoutTrustChain", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.TrustChain = nil
			}, false},
			{"ShouldNotServeEntryWhichExpiresAfterItsTrustChain", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.ExpiresAt++
			}, false},
			{"ShouldNotServeEntryWithTrustChainWhichIsNotOne", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.TrustChain = []string{resolution.Response.TrustChain[0], "a.b.c"}
			}, false},
			{"ShouldNotServeEntryWithTrustChainOfAnotherSubject", testLeafID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				resolution.Response.TrustChain = r.answer(t, testDualID, testAnchorID).Response.TrustChain
			}, false},
			{"ShouldNotServeEntryWithTrustChainWhichStartsAtASuperior", testLeafID, func(_ *testing.T, _ *testResolver, resolution *entity.Resolution) {
				resolution.Response.TrustChain = resolution.Response.TrustChain[1:]
			}, false},
			{"ShouldNotServeEntryWithTrustChainToAnotherTrustAnchor", testDualID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				*resolution = *r.answer(t, testDualID, testSecondAnchorID)
			}, false},
			{"ShouldServeEntryWithATrustMarkOfTheSubject", testLeafID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				mark := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, 24*time.Hour)

				resolution.Response.TrustMarks = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}
			}, true},
			{"ShouldNotServeEntryWithATrustMarkAboutAnotherSubject", testLeafID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				mark := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testDualID, testMarkType, 24*time.Hour)

				resolution.Response.TrustMarks = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}
			}, false},
			{"ShouldNotServeEntryWhichExpiresAfterATrustMarkOfIt", testLeafID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				mark := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, time.Minute)

				resolution.Response.TrustMarks = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: mark}}
			}, false},
			{"ShouldNotServeEntryWithATrustMarkOfAnotherType", testLeafID, func(t *testing.T, r *testResolver, resolution *entity.Resolution) {
				mark := testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testLeafID, testMarkType, 24*time.Hour)

				resolution.Response.TrustMarks = []federation.TrustMarkEntry{{Type: testOtherMarkType, TrustMark: mark}}
			}, false},
			{"ShouldNotServeEntryWithATrustChainWhichIsBrokenInTheMiddle", testLeafID, func(_ *testing.T, r *testResolver, resolution *entity.Resolution) {
				chain := slices.Clone(resolution.Response.TrustChain)

				chain[1] = r.ta.SubordinateStatement(testIssuerID)

				resolution.Response.TrustChain = chain
			}, false},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				cache := &testMapCache{}

				r := testNewResolver(t, func(r *testResolver) {
					r.config.Resolver.AllowDiscovery, r.config.Resolver.MaxAge, r.config.Resolver.Cache = false, 90*time.Minute, cache
				})

				resolution := r.answer(t, tc.subject, testAnchorID)

				tc.change(t, r, resolution)

				cache.Set(t.Context(), tc.subject, testAnchorID, resolution)

				recorder := r.resolve(t, tc.subject, testAnchorID)

				if tc.served {
					r.verify(t, recorder, tc.subject)
				} else {
					testAssertError(t, recorder, http.StatusNotFound, "not_found")
				}

				assert.Zero(t, r.f.Requests(""))
				assert.Empty(t, r.errs.Errors())
			})
		}
	})

	t.Run("ShouldResolveAgainWhenTheCacheEntryIsNotSigned", func(t *testing.T) {
		cache := &testMapCache{}

		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.Cache = cache })

		resolution := r.answer(t, testLeafID, testAnchorID)

		resolution.Response.TrustMarks = []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: testSignMark(t, r.f.Now(), r.tmi.Signer(), testIssuerID, testDualID, testMarkType, 24*time.Hour)}}

		cache.Set(t.Context(), testLeafID, testAnchorID, resolution)

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Empty(t, response.TrustMarks)
		assert.Positive(t, r.f.Requests(testLeafHost))
		assert.Empty(t, r.errs.Errors())

		kept, ok := cache.Get(t.Context(), testLeafID, testAnchorID)

		require.True(t, ok)
		assert.Empty(t, kept.Response.TrustMarks)
	})

	t.Run("ShouldSetTheCacheControlToTheTimeOfUse", func(t *testing.T) {
		cache := &testMapCache{}

		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.AllowDiscovery, r.config.Resolver.Cache = false, cache })

		resolution := r.answer(t, testLeafID, testAnchorID)

		resolution.UsableUntil = r.f.Now().Add(7 * time.Second)

		cache.Set(t.Context(), testLeafID, testAnchorID, resolution)

		recorder := r.resolve(t, testLeafID, testAnchorID)

		r.verify(t, recorder, testLeafID)

		assert.Equal(t, []string{"max-age=7"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldSetTheCacheControlToTheTimeForWhichTheEntryIsServed", func(t *testing.T) {
		cache := &testMapCache{}

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.AllowDiscovery, r.config.Resolver.Cache, r.config.Resolver.MaxAge = false, cache, 10*time.Minute
		})

		resolution := r.answer(t, testLeafID, testAnchorID)

		issued := time.Unix(resolution.Response.IssuedAt, 0)

		resolution.UsableUntil = issued.Add(time.Hour)

		cache.Set(t.Context(), testLeafID, testAnchorID, resolution)

		r.f.SetNow(issued.Add(10*time.Minute - time.Second))

		recorder := r.resolve(t, testLeafID, testAnchorID)

		r.verify(t, recorder, testLeafID)

		assert.Equal(t, []string{"max-age=1"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldNotServeANilCacheEntry", func(t *testing.T) {
		cache := &testMapCache{}

		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.AllowDiscovery, r.config.Resolver.Cache = false, cache })

		cache.Set(t.Context(), testLeafID, testAnchorID, nil)

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusNotFound, "not_found")
	})

	t.Run("ShouldNotChangeTheCacheEntry", func(t *testing.T) {
		cache := &testMapCache{}

		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.AllowDiscovery, r.config.Resolver.Cache = false, cache })

		stored := r.answer(t, testLeafID, testAnchorID)

		cache.Set(t.Context(), testLeafID, testAnchorID, stored)

		stored.Response.Audience = []string{testOtherID, testIssuerID}

		before := testJSON(t, stored)

		r.verify(t, testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(testLeafID, testAnchorID)+"&entity_type=openid_provider"), testLeafID)

		assert.Equal(t, before, testJSON(t, stored))
	})
}

func TestServeResolveDiscoveryLimits(t *testing.T) {
	t.Run("ShouldRefuseMoreDiscoveriesThanTheLimitAtOnce", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxDiscoveries = 2 })

		gate := testNewGate(t, r, testLeafID, testDualID)

		results := make(chan *httptest.ResponseRecorder, 2)

		for _, subject := range []string{testLeafID, testDualID} {
			go func() { results <- r.resolve(t, subject, testAnchorID) }()
		}

		gate.await(t, 2)

		before := r.f.Requests("")

		for range 5 {
			recorder := r.resolve(t, testConflictID, testAnchorID)

			testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")
		}

		assert.Equal(t, before, r.f.Requests(""))
		assert.Empty(t, r.errs.Errors())

		gate.open()

		for range 2 {
			assert.Equal(t, http.StatusOK, (<-results).Code)
		}

		// The discoveries which ended are no longer counted.
		for _, subject := range []string{testResolverID, testAnchorID, testIssuerID} {
			r.verify(t, r.resolve(t, subject, testAnchorID), subject)
		}

		testAssertError(t, r.resolve(t, testConflictID, testAnchorID), http.StatusBadRequest, "invalid_metadata")
		testAssertError(t, r.resolve(t, testAbsentID, testAnchorID), http.StatusNotFound, "not_found")
		r.verify(t, r.resolve(t, testLeafID, testSecondAnchorID, testAnchorID), testLeafID)
	})

	t.Run("ShouldAnswerFromTheCacheAtTheLimit", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxDiscoveries = 1 })

		r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID)

		gate := testNewGate(t, r, testLeafID)

		result := make(chan *httptest.ResponseRecorder, 1)

		go func() { result <- r.resolve(t, testLeafID, testAnchorID) }()

		gate.await(t, 1)

		r.verify(t, r.resolve(t, testDualID, testAnchorID), testDualID)

		gate.open()

		assert.Equal(t, http.StatusOK, (<-result).Code)
	})

	t.Run("ShouldShareOneDiscoveryBetweenRequestsForOneSubjectAndTrustAnchor", func(t *testing.T) {
		cache := &testResolveCache{inner: &testMapCache{}, blind: true}

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.MaxDiscoveries, r.config.Resolver.Cache = 1, cache
		})

		gate := testNewGate(t, r, testLeafID)

		const callers = 16

		results := make(chan *httptest.ResponseRecorder, callers)

		go func() { results <- r.resolve(t, testLeafID, testAnchorID) }()

		gate.await(t, 1)

		for range callers - 1 {
			go func() { results <- r.resolve(t, testLeafID, testAnchorID) }()
		}

		require.Eventually(t, func() bool { return cache.gets.Load() == callers }, 10*time.Second, time.Millisecond)

		time.Sleep(50 * time.Millisecond)

		gate.open()

		bodies := map[string]struct{}{}

		for range callers {
			recorder := <-results

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			bodies[recorder.Body.String()] = struct{}{}
		}

		assert.Len(t, bodies, 1)
		assert.Equal(t, 1, r.f.Requests(testLeafHost))
		assert.Equal(t, int64(1), cache.sets.Load())
	})

	t.Run("ShouldNotEndTheDiscoveryWhenACallerGoesAway", func(t *testing.T) {
		r := testNewResolver(t)

		gate := testNewGate(t, r, testLeafID)

		ctx, cancel := context.WithCancel(t.Context())

		gone, stayed := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)

		go func() {
			recorder := httptest.NewRecorder()

			r.e.ServeResolve(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, testResolveTarget(testLeafID, testAnchorID), nil))

			gone <- recorder
		}()

		gate.await(t, 1)

		go func() { stayed <- r.resolve(t, testLeafID, testAnchorID) }()

		time.Sleep(50 * time.Millisecond)

		cancel()

		recorder := <-gone

		testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")
		assert.Empty(t, r.errs.Errors())

		gate.open()

		r.verify(t, <-stayed, testLeafID)

		assert.Equal(t, 1, r.f.Requests(testLeafHost))

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Equal(t, 1, r.f.Requests(testLeafHost))
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldKeepTheAnswerOfADiscoveryWhoseOnlyCallerWentAway", func(t *testing.T) {
		r := testNewResolver(t)

		gate := testNewGate(t, r, testLeafID)

		ctx, cancel := context.WithCancel(t.Context())

		gone := make(chan struct{})

		go func() {
			defer close(gone)

			r.e.ServeResolve(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, testResolveTarget(testLeafID, testAnchorID), nil))
		}()

		gate.await(t, 1)

		cancel()

		<-gone

		gate.open()

		require.Eventually(t, func() bool {
			_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

			return ok
		}, 10*time.Second, time.Millisecond)

		assert.Equal(t, 1, r.f.Requests(testLeafHost))
	})

	t.Run("ShouldEndADiscoveryAfterTheMaxDuration", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.MaxDuration, r.config.Resolver.MaxDiscoveries = 200*time.Millisecond, 1
		})

		testNewGate(t, r, testLeafID)

		started := time.Now()

		recorder := r.resolve(t, testLeafID, testAnchorID)

		testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.GreaterOrEqual(t, time.Since(started), 200*time.Millisecond)
		assert.Less(t, time.Since(started), 5*time.Second)

		_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

		assert.False(t, ok)

		// The failure is remembered, and is no server error.
		before := r.f.Requests("")

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.Equal(t, before, r.f.Requests(""))
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldLeaveOutTheTrustMarkOfAnIssuerWhichIsSlow", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxDuration = 2 * time.Second })

		r.setMarks(t, r.issue(t, testMarkType))

		served := http.NewServeMux()

		served.HandleFunc(federation.WellKnownPath, r.issuer.ServeEntityConfiguration)
		served.HandleFunc("/status", r.issuer.ServeTrustMarkStatus)

		release := make(chan struct{})

		defer close(release)

		r.f.Handle(testIssuerHost, http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
			select {
			case <-release:
			case <-request.Context().Done():
			}
		}))

		started := time.Now()

		recorder := r.resolve(t, testLeafID, testAnchorID)

		response := r.verify(t, recorder, testLeafID)

		assert.Less(t, time.Since(started), 2*time.Second)
		assert.Empty(t, response.TrustMarks)
		assert.Equal(t, r.f.Now().Add(time.Hour).Unix(), response.ExpiresAt)
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))
		assert.Empty(t, r.errs.Errors())

		// An answer which lacks a Trust Mark for a temporary reason is used for one minute.
		r.f.Handle(testIssuerHost, served)

		issued, requests := r.f.Now(), r.f.Requests("")

		r.f.SetNow(issued.Add(time.Minute - 10*time.Second))

		recorder = r.resolve(t, testLeafID, testAnchorID)

		assert.Empty(t, r.verify(t, recorder, testLeafID).TrustMarks)
		assert.Equal(t, requests, r.f.Requests(""))
		assert.Equal(t, []string{"max-age=10"}, recorder.Header().Values("Cache-Control"))

		r.f.SetNow(issued.Add(time.Minute))

		assert.Len(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks, 1)
	})

	t.Run("ShouldGiveEachTrustMarkATimeOfItsOwn", func(t *testing.T) {
		status := &testSlowStatus{}

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.MaxDuration, r.config.Resolver.TrustMarks.Status = 2*time.Second, status
		})

		slow, prompt := r.issue(t, testMarkType), r.issue(t, testOtherMarkType)

		status.slow = slow

		r.setMarks(t, slow, prompt)

		started := time.Now()

		response := r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)

		assert.Less(t, time.Since(started), 2*time.Second)
		assert.Equal(t, []federation.TrustMarkEntry{{Type: testOtherMarkType, TrustMark: prompt}}, response.TrustMarks)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldAnswerAfterTheMaxDurationWhenTheDiscoveryDoesNotReturn", func(t *testing.T) {
		status := &testActiveStatus{block: make(chan struct{})}

		r := testNewResolver(t, func(r *testResolver) {
			r.config.Resolver.MaxDuration, r.config.Resolver.MaxDiscoveries, r.config.Resolver.TrustMarks.Status = 200*time.Millisecond, 1, status
		})

		r.setMarks(t, r.issue(t, testMarkType))

		started := time.Now()

		testAssertError(t, r.resolve(t, testLeafID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.GreaterOrEqual(t, time.Since(started), 200*time.Millisecond)
		assert.Less(t, time.Since(started), 5*time.Second)

		// The discovery which has not returned is counted until it returns.
		before := r.f.Requests("")

		testAssertError(t, r.resolve(t, testDualID, testAnchorID), http.StatusServiceUnavailable, "temporarily_unavailable")

		assert.Equal(t, before, r.f.Requests(""))

		close(status.block)

		require.Eventually(t, func() bool {
			return r.resolve(t, testDualID, testAnchorID).Code == http.StatusOK
		}, 10*time.Second, 10*time.Millisecond)

		_, ok := r.cache.Get(t.Context(), testLeafID, testAnchorID)

		assert.False(t, ok)
		assert.Empty(t, r.errs.Errors())
	})

	t.Run("ShouldServeConcurrentRequests", func(t *testing.T) {
		r := testNewResolver(t, func(r *testResolver) { r.config.Resolver.MaxDiscoveries = 4 })

		r.setMarks(t, r.issue(t, testMarkType))

		subjects := []string{testLeafID, testDualID, testResolverID, testAnchorID, testIssuerID, testConflictID, testAbsentID, testOrphanID}

		var wg sync.WaitGroup

		for i := range 64 {
			wg.Go(func() {
				subject := subjects[i%len(subjects)]

				recorder := httptest.NewRecorder()

				r.e.ServeResolve(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, testResolveTarget(subject, testSecondAnchorID, testAnchorID), nil))

				switch recorder.Code {
				case http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusServiceUnavailable:
				default:
					t.Errorf("the request for %s was answered %d: %s", subject, recorder.Code, recorder.Body.String())
				}
			})
		}

		wg.Wait()

		for _, err := range r.errs.Errors() {
			assert.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		}

		r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID)
	})
}

func TestNewResolver(t *testing.T) {
	f := federationtest.New(t)

	base := testNewResolver(t)

	other, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{base.ta2.TrustAnchor()},
	})
	require.NoError(t, err)

	testCases := []struct {
		name   string
		change func(c *entity.Config)
		err    string
	}{
		{"ShouldAcceptResolver", func(*entity.Config) {}, ""},
		{"ShouldAcceptResolverWithoutTrustMarks", func(c *entity.Config) { c.Resolver.TrustMarks = nil }, ""},
		{"ShouldAcceptResolverWithoutDiscovery", func(c *entity.Config) { c.Resolver.AllowDiscovery = false }, ""},
		{"ShouldAcceptLimits", func(c *entity.Config) {
			c.Resolver.MaxAge, c.Resolver.MaxDiscoveries, c.Resolver.MaxDuration = time.Minute, 1, time.Second
		}, ""},
		{"ShouldAcceptNeitherResolverNorEndpoint", func(c *entity.Config) {
			c.Resolver, c.Endpoints.Resolve, c.Metadata = nil, "", testFederationEntity("organization_name", "Resolver")
		}, ""},
		{"ShouldRefuseEndpointWithoutResolver", func(c *entity.Config) { c.Resolver = nil }, "Endpoints.Resolve is configured without a Resolver"},
		{"ShouldRefuseResolverWithoutEndpoint", func(c *entity.Config) { c.Endpoints.Resolve = "" }, "a Resolver is configured without Endpoints.Resolve"},
		{"ShouldRefuseNilChains", func(c *entity.Config) { c.Resolver.Chains = nil }, "Chains"},
		{"ShouldRefuseChainsWhichWereNotMade", func(c *entity.Config) { c.Resolver.Chains = &federation.ChainResolver{} }, "Chains"},
		{"ShouldRefuseNilCache", func(c *entity.Config) { c.Resolver.Cache = nil }, "Cache"},
		{"ShouldRefuseTrustMarksWithoutChains", func(c *entity.Config) {
			c.Resolver.TrustMarks = &federation.TrustMarkValidator{Status: c.Resolver.TrustMarks.Status}
		}, "TrustMarks"},
		{"ShouldRefuseTrustMarksWithoutStatus", func(c *entity.Config) {
			c.Resolver.TrustMarks = &federation.TrustMarkValidator{Chains: c.Resolver.Chains}
		}, "Status"},
		{"ShouldRefuseTrustMarksWithoutATrustAnchorOfTheChains", func(c *entity.Config) {
			c.Resolver.TrustMarks = &federation.TrustMarkValidator{Chains: other, Status: c.Resolver.TrustMarks.Status}
		}, "Trust Anchor"},
		{"ShouldRefuseNegativeMaxAge", func(c *entity.Config) { c.Resolver.MaxAge = -time.Second }, "MaxAge"},
		{"ShouldRefuseNegativeMaxDiscoveries", func(c *entity.Config) { c.Resolver.MaxDiscoveries = -1 }, "MaxDiscoveries"},
		{"ShouldRefuseNegativeMaxDuration", func(c *entity.Config) { c.Resolver.MaxDuration = -time.Second }, "MaxDuration"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := base.config

			resolver := *base.config.Resolver

			config.Resolver = &resolver

			tc.change(&config)

			e, err := entity.New(config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, e)

				return
			}

			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, e)
		})
	}

	t.Run("ShouldPublishTheResolveEndpoint", func(t *testing.T) {
		claims := testSegment(t, testConfiguration(t, base.config), 1)

		assert.Equal(t, map[string]any{federation.EntityTypeFederationEntity: map[string]any{"federation_resolve_endpoint": testResolverID + "/resolve"}}, claims["metadata"])
	})

	t.Run("ShouldCopyTheResolver", func(t *testing.T) {
		r := testNewResolver(t)

		validator := r.config.Resolver.TrustMarks

		r.config.Resolver.AllowDiscovery, r.config.Resolver.Cache, r.config.Resolver.TrustMarks = false, nil, nil

		r.setMarks(t, r.issue(t, testMarkType))

		assert.Len(t, r.verify(t, r.resolve(t, testLeafID, testAnchorID), testLeafID).TrustMarks, 1)
		assert.False(t, validator.AlwaysCheckStatus)
	})
}

func TestMemoryResolveCache(t *testing.T) {
	now := time.Now()

	response := func(subject string, until time.Time) *entity.Resolution {
		return &entity.Resolution{
			Response: &federation.ResolveResponse{
				Issuer:     testResolverID,
				Subject:    subject,
				IssuedAt:   now.Unix(),
				ExpiresAt:  now.Add(24 * time.Hour).Unix(),
				Metadata:   federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"contacts": []any{"a"}, "nested": map[string]any{"a": []any{"b"}}}},
				TrustChain: []string{"a", "b"},
				TrustMarks: []federation.TrustMarkEntry{{Type: testMarkType, TrustMark: "m"}},
			},
			UsableUntil: until,
		}
	}

	t.Run("ShouldReturnWhatWasSetBySubjectAndTrustAnchor", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		_, ok := cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)

		first, second := response(testLeafID, now.Add(time.Hour)), response(testLeafID, now.Add(2*time.Hour))

		cache.Set(t.Context(), testLeafID, testAnchorID, first)
		cache.Set(t.Context(), testLeafID, testSecondAnchorID, second)

		got, ok := cache.Get(t.Context(), testLeafID, testAnchorID)

		require.True(t, ok)
		assert.Equal(t, first, got)

		got, ok = cache.Get(t.Context(), testLeafID, testSecondAnchorID)

		require.True(t, ok)
		assert.Equal(t, second, got)

		_, ok = cache.Get(t.Context(), testAnchorID, testLeafID)
		assert.False(t, ok)

		cache.Set(t.Context(), testLeafID, testAnchorID, second)

		got, ok = cache.Get(t.Context(), testLeafID, testAnchorID)

		require.True(t, ok)
		assert.Equal(t, second, got)
	})

	t.Run("ShouldKeepAndForgetByTheClockWhichItIsGiven", func(t *testing.T) {
		var offset atomic.Int64

		start := time.Unix(1000000000, 0)

		cache := entity.NewMemoryResolveCache(testClockFunc(func() time.Time { return start.Add(time.Duration(offset.Load())) }))

		require.IsType(t, &entity.MemoryResolveCache{}, cache)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, start.Add(time.Hour)))

		_, ok := cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.True(t, ok)

		offset.Store(int64(time.Hour))

		_, ok = cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, start.Add(time.Hour)))

		offset.Store(0)

		_, ok = cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)
	})

	t.Run("ShouldShareNoMemory", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		given, expected := response(testLeafID, now.Add(time.Hour)), response(testLeafID, now.Add(time.Hour))

		cache.Set(t.Context(), testLeafID, testAnchorID, given)

		change := func(resolution *entity.Resolution) {
			r := resolution.Response

			resolution.UsableUntil = now

			r.Subject, r.TrustChain[0], r.TrustMarks[0].Type = testOtherID, "changed", "changed"
			r.Metadata[federation.EntityTypeOpenIDRelyingParty]["contacts"].([]any)[0] = "changed"
			r.Metadata[federation.EntityTypeOpenIDRelyingParty]["nested"].(map[string]any)["a"].([]any)[0] = "changed"
			r.Metadata[federation.EntityTypeOpenIDProvider] = map[string]any{}
			r.Audience = append(r.Audience, testOtherID)
		}

		change(given)

		got, ok := cache.Get(t.Context(), testLeafID, testAnchorID)

		require.True(t, ok)
		assert.Equal(t, expected, got)

		change(got)

		got, ok = cache.Get(t.Context(), testLeafID, testAnchorID)

		require.True(t, ok)
		assert.Equal(t, expected, got)
	})

	t.Run("ShouldNotKeepWhatIsExpiredOrNil", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, now.Add(time.Hour)))
		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, now.Add(-time.Second)))

		_, ok := cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, now.Add(time.Hour)))
		cache.Set(t.Context(), testLeafID, testAnchorID, nil)

		_, ok = cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, now.Add(time.Hour)))
		cache.Set(t.Context(), testLeafID, testAnchorID, &entity.Resolution{UsableUntil: now.Add(time.Hour)})

		_, ok = cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.False(t, ok)
	})

	t.Run("ShouldNotReturnWhatExpiredSinceItWasSet", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, time.Now().Add(1100*time.Millisecond)))

		_, ok := cache.Get(t.Context(), testLeafID, testAnchorID)
		require.True(t, ok)

		require.Eventually(t, func() bool {
			_, ok = cache.Get(t.Context(), testLeafID, testAnchorID)

			return !ok
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("ShouldKeepNoMoreThanTheLimit", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		subject := func(i int) string { return fmt.Sprintf("https://rp%d.example", i) }

		small := func(i int) *entity.Resolution {
			return &entity.Resolution{Response: &federation.ResolveResponse{Issuer: testResolverID, Subject: subject(i)}, UsableUntil: now.Add(time.Hour)}
		}

		for i := range entity.MemoryResolveCacheLimit {
			cache.Set(t.Context(), subject(i), testAnchorID, small(i))
		}

		// The entry which was returned least recently is removed first.
		_, ok := cache.Get(t.Context(), subject(0), testAnchorID)
		require.True(t, ok)

		for i := entity.MemoryResolveCacheLimit; i < entity.MemoryResolveCacheLimit+10; i++ {
			cache.Set(t.Context(), subject(i), testAnchorID, small(i))
		}

		kept := 0

		for i := range entity.MemoryResolveCacheLimit + 10 {
			if _, ok = cache.Get(t.Context(), subject(i), testAnchorID); ok {
				kept++
			}
		}

		assert.Equal(t, entity.MemoryResolveCacheLimit, kept)

		_, ok = cache.Get(t.Context(), subject(0), testAnchorID)
		assert.True(t, ok)

		_, ok = cache.Get(t.Context(), subject(1), testAnchorID)
		assert.False(t, ok)
	})

	t.Run("ShouldRemoveWhatIsExpiredBeforeWhatIsCurrent", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		subject := func(i int) string { return fmt.Sprintf("https://rp%d.example", i) }

		cache.Set(t.Context(), testLeafID, testAnchorID, response(testLeafID, now.Add(time.Hour)))

		for i := range entity.MemoryResolveCacheLimit - 1 {
			cache.Set(t.Context(), subject(i), testAnchorID, &entity.Resolution{Response: &federation.ResolveResponse{Subject: subject(i)}, UsableUntil: time.Now().Add(1100 * time.Millisecond)})
		}

		time.Sleep(1200 * time.Millisecond)

		cache.Set(t.Context(), testOtherID, testAnchorID, response(testOtherID, time.Now().Add(time.Hour)))

		_, ok := cache.Get(t.Context(), testLeafID, testAnchorID)
		assert.True(t, ok)
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		cache := entity.NewMemoryResolveCache(nil)

		var wg sync.WaitGroup

		for i := range 16 {
			wg.Go(func() {
				for j := range 200 {
					subject := fmt.Sprintf("https://rp%d.example", (i+j)%8)

					cache.Set(context.Background(), subject, testAnchorID, response(subject, now.Add(time.Hour)))

					if got, ok := cache.Get(context.Background(), subject, testAnchorID); ok {
						got.Response.Metadata[federation.EntityTypeOpenIDRelyingParty]["contacts"] = j
					}
				}
			})
		}

		wg.Wait()
	})
}

type testResolver struct {
	f            *federationtest.Federation
	ta           *federationtest.Entity
	ta2          *federationtest.Entity
	intermediate *federationtest.Entity
	leaf         *federationtest.Entity
	tmi          *federationtest.Entity
	storage      *entity.MemoryTrustMarkStorage
	issuerConfig entity.Config
	issuer       *entity.Entity
	cache        entity.ResolveCache
	errs         *testErrors
	config       entity.Config
	e            *entity.Entity
}

func (r *testResolver) resolve(t *testing.T, subject string, anchors ...string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	return testRequest(t, r.e.ServeResolve, http.MethodGet, testResolveTarget(subject, anchors...))
}

func (r *testResolver) verify(t *testing.T, recorder *httptest.ResponseRecorder, subject string) (response *federation.ResolveResponse) {
	t.Helper()

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	assert.Equal(t, []string{"application/resolve-response+jwt"}, recorder.Header().Values("Content-Type"))

	keys, err := r.f.Entity(testResolverID).Signer().PublicKeys(t.Context())
	require.NoError(t, err)

	response, err = federation.VerifyResolveResponse(recorder.Body.String(), testResolverID, subject, "", keys, r.f.Options())
	require.NoError(t, err)

	return response
}

func (r *testResolver) issue(t *testing.T, markType string) (compact string) {
	t.Helper()

	compact, err := r.issuer.IssueTrustMark(t.Context(), markType, testLeafID)
	require.NoError(t, err)

	return compact
}

func testIssueMarks(t *testing.T, r *testResolver, count int) (marks []string) {
	t.Helper()

	now := r.f.Now()

	for i := range count {
		r.f.SetNow(now.Add(-time.Duration(count-i) * time.Second))

		marks = append(marks, r.issue(t, testOtherMarkType))
	}

	r.f.SetNow(now)

	return marks
}

func testOwnedMarks(t *testing.T, r *testResolver, count int) (marks []string) {
	t.Helper()

	owner := r.f.AddEntity(testOwnerID)

	r.ta.SetClaim("trust_mark_owners", map[string]any{testOwnedMarkType: map[string]any{"sub": testOwnerID, "jwks": owner.TrustAnchor().Keys}})

	delegation, err := federation.SignTrustMarkDelegation(t.Context(), owner.Signer(), testOwnerID, testIssuerID, testOwnedMarkType, time.Hour, r.f.Options())
	require.NoError(t, err)

	for i := range count {
		issued := r.f.Now().Add(-time.Duration(count-i) * time.Second)

		mark := &federation.TrustMark{Issuer: testIssuerID, Subject: testLeafID, Type: testOwnedMarkType, IssuedAt: issued.Unix(), ExpiresAt: issued.Add(time.Hour).Unix(), Delegation: delegation}

		compact, err := federation.SignTrustMark(t.Context(), r.tmi.Signer(), mark, "", r.f.Options())
		require.NoError(t, err)

		marks = append(marks, compact)
	}

	return marks
}

func (r *testResolver) setMarks(t *testing.T, marks ...string) {
	t.Helper()

	entries := make([]map[string]string, len(marks))

	for i, compact := range marks {
		mark, err := federation.ParseTrustMark(compact, r.f.Options())
		require.NoError(t, err)

		entries[i] = map[string]string{"trust_mark_type": mark.Type, "trust_mark": compact}
	}

	r.leaf.SetClaim("trust_marks", entries)
}

func (r *testResolver) answer(t *testing.T, subject, anchor string) (resolution *entity.Resolution) {
	t.Helper()

	raw := r.f.Entity(subject).Chain(anchor)

	chain, err := federation.ValidateTrustChain(raw, []federation.TrustAnchor{r.f.Entity(anchor).TrustAnchor()}, r.f.Options())
	require.NoError(t, err)

	return &entity.Resolution{
		Response: &federation.ResolveResponse{
			Issuer:     testResolverID,
			Subject:    subject,
			IssuedAt:   r.f.Now().Unix(),
			ExpiresAt:  chain.ExpiresAt.Unix(),
			Metadata:   chain.Metadata,
			TrustChain: raw,
		},
		UsableUntil: chain.ExpiresAt,
	}
}

func testNewResolver(t *testing.T, mutate ...func(r *testResolver)) (r *testResolver) {
	t.Helper()

	f := federationtest.New(t)

	r = &testResolver{
		f:            f,
		ta:           f.AddEntity(testAnchorID),
		ta2:          f.AddEntity(testSecondAnchorID),
		intermediate: f.AddEntity(testIntermediateID, testAnchorID),
		leaf:         f.AddEntity(testLeafID, testIntermediateID),
		tmi:          f.AddEntity(testIssuerID, testAnchorID),
		storage:      entity.NewMemoryTrustMarkStorage(),
		cache:        entity.NewMemoryResolveCache(testClockFunc(f.Now)),
		errs:         &testErrors{},
	}

	relyingParty := federation.Metadata{
		federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP", "redirect_uris": []any{"https://rp.example/callback"}},
		federation.EntityTypeFederationEntity:   {"organization_name": "Leaf"},
	}

	r.leaf.SetMetadata(relyingParty)
	r.intermediate.SetPolicyFor(testLeafID, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"contacts": {"add": json.RawMessage(`["ops@int.example"]`)}}})

	f.AddEntity(testDualID, testSecondAnchorID, testAnchorID).SetMetadata(relyingParty)
	f.AddEntity(testConflictID, testIntermediateID).SetMetadata(relyingParty)
	f.AddEntity(testOrphanID).SetMetadata(relyingParty)

	r.intermediate.SetPolicyFor(testConflictID, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"client_name": {"one_of": json.RawMessage(`["Other"]`)}}})

	r.ta.SetClaim("trust_mark_issuers", map[string][]string{testMarkType: {testIssuerID, testLeafID}, testOtherMarkType: {testIssuerID}, testShortMarkType: {testIssuerID}})

	for _, markType := range []string{testMarkType, testOtherMarkType, testShortMarkType} {
		r.storage.Grant(markType, testLeafID)
	}

	r.issuerConfig = entity.Config{
		EntityID:       testIssuerID,
		Signer:         r.tmi.Signer(),
		Lifespan:       time.Hour,
		AuthorityHints: testHints(testAnchorID),
		Endpoints:      entity.Endpoints{TrustMarkStatus: testIssuerID + "/status"},
		TrustMarkIssuer: &entity.TrustMarkIssuerConfig{
			Storage: r.storage,
			Types: map[string]entity.TrustMarkType{
				testMarkType:      {Lifespan: time.Hour},
				testOtherMarkType: {},
				testShortMarkType: {Lifespan: 30 * time.Second},
			},
		},
		Options: f.Options(),
	}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{r.ta.TrustAnchor(), r.ta2.TrustAnchor()},
		Options:      f.Options(),
	})
	require.NoError(t, err)

	r.config = entity.Config{
		EntityID:       testResolverID,
		Signer:         f.AddEntity(testResolverID, testAnchorID).Signer(),
		Lifespan:       time.Hour,
		AuthorityHints: testHints(testAnchorID),
		Endpoints:      entity.Endpoints{Resolve: testResolverID + "/resolve"},
		Resolver: &entity.ResolverConfig{
			Chains: chains,
			TrustMarks: &federation.TrustMarkValidator{
				Chains:  chains,
				Status:  &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: f.HTTPClient()}},
				Options: f.Options(),
			},
			Cache:          r.cache,
			AllowDiscovery: true,
		},
		OnError: r.errs.OnError,
		Options: f.Options(),
	}

	for _, change := range mutate {
		change(r)
	}

	r.issuer, err = entity.New(r.issuerConfig)
	require.NoError(t, err)

	mux := http.NewServeMux()

	mux.HandleFunc(federation.WellKnownPath, r.issuer.ServeEntityConfiguration)
	mux.HandleFunc("/status", r.issuer.ServeTrustMarkStatus)

	f.Handle(testIssuerHost, mux)

	r.e, err = entity.New(r.config)
	require.NoError(t, err)

	return r
}

type testGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func testNewGate(t *testing.T, r *testResolver, subjects ...string) (gate *testGate) {
	t.Helper()

	gate = &testGate{entered: make(chan struct{}, 1024), release: make(chan struct{})}

	t.Cleanup(gate.open)

	for _, subject := range subjects {
		served := r.f.Entity(subject)

		r.f.Handle(strings.TrimPrefix(subject, "https://"), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			gate.entered <- struct{}{}

			<-gate.release

			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

			_, _ = rw.Write([]byte(served.Configuration()))
		}))
	}

	return gate
}

func (g *testGate) await(t *testing.T, requests int) {
	t.Helper()

	for range requests {
		select {
		case <-g.entered:
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the request did not reach the subject")
		}
	}
}

func (g *testGate) open() {
	g.once.Do(func() { close(g.release) })
}

type testActiveStatus struct {
	calls atomic.Int64
	block chan struct{}
}

func (s *testActiveStatus) TrustMarkStatus(context.Context, *federation.TrustChain, string, *federation.Options) (status string, err error) {
	s.calls.Add(1)

	if s.block != nil {
		<-s.block
	}

	return federation.StatusActive, nil
}

type testAdvancingStatus struct {
	f  *federationtest.Federation
	by time.Duration
}

func (s *testAdvancingStatus) TrustMarkStatus(context.Context, *federation.TrustChain, string, *federation.Options) (status string, err error) {
	s.f.SetNow(s.f.Now().Add(s.by))

	return federation.StatusActive, nil
}

type testSlowStatus struct {
	slow string
}

func (s *testSlowStatus) TrustMarkStatus(ctx context.Context, _ *federation.TrustChain, mark string, _ *federation.Options) (status string, err error) {
	if mark == s.slow {
		<-ctx.Done()

		return "", ctx.Err()
	}

	return federation.StatusActive, nil
}

type testMapCache struct {
	mu      sync.Mutex
	entries map[[2]string]*entity.Resolution
}

func (c *testMapCache) Get(_ context.Context, subject, anchor string) (resolution *entity.Resolution, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	resolution, ok = c.entries[[2]string{subject, anchor}]

	return resolution, ok
}

func (c *testMapCache) Set(_ context.Context, subject, anchor string, resolution *entity.Resolution) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		c.entries = map[[2]string]*entity.Resolution{}
	}

	c.entries[[2]string{subject, anchor}] = resolution
}

type testResolveCache struct {
	inner entity.ResolveCache
	blind bool
	set   func()
	gets  atomic.Int64
	sets  atomic.Int64
}

func (c *testResolveCache) Get(ctx context.Context, subject, anchor string) (resolution *entity.Resolution, ok bool) {
	c.gets.Add(1)

	if c.blind {
		return nil, false
	}

	return c.inner.Get(ctx, subject, anchor)
}

func (c *testResolveCache) Set(ctx context.Context, subject, anchor string, resolution *entity.Resolution) {
	c.sets.Add(1)

	if c.set != nil {
		c.set()
	}

	c.inner.Set(ctx, subject, anchor, resolution)
}

func testResolverConfig(t *testing.T, f *federationtest.Federation) (config *entity.ResolverConfig) {
	t.Helper()

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testPublicKey(t)}}}},
	})
	require.NoError(t, err)

	return &entity.ResolverConfig{Chains: chains, Cache: entity.NewMemoryResolveCache(nil)}
}

func testAnchorStatement(t *testing.T, r *testResolver) (statement *federation.EntityStatement) {
	t.Helper()

	statement, err := federation.ParseEntityStatement(r.ta.Configuration(), federation.KindEntityStatement, r.f.Options())
	require.NoError(t, err)

	return statement
}

func testResolveTarget(subject string, anchors ...string) (target string) {
	return "/resolve?" + url.Values{"sub": {subject}, "trust_anchor": anchors}.Encode()
}

func testSignMark(t *testing.T, issued time.Time, signer federation.Signer, issuer, subject, markType string, lifespan time.Duration) (compact string) {
	t.Helper()

	mark := &federation.TrustMark{Issuer: issuer, Subject: subject, Type: markType, IssuedAt: issued.Unix(), ExpiresAt: issued.Add(lifespan).Unix()}

	compact, err := federation.SignTrustMark(t.Context(), signer, mark, "", &federation.Options{Clock: testClockFunc(func() time.Time { return issued })})
	require.NoError(t, err)

	return compact
}

func testJSON(t *testing.T, value any) (encoded string) {
	t.Helper()

	data, err := json.Marshal(value)
	require.NoError(t, err)

	return string(data)
}
