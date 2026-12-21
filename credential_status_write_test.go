// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestWriteStatusListResponse(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h := newStatusHarness(t, sc.new, nil)

			reference := statusTestReference(t, h.issue(1)[0])

			rw := h.serve(reference.URI, statuslist.MediaType)
			require.Equal(t, http.StatusOK, rw.Code, rw.Body.String())

			token := h.verify(rw.Body.String(), reference.URI)

			status, err := token.List.Get(reference.Index)
			require.NoError(t, err)

			assert.Equal(t, statuslist.MediaType, rw.Header().Get(consts.HeaderContentType))
			assert.Empty(t, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, reference.URI, token.URI)
			assert.Equal(t, statusTestNow, token.IssuedAt)
			assert.Equal(t, statusTestNow.Add(24*time.Hour), token.ExpiresAt)
			assert.Equal(t, time.Hour, token.TTL)
			assert.Equal(t, statusTestAggregation, token.AggregationURI)
			assert.Equal(t, 1, token.List.Bits())
			assert.Equal(t, uint64(131072), token.List.Len())
			assert.Equal(t, statuslist.StatusValid, status)
		})
	}
}

func TestWriteStatusListResponse_Errors(t *testing.T) {
	testCases := []struct {
		name     string
		method   string
		target   func(uri string) string
		setup    func(h *statusHarness)
		expected int
		allow    string
	}{
		{
			name:     "ShouldAnswerNotFoundForAnUnknownList",
			target:   func(string) string { return statusTestEndpoint + "/unknown" },
			expected: http.StatusNotFound,
		},
		{
			name:     "ShouldAnswerNotFoundWithoutAListIdentifier",
			target:   func(string) string { return statusTestEndpoint + "/" },
			expected: http.StatusNotFound,
		},
		{
			name:     "ShouldAnswerNotImplementedForHistoricalResolution",
			target:   func(uri string) string { return uri + "?time=1766188800" },
			expected: http.StatusNotImplemented,
		},
		{
			name:     "ShouldAnswerMethodNotAllowedForPost",
			method:   http.MethodPost,
			target:   func(uri string) string { return uri },
			expected: http.StatusMethodNotAllowed,
			allow:    http.MethodGet,
		},
		{
			name:     "ShouldAnswerNotFoundWithoutStatus",
			target:   func(uri string) string { return uri },
			setup:    func(h *statusHarness) { h.config.CredentialIssuer.Status = nil },
			expected: http.StatusNotFound,
		},
		{
			name:     "ShouldAnswerServerErrorForAStoreWithoutStatusStorage",
			target:   func(uri string) string { return uri },
			setup:    func(h *statusHarness) { h.provider.Store = &statusTestHiddenStore{Storage: h.provider.Store} },
			expected: http.StatusInternalServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newStatusHarness(t, grantManagementAPIStores[0].new, nil)

			reference := statusTestReference(t, h.issue(1)[0])

			if tc.setup != nil {
				tc.setup(h)
			}

			r := httptest.NewRequest(cmp.Or(tc.method, http.MethodGet), tc.target(reference.URI), nil)
			rw := httptest.NewRecorder()

			h.provider.WriteStatusListResponse(h.ctx, rw, r)

			assert.Equal(t, tc.expected, rw.Code)
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
			assert.Equal(t, tc.allow, rw.Header().Get(consts.HeaderAllow))
			assert.NotContains(t, rw.Body.String(), reference.URI)
		})
	}
}

func TestWriteStatusListResponse_Accept(t *testing.T) {
	testCases := []struct {
		name     string
		accept   string
		expected int
	}{
		{name: "ShouldServeWithoutAccept", expected: http.StatusOK},
		{name: "ShouldServeAnyMediaType", accept: "*/*", expected: http.StatusOK},
		{name: "ShouldServeAnyApplicationMediaType", accept: "application/*;q=0.5", expected: http.StatusOK},
		{name: "ShouldServeTheMediaTypeWithJSON", accept: "application/statuslist+jwt, application/json;q=0.1", expected: http.StatusOK},
		{name: "ShouldServeTheMediaTypeInAnyCase", accept: "Application/StatusList+JWT", expected: http.StatusOK},
		{name: "ShouldServeOnlyMalformedElementsAsAbsent", accept: "text, ;q=1", expected: http.StatusOK},
		{name: "ShouldRefuseJSON", accept: "application/json", expected: http.StatusNotAcceptable},
		{name: "ShouldRefuseCWT", accept: "application/statuslist+cwt", expected: http.StatusNotAcceptable},
		{name: "ShouldRefuseZeroWeight", accept: "application/statuslist+jwt;q=0", expected: http.StatusNotAcceptable},
		{name: "ShouldRefuseAnExcludedMediaTypeUnderAWildcard", accept: "*/*, application/statuslist+jwt;q=0", expected: http.StatusNotAcceptable},
	}

	h := newStatusHarness(t, grantManagementAPIStores[0].new, nil)

	reference := statusTestReference(t, h.issue(1)[0])

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rw := h.serve(reference.URI, tc.accept)

			assert.Equal(t, tc.expected, rw.Code)

			if tc.expected == http.StatusOK {
				assert.Equal(t, statuslist.MediaType, rw.Header().Get(consts.HeaderContentType))
			} else {
				assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			}
		})
	}
}

func TestWriteStatusListResponse_Cache(t *testing.T) {
	t.Run("ShouldReuseTheTokenUntilTheVersionChanges", func(t *testing.T) {
		h := newStatusHarness(t, grantManagementAPIStores[0].new, func(status *CredentialStatusConfig) {
			status.Cache = NewCredentialStatusTokenCache()
		})

		reference := statusTestReference(t, h.issue(1)[0])

		first := h.serve(reference.URI, "").Body.String()
		second := h.serve(reference.URI, "").Body.String()
		calls := h.keys.calls.Load()

		require.NoError(t, h.provider.SetCredentialStatus(h.ctx, "cred-1", statuslist.StatusInvalid))

		third := h.serve(reference.URI, "").Body.String()

		status, err := h.verify(third, reference.URI).List.Get(reference.Index)
		require.NoError(t, err)

		assert.Equal(t, first, second)
		assert.Equal(t, int64(1), calls)
		assert.NotEqual(t, first, third)
		assert.Equal(t, int64(2), h.keys.calls.Load())
		assert.Equal(t, statuslist.StatusInvalid, status)
	})

	t.Run("ShouldSignAgainAfterTheTTL", func(t *testing.T) {
		h := newStatusHarness(t, grantManagementAPIStores[0].new, func(status *CredentialStatusConfig) {
			status.Cache = NewCredentialStatusTokenCache()
		})

		reference := statusTestReference(t, h.issue(1)[0])

		first := h.serve(reference.URI, "").Body.String()

		h.clock.Advance(time.Hour - time.Second)

		second := h.serve(reference.URI, "").Body.String()

		h.clock.Advance(time.Second)

		third := h.serve(reference.URI, "").Body.String()

		assert.Equal(t, first, second)
		assert.NotEqual(t, first, third)
		assert.Equal(t, int64(2), h.keys.calls.Load())
		assert.Equal(t, statusTestNow.Add(time.Hour), h.verify(third, reference.URI).IssuedAt)
	})

	t.Run("ShouldSignAgainAfterTheCachedTokenExpires", func(t *testing.T) {
		h := newStatusHarness(t, grantManagementAPIStores[0].new, func(status *CredentialStatusConfig) {
			status.Cache = NewCredentialStatusTokenCache()
			status.TokenLifespan, status.TokenTTL = time.Hour, 30*time.Minute
		})

		reference := statusTestReference(t, h.issue(1)[0])

		first := h.serve(reference.URI, "").Body.String()

		h.config.CredentialIssuer.Status.TokenLifespan, h.config.CredentialIssuer.Status.TokenTTL = 3*time.Hour, 2*time.Hour

		h.clock.Advance(time.Hour)

		second := h.serve(reference.URI, "").Body.String()

		assert.NotEqual(t, first, second)
		assert.Equal(t, int64(2), h.keys.calls.Load())
		assert.Equal(t, statusTestNow.Add(time.Hour), h.verify(second, reference.URI).IssuedAt)
	})

	t.Run("ShouldSignAgainAtTheSignedExpiryWithAFractionalLifespan", func(t *testing.T) {
		h := newStatusHarness(t, grantManagementAPIStores[0].new, func(status *CredentialStatusConfig) {
			status.Cache = NewCredentialStatusTokenCache()
			status.TokenLifespan, status.TokenTTL = time.Hour+500*time.Millisecond, 30*time.Minute
		})

		reference := statusTestReference(t, h.issue(1)[0])

		first := h.serve(reference.URI, "").Body.String()
		expires := h.verify(first, reference.URI).ExpiresAt

		h.config.CredentialIssuer.Status.TokenLifespan, h.config.CredentialIssuer.Status.TokenTTL = 3*time.Hour, 2*time.Hour

		h.clock.Advance(time.Hour)

		second := h.serve(reference.URI, "").Body.String()

		assert.Equal(t, statusTestNow.Add(time.Hour), expires)
		assert.NotEqual(t, first, second)
		assert.Equal(t, int64(2), h.keys.calls.Load())
	})

	t.Run("ShouldSignEveryRequestWithoutACache", func(t *testing.T) {
		h := newStatusHarness(t, grantManagementAPIStores[0].new, nil)

		reference := statusTestReference(t, h.issue(1)[0])

		first := h.serve(reference.URI, "").Body.String()
		second := h.serve(reference.URI, "").Body.String()

		assert.NotEqual(t, first, second)
		assert.Equal(t, int64(2), h.keys.calls.Load())
	})
}

func TestWriteStatusListAggregationResponse(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			t.Run("ShouldListEveryStatusList", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, func(status *CredentialStatusConfig) {
					status.Size = 16
				})

				for range 9 {
					h.issue(1)
				}

				ids, err := h.store.GetCredentialStatusLists(h.ctx)
				require.NoError(t, err)
				require.Len(t, ids, 2)

				rw := httptest.NewRecorder()

				h.provider.WriteStatusListAggregationResponse(h.ctx, rw, httptest.NewRequest(http.MethodGet, statusTestAggregation, nil))

				var body struct {
					StatusLists []string `json:"status_lists"`
				}

				require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

				assert.Equal(t, http.StatusOK, rw.Code)
				assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
				assert.Equal(t, []string{statusTestEndpoint + "/" + ids[0], statusTestEndpoint + "/" + ids[1]}, body.StatusLists)
				assert.True(t, slices.IsSorted(body.StatusLists))
			})

			t.Run("ShouldListNoStatusList", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				rw := httptest.NewRecorder()

				h.provider.WriteStatusListAggregationResponse(h.ctx, rw, httptest.NewRequest(http.MethodGet, statusTestAggregation, nil))

				assert.Equal(t, http.StatusOK, rw.Code)
				assert.JSONEq(t, `{"status_lists":[]}`, rw.Body.String())
			})

			t.Run("ShouldAnswerNotFoundWithoutAggregation", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, func(status *CredentialStatusConfig) {
					status.AggregationEndpoint = ""
				})

				rw := httptest.NewRecorder()

				h.provider.WriteStatusListAggregationResponse(h.ctx, rw, httptest.NewRequest(http.MethodGet, statusTestAggregation, nil))

				assert.Equal(t, http.StatusNotFound, rw.Code)
				assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			})

			t.Run("ShouldAnswerMethodNotAllowedForPost", func(t *testing.T) {
				h := newStatusHarness(t, sc.new, nil)

				rw := httptest.NewRecorder()

				h.provider.WriteStatusListAggregationResponse(h.ctx, rw, httptest.NewRequest(http.MethodPost, statusTestAggregation, nil))

				assert.Equal(t, http.StatusMethodNotAllowed, rw.Code)
				assert.Equal(t, http.MethodGet, rw.Header().Get(consts.HeaderAllow))
				assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			})
		})
	}
}
