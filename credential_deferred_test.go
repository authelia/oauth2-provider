// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestDeferredCredentialEndpoint(t *testing.T) {
	testCases := []struct {
		name      string
		configure func(h *credentialHarness)
		request   func(h *credentialHarness, token, id string) *http.Request
		code      string
		status    int
		allow     bool
	}{
		{
			name: "ShouldDeferAgain",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id}), "")
			},
			status: http.StatusAccepted,
		},
		{
			name: "ShouldIgnoreUnknownParameters",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id, "unknown": true}), "")
			},
			status: http.StatusAccepted,
		},
		{
			name: "ShouldRejectGET",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testDeferredEndpoint, token, "", "")
				r.Method = http.MethodGet

				return r
			},
			code:   "invalid_request",
			status: http.StatusMethodNotAllowed,
			allow:  true,
		},
		{
			name: "ShouldRejectWhenNotConfigured",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.DeferredCredentialEndpoint = ""
			},
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id}), "")
			},
			code:   "invalid_request",
			status: http.StatusNotFound,
		},
		{
			name: "ShouldRejectAFormContentType",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id}), "")
				r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

				return r
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnOversizedBody",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{"transaction_id":"`+id+`","padding":"`+strings.Repeat("a", 1<<20)+`"}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingAccessToken",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id}), "")
				r.Header.Del(consts.HeaderAuthorization)

				return r
			},
			code:   "invalid_token",
			status: http.StatusUnauthorized,
		},
		{
			name: "ShouldRejectAProofForAnotherEndpoint",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testCredentialEndpoint, token, h.body(map[string]any{"transaction_id": id}), "")
				r.URL, _ = url.Parse(testDeferredEndpoint)

				return r
			},
			code:   "invalid_dpop_proof",
			status: http.StatusUnauthorized,
		},
		{
			name: "ShouldRejectMalformedJSON",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{"transaction_id":`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectARepeatedMember",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{"transaction_id":"`+id+`","transaction_id":"`+id+`"}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingTransactionID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringTransactionID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{"transaction_id":5}`, "")
			},
			code:   "invalid_credential_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnEmptyTransactionID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, `{"transaction_id":""}`, "")
			},
			code:   "invalid_transaction_id",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMalformedTransactionID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": "8xLOxBtZp8"}), "")
			},
			code:   "invalid_transaction_id",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnUnknownTransactionID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				value, _, err := h.config.CredentialIssuer.Strategy.NewCredentialOfferHandle(h.ctx)
				require.NoError(h.t, err)

				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": value}), "")
			},
			code:   "invalid_transaction_id",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectResponseEncryption",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id, "credential_response_encryption": map[string]any{}}), "")
			},
			code:   "invalid_encryption_parameters",
			status: http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, grantManagementAPIStores[0].new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testDeferredTransactionID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			if tc.configure != nil {
				tc.configure(h)
			}

			r := tc.request(h, token, id)

			rw := testDeferredSend(h, r)

			assert.Equal(t, tc.status, rw.Code, rw.Body.String())
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))

			if tc.allow {
				assert.Equal(t, http.MethodPost, rw.Header().Get(consts.HeaderAllow))
			}

			if tc.code == "" {
				assert.Equal(t, id, testDeferredTransactionID(t, rw))
				assert.Len(t, datasets.deferredCalls, 1)
			} else {
				assert.Equal(t, tc.code, credentialError(t, rw))
				assert.Empty(t, datasets.deferredCalls)
			}
		})
	}
}

func TestDeferredScopeNarrowedByRefresh(t *testing.T) {
	h, datasets, _ := newDeferredHarness(t, grantManagementAPIStores[0].new, false)

	issued := h.issue(url.Values{consts.FormParameterScope: []string{"plain pid " + consts.ScopeOffline}}, "plain", "pid", consts.ScopeOffline)

	id := testDeferredTransactionID(t, h.send(h.dpopRequest(issued.GetAccessToken(), h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

	allowed := testDeferredPoll(h, issued.GetAccessToken(), id)

	refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
	require.True(t, ok)

	narrowed, err := h.token(url.Values{
		consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: []string{refreshToken},
		consts.FormParameterScope:        []string{"pid " + consts.ScopeOffline},
	}, h.tokenProof(), nil)
	require.NoError(t, ErrorToDebugRFC6749Error(err))

	refused := testDeferredPoll(h, narrowed.GetAccessToken(), id)

	assert.Equal(t, http.StatusAccepted, allowed.Code, allowed.Body.String())
	assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	assert.Equal(t, "insufficient_scope", credentialError(t, refused))
	assert.Len(t, datasets.deferredCalls, 1)
}

func TestCredentialResponseMarshalJSON(t *testing.T) {
	testCases := []struct {
		name     string
		response *CredentialResponse
		expected string
		err      string
	}{
		{
			name:     "ShouldMarshalCredentials",
			response: &CredentialResponse{Credentials: []CredentialResponseItem{{Credential: "a"}}},
			expected: `{"credentials":[{"credential":"a"}]}`,
		},
		{
			name:     "ShouldMarshalADeferral",
			response: &CredentialResponse{TransactionID: "tx", Interval: 5},
			expected: `{"transaction_id":"tx","interval":5}`,
		},
		{
			name:     "ShouldMarshalANotification",
			response: &CredentialResponse{Credentials: []CredentialResponseItem{{Credential: "a"}}, NotificationID: "n"},
			expected: `{"credentials":[{"credential":"a"}],"notification_id":"n"}`,
		},
		{
			name:     "ShouldRefuseBoth",
			response: &CredentialResponse{Credentials: []CredentialResponseItem{{Credential: "a"}}, TransactionID: "tx", Interval: 5},
			err:      "exactly one of 'credentials' and 'transaction_id'",
		},
		{
			name:     "ShouldRefuseNeither",
			response: &CredentialResponse{},
			err:      "exactly one of 'credentials' and 'transaction_id'",
		},
		{
			name:     "ShouldRefuseADeferralWithoutAnInterval",
			response: &CredentialResponse{TransactionID: "tx"},
			err:      "'interval' must be positive",
		},
		{
			name:     "ShouldRefuseAnIntervalWithCredentials",
			response: &CredentialResponse{Credentials: []CredentialResponseItem{{Credential: "a"}}, Interval: 5},
			err:      "'interval' must not be used",
		},
		{
			name:     "ShouldRefuseANotificationWithADeferral",
			response: &CredentialResponse{TransactionID: "tx", Interval: 5, NotificationID: "n"},
			err:      "'notification_id' must not be used",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.response)

			if tc.err == "" {
				assert.NoError(t, err)
				assert.JSONEq(t, tc.expected, string(data))
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestCredentialIssuancePending(t *testing.T) {
	value := CredentialIssuancePending{Interval: time.Minute}
	pointer := &CredentialIssuancePending{}

	assert.ErrorIs(t, value, ErrCredentialIssuancePending)
	assert.ErrorIs(t, pointer, ErrCredentialIssuancePending)
	assert.NotErrorIs(t, value, ErrCredentialRequestDenied)
	assert.Equal(t, "credential issuance is pending", value.Error())
}
