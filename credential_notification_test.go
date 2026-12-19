// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestCredentialNotificationEndpoint(t *testing.T) {
	testCases := []struct {
		name    string
		request func(h *credentialHarness, token, id string) *http.Request
		code    string
		status  int
		allow   bool
	}{
		{
			name: "ShouldAcceptAnEvent",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_accepted"}), "")
			},
			status: http.StatusNoContent,
		},
		{
			name: "ShouldAcceptADescription",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_failure", "event_description": "Could not store the Credential. Out of storage! ~[]{}"}), "")
			},
			status: http.StatusNoContent,
		},
		{
			name: "ShouldIgnoreUnknownParameters",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_deleted", "unknown": true}), "")
			},
			status: http.StatusNoContent,
		},
		{
			name: "ShouldRejectGET",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testNotificationEndpoint, token, "", "")
				r.Method = http.MethodGet

				return r
			},
			code:   "invalid_request",
			status: http.StatusMethodNotAllowed,
			allow:  true,
		},
		{
			name: "ShouldRejectAFormContentType",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_accepted"}), "")
				r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

				return r
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnOversizedBody",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":"`+id+`","event":"credential_accepted","padding":"`+strings.Repeat("a", 1<<20)+`"}`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectMalformedJSON",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectARepeatedMember",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":"`+id+`","event":"credential_accepted","event":"credential_deleted"}`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingNotificationID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"event": "credential_accepted"}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringNotificationID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":5,"event":"credential_accepted"}`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingEvent",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnUnknownEvent",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_revoked"}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnEventOfAnotherCase",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "Credential_Accepted"}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringEvent",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":"`+id+`","event":["credential_accepted"]}`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectADescriptionWithAQuote",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_failure", "event_description": `say "no"`}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectADescriptionWithABackslash",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_failure", "event_description": `C:\wallet`}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectADescriptionWithNonASCII",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_failure", "event_description": "Échec"}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectADescriptionWithAControlCharacter",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_failure", "event_description": "line\nbreak"}), "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectANonStringDescription",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, `{"notification_id":"`+id+`","event":"credential_failure","event_description":null}`, "")
			},
			code:   "invalid_notification_request",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMissingAccessToken",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_accepted"}), "")
				r.Header.Del(consts.HeaderAuthorization)

				return r
			},
			code:   "invalid_token",
			status: http.StatusUnauthorized,
		},
		{
			name: "ShouldRejectAProofForAnotherEndpoint",
			request: func(h *credentialHarness, token, id string) *http.Request {
				r := h.dpopRequestAt(testCredentialEndpoint, token, h.body(map[string]any{"notification_id": id, "event": "credential_accepted"}), "")
				r.URL, _ = url.Parse(testNotificationEndpoint)

				return r
			},
			code:   "invalid_dpop_proof",
			status: http.StatusUnauthorized,
		},
		{
			name: "ShouldRejectAnEmptyNotificationID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": "", "event": "credential_accepted"}), "")
			},
			code:   "invalid_notification_id",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAMalformedNotificationID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": "3few98js", "event": "credential_accepted"}), "")
			},
			code:   "invalid_notification_id",
			status: http.StatusBadRequest,
		},
		{
			name: "ShouldRejectAnUnknownNotificationID",
			request: func(h *credentialHarness, token, id string) *http.Request {
				value, _, err := h.config.CredentialIssuer.Strategy.NewCredentialOfferHandle(h.ctx)
				require.NoError(h.t, err)

				return h.dpopRequestAt(testNotificationEndpoint, token, h.body(map[string]any{"notification_id": value, "event": "credential_accepted"}), "")
			},
			code:   "invalid_notification_id",
			status: http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, grantManagementAPIStores[0].new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testNotificationID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			rw := testNotificationSendRequest(h, tc.request(h, token, id))

			assert.Equal(t, tc.status, rw.Code, rw.Body.String())
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))

			if tc.allow {
				assert.Equal(t, http.MethodPost, rw.Header().Get(consts.HeaderAllow))
			}

			if tc.code == "" {
				assert.Empty(t, rw.Body.Bytes())
				assert.Len(t, handler.calls, 1)
			} else {
				assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
				assert.Equal(t, tc.code, credentialError(t, rw))
				assert.Empty(t, handler.calls)
			}
		})
	}
}

func TestCredentialNotificationEvents(t *testing.T) {
	assert.Equal(t, "credential_accepted", CredentialNotificationEventAccepted)
	assert.Equal(t, "credential_failure", CredentialNotificationEventFailure)
	assert.Equal(t, "credential_deleted", CredentialNotificationEventDeleted)
	assert.Equal(t, "invalid_notification_id", ErrInvalidNotificationID.ErrorField)
	assert.Equal(t, "invalid_notification_request", ErrInvalidNotificationRequest.ErrorField)
	assert.Equal(t, http.StatusBadRequest, ErrInvalidNotificationID.CodeField)
	assert.Equal(t, http.StatusBadRequest, ErrInvalidNotificationRequest.CodeField)
}
