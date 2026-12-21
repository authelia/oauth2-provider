// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestNotificationFlow(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, clock := newNotificationHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			issued := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			id := testNotificationID(t, issued)

			accepted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})
			repeat := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})
			deleted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_deleted", "event_description": "Removed by the user."})

			require.Len(t, handler.calls, 2)
			require.Len(t, h.memory.CredentialNotifications, 1)

			var stored *CredentialNotificationRecord

			for _, record := range h.memory.CredentialNotifications {
				stored = record
			}

			first := handler.calls[0]

			assert.Equal(t, http.StatusOK, issued.Code, issued.Body.String())
			assert.Len(t, credentialResponseCredentials(t, issued), 1)
			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Empty(t, accepted.Body.Bytes())
			assert.Equal(t, consts.CacheControlNoStore, accepted.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
			assert.Equal(t, consts.CacheControlNoStore, repeat.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())
			assert.Equal(t, "credential_accepted", first.Event)
			assert.Equal(t, "", first.Description)
			assert.Equal(t, "plain", first.Record.ConfigurationID)
			assert.Equal(t, "peter", first.Record.Subject)
			assert.Equal(t, 0, first.Record.Count)
			assert.NotEmpty(t, first.Record.RequestID)
			assert.Equal(t, first.Record.RequestID, first.Requester.GetID())
			assert.Equal(t, "credential_deleted", handler.calls[1].Event)
			assert.Equal(t, "Removed by the user.", handler.calls[1].Description)
			assert.Equal(t, 1, handler.calls[1].Record.Count)
			assert.NotEqual(t, id, stored.Signature)
			assert.Equal(t, 2, stored.Count)
			assert.Equal(t, "credential_deleted", stored.LastEvent)
			assert.Equal(t, "Removed by the user.", stored.LastDescription)
			assert.True(t, clock.now.Add(7*24*time.Hour).Equal(stored.ExpiresAt))
		})
	}
}

func TestNotificationForeignGrant(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, sc.new, false)

			owner := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()
			foreign := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testNotificationID(t, h.send(h.dpopRequest(owner, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			refused := testNotificationSend(h, foreign, map[string]any{"notification_id": id, "event": "credential_accepted"})
			accepted := testNotificationSend(h, owner, map[string]any{"notification_id": id, "event": "credential_accepted"})

			assert.Equal(t, http.StatusBadRequest, refused.Code, refused.Body.String())
			assert.Equal(t, "invalid_notification_id", credentialError(t, refused))
			assert.Equal(t, consts.CacheControlNoStore, refused.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Len(t, handler.calls, 1)
		})
	}
}

func TestNotificationExpired(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, clock := newNotificationHarness(t, sc.new, false)

			h.config.CredentialIssuer.NotificationLifespan = time.Minute

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testNotificationID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			clock.now = clock.now.Add(time.Minute - time.Nanosecond)

			accepted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})

			clock.now = clock.now.Add(time.Nanosecond)

			expired := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_deleted"})

			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Equal(t, http.StatusBadRequest, expired.Code, expired.Body.String())
			assert.Equal(t, "invalid_notification_id", credentialError(t, expired))
			assert.Len(t, handler.calls, 1)
		})
	}
}

func TestNotificationDeferred(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, sc.new, false)

			datasets, ok := h.config.CredentialIssuer.Datasets.(*testDeferredCredentialDatasets)
			require.True(t, ok)

			datasets.pending[0] = ErrCredentialIssuancePending

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			pending := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

			datasets.deferred = nil

			ready := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

			id := testNotificationID(t, ready)

			accepted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})

			require.Len(t, handler.calls, 1)

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.NotContains(t, credentialResponseBody(t, deferred), "notification_id")
			assert.Equal(t, http.StatusAccepted, pending.Code, pending.Body.String())
			assert.NotContains(t, credentialResponseBody(t, pending), "notification_id")
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, credentialResponseCredentials(t, ready), 1)
			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Equal(t, "plain", handler.calls[0].Record.ConfigurationID)
			assert.Equal(t, "peter", handler.calls[0].Record.Subject)
			assert.Equal(t, datasets.transactions[0].RequestID, handler.calls[0].Record.RequestID)
		})
	}
}

func TestNotificationHookError(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testNotificationID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			body := map[string]any{"notification_id": id, "event": "credential_failure", "event_description": "Out of storage."}

			handler.err = ErrInvalidNotificationRequest.WithHint("The event is not accepted.")

			passed := testNotificationSend(h, token, body)

			handler.err = errTestNotificationHook

			failed := testNotificationSend(h, token, body)

			var count int

			for _, record := range h.memory.CredentialNotifications {
				count = record.Count
			}

			handler.err = nil

			retried := testNotificationSend(h, token, body)

			assert.Equal(t, http.StatusBadRequest, passed.Code, passed.Body.String())
			assert.Equal(t, "invalid_notification_request", credentialError(t, passed))
			assert.Equal(t, http.StatusInternalServerError, failed.Code, failed.Body.String())
			assert.Equal(t, "server_error", credentialError(t, failed))
			assert.Equal(t, consts.CacheControlNoStore, failed.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, 0, count)
			assert.Equal(t, http.StatusNoContent, retried.Code, retried.Body.String())
			assert.Len(t, handler.calls, 3)
		})
	}
}

func TestNotificationNotConfigured(t *testing.T) {
	testCases := []struct {
		name      string
		configure func(h *credentialHarness)
	}{
		{
			name: "ShouldOmitWithoutTheEndpoint",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.NotificationEndpoint = ""
			},
		},
		{
			name: "ShouldOmitWithoutTheHandler",
			configure: func(h *credentialHarness) {
				h.config.CredentialIssuer.Notifications = nil
			},
		},
		{
			name: "ShouldOmitWithoutTheStorage",
			configure: func(h *credentialHarness) {
				h.provider.Store = &testNotificationUnsupportedStore{Storage: h.provider.Store}
			},
		},
	}

	for _, tc := range testCases {
		for _, sc := range grantManagementAPIStores {
			t.Run(tc.name+sc.name, func(t *testing.T) {
				h, handler, _ := newNotificationHarness(t, sc.new, false)

				tc.configure(h)

				token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

				issued := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

				unavailable := testNotificationSend(h, token, map[string]any{"notification_id": "abc", "event": "credential_accepted"})

				assert.Equal(t, http.StatusOK, issued.Code, issued.Body.String())
				assert.NotContains(t, credentialResponseBody(t, issued), "notification_id")
				assert.Equal(t, http.StatusNotFound, unavailable.Code, unavailable.Body.String())
				assert.Equal(t, "invalid_request", credentialError(t, unavailable))
				assert.Empty(t, h.memory.CredentialNotifications)
				assert.Empty(t, handler.calls)
			})
		}
	}
}

func TestNotificationCreateFailure(t *testing.T) {
	store := &testNotificationFailingCreateStore{MemoryStore: storage.NewMemoryStore(), fail: true}

	h, handler, _ := newNotificationHarness(t, func() (any, *storage.MemoryStore) { return store, store.MemoryStore }, false)

	token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

	failed := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

	assert.Equal(t, http.StatusInternalServerError, failed.Code, failed.Body.String())
	assert.Equal(t, "server_error", credentialError(t, failed))
	assert.NotContains(t, credentialResponseBody(t, failed), "credentials")
	assert.Empty(t, store.CredentialNotifications)
	assert.Empty(t, handler.calls)
}

func TestNotificationDeferredCreateFailure(t *testing.T) {
	store := &testNotificationFailingCreateStore{MemoryStore: storage.NewMemoryStore(), fail: true}

	h, handler, _ := newNotificationHarness(t, func() (any, *storage.MemoryStore) { return store, store.MemoryStore }, false)

	datasets, ok := h.config.CredentialIssuer.Datasets.(*testDeferredCredentialDatasets)
	require.True(t, ok)

	datasets.pending[0] = ErrCredentialIssuancePending

	token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

	id := testDeferredTransactionID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

	datasets.deferred = nil

	failed := testDeferredPoll(h, token, id)
	kept := len(store.DeferredCredentials)

	store.fail = false

	ready := testDeferredPoll(h, token, id)

	assert.Equal(t, http.StatusInternalServerError, failed.Code, failed.Body.String())
	assert.Equal(t, "server_error", credentialError(t, failed))
	assert.Equal(t, 1, kept)
	assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
	assert.Len(t, credentialResponseCredentials(t, ready), 1)
	assert.NotEmpty(t, testNotificationID(t, ready))
	assert.Empty(t, store.DeferredCredentials)
	assert.Len(t, store.CredentialNotifications, 1)
	assert.Empty(t, handler.calls)
}

func TestNotificationJWTAccessToken(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, sc.new, true)

			token := h.issueDetails().GetAccessToken()

			issued := h.send(h.dpopRequest(token, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			id := testNotificationID(t, issued)

			_, introspected, err := h.provider.IntrospectToken(context.WithValue(h.ctx, SkipStatelessIntrospectionContextKey, true), token, AccessToken, h.session())
			require.NoError(t, err)

			handlers := h.config.TokenIntrospectionHandlers

			h.config.TokenIntrospectionHandlers = testDeferredStatelessHandlers(handlers)

			stateless := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})

			h.config.TokenIntrospectionHandlers = handlers

			accepted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})

			require.NoError(t, h.memory.RevokeAccessToken(h.ctx, introspected.GetID()))

			revoked := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_deleted"})

			require.Len(t, handler.calls, 1)

			assert.True(t, jwt.IsSignedJWT(token))
			assert.Equal(t, http.StatusOK, issued.Code, issued.Body.String())
			assert.Len(t, h.config.TokenIntrospectionHandlers, len(handlers))
			assert.Equal(t, http.StatusUnauthorized, stateless.Code, stateless.Body.String())
			assert.Equal(t, "invalid_token", credentialError(t, stateless))
			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Equal(t, introspected.GetID(), handler.calls[0].Record.RequestID)
			assert.Equal(t, http.StatusUnauthorized, revoked.Code)
			assert.Equal(t, "invalid_token", credentialError(t, revoked))
		})
	}
}

var errTestNotificationHook = errors.New("the notification queue is unavailable")

var errTestNotificationCreate = errors.New("the notification store is unavailable")

func TestNotificationWithoutIssuanceProviders(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, handler, _ := newNotificationHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			id := testNotificationID(t, h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), "")))

			h.config.CredentialIssuer.Keys = nil
			h.config.CredentialIssuer.Datasets = nil

			accepted := testNotificationSend(h, token, map[string]any{"notification_id": id, "event": "credential_accepted"})

			assert.Equal(t, http.StatusNoContent, accepted.Code, accepted.Body.String())
			assert.Len(t, handler.calls, 1)
		})
	}
}

type testNotificationFailingCreateStore struct {
	*storage.MemoryStore

	fail bool
}

func (s *testNotificationFailingCreateStore) CreateCredentialNotificationSession(ctx context.Context, record *CredentialNotificationRecord) error {
	if s.fail {
		return errTestNotificationCreate
	}

	return s.MemoryStore.CreateCredentialNotificationSession(ctx, record)
}

type testNotificationUnsupportedStore struct {
	Storage
}

type testCredentialNotificationHandler struct {
	calls []*CredentialNotification
	err   error
}

func (h *testCredentialNotificationHandler) HandleCredentialNotification(_ context.Context, notification *CredentialNotification) error {
	h.calls = append(h.calls, notification)

	return h.err
}

func newNotificationHarness(t *testing.T, stores func() (any, *storage.MemoryStore), profile bool) (*credentialHarness, *testCredentialNotificationHandler, *testCredentialOfferClock) {
	t.Helper()

	h, datasets, clock := newDeferredHarness(t, stores, profile)

	delete(datasets.pending, 0)

	handler := &testCredentialNotificationHandler{}

	h.config.CredentialIssuer.NotificationEndpoint = testNotificationEndpoint
	h.config.CredentialIssuer.Notifications = handler

	return h, handler, clock
}

func testNotificationSendRequest(h *credentialHarness, r *http.Request) *httptest.ResponseRecorder {
	h.t.Helper()

	rw := httptest.NewRecorder()

	notification, err := h.provider.NewCredentialNotificationRequest(h.ctx, r, h.session())
	if err != nil {
		h.provider.WriteCredentialNotificationError(h.ctx, rw, r, err)

		return rw
	}

	h.provider.WriteCredentialNotificationResponse(h.ctx, rw, r, notification)

	return rw
}

func testNotificationSend(h *credentialHarness, token string, body map[string]any) *httptest.ResponseRecorder {
	h.t.Helper()

	return testNotificationSendRequest(h, h.dpopRequestAt(testNotificationEndpoint, token, h.body(body), ""))
}

func testNotificationID(t *testing.T, rw *httptest.ResponseRecorder) string {
	t.Helper()

	id, ok := credentialResponseBody(t, rw)["notification_id"].(string)
	require.True(t, ok, rw.Body.String())

	return id
}
