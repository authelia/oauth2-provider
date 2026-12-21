// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestDeferredFlow(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, clock := newDeferredHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			holder := newCredentialHolderKey(t)

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": []string{h.keyProof(holder, h.nonce(), testCredentialIssuer)}},
			}), ""))

			body := credentialResponseBody(t, deferred)
			id := testDeferredTransactionID(t, deferred)

			pending := testDeferredPoll(h, token, id)
			pendingBody := credentialResponseBody(t, pending)

			datasets.deferred = nil

			ready := testDeferredPoll(h, token, id)

			credentials := credentialResponseCredentials(t, ready)
			require.Len(t, credentials, 1)

			verified := h.verify(credentials[0], holder)

			replay := testDeferredPoll(h, token, id)

			require.Len(t, datasets.transactions, 2)

			transaction := datasets.transactions[0]

			assert.Equal(t, http.StatusAccepted, deferred.Code)
			assert.Equal(t, consts.CacheControlNoStore, deferred.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, float64(5), body["interval"])
			assert.NotContains(t, body, "credentials")
			assert.NotContains(t, body, "notification_id")
			assert.Equal(t, []int{0}, testDeferredIndexes(h.datasets.calls))
			assert.Equal(t, http.StatusAccepted, pending.Code)
			assert.Equal(t, consts.CacheControlNoStore, pending.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, id, pendingBody["transaction_id"])
			assert.Equal(t, float64(5), pendingBody["interval"])
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Equal(t, consts.CacheControlNoStore, ready.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, "Arthur", verified.Payload["given_name"])
			assert.Equal(t, credentialPublicJWK(t, &holder.PublicKey), credentialPublicJWK(t, verified.HolderKey.Key))
			assert.NotContains(t, credentialResponseBody(t, ready), "transaction_id")
			assert.Equal(t, http.StatusBadRequest, replay.Code)
			assert.Equal(t, "invalid_transaction_id", credentialError(t, replay))
			assert.Equal(t, consts.CacheControlNoStore, replay.Header().Get(consts.HeaderCacheControl))
			assert.NotEmpty(t, transaction.RequestID)
			assert.NotEqual(t, id, transaction.Signature)
			assert.Equal(t, "pid", transaction.ConfigurationID)
			assert.Equal(t, "peter", transaction.Subject)
			assert.Equal(t, 5*time.Second, transaction.Interval)
			assert.True(t, clock.now.Add(24*time.Hour).Equal(transaction.ExpiresAt))
		})
	}
}

func TestDeferredInterval(t *testing.T) {
	h, datasets, _ := newDeferredHarness(t, grantManagementAPIStores[0].new, false)

	datasets.pending[0] = &CredentialIssuancePending{Interval: 1500 * time.Millisecond}
	datasets.deferred = CredentialIssuancePending{Interval: time.Hour}

	token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

	deferred := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

	pending := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

	h.config.CredentialIssuer.DeferredInterval = 10 * time.Second
	datasets.deferred = ErrCredentialIssuancePending

	stored := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

	for _, transaction := range h.memory.DeferredCredentials {
		transaction.Interval = 0
	}

	configured := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

	assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
	assert.Equal(t, float64(2), credentialResponseBody(t, deferred)["interval"])
	assert.Equal(t, float64(3600), credentialResponseBody(t, pending)["interval"])
	assert.Equal(t, float64(2), credentialResponseBody(t, stored)["interval"])
	assert.Equal(t, float64(10), credentialResponseBody(t, configured)["interval"])
	assert.Nil(t, datasets.transactions[0].HolderKeys)
}

func TestDeferredBatch(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			delete(datasets.pending, 0)
			datasets.pending[1] = ErrCredentialIssuancePending

			token := h.issue(url.Values{consts.FormParameterScope: []string{"pid"}}, "pid").GetAccessToken()

			holders := []*ecdsa.PrivateKey{newCredentialHolderKey(t), newCredentialHolderKey(t), newCredentialHolderKey(t)}

			proofs := make([]string, len(holders))

			for i, holder := range holders {
				proofs[i] = h.keyProof(holder, h.nonce(), testCredentialIssuer)
			}

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{
				CredentialMemberConfigurationID: "pid",
				"proofs":                        map[string]any{"jwt": proofs},
			}), ""))

			datasets.deferred = nil

			ready := testDeferredPoll(h, token, testDeferredTransactionID(t, deferred))

			credentials := credentialResponseCredentials(t, ready)
			require.Len(t, credentials, 3)

			for i, credential := range credentials {
				verified := h.verify(credential, holders[i])

				assert.Equal(t, credentialPublicJWK(t, &holders[i].PublicKey), credentialPublicJWK(t, verified.HolderKey.Key))
			}

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, []int{0, 1}, testDeferredIndexes(h.datasets.calls))
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Equal(t, []int{0, 1, 2}, testDeferredIndexes(datasets.deferredCalls))
			assert.Len(t, datasets.transactions[0].HolderKeys, 3)
		})
	}
}

func TestDeferredAfterRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			issued := h.issueDetails()

			deferred := h.send(h.dpopRequest(issued.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.True(t, ok)

			refreshed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			datasets.deferred = nil

			ready := testDeferredPoll(h, refreshed.GetAccessToken(), testDeferredTransactionID(t, deferred))

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, credentialResponseCredentials(t, ready), 1)
			assert.Equal(t, "pid", datasets.transactions[0].CredentialIdentifier)
		})
	}
}

func TestDeferredDerivedDetailAfterDownscopedRefresh(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			issued := h.issue(url.Values{
				consts.FormParameterScope:                []string{"pid mdl " + consts.ScopeOffline},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}, "pid", "mdl", consts.ScopeOffline)

			deferred := h.send(h.dpopRequest(issued.GetAccessToken(), h.body(map[string]any{
				"credential_identifier": "mdl",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			refreshToken, ok := issued.GetExtra(consts.AccessResponseRefreshToken).(string)
			require.True(t, ok)

			narrowed, err := h.token(url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
				consts.FormParameterScope:        []string{"pid " + consts.ScopeOffline},
			}, h.tokenProof(), nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			datasets.deferred = nil

			refused := testDeferredPoll(h, narrowed.GetAccessToken(), testDeferredTransactionID(t, deferred))

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, http.StatusBadRequest, refused.Code, refused.Body.String())
			assert.Equal(t, "unknown_credential_identifier", credentialError(t, refused))
			assert.Empty(t, datasets.deferredCalls)
		})
	}
}

func TestDeferredForeignGrant(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			owner := h.issueDetails().GetAccessToken()
			foreign := h.issueDetails().GetAccessToken()

			deferred := h.send(h.dpopRequest(owner, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			id := testDeferredTransactionID(t, deferred)

			datasets.deferred = nil

			refused := testDeferredPoll(h, foreign, id)
			ready := testDeferredPoll(h, owner, id)

			assert.Equal(t, http.StatusBadRequest, refused.Code)
			assert.Equal(t, "invalid_transaction_id", credentialError(t, refused))
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, datasets.deferredCalls, 1)
		})
	}
}

func TestDeferredDenied(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			id := testDeferredTransactionID(t, deferred)

			datasets.deferred = ErrServerError.WithDebug("The dataset source is unavailable.")

			transient := testDeferredPoll(h, token, id)

			datasets.deferred = errTestDeferredDenied

			denied := testDeferredPoll(h, token, id)

			datasets.deferred = nil

			after := testDeferredPoll(h, token, id)

			assert.Equal(t, http.StatusInternalServerError, transient.Code)
			assert.Equal(t, "server_error", credentialError(t, transient))
			assert.Equal(t, http.StatusBadRequest, denied.Code)
			assert.Equal(t, "credential_request_denied", credentialError(t, denied))
			assert.Equal(t, consts.CacheControlNoStore, denied.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, http.StatusBadRequest, after.Code)
			assert.Equal(t, "invalid_transaction_id", credentialError(t, after))
			assert.Len(t, datasets.transactions, 2)
		})
	}
}

func TestDeferredExpired(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, clock := newDeferredHarness(t, sc.new, false)

			h.config.CredentialIssuer.DeferredLifespan = time.Minute

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			id := testDeferredTransactionID(t, deferred)

			clock.now = clock.now.Add(time.Minute - time.Nanosecond)

			pending := testDeferredPoll(h, token, id)

			clock.now = clock.now.Add(time.Nanosecond)
			datasets.deferred = nil

			expired := testDeferredPoll(h, token, id)

			assert.Equal(t, http.StatusAccepted, pending.Code, pending.Body.String())
			assert.Equal(t, http.StatusBadRequest, expired.Code)
			assert.Equal(t, "invalid_transaction_id", credentialError(t, expired))
			assert.Len(t, datasets.transactions, 1)
			assert.Empty(t, h.memory.DeferredCredentials)
		})
	}
}

func TestDeferredExpiredDeleteFailure(t *testing.T) {
	store := &testDeferredFailingDeleteStore{MemoryStore: storage.NewMemoryStore()}

	h, datasets, clock := newDeferredHarness(t, func() (any, *storage.MemoryStore) { return store, store.MemoryStore }, false)

	h.config.SendDebugMessagesToClients = true
	h.config.CredentialIssuer.DeferredLifespan = time.Minute

	owner := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()
	foreign := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

	deferred := h.send(h.dpopRequest(owner, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

	id := testDeferredTransactionID(t, deferred)

	clock.now = clock.now.Add(time.Minute + time.Second)
	datasets.deferred = nil

	refused := testDeferredPoll(h, foreign, id)
	kept := len(store.DeferredCredentials)

	store.fail = true

	failed := testDeferredPoll(h, owner, id)
	remaining := len(store.DeferredCredentials)

	store.fail = false

	expired := testDeferredPoll(h, owner, id)

	assert.Equal(t, http.StatusBadRequest, refused.Code, refused.Body.String())
	assert.Equal(t, "invalid_transaction_id", credentialError(t, refused))
	assert.Contains(t, credentialResponseBody(t, refused)["error_description"], "bound to another grant")
	assert.Equal(t, 1, kept)
	assert.Equal(t, http.StatusBadRequest, failed.Code, failed.Body.String())
	assert.Equal(t, "invalid_transaction_id", credentialError(t, failed))
	assert.Contains(t, credentialResponseBody(t, failed)["error_description"], "could not be deleted")
	assert.Equal(t, 1, remaining)
	assert.Equal(t, http.StatusBadRequest, expired.Code, expired.Body.String())
	assert.Equal(t, "invalid_transaction_id", credentialError(t, expired))
	assert.Empty(t, store.DeferredCredentials)
	assert.Empty(t, datasets.deferredCalls)
}

func TestDeferredWithoutProvider(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			token := h.issue(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain").GetAccessToken()

			h.config.CredentialIssuer.Datasets = &testDeferredImmediateDatasets{datasets: datasets}

			withoutProvider := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			h.config.CredentialIssuer.Datasets = datasets
			h.config.CredentialIssuer.DeferredCredentialEndpoint = ""

			withoutEndpoint := h.send(h.dpopRequest(token, h.body(map[string]any{CredentialMemberConfigurationID: "plain"}), ""))

			assert.Equal(t, http.StatusInternalServerError, withoutProvider.Code)
			assert.Equal(t, "server_error", credentialError(t, withoutProvider))
			assert.Equal(t, http.StatusInternalServerError, withoutEndpoint.Code)
			assert.Equal(t, "server_error", credentialError(t, withoutEndpoint))
			assert.Empty(t, h.memory.DeferredCredentials)
		})
	}
}

func TestDeferredJWTAccessToken(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, true)

			token := h.issueDetails().GetAccessToken()

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{
				"credential_identifier": "pid",
				"proofs":                map[string]any{"jwt": []string{h.keyProof(newCredentialHolderKey(t), h.nonce(), testCredentialIssuer)}},
			}), ""))

			id := testDeferredTransactionID(t, deferred)

			_, introspected, err := h.provider.IntrospectToken(context.WithValue(h.ctx, SkipStatelessIntrospectionContextKey, true), token, AccessToken, h.session())
			require.NoError(t, err)

			pending := testDeferredPoll(h, token, id)

			handlers := h.config.TokenIntrospectionHandlers

			h.config.TokenIntrospectionHandlers = testDeferredStatelessHandlers(handlers)

			stateless := testDeferredPoll(h, token, id)

			h.config.TokenIntrospectionHandlers = handlers

			require.NoError(t, h.memory.RevokeAccessToken(h.ctx, introspected.GetID()))

			datasets.deferred = nil

			revoked := testDeferredPoll(h, token, id)

			assert.True(t, jwt.IsSignedJWT(token))
			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, introspected.GetID(), datasets.transactions[0].RequestID)
			assert.Equal(t, http.StatusAccepted, pending.Code, pending.Body.String())
			assert.Len(t, h.config.TokenIntrospectionHandlers, len(handlers))
			assert.Equal(t, http.StatusUnauthorized, stateless.Code, stateless.Body.String())
			assert.Equal(t, "invalid_token", credentialError(t, stateless))
			assert.Equal(t, http.StatusUnauthorized, revoked.Code)
			assert.Equal(t, "invalid_token", credentialError(t, revoked))
			assert.Len(t, datasets.transactions, 1)
		})
	}
}

func TestDeferredBearerRefused(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, datasets, _ := newDeferredHarness(t, sc.new, false)

			h.config.CredentialIssuer.AllowBearerAccessTokens = true
			h.config.AccessTokenLifespan = 5 * time.Minute

			code := h.authorize(url.Values{consts.FormParameterScope: []string{"plain"}}, "plain")

			issued, err := h.token(url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{code},
				consts.FormParameterRedirectURI:       []string{testCredentialRedirectURI},
			}, "", nil)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			deferred := h.send(h.bearerRequest(issued.GetAccessToken(), h.body(map[string]any{CredentialMemberConfigurationID: "plain"})))

			id := testDeferredTransactionID(t, deferred)

			h.config.CredentialIssuer.AllowBearerAccessTokens = false
			datasets.deferred = nil

			refused := testDeferredSend(h, testDeferredBearerRequest(issued.GetAccessToken(), id))

			h.config.CredentialIssuer.AllowBearerAccessTokens = true

			allowed := testDeferredSend(h, testDeferredBearerRequest(issued.GetAccessToken(), id))

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, http.StatusUnauthorized, refused.Code)
			assert.Equal(t, "invalid_token", credentialError(t, refused))
			assert.Contains(t, refused.Header().Get(consts.HeaderWWWAuthenticate), "invalid_token")
			assert.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
			assert.Len(t, datasets.transactions, 1)
		})
	}
}

func TestDeferredAnonymousPreAuthorized(t *testing.T) {
	for _, sc := range grantManagementAPIStores {
		t.Run(sc.name, func(t *testing.T) {
			h, _ := newPreAuthorizedHarness(t, sc.new, true)

			datasets := &testDeferredCredentialDatasets{pending: map[int]error{0: ErrCredentialIssuancePending}}

			h.datasets = &datasets.testCredentialDatasets
			h.config.CredentialIssuer.Datasets = datasets
			h.config.CredentialIssuer.DeferredCredentialEndpoint = testDeferredEndpoint

			result := testPreAuthorizedOffer(h, &CredentialOfferParams{ConfigurationIDs: []string{"pid"}, PreAuthorizedCode: true, Session: h.session()})

			response, err := testPreAuthorizedToken(h, testPreAuthorizedForm(result, nil), false)
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			token := response.GetAccessToken()

			deferred := h.send(h.dpopRequest(token, h.body(map[string]any{"credential_identifier": "pid", "proofs": h.proofs(1)}), ""))

			id := testDeferredTransactionID(t, deferred)

			h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = false

			disabled := testDeferredPoll(h, token, id)

			h.config.CredentialIssuer.PreAuthorizedAnonymousAccess = true

			ready := testDeferredPoll(h, token, id)

			assert.Equal(t, http.StatusAccepted, deferred.Code, deferred.Body.String())
			assert.Equal(t, http.StatusUnauthorized, disabled.Code, disabled.Body.String())
			assert.Equal(t, "invalid_token", credentialError(t, disabled))
			assert.Equal(t, http.StatusOK, ready.Code, ready.Body.String())
			assert.Len(t, credentialResponseCredentials(t, ready), 1)
			assert.Equal(t, "peter", datasets.transactions[0].Subject)
		})
	}
}

var errTestDeferredDenied = errors.New("the review rejected the application")

var errTestDeferredDelete = errors.New("the deferred transaction store is unavailable")

type testDeferredFailingDeleteStore struct {
	*storage.MemoryStore

	fail bool
}

func (s *testDeferredFailingDeleteStore) DeleteDeferredCredentialSession(ctx context.Context, signature string) error {
	if s.fail {
		return errTestDeferredDelete
	}

	return s.MemoryStore.DeleteDeferredCredentialSession(ctx, signature)
}

type testDeferredCredentialDatasets struct {
	testCredentialDatasets

	pending       map[int]error
	deferred      error
	deferredCalls []testCredentialDatasetCall
	transactions  []*DeferredCredentialTransaction
}

func (d *testDeferredCredentialDatasets) GetCredentialDataset(ctx context.Context, request CredentialRequester, configuration *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (*CredentialDataset, error) {
	if err, ok := d.pending[index]; ok {
		d.calls = append(d.calls, testCredentialDatasetCall{index: index, key: holderKey})

		return nil, err
	}

	return d.testCredentialDatasets.GetCredentialDataset(ctx, request, configuration, holderKey, index)
}

func (d *testDeferredCredentialDatasets) GetDeferredCredentialDataset(_ context.Context, transaction *DeferredCredentialTransaction, _ *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (*CredentialDataset, error) {
	if index == 0 {
		d.transactions = append(d.transactions, transaction)
	}

	d.deferredCalls = append(d.deferredCalls, testCredentialDatasetCall{index: index, key: holderKey})

	if d.deferred != nil {
		return nil, d.deferred
	}

	return &CredentialDataset{
		Claims: map[string]any{
			"given_name":  "Arthur",
			"family_name": "Dent",
			"status":      map[string]any{"status_list": map[string]any{"idx": index, "uri": testCredentialStatusURI}},
		},
		Disclosable: []claimspath.Pointer{{claimspath.Key("given_name")}},
	}, nil
}

type testDeferredImmediateDatasets struct {
	datasets *testDeferredCredentialDatasets
}

func (d *testDeferredImmediateDatasets) GetCredentialDataset(ctx context.Context, request CredentialRequester, configuration *CredentialConfiguration, holderKey *jose.JSONWebKey, index int) (*CredentialDataset, error) {
	return d.datasets.GetCredentialDataset(ctx, request, configuration, holderKey, index)
}

func newDeferredHarness(t *testing.T, stores func() (any, *storage.MemoryStore), profile bool) (*credentialHarness, *testDeferredCredentialDatasets, *testCredentialOfferClock) {
	t.Helper()

	h := newCredentialHarness(t, stores, profile)

	clock := &testCredentialOfferClock{now: time.Now().UTC()}

	h.config.Clock = clock
	h.memory.Clock = clock.Now

	datasets := &testDeferredCredentialDatasets{
		pending:  map[int]error{0: ErrCredentialIssuancePending},
		deferred: ErrCredentialIssuancePending,
	}

	h.datasets = &datasets.testCredentialDatasets
	h.config.CredentialIssuer.Datasets = datasets
	h.config.CredentialIssuer.DeferredCredentialEndpoint = testDeferredEndpoint

	return h, datasets, clock
}

func testDeferredSend(h *credentialHarness, r *http.Request) *httptest.ResponseRecorder {
	h.t.Helper()

	rw := httptest.NewRecorder()

	request, err := h.provider.NewDeferredCredentialRequest(h.ctx, r, h.session())
	if err != nil {
		h.provider.WriteDeferredCredentialError(h.ctx, rw, r, err)

		return rw
	}

	response, err := h.provider.NewDeferredCredentialResponse(h.ctx, request)
	if err != nil {
		h.provider.WriteDeferredCredentialError(h.ctx, rw, r, err)

		return rw
	}

	h.provider.WriteDeferredCredentialResponse(h.ctx, rw, r, request, response)

	return rw
}

func testDeferredPoll(h *credentialHarness, token, id string) *httptest.ResponseRecorder {
	h.t.Helper()

	return testDeferredSend(h, h.dpopRequestAt(testDeferredEndpoint, token, h.body(map[string]any{"transaction_id": id}), ""))
}

func testDeferredBearerRequest(token, id string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, testDeferredEndpoint, strings.NewReader(`{"transaction_id":"`+id+`"}`))
	r.Header.Set(consts.HeaderContentType, consts.MediaTypeApplicationJSON)
	r.Header.Set(consts.HeaderAuthorization, "Bearer "+token)

	return r
}

func testDeferredTransactionID(t *testing.T, rw *httptest.ResponseRecorder) string {
	t.Helper()

	id, ok := credentialResponseBody(t, rw)["transaction_id"].(string)
	require.True(t, ok, rw.Body.String())

	return id
}

func testDeferredStatelessHandlers(handlers TokenIntrospectionHandlers) (stateless TokenIntrospectionHandlers) {
	for _, handler := range handlers {
		if _, ok := handler.(*hoauth2.StatelessJWTValidator); ok {
			stateless = append(stateless, handler)
		}
	}

	return stateless
}

func testDeferredIndexes(calls []testCredentialDatasetCall) []int {
	indexes := make([]int, len(calls))

	for i, call := range calls {
		indexes[i] = call.index
	}

	return indexes
}
