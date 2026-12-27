// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/oidfed"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestOpenIDFederationClientRebuiltByTheStore(t *testing.T) {
	for name, store := range federationRebuildingStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldExchangeRefreshAndIntrospectWithAClientReadThroughGetClient", func(t *testing.T) {
				env, rebuilder := newFederationRehydrationEnv(t, store(true))

				response := env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))))
				require.NotEmpty(t, response.text(consts.FormParameterRefreshToken))

				assert.True(t, env.active(response.text(consts.AccessResponseAccessToken)))

				refreshed := env.tokens(env.authenticated(env.refresh(response.text(consts.FormParameterRefreshToken))))

				assert.True(t, env.active(refreshed.text(consts.AccessResponseAccessToken)))
				assert.Positive(t, rebuilder.rebuilt.Load())
				assert.Empty(t, rebuilder.failures())

				assert.Equal(t, env.resolutions(1), env.fetched())
			})

			t.Run("ShouldExchangeTheCodeOfAPushedRequestWithAClientReadThroughGetClient", func(t *testing.T) {
				env, rebuilder := newFederationRehydrationEnv(t, store(true))

				response := env.tokens(env.authenticated(env.exchange(env.code(env.pushed(env.authenticated(env.parameters()))))))

				assert.True(t, env.active(response.text(consts.AccessResponseAccessToken)))
				assert.Positive(t, rebuilder.rebuilt.Load())
				assert.Empty(t, rebuilder.failures())
			})

			t.Run("ShouldRenewTheRegistrationOfAClientReadThroughGetClient", func(t *testing.T) {
				env, rebuilder := newFederationRehydrationEnv(t, store(true))

				response := env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))))
				token := response.text(consts.FormParameterRefreshToken)

				env.advance(federationtest.DefaultLifetime)
				env.federation.Fail(federationHostIntermediate, http.StatusServiceUnavailable)

				refused := env.post(tokenRelativePath, env.authenticated(env.refresh(token)))

				assert.Equal(t, http.StatusServiceUnavailable, refused.status, refused.raw)
				assert.Equal(t, "temporarily_unavailable", refused.text("error"))
				assert.Empty(t, refused.text(consts.AccessResponseAccessToken))

				env.federation.Fail(federationHostIntermediate, 0)

				refreshed := env.tokens(env.authenticated(env.refresh(token)))

				assert.True(t, env.active(refreshed.text(consts.AccessResponseAccessToken)))
				assert.Empty(t, rebuilder.failures())
			})

			t.Run("ShouldNotExchangeACodeWithAClientReadFromTheStoreAlone", func(t *testing.T) {
				env, rebuilder := newFederationRehydrationEnv(t, store(false))

				code := env.code(env.byValue(env.requestObject(nil, nil)))

				refused := env.post(tokenRelativePath, env.authenticated(env.exchange(code)))

				assert.Equal(t, http.StatusBadRequest, refused.status, refused.raw)
				assert.Equal(t, "invalid_grant", refused.text("error"))
				assert.Empty(t, refused.text(consts.AccessResponseAccessToken))

				failures := rebuilder.failures()

				require.Len(t, failures, 1)
				assert.ErrorIs(t, failures[0], oauth2.ErrNotFound)
				assert.Zero(t, rebuilder.rebuilt.Load())

				_, err := rebuilder.clients.GetClient(t.Context(), env.rp.ID())
				assert.ErrorIs(t, err, oauth2.ErrNotFound)

				client, err := oauth2.GetClient(t.Context(), env.config, rebuilder.clients, env.rp.ID())
				require.NoError(t, err)
				assert.Equal(t, env.rp.ID(), client.GetID())
			})
		})
	}
}

type federationRebuilder struct {
	resolve bool
	clients oauth2.ClientGetter
	config  *oauth2.Config
	rebuilt atomic.Int64

	mu   sync.Mutex
	errs []error
}

type federationRebuildingStore interface {
	federationStore

	rebuilder() (rebuilder *federationRebuilder)
}

type federationRebuildingMemoryStore struct {
	*storage.MemoryStore

	rebuild *federationRebuilder
}

type federationRebuildingHydratingStore struct {
	*storage.HydratingMemoryStore

	rebuild *federationRebuilder
}

func federationRebuildingStores() (stores map[string]func(resolve bool) federationRebuildingStore) {
	return map[string]func(resolve bool) federationRebuildingStore{
		"MemoryStore": func(resolve bool) federationRebuildingStore {
			store := storage.NewMemoryStore()

			return &federationRebuildingMemoryStore{MemoryStore: store, rebuild: &federationRebuilder{resolve: resolve, clients: store}}
		},
		"HydratingMemoryStore": func(resolve bool) federationRebuildingStore {
			store := storage.NewHydratingMemoryStore()

			return &federationRebuildingHydratingStore{HydratingMemoryStore: store, rebuild: &federationRebuilder{resolve: resolve, clients: store}}
		},
	}
}

func newFederationRehydrationEnv(t *testing.T, store federationRebuildingStore) (env *federationEnv, rebuilder *federationRebuilder) {
	t.Helper()

	rebuilder = store.rebuilder()

	env = newFederationEnv(t, store, func(_ *federationEnv, config *oauth2.Config, _ *oidfed.Config) {
		rebuilder.config = config
	})

	return env, rebuilder
}

func (b *federationRebuilder) failures() (errs []error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return append(errs, b.errs...)
}

func (b *federationRebuilder) session(ctx context.Context, session oauth2.Session) (rebuild func(request oauth2.Requester, err error) (rebuilt oauth2.Requester, rerr error)) {
	return func(request oauth2.Requester, err error) (rebuilt oauth2.Requester, rerr error) {
		if request == nil {
			return nil, err
		}

		made, rerr := b.request(ctx, request, session)
		if rerr != nil {
			return nil, rerr
		}

		return made, err
	}
}

func (b *federationRebuilder) request(ctx context.Context, request oauth2.Requester, session oauth2.Session) (rebuilt *oauth2.Request, err error) {
	if stored, ok := request.(storage.StoreRefreshToken); ok {
		request = stored.Requester
	}

	var client oauth2.Client

	if b.resolve {
		client, err = oauth2.GetClient(ctx, b.config, b.clients, request.GetClient().GetID())
	} else {
		client, err = b.clients.GetClient(ctx, request.GetClient().GetID())
	}

	if err != nil {
		b.mu.Lock()
		b.errs = append(b.errs, err)
		b.mu.Unlock()

		return nil, err
	}

	b.rebuilt.Add(1)

	rebuilt = &oauth2.Request{
		ID:                request.GetID(),
		RequestedAt:       request.GetRequestedAt(),
		Client:            client,
		RequestedScope:    request.GetRequestedScopes(),
		GrantedScope:      request.GetGrantedScopes(),
		RequestedAudience: request.GetRequestedAudience(),
		GrantedAudience:   request.GetGrantedAudience(),
	}

	if rebuilt.Form, err = url.ParseQuery(request.GetRequestForm().Encode()); err != nil {
		return nil, err
	}

	if request.GetSession() == nil {
		return rebuilt, nil
	}

	data, err := json.Marshal(request.GetSession())
	if err != nil {
		return nil, err
	}

	if session == nil {
		session = reflect.New(reflect.TypeOf(request.GetSession()).Elem()).Interface().(oauth2.Session)
	}

	if err = json.Unmarshal(data, session); err != nil {
		return nil, err
	}

	rebuilt.Session = session

	return rebuilt, nil
}

func (b *federationRebuilder) pushed(ctx context.Context, request oauth2.AuthorizeRequester, err error) (rebuilt oauth2.AuthorizeRequester, rerr error) {
	if err != nil {
		return nil, err
	}

	stored, ok := request.(*oauth2.AuthorizeRequest)
	if !ok {
		return nil, fmt.Errorf("the rebuilding store can not clone a %T", request)
	}

	made, rerr := b.request(ctx, request, nil)
	if rerr != nil {
		return nil, rerr
	}

	clone := *stored
	clone.Request = *made

	return &clone, nil
}

func (s *federationRebuildingMemoryStore) rebuilder() (rebuilder *federationRebuilder) {
	return s.rebuild
}

func (s *federationRebuildingMemoryStore) GetAuthorizeCodeSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.MemoryStore.GetAuthorizeCodeSession(ctx, signature, session))
}

func (s *federationRebuildingMemoryStore) GetPKCERequestSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.MemoryStore.GetPKCERequestSession(ctx, signature, session))
}

func (s *federationRebuildingMemoryStore) GetOpenIDConnectSession(ctx context.Context, code string, requester oauth2.Requester) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, requester.GetSession())(s.MemoryStore.GetOpenIDConnectSession(ctx, code, requester))
}

func (s *federationRebuildingMemoryStore) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.MemoryStore.GetAccessTokenSession(ctx, signature, session))
}

func (s *federationRebuildingMemoryStore) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.MemoryStore.GetRefreshTokenSession(ctx, signature, session))
}

func (s *federationRebuildingMemoryStore) GetPARSession(ctx context.Context, requestURI string) (request oauth2.AuthorizeRequester, err error) {
	request, err = s.MemoryStore.GetPARSession(ctx, requestURI)

	return s.rebuild.pushed(ctx, request, err)
}

func (s *federationRebuildingHydratingStore) rebuilder() (rebuilder *federationRebuilder) {
	return s.rebuild
}

func (s *federationRebuildingHydratingStore) GetAuthorizeCodeSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.HydratingMemoryStore.GetAuthorizeCodeSession(ctx, signature, session))
}

func (s *federationRebuildingHydratingStore) GetPKCERequestSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.HydratingMemoryStore.GetPKCERequestSession(ctx, signature, session))
}

func (s *federationRebuildingHydratingStore) GetOpenIDConnectSession(ctx context.Context, code string, requester oauth2.Requester) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, requester.GetSession())(s.HydratingMemoryStore.GetOpenIDConnectSession(ctx, code, requester))
}

func (s *federationRebuildingHydratingStore) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.HydratingMemoryStore.GetAccessTokenSession(ctx, signature, session))
}

func (s *federationRebuildingHydratingStore) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error) {
	return s.rebuild.session(ctx, session)(s.HydratingMemoryStore.GetRefreshTokenSession(ctx, signature, session))
}

func (s *federationRebuildingHydratingStore) GetPARSession(ctx context.Context, requestURI string) (request oauth2.AuthorizeRequester, err error) {
	request, err = s.HydratingMemoryStore.GetPARSession(ctx, requestURI)

	return s.rebuild.pushed(ctx, request, err)
}
