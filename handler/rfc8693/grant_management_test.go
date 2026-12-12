// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/grantmgmt"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestTokenExchangePropagatesTheGrant(t *testing.T) {
	sessions := []struct {
		name string
		new  func() oauth2.Session
	}{
		{"TokenExchangeSession", func() oauth2.Session {
			session := NewDefaultSession()
			session.SetSubject("peter")

			return session
		}},
		{"CoreSession", func() oauth2.Session { return &oauth2.DefaultSession{Subject: "peter"} }},
		{"JWTSession", func() oauth2.Session { return &hoauth2.JWTSession{Subject: "peter"} }},
	}

	testCases := []struct {
		name      string
		subject   string
		requested string
		keep      bool
		refresh   bool
		appended  bool
	}{
		{name: "ShouldPropagateFromAnAccessToken", subject: consts.TokenTypeRFC8693AccessToken, requested: consts.TokenTypeRFC8693AccessToken, appended: true},
		{name: "ShouldPropagateFromARotatedRefreshTokenToAnAccessToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693AccessToken, refresh: true},
		{name: "ShouldPropagateFromAKeptRefreshTokenToAnAccessToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693AccessToken, keep: true, refresh: true},
		{name: "ShouldPropagateFromARotatedRefreshTokenToARefreshToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693RefreshToken},
		{name: "ShouldPropagateFromAKeptRefreshTokenToARefreshToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693RefreshToken, keep: true},
	}

	for _, sc := range bindingExchangeStores() {
		for _, kind := range sessions {
			for _, tc := range testCases {
				t.Run(sc.name+"/"+kind.name+"/"+tc.name, func(t *testing.T) {
					store := sc.newStore()

					session := kind.new()
					session.(oauth2.GrantManagementSession).SetGrantID(grantExchangeID)
					session.(oauth2.GrantManagementSession).SetGrantManagementAction(oauth2.GrantManagementActionCreate)

					f := newGrantPropagation(t, store, store, session, tc.subject, tc.requested, tc.keep)

					own := f.request.GetSession().(oauth2.GrantManagementSession)
					own.SetGrantID("another")
					own.SetGrantManagementAction(oauth2.GrantManagementActionMerge)
					own.SetGrantApprovedAt(time.Now())
					own.SetGrantPermissions(&oauth2.GrantPermissions{Scopes: []oauth2.GrantScope{{Scope: "write"}}})

					before := newGrantExchangeGrant(f.subjectID, time.Time{})
					require.NoError(t, store.(oauth2.GrantManagementStorage).CreateGrant(t.Context(), before))

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.exchange(t)))

					assert.Equal(t, grantExchangeID, own.GetGrantID())
					assert.Empty(t, own.GetGrantManagementAction())
					assert.Zero(t, own.GetGrantApprovedAt())
					assert.Nil(t, own.GetGrantPermissions())

					expected := before.Clone()

					if tc.appended {
						require.NotEqual(t, f.subjectID, f.request.GetID())

						expected.AddRequest(oauth2.GrantRequest{ID: f.request.GetID(), ExpiresAt: f.request.GetSession().GetExpiresAt(oauth2.AccessToken)})
						expected.Version++
					} else {
						require.Equal(t, f.subjectID, f.request.GetID())
					}

					actual, err := store.(oauth2.GrantManagementStorage).GetGrant(t.Context(), grantExchangeID)
					require.NoError(t, err)
					assert.Equal(t, expected, actual)

					assert.Nil(t, f.response.GetExtra(consts.AccessResponseGrantID))

					tokens := f.issued(t)

					if tc.refresh {
						require.Len(t, tokens, 2)
					} else {
						require.Len(t, tokens, 1)
					}

					for _, issued := range tokens {
						assert.Equal(t, grantExchangeID, issued.GetGrantID())
						assert.Empty(t, issued.GetGrantManagementAction())
						assert.Nil(t, issued.GetGrantPermissions())
					}
				})
			}
		}
	}
}

func TestTokenExchangeRefusesAGrantWhichIsGone(t *testing.T) {
	testCases := []struct {
		name      string
		subject   string
		requested string
		keep      bool
	}{
		{name: "FromAnAccessToken", subject: consts.TokenTypeRFC8693AccessToken, requested: consts.TokenTypeRFC8693AccessToken},
		{name: "FromARotatedRefreshTokenToAnAccessToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693AccessToken},
		{name: "FromAKeptRefreshTokenToAnAccessToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693AccessToken, keep: true},
		{name: "FromARotatedRefreshTokenToARefreshToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693RefreshToken},
		{name: "FromAKeptRefreshTokenToARefreshToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693RefreshToken, keep: true},
	}

	grants := []struct {
		name string
		new  func(subjectID string) *oauth2.Grant
	}{
		{"ShouldRefuseADeletedGrant", func(string) *oauth2.Grant { return nil }},
		{"ShouldRefuseAnExpiredGrant", func(subjectID string) *oauth2.Grant {
			return newGrantExchangeGrant(subjectID, time.Now().UTC().Add(-time.Minute))
		}},
	}

	for _, sc := range bindingExchangeStores() {
		for _, gc := range grants {
			for _, tc := range testCases {
				t.Run(sc.name+"/"+gc.name+tc.name, func(t *testing.T) {
					store := sc.newStore()

					session := NewDefaultSession()
					session.SetSubject("peter")
					session.SetGrantID(grantExchangeID)

					f := newGrantPropagation(t, store, store, session, tc.subject, tc.requested, tc.keep)

					before := gc.new(f.subjectID)
					if before != nil {
						require.NoError(t, store.(oauth2.GrantManagementStorage).CreateGrant(t.Context(), before))
					}

					err := f.exchange(t)

					require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
					assert.Equal(t, "invalid_request", oauth2.ErrorToRFC6749Error(err).ErrorField)

					assert.Empty(t, f.response.GetAccessToken())
					assert.Nil(t, f.response.GetExtra(consts.AccessResponseRefreshToken))

					if before != nil {
						actual, err := store.(oauth2.GrantManagementStorage).GetGrant(t.Context(), grantExchangeID)
						require.NoError(t, err)
						assert.Equal(t, before, actual)
					}
				})
			}
		}
	}
}

func TestTokenExchangeWithoutAGrantIsUnchanged(t *testing.T) {
	testCases := []struct {
		name      string
		subject   string
		requested string
	}{
		{name: "FromAnAccessToken", subject: consts.TokenTypeRFC8693AccessToken, requested: consts.TokenTypeRFC8693AccessToken},
		{name: "FromARefreshTokenToAnAccessToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693AccessToken},
		{name: "FromARefreshTokenToARefreshToken", subject: consts.TokenTypeRFC8693RefreshToken, requested: consts.TokenTypeRFC8693RefreshToken},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/ShouldNotUseGrantStorageWithoutAGrantID"+tc.name, func(t *testing.T) {
				store := sc.newStore()
				spy := &grantExchangeSpyStore{rfc8693ExchangeStore: store, grants: store.(oauth2.GrantManagementStorage)}

				session := NewDefaultSession()
				session.SetSubject("peter")

				f := newGrantPropagation(t, store, spy, session, tc.subject, tc.requested, true)

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.exchange(t)))

				assert.Zero(t, spy.calls)
				assert.Nil(t, f.response.GetExtra(consts.AccessResponseGrantID))

				for _, issued := range f.issued(t) {
					assert.Empty(t, issued.GetGrantID())
				}
			})

			t.Run(sc.name+"/ShouldNotPropagateWithoutGrantStorage"+tc.name, func(t *testing.T) {
				store := sc.newStore()

				session := NewDefaultSession()
				session.SetSubject("peter")
				session.SetGrantID(grantExchangeID)

				f := newGrantPropagation(t, store, &grantExchangePlainStore{rfc8693ExchangeStore: store}, session, tc.subject, tc.requested, true)

				before := newGrantExchangeGrant(f.subjectID, time.Time{})
				require.NoError(t, store.(oauth2.GrantManagementStorage).CreateGrant(t.Context(), before))

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.exchange(t)))

				actual, err := store.(oauth2.GrantManagementStorage).GetGrant(t.Context(), grantExchangeID)
				require.NoError(t, err)
				assert.Equal(t, before, actual)

				assert.Nil(t, f.response.GetExtra(consts.AccessResponseGrantID))

				assert.Empty(t, f.request.GetSession().(oauth2.GrantManagementSession).GetGrantID())
			})
		}
	}
}

func TestTokenExchangeIgnoresTheGrantWhenGrantManagementIsDisabled(t *testing.T) {
	testCases := []struct {
		name    string
		disable func(config *oauth2.Config)
	}{
		{"ShouldNotUseGrantStorageWithoutConfiguration", func(config *oauth2.Config) { config.GrantManagement = nil }},
		{"ShouldNotUseGrantStorageWithoutTheHandler", func(config *oauth2.Config) { config.AuthorizeEndpointBindingHandlers = nil }},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			for _, tokenType := range []string{consts.TokenTypeRFC8693AccessToken, consts.TokenTypeRFC8693RefreshToken} {
				t.Run(sc.name+"/"+tc.name+"/"+tokenType, func(t *testing.T) {
					store := sc.newStore()
					spy := &grantExchangeSpyStore{rfc8693ExchangeStore: store, grants: store.(oauth2.GrantManagementStorage)}

					session := NewDefaultSession()
					session.SetSubject("peter")
					session.SetGrantID(grantExchangeID)

					f := newGrantPropagation(t, store, spy, session, tokenType, tokenType, true)

					tc.disable(f.config)

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.exchange(t)))

					assert.Zero(t, spy.calls)
				})
			}
		}
	}
}

func TestRevokingAGrantRevokesExchangedTokens(t *testing.T) {
	stores := []struct {
		name string
		new  func() (any, *storage.MemoryStore)
	}{
		{"MemoryStore", func() (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return store, store
		}},
		{"HydratingMemoryStore", func() (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return store, store.MemoryStore
		}},
	}

	testCases := []struct {
		name string
		keep bool
	}{
		{name: "ShouldRevokeTokensOfARotatingExchange"},
		{name: "ShouldRevokeTokensOfAnExchangeWhichKeepsTheSubjectToken", keep: true},
	}

	for _, sc := range stores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				flow := newGrantExchangeFlow(t, sc.new, tc.keep)

				// The grant is created by an authorization with the action 'create' (Section 5.2).
				code := flow.authorize(t)

				redeemed, _ := flow.token(t, url.Values{
					consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
					consts.FormParameterAuthorizationCode: {code},
					consts.FormParameterRedirectURI:       {grantExchangeRedirectURI},
				})

				grantID, ok := redeemed.GetExtra(consts.AccessResponseGrantID).(string)
				require.True(t, ok)
				require.NotEmpty(t, grantID)

				refreshToken, ok := redeemed.GetExtra(consts.AccessResponseRefreshToken).(string)
				require.True(t, ok)

				fromAccess, fromAccessID := flow.token(t, url.Values{
					consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
					consts.FormParameterSubjectToken:       {redeemed.GetAccessToken()},
					consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterScope:              {"read"},
				})

				fromRefresh, fromRefreshID := flow.token(t, url.Values{
					consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
					consts.FormParameterSubjectToken:       {refreshToken},
					consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693RefreshToken},
					consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterScope:              {"read offline_access"},
				})

				exchangedRefreshToken, ok := fromRefresh.GetExtra(consts.AccessResponseRefreshToken).(string)
				require.True(t, ok)
				require.NotEmpty(t, exchangedRefreshToken)

				assert.Nil(t, fromAccess.GetExtra(consts.AccessResponseGrantID))
				assert.Nil(t, fromRefresh.GetExtra(consts.AccessResponseGrantID))

				grant, err := flow.memory.GetGrant(flow.ctx, grantID)
				require.NoError(t, err)

				require.NotEmpty(t, grant.RequestIDs())

				assert.Equal(t, []string{fromRefreshID, fromAccessID}, grant.RequestIDs())

				assert.Equal(t, oauth2.Arguments{"read", "offline_access"}, grant.Permissions.ScopeValues())
				assert.Equal(t, grant.CreatedAt, grant.UpdatedAt)

				require.True(t, flow.active(fromAccess.GetAccessToken()))
				require.True(t, flow.active(fromRefresh.GetAccessToken()))

				require.NoError(t, flow.provider.(oauth2.GrantManagementProvider).RevokeGrant(flow.ctx, grantID))

				assert.False(t, flow.active(fromAccess.GetAccessToken()))
				assert.False(t, flow.active(fromRefresh.GetAccessToken()))

				_, err = flow.request(url.Values{
					consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: {exchangedRefreshToken},
				})

				require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
				assert.Equal(t, "invalid_grant", oauth2.ErrorToRFC6749Error(err).ErrorField)
			})
		}
	}
}

func TestRevokingAGrantDuringATokenExchange(t *testing.T) {
	stores := []struct {
		name string
		new  func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore)
	}{
		{"MemoryStore", func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return &grantExchangeRevokingMemoryStore{MemoryStore: store, hook: hook}, store
		}},
		{"HydratingMemoryStore", func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return &grantExchangeRevokingHydratingStore{HydratingMemoryStore: store, hook: hook}, store.MemoryStore
		}},
	}

	for _, sc := range stores {
		t.Run(sc.name+"/ShouldRefuseAnExchangeWhileRevoking", func(t *testing.T) {
			hook := &grantExchangeRevokeHook{}

			flow := newGrantExchangeFlow(t, func() (any, *storage.MemoryStore) { return sc.new(hook) }, false)

			redeemed, _ := flow.token(t, url.Values{
				consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: {flow.authorize(t)},
				consts.FormParameterRedirectURI:       {grantExchangeRedirectURI},
			})

			grantID, ok := redeemed.GetExtra(consts.AccessResponseGrantID).(string)
			require.True(t, ok)

			var refused error

			hook.fn = func() {
				request, err := flow.request(url.Values{
					consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
					consts.FormParameterSubjectToken:       {redeemed.GetAccessToken()},
					consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterScope:              {"read"},
				})
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				_, refused = flow.provider.NewAccessResponse(flow.ctx, request)
			}

			require.NoError(t, flow.provider.(oauth2.GrantManagementProvider).RevokeGrant(flow.ctx, grantID))

			require.ErrorIs(t, refused, oauth2.ErrInvalidRequest)

			assert.False(t, flow.active(redeemed.GetAccessToken()))

			_, err := flow.memory.GetGrant(flow.ctx, grantID)
			require.ErrorIs(t, err, oauth2.ErrNotFound)
		})
	}

	for _, sc := range bindingExchangeStores() {
		t.Run(sc.name+"/ShouldRefuseAnExchangeWhichAppendsAfterTheGrantIsDeleted", func(t *testing.T) {
			store := sc.newStore()

			session := NewDefaultSession()
			session.SetSubject("peter")
			session.SetGrantID(grantExchangeID)

			spy := &grantExchangeSpyStore{rfc8693ExchangeStore: store, grants: store.(oauth2.GrantManagementStorage)}

			f := newGrantPropagation(t, store, spy, session, consts.TokenTypeRFC8693AccessToken, consts.TokenTypeRFC8693AccessToken, false)

			require.NoError(t, spy.grants.CreateGrant(t.Context(), newGrantExchangeGrant(f.subjectID, time.Time{})))

			provider := &oauth2.Fosite{Config: &oauth2.Config{GrantManagement: &oauth2.GrantManagementConfig{}}, Store: store.(oauth2.Storage)}

			spy.afterGet = func() {
				spy.afterGet = nil

				require.NoError(t, provider.RevokeGrant(t.Context(), grantExchangeID))
			}

			err := f.exchange(t)

			require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
			assert.Equal(t, "invalid_request", oauth2.ErrorToRFC6749Error(err).ErrorField)
			assert.Nil(t, spy.afterGet)

			assert.Empty(t, f.response.GetAccessToken())

			_, err = spy.grants.GetGrant(t.Context(), grantExchangeID)
			require.ErrorIs(t, err, oauth2.ErrNotFound)
		})
	}
}

func TestRevokingAGrantWhileTokensAreBeingPersisted(t *testing.T) {
	stores := []struct {
		name string
		new  func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore)
	}{
		{"MemoryStore", func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return &grantExchangePersistingMemoryStore{MemoryStore: store, hook: hook}, store
		}},
		{"HydratingMemoryStore", func(hook *grantExchangeRevokeHook) (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return &grantExchangePersistingHydratingStore{HydratingMemoryStore: store, hook: hook}, store.MemoryStore
		}},
	}

	testCases := []struct {
		name string
		form func(code string, redeemed oauth2.AccessResponder) url.Values
		err  error
	}{
		{"ShouldRevokeTheTokensOfAnExchange", func(_ string, redeemed oauth2.AccessResponder) url.Values {
			return url.Values{
				consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
				consts.FormParameterSubjectToken:       {redeemed.GetAccessToken()},
				consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693AccessToken},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
				consts.FormParameterScope:              {"read"},
			}
		}, oauth2.ErrInvalidRequest},
		{"ShouldRevokeTheTokensOfARefresh", func(_ string, redeemed oauth2.AccessResponder) url.Values {
			return url.Values{
				consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: {redeemed.GetExtra(consts.AccessResponseRefreshToken).(string)},
			}
		}, oauth2.ErrInvalidGrant},
		{"ShouldRevokeTheTokensOfAMerge", func(code string, _ oauth2.AccessResponder) url.Values {
			return url.Values{
				consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: {code},
				consts.FormParameterRedirectURI:       {grantExchangeRedirectURI},
			}
		}, oauth2.ErrInvalidGrant},
	}

	for _, sc := range stores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				hook := &grantExchangeRevokeHook{}

				flow := newGrantExchangeFlow(t, func() (any, *storage.MemoryStore) { return sc.new(hook) }, false)

				redeemed, _ := flow.token(t, url.Values{
					consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
					consts.FormParameterAuthorizationCode: {flow.authorize(t)},
					consts.FormParameterRedirectURI:       {grantExchangeRedirectURI},
				})

				grantID, ok := redeemed.GetExtra(consts.AccessResponseGrantID).(string)
				require.True(t, ok)

				code := flow.authorize(t, grantID)

				request, err := flow.request(tc.form(code, redeemed))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				hook.fn = func() {
					require.NoError(t, flow.provider.(oauth2.GrantManagementProvider).RevokeGrant(flow.ctx, grantID))
				}

				_, err = flow.provider.NewAccessResponse(flow.ctx, request)
				require.ErrorIs(t, err, tc.err)
				require.Nil(t, hook.fn)

				assert.Empty(t, flow.memory.AccessTokens)

				for signature := range flow.memory.RefreshTokens {
					_, err = flow.memory.GetRefreshTokenSession(flow.ctx, signature, NewDefaultSession())
					assert.ErrorIs(t, err, oauth2.ErrInactiveToken)
				}
			})
		}
	}
}

func TestMergingAGrantWhileARefreshTokenIsRotated(t *testing.T) {
	hook := &grantExchangeRevokeHook{}

	flow := newGrantExchangeFlow(t, func() (any, *storage.MemoryStore) {
		store := storage.NewMemoryStore()

		return &grantExchangePersistingMemoryStore{MemoryStore: store, hook: hook}, store
	}, false)

	redeemed, id := flow.token(t, grantExchangeCodeForm(flow.authorize(t)))

	grantID, ok := redeemed.GetExtra(consts.AccessResponseGrantID).(string)
	require.True(t, ok)

	code := flow.authorize(t, grantID)

	request, err := flow.request(url.Values{
		consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: {redeemed.GetExtra(consts.AccessResponseRefreshToken).(string)},
	})
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	var merged oauth2.AccessResponder

	// The merge revokes the refresh tokens of the grant after the presented one was rotated and before the next one is
	// stored.
	hook.fn = func() { merged, _ = flow.token(t, grantExchangeCodeForm(code)) }

	_, err = flow.provider.NewAccessResponse(flow.ctx, request)
	require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
	require.NotNil(t, merged)

	for signature, stored := range flow.memory.RefreshTokens {
		if _, err = flow.memory.GetRefreshTokenSession(flow.ctx, signature, NewDefaultSession()); err == nil {
			assert.NotEqual(t, id, stored.GetID())
		}
	}

	_, err = flow.request(url.Values{
		consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: {merged.GetExtra(consts.AccessResponseRefreshToken).(string)},
	})
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
}

func TestTokenExchangeRefusesASubjectTokenNoLongerOfTheGrant(t *testing.T) {
	testCases := []struct {
		name     string
		subject  string
		requests func(subjectID string) []oauth2.GrantRequest
	}{
		{"ShouldRefuseAnAccessTokenOfAReplacedRequest", consts.TokenTypeRFC8693AccessToken, func(string) []oauth2.GrantRequest {
			return []oauth2.GrantRequest{{ID: "replacement", Refreshable: true}}
		}},
		{"ShouldRefuseARefreshTokenOfAReplacedRequest", consts.TokenTypeRFC8693RefreshToken, func(string) []oauth2.GrantRequest {
			return []oauth2.GrantRequest{{ID: "replacement", Refreshable: true}}
		}},
		{"ShouldRefuseARefreshTokenInvalidatedByAMerge", consts.TokenTypeRFC8693RefreshToken, func(subjectID string) []oauth2.GrantRequest {
			return []oauth2.GrantRequest{{ID: subjectID}, {ID: "merged", Refreshable: true}}
		}},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			// The grant changes before the exchange, or after it has validated the subject token.
			for _, late := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/Late=%t", sc.name, tc.name, late), func(t *testing.T) {
					store := sc.newStore()

					session := NewDefaultSession()
					session.SetSubject("peter")
					session.SetGrantID(grantExchangeID)

					f := newGrantPropagation(t, store, store, session, tc.subject, consts.TokenTypeRFC8693AccessToken, true)

					grants := store.(oauth2.GrantManagementStorage)

					require.NoError(t, grants.CreateGrant(t.Context(), newGrantExchangeGrant(f.subjectID, time.Time{})))

					change := func() {
						_, err := oauth2.ModifyGrant(t.Context(), grants, grantExchangeID, func(grant *oauth2.Grant) (bool, error) {
							grant.Requests = tc.requests(f.subjectID)

							return true, nil
						})
						require.NoError(t, err)
					}

					var err error

					if !late {
						change()
					}

					if tc.subject == consts.TokenTypeRFC8693RefreshToken {
						err = f.refresh.HandleTokenEndpointRequest(t.Context(), f.request)
					} else {
						err = f.access.HandleTokenEndpointRequest(t.Context(), f.request)
					}

					if late {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

						change()
					}

					if err == nil {
						err = f.access.PopulateTokenEndpointResponse(t.Context(), f.request, f.response)
					}

					require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
					assert.Equal(t, "invalid_request", oauth2.ErrorToRFC6749Error(err).ErrorField)
					assert.Empty(t, f.response.GetAccessToken())

					grant, err := grants.GetGrant(t.Context(), grantExchangeID)
					require.NoError(t, err)
					assert.Equal(t, tc.requests(f.subjectID), grant.Requests)
				})
			}
		}
	}
}

func TestTokenExchangeOfAMergedRefreshTokenLimitsTheScopesToTheTargets(t *testing.T) {
	flow := newGrantExchangeFlow(t, func() (any, *storage.MemoryStore) {
		store := storage.NewHydratingMemoryStore()

		return store, store.MemoryStore
	}, true)

	client := flow.memory.Clients[grantExchangeClientID].(*oauth2.DefaultRegisteredClient)
	client.Scopes = append(client.Scopes, "write")
	client.Resource = []string{"https://rs1", "https://rs2"}

	created, _ := flow.token(t, grantExchangeCodeForm(flow.authorizeFor(t, "read", "https://rs1")))

	grantID, ok := created.GetExtra(consts.AccessResponseGrantID).(string)
	require.True(t, ok)

	form := grantExchangeCodeForm(flow.authorizeFor(t, "write", "https://rs2", grantID))
	form.Set(consts.FormParameterResource, "https://rs2")

	merged, _ := flow.token(t, form)
	assert.Equal(t, "write offline_access", merged.GetExtra(consts.AccessResponseScope))

	exchange := func(scope, resource string) url.Values {
		return url.Values{
			consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
			consts.FormParameterSubjectToken:       {merged.GetExtra(consts.AccessResponseRefreshToken).(string)},
			consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693RefreshToken},
			consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
			consts.FormParameterScope:              {scope},
			consts.FormParameterResource:           {resource},
		}
	}

	_, err := flow.request(exchange("read write", "https://rs1"))
	require.ErrorIs(t, err, oauth2.ErrInvalidScope)

	_, err = flow.request(exchange("write", "https://rs1"))
	require.ErrorIs(t, err, oauth2.ErrInvalidTarget)

	exchanged, _ := flow.token(t, exchange("read offline_access", "https://rs1"))
	assert.Equal(t, "read offline_access", exchanged.GetExtra(consts.AccessResponseScope))

	// The refresh token of the exchange is bound to the whole grant, and so to the targets of its scopes.
	refreshed, _ := flow.token(t, url.Values{
		consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: {exchanged.GetExtra(consts.AccessResponseRefreshToken).(string)},
		consts.FormParameterResource:     {"https://rs1"},
	})
	assert.Equal(t, "offline_access read", refreshed.GetExtra(consts.AccessResponseScope))
}

func grantExchangeCodeForm(code string) url.Values {
	return url.Values{
		consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
		consts.FormParameterAuthorizationCode: {code},
		consts.FormParameterRedirectURI:       {grantExchangeRedirectURI},
	}
}

const (
	grantExchangeID          = "Zm9vYmFyZm9vYmFyZm9vYmFy"
	grantExchangeClientID    = "grant-exchange-client"
	grantExchangeSecret      = "foobarfoobarfoobarfoobarfoobar12"
	grantExchangeRedirectURI = "https://client.example.com/cb"
)

type grantPropagation struct {
	config    *oauth2.Config
	strategy  hoauth2.CoreStrategy
	store     rfc8693ExchangeStore
	access    *AccessTokenTypeHandler
	refresh   *RefreshTokenTypeHandler
	request   *oauth2.AccessRequest
	response  *oauth2.AccessResponse
	subjectID string
}

func newGrantPropagation(t *testing.T, store, handled rfc8693ExchangeStore, session oauth2.Session, subject, requested string, keep bool) *grantPropagation {
	t.Helper()

	config, strategy := newBindingExchangeConfig()
	config.RefreshTokenScopes = []string{}
	config.RFC8693TokenTypes[consts.TokenTypeRFC8693RefreshToken] = &DefaultTokenType{Name: consts.TokenTypeRFC8693RefreshToken}
	config.GrantManagement = &oauth2.GrantManagementConfig{}
	config.AuthorizeEndpointBindingHandlers = oauth2.AuthorizeEndpointBindingHandlers{&grantmgmt.Handler{Config: config}}

	client := store.GetClients()["my-client"].(*oauth2.DefaultClient)

	f := &grantPropagation{
		config:   config,
		strategy: strategy,
		store:    store,
		access:   newLifetimeAccessTokenHandler(config, strategy, handled),
		refresh:  newLifetimeRefreshTokenHandler(config, strategy, handled),
		response: oauth2.NewAccessResponse(),
	}

	f.refresh.RefreshTokenScopes = []string{}

	original := &oauth2.AccessRequest{
		GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
		Request:    oauth2.Request{ID: uuid.New().String(), RequestedAt: time.Now().UTC(), Session: session},
	}

	f.subjectID = original.ID

	var (
		token, signature string
		err              error
	)

	if subject == consts.TokenTypeRFC8693RefreshToken {
		original.Client = client

		session.SetExpiresAt(oauth2.RefreshToken, time.Now().UTC().Add(10*time.Minute))

		token, signature, err = strategy.GenerateRefreshToken(t.Context(), original)
		require.NoError(t, err)
		require.NoError(t, store.CreateRefreshTokenSession(t.Context(), signature, "", original.Sanitize(nil)))
	} else {
		original.Client = permittingOwner(store.GetClients()["custom-lifespan-client"])

		session.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(10*time.Minute))
		grantFixtureAudience(original)

		token, signature, err = strategy.GenerateAccessToken(t.Context(), original)
		require.NoError(t, err)
		require.NoError(t, store.CreateAccessTokenSession(t.Context(), signature, original.Sanitize(nil)))
	}

	f.request = newLifetimeExchangeRequest(store, subject, token, requested)
	f.request.Client = &oauth2.DefaultRegisteredClient{
		DefaultClient:                             client,
		TokenExchangeRefreshToken:                 true,
		TokenExchangeOwnRefreshToken:              true,
		TokenExchangeRefreshTokenRotationOverride: keep,
	}

	return f
}

func (f *grantPropagation) exchange(t *testing.T) (err error) {
	t.Helper()

	form := f.request.GetRequestForm()

	if form.Get(consts.FormParameterSubjectTokenType) == consts.TokenTypeRFC8693RefreshToken {
		err = f.refresh.HandleTokenEndpointRequest(t.Context(), f.request)
	} else {
		err = f.access.HandleTokenEndpointRequest(t.Context(), f.request)
	}

	if err != nil {
		return err
	}

	if form.Get(consts.FormParameterRequestedTokenType) == consts.TokenTypeRFC8693RefreshToken {
		return f.refresh.PopulateTokenEndpointResponse(t.Context(), f.request, f.response)
	}

	return f.access.PopulateTokenEndpointResponse(t.Context(), f.request, f.response)
}

func (f *grantPropagation) issued(t *testing.T) (sessions []oauth2.GrantManagementSession) {
	t.Helper()

	var (
		requester oauth2.Requester
		err       error
	)

	token := f.response.GetAccessToken()
	require.NotEmpty(t, token)

	if f.request.GetRequestForm().Get(consts.FormParameterRequestedTokenType) == consts.TokenTypeRFC8693RefreshToken {
		requester, err = f.store.GetRefreshTokenSession(t.Context(), f.strategy.RefreshTokenSignature(t.Context(), token), NewDefaultSession())
	} else {
		requester, err = f.store.GetAccessTokenSession(t.Context(), f.strategy.AccessTokenSignature(t.Context(), token), NewDefaultSession())
	}

	require.NoError(t, err)

	sessions = append(sessions, requester.GetSession().(oauth2.GrantManagementSession))

	if refresh, ok := f.response.GetExtra(consts.AccessResponseRefreshToken).(string); ok {
		requester, err = f.store.GetRefreshTokenSession(t.Context(), f.strategy.RefreshTokenSignature(t.Context(), refresh), NewDefaultSession())
		require.NoError(t, err)

		sessions = append(sessions, requester.GetSession().(oauth2.GrantManagementSession))
	}

	return sessions
}

func newGrantExchangeGrant(subjectID string, expires time.Time) *oauth2.Grant {
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	return &oauth2.Grant{
		ID:          grantExchangeID,
		ClientID:    "my-client",
		Subject:     "peter",
		Permissions: oauth2.GrantPermissions{Scopes: []oauth2.GrantScope{{Scope: "read"}}},
		CreatedAt:   at,
		UpdatedAt:   at,
		ExpiresAt:   expires,
		UpdatedBy:   "client",
		Requests:    []oauth2.GrantRequest{{ID: subjectID, Refreshable: true}},
	}
}

type grantExchangePlainStore struct {
	rfc8693ExchangeStore
}

type grantExchangeSpyStore struct {
	rfc8693ExchangeStore

	grants   oauth2.GrantManagementStorage
	calls    int
	afterGet func()
}

func (s *grantExchangeSpyStore) CreateGrant(ctx context.Context, grant *oauth2.Grant) error {
	s.calls++

	return s.grants.CreateGrant(ctx, grant)
}

func (s *grantExchangeSpyStore) GetGrant(ctx context.Context, id string) (*oauth2.Grant, error) {
	s.calls++

	grant, err := s.grants.GetGrant(ctx, id)

	if s.afterGet != nil {
		s.afterGet()
	}

	return grant, err
}

func (s *grantExchangeSpyStore) UpdateGrant(ctx context.Context, grant *oauth2.Grant) error {
	s.calls++

	return s.grants.UpdateGrant(ctx, grant)
}

func (s *grantExchangeSpyStore) DeleteGrant(ctx context.Context, id string) error {
	s.calls++

	return s.grants.DeleteGrant(ctx, id)
}

var _ oauth2.GrantManagementStorage = (*grantExchangeSpyStore)(nil)

type grantExchangeRevokeHook struct {
	fn func()
}

func (h *grantExchangeRevokeHook) run() {
	if fn := h.fn; fn != nil {
		h.fn = nil

		fn()
	}
}

type grantExchangeRevokingMemoryStore struct {
	*storage.MemoryStore

	hook *grantExchangeRevokeHook
}

func (s *grantExchangeRevokingMemoryStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	s.hook.run()

	return s.MemoryStore.RevokeRefreshToken(ctx, requestID)
}

type grantExchangeRevokingHydratingStore struct {
	*storage.HydratingMemoryStore

	hook *grantExchangeRevokeHook
}

func (s *grantExchangeRevokingHydratingStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	s.hook.run()

	return s.HydratingMemoryStore.RevokeRefreshToken(ctx, requestID)
}

type grantExchangePersistingMemoryStore struct {
	*storage.MemoryStore

	hook *grantExchangeRevokeHook
}

func (s *grantExchangePersistingMemoryStore) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	s.hook.run()

	return s.MemoryStore.CreateAccessTokenSession(ctx, signature, request)
}

type grantExchangePersistingHydratingStore struct {
	*storage.HydratingMemoryStore

	hook *grantExchangeRevokeHook
}

func (s *grantExchangePersistingHydratingStore) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	s.hook.run()

	return s.HydratingMemoryStore.CreateAccessTokenSession(ctx, signature, request)
}

type grantExchangeFlow struct {
	ctx      context.Context
	provider oauth2.Provider
	memory   *storage.MemoryStore
}

func newGrantExchangeFlow(t *testing.T, stores func() (any, *storage.MemoryStore), keep bool) *grantExchangeFlow {
	t.Helper()

	store, memory := stores()

	memory.Clients[grantExchangeClientID] = &oauth2.DefaultRegisteredClient{
		TokenExchangeRefreshToken:                 true,
		TokenExchangeOwnAccessToken:               true,
		TokenExchangeOwnRefreshToken:              true,
		TokenExchangeRefreshTokenRotationOverride: keep,
		DefaultClient: &oauth2.DefaultClient{
			ID:            grantExchangeClientID,
			ClientSecret:  oauth2.NewPlainTextClientSecret(grantExchangeSecret),
			RedirectURIs:  []string{grantExchangeRedirectURI},
			ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
			GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken, consts.GrantTypeOAuthTokenExchange},
			Scopes:        []string{"read", consts.ScopeOfflineAccess},
		},
	}

	config := &oauth2.Config{
		Issuer:                    "https://as.example.com",
		GlobalSecret:              []byte("super-duper-secret-that-is-at-least-32-bytes"),
		AccessTokenLifespan:       time.Hour,
		RefreshTokenLifespan:      time.Hour,
		DefaultRequestedTokenType: consts.TokenTypeRFC8693AccessToken,
		RFC8693TokenTypes: map[string]oauth2.RFC8693TokenType{
			consts.TokenTypeRFC8693AccessToken:  &DefaultTokenType{Name: consts.TokenTypeRFC8693AccessToken},
			consts.TokenTypeRFC8693RefreshToken: &DefaultTokenType{Name: consts.TokenTypeRFC8693RefreshToken},
		},
		GrantManagement: &oauth2.GrantManagementConfig{
			Actions:  []oauth2.GrantManagementAction{oauth2.GrantManagementActionCreate, oauth2.GrantManagementActionMerge},
			Endpoint: "https://as.example.com/grants",
		},
	}

	strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	return &grantExchangeFlow{
		ctx:    context.Background(),
		memory: memory,
		provider: compose.Compose(config, store,
			&compose.CommonStrategy{
				CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
				OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(nil, strategy, config),
				Strategy:                   strategy,
			},
			compose.OAuth2AuthorizeExplicitFactory,
			compose.OAuth2RefreshTokenGrantFactory,
			compose.RFC8693TokenExchangeGrantFactory,
			compose.RFC8693AccessTokenTypeFactory,
			compose.RFC8693RefreshTokenTypeFactory,
			compose.RFC8693ActorTokenValidationFactory,
			compose.OAuth2TokenIntrospectionFactory,
			compose.GrantManagementFactory,
		),
	}
}

func (f *grantExchangeFlow) authorize(t *testing.T, merge ...string) (code string) {
	t.Helper()

	return f.authorizeFor(t, "read", "", merge...)
}

func (f *grantExchangeFlow) authorizeFor(t *testing.T, scope, resource string, merge ...string) (code string) {
	t.Helper()

	form := url.Values{
		consts.FormParameterClientID:              {grantExchangeClientID},
		consts.FormParameterResponseType:          {consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:           {grantExchangeRedirectURI},
		consts.FormParameterScope:                 {scope + " offline_access"},
		consts.FormParameterState:                 {"abcdefghijklmnop"},
		consts.FormParameterGrantManagementAction: {"create"},
	}

	if resource != "" {
		form.Set(consts.FormParameterResource, resource)
	}

	if len(merge) != 0 {
		form.Set(consts.FormParameterGrantManagementAction, "merge")
		form.Set(consts.FormParameterGrantID, merge[0])
	}

	requester, err := f.provider.NewAuthorizeRequest(f.ctx, httptest.NewRequest(http.MethodGet, "https://as.example.com/authorize?"+form.Encode(), nil))
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	requester.GrantScope(scope)
	requester.GrantScope(consts.ScopeOfflineAccess)

	for _, value := range requester.GetRequestedResource() {
		requester.GrantResource(value)
	}

	session := NewDefaultSession()
	session.SetSubject("peter")

	responder, err := f.provider.NewAuthorizeResponse(f.ctx, requester, session)
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	require.NotEmpty(t, responder.GetCode())

	return responder.GetCode()
}

func (f *grantExchangeFlow) request(form url.Values) (oauth2.AccessRequester, error) {
	r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	r.SetBasicAuth(grantExchangeClientID, grantExchangeSecret)

	return f.provider.NewAccessRequest(f.ctx, r, NewDefaultSession())
}

func (f *grantExchangeFlow) token(t *testing.T, form url.Values) (response oauth2.AccessResponder, id string) {
	t.Helper()

	request, err := f.request(form)
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	if form.Get(consts.FormParameterGrantType) == consts.GrantTypeOAuthTokenExchange {
		for _, scope := range request.GetRequestedScopes() {
			request.GrantScope(scope)
		}
	}

	response, err = f.provider.NewAccessResponse(f.ctx, request)
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	return response, request.GetID()
}

func (f *grantExchangeFlow) active(token string) bool {
	_, _, err := f.provider.IntrospectToken(f.ctx, token, oauth2.AccessToken, NewDefaultSession())

	return err == nil
}
