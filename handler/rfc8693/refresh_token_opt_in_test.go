// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestTokenExchangeRefreshTokenOptIn(t *testing.T) {
	testCases := []struct {
		name      string
		optedIn   bool
		required  []string
		requested string
		online    *bool
		issued    bool
		mode      oauth2.RefreshTokenMode
		err       error
	}{
		{name: "ShouldNotIssueWithAnAccessTokenWithoutOptingIn", requested: consts.TokenTypeRFC8693AccessToken},
		{name: "ShouldIssueWithAnAccessTokenWhenOptedIn", optedIn: true, requested: consts.TokenTypeRFC8693AccessToken, issued: true},
		{name: "ShouldNotIssueWithAnAccessTokenWithoutTheRefreshScope", optedIn: true, required: []string{consts.ScopeOfflineAccess}, requested: consts.TokenTypeRFC8693AccessToken},
		{name: "ShouldRefuseARefreshTokenWithoutOptingIn", requested: consts.TokenTypeRFC8693RefreshToken, err: oauth2.ErrUnauthorizedClient},
		{name: "ShouldIssueARefreshTokenWhenOptedIn", optedIn: true, requested: consts.TokenTypeRFC8693RefreshToken, issued: true},
		{name: "ShouldRefuseARefreshTokenWithoutTheRefreshScope", optedIn: true, required: []string{consts.ScopeOfflineAccess}, requested: consts.TokenTypeRFC8693RefreshToken, err: oauth2.ErrInvalidScope},
		{name: "ShouldIssueOnlineWithAnAccessTokenWhenTheOnlineScopeIsConfigured", optedIn: true, required: []string{consts.ScopeOfflineAccess}, online: new(true), requested: consts.TokenTypeRFC8693AccessToken, issued: true, mode: oauth2.RefreshTokenModeOnline},
		{name: "ShouldNotIssueOnlineWithAnAccessTokenWhenTheOnlineScopeIsNotConfigured", optedIn: true, required: []string{consts.ScopeOfflineAccess}, online: new(false), requested: consts.TokenTypeRFC8693AccessToken},
		{name: "ShouldIssueAnOnlineRefreshTokenWhenTheOnlineScopeIsConfigured", optedIn: true, required: []string{consts.ScopeOfflineAccess}, online: new(true), requested: consts.TokenTypeRFC8693RefreshToken, mode: oauth2.RefreshTokenModeOnline},
		{name: "ShouldRefuseAnOnlineRefreshTokenWhenTheOnlineScopeIsNotConfigured", optedIn: true, required: []string{consts.ScopeOfflineAccess}, online: new(false), requested: consts.TokenTypeRFC8693RefreshToken, err: oauth2.ErrInvalidScope},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				store := sc.newStore()
				config, strategy := newBindingExchangeConfig()
				config.RefreshTokenScopes = []string{}
				config.RFC8693TokenTypes[consts.TokenTypeRFC8693RefreshToken] = &DefaultTokenType{Name: consts.TokenTypeRFC8693RefreshToken}

				client := store.GetClients()["my-client"].(*oauth2.DefaultClient)
				token := chainSubjectToken(t, strategy, store, client, newOptInSubject(), true)

				if tc.online != nil {
					token = mintScopedRefreshToken(t.Context(), strategy, store, client, oauth2.Arguments{oauth2.ScopeOnlineAccess})
				}

				request := newLifetimeExchangeRequest(store, consts.TokenTypeRFC8693RefreshToken, token, tc.requested)
				registered := &oauth2.DefaultRegisteredClient{DefaultClient: client, TokenExchangeRefreshToken: tc.optedIn, TokenExchangeOwnRefreshToken: true}
				request.Client = registered

				access := newLifetimeAccessTokenHandler(config, strategy, store)
				access.RefreshTokenScopes = tc.required

				refresh := newLifetimeRefreshTokenHandler(config, strategy, store)
				refresh.RefreshTokenScopes = []string{}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(refresh.HandleTokenEndpointRequest(t.Context(), request)))

				refresh.RefreshTokenScopes = tc.required

				if tc.online != nil {
					request.GrantScope(oauth2.ScopeOnlineAccess)

					if *tc.online {
						access.RefreshTokenOnlineScopes = []string{oauth2.ScopeOnlineAccess}
						refresh.RefreshTokenOnlineScopes = []string{oauth2.ScopeOnlineAccess}
					}
				}

				response := oauth2.NewAccessResponse()

				var err error

				if tc.requested == consts.TokenTypeRFC8693RefreshToken {
					err = refresh.PopulateTokenEndpointResponse(t.Context(), request, response)
				} else {
					err = access.PopulateTokenEndpointResponse(t.Context(), request, response)
				}

				if tc.err != nil {
					assert.ErrorIs(t, err, tc.err)

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				if tc.issued || tc.requested == consts.TokenTypeRFC8693RefreshToken {
					expected := tc.mode
					if expected == oauth2.RefreshTokenModeNone {
						expected = oauth2.RefreshTokenModeOffline
					}

					assert.Equal(t, expected, request.GetSession().(oauth2.RefreshTokenModeSession).GetRefreshTokenMode())
				} else {
					assert.Equal(t, oauth2.RefreshTokenModeNone, request.GetSession().(oauth2.RefreshTokenModeSession).GetRefreshTokenMode())
				}

				issued := response.GetAccessToken()

				if tc.requested != consts.TokenTypeRFC8693RefreshToken {
					if !tc.issued {
						assert.Empty(t, response.GetExtra(consts.FormParameterRefreshToken))

						return
					}

					issued, _ = response.GetExtra(consts.FormParameterRefreshToken).(string)
				}

				require.NotEmpty(t, issued)

				stored, err := store.GetRefreshTokenSession(t.Context(), strategy.RefreshTokenSignature(t.Context(), issued), NewDefaultSession())
				require.NoError(t, err)

				if tc.mode == oauth2.RefreshTokenModeOnline {
					assert.True(t, stored.GetGrantedScopes().Has(oauth2.ScopeOnlineAccess))
				}

				assert.Equal(t, request.GetSession().(oauth2.RefreshTokenModeSession).GetRefreshTokenMode(), stored.GetSession().(oauth2.RefreshTokenModeSession).GetRefreshTokenMode())
			})
		}
	}
}

func TestCustomJWTIsNotConsumedWhenARefreshTokenIsNotPermitted(t *testing.T) {
	testCases := []struct {
		name    string
		optedIn bool
	}{
		{name: "ShouldNotConsumeWithoutOptingIn"},
		{name: "ShouldConsumeWhenOptedIn", optedIn: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCustomJWTConsumeFixture(t, true)

			request := f.request(url.Values{
				consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693RefreshToken},
				consts.FormParameterSubjectToken:       {f.refreshToken(t)},
				consts.FormParameterActorTokenType:     {"urn:spec:jwt"},
				consts.FormParameterActorToken:         {f.token(t, uuid.New().String())},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693RefreshToken},
			})
			request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: f.client.(*oauth2.DefaultRegisteredClient).DefaultClient, TokenExchangeRefreshToken: tc.optedIn, TokenExchangeOwnRefreshToken: true}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.handle(t, request)))

			err := f.populate(t, request, oauth2.NewAccessResponse())

			if tc.optedIn {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.NotEmpty(t, f.store.TokenExchangeJTIs)

				return
			}

			assert.ErrorIs(t, err, oauth2.ErrUnauthorizedClient)
			assert.Empty(t, f.store.TokenExchangeJTIs)
		})
	}
}

func newOptInSubject() *DefaultSession {
	session := NewDefaultSession()
	session.SetSubject("peter")

	return session
}
