// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestStoreIsNotGivenAUsableAuthorizationCodeOrToken(t *testing.T) {
	const (
		clientID    = "stored-credentials-client"
		redirectURI = "https://client.example.com/cb"
		verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)

	testCases := []struct {
		name         string
		responseType string
	}{
		{name: "ShouldPassAuthorizationCodeFlow", responseType: consts.ResponseTypeAuthorizationCodeFlow},
		{name: "ShouldPassHybridFlow", responseType: consts.ResponseTypeHybridFlowIDToken},
	}

	stores := []struct {
		name string
		new  func() (store any, memory *storage.MemoryStore)
	}{
		{name: "MemoryStore", new: func() (any, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return store, store
		}},
		{name: "HydratingMemoryStore", new: func() (any, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return store, store.MemoryStore
		}},
	}

	for _, s := range stores {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store, memory := s.new()

				memory.Clients[clientID] = &oauth2.DefaultClient{
					ID:            clientID,
					Public:        true,
					RedirectURIs:  []string{redirectURI},
					ResponseTypes: []string{tc.responseType},
					GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeImplicit, consts.GrantTypeRefreshToken},
					Scopes:        []string{consts.ScopeOpenID, consts.ScopeOffline},
				}

				config := &oauth2.Config{GlobalSecret: []byte("some-secret-thats-random-some-secret-thats-random-")}

				key := gen.MustRSAKey()
				signer := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

				provider := Compose(config, store, &CommonStrategy{
					CoreStrategy:               NewOAuth2HMACStrategy(config),
					OpenIDConnectTokenStrategy: &openid.DefaultStrategy{Strategy: signer, Config: config},
					Strategy:                   signer,
				},
					OAuth2AuthorizeExplicitFactory,
					OAuth2RefreshTokenGrantFactory,
					OpenIDConnectExplicitFactory,
					OpenIDConnectHybridFactory,
					OAuth2PKCEFactory,
				)

				query := url.Values{
					consts.FormParameterClientID:            {clientID},
					consts.FormParameterResponseType:        {tc.responseType},
					consts.FormParameterRedirectURI:         {redirectURI},
					consts.FormParameterScope:               {consts.ScopeOpenID + " " + consts.ScopeOffline},
					consts.FormParameterState:               {"abcdefghijklmnop"},
					consts.FormParameterNonce:               {"qrstuvwxyzabcdef"},
					consts.FormParameterCodeChallenge:       {challenge},
					consts.FormParameterCodeChallengeMethod: {"S256"},
				}

				authorize, err := provider.NewAuthorizeRequest(t.Context(), httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+query.Encode(), nil))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				authorize.GrantScope(consts.ScopeOpenID)
				authorize.GrantScope(consts.ScopeOffline)

				session := openid.NewDefaultSession()
				session.Subject, session.Claims.Subject = "peter", "peter"

				authorized, err := provider.NewAuthorizeResponse(t.Context(), authorize, session)
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				code := authorized.GetCode()
				require.NotEmpty(t, code)
				require.Len(t, memory.IDSessions, 1)

				assertNotStored(t, memory, code)

				form := url.Values{
					consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
					consts.FormParameterClientID:          {clientID},
					consts.FormParameterAuthorizationCode: {code},
					consts.FormParameterRedirectURI:       {redirectURI},
					consts.FormParameterCodeVerifier:      {verifier},
				}

				access, err := provider.NewAccessRequest(t.Context(), testTokenHTTPRequest(form, "", nil), openid.NewDefaultSession())
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				response, err := provider.NewAccessResponse(t.Context(), access)
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				refresh, _ := response.GetExtra(consts.AccessResponseRefreshToken).(string)

				require.NotEmpty(t, refresh)
				assert.NotEmpty(t, response.GetExtra(consts.AccessResponseIDToken))
				assert.Empty(t, memory.IDSessions)

				assertNotStored(t, memory, code, response.GetAccessToken(), refresh)
			})
		}
	}
}

func assertNotStored(t *testing.T, memory *storage.MemoryStore, credentials ...string) {
	t.Helper()

	stored := map[string]any{}

	for key, value := range memory.AuthorizeCodes {
		stored["authorization code session "+key] = value.Requester
	}

	for key, value := range memory.RefreshTokens {
		stored["refresh token session "+key] = value.Requester
	}

	for name, sessions := range map[string]map[string]oauth2.Requester{
		"PKCE": memory.PKCES, "OpenID Connect": memory.IDSessions, "access token": memory.AccessTokens,
	} {
		for key, value := range sessions {
			stored[name+" session "+key] = value
		}
	}

	require.NotEmpty(t, stored)

	for key, value := range stored {
		data, err := json.Marshal(value)
		require.NoError(t, err)

		for _, credential := range credentials {
			require.NotEmpty(t, credential)
			assert.NotContains(t, key, credential)
			assert.NotContains(t, string(data), credential)
		}
	}
}
