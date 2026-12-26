// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAuthorizationCodeGrantRequiresAnOpenIDConnectSessionForTheOpenIDScope(t *testing.T) {
	type store interface {
		hoauth2.CoreStorage
		hoauth2.TokenRevocationStorage
		openid.OpenIDConnectRequestStorage
	}

	stores := map[string]func() store{
		"MemoryStore":          func() store { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() store { return storage.NewHydratingMemoryStore() },
	}

	testCases := []struct {
		name     string
		scopes   oauth2.Arguments
		session  bool
		expected *oauth2.RFC6749Error
	}{
		{name: "ShouldIssueWithoutAnIDTokenWhenOpenIDWasNotGranted", scopes: oauth2.Arguments{"profile"}},
		{name: "ShouldIssueAnIDTokenWhenTheSessionExists", scopes: oauth2.Arguments{consts.ScopeOpenID}, session: true},
		{name: "ShouldFailWhenOpenIDWasGrantedAndTheSessionIsMissing", scopes: oauth2.Arguments{consts.ScopeOpenID}, expected: oauth2.ErrServerError},
	}

	for name, newStore := range stores {
		for _, tc := range testCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				s := newStore()

				config := &oauth2.Config{
					Issuer:                "https://as.example.com",
					GlobalSecret:          []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
					ScopeStrategy:         oauth2.HierarchicScopeStrategy,
					AudienceStrategy:      oauth2.DefaultAudienceStrategy,
					AccessTokenLifespan:   time.Minute,
					AuthorizeCodeLifespan: time.Minute,
					MinParameterEntropy:   oauth2.MinParameterEntropy,
				}

				core := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

				code := &hoauth2.AuthorizeExplicitGrantHandler{
					CoreStorage:            s,
					TokenRevocationStorage: s,
					AuthorizeCodeStrategy:  core,
					AccessTokenStrategy:    core,
					RefreshTokenStrategy:   core,
					Config:                 config,
				}

				oidc := &openid.OpenIDConnectExplicitHandler{
					OpenIDConnectRequestStorage: s,
					AuthorizeCodeStrategy:       core,
					IDTokenHandleHelper: &openid.IDTokenHandleHelper{
						IDTokenStrategy: &openid.DefaultStrategy{Strategy: &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}, Config: config},
					},
					Config: config,
				}

				config.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{code, oidc}

				require.NoError(t, ValidateHandlerOrder(config))

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				token, signature, err := core.GenerateAuthorizeCode(t.Context(), nil)
				require.NoError(t, err)

				session := openid.NewDefaultSession()
				session.Subject, session.Claims.Subject = "peter", "peter"

				authorize := &oauth2.AuthorizeRequest{
					Request: oauth2.Request{
						ID:           "req-id",
						Client:       client,
						Form:         url.Values{consts.FormParameterRedirectURI: {"https://client.example.com/cb"}},
						GrantedScope: tc.scopes,
						Session:      session,
						RequestedAt:  time.Now().UTC(),
					},
				}

				require.NoError(t, s.CreateAuthorizeCodeSession(t.Context(), signature, authorize))

				if tc.session {
					require.NoError(t, s.CreateOpenIDConnectSession(t.Context(), signature, authorize))
				}

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request: oauth2.Request{
						Client: client,
						Form: url.Values{
							consts.FormParameterAuthorizationCode: {token},
							consts.FormParameterRedirectURI:       {"https://client.example.com/cb"},
						},
						Session:     openid.NewDefaultSession(),
						RequestedAt: time.Now().UTC(),
					},
				}

				provider := &oauth2.Fosite{Store: nil, Config: config}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(code.HandleTokenEndpointRequest(t.Context(), request)))

				response, err := provider.NewAccessResponse(t.Context(), request)

				if tc.expected != nil {
					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.NotEmpty(t, response.GetAccessToken())
				assert.Equal(t, tc.session, response.GetExtra(consts.AccessResponseIDToken) != nil)
			})
		}
	}
}
