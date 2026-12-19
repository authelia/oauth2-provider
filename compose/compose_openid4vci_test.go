// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/openid4vci"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestOpenID4VCIFactory(t *testing.T) {
	t.Run("ShouldCreateTheAuthorizeHandler", func(t *testing.T) {
		config := newOpenID4VCIConfig()

		handler, ok := OpenID4VCIFactory(config, storage.NewMemoryStore(), nil).(*openid4vci.AuthorizeHandler)

		require.True(t, ok)
		assert.Same(t, config, handler.Config)
	})

	t.Run("ShouldPanicWithoutTheCredentialIssuerConfigProvider", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider", func() {
			OpenID4VCIFactory(openID4VCITestConfigurator{}, storage.NewMemoryStore(), nil)
		})
	})
}

func TestOpenID4VCIPreAuthorizedCodeFactory(t *testing.T) {
	t.Run("ShouldCreateTheTokenHandler", func(t *testing.T) {
		config := newOpenID4VCIConfig()
		store := storage.NewMemoryStore()

		handler, ok := OpenID4VCIPreAuthorizedCodeFactory(config, store, newTestCommonStrategy(config)).(*openid4vci.PreAuthorizedCodeHandler)

		require.True(t, ok)
		assert.Same(t, config, handler.Config)
		assert.Same(t, store, handler.Storage)
		assert.Same(t, store, handler.CoreStorage)
		assert.Same(t, store, handler.TokenRevocationStorage)
		assert.NotNil(t, handler.AccessTokenStrategy)
		assert.NotNil(t, handler.RefreshTokenStrategy)
	})

	t.Run("ShouldRegisterWithTheTokenHandlersOnly", func(t *testing.T) {
		config := newOpenID4VCIConfig()

		_ = Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OpenID4VCIPreAuthorizedCodeFactory)

		require.Len(t, config.TokenEndpointHandlers, 1)
		assert.IsType(t, &openid4vci.PreAuthorizedCodeHandler{}, config.TokenEndpointHandlers[0])
		assert.Empty(t, config.AuthorizeEndpointHandlers)
		assert.Empty(t, config.TokenEndpointBindingHandlers)
	})

	t.Run("ShouldPanicWithoutTheCredentialIssuerConfigProvider", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a configuration implementing oauth2.CredentialIssuerConfigProvider", func() {
			OpenID4VCIPreAuthorizedCodeFactory(openID4VCITestConfigurator{}, storage.NewMemoryStore(), nil)
		})
	})

	t.Run("ShouldPanicWithoutTheCredentialOfferStorage", func(t *testing.T) {
		assert.PanicsWithValue(t, "oauth2: OpenID4VCIPreAuthorizedCodeFactory requires a storage implementing oauth2.CredentialOfferStorage", func() {
			OpenID4VCIPreAuthorizedCodeFactory(newOpenID4VCIConfig(), struct{}{}, nil)
		})
	})
}

func TestComposeOrderOpenID4VCI(t *testing.T) {
	handler, explicit := &openid4vci.AuthorizeHandler{}, &hoauth2.AuthorizeExplicitGrantHandler{}

	assert.NoError(t, ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: oauth2.AuthorizeEndpointHandlers{handler, explicit}}))
	assert.NoError(t, ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: oauth2.AuthorizeEndpointHandlers{handler}}))

	err := ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: oauth2.AuthorizeEndpointHandlers{explicit, handler}})

	require.ErrorIs(t, err, ErrHandlerOrder)
	assert.EqualError(t, err, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeExplicitGrantHandler persists")

	err = ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: oauth2.AuthorizeEndpointHandlers{&hoauth2.AuthorizeImplicitGrantTypeHandler{}, handler}})

	require.ErrorIs(t, err, ErrHandlerOrder)
	assert.EqualError(t, err, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeImplicitGrantTypeHandler (OAuth2AuthorizeImplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeImplicitGrantTypeHandler issues an access token for")

	err = ValidateHandlerOrder(&oauth2.Config{AuthorizeEndpointHandlers: oauth2.AuthorizeEndpointHandlers{&openid.OpenIDConnectHybridHandler{}, handler}})

	require.ErrorIs(t, err, ErrHandlerOrder)
	assert.EqualError(t, err, "oauth2: handlers are registered in an order which does not work: the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the openid.OpenIDConnectHybridHandler (OpenIDConnectHybridFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the openid.OpenIDConnectHybridHandler persists")

	config := newOpenID4VCIConfig()

	assert.Panics(t, func() {
		_ = Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OAuth2AuthorizeExplicitFactory, OpenID4VCIFactory)
	})
}

func TestOpenIDCredentialTokenResponse(t *testing.T) {
	for _, sc := range grantManagementTestStores {
		t.Run(sc.name, func(t *testing.T) {
			store, memory := sc.new()

			config := newOpenID4VCIConfig()

			flow := &grantManagementFlow{
				t:        t,
				ctx:      t.Context(),
				memory:   memory,
				provider: Compose(config, store, newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory, OAuth2TokenIntrospectionFactory),
			}

			registerOpenID4VCIClient(memory)

			requester, err := flow.provider.NewAuthorizeRequest(flow.ctx, newGrantManagementAuthorizeRequest(url.Values{
				consts.FormParameterScope:                []string{"offline_access"},
				consts.FormParameterAuthorizationDetails: []string{`[{"type":"openid_credential","credential_configuration_id":"pid"}]`},
			}))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			requester.GrantScope("offline_access")
			requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

			responder, err := flow.provider.NewAuthorizeResponse(flow.ctx, requester, &oauth2.DefaultSession{Subject: "peter"})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			issued := flow.redeem(responder.GetCode())

			refreshed, err := flow.refresh(grantManagementRefreshToken(t, issued))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			_, introspected, err := flow.provider.IntrospectToken(flow.ctx, refreshed.GetAccessToken(), oauth2.AccessToken, &oauth2.DefaultSession{})
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			expected := []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}}}

			assert.Equal(t, expected, openID4VCIResponseDetails(t, issued))
			assert.Equal(t, expected, openID4VCIResponseDetails(t, refreshed))
			assert.Contains(t, introspected.GetGrantedAudience(), "https://as.example.com")
		})
	}
}

func TestOpenIDCredentialDownscopedRefresh(t *testing.T) {
	pid := map[string]any{"type": "openid_credential", "credential_configuration_id": "pid", "credential_identifiers": []any{"pid"}}
	mdl := map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}}
	derived := map[string]any{"type": "openid_credential", "credential_configuration_id": "mdl", "credential_identifiers": []any{"mdl"}, "derived_from_scope": "mdl_scope"}

	for _, sc := range grantManagementTestStores {
		t.Run(sc.name, func(t *testing.T) {
			t.Run("ShouldDropADerivedDetailAndRestoreItWithTheScope", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope", "mdl_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access pid_scope", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				_, introspected, err := flow.provider.IntrospectToken(flow.ctx, narrowed.GetAccessToken(), oauth2.AccessToken, &oauth2.DefaultSession{})
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				restored, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, narrowed), "offline_access pid_scope mdl_scope", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid, derived}, openID4VCIResponseDetails(t, issued))
				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, narrowed))
				assert.Equal(t, []string{"pid"}, oauth2.CredentialConfigurationIDs(introspected.GetGrantedAuthorizationDetails()))
				assert.Equal(t, []any{pid, derived}, openID4VCIResponseDetails(t, restored))
			})

			t.Run("ShouldKeepExplicitDetails", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"},{"type":"openid_credential","credential_configuration_id":"mdl"}]`, "offline_access", "pid_scope", "mdl_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid, mdl}, openID4VCIResponseDetails(t, narrowed))
			})

			t.Run("ShouldKeepADetailRequestedExplicitlyAndByScope", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope"))

				narrowed, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access", "")
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, issued))
				assert.Equal(t, []any{pid}, openID4VCIResponseDetails(t, narrowed))
			})

			t.Run("ShouldRefuseARequestForADroppedDetail", func(t *testing.T) {
				flow := newOpenID4VCIFlow(t, sc.new)

				issued := flow.redeem(flow.openID4VCIAuthorize(`[{"type":"openid_credential","credential_configuration_id":"pid"}]`, "offline_access", "pid_scope", "mdl_scope"))

				_, err := flow.openID4VCIRefresh(grantManagementRefreshToken(t, issued), "offline_access pid_scope", `[{"type":"openid_credential","credential_configuration_id":"mdl"}]`)

				assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
			})
		})
	}
}

func TestAuthorizationDetailsTypesSupportedOpenIDCredential(t *testing.T) {
	config := newOpenID4VCIConfig()
	config.EndpointURLs = oauth2.EndpointURLs{
		Authorization: "https://as.example.com/authorize",
		Token:         "https://as.example.com/token",
		JWKS:          "https://as.example.com/jwks.json",
	}

	provider := Compose(config, storage.NewMemoryStore(), newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory)

	metadata, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
	require.NoError(t, err)
	require.NotNil(t, metadata.RFC9396RichAuthorizationRequestsMetadata)

	assert.Contains(t, metadata.AuthorizationDetailsTypesSupported, oauth2.AuthorizationDetailsTypeOpenIDCredential)
}

type openID4VCITestConfigurator struct {
	oauth2.Configurator
}

func newOpenID4VCIConfig() *oauth2.Config {
	config := &oauth2.Config{
		Issuer:       "https://as.example.com",
		GlobalSecret: []byte("some-cool-secret-that-is-32bytes"),
		CredentialIssuer: &oauth2.CredentialIssuerConfig{
			Configurations: []*oauth2.CredentialConfiguration{
				{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"},
				{ID: "mdl", Scope: "mdl_scope", VCT: "urn:mdl"},
			},
		},
	}

	config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{
		&oauth2.OpenIDCredentialAuthorizationDetailsTypeHandler{Config: config},
	}

	return config
}

func registerOpenID4VCIClient(memory *storage.MemoryStore) {
	memory.Clients[grantManagementClientID] = &oauth2.DefaultClient{
		ID:            grantManagementClientID,
		ClientSecret:  oauth2.NewPlainTextClientSecret(grantManagementClientSecret),
		RedirectURIs:  []string{grantManagementRedirectURI},
		ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:        []string{"pid_scope", "mdl_scope", "offline_access"},
	}
}

func openID4VCIResponseDetails(t *testing.T, response oauth2.AccessResponder) any {
	t.Helper()

	data, err := json.Marshal(response.ToMap())
	require.NoError(t, err)

	var decoded map[string]any

	require.NoError(t, json.Unmarshal(data, &decoded))

	return decoded[consts.AccessResponseAuthorizationDetails]
}

func newOpenID4VCIFlow(t *testing.T, stores func() (any, *storage.MemoryStore)) *grantManagementFlow {
	t.Helper()

	store, memory := stores()

	config := newOpenID4VCIConfig()

	registerOpenID4VCIClient(memory)

	return &grantManagementFlow{
		t:        t,
		ctx:      t.Context(),
		memory:   memory,
		provider: Compose(config, store, newTestCommonStrategy(config), OpenID4VCIFactory, OAuth2AuthorizeExplicitFactory, OAuth2RefreshTokenGrantFactory, OAuth2TokenIntrospectionFactory),
	}
}

func (f *grantManagementFlow) openID4VCIAuthorize(details string, scopes ...string) (code string) {
	f.t.Helper()

	requester, err := f.provider.NewAuthorizeRequest(f.ctx, newGrantManagementAuthorizeRequest(url.Values{
		consts.FormParameterScope:                []string{strings.Join(scopes, " ")},
		consts.FormParameterAuthorizationDetails: []string{details},
	}))
	require.NoError(f.t, oauth2.ErrorToDebugRFC6749Error(err))

	for _, scope := range scopes {
		requester.GrantScope(scope)
	}

	requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())

	responder, err := f.provider.NewAuthorizeResponse(f.ctx, requester, &oauth2.DefaultSession{Subject: "peter"})
	require.NoError(f.t, oauth2.ErrorToDebugRFC6749Error(err))

	return responder.GetCode()
}

func (f *grantManagementFlow) openID4VCIRefresh(token, scope, details string) (oauth2.AccessResponder, error) {
	f.t.Helper()

	form := url.Values{
		consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
		consts.FormParameterRefreshToken: []string{token},
		consts.FormParameterScope:        []string{scope},
	}

	if details != "" {
		form.Set(consts.FormParameterAuthorizationDetails, details)
	}

	return f.exchange(form)
}
