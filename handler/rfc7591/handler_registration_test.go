// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/storage"
)

func TestClientRegistrationHandlerCreates(t *testing.T) {
	ctx := t.Context()
	handler, _, store := newRegistrationHandler(t)

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		ClientName:    "Example",
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()

	id, ok := values["client_id"].(string)
	require.True(t, ok)
	assert.NotEmpty(t, id)

	secret, ok := values["client_secret"].(string)
	require.True(t, ok)
	assert.NotEmpty(t, secret)

	assert.Equal(t, ClientConfigurationURL(testEndpoint, id), values["registration_client_uri"])

	token, ok := values["registration_access_token"].(string)
	require.True(t, ok)
	assert.NotEmpty(t, token)

	client, err := store.GetClient(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://example.com/cb"}, client.GetRedirectURIs())

	tokenRequester, err := store.GetClientRegistrationTokenSession(ctx, handler.Strategy.ClientRegistrationTokenSignature(ctx, token), &oauth2.DefaultSession{})
	require.NoError(t, err)

	assert.Equal(t, id, tokenRequester.GetClient().GetID())
	assert.Equal(t, oauth2.Arguments{ClientConfigurationURL(testEndpoint, id)}, tokenRequester.GetGrantedAudience())
}

func TestClientRegistrationHandlerOmitsSecretForNoneAuthMethod(t *testing.T) {
	ctx := t.Context()
	handler, config, _ := newRegistrationHandler(t)

	config.RFC7591ClientSecretLifespan = time.Hour
	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            []string{"https://example.com/cb"},
		TokenEndpointAuthMethod: "none",
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	assert.NotContains(t, responder.ToMap(), "client_secret")
	assert.NotContains(t, responder.ToMap(), "client_secret_expires_at")
	assert.True(t, responder.ClientSecretExpiresAt.IsZero())
}

func TestClientRegistrationHandlerDropsUnrecognizedMetadata(t *testing.T) {
	ctx := t.Context()
	handler, config, _ := newRegistrationHandler(t)

	strategy := NewDefaultClientRegistrationMetadataStrategy(config)
	strategy.CustomMetadata = []string{"custom_field"}
	config.RFC7591ClientRegistrationMetadataStrategy = strategy

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            []string{"https://example.com/cb"},
		TokenEndpointAuthMethod: "none",
		Extra: map[string]any{
			"custom_field":     "kept",
			"custom_field#fr":  "garde",
			"tos_uri#de":       "https://example.com/agb",
			"redirect_uris#en": []any{"https://example.com/other"},
			"undeclared":       "dropped",
		},
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	assert.Equal(t, map[string]any{"custom_field": "kept", "custom_field#fr": "garde", "tos_uri#de": "https://example.com/agb"}, requester.Metadata.Extra)

	response := responder.ToMap()

	assert.NotContains(t, response, "undeclared")
	assert.NotContains(t, response, "redirect_uris#en")
	assert.Equal(t, "kept", response["custom_field"])
}

func TestClientRegistrationHandlerRejectsNilMetadata(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationValidators = []oauth2.ClientRegistrationValidator{NewLocalValidator(config)}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, oauth2.NewClientRegistrationRequest(), oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one of the client metadata fields is invalid and the server has rejected this request. The request did not contain any client metadata.")
	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerRunsValidators(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationValidators = []oauth2.ClientRegistrationValidator{NewLocalValidator(config)}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://example.com/cb#frag"},
	}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://example.com/cb#frag' must not contain a fragment component.")
	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerValidatesByDefault(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	require.Nil(t, config.GetRFC7591ClientRegistrationValidators(ctx), "the default path is only exercised while no validators are configured")

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://example.com/cb#frag"},
	}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one or more redirection URIs is invalid. The 'redirect_uris' value 'https://example.com/cb#frag' must not contain a fragment component.")
	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerRejectsSectorIdentifierURIByDefault(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	require.Nil(t, config.GetRFC7591ClientRegistrationValidators(ctx))

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:        []string{"https://example.com/cb"},
		SectorIdentifierURI: testSectorIdentifierURI,
	}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'https://example.com/sector.json' is not supported as it cannot be validated by this authorization server.")
	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerLeavesSectorIdentifierURIToConfiguredValidators(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationValidators = []oauth2.ClientRegistrationValidator{NewLocalValidator(config)}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:        []string{"https://example.com/cb"},
		SectorIdentifierURI: testSectorIdentifierURI,
	}

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse()))
	assert.Len(t, store.Clients, 1)
}

func TestClientRegistrationHandlerHonorsExplicitlyEmptyValidators(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationValidators = []oauth2.ClientRegistrationValidator{}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://example.com/cb#frag"},
	}

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse()))
	assert.Len(t, store.Clients, 1)
}

func TestClientRegistrationHandlerFiltersBeforeValidation(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationValidators = []oauth2.ClientRegistrationValidator{NewLocalValidator(config)}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            []string{"https://example.com/cb"},
		TokenEndpointAuthMethod: "client_secret_basic",
		TLSClientAuthSubjectDN:  "CN=client,O=Example",
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()
	assert.NotContains(t, values, "tls_client_auth_subject_dn")

	id, ok := values["client_id"].(string)
	require.True(t, ok)

	client, err := store.GetClient(ctx, id)
	require.NoError(t, err)

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	require.True(t, ok)
	assert.Empty(t, registered.TLSClientAuthSubjectDN)
}

func TestClientRegistrationHandlerNilStrategy(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationStrategy = nil

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://example.com/cb"},
	}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. No RFC 7591 client registration strategy is configured.")

	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerCompensatingDelete(t *testing.T) {
	ctx := t.Context()
	handler, _, store := newRegistrationHandler(t)

	wrapped := &failingSessionStore{Storage: store}
	handler.Store = wrapped

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs: []string{"https://example.com/cb"},
	}

	responder := oauth2.NewClientRegistrationResponse()

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder)
	require.Error(t, err)
	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. create access token session failed")
	assert.Empty(t, responder.ClientID)
	require.NotEmpty(t, wrapped.createdID)

	_, err = store.GetClient(ctx, wrapped.createdID)
	assert.Error(t, err)

	assert.Empty(t, store.Clients)
}

func TestClientRegistrationHandlerEnforcesScopeCeiling(t *testing.T) {
	ctx := t.Context()
	_, registrar, config, _ := newConfigurationHandler(t)
	config.ScopeStrategy = oauth2.ExactScopeStrategy

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scope:         "openid profile",
	}
	requester.Authenticated = grantableFixture("", oauth2.Arguments{"openid"})

	err := registrar.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())

	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
}

func TestClientRegistrationHandlerRejectsRegistrationScopeInMetadata(t *testing.T) {
	ctx := t.Context()
	handler, config, _ := newRegistrationHandler(t)
	config.ScopeStrategy = oauth2.ExactScopeStrategy

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scope:         "authelia:oauth2:dynamic-client-registration",
	}
	requester.Authenticated = grantableFixture("", oauth2.Arguments{"authelia:oauth2:dynamic-client-registration", "openid"})

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())

	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
}

func TestClientRegistrationHandlerMintedManagementTokenExcludesRegistrationScope(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)
	config.ScopeStrategy = oauth2.ExactScopeStrategy

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scope:         "openid",
	}
	requester.Authenticated = grantableFixture("", oauth2.Arguments{"authelia:oauth2:dynamic-client-registration", "openid"})

	responder := oauth2.NewClientRegistrationResponse()
	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	token := responder.ToMap()["registration_access_token"].(string)

	tokenRequester, err := store.GetClientRegistrationTokenSession(ctx, handler.Strategy.ClientRegistrationTokenSignature(ctx, token), &oauth2.DefaultSession{})
	require.NoError(t, err)

	granted := tokenRequester.GetGrantedScopes()
	assert.NotContains(t, granted, "authelia:oauth2:dynamic-client-registration")
	assert.Contains(t, granted, "openid")
}

func TestClientRegistrationHandlerUnauthenticatedExcludesRegistrationScope(t *testing.T) {
	ctx := t.Context()
	handler, _, store := newRegistrationHandler(t)

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scope:         "authelia:oauth2:dynamic-client-registration openid",
		Audience:      []string{testEndpoint},
	}

	require.Nil(t, requester.GetAuthenticatedRequester())

	responder := oauth2.NewClientRegistrationResponse()
	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()
	assert.Equal(t, "openid", values["scope"])

	client, err := store.GetClient(ctx, values["client_id"].(string))
	require.NoError(t, err)
	assert.NotContains(t, client.GetScopes(), "authelia:oauth2:dynamic-client-registration")
	assert.Contains(t, client.GetScopes(), "openid")

	tokenRequester, err := store.GetClientRegistrationTokenSession(ctx, handler.Strategy.ClientRegistrationTokenSignature(ctx, values["registration_access_token"].(string)), &oauth2.DefaultSession{})
	require.NoError(t, err)
	assert.NotContains(t, tokenRequester.GetGrantedScopes(), "authelia:oauth2:dynamic-client-registration")
}

func TestClientRegistrationHandlerEnforcesAudienceCeiling(t *testing.T) {
	ctx := t.Context()
	handler, _, _ := newRegistrationHandler(t)

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Audience:      []string{"https://ceiling.example.com", "https://outside.example.com"},
	}
	requester.Authenticated = grantableFixtureWithAudience("", nil, oauth2.Arguments{"https://ceiling.example.com"})

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())

	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
}

func TestClientRegistrationHandlerRejectsUnsupportedAuthorizationDetailsType(t *testing.T) {
	ctx := t.Context()
	handler, config, _ := newRegistrationHandler(t)
	config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:              []string{"https://example.com/cb"},
		GrantTypes:                []string{"authorization_code"},
		ResponseTypes:             []string{"code"},
		AuthorizationDetailsTypes: []string{testAuthorizationDetailsTypeUnknown},
	}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())

	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
}

func TestClientRegistrationHandlerPersistsAuthorizationDetailsTypes(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)
	config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:              []string{"https://example.com/cb"},
		GrantTypes:                []string{"authorization_code"},
		ResponseTypes:             []string{"code"},
		AuthorizationDetailsTypes: []string{internal.AuthorizationDetailsTypePaymentInitiation},
	}

	responder := oauth2.NewClientRegistrationResponse()
	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()
	assert.Equal(t, []any{internal.AuthorizationDetailsTypePaymentInitiation}, values["authorization_details_types"])

	client, err := store.GetClient(ctx, values["client_id"].(string))
	require.NoError(t, err)

	restricted, ok := client.(oauth2.AuthorizationDetailsClient)
	require.True(t, ok)
	assert.Equal(t, []string{internal.AuthorizationDetailsTypePaymentInitiation}, restricted.GetAuthorizationDetailsTypes())

	assert.NoError(t, oauth2.ValidateAuthorizationDetailsTypes(ctx, config, client, oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation}}))

	config.AuthorizationDetailsTypeHandlers = append(config.AuthorizationDetailsTypeHandlers, otherTypeHandler{})

	err = oauth2.ValidateAuthorizationDetailsTypes(ctx, config, client, oauth2.AuthorizationDetails{{Type: "other"}})
	assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
}

func TestClientRegistrationHandlerIgnoresAuthorizationDetailsTypesWhenDisabled(t *testing.T) {
	testCases := []struct {
		name  string
		types []string
	}{
		{name: "ShouldIgnorePopulated", types: []string{internal.AuthorizationDetailsTypePaymentInitiation}},
		{name: "ShouldIgnoreEmpty", types: []string{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			handler, _, store := newRegistrationHandler(t)

			requester := oauth2.NewClientRegistrationRequest()
			requester.Metadata = &oauth2.ClientRegistrationMetadata{
				RedirectURIs:              []string{"https://example.com/cb"},
				GrantTypes:                []string{"authorization_code"},
				ResponseTypes:             []string{"code"},
				AuthorizationDetailsTypes: tc.types,
			}

			responder := oauth2.NewClientRegistrationResponse()
			require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

			values := responder.ToMap()
			assert.NotContains(t, values, "authorization_details_types")

			client, err := store.GetClient(ctx, values["client_id"].(string))
			require.NoError(t, err)

			restricted, ok := client.(oauth2.AuthorizationDetailsClient)
			require.True(t, ok)
			assert.Nil(t, restricted.GetAuthorizationDetailsTypes())
		})
	}
}

func TestClientRegistrationHandlerMintsAudienceCeiling(t *testing.T) {
	ctx := t.Context()

	t.Run("ShouldUseSessionCeilingWhenAuthenticated", func(t *testing.T) {
		handler, _, store := newRegistrationHandler(t)

		requester := oauth2.NewClientRegistrationRequest()
		requester.Metadata = &oauth2.ClientRegistrationMetadata{
			RedirectURIs:  []string{"https://example.com/cb"},
			GrantTypes:    []string{"authorization_code"},
			ResponseTypes: []string{"code"},
			Audience:      []string{"https://requested.example.com"},
		}
		requester.Authenticated = grantableFixtureWithAudience("", nil, oauth2.Arguments{"https://ceiling.example.com", "https://requested.example.com"})

		responder := oauth2.NewClientRegistrationResponse()
		require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

		values := responder.ToMap()
		token := values["registration_access_token"].(string)
		id := values["client_id"].(string)

		tokenRequester, err := store.GetClientRegistrationTokenSession(ctx, handler.Strategy.ClientRegistrationTokenSignature(ctx, token), &oauth2.DefaultSession{})
		require.NoError(t, err)
		assert.Equal(t, oauth2.Arguments{ClientConfigurationURL(testEndpoint, id), "https://ceiling.example.com", "https://requested.example.com"}, tokenRequester.GetGrantedAudience())
	})

	t.Run("ShouldFallBackToRequestedAudienceWhenUnauthenticated", func(t *testing.T) {
		handler, _, store := newRegistrationHandler(t)

		requester := oauth2.NewClientRegistrationRequest()
		requester.Metadata = &oauth2.ClientRegistrationMetadata{
			RedirectURIs:  []string{"https://example.com/cb"},
			GrantTypes:    []string{"authorization_code"},
			ResponseTypes: []string{"code"},
			Audience:      []string{"https://requested.example.com"},
		}

		responder := oauth2.NewClientRegistrationResponse()
		require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

		values := responder.ToMap()
		token := values["registration_access_token"].(string)
		id := values["client_id"].(string)

		tokenRequester, err := store.GetClientRegistrationTokenSession(ctx, handler.Strategy.ClientRegistrationTokenSignature(ctx, token), &oauth2.DefaultSession{})
		require.NoError(t, err)

		assert.Equal(t, oauth2.Arguments{ClientConfigurationURL(testEndpoint, id), "https://requested.example.com"}, tokenRequester.GetGrantedAudience())
	})
}

func TestClientRegistrationHandlerIgnoresDisabledFeatureMetadata(t *testing.T) {
	ctx := t.Context()
	handler, _, store := newRegistrationHandler(t)

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:                          []string{"https://example.com/cb"},
		TokenEndpointAuthMethod:               "tls_client_auth",
		TLSClientAuthSubjectDN:                "CN=client,O=Example",
		TLSClientCertificateBoundAccessTokens: true,
		DPoPBoundAccessTokens:                 true,
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()
	assert.NotContains(t, values, "tls_client_auth_subject_dn")
	assert.NotContains(t, values, "tls_client_certificate_bound_access_tokens")
	assert.NotContains(t, values, "dpop_bound_access_tokens")
	assert.NotContains(t, values, "token_endpoint_auth_method")

	secret, ok := values["client_secret"].(string)
	require.True(t, ok)
	assert.NotEmpty(t, secret)

	id := values["client_id"].(string)

	client, err := store.GetClient(ctx, id)
	require.NoError(t, err)

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	require.True(t, ok)

	assert.Empty(t, registered.TLSClientAuthSubjectDN)
	assert.False(t, registered.TLSClientCertificateBoundAccessTokens)
	assert.False(t, registered.DPoPBoundAccessTokens)
	assert.Empty(t, registered.TokenEndpointAuthMethod)
}

func TestClientRegistrationHandlerPropagatesMetadataStrategyError(t *testing.T) {
	ctx := t.Context()
	handler, config, _ := newRegistrationHandler(t)

	config.RFC7591ClientRegistrationMetadataStrategy = &testMetadataStrategy{err: oauth2.ErrInvalidClientMetadata}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{RedirectURIs: []string{"https://example.com/cb"}}

	err := handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
}

func TestClientRegistrationHandlerPersistsClientSecretExpiry(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	config.RFC7591ClientSecretLifespan = time.Hour

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	values := responder.ToMap()

	expiresAt, ok := values["client_secret_expires_at"].(int64)
	require.True(t, ok, "the response must carry client_secret_expires_at, got %#v", values["client_secret_expires_at"])
	require.NotZero(t, expiresAt)

	id, ok := values["client_id"].(string)
	require.True(t, ok)

	client, err := store.GetClient(ctx, id)
	require.NoError(t, err)

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	require.True(t, ok, "got %T", client)

	assert.False(t, registered.ClientSecretExpiresAt.IsZero(),
		"the expiry advertised in the response must be persisted on the client, or the response promises an expiry nothing enforces")
	assert.Equal(t, expiresAt, registered.ClientSecretExpiresAt.Unix())
}

func TestClientRegistrationHandlerReportsRecordedClientIDIssuedAt(t *testing.T) {
	ctx := t.Context()
	handler, config, store := newRegistrationHandler(t)

	issued := time.Now().UTC().Add(-90 * time.Second).Truncate(time.Second)

	config.RFC7591ClientSecretLifespan = time.Hour
	config.RFC7591ClientRegistrationStrategy = &fixedIssuedAtStrategy{DefaultClientRegistrationStrategy: NewDefaultClientRegistrationStrategy(), issued: issued}

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	client, err := store.GetClient(ctx, responder.ClientID)
	require.NoError(t, err)

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	require.True(t, ok, "got %T", client)

	assert.Equal(t, issued, registered.ClientIDIssuedAt)
	assert.Equal(t, registered.ClientIDIssuedAt, responder.ClientIDIssuedAt)
	assert.Equal(t, issued.Add(time.Hour), responder.ClientSecretExpiresAt)
	assert.Equal(t, responder.ClientSecretExpiresAt, registered.ClientSecretExpiresAt)
}

func TestClientRegistrationHandlerRecordsClientIDIssuedAtFromClock(t *testing.T) {
	ctx := context.Background()
	handler, config, store := newRegistrationHandler(t)

	issued := time.Unix(1700000000, 0).UTC()

	config.Clock = registrationFixedClock{now: issued}
	config.RFC7591ClientSecretLifespan = time.Hour

	requester := oauth2.NewClientRegistrationRequest()
	requester.Metadata = &oauth2.ClientRegistrationMetadata{
		RedirectURIs:  []string{"https://example.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
	}

	responder := oauth2.NewClientRegistrationResponse()

	require.NoError(t, handler.HandleRFC7591ClientRegistrationEndpointRequest(ctx, requester, responder))

	client, err := store.GetClient(ctx, responder.ClientID)
	require.NoError(t, err)

	registered, ok := client.(*oauth2.DefaultRegisteredClient)
	require.True(t, ok, "got %T", client)

	assert.Equal(t, issued, registered.ClientIDIssuedAt)
	assert.Equal(t, issued, responder.ClientIDIssuedAt)
	assert.Equal(t, issued.Add(time.Hour), registered.ClientSecretExpiresAt)
}

func newRegistrationHandler(t *testing.T) (*ClientRegistrationHandler, *oauth2.Config, *storage.MemoryStore) {
	t.Helper()

	config := &oauth2.Config{
		GlobalSecret:                          []byte(testGlobalSecret),
		RFC7591ClientRegistrationGlobalSecret: []byte(testRegistrationGlobalSecret),
		EndpointURLs:                          oauth2.EndpointURLs{Registration: testEndpoint},
		RFC7591ClientRegistrationStrategy:     NewDefaultClientRegistrationStrategy(),
		TokenEntropy:                          32,
	}

	withTestCapabilities(config)

	store := storage.NewMemoryStore()

	return &ClientRegistrationHandler{
		Store:    store,
		Strategy: hoauth2.NewHMACCoreStrategy(config, "authelia_%s_"),
		Config:   config,
	}, config, store
}

type failingSessionStore struct {
	Storage

	createdID string
}

func (f *failingSessionStore) CreateClient(ctx context.Context, client oauth2.Client) (err error) {
	f.createdID = client.GetID()

	return f.Storage.CreateClient(ctx, client)
}

func (f *failingSessionStore) CreateClientRegistrationTokenSession(ctx context.Context, signature string, requester oauth2.Requester) (err error) {
	return errTestCreateSessionFailed
}

type fixedIssuedAtStrategy struct {
	*DefaultClientRegistrationStrategy

	issued time.Time
}

func (s *fixedIssuedAtStrategy) NewClient(ctx context.Context, id string, secret oauth2.ClientSecret, metadata *oauth2.ClientRegistrationMetadata) (client oauth2.Client, err error) {
	if client, err = s.DefaultClientRegistrationStrategy.NewClient(ctx, id, secret, metadata); err != nil {
		return nil, err
	}

	client.(*oauth2.DefaultRegisteredClient).ClientIDIssuedAt = s.issued

	return client, nil
}

type otherTypeHandler struct {
	internal.PaymentInitiationTypeHandler
}

func (otherTypeHandler) Type() string {
	return testAuthorizationDetailsTypeOther
}

type registrationFixedClock struct {
	now time.Time
}

func (c registrationFixedClock) Now() time.Time {
	return c.now
}

func (c registrationFixedClock) NowUTC() time.Time {
	return c.now.UTC()
}
