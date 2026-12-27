// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc8628"
	"authelia.com/provider/oauth2/token/jwt"
)

// Factory is the signature of the functions that build a handler from a configurator, a storage, and a strategy.
type Factory func(config oauth2.Configurator, storage any, strategy any) any

// Compose takes a config, a storage, a strategy and handlers to instantiate an Provider:
//
//	 import "authelia.com/provider/oauth2/compose"
//
//	 // var storage = new(MyFositeStorage)
//	 var config = Config {
//	 	AccessTokenLifespan: time.Minute * 30,
//			// check Config for further configuration options
//	 }
//
//	 var strategy = NewOAuth2HMACStrategy(config)
//
//	 var oauth2Provider = Compose(
//	 	config,
//			storage,
//			strategy,
//			NewOAuth2AuthorizeExplicitHandler,
//			OAuth2ClientCredentialsGrantFactory,
//			// for a complete list refer to the docs of this package
//	 )
//
// Compose makes use of any types in order to be able to handle a all types of stores, strategies and handlers.
//
// Compose also registers the RFC9207ResponseModeParameterHandler, so the 'iss' authorization response parameter is
// returned whenever Issuer is set and DisableAuthorizationServerIdentification is not.
func Compose(config *oauth2.Config, storage any, strategy any, factories ...Factory) oauth2.Provider {
	f := oauth2.New(storage.(oauth2.Storage), config)
	for _, factory := range factories {
		handler := factory(config, storage, strategy)
		register(&config.AuthorizeEndpointHandlers, handler)
		register(&config.AuthorizeEndpointBindingHandlers, handler)
		register(&config.TokenEndpointHandlers, handler)
		register(&config.TokenEndpointBindingHandlers, handler)
		register(&config.TokenIntrospectionHandlers, handler)
		register(&config.RevocationHandlers, handler)
		register(&config.PushedAuthorizeEndpointHandlers, handler)
		register(&config.RFC8628DeviceAuthorizeEndpointHandlers, handler)
		register(&config.RFC8628DeviceAuthorizeEndpointBindingHandlers, handler)
		register(&config.BackChannelAuthenticationEndpointHandlers, handler)
		register(&config.BackChannelAuthenticationEndpointBindingHandlers, handler)
		register(&config.BackChannelAuthenticationDecisionHandlers, handler)
		register(&config.RFC8628UserAuthorizeEndpointHandlers, handler)
		register(&config.RFC7591ClientRegistrationEndpointHandlers, handler)
		register(&config.RFC7592ClientConfigurationEndpointHandlers, handler)
	}

	// The 'iss' authorization response parameter is returned by default as a mix-up attack defense; it is omitted when
	// Issuer is empty or DisableAuthorizationServerIdentification is set.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.1
	// See: https://www.rfc-editor.org/rfc/rfc9207#section-2
	// ASVS v5.0.0-10.2.2: clients need a defence against mix-up attacks, so the 'iss' authorization response parameter
	// is returned.
	config.ResponseModeParameterHandlers.Append(&oauth2.RFC9207ResponseModeParameterHandler{Config: config})

	// The 'session_state' authorization response parameter is returned when SessionStateStrategy is set.
	//
	// See: https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions
	config.ResponseModeParameterHandlers.Append(&oauth2.SessionStateResponseModeParameterHandler{Config: config})

	// ASVS v5.0.0-16.5.3: a control which can not work must not fail open, so handlers in an order which skips a check
	// stop the provider from starting.
	if err := ValidateHandlerOrder(config); err != nil {
		panic(err)
	}

	// ASVS v5.0.0-16.5.3: a control which can not work must not fail open, so signed authorization responses without an
	// issuer stop the provider from starting.
	if err := ValidateJWTSecuredAuthorizeResponseMode(config); err != nil {
		panic(err)
	}

	return f
}

// ComposeAllEnabled returns a oauth2 instance with all OAuth2 and OpenID Connect handlers enabled, except the resource
// owner password credentials grant, which must not be used, and the implicit and hybrid flows, which return tokens in
// the authorization response and should not be used. Compose OAuth2ResourceOwnerPasswordCredentialsFactory,
// OAuth2AuthorizeImplicitFactory, OpenIDConnectImplicitFactory or OpenIDConnectHybridFactory explicitly with Compose to
// enable them.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.4
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.2
// See: https://www.rfc-editor.org/rfc/rfc10017#section-7.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-10.1
func ComposeAllEnabled(config *oauth2.Config, storage any, key any) oauth2.Provider {
	keyGetter := func(context.Context) (any, error) {
		return key, nil
	}

	strategy := &jwt.DefaultStrategy{
		Config: config,
		// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved signatures may be used, and this helper signs with RS256,
		// which is RSA PKCS#1 v1.5; use Compose with another jwt.Issuer to sign with ES256 or PS256.
		Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
	}

	return Compose(
		config,
		storage,
		&CommonStrategy{
			CoreStrategy:               NewOAuth2HMACStrategy(config),
			OpenIDConnectTokenStrategy: NewOpenIDConnectStrategy(keyGetter, strategy, config),
			Strategy:                   strategy,
		},
		// ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the implicit and 'password' grants must no longer be used, so their
		// handlers are left out of this list.
		OAuth2AuthorizeExplicitFactory,
		OAuth2AuthorizeNoneFactory,
		OAuth2ClientCredentialsGrantFactory,
		OAuth2RefreshTokenGrantFactory,
		RFC8628DeviceAuthorizeFactory,
		RFC8628DeviceAuthorizeTokenFactory,

		RFC7523AssertionGrantFactory,

		RFC8693TokenExchangeGrantFactory,
		RFC8693AccessTokenTypeFactory,
		RFC8693RefreshTokenTypeFactory,
		RFC8693IDTokenTypeFactory,
		RFC8693CustomJWTTypeFactory,
		IDJAGIssueFactory,
		RFC8693ActorTokenValidationFactory,

		OpenIDConnectExplicitFactory,
		OpenIDConnectRefreshFactory,
		OpenIDConnectDeviceAuthorizeFactory,
		RFC8628UserAuthorizeFactory,

		OAuth2TokenIntrospectionFactory,
		// ASVS v5.0.0-10.4.9: refresh tokens and reference access tokens must be revocable, which this handler does for
		// the client.
		OAuth2TokenRevocationFactory,

		// ASVS v5.0.0-10.4.6: authorization code interception must be mitigated, which this handler does by verifying
		// PKCE.
		OAuth2PKCEFactory,
		// ASVS v5.0.0-10.4.13: Level 3 requires pushed authorization requests, which this handler supports.
		PushedAuthorizeHandlerFactory,

		RFC7591ClientRegistrationFactory,
		RFC7592ClientConfigurationFactory,

		DPoPAuthorizeFactory,
		DPoPDeviceAuthorizeFactory,
		// ASVS v5.0.0-10.4.14: Level 3 requires sender-constrained access tokens, which this handler issues when DPoP
		// is enabled.
		DPoPTokenFactory,
		IDJAGRedeemFactory,
		// ASVS v5.0.0-10.4.14: Level 3 requires sender-constrained access tokens, which this handler issues when mutual
		// TLS is enabled.
		RFC8705Factory,
	)
}

func register[H any](list interface{ Append(H) }, handler any) {
	if h, ok := handler.(H); ok {
		list.Append(h)
	}
}

func newHandleHelper(config oauth2.Configurator, storage any, strategy any) *hoauth2.HandleHelper {
	return &hoauth2.HandleHelper{
		AccessTokenStrategy: strategy.(hoauth2.AccessTokenStrategy),
		AccessTokenStorage:  storage.(hoauth2.AccessTokenStorage),
		Config:              config,
	}
}

func newAuthorizeImplicitGrantTypeHandler(config oauth2.Configurator, storage any, strategy any) *hoauth2.AuthorizeImplicitGrantTypeHandler {
	return &hoauth2.AuthorizeImplicitGrantTypeHandler{
		AccessTokenStrategy: strategy.(hoauth2.AccessTokenStrategy),
		AccessTokenStorage:  storage.(hoauth2.AccessTokenStorage),
		Config:              config,
	}
}

func newDeviceCodeTokenHandler(config oauth2.Configurator, storage any, strategy any) *rfc8628.DeviceCodeTokenHandler {
	return &rfc8628.DeviceCodeTokenHandler{
		Strategy: strategy.(rfc8628.CodeStrategy),
		Storage:  storage.(rfc8628.Storage),
		Config:   config,
	}
}

func newIDTokenHandleHelper(strategy any) *openid.IDTokenHandleHelper {
	return &openid.IDTokenHandleHelper{
		IDTokenStrategy: strategy.(openid.OpenIDConnectTokenStrategy),
	}
}

func newOpenIDConnectRequestValidator(config oauth2.Configurator, strategy any) *openid.OpenIDConnectRequestValidator {
	return openid.NewOpenIDConnectRequestValidator(strategy.(jwt.Strategy), config)
}
