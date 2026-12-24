// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/token/jwt"
)

// RFC 8693 (OAuth 2.0 Token Exchange) factory functions.
//
// The factories MUST be registered in the order declared by RFC8693TokenExchangeFactories. The grant handler writes
// the RFC 8693 Section 4.1 'act' claim onto the session before a token type handler issues the token, and the actor
// token validation handler enforces the Section 4.4 'may_act' claim on the actor token the token type handlers
// populate:
//
//	1. RFC8693TokenExchangeGrantFactory       (grant + act-claim writer; FIRST)
//	2. RFC8693AccessTokenTypeFactory          (token-type handlers; any order among themselves)
//	3. RFC8693RefreshTokenTypeFactory
//	4. RFC8693IDTokenTypeFactory
//	5. RFC8693CustomJWTTypeFactory
//	   IDJAGIssueFactory                      (optional; ID-JAG token type handler)
//	   RFC8693TxnTokenTypeFactory             (optional; Transaction Token type handler; after every other token type)
//	6. RFC8693ActorTokenValidationFactory     (may_act validator; LAST)
//
// Any of the token type factories may be omitted as long as the relative order of the rest is preserved.

// RFC8693TokenExchangeGrantFactory creates the request-validation + act-claim writer for the OAuth 2.0 Token
// Exchange grant. It MUST be registered FIRST in the RFC 8693 chain so the act claim is set before any token-type
// handler issues a token.
func RFC8693TokenExchangeGrantFactory(config oauth2.Configurator, _ any, _ any) any {
	return &rfc8693.TokenExchangeGrantHandler{
		Config:           config.(oauth2.RFC8693ConfigProvider),
		ScopeStrategy:    config.GetScopeStrategy(context.Background()),
		AudienceStrategy: config.GetAudienceStrategy(context.Background()),
		ResourceStrategy: config.GetResourceStrategy(context.Background()),
	}
}

// RFC8693AccessTokenTypeFactory creates the handler that exchanges to an opaque OAuth 2.0 access token. Pulls
// AccessToken/RefreshToken lifespans from the configurator at construction time. The storage must implement
// hoauth2.TokenRevocationStorage, which rotates a refresh token 'subject_token' when a refresh token is issued with the
// access token.
func RFC8693AccessTokenTypeFactory(config oauth2.Configurator, storage any, strategy any) any {
	ctx := context.Background()

	return &rfc8693.AccessTokenTypeHandler{
		Config:                   config.(oauth2.RFC8693ConfigProvider),
		AccessTokenLifespan:      config.GetAccessTokenLifespan(ctx),
		RefreshTokenLifespan:     config.GetRefreshTokenLifespan(ctx),
		RefreshTokenScopes:       config.GetRefreshTokenScopes(ctx),
		RefreshTokenOnlineScopes: config.GetRefreshTokenOnlineScopes(ctx),
		ScopeStrategy:            config.GetScopeStrategy(ctx),
		AudienceStrategy:         config.GetAudienceStrategy(ctx),
		ResourceStrategy:         config.GetResourceStrategy(ctx),
		CoreStrategy:             strategy.(hoauth2.CoreStrategy),
		Storage:                  storage.(rfc8693.Storage),

		TokenRevocationStorage: storage.(hoauth2.TokenRevocationStorage),
	}
}

// RFC8693RefreshTokenTypeFactory creates the handler that exchanges to a refresh token. Refuses to issue when the
// client is not registered for the refresh_token grant type or when the granted scopes do not include any of the
// configured RefreshTokenScopes or RefreshTokenOnlineScopes (see RFC8693RefreshTokenTypeFactory's gating logic in
// handler/rfc8693/refresh_token_type_handler.go). The storage must implement hoauth2.TokenRevocationStorage, which
// revokes the grant of a replayed refresh token as the refresh_token grant does.
func RFC8693RefreshTokenTypeFactory(config oauth2.Configurator, storage any, strategy any) any {
	ctx := context.Background()

	return &rfc8693.RefreshTokenTypeHandler{
		Config:                   config.(oauth2.RFC8693ConfigProvider),
		RefreshTokenLifespan:     config.GetRefreshTokenLifespan(ctx),
		RefreshTokenScopes:       config.GetRefreshTokenScopes(ctx),
		RefreshTokenOnlineScopes: config.GetRefreshTokenOnlineScopes(ctx),
		ScopeStrategy:            config.GetScopeStrategy(ctx),
		AudienceStrategy:         config.GetAudienceStrategy(ctx),
		ResourceStrategy:         config.GetResourceStrategy(ctx),
		CoreStrategy:             strategy.(hoauth2.CoreStrategy),
		Storage:                  storage.(rfc8693.Storage),
		TokenRevocationStorage:   storage.(hoauth2.TokenRevocationStorage),
	}
}

// RFC8693IDTokenTypeFactory creates the handler that exchanges to an OpenID Connect ID token. The ValidationStrategy
// is the new openid.DefaultIDTokenValidationStrategy wired to the same jwt.Strategy used for issuance, so a
// token signed by this AS can be decoded and verified end-to-end.
func RFC8693IDTokenTypeFactory(config oauth2.Configurator, storage any, strategy any) any {
	jwtStrategy := strategy.(jwt.Strategy)

	return &rfc8693.IDTokenTypeHandler{
		Config:             config,
		Strategy:           jwtStrategy,
		IssueStrategy:      strategy.(openid.OpenIDConnectTokenStrategy),
		ValidationStrategy: &openid.DefaultIDTokenValidationStrategy{Strategy: jwtStrategy},
		Storage:            storage.(rfc8693.Storage),
	}
}

// RFC8693CustomJWTTypeFactory creates the handler that exchanges to a JWT of an implementer-registered type.
// Custom JWT types are configured on oauth2.Config.RFC8693TokenTypes as *rfc8693.JWTType entries.
func RFC8693CustomJWTTypeFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &rfc8693.CustomJWTTypeHandler{
		Config:   config.(oauth2.RFC8693ConfigProvider),
		Strategy: strategy.(jwt.Strategy),
		Storage:  storage.(rfc8693.Storage),
	}
}

// RFC8693TxnTokenTypeFactory creates the handler that issues a Transaction Token. It is not part of
// RFC8693TokenExchangeFactories, so a server registers it, and a rfc8693.TxnTokenType on
// oauth2.Config.RFC8693TokenTypes, to accept the requested_token_type of a Transaction Token. It MUST be registered
// after every other token type factory and before RFC8693ActorTokenValidationFactory. The strategy must implement
// jwt.Strategy, and the factory panics otherwise. The storage should implement rfc8693.TxnTokenStorage, without which
// a request presenting a subject token that carries no scopes is refused, and must implement rfc8693.CustomJWTStorage
// when a token type sets ValidateJTI.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens-11#section-11.2
func RFC8693TxnTokenTypeFactory(config oauth2.Configurator, storage any, strategy any) any {
	store, _ := storage.(rfc8693.TxnTokenStorage)
	jti, _ := storage.(rfc8693.CustomJWTStorage)

	return &rfc8693.TxnTokenTypeHandler{
		Config:     config,
		Strategy:   strategy.(jwt.Strategy),
		Storage:    store,
		JTIStorage: jti,
	}
}

// RFC8693ActorTokenValidationFactory creates the handler that enforces the RFC 8693 Section 4.4 'may_act' authorization
// constraint on delegation requests. It MUST be registered LAST in the RFC 8693 chain so the token-type handlers
// have populated session.ActorToken before this handler reads it.
func RFC8693ActorTokenValidationFactory(_ oauth2.Configurator, _ any, _ any) any {
	return &rfc8693.ActorTokenValidationHandler{}
}

// RFC8693TokenExchangeFactories returns the RFC 8693 Token Exchange factories in their required registration order.
// Pass them as the trailing variadic arguments to Compose:
//
//	provider := compose.Compose(
//	    config,
//	    storage,
//	    strategy,
//	    // ... other factories ...
//	    compose.RFC8693TokenExchangeFactories()...,
//	)
//
// See the package-level documentation on the rfc8693 factories above for the rationale behind the ordering
// constraint.
func RFC8693TokenExchangeFactories() []Factory {
	return []Factory{
		RFC8693TokenExchangeGrantFactory,
		RFC8693AccessTokenTypeFactory,
		RFC8693RefreshTokenTypeFactory,
		RFC8693IDTokenTypeFactory,
		RFC8693CustomJWTTypeFactory,
		RFC8693ActorTokenValidationFactory,
	}
}
