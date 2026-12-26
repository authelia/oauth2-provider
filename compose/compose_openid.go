// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
)

// OpenIDConnectExplicitFactory creates an OpenID Connect explicit ("authorize code flow") grant handler.
//
// **Important note:** You must add this handler *after* you have added an OAuth2 authorize code handler!
func OpenIDConnectExplicitFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &openid.OpenIDConnectExplicitHandler{
		OpenIDConnectRequestStorage:   storage.(openid.OpenIDConnectRequestStorage),
		AuthorizeCodeStrategy:         strategy.(hoauth2.AuthorizeCodeStrategy),
		IDTokenHandleHelper:           newIDTokenHandleHelper(strategy),
		OpenIDConnectRequestValidator: newOpenIDConnectRequestValidator(config, strategy),
		Config:                        config,
	}
}

// OpenIDConnectRefreshFactory creates a handler for refreshing openid connect tokens.
//
// **Important note:** You must add this handler *after* you have added an OAuth2 authorize code handler!
func OpenIDConnectRefreshFactory(config oauth2.Configurator, _ any, strategy any) any {
	return &openid.OpenIDConnectRefreshHandler{
		IDTokenHandleHelper: newIDTokenHandleHelper(strategy),
		Config:              config,
	}
}

// OpenIDConnectImplicitFactory creates an OpenID Connect implicit ("implicit flow") grant handler.
//
// **Important note:** You must add this handler *after* you have added an OAuth2 authorize code handler!
func OpenIDConnectImplicitFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &openid.OpenIDConnectImplicitHandler{
		AuthorizeImplicitGrantTypeHandler: newAuthorizeImplicitGrantTypeHandler(config, storage, strategy),
		Config:                            config,
		IDTokenHandleHelper:               newIDTokenHandleHelper(strategy),
		OpenIDConnectRequestStorage:       storage.(openid.OpenIDConnectRequestStorage),
		OpenIDConnectRequestValidator:     newOpenIDConnectRequestValidator(config, strategy),
	}
}

// OpenIDConnectHybridFactory creates an OpenID Connect hybrid grant handler.
//
// **Important note:** You must add this handler *after* you have added an OAuth2 authorize code handler!
func OpenIDConnectHybridFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &openid.OpenIDConnectHybridHandler{
		AuthorizeExplicitGrantHandler: &hoauth2.AuthorizeExplicitGrantHandler{
			AccessTokenStrategy:   strategy.(hoauth2.AccessTokenStrategy),
			RefreshTokenStrategy:  strategy.(hoauth2.RefreshTokenStrategy),
			AuthorizeCodeStrategy: strategy.(hoauth2.AuthorizeCodeStrategy),
			CoreStorage:           storage.(hoauth2.CoreStorage),
			Config:                config,
		},
		Config:                            config,
		AuthorizeImplicitGrantTypeHandler: newAuthorizeImplicitGrantTypeHandler(config, storage, strategy),
		IDTokenHandleHelper:               newIDTokenHandleHelper(strategy),
		OpenIDConnectRequestStorage:       storage.(openid.OpenIDConnectRequestStorage),
		OpenIDConnectRequestValidator:     newOpenIDConnectRequestValidator(config, strategy),
	}
}

// OpenIDConnectDeviceAuthorizeFactory creates the OpenID Connect 1.0 handler for the RFC 8628 device authorization
// grant, which issues an ID Token when a device code granted the 'openid' scope is redeemed. It MUST be registered
// after RFC8628DeviceAuthorizeTokenFactory and OpenIDConnectKeyBindingUserAuthorizeFactory, and before
// RFC8628UserAuthorizeFactory; Compose panics on the wrong order.
func OpenIDConnectDeviceAuthorizeFactory(config oauth2.Configurator, storage any, strategy any) any {
	return &openid.OpenIDConnectDeviceAuthorizeHandler{
		OpenIDConnectRequestStorage:   storage.(openid.OpenIDConnectRequestStorage),
		OpenIDConnectRequestValidator: newOpenIDConnectRequestValidator(config, strategy),
		CodeTokenEndpointHandler:      newDeviceCodeTokenHandler(config, storage, strategy),
		Config:                        config,
		IDTokenHandleHelper:           newIDTokenHandleHelper(strategy),
	}
}
