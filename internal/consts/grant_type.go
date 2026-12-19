// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package consts

// Grant Type strings.
const (
	GrantTypeImplicit                         = valueImplicit
	GrantTypeRefreshToken                     = valueRefreshToken
	GrantTypeAuthorizationCode                = "authorization_code"
	GrantTypeClientCredentials                = "client_credentials"
	GrantTypeResourceOwnerPasswordCredentials = valuePassword
	GrantTypeOAuthJWTBearer                   = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	GrantTypeOAuthJWTDPoP                     = "urn:ietf:params:oauth:grant-type:jwt-dpop"
	GrantTypeOAuthDeviceCode                  = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTypeOAuthTokenExchange               = "urn:ietf:params:oauth:grant-type:token-exchange"
	GrantTypeOpenIDCIBA                       = "urn:openid:params:grant-type:ciba"
	GrantTypeOAuthPreAuthorizedCode           = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
)

// Authorization grant profile identifiers.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-11.2
const (
	GrantProfileIDJAG = "urn:ietf:params:oauth:grant-profile:id-jag"
)

// Refresh token expiration type identifiers.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03#section-8
const (
	RefreshTokenExpirationTypeAuthorization = "authorization"
	RefreshTokenExpirationTypeTokenTimeout  = "token_timeout"
)
