// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package openid4vci implements the handlers of the OpenID for Verifiable Credential Issuance 1.0 Credential Issuer,
// co-located with the authorization server.
//
// The Credential Issuer is disabled by default. Setting oauth2.Config.CredentialIssuer, registering
// oauth2.OpenIDCredentialAuthorizationDetailsTypeHandler in oauth2.Config.AuthorizationDetailsTypeHandlers, and
// registering compose.OpenID4VCIFactory before compose.OAuth2AuthorizeExplicitFactory,
// compose.OAuth2AuthorizeImplicitFactory and compose.OpenIDConnectHybridFactory enables it. A configuration requiring
// cryptographic key binding also needs oauth2.CredentialIssuerConfig.Strategy, such as compose.NewOpenID4VCIStrategy.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
package openid4vci
