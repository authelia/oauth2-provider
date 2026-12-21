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
// cryptographic key binding and every Credential Offer also need oauth2.CredentialIssuerConfig.Strategy, such as
// compose.NewOpenID4VCIStrategy.
//
// The pre-authorized code grant is disabled by default. Setting oauth2.CredentialIssuerConfig.PreAuthorizedCode and
// registering compose.OpenID4VCIPreAuthorizedCodeFactory enables it. The code of an offer is a bearer credential anyone
// who sees the offer can redeem, so an offer requires a 'tx_code' unless its creator opts out, and the 'tx_code' must
// reach the end user over another channel than the offer. A redeemed code presented again revokes the tokens issued
// from it. oauth2.CredentialIssuerConfig.PreAuthorizedAnonymousAccess additionally accepts token requests without a
// client, which HAIP does not permit.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
package openid4vci
