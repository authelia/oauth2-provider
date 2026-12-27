// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package compose provides functions to build a Provider from a configuration, a storage, and a set of handler factories.
//
// # Security Profiles
//
// Each supported profile has an Apply function which sets the options it requires on an oauth2.Config, and a Validate
// function which checks any oauth2.Configurator once the provider is composed, returning every setting which does not
// meet the profile and every missing required handler. Neither sets the issuer or chooses signing keys, so call the
// Validate function after composing, passing it the strategy given to Compose where it accepts one, as that strategy is
// otherwise not visible to it.
//
//   - The FAPI 2.0 Security Profile: ApplyFAPI2SecurityProfile and ValidateFAPI2SecurityProfile. A client held to it
//     individually implements oauth2.FAPI2SecurityProfileClient, which ValidateFAPI2SecurityProfileClientSupport and
//     ValidateFAPI2SecurityProfileClient check.
//   - FAPI 1.0 Baseline and Advanced: ApplyFAPI1SecurityProfile and ValidateFAPI1SecurityProfile. A client held to it
//     individually implements oauth2.FAPI1SecurityProfileClient, which ValidateFAPI1SecurityProfileClientSupport and
//     ValidateFAPI1SecurityProfileClient check. A server or client held to both FAPI 1.0 Advanced and the FAPI 2.0
//     Security Profile is restricted to the JWS algorithms both permit.
//   - FAPI 2.0 Message Signing: ApplyFAPI2MessageSigning and ValidateFAPI2MessageSigning, for the parts selected.
//   - The OAuth 2.1 Authorization Framework: ApplyOAuth21Profile and ValidateOAuth21Profile, with
//     ValidateOAuth21ProfileClient for each client registered for the refresh token grant.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html
// See: https://openid.net/specs/fapi-message-signing-2_0-final.html
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18
package compose
