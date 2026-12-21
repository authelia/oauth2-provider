// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

// HAIPProfileClient is a client held to HAIP 1.0 Section 4, being an OpenID4VCI 1.0 Wallet. Such a client is held to
// the rules of FAPI2SecurityProfileClient, with these differences from the FAPI 2.0 Security Profile (HAIP 1.0 Section
// 4). It may also authenticate with 'attest_jwt_client_auth' (HAIP 1.0 Section 4.4.1), so HAIPProfileClientAuthMethods
// replaces FAPI2SecurityProfileClientAuthMethods. Its access tokens must be bound with DPoP, so a request without a
// DPoP proof is refused even when a mutual-TLS certificate is presented; with mutual-TLS enforcement a certificate
// binding may be added to the DPoP binding. Its algorithms are not restricted to FAPI2SecurityProfileSigningAlgValues,
// since HAIP 1.0 Section 7 overrides FAPI 2.0 Security Profile Section 5.4.1 clause 1: the configured algorithm lists
// apply, unless the client is also a FAPI2SecurityProfileClient or the authorization server is held to the FAPI 2.0
// Security Profile. The 'none' algorithm stays refused, as HAIP 1.0 Section 7 replaces only the algorithm list of that
// clause: an unsigned JWT is neither issued to the client, including an encrypted UserInfo Response, nor accepted from
// it, including a Request Object. The 'none' method stays refused because the FAPI 2.0 Security Profile refuses public clients,
// which meets the HAIP 1.0 Section 4.4.1 rule that Issuers MUST require client authentication.
//
// The profile selects no revision of OAuth 2.0 Attestation-Based Client Authentication: a client authenticating with
// an attestation is validated under ClientAttestationConfig.Profile. A deployment targeting the OpenID4VCI 1.0 and
// HAIP 1.0 conformance text, which cites draft 07, sets Profile to ClientAttestationDraft07.
//
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-4
type HAIPProfileClient interface {
	// GetHAIPProfile should return true if this client is held to HAIP 1.0 Section 4.
	GetHAIPProfile() (enabled bool)

	Client
}

// IsHAIPProfileClient returns true if the client is a HAIPProfileClient held to the profile.
func IsHAIPProfileClient(client Client) (enabled bool) {
	c, ok := client.(HAIPProfileClient)

	return ok && c.GetHAIPProfile()
}

// endpointAuthMethodsForProfile returns the client authentication methods permitted to a client held to HAIP 1.0 or
// the FAPI 2.0 Security Profile and the name of the profile.
func endpointAuthMethodsForProfile(client Client) (methods []string, profile string) {
	if IsHAIPProfileClient(client) {
		return HAIPProfileClientAuthMethods, profileNameHAIP
	}

	return FAPI2SecurityProfileClientAuthMethods, profileNameFAPI2
}
