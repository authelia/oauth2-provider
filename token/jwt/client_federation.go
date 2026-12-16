// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"authelia.com/provider/oauth2/internal/reflection"
)

// OpenIDFederationRegistrationType returns the client registration type of a client registered through OpenID
// Federation, which it declares through a GetOpenIDFederationRegistrationType method returning 'automatic' or
// 'explicit', or an empty string for a client which is nil or has no such method.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
func OpenIDFederationRegistrationType(client any) (registration string) {
	if c, ok := client.(interface{ GetOpenIDFederationRegistrationType() string }); ok && !reflection.IsNil(client) {
		return c.GetOpenIDFederationRegistrationType()
	}

	return ""
}

func (r *decoratedJARClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.JARClient)
}

func (r *decoratedIDTokenClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.IDTokenClient)
}

func (r *decoratedJARMClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.JARMClient)
}

func (r *decoratedUserInfoClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.UserInfoClient)
}

func (r *decoratedJWTProfileAccessTokenClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.JWTProfileAccessTokenClient)
}

func (r *decoratedIntrospectionClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.IntrospectionClient)
}

func (r *decoratedSecurityEventTokenClient) GetOpenIDFederationRegistrationType() (registration string) {
	return OpenIDFederationRegistrationType(r.SecurityEventTokenClient)
}
