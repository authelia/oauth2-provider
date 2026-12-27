// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"slices"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	oauth2jwt "authelia.com/provider/oauth2/token/jwt"
)

// IsIDJAGAssertion returns true when the JOSE 'typ' header of assertion identifies an Identity Assertion JWT
// Authorization Grant, which this handler leaves to the handler for that profile.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
func IsIDJAGAssertion(assertion string) bool {
	token, err := jwt.ParseSigned(assertion, slices.Concat(oauth2jwt.SignatureAlgorithms, oauth2jwt.MLDSASignatureAlgorithms))
	if err != nil {
		return false
	}

	for _, header := range token.Headers {
		// ASVS v5.0.0-9.2.2: A token must be of the correct type for its purpose. An Identity Assertion JWT
		// Authorization Grant is recognized by its 'typ' header, so it is not accepted by the wrong handler.
		if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); oauth2.IsIDJAGTokenType(typ) {
			return true
		}
	}

	return false
}

func isAuthenticatedClient(client oauth2.Client) bool {
	return client != nil && len(client.GetID()) != 0
}
