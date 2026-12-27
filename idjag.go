// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
)

// IDJAGRelationship is the IdP Authorization Server's record of a client's relationship with a Resource Authorization
// Server, used to issue an Identity Assertion JWT Authorization Grant.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-5
type IDJAGRelationship struct {
	// Issuer is the Resource Authorization Server issuer identifier, issued as the 'aud' claim.
	Issuer string

	// ClientID is the client identifier at the Resource Authorization Server, issued as the 'client_id' claim.
	ClientID string

	// Scopes is the ceiling on the scopes that may be granted.
	Scopes []string

	// Resources is the set of resource indicators that may be requested. When not empty a request without the
	// 'resource' parameter answers invalid_target, so every grant is restricted to some of them, unless
	// IDJAGResourceOptionalProvider.GetIDJAGResourceOptional or IDJAGResourceOptionalClient waives it (Section 4.3.3).
	Resources []string

	// AuthorizationDetailsTypes is the set of RFC 9396 authorization details types that may be granted. Every type
	// when nil, and none when empty.
	AuthorizationDetailsTypes []string

	// SigningAlg is the JWS algorithm used to sign the grant. RS256 when empty. A deployment which publishes
	// 'id_jag_signing_alg_values_supported' MUST list every algorithm in use and RS256 (Section 7.1).
	SigningAlg string

	// ACRValues is the set of Authentication Context Class References of which the 'acr' claim of the grant must be
	// one. Not required when empty.
	ACRValues []string

	// MaxAge is the longest time since the End-User authenticated, measured from the 'auth_time' claim of the grant.
	// Not required when zero.
	MaxAge time.Duration
}

// IDJAGTrustedIssuer is the Resource Authorization Server's trust configuration for an issuer of Identity Assertion JWT
// Authorization Grants. Authorization details in its grants are limited only by the redeeming client's authorization
// details types and the configured type handlers.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
type IDJAGTrustedIssuer struct {
	// Issuer is the issuer identifier matched against the 'iss' claim.
	Issuer string

	// JSONWebKeys is the static key set used to verify grants. It takes precedence over JSONWebKeysURI.
	JSONWebKeys *jose.JSONWebKeySet

	// JSONWebKeysURI is resolved through the configured JWKS fetcher when JSONWebKeys is nil. It SHOULD be the
	// 'jwks_uri' of the RFC 8414 metadata of the issuer (Section 4.4.1).
	JSONWebKeysURI string

	// SigningAlgs is the set of permitted JWS algorithms. RS256 when empty. Only the RS, PS and ES algorithms of RFC 7518
	// verify: symmetric algorithms and 'none' are always rejected, and a grant signed with EdDSA is not recognized as an
	// ID-JAG, so listing EdDSA has no effect.
	SigningAlgs []string

	// MultiTenant marks an issuer whose grants MUST carry a 'tenant' claim that is trusted for the recipient tenant
	// (Section 4.4.1).
	MultiTenant bool

	// Clients is the set of client identifiers permitted to present grants from this issuer. Any client when empty. Any
	// other client presenting a valid grant is answered access_denied (Section 4.4.3).
	Clients []string
}

// IsIDJAGTokenType returns true when typ is the JOSE 'typ' header value of an Identity Assertion JWT Authorization
// Grant, compared case-insensitively with or without the 'application/' prefix per RFC 8725 Section 3.11.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-3.1
func IsIDJAGTokenType(typ string) bool {
	// ASVS v5.0.0-9.2.2: Only the type of an Identity Assertion JWT Authorization Grant matches.
	return strings.EqualFold(typ, consts.JSONWebTokenTypeIDJAG) || strings.EqualFold(typ, "application/"+consts.JSONWebTokenTypeIDJAG)
}
