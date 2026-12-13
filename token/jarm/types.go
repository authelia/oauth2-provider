// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jarm

import (
	"context"
	"time"

	"authelia.com/provider/oauth2/token/jwt"
)

// Configurator is the configuration required to generate JWT Secured Authorization Responses.
type Configurator interface {
	// GetIssuer returns the issuer identifier of the authorization server.
	GetIssuer(ctx context.Context) (issuer string)
	// GetJWTSecuredAuthorizeResponseModeStrategy returns the jwt.Strategy which encodes the response.
	GetJWTSecuredAuthorizeResponseModeStrategy(ctx context.Context) jwt.Strategy
	// GetJWTSecuredAuthorizeResponseModeLifespan returns how long the response is valid.
	GetJWTSecuredAuthorizeResponseModeLifespan(ctx context.Context) time.Duration
}

// SignedResponseAlgValuesProvider is optionally implemented by the Configurator to restrict the JWS algorithms which
// may sign a response. A Configurator which does not implement it permits every algorithm. The oauth2.Configurator
// requires it.
type SignedResponseAlgValuesProvider interface {
	// GetAuthorizationSignedResponseAlgValues returns the JWS algorithms which may sign a response, or nil for every
	// algorithm.
	GetAuthorizationSignedResponseAlgValues(ctx context.Context) (algs []string)
}

// Client is the client metadata required to generate JWT Secured Authorization Responses.
type Client interface {
	// GetID returns the client ID.
	GetID() (id string)

	// IsPublic returns true if the client has the public client type.
	IsPublic() (public bool)

	// GetAuthorizationSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements of the
	// JWT-secured Authorization Response Method (JARM) specifications. If unspecified the other available parameters
	// will be utilized to select an appropriate key.
	GetAuthorizationSignedResponseKeyID() (kid string)

	// GetAuthorizationSignedResponseAlg is equivalent to the 'authorization_signed_response_alg' client metadata
	// value which determines the JWS [RFC7515] alg algorithm JWA [RFC7518] REQUIRED for signing authorization
	// responses. If this is specified, the response will be signed using JWS and the configured algorithm. The
	// algorithm none is not allowed. The default, if omitted, is RS256.
	GetAuthorizationSignedResponseAlg() (alg string)

	// GetAuthorizationEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements of
	// the JWT-secured Authorization Response Method (JARM) specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetAuthorizationEncryptedResponseKeyID() (kid string)

	// GetAuthorizationEncryptedResponseAlg is equivalent to the 'authorization_encrypted_response_alg' client metadata
	// value which determines the JWE [RFC7516] alg algorithm JWA [RFC7518] REQUIRED for encrypting authorization
	// responses. If both signing and encryption are requested, the response will be signed then encrypted, with the
	// result being a Nested JWT, as defined in JWT [RFC7519]. The default, if omitted, is that no encryption is
	// performed.
	GetAuthorizationEncryptedResponseAlg() (alg string)

	// GetAuthorizationEncryptedResponseEnc is equivalent to the 'authorization_encrypted_response_enc' client
	// metadata value which determines the JWE [RFC7516] enc algorithm JWA [RFC7518] REQUIRED for encrypting
	// authorization responses. If authorization_encrypted_response_alg is specified, the default for this value is
	// A128CBC-HS256. When authorization_encrypted_response_enc is included, authorization_encrypted_response_alg MUST
	// also be provided.
	GetAuthorizationEncryptedResponseEnc() (alg string)
}

// OpenIDSession is a session that carries ID Token headers and claims.
type OpenIDSession interface {
	// IDTokenHeaders returns the ID Token headers.
	IDTokenHeaders() *jwt.Headers
	// IDTokenClaims returns the ID Token claims.
	IDTokenClaims() *jwt.IDTokenClaims
}

// JWTSessionContainer is a session that carries JWT headers and claims.
type JWTSessionContainer interface {
	// GetJWTHeader returns the JWT headers.
	GetJWTHeader() *jwt.Headers
	// GetJWTClaims returns the JWT claims container.
	GetJWTClaims() jwt.JWTClaimsContainer
}
