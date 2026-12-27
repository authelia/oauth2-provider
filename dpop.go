// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
)

// IsValidDPoPJWKThumbprint reports whether jkt is a well-formed 'dpop_jkt' value. Only the encoding can be checked, as
// the thumbprint of a key the client has not yet presented cannot be recomputed.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-10
func IsValidDPoPJWKThumbprint(jkt string) bool {
	// ASVS v5.0.0-2.2.1: The thumbprint must have the length of a SHA-256 hash.
	if len(jkt) != DPoPJWKThumbprintLength {
		return false
	}

	// Decoding covers the base64url alphabet as well as the length, as no other input of this length decodes to a
	// SHA-256 sized digest.
	decoded, err := base64.RawURLEncoding.DecodeString(jkt)

	return err == nil && len(decoded) == sha256.Size
}

// RequestURL reconstructs the RFC 9449 target URI ('htu') from the request, discarding query and fragment. When the
// request did not arrive over TLS directly it falls back to the X-Forwarded-Proto header to determine the scheme;
// deployments MUST therefore ensure that header is set (and any client-supplied value stripped) by a trusted edge
// proxy, otherwise a client could influence the reconstructed htu scheme. Only the first element of a comma separated
// value is used, which is the scheme of the hop closest to the client.
//
// The result is the DPoP 'htu' a proof is compared against, alongside the configured EndpointURLs, and the audience
// required of a bearer credential at an endpoint with no configured audience or URL, including the RFC 7592 client
// configuration endpoint when EndpointURLs.Registration is empty. Set EndpointURLs so audiences do not depend on the
// request.
//
// The path is taken in its escaped form. The decoded (*url.URL).Path would silently turn a percent-encoded delimiter
// in the request target into a real one, so a request to '/token%3Fx=1' would reconstruct as '/token?x=1' and compare
// equal to a proof bound to '/token' once the query is discarded.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.13
func RequestURL(r *http.Request) string {
	scheme := consts.SchemeHTTPS

	if r.TLS == nil {
		// MISS ASVS v5.0.0-4.1.3: A header set by a proxy must not be controlled by the client. The header is used
		// without any check that a trusted proxy set it, so the proxy must overwrite it. This only affects the scheme,
		// and is not used for the endpoints set in EndpointURLs.
		proto, _, _ := strings.Cut(r.Header.Get(consts.HeaderXForwardedProto), ",")

		if proto = strings.TrimSpace(proto); proto != "" {
			scheme = proto
		} else {
			scheme = consts.SchemeHTTP
		}
	}

	// A request with no URL reconstructs to just the scheme and host rather than panicking.
	if r.URL == nil {
		return scheme + "://" + r.Host
	}

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}

	return scheme + "://" + host + r.URL.EscapedPath()
}

// DPoPProof is the validated result of a RFC 9449 DPoP proof JWT.
type DPoPProof struct {
	// Thumbprint is the RFC 7638 base64url SHA-256 JWK Thumbprint (jkt) of the proof's public key.
	Thumbprint string

	// JWK is the public key from the proof's 'jwk' header, of which Thumbprint is the RFC 7638 digest. It is
	// required by OpenID Connect Key Binding 1.0 Section 4, which puts the key itself into the ID Token's 'cnf'
	// claim rather than its thumbprint.
	JWK *jose.JSONWebKey

	// ID is the 'jti' claim.
	ID string

	// Method is the 'htm' claim (the HTTP method).
	Method string

	// URL is the 'htu' claim (the HTTP target URI without query or fragment).
	URL string

	// Nonce is the 'nonce' claim, if present.
	Nonce string

	// AccessTokenHash is the 'ath' claim, if present. Unused on the authorization-server side.
	AccessTokenHash string

	// CodeHash is the 'c_s256' claim, if present. It is defined by OpenID Connect Key Binding 1.0 Section 2.3
	// rather than by RFC 9449, and no RFC 9449 handler reads it; see handler/oidckb.
	CodeHash string

	// IssuedAt is the 'iat' claim.
	IssuedAt time.Time
}

// DPoPProofHolder carries a validated RFC 9449 DPoP proof between the token endpoint binding handlers of a single
// request.
//
// It is deliberately not part of any session. A proof's 'jti', 'iat' and 'nonce' are per-request values, so a session
// field would persist replay detection state with the grant, where it means nothing once the request has ended.
type DPoPProofHolder struct {
	// Proof is the validated proof, or nil when no handler has published one.
	Proof *DPoPProof
}

// PublishDPoPProof records a fully validated proof for the binding handlers that run after the caller in the same
// request.
//
// It does nothing when the context carries no holder, which is every dispatch outside the token endpoint's binding
// phase, because a handler cannot know which phase dispatched it and RFC 9449 handling must not depend on that.
func PublishDPoPProof(ctx context.Context, proof *DPoPProof) {
	if holder, ok := ctx.Value(DPoPProofContextKey).(*DPoPProofHolder); ok && holder != nil {
		holder.Proof = proof
	}
}

// GetDPoPProof returns the proof published for this request, or nil when none was published.
//
// A returned proof has passed every check RFC 9449 Section 5 requires and matched any binding the grant already
// carried; see the publish site in handler/rfc9449.
func GetDPoPProof(ctx context.Context) (proof *DPoPProof) {
	if holder, ok := ctx.Value(DPoPProofContextKey).(*DPoPProofHolder); ok && holder != nil {
		return holder.Proof
	}

	return nil
}

// DPoPStrategy validates DPoP proofs and manages server-provided nonces per RFC 9449.
type DPoPStrategy interface {
	// ValidateDPoPProof parses and validates the compact proof JWT against the request method and url. When
	// requireNonce is true, a valid 'nonce' claim is mandatory. It returns the validated proof or an error that wraps
	// ErrInvalidDPoPProof or ErrUseDPoPNonce. The proof's 'htu' claim may match the url or any non-empty alternate,
	// being the configured URLs of the endpoint.
	ValidateDPoPProof(ctx context.Context, method, url, proof string, requireNonce bool, alternates ...string) (parsed *DPoPProof, err error)

	// NewDPoPNonce issues, persists, and returns a fresh server nonce.
	NewDPoPNonce(ctx context.Context) (nonce string, err error)

	// ValidateDPoPNonce returns nil when the nonce exists and is unexpired, otherwise an error wrapping ErrUseDPoPNonce.
	ValidateDPoPNonce(ctx context.Context, nonce string) (err error)
}

// DPoPNonceExpiryStrategy is the half of the RFC 9449 strategy which reports when a server nonce expires, which an
// endpoint holding a request open needs to answer it while the nonce of its proof is still valid. It is not part of
// DPoPStrategy; *rfc9449.DefaultStrategy implements it, and it is asserted at the point of use.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8
// See: https://www.rfc-editor.org/rfc/rfc9449#section-11.1
type DPoPNonceExpiryStrategy interface {
	// GetDPoPNonceExpiry returns the instant from which ValidateDPoPNonce no longer accepts the nonce. It returns the
	// error ValidateDPoPNonce returns when the nonce is not valid, and the zero time without an error when the nonce
	// is valid but the instant it expires is not known.
	GetDPoPNonceExpiry(ctx context.Context, nonce string) (expiry time.Time, err error)
}

// DPoPResourceStrategy is the resource-server half of the RFC 9449 strategy, which an endpoint accepting an access
// token as a credential needs. It is not part of DPoPStrategy; *rfc9449.DefaultStrategy implements it, and it is
// asserted at the point of use.
type DPoPResourceStrategy interface {
	// ValidateResourceAccess performs the RFC 9449 7.1/7.2 resource-server checks for a DPoP-bound access token. It
	// verifies the token was presented under the DPoP scheme, that the proof covers this request and this token via
	// the 'ath' claim, and that the proof key is the key the token is bound to. The proof 'htu' may equal the request
	// URL or one of the alternates, such as the configured endpoint URL and its mutual TLS alias; empty alternates are
	// ignored.
	ValidateResourceAccess(ctx context.Context, r *http.Request, accessToken, boundJKT string, requireNonce bool, alternates ...string) (parsed *DPoPProof, err error)
}

// DPoPBoundSession is implemented by sessions that can be bound to a DPoP proof-of-possession key.
type DPoPBoundSession interface {
	// SetDPoPJWKThumbprint records the RFC 7638 JWK SHA-256 Thumbprint (jkt) the token is bound to.
	SetDPoPJWKThumbprint(jkt string)

	// GetDPoPJWKThumbprint returns the bound JWK thumbprint, or an empty string when the session is not DPoP bound.
	GetDPoPJWKThumbprint() (jkt string)

	// SetRequestedDPoPJWKThumbprint records the RFC 9449 Section 10 'dpop_jkt' the authentication request carried.
	//
	// Only the authorization and device authorization endpoints record it. The token endpoint must not, because
	// OpenID Connect Key Binding 1.0 Section 2.3 distinguishes a grant whose authentication request asked to be
	// bound from one that merely presented a proof, and SetDPoPJWKThumbprint cannot express that difference: RFC 9449
	// binds an access token to the presented key either way.
	SetRequestedDPoPJWKThumbprint(jkt string)

	// GetRequestedDPoPJWKThumbprint returns the 'dpop_jkt' the authentication request carried, or an empty string
	// when it carried none.
	GetRequestedDPoPJWKThumbprint() (jkt string)

	// SetDPoPPublicKeyJWK records the proof-of-possession public key an ID Token is bound to, as the raw JWK JSON
	// from the proof's 'jwk' header.
	//
	// OpenID Connect Key Binding 1.0 Section 4 requires the key itself in the 'cnf' claim rather than its
	// thumbprint, and a thumbprint is one-way, so the key cannot be recovered from SetDPoPJWKThumbprint's value.
	SetDPoPPublicKeyJWK(jwk []byte)

	// GetDPoPPublicKeyJWK returns the bound public key, or nil when the session is not key bound.
	GetDPoPPublicKeyJWK() (jwk []byte)

	// SetOIDCKeyBindingGranted records that the 'bound_key' scope was granted, so that the ID Tokens of this grant are
	// key bound. It is recorded at the authorization endpoint, and for the device flow the user authorization endpoint,
	// because the token endpoint's binding phase runs before the granted scopes are copied onto the request.
	SetOIDCKeyBindingGranted(granted bool)

	// GetOIDCKeyBindingGranted returns whether the 'bound_key' scope was granted for this grant.
	GetOIDCKeyBindingGranted() (granted bool)
}
