// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"errors"
	"time"

	"authelia.com/provider/jose"
)

// Status Type values. Section 7.1.
const (
	// StatusValid is the status of a valid Referenced Token.
	StatusValid uint8 = 0x00

	// StatusInvalid is the status of a revoked Referenced Token.
	StatusInvalid uint8 = 0x01

	// StatusSuspended is the status of a temporarily invalid Referenced Token.
	StatusSuspended uint8 = 0x02
)

const (
	// TokenType is the typ header value of a Status List Token. Section 5.1.
	TokenType = "statuslist+jwt" //nolint:gosec // G101: a media type, not a credential.

	// MediaType is the media type of a Status List Token in JWT format. Section 8.1.
	MediaType = "application/statuslist+jwt"
)

const (
	// DefaultMaxListBytes is the default limit of an inflated Status List. Section 11.1.
	DefaultMaxListBytes = 1 << 20

	// DefaultMaxFetchBytes is the default limit of a fetched Status List Token.
	DefaultMaxFetchBytes = 1 << 20

	// DefaultMaxRedirects is the default number of redirects HTTPFetcher follows. Section 11.4.
	DefaultMaxRedirects = 3

	// DefaultMinTTL is the default lower bound of the time a Resolver caches a Status List Token. Section 11.5.
	DefaultMinTTL = time.Minute

	// DefaultMaxTTL is the default upper bound of the time a Resolver caches a Status List Token. Section 11.5.
	DefaultMaxTTL = 24 * time.Hour

	// DefaultMaxEntries is the default number of Status List Tokens a Resolver caches.
	DefaultMaxEntries = 128
)

const (
	claimSubject        = "sub"
	claimIssuedAt       = "iat"
	claimExpires        = "exp"
	claimNotBefore      = "nbf"
	claimTTL            = "ttl"
	claimStatusList     = "status_list"
	claimBits           = "bits"
	claimList           = "lst"
	claimAggregationURI = "aggregation_uri"
	claimIndex          = "idx"
	claimURI            = "uri"

	headerType = "typ"
	headerX5C  = "x5c"

	schemeHTTPS = "https"

	headerAccept      = "Accept"
	headerContentType = "Content-Type"
	headerLocation    = "Location"

	// maxExactFloat is the largest integer a float64 holds exactly. RFC 8259 Section 6.
	maxExactFloat = 1 << 53

	// readChunk is the initial buffer size of a bounded read.
	readChunk = 512
)

var defaultSignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256}

var (
	// ErrInvalidBits is returned when bits is not 1, 2, 4 or 8. Section 4.1.
	ErrInvalidBits = errors.New("status list bits must be 1, 2, 4 or 8")

	// ErrInvalidList is returned when lst is not the base64url-encoded ZLIB compressed byte array. Section 4.2.
	ErrInvalidList = errors.New("status list is invalid")

	// ErrListTooLarge is returned when an inflated Status List exceeds the size limit. Section 11.1.
	ErrListTooLarge = errors.New("status list exceeds the size limit")

	// ErrIndexOutOfBounds is returned when an index is outside the Status List. Section 8.3.
	ErrIndexOutOfBounds = errors.New("status list index is out of bounds")

	// ErrInvalidStatus is returned when a status value does not fit the bits of the Status List. Section 7.
	ErrInvalidStatus = errors.New("status value does not fit the status list bits")

	// ErrInvalidReference is returned when the status_list reference is invalid. Section 6.2.
	ErrInvalidReference = errors.New("status list reference is invalid")

	// ErrTokenInvalid is returned when a Status List Token is invalid. Section 5.1 and Section 8.3.
	ErrTokenInvalid = errors.New("status list token is invalid")

	// ErrSubjectMismatch is returned when the sub claim differs from the uri of the reference. Section 8.3.
	ErrSubjectMismatch = errors.New("status list token subject does not match the reference uri")

	// ErrExpired is returned when the Status List Token is expired. Section 8.3.
	ErrExpired = errors.New("status list token is expired")

	// ErrStale is returned when the Status List Token is older than the local freshness policy. Section 8.3.
	ErrStale = errors.New("status list token is older than the permitted age")

	// ErrFetch is returned when the Status List Token cannot be retrieved. Section 8.1 and Section 8.2.
	ErrFetch = errors.New("status list token could not be fetched")

	// ErrUnchecked is returned by Check when a Referenced Token names a Status List and no checker is configured.
	// Section 8.3.
	ErrUnchecked = errors.New("status list reference is not checked")

	// ErrUnresolved is returned by Check when the status of a Referenced Token cannot be determined. Section 8.3.
	ErrUnresolved = errors.New("status could not be determined")

	// ErrNotAccepted is returned by Check when the status of a Referenced Token is not an accepted value. Section 7.
	ErrNotAccepted = errors.New("status is not accepted")

	// ErrSigningKey is returned when the Status List Token signing key or chain fails the issuer checks. HAIP 1.0
	// Section 6.1.
	ErrSigningKey = errors.New("status list token signing key is invalid")
)
