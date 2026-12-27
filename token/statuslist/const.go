// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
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
	// ASVS v5.0.0-15.2.2: Decompression cannot exhaust memory. An inflated list has at most 1 MiB by default.
	DefaultMaxListBytes = 1 << 20

	// DefaultMaxFetchBytes is the default limit of a fetched Status List Token.
	// ASVS v5.0.0-15.2.2: Resource use is bounded. A response has at most 1 MiB by default.
	DefaultMaxFetchBytes = 1 << 20

	// DefaultMaxRedirects is the default number of redirects HTTPFetcher follows. Section 11.4.
	// ASVS v5.0.0-15.2.2, v5.0.0-15.3.2: Redirects are intended here, as the specification has them, and at most three
	// are followed by default.
	DefaultMaxRedirects = 3

	// DefaultMinTTL is the default lower bound of the time a Resolver caches a Status List Token. Section 11.5.
	DefaultMinTTL = time.Minute

	// DefaultMaxTTL is the default upper bound of the time a Resolver caches a Status List Token. Section 11.5.
	DefaultMaxTTL = 24 * time.Hour

	// DefaultMaxEntries is the default number of Status List Tokens a Resolver caches.
	// ASVS v5.0.0-15.2.2: Resource use is bounded. The cache has at most 128 tokens by default.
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

// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: Only approved algorithms on an allowlist verify a token. The default is ES256
// alone.
var defaultSignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256}
