// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"crypto"
	"time"

	"authelia.com/provider/jose"
)

const (
	// HashSHA256 is the sha-256 hash name, the default and mandatory to support. RFC 9901 Section 4.1.1.
	HashSHA256 = "sha-256"

	// HashSHA384 is the sha-384 hash name from the Named Information Hash Algorithm Registry.
	HashSHA384 = "sha-384"

	// HashSHA512 is the sha-512 hash name from the Named Information Hash Algorithm Registry.
	HashSHA512 = "sha-512"
)

const (
	// ClaimSD is the claim holding the digests of object property Disclosures. RFC 9901 Section 4.2.4.1.
	ClaimSD = "_sd"

	// ClaimSDAlg is the hash algorithm claim. RFC 9901 Section 4.1.1.
	ClaimSDAlg = "_sd_alg"

	// ClaimSDHash is the Key Binding JWT claim binding it to the SD-JWT. RFC 9901 Section 4.3.
	ClaimSDHash = "sd_hash"

	// ArrayElementKey is the key of an array element digest object. RFC 9901 Section 4.2.4.2.
	ArrayElementKey = "..."

	// TypeKeyBinding is the typ of a Key Binding JWT. RFC 9901 Section 4.3.
	TypeKeyBinding = "kb+jwt"
)

const (
	// DefaultKeyBindingMaxAge is the default maximum age of a Key Binding JWT iat. RFC 9901 Section 7.3 step 5.e.
	DefaultKeyBindingMaxAge = 5 * time.Minute

	// DefaultClockSkew is the default tolerance applied to time claims.
	DefaultClockSkew = 10 * time.Second

	// MaxDepth is the maximum nesting depth of objects and arrays in a payload, counted across the Issuer-signed JWT
	// payload and the recursive Disclosures inserted into it.
	MaxDepth = 64

	defaultDecoyMin = 1
	defaultDecoyMax = 4
	maxDecoys       = 64

	saltBytes  = 16
	decoyBytes = 16

	separator = "~"

	base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	claimIssuer    = "iss"
	claimIssuedAt  = "iat"
	claimExpires   = "exp"
	claimNotBefore = "nbf"
	claimAudience  = "aud"
	claimNonce     = "nonce"
	claimCNF       = "cnf"
	claimJWK       = "jwk"

	headerType = "typ"
)

// protectedClaims are the claims that, with any of their subclaims, must not be selectively disclosable. RFC 9901
// Section 9.7.
var protectedClaims = []string{claimIssuer, claimExpires, claimNotBefore, claimCNF}

var (
	hashAlgorithms = map[string]crypto.Hash{
		HashSHA256: crypto.SHA256,
		HashSHA384: crypto.SHA384,
		HashSHA512: crypto.SHA512,
	}

	defaultHashAlgorithms = []string{HashSHA256}

	defaultSignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256}
)
