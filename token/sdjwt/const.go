// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"crypto"
	"errors"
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
	// ErrMalformed is returned for an SD-JWT that does not follow the format of RFC 9901 Section 4.
	ErrMalformed = errors.New("sd-jwt is malformed")

	// ErrInvalidDisclosure is returned for a Disclosure that is not a valid array, or is used in the wrong position.
	// RFC 9901 Section 4.2 and Section 7.1 step 3.
	ErrInvalidDisclosure = errors.New("sd-jwt disclosure is invalid")

	// ErrDuplicateDigest is returned when a digest is encountered more than once. RFC 9901 Section 7.1 step 4.
	ErrDuplicateDigest = errors.New("sd-jwt digest appears more than once")

	// ErrUnreferencedDisclosure is returned when a Disclosure is not referenced by a digest. RFC 9901 Section 7.1
	// step 5.
	ErrUnreferencedDisclosure = errors.New("sd-jwt disclosure is not referenced")

	// ErrClaimNameConflict is returned when a disclosed claim name already exists. RFC 9901 Section 7.1 step 3.
	ErrClaimNameConflict = errors.New("sd-jwt disclosed claim name already exists")

	// ErrReservedClaimName is returned when the claim name _sd or ... is used outside conveying digests. RFC 9901
	// Section 4.1 and Section 4.2.1.
	ErrReservedClaimName = errors.New("sd-jwt claim name is reserved")

	// ErrHashAlgorithm is returned for an unknown or disallowed hash algorithm. RFC 9901 Section 7.1 step 2.d.
	ErrHashAlgorithm = errors.New("sd-jwt hash algorithm is not supported")

	// ErrSignature is returned when the Issuer-signed JWT cannot be verified or signed. RFC 9901 Section 7.1 step 2.
	ErrSignature = errors.New("sd-jwt issuer signature is invalid")

	// ErrIssuerKey is returned when the key verifying the Issuer-signed JWT cannot be determined. RFC 9901 Section
	// 7.1 step 2.c.
	ErrIssuerKey = errors.New("sd-jwt issuer key could not be determined")

	// ErrType is returned when the typ header is not an accepted type. RFC 9901 Section 9.11.
	ErrType = errors.New("sd-jwt type is not accepted")

	// ErrClaimsInvalid is returned when a validity-controlling claim rejects the SD-JWT. RFC 9901 Section 7.1 step 6.
	ErrClaimsInvalid = errors.New("sd-jwt claims are invalid")

	// ErrRequiredClaim is returned when a claim required by the verifier is missing. RFC 9901 Section 7.1 step 6.
	ErrRequiredClaim = errors.New("sd-jwt required claim is missing")

	// ErrKeyBindingRequired is returned when Key Binding is required and no Key Binding JWT is present. RFC 9901
	// Section 7.3 step 2.
	ErrKeyBindingRequired = errors.New("sd-jwt key binding is required")

	// ErrKeyBindingUnexpected is returned when an SD-JWT is expected and a Key Binding JWT is present. RFC 9901
	// Section 4 and Section 7.2.
	ErrKeyBindingUnexpected = errors.New("sd-jwt key binding is not expected")

	// ErrKeyBindingInvalid is returned when the Key Binding JWT is invalid. RFC 9901 Section 7.3 step 5.
	ErrKeyBindingInvalid = errors.New("sd-jwt key binding is invalid")

	// ErrKeyBindingNonce is returned with ErrKeyBindingInvalid when the nonce of the Key Binding JWT does not match.
	// RFC 9901 Section 7.3 step 5.f.
	ErrKeyBindingNonce = errors.New("sd-jwt key binding nonce does not match")

	// ErrHolderKey is returned when the Holder public key cannot be determined. RFC 9901 Section 4.1.2.
	ErrHolderKey = errors.New("sd-jwt holder key is invalid")

	// ErrNotSelectable is returned when a disclosable claims path pointer selects no claim during issuance.
	ErrNotSelectable = errors.New("sd-jwt disclosable claim does not exist")

	// ErrInvalidDecoyPolicy is returned when the decoy range is negative, inverted or above 64.
	ErrInvalidDecoyPolicy = errors.New("sd-jwt decoy policy is invalid")

	// ErrProtectedClaim is returned when a claim critical for evaluating the SD-JWT validity is made selectively
	// disclosable. RFC 9901 Section 9.7.
	ErrProtectedClaim = errors.New("sd-jwt claim must not be selectively disclosable")
)

var (
	hashAlgorithms = map[string]crypto.Hash{
		HashSHA256: crypto.SHA256,
		HashSHA384: crypto.SHA384,
		HashSHA512: crypto.SHA512,
	}

	defaultHashAlgorithms = []string{HashSHA256}

	defaultSignatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256}
)
