// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"errors"
)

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
