// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"errors"
)

const (
	// MediaType is the typ header value of an SD-JWT VC. Section 2.1 and Section 2.2.1.
	MediaType = "dc+sd-jwt"

	// ClaimVCT is the credential type claim. Section 2.2.2.1.
	ClaimVCT = "vct"

	// ClaimVCTIntegrity is the Type Metadata integrity claim. Section 2.2.2.3.
	ClaimVCTIntegrity = "vct#integrity"

	// ClaimAKAVCTs is the additional credential types claim. Section 2.2.2.2.
	ClaimAKAVCTs = "aka_vcts"

	// ClaimStatus is the status claim. Section 2.2.2.3.
	ClaimStatus = "status"

	// MechanismX5C is the IssuerIdentity mechanism of inline X.509 certificates. Section 2.5.
	MechanismX5C = "x5c"

	claimIssuer     = "iss"
	claimNotBefore  = "nbf"
	claimExpires    = "exp"
	claimCNF        = "cnf"
	claimJWK        = "jwk"
	claimStatusList = "status_list"

	headerType = "typ"
	headerX5C  = "x5c"
)

// NonDisclosableClaims are the claims that, with any of their subclaims, must not be included in Disclosures.
// Section 2.2.2.3.
var NonDisclosableClaims = []string{claimIssuer, claimNotBefore, claimExpires, claimCNF, ClaimVCT, ClaimVCTIntegrity, ClaimAKAVCTs, ClaimStatus}

var (
	// ErrType is returned when the typ header is not dc+sd-jwt. Section 2.2.1.
	ErrType = errors.New("sd-jwt vc type is not dc+sd-jwt")

	// ErrMissingVCT is returned when the vct claim is missing or not a non-empty string. Section 2.2.2.1.
	ErrMissingVCT = errors.New("sd-jwt vc vct claim is missing or invalid")

	// ErrInvalidAKAVCTs is returned when aka_vcts is not a non-empty array of strings without the vct value. Section
	// 2.2.2.2.
	ErrInvalidAKAVCTs = errors.New("sd-jwt vc aka_vcts claim is invalid")

	// ErrDisclosedProtectedClaim is returned when a claim that must not be selectively disclosed is in a Disclosure.
	// Section 2.2.2.3.
	ErrDisclosedProtectedClaim = errors.New("sd-jwt vc claim must not be selectively disclosed")

	// ErrReservedClaim is returned when the issuance claims carry a claim set from the Credential fields.
	ErrReservedClaim = errors.New("sd-jwt vc claim is set by the credential")

	// ErrIssuerKey is returned when the Issuer verification key cannot be determined and validated. Section 2.5.
	ErrIssuerKey = errors.New("sd-jwt vc issuer key is invalid")

	// ErrIssuerBinding is returned when the IssuerBinder rejects the Issuer identity. Section 2.5.
	ErrIssuerBinding = errors.New("sd-jwt vc issuer is not bound")

	// ErrStatus is returned when the status claim is invalid. HAIP Section 6.1.
	ErrStatus = errors.New("sd-jwt vc status claim is invalid")

	// ErrStatusUnchecked is returned when the credential references a Status List and no checker is configured.
	// Token Status List Section 8.3.
	ErrStatusUnchecked = errors.New("sd-jwt vc status is not checked")

	// ErrStatusUnresolved is returned when the status of the credential cannot be determined. Token Status List
	// Section 8.3.
	ErrStatusUnresolved = errors.New("sd-jwt vc status could not be determined")

	// ErrStatusNotAccepted is returned when the status of the credential is not an accepted value. Token Status List
	// Section 7.
	ErrStatusNotAccepted = errors.New("sd-jwt vc status is not accepted")

	// ErrHolderBinding is returned when the Holder key for cnf is not a valid public key. Section 2.2.2.3 and HAIP
	// Section 6.1.
	ErrHolderBinding = errors.New("sd-jwt vc holder key is invalid")
)
