// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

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
