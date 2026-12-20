// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwtvc

import (
	"crypto/x509"
	"time"

	"authelia.com/provider/jose"
)

// Policy is the SD-JWT VC verifier policy. The zero value applies HAIP.
type Policy struct {
	// SignatureAlgorithms are the Issuer-signed JWT algorithms permitted. Empty permits ES256. HAIP Section 7.
	SignatureAlgorithms []jose.SignatureAlgorithm

	// HashAlgorithms are the _sd_alg values permitted. Empty permits sha-256. HAIP Section 8.
	HashAlgorithms []string

	// KeyUsages are the extended key usages required of the end-entity certificate. Empty permits any.
	KeyUsages []x509.ExtKeyUsage

	// AllowAnchorInChain permits the trust anchor in the x5c header. HAIP Section 6.1.1.
	AllowAnchorInChain bool

	// AllowSelfSignedLeaf permits a self-signed end-entity certificate. HAIP Section 6.1.1.
	AllowSelfSignedLeaf bool

	// AllowMissingStatusList permits a status claim without status_list. HAIP Section 6.1.
	AllowMissingStatusList bool

	// AllowUncheckedStatus accepts a credential that references a Status List when Verifier.Status is nil. Token
	// Status List Section 8.3.
	AllowUncheckedStatus bool

	// AllowUnresolvedStatus accepts a credential whose status cannot be determined. An index outside the Status List
	// is never accepted. Token Status List Section 8.3.
	AllowUnresolvedStatus bool

	// AcceptedStatuses are the Status List entry values accepted. Empty accepts statuslist.StatusValid only. Token
	// Status List Section 7.
	AcceptedStatuses []uint8

	// UseResolver selects the IssuerKeyResolver instead of x5c for a credential. Nil always selects x5c. The header
	// and payload are unverified, so the choice must rest on verifier configuration and never on what the token states
	// about itself. The header and payload must not be modified. Section 2.5.
	UseResolver func(header, payload map[string]any) bool

	// RequiredClaims are claims that must be present in the processed payload.
	RequiredClaims []string

	// Audience is accepted in an aud claim of the processed payload. RFC 7519 Section 4.1.3.
	Audience string

	// ClockSkew is the tolerance for time claims, as in sdjwt.VerifyOptions.
	ClockSkew time.Duration
}
