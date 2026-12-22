// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"errors"
	"regexp"
)

const (
	// FormatSDJWTVC is the Credential Format Identifier of IETF SD-JWT VC. OpenID4VP 1.0 Appendix B.3.1.
	FormatSDJWTVC = "dc+sd-jwt"

	// AuthorityTypeAKI is the Trusted Authorities Query type of the Authority Key Identifier. OpenID4VP 1.0 Section
	// 6.1.1.1.
	AuthorityTypeAKI = "aki"

	// AuthorityTypeOpenIDFederation is the Trusted Authorities Query type of an OpenID Federation 1.0 Entity
	// Identifier. OpenID4VP 1.0 Section 6.1.1.3.
	AuthorityTypeOpenIDFederation = "openid_federation"

	// MetaVCTValues is the SD-JWT VC parameter of the meta object of a Credential Query. OpenID4VP 1.0 Appendix B.3.5.
	MetaVCTValues = "vct_values"
)

const (
	jsonWhitespace = " \t\r\n"
	jsonNull       = "null"
)

// SDJWTVC is the IETF SD-JWT VC format "dc+sd-jwt". OpenID4VP 1.0 Appendix B.3.
var SDJWTVC Format = &sdJWTVC{}

var (
	// ErrInvalidQuery is returned when a DCQL query does not meet OpenID4VP 1.0 Section 6.
	ErrInvalidQuery = errors.New("dcql query is invalid")

	// ErrFormatMismatch is returned when a credential is not of the format of the Credential Query. OpenID4VP 1.0
	// Section 6.1.
	ErrFormatMismatch = errors.New("dcql credential format does not match the credential query")

	// ErrTypeMismatch is returned when a credential is not of a type the Credential Query allows. OpenID4VP 1.0
	// Appendix B.3.5.
	ErrTypeMismatch = errors.New("dcql credential type does not match the credential query")

	// ErrAuthorityMismatch is returned when a credential matches none of the trusted_authorities of the Credential
	// Query. OpenID4VP 1.0 Section 6.1.1.
	ErrAuthorityMismatch = errors.New("dcql credential does not match the trusted authorities of the credential query")

	// ErrClaimMissing is returned when a claim the Credential Query requests is absent. OpenID4VP 1.0 Section 6.4.1.
	ErrClaimMissing = errors.New("dcql credential is missing a requested claim")

	// ErrClaimValueMismatch is returned when a requested claim matches none of the values of its Claims Query.
	// OpenID4VP 1.0 Section 6.3.
	ErrClaimValueMismatch = errors.New("dcql credential claim does not match the requested values")

	// ErrClaimSetsUnsatisfied is returned when a credential satisfies no option of claim_sets. OpenID4VP 1.0 Section
	// 6.4.1.
	ErrClaimSetsUnsatisfied = errors.New("dcql credential satisfies no claim set of the credential query")

	// ErrHolderBindingRequired is returned when the Credential Query requires Cryptographic Holder Binding and the
	// presentation has none. OpenID4VP 1.0 Section 6.1.
	ErrHolderBindingRequired = errors.New("dcql credential query requires cryptographic holder binding")

	// ErrNotSatisfied is returned when the accepted presentations do not satisfy the query. OpenID4VP 1.0 Section
	// 6.4.2.
	ErrNotSatisfied = errors.New("dcql query is not satisfied by the presented credentials")
)

// reIdentifier is the charset of Credential Query and Claims Query identifiers. OpenID4VP 1.0 Sections 6.1 and 6.3.
var reIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// reInteger is a JSON number with no fraction or exponent. RFC 8259 Section 6.
var reInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
