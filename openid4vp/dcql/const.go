// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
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

// reIdentifier is the charset of Credential Query and Claims Query identifiers. OpenID4VP 1.0 Sections 6.1 and 6.3.
var reIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// reInteger is a JSON number with no fraction or exponent. RFC 8259 Section 6.
var reInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
