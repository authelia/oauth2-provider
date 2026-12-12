// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"regexp"
)

var (
	// RegexSpecificationVSCHAR matches a non-empty string of VSCHAR, the ASCII characters %x20-7E, being the visible
	// characters and the space.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationVSCHAR = regexp.MustCompile(`^[\x20-\x7E]+$`)

	// RegexSpecificationNQCHAR matches a non-empty string of NQCHAR, the ASCII characters %x21 / %x23-5B / %x5D-7E,
	// being the visible characters other than the quotation mark and the backslash.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationNQCHAR = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

	// RegexSpecificationNQSCHAR matches a non-empty string of NQSCHAR, the ASCII characters %x20-21 / %x23-5B /
	// %x5D-7E, being the NQCHAR characters and the space.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationNQSCHAR = regexp.MustCompile(`^[\x20\x21\x23-\x5B\x5D-\x7E]+$`)
)
