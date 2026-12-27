// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"fmt"
	"strings"
)

// SDJWT is an SD-JWT, or an SD-JWT+KB when KeyBindingJWT is set, in the compact serialization. RFC 9901 Section 4.
type SDJWT struct {
	// IssuerSignedJWT is the Issuer-signed JWT.
	IssuerSignedJWT string

	// Disclosures are the Disclosures in serialization order.
	Disclosures []*Disclosure

	// KeyBindingJWT is the Key Binding JWT of an SD-JWT+KB.
	KeyBindingJWT string
}

// Parse parses the compact serialization of an SD-JWT or SD-JWT+KB without verifying it. RFC 9901 Section 4.
func Parse(compact string) (sdjwt *SDJWT, err error) {
	parts := strings.Split(compact, separator)

	if len(parts) < 2 {
		return nil, fmt.Errorf("%w: missing '~' separator", ErrMalformed)
	}

	// ASVS v5.0.0-1.5.3: Input is parsed consistently. The issuer-signed JWT has exactly three base64url segments.
	if !isCompactJWT(parts[0]) {
		return nil, fmt.Errorf("%w: issuer-signed JWT is not a compact JWS", ErrMalformed)
	}

	sdjwt = &SDJWT{IssuerSignedJWT: parts[0], KeyBindingJWT: parts[len(parts)-1]}

	// ASVS v5.0.0-1.5.3: Input is parsed consistently. The key binding JWT has exactly three base64url segments.
	if sdjwt.KeyBindingJWT != "" && !isCompactJWT(sdjwt.KeyBindingJWT) {
		return nil, fmt.Errorf("%w: key binding JWT is not a compact JWS", ErrMalformed)
	}

	for i, encoded := range parts[1 : len(parts)-1] {
		if encoded == "" {
			return nil, fmt.Errorf("%w: disclosure %d is empty", ErrMalformed, i)
		}

		disclosure, err := DecodeDisclosure(encoded)
		if err != nil {
			return nil, fmt.Errorf("disclosure %d: %w", i, err)
		}

		sdjwt.Disclosures = append(sdjwt.Disclosures, disclosure)
	}

	return sdjwt, nil
}

// Compact returns the SD-JWT without any Key Binding JWT: the Issuer-signed JWT and each Disclosure, each followed
// by '~'. This is also the input of sd_hash. RFC 9901 Section 4 and Section 4.3.1.
func (s *SDJWT) Compact() string {
	var builder strings.Builder

	builder.WriteString(s.IssuerSignedJWT)
	builder.WriteString(separator)

	for _, disclosure := range s.Disclosures {
		builder.WriteString(disclosure.Encoded)
		builder.WriteString(separator)
	}

	return builder.String()
}

// String returns the compact serialization including the Key Binding JWT, if any.
func (s *SDJWT) String() string {
	return s.Compact() + s.KeyBindingJWT
}

// isCompactJWT reports whether value is three non-empty base64url segments. RFC 9901 Section 4 ABNF.
func isCompactJWT(value string) bool {
	segments := strings.Split(value, ".")

	if len(segments) != 3 {
		return false
	}

	for _, segment := range segments {
		if segment == "" || !isBase64URL(segment) {
			return false
		}
	}

	return true
}

// isBase64URL reports whether value contains only base64url alphabet characters. RFC 9901 Section 4 ABNF.
func isBase64URL(value string) bool {
	return strings.Trim(value, base64URLAlphabet) == ""
}
