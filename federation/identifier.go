// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ValidateEntityIdentifier returns an ErrInvalidRequest unless the identifier is a URL which uses the https scheme, has
// a host component and has no query or fragment component, as Section 1.2 requires.
//
// This package also refuses an identifier which has a userinfo component, one with a host which has a character
// which is not ASCII, a percent-encoded octet or an IPv6 zone, one with a port which is empty or is not a number from
// 1 to 65535, and one which is not written as the net/url package serializes it, such as one with an upper case
// scheme or a path which is not percent-encoded. The case of the host is not compared.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func ValidateEntityIdentifier(id string) (err error) {
	var u *url.URL

	if u, err = url.Parse(id); err != nil {
		return ErrInvalidRequest.WithDescription("The Entity Identifier is not a URL.").WithCause(err)
	}

	switch {
	// ASVS v5.0.0-12.3.1, v5.0.0-1.2.2: Connections are encrypted, and only safe URL schemes are permitted. An Entity
	// Identifier, from which URLs are requested, uses https.
	case u.Scheme != schemeHTTPS:
		return ErrInvalidRequest.WithDescription("The Entity Identifier does not use the https scheme.")
	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs. An Entity Identifier
	// has a plain ASCII host and a port in range, and has no userinfo, query or fragment.
	case u.Hostname() == "":
		return ErrInvalidRequest.WithDescription("The Entity Identifier has no host component.")
	case u.User != nil:
		return ErrInvalidRequest.WithDescription("The Entity Identifier has a userinfo component.")
	case !isPlainHost(u.Host):
		return ErrInvalidRequest.WithDescription("The Entity Identifier has a host component which is not ASCII without percent-encoding.")
	case !hasValidPort(u):
		return ErrInvalidRequest.WithDescription("The Entity Identifier has a port which is not a number from 1 to 65535.")
	case u.RawQuery != "" || u.ForceQuery:
		return ErrInvalidRequest.WithDescription("The Entity Identifier has a query component.")
	case strings.Contains(id, "#"):
		return ErrInvalidRequest.WithDescription("The Entity Identifier has a fragment component.")
	// ASVS v5.0.0-1.5.3: URL parsers behave consistently. An identifier which is not in its serialized form is refused,
	// so that comparing strings compares Entities.
	case u.String() != id:
		return ErrInvalidRequest.WithDescription("The Entity Identifier is not written in its serialized form '%s': the scheme must be lower case and the path percent-encoded.", u.String())
	}

	return nil
}

func isPlainHost(host string) (plain bool) {
	for i := range len(host) {
		// ASVS v5.0.0-1.3.6, v5.0.0-1.5.3: Dangerous characters are refused before a URL is used, and parsers agree on
		// it. A host has no space, control character, percent-encoding or character beyond ASCII.
		if c := host[i]; c <= ' ' || c >= utf8.RuneSelf || c == '%' {
			return false
		}
	}

	return true
}

func hasValidPort(u *url.URL) (valid bool) {
	port := u.Port()

	if port == "" {
		return !strings.HasSuffix(u.Host, ":")
	}

	// ASVS v5.0.0-1.4.2: Range validation prevents integer overflows. A port fits 16 bits and is not 0.
	number, err := strconv.ParseUint(port, 10, 16)

	return err == nil && number != 0
}

// IsEntityIdentifier reports whether the identifier passes ValidateEntityIdentifier.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func IsEntityIdentifier(id string) (ok bool) {
	return ValidateEntityIdentifier(id) == nil
}

// ConfigurationURL returns the location of the Entity Configuration of the Entity Identifier, which is the identifier
// without one trailing "/" followed by WellKnownPath.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func ConfigurationURL(id string) (location string, err error) {
	if err = ValidateEntityIdentifier(id); err != nil {
		return "", err
	}

	return strings.TrimSuffix(id, "/") + WellKnownPath, nil
}
