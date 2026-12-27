// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"net/url"
)

// IsRequestURL checks if the string raw, assuming
// it was received in an HTTP request, is a valid
// URL confirm to RFC 3986.
func IsRequestURL(raw string) bool {
	// ASVS v5.0.0-2.2.1: Input is validated against its expected structure. Only an absolute URI is a request URL.
	if uri, err := url.ParseRequestURI(raw); err != nil {
		return false
	} else {
		return uri.IsAbs()
	}
}
