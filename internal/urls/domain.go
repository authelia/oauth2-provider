// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// RegistrableDomain returns the domain by which what is done for the host of the URL is counted: its registrable
// domain, the host itself when it has none, an IPv4 address itself, and the /48 prefix of an IPv6 address. It is empty
// for a value which is not a URL.
func RegistrableDomain(raw string) (domain string) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	host := Hostname(parsed)

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr = addr.Unmap().WithZone(""); addr.Is4() {
			return addr.String()
		}

		prefix, _ := addr.Prefix(48)

		return prefix.String()
	}

	if domain, err = publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return host
	}

	return domain
}

// Hostname returns the host of the URL without its port and without one trailing dot, in lower case.
func Hostname(u *url.URL) (host string) {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}
