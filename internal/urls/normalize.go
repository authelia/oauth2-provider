// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"authelia.com/provider/oauth2/internal/consts"
)

// Normalize returns the URI with the syntax-based normalization of RFC 3986 Section 6.2.2 and the scheme-based
// normalization of RFC 3986 Section 6.2.3 applied, for comparison with another normalized URI. The scheme and host are
// lowercased, percent-encoding triplets are uppercased, unreserved characters are decoded, characters which are not
// permitted in a URI are percent-encoded, dot segments are removed, and a default or empty port is removed. An empty
// path of an 'http' or 'https' URI becomes '/'. An internationalized host is converted to its ASCII Compatible Encoding. A percent-encoded reserved character such as '%2F' is never decoded.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2
// See: https://www.rfc-editor.org/rfc/rfc3986#section-6.2.3
// See: https://www.rfc-editor.org/rfc/rfc5280#section-7.4
func Normalize(u *url.URL) string {
	// ASVS v5.0.0-1.1.1, v5.0.0-1.5.3: URLs are decoded once into one canonical form, so that comparisons do not differ
	// by encoding. A reserved character stays encoded.
	var b strings.Builder

	scheme := strings.ToLower(u.Scheme)

	if scheme != "" {
		b.WriteString(scheme)
		b.WriteByte(':')
	}

	if u.Opaque != "" {
		b.WriteString(normalizePercentEncoding(u.Opaque, ""))
	} else {
		authority := u.Host != "" || u.User != nil || (scheme != "" && !u.OmitHost)

		if authority {
			b.WriteString("//")
		}

		if u.User != nil {
			b.WriteString(u.User.String())
			b.WriteByte('@')
		}

		b.WriteString(normalizeHost(scheme, u.Host))

		b.WriteString(normalizePath(scheme, rawPath(u), authority))
	}

	if u.ForceQuery || u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(normalizePercentEncoding(u.RawQuery, "?"))
	}

	if fragment := rawFragment(u); fragment != "" {
		b.WriteByte('#')
		b.WriteString(normalizePercentEncoding(fragment, "?"))
	}

	return b.String()
}

func normalizePath(scheme, raw string, authority bool) string {
	path := removeDotSegments(normalizePercentEncoding(raw, ""))

	if path == "" && (scheme == consts.SchemeHTTP || scheme == consts.SchemeHTTPS) {
		return "/"
	}

	// A path without an authority cannot begin with '//', which would be read as an authority.
	//
	// See: https://www.rfc-editor.org/rfc/rfc3986#section-3.3
	if !authority && strings.HasPrefix(path, "//") {
		return "/." + path
	}

	return path
}

func normalizeHost(scheme, host string) string {
	name, port := splitHostPort(host)

	name = normalizeHostname(name)

	if port == "" || port == defaultPorts[scheme] {
		return name
	}

	return name + ":" + port
}

func splitHostPort(host string) (name, port string) {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && i > strings.LastIndexByte(host, ']') {
		return host[:i], host[i+1:]
	}

	return host, ""
}

func normalizeHostname(name string) string {
	name = strings.ToLower(name)

	if strings.HasPrefix(name, "[") {
		return name
	}

	if ascii, err := idna.Lookup.ToASCII(name); err == nil {
		return ascii
	}

	return name
}

// Origin returns the ASCII serialization of the RFC 6454 origin of the URI, which is the same for two URIs if and only
// if they are same-origin. The scheme and host are lowercased, an internationalized host is converted to its ASCII
// Compatible Encoding, and the port is compared by value with an absent or empty port taking the default port of the
// scheme. A URI which is not absolute, has no host, or has a port which is not a valid number has a globally unique
// origin, so ok is false and it is never same-origin with any URI.
//
// See: https://www.rfc-editor.org/rfc/rfc6454#section-4
// See: https://www.rfc-editor.org/rfc/rfc6454#section-5
// See: https://www.rfc-editor.org/rfc/rfc6454#section-6.2
func Origin(u *url.URL) (origin string, ok bool) {
	// ASVS v5.0.0-1.5.3: URLs are interpreted consistently. A URL without a scheme or a host has no origin.
	if u == nil || u.Scheme == "" || u.Opaque != "" || u.Host == "" {
		return "", false
	}

	scheme := strings.ToLower(u.Scheme)
	name, port := splitHostPort(u.Host)

	if name == "" {
		return "", false
	}

	// ASVS v5.0.0-1.4.2, v5.0.0-1.5.3: A port must be a 16 bit number and is compared in its canonical form.
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", false
		}

		port = strconv.FormatUint(n, 10)
	}

	if port == "" || port == defaultPorts[scheme] {
		return scheme + "://" + normalizeHostname(name), true
	}

	return scheme + "://" + normalizeHostname(name) + ":" + port, true
}

func rawFragment(u *url.URL) string {
	if u.RawFragment != "" {
		return u.RawFragment
	}

	return u.EscapedFragment()
}

func rawPath(u *url.URL) string {
	if u.RawPath != "" {
		return u.RawPath
	}

	return u.EscapedPath()
}

func normalizePercentEncoding(s, extra string) string {
	var b strings.Builder

	b.Grow(len(s))

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '%' && i+2 < len(s) && ishex(s[i+1]) && ishex(s[i+2]):
			d := unhex(s[i+1])<<4 | unhex(s[i+2])

			if isunreserved(d) {
				b.WriteByte(d)
			} else {
				writePercentEncoded(&b, d)
			}

			i += 2
		case c == '%', isunreserved(c), ispchar(c), strings.IndexByte(extra, c) >= 0:
			b.WriteByte(c)
		default:
			writePercentEncoded(&b, c)
		}
	}

	return b.String()
}

func writePercentEncoded(b *strings.Builder, c byte) {
	b.WriteByte('%')
	b.WriteByte(upperhex[c>>4])
	b.WriteByte(upperhex[c&0xF])
}

func removeDotSegments(path string) string {
	out := make([]byte, 0, len(path))

	for len(path) > 0 {
		switch {
		case strings.HasPrefix(path, "../"):
			path = path[3:]
		case strings.HasPrefix(path, "./"):
			path = path[2:]
		case strings.HasPrefix(path, "/./"):
			path = path[2:]
		case path == "/.":
			path = "/"
		case strings.HasPrefix(path, "/../"):
			path = path[3:]
			out = removeLastSegment(out)
		case path == "/..":
			path = "/"
			out = removeLastSegment(out)
		case path == "." || path == "..":
			path = ""
		default:
			i := 1
			if !strings.HasPrefix(path, "/") {
				i = 0
			}

			if j := strings.IndexByte(path[i:], '/'); j < 0 {
				out, path = append(out, path...), ""
			} else {
				out, path = append(out, path[:i+j]...), path[i+j:]
			}
		}
	}

	return string(out)
}

func removeLastSegment(out []byte) []byte {
	if i := bytes.LastIndexByte(out, '/'); i >= 0 {
		return out[:i]
	}

	return out[:0]
}

func ishex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func isunreserved(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
}

func ispchar(c byte) bool {
	return strings.IndexByte("!$&'()*+,;=:@/", c) >= 0
}
