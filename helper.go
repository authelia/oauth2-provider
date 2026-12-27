// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
)

// RemoveEmpty returns a new slice containing the non-empty, whitespace-trimmed entries of args. It is commonly used to
// normalize space-delimited OAuth 2.0 parameters such as 'scope', 'audience', and 'prompt'.
func RemoveEmpty(args []string) (ret []string) {
	for _, v := range args {
		v = strings.TrimSpace(v)
		if v != "" {
			ret = append(ret, v)
		}
	}

	return
}

// EscapeJSONString does a poor man's JSON encoding. Useful when we do not want to use full JSON encoding
// because we just had an error doing the JSON encoding. The characters that MUST be escaped: quotation mark,
// reverse solidus, and the control characters (U+0000 through U+001F).
//
// See: https://datatracker.ietf.org/doc/html/rfc8259#section-7
func EscapeJSONString(str string) string {
	// ASVS v5.0.0-1.2.3: output must be escaped when building JSON; the reverse solidus, control characters and
	// quotation mark are escaped.
	// Escape reverse solidus.
	str = strings.ReplaceAll(str, `\`, `\\`)

	// Escape control characters.
	for r := range ' ' {
		str = strings.ReplaceAll(str, string(r), fmt.Sprintf(`\u%04x`, r))
	}

	// Escape quotation mark.
	str = strings.ReplaceAll(str, `"`, `\"`)

	return str
}

// DeviceAuthorizeStatusToString returns a human-readable label for the RFC 8628 device authorization status, or
// "Invalid" for unknown values.
func DeviceAuthorizeStatusToString(status DeviceAuthorizeStatus) string {
	switch status {
	case DeviceAuthorizeStatusApproved:
		return "Approved"
	case DeviceAuthorizeStatusDenied:
		return "Denied"
	case DeviceAuthorizeStatusNew:
		return "New"
	case DeviceAuthorizeStatusClaimed:
		return "Claimed"
	default:
		return "Invalid"
	}
}

// HTTPClientWithoutRedirects returns a copy of client that refuses to follow HTTP redirects, returning the first
// redirect response as-is. client itself, typically the shared instance, is not mutated, and the copy uses its transport.
// A response which asks with a 'Retry-After' header for a wait which ends after the deadline of the request, or is longer
// than the RetryAfterMax of client, ends the retries at once.
func HTTPClientWithoutRedirects(client *resilient.Client) (scoped *resilient.Client) {
	// ASVS v5.0.0-15.3.2: backend calls to external URLs must not follow redirects; the returned client refuses them.
	return client.Clone(resilient.WithoutRedirects())
}

// secretHTTPClient returns a copy of client for a request with a secret, which the caller sends again itself if at all:
// it makes one attempt, and neither its logger nor its log hooks see the request. Its Middleware and its AttemptHook do,
// as they are what instruments a client. A cache which the client has from resilient.WithETagCache is kept, and logs the
// URL of a request, without its header, when the cache fails.
//
// The limit which the client has for the body of a response does not apply: the caller reads the status code and at most
// a bounded part of the body, and a response which is larger would otherwise be an error without a status code, also when
// the request was accepted.
func secretHTTPClient(client *resilient.Client) (secret *resilient.Client) {
	// ASVS v5.0.0-16.2.5: credentials must not be logged; the client used for requests that have a secret does not log
	// them.
	secret = httpguard.Unlogged(httpguard.SingleAttempt(client))
	secret.MaxResponseBodySize = 0

	return secret
}

func splitSpaceDelimited(value string) Arguments {
	return RemoveEmpty(strings.Split(value, " "))
}

func positiveOr[T ~int | ~int64](value, fallback T) T {
	if value <= 0 {
		return fallback
	}

	return value
}

func setNoStoreHeaders(header http.Header) {
	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached; Cache-Control: no-store and Pragma:
	// no-cache are set.
	header.Set(consts.HeaderCacheControl, consts.CacheControlNoStore)
	header.Set(consts.HeaderPragma, consts.PragmaNoCache)
}

func setHeaders(dst, src http.Header) {
	for key := range src {
		dst.Set(key, src.Get(key))
	}
}
