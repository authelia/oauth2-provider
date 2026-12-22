// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"

	"authelia.com/provider/oauth2/internal/consts"
)

// StringInSlice returns true if needle exists in haystack.
//
// Deprecated: use [slices.Contains].
func StringInSlice(needle string, haystack []string) bool {
	return slices.Contains(haystack, needle)
}

// StringInSliceFold returns true if needle exists in haystack (case-insensitive).
//
// Deprecated: use [slices.ContainsFunc] with [strings.EqualFold].
func StringInSliceFold(needle string, haystack []string) bool {
	return slices.ContainsFunc(haystack, equalFold(needle))
}

func equalFold(needle string) func(string) bool {
	return func(value string) bool {
		return strings.EqualFold(value, needle)
	}
}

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
	header.Set(consts.HeaderCacheControl, consts.CacheControlNoStore)
	header.Set(consts.HeaderPragma, consts.PragmaNoCache)
}

func setHeaders(dst, src http.Header) {
	for key := range src {
		dst.Set(key, src.Get(key))
	}
}

// EscapeJSONString does a poor man's JSON encoding. Useful when we do not want to use full JSON encoding
// because we just had an error doing the JSON encoding. The characters that MUST be escaped: quotation mark,
// reverse solidus, and the control characters (U+0000 through U+001F).
// See: https://datatracker.ietf.org/doc/html/rfc8259#section-7
func EscapeJSONString(str string) string {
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

func boundedBackoff(backoff retryablehttp.Backoff) retryablehttp.Backoff {
	if backoff == nil {
		backoff = retryablehttp.DefaultBackoff
	}

	return func(minimum, maximum time.Duration, attempt int, response *http.Response) time.Duration {
		wait := backoff(minimum, maximum, attempt, response)

		if wait > maximum {
			return maximum
		}

		return wait
	}
}

// checkRetryOrDefault returns the policy of a retryablehttp.Client, which calls it for every response and must have one.
func checkRetryOrDefault(policy retryablehttp.CheckRetry) retryablehttp.CheckRetry {
	if policy == nil {
		return retryablehttp.DefaultRetryPolicy
	}

	return policy
}

// HTTPClientWithoutRedirects returns a copy of client that refuses to follow HTTP redirects, returning the first
// redirect response as-is. client itself, typically the shared instance, is not mutated: the copy is built from its
// exported fields, and its unexported [sync.Once] guards are not copied. The wait between retries never exceeds
// RetryWaitMax, including one a response asks for with a 'Retry-After' header.
func HTTPClientWithoutRedirects(client *retryablehttp.Client) (scoped *retryablehttp.Client) {
	refuseRedirect := func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	inner := &http.Client{CheckRedirect: refuseRedirect}

	if client.HTTPClient != nil {
		innerCopy := *client.HTTPClient
		innerCopy.CheckRedirect = refuseRedirect
		inner = &innerCopy
	}

	return &retryablehttp.Client{
		HTTPClient:      inner,
		Logger:          client.Logger,
		RetryWaitMin:    client.RetryWaitMin,
		RetryWaitMax:    client.RetryWaitMax,
		RetryMax:        client.RetryMax,
		RequestLogHook:  client.RequestLogHook,
		ResponseLogHook: client.ResponseLogHook,
		CheckRetry:      checkRetryOrDefault(client.CheckRetry),
		Backoff:         boundedBackoff(client.Backoff),
		ErrorHandler:    client.ErrorHandler,
		PrepareRetry:    client.PrepareRetry,
	}
}
