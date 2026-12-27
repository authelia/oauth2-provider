// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// HTTPDoer sends an HTTP request. [*http.Client] and *resilient.Client implement it.
type HTTPDoer interface {
	Do(request *http.Request) (response *http.Response, err error)
}

// HTTPFetcher fetches Status List Tokens over https with a supplied client. It implements Fetcher. Section 8.1 and
// Section 8.2.
type HTTPFetcher struct {
	// Client sends the requests. It is required and must not follow redirects itself, so that HTTPFetcher applies
	// the https and redirect rules to every hop: an [*http.Client] needs a CheckRedirect returning
	// [http.ErrUseLastResponse], and a *resilient.Client the option resilient.WithoutRedirects. The application supplies the address guard, timeouts and transport. A response whose
	// Request URL differs from the URL sent is treated as a followed redirect and refused, so a client that rewrites
	// response.Request.URL fails every fetch.
	//
	// The client should have no cache. One which answers by the headers of a response it stored, such as that of
	// resilient.WithETagCache with resilient.WithFreshness, returns a Status List Token for as long as those headers
	// permit, and the 'exp' and 'ttl' claims of the token take precedence over them: a token which is fetched again as
	// its 'ttl' has passed is then the one which was stored. Section 8.2.
	Client HTTPDoer

	// MaxBytes is the limit of the response body. Zero or less uses DefaultMaxFetchBytes.
	MaxBytes int64

	// MaxRedirects is the number of redirects followed. Zero uses DefaultMaxRedirects and a negative value follows
	// none. Section 11.4.
	MaxRedirects int
}

// FetchStatusListToken sends a GET request for the Status List Token at uri with the JWT media type in Accept, and
// returns the body of a 2xx response whose Content-Type is that media type. It follows 301, 302, 303, 307 and 308
// redirects to https URIs, up to MaxRedirects. Section 8.1, Section 8.2 and Section 11.4.
func (f *HTTPFetcher) FetchStatusListToken(ctx context.Context, uri string) (compact string, err error) {
	// ASVS v5.0.0-16.5.3: Fail closed. A fetcher without a client is an error, and no default client replaces it.
	if f == nil || f.Client == nil {
		return "", fmt.Errorf("%w: no client", ErrFetch)
	}

	target, err := httpsURL(uri)
	if err != nil {
		return "", err
	}

	for redirects := 0; ; redirects++ {
		location, body, err := f.get(ctx, target)
		if err != nil {
			return "", err
		}

		if location == nil {
			return body, nil
		}

		// ASVS v5.0.0-15.3.2: Redirects are only followed as intended. Their number is limited.
		if redirects >= f.maxRedirects() {
			return "", fmt.Errorf("%w: too many redirects", ErrFetch)
		}

		// ASVS v5.0.0-1.3.6, v5.0.0-15.3.2: Redirects are only followed as intended. Each location must be an https
		// URL. The client is what refuses internal addresses, as that of NewStatusListHTTPFetcher does.
		if target, err = httpsURL(target.ResolveReference(location).String()); err != nil {
			return "", err
		}
	}
}

// get sends one request and returns either the redirect location or the token.
func (f *HTTPFetcher) get(ctx context.Context, target *url.URL) (location *url.URL, compact string, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrFetch, err)
	}

	request.Header.Set(headerAccept, MediaType)

	response, err := f.Client.Do(request)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrFetch, err)
	}

	defer response.Body.Close()

	// A client that followed a redirect itself bypassed the https and redirect checks. Section 11.4.
	// ASVS v5.0.0-15.3.2: Redirects are only followed as intended. A client which followed one itself skipped the
	// checks, and its response is refused.
	if response.Request != nil && response.Request.URL.String() != target.String() {
		return nil, "", fmt.Errorf("%w: the client followed a redirect", ErrFetch)
	}

	switch code := response.StatusCode; {
	case isRedirect(code):
		raw := response.Header.Get(headerLocation)
		if raw == "" {
			return nil, "", fmt.Errorf("%w: redirect without a location", ErrFetch)
		}

		if location, err = url.Parse(raw); err != nil {
			return nil, "", fmt.Errorf("%w: redirect location is not a URI", ErrFetch)
		}

		return location, "", nil
	case code < http.StatusOK || code >= http.StatusMultipleChoices:
		return nil, "", fmt.Errorf("%w: status code %d", ErrFetch, code)
	}

	mediaType, _, err := mime.ParseMediaType(response.Header.Get(headerContentType))
	// ASVS v5.0.0-2.2.1: Input has the expected type. A response with another media type is refused.
	if err != nil || !strings.EqualFold(mediaType, MediaType) {
		return nil, "", fmt.Errorf("%w: content type is not %s", ErrFetch, MediaType)
	}

	limit := f.maxBytes()

	// ASVS v5.0.0-15.2.2: Resource use is bounded. No more than the limit plus one byte is read.
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrFetch, err)
	}

	if int64(len(body)) > limit {
		return nil, "", fmt.Errorf("%w: response exceeds %d bytes", ErrFetch, limit)
	}

	return nil, string(body), nil
}

func (f *HTTPFetcher) maxBytes() int64 {
	if f.MaxBytes <= 0 {
		return DefaultMaxFetchBytes
	}

	return min(f.MaxBytes, math.MaxInt64-1)
}

func (f *HTTPFetcher) maxRedirects() int {
	switch {
	case f.MaxRedirects == 0:
		return DefaultMaxRedirects
	case f.MaxRedirects < 0:
		return 0
	default:
		return f.MaxRedirects
	}
}

// isRedirect reports whether code is a redirect with a Location to follow. RFC 9110 Section 15.4.
func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func httpsURL(raw string) (target *url.URL, err error) {
	target, err = url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: uri is not a URI", ErrFetch)
	}

	// ASVS v5.0.0-1.3.6, v5.0.0-12.3.1: Outbound requests are limited to an allowlist of schemes. Only https is used,
	// so the connection has TLS.
	if target.Scheme != schemeHTTPS || target.Host == "" {
		return nil, fmt.Errorf("%w: uri is not an https URL", ErrFetch)
	}

	return target, nil
}

var (
	_ Fetcher = (*HTTPFetcher)(nil)
)
