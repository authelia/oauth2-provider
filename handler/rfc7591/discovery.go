// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
)

// jwksURIDiscovery caches the outcome of each issuer's discovery, a failure briefly and a success for longer, and merges
// concurrent lookups of the same issuer into one fetch.
type jwksURIDiscovery struct {
	mu      sync.Mutex
	entries map[string]*discoveredJWKSURI
}

type discoveredJWKSURI struct {
	done    chan struct{}
	uri     string
	err     error
	expires time.Time
}

func (e *discoveredJWKSURI) settled() bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

func (d *jwksURIDiscovery) resolve(ctx context.Context, config oauth2.HTTPClientProvider, trusted oauth2.RFC7591TrustedIssuer) (uri string, err error) {
	if trusted.JSONWebKeysURI != "" {
		return trusted.JSONWebKeysURI, nil
	}

	clock := oauth2.GetClock(ctx, config)

	// ASVS v5.0.0-15.4.1: Objects shared between goroutines are accessed safely. The cache of discovered locations is
	// guarded by a mutex.
	d.mu.Lock()

	entry, ok := d.entries[trusted.Issuer]

	if !ok || (entry.settled() && !clock.NowUTC().Before(entry.expires)) {
		if d.entries == nil {
			d.entries = map[string]*discoveredJWKSURI{}
		}

		entry = &discoveredJWKSURI{done: make(chan struct{})}
		d.entries[trusted.Issuer] = entry

		d.mu.Unlock()

		// The fetch is shared by every waiting request, so it is bounded by its own timeout rather than the
		// cancellation of the request which happened to start it.
		// ASVS v5.0.0-15.2.2: Slow functionality must not exhaust the service. The fetch has a deadline.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)

		entry.uri, entry.err = discoverJWKSURI(fetchCtx, config, trusted.Issuer)

		cancel()

		if entry.err == nil {
			entry.expires = clock.NowUTC().Add(discoveredJWKSURILifespan)
		} else {
			entry.expires = clock.NowUTC().Add(discoveredJWKSURIFailureLifespan)
		}

		close(entry.done)

		return entry.uri, entry.err
	}

	d.mu.Unlock()

	select {
	case <-entry.done:
		return entry.uri, entry.err
	case <-ctx.Done():
		return "", oauth2.ErrTemporarilyUnavailable.WithWrap(ctx.Err()).WithDebugf("The discovery metadata of the issuer '%s' was not retrieved before the request ended: %s.", trusted.Issuer, ctx.Err())
	}
}

// discoverJWKSURI returns the 'jwks_uri' of the issuer from the first discovery location, the RFC 8414 form then the
// OpenID Connect Discovery 1.0 form, whose document names the issuer and a 'jwks_uri'. A location which fails, answers
// with another status or names another issuer does not stop the next one being tried. The error is
// oauth2.ErrTemporarilyUnavailable when any location failed transiently: an error of the transport, which includes a
// timeout, or a response with a 5xx or the 429 status.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-5
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation
func discoverJWKSURI(ctx context.Context, config oauth2.HTTPClientProvider, issuer string) (uri string, err error) {
	var locations [2]string

	if locations[0], err = oauth2.WellKnownURLInsert(issuer, consts.WellKnownOpenIDConfigurationSuffix); err != nil {
		return "", fmt.Errorf("unable to determine the discovery location of the issuer '%s': %w", issuer, err)
	}

	if locations[1], err = oauth2.WellKnownURLAppend(issuer, consts.WellKnownOpenIDConfigurationSuffix); err != nil {
		return "", fmt.Errorf("unable to determine the discovery location of the issuer '%s': %w", issuer, err)
	}

	count := 2
	if locations[0] == locations[1] {
		count = 1
	}

	errs := make([]error, 0, count)

	for _, location := range locations[:count] {
		if uri, err = discoverJWKSURIAt(ctx, config, issuer, location); err == nil {
			return uri, nil
		}

		errs = append(errs, err)
	}

	return "", errors.Join(errs...)
}

func discoverJWKSURIAt(ctx context.Context, config oauth2.HTTPClientProvider, issuer, location string) (uri string, err error) {
	var (
		req      *http.Request
		response *http.Response
	)

	if req, err = http.NewRequestWithContext(ctx, http.MethodGet, location, nil); err != nil {
		return "", fmt.Errorf("unable to create the discovery request for the issuer '%s' at '%s': %w", issuer, location, err)
	}

	req.Header.Set(consts.HeaderAccept, consts.MediaTypeApplicationJSON)

	// ASVS v5.0.0-1.3.6, v5.0.0-15.3.2: Redirects are not followed, so the issuer can not redirect the request to an
	// internal address.
	if response, err = oauth2.HTTPClientWithoutRedirects(config.GetHTTPClient(ctx)).Do(req); err != nil {
		// Neither an address which is refused nor a response which is larger than the HTTP client permits is transient.
		if errors.Is(err, oauth2.ErrSpecialUseAddress) || errors.Is(err, resilient.ErrBodyTooLarge) {
			return "", fmt.Errorf("unable to fetch the discovery metadata of the issuer '%s' from '%s': %w", issuer, location, err)
		}

		return "", oauth2.ErrTemporarilyUnavailable.WithWrap(err).WithDebugf("Unable to fetch the discovery metadata of the issuer '%s' from '%s': %s.", issuer, location, err)
	}

	defer response.Body.Close()

	if response.StatusCode >= http.StatusInternalServerError || response.StatusCode == http.StatusTooManyRequests {
		return "", oauth2.ErrTemporarilyUnavailable.WithDebugf("The discovery metadata of the issuer '%s' at '%s' returned the status code %d.", issuer, location, response.StatusCode)
	}

	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the discovery metadata of the issuer '%s' at '%s' returned the status code %d", issuer, location, response.StatusCode)
	}

	var metadata struct {
		Issuer         string `json:"issuer"`
		JSONWebKeysURI string `json:"jwks_uri"`
	}

	var body []byte

	// ASVS v5.0.0-15.2.2: Resource-demanding functionality is limited. No more than the maximum number of bytes is
	// read.
	if body, err = io.ReadAll(io.LimitReader(response.Body, oauth2.MaxFetchedBodyBytes)); err != nil {
		if errors.Is(err, resilient.ErrBodyTooLarge) {
			return "", fmt.Errorf("unable to read the discovery metadata of the issuer '%s' from '%s': %w", issuer, location, err)
		}

		return "", oauth2.ErrTemporarilyUnavailable.WithWrap(err).WithDebugf("Unable to read the discovery metadata of the issuer '%s' from '%s': %s.", issuer, location, err)
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON is decoded strictly into a fixed type, so it can not be read
	// differently by another parser.
	if err = strictjson.Unmarshal(body, &metadata); err != nil {
		return "", fmt.Errorf("unable to decode the discovery metadata of the issuer '%s' at '%s': %w", issuer, location, err)
	}

	// ASVS v5.0.0-10.5.3: Metadata which impersonates another authorization server is rejected. The issuer must exactly
	// match the configured one.
	if metadata.Issuer != issuer {
		return "", fmt.Errorf("the discovery metadata of the issuer '%s' at '%s' names the issuer '%s'", issuer, location, metadata.Issuer)
	}

	if metadata.JSONWebKeysURI == "" {
		return "", fmt.Errorf("the discovery metadata of the issuer '%s' at '%s' has no 'jwks_uri'", issuer, location)
	}

	// MISS ASVS v5.0.0-12.2.1: TLS should be used for all connections. The scheme of the discovered 'jwks_uri' is not
	// checked, so an issuer which publishes an 'http' location has its keys fetched without TLS. Setting JSONWebKeysURI
	// of the trusted issuer to an 'https' URL avoids this.
	return metadata.JSONWebKeysURI, nil
}
