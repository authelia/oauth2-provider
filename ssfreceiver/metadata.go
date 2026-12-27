// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/iox"
	"authelia.com/provider/oauth2/internal/ssfjson"
	"authelia.com/provider/oauth2/internal/strictjson"
)

// Discover returns the Transmitter Configuration Metadata of the issuer, which must come from a trusted source such as
// the configuration of the administrator and never from a SET or a request. The document is fetched from the location
// oauth2.SSFConfigurationURL derives, without following a redirect, and must be a 200 response with the
// 'application/json' content type holding a JSON object. Members that are not understood are ignored. A document
// oauth2.ValidateSSFConfigurationForIssuer refuses is not used and not cached, and one whose 'issuer' is not the
// requested issuer is an error matching ErrIssuerMismatch. A valid document is cached for Config.MetadataTTL.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.1
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.2
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.2.3
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.2.4
func (r *Receiver) Discover(ctx context.Context, issuer string) (configuration *oauth2.SSFConfiguration, err error) {
	var location string

	// ASVS v5.0.0-12.2.1: TLS is used without a fallback. An issuer which is not an https URL is refused.
	if location, err = oauth2.SSFConfigurationURL(issuer); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the issuer of the transmitter is not valid: %w", err)
	}

	if configuration = r.metadata.get(issuer); configuration != nil {
		return configuration, nil
	}

	if configuration, err = r.fetchMetadata(ctx, issuer, location); err != nil {
		return nil, err
	}

	ttl := r.Config.MetadataTTL

	if ttl <= 0 {
		ttl = DefaultMetadataTTL
	}

	r.metadata.set(issuer, configuration, ttl)

	return cloneConfiguration(configuration), nil
}

func (r *Receiver) fetchMetadata(ctx context.Context, issuer, location string) (configuration *oauth2.SSFConfiguration, err error) {
	var client *resilient.Client

	if client, err = r.httpClient(ctx); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata could not be fetched: %w", err)
	}

	// ASVS v5.0.0-13.2.6: Outbound connections have a timeout. The fetch has a total limit, including its retries.
	ctx, cancel := context.WithTimeout(ctx, oauth2.FetchTimeout)
	defer cancel()

	var req *http.Request

	if req, err = http.NewRequestWithContext(ctx, http.MethodGet, location, nil); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata could not be fetched: %w", err)
	}

	req.Header.Set(consts.HeaderAccept, consts.MediaTypeApplicationJSON)

	var response *http.Response

	if response, err = client.Do(req); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata could not be fetched: %w", err)
	}

	defer response.Body.Close()

	// SSF Section 7.2.3: a successful response is a 200 with the 'application/json' content type.
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata could not be fetched: the status code is %d", response.StatusCode)
	}

	// ASVS v5.0.0-2.2.1: Input is checked against what is expected. Metadata which is not served as JSON is refused.
	if !isJSONContentType(response.Header) {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata is not valid: the content type is not '%s'", consts.MediaTypeApplicationJSON)
	}

	limit := r.maxResponseBytes()

	var (
		data  []byte
		large bool
	)

	// ASVS v5.0.0-15.2.2: Resource use is limited. The body is read up to MaxResponseBytes.
	if data, large, err = iox.ReadLimited(response.Body, limit); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata could not be read: %w", err)
	}

	if large {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata is not valid: the body is larger than %d bytes", limit)
	}

	// ASVS v5.0.0-1.5.3: JSON is parsed in one consistent way. A repeated member name, invalid UTF-8 or trailing data
	// is refused.
	if _, err = ssfjson.ParseObject(data); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata is not valid: the body is not a JSON object: %w", err)
	}

	configuration = &oauth2.SSFConfiguration{}

	// SSF Section 7.2.3: members that are not understood are ignored.
	// ASVS v5.0.0-1.5.2: Untrusted data is decoded into a fixed type, strictly.
	if err = strictjson.Unmarshal(data, configuration); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata is not valid: a member has the wrong type: %w", err)
	}

	// SSF Section 7.2.4: the 'issuer' must be identical to the issuer the location was derived from.
	// ASVS v5.0.0-9.1.3, v5.0.0-10.5.3: Metadata of another issuer is refused. The 'issuer' must equal the configured
	// issuer exactly before its 'jwks_uri' is used.
	if configuration.Issuer != issuer {
		return nil, wrapError("ssfreceiver: the transmitter configuration metadata is not valid", ErrIssuerMismatch)
	}

	// ASVS v5.0.0-12.2.1: TLS is used without a fallback. Every endpoint of the metadata must be an https URL.
	if err = oauth2.ValidateSSFConfigurationForIssuer(configuration, issuer, r.Config.EnforceCAEPInteroperabilityProfile); err != nil {
		return nil, fmt.Errorf("ssfreceiver: the transmitter configuration metadata is not valid: %w", err)
	}

	return configuration, nil
}

// httpClient returns the client for a request to a Transmitter, which refuses a special-use address unless
// Config.SpecialUseAddressGuard permits it and never follows a redirect.
func (r *Receiver) httpClient(ctx context.Context) (client *resilient.Client, err error) {
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound requests are protected against SSRF. Special-use addresses are
	// refused, except for the networks SpecialUseAddressGuard permits. The guard can be disabled.
	if client, err = oauth2.SpecialUseAddressGuardHTTPClient(ctx, r.Config.SpecialUseAddressGuard, r.baseHTTPClient()); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.3.2: Redirects of an external URL are not followed.
	return oauth2.HTTPClientWithoutRedirects(client), nil
}

// baseHTTPClient returns Config.HTTPClient, which is used as it is, or the default client. The default one has no
// timeout and no limit of the response body of its own, as each request has a deadline, which is Config.LongPollTimeout
// for a long poll, and its body is read up to Config.MaxResponseBytes.
func (r *Receiver) baseHTTPClient() (client *resilient.Client) {
	if r.Config.HTTPClient != nil {
		return r.Config.HTTPClient
	}

	r.clientOnce.Do(func() {
		r.client = resilient.New(resilient.WithAttemptTimeout(0), resilient.WithTimeout(0), resilient.WithMaxResponseBodySize(0))
	})

	return r.client
}

func (r *Receiver) maxResponseBytes() (limit int64) {
	if r.Config.MaxResponseBytes > 0 {
		return r.Config.MaxResponseBytes
	}

	return oauth2.MaxFetchedBodyBytes
}

type metadataEntry struct {
	configuration *oauth2.SSFConfiguration
	expires       time.Time
}

// metadataCache holds the valid Transmitter Configuration Metadata of at most maxCachedIssuers issuers. The zero value
// is ready for use.
type metadataCache struct {
	mu      sync.Mutex
	entries map[string]metadataEntry

	now func() time.Time
}

func (c *metadataCache) time() time.Time {
	if c.now != nil {
		return c.now()
	}

	return time.Now()
}

func (c *metadataCache) get(issuer string) (configuration *oauth2.SSFConfiguration) {
	// ASVS v5.0.0-15.4.1: Data shared between goroutines is locked.
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[issuer]
	if !ok {
		return nil
	}

	if !c.time().Before(entry.expires) {
		delete(c.entries, issuer)

		return nil
	}

	return cloneConfiguration(entry.configuration)
}

func (c *metadataCache) set(issuer string, configuration *oauth2.SSFConfiguration, ttl time.Duration) {
	// ASVS v5.0.0-15.4.1: Data shared between goroutines is locked.
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.time()

	if c.entries == nil {
		c.entries = map[string]metadataEntry{}
	}

	// ASVS v5.0.0-15.2.2: Resource use is limited. An entry is evicted when the cache is full.
	if _, ok := c.entries[issuer]; !ok && len(c.entries) >= maxCachedIssuers {
		c.evict(now)
	}

	c.entries[issuer] = metadataEntry{configuration: cloneConfiguration(configuration), expires: now.Add(ttl)}
}

// evict removes every expired entry, and the entry nearest its expiry when none has expired.
func (c *metadataCache) evict(now time.Time) {
	var (
		nearest string
		expires time.Time
	)

	for issuer, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, issuer)

			continue
		}

		if nearest == "" || entry.expires.Before(expires) {
			nearest, expires = issuer, entry.expires
		}
	}

	if len(c.entries) >= maxCachedIssuers {
		delete(c.entries, nearest)
	}
}

func cloneConfiguration(configuration *oauth2.SSFConfiguration) (clone *oauth2.SSFConfiguration) {
	c := *configuration

	c.DeliveryMethodsSupported = slices.Clone(configuration.DeliveryMethodsSupported)
	c.CriticalSubjectMembers = slices.Clone(configuration.CriticalSubjectMembers)
	c.AuthorizationSchemes = slices.Clone(configuration.AuthorizationSchemes)

	return &c
}
