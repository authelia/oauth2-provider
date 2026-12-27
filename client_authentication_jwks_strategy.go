// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/dgraph-io/ristretto/v2"
	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultJWKSFetcherStrategy is a default implementation of the jwt.JWKSFetcherStrategy and jwt.JWKSRefreshStrategy
// interfaces.
//
// A transient failure to fetch a location is returned as ErrTemporarilyUnavailable: an error of the transport, which
// includes a timeout, a refused connection, a TLS failure, an unsupported scheme and exhausted retries, and a response
// with a 5xx or the 429 status. Any other failure is returned as ErrServerError: a request which could not be created,
// a refusal of the special-use address guard, a response with any other unsuccessful status, and a body which is not a
// JSON Web Key Set. A caller which authenticates a party by a key from the location answers the first as a failure of
// the server, without the location or the reason in its answer, and the second as a rejection of the credential, so the
// two answers tell a party which registers a location whether the location was reachable, and a location which can
// never be fetched, such as one with a TLS failure or an unsupported scheme, is answered as temporarily unavailable.
// Failures are not cached.
type DefaultJWKSFetcherStrategy struct {
	client           *resilient.Client
	cache            *ristretto.Cache[string, *jose.JSONWebKeySet]
	ttl              time.Duration
	clientSourceFunc func(ctx context.Context) *resilient.Client

	refreshInterval time.Duration
	refreshes       map[string]time.Time
	fetches         map[string]*jwksFetch
	mu              sync.Mutex
}

type jwksFetch struct {
	done chan struct{}
	set  *jose.JSONWebKeySet
	err  error
}

// NewDefaultJWKSFetcherStrategy returns a new instance of the DefaultJWKSFetcherStrategy.
func NewDefaultJWKSFetcherStrategy(opts ...func(*DefaultJWKSFetcherStrategy)) jwt.JWKSFetcherStrategy {
	dc, err := ristretto.NewCache(&ristretto.Config[string, *jose.JSONWebKeySet]{
		NumCounters: 10000 * 10,
		// ASVS v5.0.0-15.2.2: The size of the cache is bounded.
		MaxCost:     10000,
		BufferItems: 64,
		Metrics:     false,
		Cost: func(value *jose.JSONWebKeySet) int64 {
			return 1
		},
	})
	if err != nil {
		panic(err)
	}

	s := &DefaultJWKSFetcherStrategy{
		cache:           dc,
		client:          resilient.New(resilient.WithAttemptTimeout(DefaultFetchAttemptTimeout)),
		ttl:             time.Hour,
		refreshInterval: time.Minute,
	}

	for _, o := range opts {
		o(s)
	}

	return s
}

// JKWKSFetcherWithDefaultTTL sets the default TTL for the cache.
func JKWKSFetcherWithDefaultTTL(ttl time.Duration) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.ttl = ttl
	}
}

// JWKSFetcherWithRefreshInterval sets the minimum interval between two forced refreshes of a cached location, which
// is one minute by default. A value that is not positive removes the limit.
func JWKSFetcherWithRefreshInterval(interval time.Duration) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.refreshInterval = interval
	}
}

// JWKSFetcherWithCache sets the cache to use.
func JWKSFetcherWithCache(cache *ristretto.Cache[string, *jose.JSONWebKeySet]) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.cache = cache
	}
}

// JWKSFetcherWithHTTPClient sets the HTTP client to use. A cache which it has from resilient.WithETagCache is used.
// With resilient.WithFreshness the cache answers from a response it stored, without a request, for as long as the
// headers of that response permit: a JSON Web Key Set which was changed, such as one with a key which was rotated in, is
// then seen only afterwards, also when a refresh is forced for a key identifier which is not known. Without
// resilient.WithFreshness that cache asks the server each time.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys
func JWKSFetcherWithHTTPClient(client *resilient.Client) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.client = client
	}
}

// JWKSFetcherWithHTTPClientSource sets the HTTP client source function to use. See JWKSFetcherWithHTTPClient for a
// client which has a cache.
func JWKSFetcherWithHTTPClientSource(clientSourceFunc func(ctx context.Context) *resilient.Client) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.clientSourceFunc = clientSourceFunc
	}
}

// Resolve returns the JSON Web Key Set, or an error if something went wrong. The forceRefresh, if true, forces
// the strategy to fetch the key from the remote, except that a cached location is refreshed at most once per refresh
// interval. If forceRefresh is false, the strategy may use a caching strategy to fetch the key.
func (s *DefaultJWKSFetcherStrategy) Resolve(ctx context.Context, location string, ignoreCache bool) (*jose.JSONWebKeySet, error) {
	set, _, err := s.resolve(ctx, location, ignoreCache, nil)

	return set, err
}

// Refresh returns the JSON Web Key Set as Resolve does with a forced refresh, and whether it was fetched rather than
// taken from the cache as it was refreshed within the refresh interval.
func (s *DefaultJWKSFetcherStrategy) Refresh(ctx context.Context, location string) (jwks *jose.JSONWebKeySet, fetched bool, err error) {
	return s.resolve(ctx, location, true, nil)
}

func (s *DefaultJWKSFetcherStrategy) resolve(ctx context.Context, location string, ignoreCache bool, guarded *guardedJWKSFetcherStrategy) (*jose.JSONWebKeySet, bool, error) {
	cacheKey := defaultJWKSFetcherStrategyCachePrefix + location

	if guarded != nil {
		// ASVS v5.0.0-1.3.6: Keys fetched with the address guard are cached apart, so a guarded lookup does not use a
		// set fetched without it.
		cacheKey = defaultJWKSFetcherStrategyGuardedCachePrefix + allowedNetworksKey(guarded.allowed) + ":" + location
	}

	if key, ok := s.cache.Get(cacheKey); ok && !ignoreCache {
		return key, false, nil
	}

	for attempt := 0; ; attempt++ {
		fetch, started, key := s.join(ctx, location, cacheKey, ignoreCache, guarded)
		if fetch == nil {
			return key, false, nil
		}

		select {
		case <-fetch.done:
			// A fetch another lookup started ends at the deadline of that lookup, which this one may not share.
			if !started && attempt == 0 && ctx.Err() == nil && (errors.Is(fetch.err, context.DeadlineExceeded) || errors.Is(fetch.err, context.Canceled)) {
				continue
			}

			return fetch.set, fetch.err == nil, fetch.err
		case <-ctx.Done():
			return nil, false, errorsx.WithStack(ErrTemporarilyUnavailable.WithHintf("Unable to fetch JSON Web Keys from location '%s'. Check for typos or other network issues.", location).WithWrap(ctx.Err()).WithDebugError(ctx.Err()))
		}
	}
}

func (s *DefaultJWKSFetcherStrategy) join(ctx context.Context, location, cacheKey string, ignoreCache bool, guarded *guardedJWKSFetcherStrategy) (fetch *jwksFetch, started bool, key *jose.JSONWebKeySet) {
	// ASVS v5.0.0-15.4.1: The state shared between requests is protected by a mutex.
	s.mu.Lock()
	defer s.mu.Unlock()

	// A fetch in flight is newer than the cached set, so it is waited for in place of it.
	// ASVS v5.0.0-15.2.2: Concurrent requests for one location share one fetch.
	if fetch, ok := s.fetches[cacheKey]; ok {
		return fetch, false, nil
	}

	// The cache is read again under the lock, as a fetch stores its set before it is removed.
	key, ok := s.cache.Get(cacheKey)

	// A forced refresh follows a key identifier missing from the cached set, which the presenter of an unverified token
	// chooses, so each cache key is refreshed at most once per refresh interval.
	if ok && (!ignoreCache || !s.claimRefreshLocked(cacheKey)) {
		return nil, false, key
	}

	if !ok && ignoreCache {
		s.claimRefreshLocked(cacheKey)
	}

	fetch = &jwksFetch{done: make(chan struct{})}

	if s.fetches == nil {
		s.fetches = map[string]*jwksFetch{}
	}

	s.fetches[cacheKey] = fetch

	// Other lookups wait for the fetch, so the lookup which started it bounds it by its deadline and not by its
	// cancellation.
	fctx, cancel := jwksFetchContext(ctx)

	go func() {
		defer cancel()

		s.fetch(fctx, location, cacheKey, guarded, fetch)
	}()

	return fetch, true, nil
}

func jwksFetchContext(ctx context.Context) (context.Context, context.CancelFunc) {
	fetch := context.WithoutCancel(ctx)

	if deadline, ok := ctx.Deadline(); ok {
		return context.WithDeadline(fetch, deadline)
	}

	return fetch, func() {}
}

func (s *DefaultJWKSFetcherStrategy) fetch(ctx context.Context, location, cacheKey string, guarded *guardedJWKSFetcherStrategy, fetch *jwksFetch) {
	// The fetch runs on its own goroutine, so a panic is returned to the lookups waiting for it.
	defer func() {
		// ASVS v5.0.0-16.5.4: A panic of the fetch is an error for the waiting requests rather than the end of the
		// process.
		if r := recover(); r != nil {
			fetch.set, fetch.err = nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to fetch JSON Web Keys from location '%s'.", location).WithDebugf("The fetch panicked: %v", r))
		}

		s.mu.Lock()
		delete(s.fetches, cacheKey)
		s.mu.Unlock()

		close(fetch.done)
	}()

	fetch.set, fetch.err = s.get(ctx, location, guarded)

	if fetch.err == nil {
		_ = s.cache.SetWithTTL(cacheKey, fetch.set, 1, s.ttl)
		s.cache.Wait()
	}
}

func (s *DefaultJWKSFetcherStrategy) get(ctx context.Context, location string, guarded *guardedJWKSFetcherStrategy) (*jose.JSONWebKeySet, error) {
	// ASVS v5.0.0-15.2.2: A slow server can not hold the fetch open beyond the timeout.
	fetch, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	// MISS ASVS v5.0.0-12.2.1: TLS must be used for every external connection. The scheme of the location is not
	// checked, so the keys which authenticate a statically registered client can be fetched over http. Only dynamic
	// client registration requires https.
	req, err := http.NewRequestWithContext(fetch, http.MethodGet, location, nil)
	if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to create HTTP 'GET' request to fetch JSON Web Keys from location '%s'.", location).WithWrap(err).WithDebugError(err))
	}

	hc := s.client
	if s.clientSourceFunc != nil {
		hc = s.clientSourceFunc(ctx)
	}

	if guarded != nil {
		// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The client refuses special-use addresses so that a registered 'jwks_uri'
		// can not reach internal services.
		if hc, err = guardedHTTPClient(hc, guarded.allowed); err != nil {
			return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to fetch JSON Web Keys from location '%s'. Check for typos or other network issues.", location).WithWrap(err).WithDebugError(err))
		}
	}

	// ASVS v5.0.0-15.3.2: Redirects are not followed.
	response, err := HTTPClientWithoutRedirects(hc).Do(req)
	if err != nil {
		rfc := ErrTemporarilyUnavailable

		// Neither an address which is refused nor a response which is larger than the HTTP client permits is transient.
		if errors.Is(err, ErrSpecialUseAddress) || errors.Is(err, resilient.ErrBodyTooLarge) {
			rfc = ErrServerError
		}

		return nil, errorsx.WithStack(rfc.WithHintf("Unable to fetch JSON Web Keys from location '%s'. Check for typos or other network issues.", location).WithWrap(err).WithDebugError(err))
	}
	defer response.Body.Close()

	// The status code is reported in the debug field rather than the hint. The location is registrant supplied,
	// so returning the origin's status verbatim would let a registrant use this server to probe a network it
	// cannot reach and read the result.
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		rfc := ErrServerError

		if response.StatusCode >= http.StatusInternalServerError || response.StatusCode == http.StatusTooManyRequests {
			rfc = ErrTemporarilyUnavailable
		}

		return nil, errorsx.WithStack(rfc.
			WithHintf("Expected a successful status code from location '%s'.", location).
			WithDebugf("The request to location '%s' returned the status code %d.", location, response.StatusCode))
	}

	var body []byte

	// ASVS v5.0.0-15.2.2: Only a bounded part of the response is read.
	if body, err = io.ReadAll(io.LimitReader(response.Body, MaxFetchedBodyBytes)); err != nil {
		rfc := ErrTemporarilyUnavailable

		if errors.Is(err, resilient.ErrBodyTooLarge) {
			rfc = ErrServerError
		}

		return nil, errorsx.WithStack(rfc.WithHint("Unable to read the JSON Web Keys response.").WithWrap(err).WithDebugf("The response of location '%s' could not be read: %s.", location, err))
	}

	var set jose.JSONWebKeySet

	// ASVS v5.0.0-1.5.3: Duplicate members are refused so that every parser reads the same keys.
	if err = strictjson.Unmarshal(body, &set); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to decode JSON Web Keys from location '%s'. Please check for typos and if the URL returns valid JSON.", location).WithWrap(err).WithDebugError(err))
	}

	return &set, nil
}

func isTransientFetchFailure(err error) bool {
	rfc, ok := AsRFC6749Error(err)

	return ok && (rfc.CodeField == http.StatusTooManyRequests || (rfc.ErrorField == ErrTemporarilyUnavailable.ErrorField && rfc.CodeField == ErrTemporarilyUnavailable.CodeField))
}

func keySourceFailure(err error) (failure error, ok bool) {
	verr, isValidation := errors.AsType[*jwt.ValidationError](err)
	if !isValidation || verr.Inner == nil || !verr.Has(jwt.ValidationErrorUnverifiable) {
		return nil, false
	}

	if _, isIssuer := errors.AsType[*jwt.IssuerKeyError](verr.Inner); isIssuer {
		return nil, false
	}

	if _, isLookup := errors.AsType[*jwt.JWKLookupError](verr.Inner); isLookup && !isServerFailureStatus(verr.Inner) {
		return nil, false
	}

	if !isTransientFetchFailure(verr.Inner) {
		return nil, false
	}

	return errKeySourceFailure(verr.Inner, hintClientKeySet), true
}

func isServerFailureStatus(err error) bool {
	rfc, ok := AsRFC6749Error(err)

	return ok && (rfc.CodeField >= http.StatusInternalServerError || rfc.CodeField == http.StatusTooManyRequests)
}

func decodeKeySourceFailure(err error) (failure error, ok bool) {
	if failure, ok = keySourceFailure(err); ok {
		return failure, true
	}

	return IssuerKeySourceFailure(err)
}

// ClientKeySetEncodeError returns the error to answer a failure to encode a JWT for a client with. A failure which
// holds an RFC6749Error comes from retrieving the JSON Web Key Set of the client the JWT is encrypted to, and is
// answered with its own error name and status, and a hint which names neither the location nor the reason, as both
// are known only to the party which registered the location, keeping the failure as the cause and in the debug
// information. The exceptions are ErrInvalidTrustChain, ErrInvalidTrustAnchor and ErrInvalidMetadata, which say
// nothing about the request and are answered as a server error in the same way. Any other failure is returned as it
// is, which is answered as a server error.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func ClientKeySetEncodeError(err error) error {
	rfc, ok := AsRFC6749Error(err)
	if !ok {
		return err
	}

	switch rfc.ErrorField {
	case errInvalidTrustChainName, errInvalidTrustAnchorName, errInvalidMetadataName:
		rfc = ErrServerError
	}

	return errorsx.WithStack(errKeySourceFailureAs(rfc, err, hintClientKeySet))
}

// TransientKeySetFetchError reports whether an error of a jwt.JWKSFetcherStrategy is a transient failure to fetch the
// location, and returns the error to answer it with: its own error name and status, and the given hint in place of
// its own hint, which names the location. The error is kept as the cause and in the debug information. Like
// ServerFailureError it adds no stack.
func TransientKeySetFetchError(err error, hint string) (failure error, ok bool) {
	if !isTransientFetchFailure(err) {
		return nil, false
	}

	return errKeySourceFailure(err, hint), true
}

func errKeySourceFailure(failure error, hint string) error {
	return errKeySourceFailureAs(ErrorToRFC6749Error(failure), failure, hint)
}

func errKeySourceFailureAs(rfc *RFC6749Error, failure error, hint string) error {
	return (&RFC6749Error{ErrorField: rfc.ErrorField, DescriptionField: rfc.DescriptionField, CodeField: rfc.CodeField}).WithHint(hint).WithWrap(failure).WithDebugError(failure)
}

// IssuerKeySourceFailure reports whether an error decoding a JWT is a failure of the jwt.Issuer to provide a key of
// this authorization server rather than a rejection of the JWT: a *jwt.ValidationError which has
// jwt.ValidationErrorUnverifiable and wraps a *jwt.IssuerKeyError whose error IntrospectionServerFailure reports as a
// failure. A failure to find or retrieve a key of a client is not wrapped in a *jwt.IssuerKeyError and is never
// reported. The failure has the error name and status of that classification, and a hint which does not repeat the
// hint of the key source, which is kept as the cause and in the debug information.
//
// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
func IssuerKeySourceFailure(err error) (failure error, ok bool) {
	verr, isValidation := errors.AsType[*jwt.ValidationError](err)
	if !isValidation || verr.Inner == nil || !verr.Has(jwt.ValidationErrorUnverifiable) {
		return nil, false
	}

	source, isIssuer := errors.AsType[*jwt.IssuerKeyError](verr.Inner)
	if !isIssuer {
		return nil, false
	}

	if failure, ok = IntrospectionServerFailure(source.Err); !ok {
		return nil, false
	}

	return errKeySourceFailure(failure, "The keys of the authorization server could not be retrieved."), true
}

// SpecialUseAddressGuardJWKSFetcherStrategy returns the strategy to fetch a 'jwks_uri' supplied by a client or another
// party that is not trusted: strategy when the special-use address guard is disabled or strategy is not a
// *DefaultJWKSFetcherStrategy, as a custom strategy must guard itself, otherwise a strategy which fetches with the HTTP
// client of strategy guarded by GuardHTTPClient and caches separately from it.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func SpecialUseAddressGuardJWKSFetcherStrategy(ctx context.Context, config any, strategy jwt.JWKSFetcherStrategy) jwt.JWKSFetcherStrategy {
	if !SpecialUseAddressGuardEnabled(ctx, config) {
		return strategy
	}

	if s, ok := strategy.(*DefaultJWKSFetcherStrategy); ok {
		return &guardedJWKSFetcherStrategy{strategy: s, allowed: httpguard.Prefixes(SpecialUseAddressGuardAllowedNetworks(ctx, config))}
	}

	return strategy
}

type guardedJWKSFetcherStrategy struct {
	strategy *DefaultJWKSFetcherStrategy
	allowed  []netip.Prefix
}

func (s *guardedJWKSFetcherStrategy) Resolve(ctx context.Context, location string, ignoreCache bool) (*jose.JSONWebKeySet, error) {
	set, _, err := s.strategy.resolve(ctx, location, ignoreCache, s)

	return set, err
}

func (s *guardedJWKSFetcherStrategy) Refresh(ctx context.Context, location string) (jwks *jose.JSONWebKeySet, fetched bool, err error) {
	return s.strategy.resolve(ctx, location, true, s)
}

func (s *DefaultJWKSFetcherStrategy) claimRefreshLocked(key string) bool {
	if s.refreshInterval <= 0 {
		return true
	}

	now := time.Now()

	// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: A forced refresh is limited to one in each interval, so requests with an
	// unknown key can not cause a fetch each time.
	if last, ok := s.refreshes[key]; ok && now.Sub(last) < s.refreshInterval {
		return false
	}

	if s.refreshes == nil {
		s.refreshes = map[string]time.Time{}
	}

	for other, last := range s.refreshes {
		if now.Sub(last) >= s.refreshInterval {
			delete(s.refreshes, other)
		}
	}

	s.refreshes[key] = now

	return true
}

// WaitForCache blocks until the in-flight JWKS fetch (if any) has completed and the cache is consistent. It is intended
// for use in tests that need deterministic cache state before asserting behavior.
func (s *DefaultJWKSFetcherStrategy) WaitForCache() {
	s.cache.Wait()
}

var (
	_ jwt.JWKSRefreshStrategy = (*DefaultJWKSFetcherStrategy)(nil)
	_ jwt.JWKSRefreshStrategy = (*guardedJWKSFetcherStrategy)(nil)
)
