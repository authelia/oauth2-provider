// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Fetcher retrieves the Status List Token at uri. Section 8.1.
type Fetcher interface {
	FetchStatusListToken(ctx context.Context, uri string) (compact string, err error)
}

// Checker returns the status of a Referenced Token. An index outside the Status List must return an error matching
// ErrIndexOutOfBounds, as Check never accepts that error with an opt-in. Section 8.3.
type Checker interface {
	CheckStatus(ctx context.Context, reference *Reference) (status uint8, err error)
}

// Resolver fetches, verifies and caches Status List Tokens. It implements Checker. A cached token is reused until
// the earliest of its exp, the fetch time plus its ttl bounded by MinTTL and MaxTTL, and its iat plus the Verifier
// MaxAge; a token without ttl is cached for MinTTL. Failed fetches and tokens that fail verification are not cached,
// and concurrent misses for one URI share one fetch. Section 8.2, Section 11.5 and Section 13.7. A Resolver must
// not be copied after first use.
//
// A cache hit is not verified again, so a signing certificate past its NotAfter or an anchor removed from the
// Verifier keeps serving the cached token until the entry expires, which exp, ttl and MaxTTL bound. The Verifier
// ClockSkew extends the acceptance of exp on a fresh fetch (Section 13.7). The cache holds up to MaxEntries tokens,
// each with a list of up to the Verifier MaxListBytes, about 128 MiB at the defaults, plus one list for each fetch in
// flight. A failed fetch is not cached, so every check against a provider that is down fetches again; the Fetcher
// should have a short timeout.
type Resolver struct {
	// Verifier verifies fetched tokens and supplies the clock. It is required.
	Verifier *Verifier

	// Fetcher retrieves tokens. It is required.
	Fetcher Fetcher

	// MinTTL is the lower bound of the cache time. Zero or less uses DefaultMinTTL. A MaxTTL below it lowers it to
	// MaxTTL.
	MinTTL time.Duration

	// MaxTTL is the upper bound of the cache time. Zero or less uses DefaultMaxTTL.
	MaxTTL time.Duration

	// MaxEntries is the number of cached tokens. Zero or less uses DefaultMaxEntries. When full, expired entries are
	// dropped and then the entry that expires first.
	MaxEntries int

	mu       sync.Mutex
	entries  map[string]*resolverEntry
	inflight map[string]*resolverCall
}

type resolverEntry struct {
	token   *Token
	expires time.Time
}

type resolverCall struct {
	done  chan struct{}
	token *Token
	err   error

	// cancelled reports whether the leader's context had ended when the fetch returned.
	cancelled bool

	// waiters is the number of callers that joined the fetch. It is guarded by the Resolver lock.
	waiters int
}

// CheckStatus returns the status of the Referenced Token at reference. An index outside the Status List is
// ErrIndexOutOfBounds. Section 8.3 steps 2 to 6.
func (r *Resolver) CheckStatus(ctx context.Context, reference *Reference) (status uint8, err error) {
	if reference == nil {
		return 0, fmt.Errorf("%w: no reference", ErrInvalidReference)
	}

	// ASVS v5.0.0-16.5.3: Fail closed. Without a verifier no status is returned.
	if r == nil || r.Verifier == nil {
		return 0, fmt.Errorf("%w: no verifier", ErrTokenInvalid)
	}

	if r.Fetcher == nil {
		return 0, fmt.Errorf("%w: no fetcher", ErrFetch)
	}

	token, err := r.resolve(ctx, reference.URI)
	if err != nil {
		return 0, err
	}

	return token.List.Get(reference.Index)
}

func (r *Resolver) resolve(ctx context.Context, uri string) (token *Token, err error) {
	for {
		// ASVS v5.0.0-15.4.1, v5.0.0-15.4.3: Shared objects are accessed safely. The cache and the pending fetches have
		// one lock, which is not held during a fetch.
		r.mu.Lock()

		if entry, ok := r.entries[uri]; ok {
			if now(r.Verifier.Clock).Before(entry.expires) {
				r.mu.Unlock()

				return entry.token, nil
			}

			delete(r.entries, uri)
		}

		// ASVS v5.0.0-15.2.2: Expensive work is bounded. Concurrent requests for the same list share one fetch.
		call, ok := r.inflight[uri]
		if !ok {
			break
		}

		call.waiters++

		r.mu.Unlock()

		select {
		case <-call.done:
		// ASVS v5.0.0-15.4.4: A waiting request is not stuck. It ends with its own context.
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrFetch, ctx.Err())
		}

		// A fetch ended by the leader's context says nothing about the status; a waiter with a live context retries.
		if ctx.Err() == nil && call.cancelled && call.err != nil {
			continue
		}

		return call.token, call.err
	}

	call := &resolverCall{done: make(chan struct{}), err: fmt.Errorf("%w: fetch did not complete", ErrFetch)}

	if r.inflight == nil {
		r.inflight = map[string]*resolverCall{}
	}

	r.inflight[uri] = call

	r.mu.Unlock()

	r.lead(ctx, uri, call)

	return call.token, call.err
}

// lead performs the shared fetch of a call and releases its waiters, also when the fetch panics.
func (r *Resolver) lead(ctx context.Context, uri string, call *resolverCall) {
	fetched := now(r.Verifier.Clock)

	// ASVS v5.0.0-15.4.3, v5.0.0-16.5.3: Waiting requests are always released, also after a panic, and then have an
	// error and not a status.
	defer func() {
		r.mu.Lock()

		delete(r.inflight, uri)

		if call.err == nil {
			r.store(uri, call.token, fetched)
		}

		r.mu.Unlock()

		close(call.done)
	}()

	call.token, call.err = r.fetch(ctx, uri)
	call.cancelled = ctx.Err() != nil
}

func (r *Resolver) fetch(ctx context.Context, uri string) (token *Token, err error) {
	compact, err := r.Fetcher.FetchStatusListToken(ctx, uri)
	if err != nil {
		if errors.Is(err, ErrFetch) {
			return nil, err
		}

		return nil, fmt.Errorf("%w: %w", ErrFetch, err)
	}

	// ASVS v5.0.0-9.1.1: The signature is verified before the contents of the token are accepted. Only a verified token
	// is cached.
	return r.Verifier.Verify(ctx, compact, uri)
}

// store caches token under uri, fetched at fetched. The ttl runs from the fetch. Section 13.7. The caller holds the
// lock.
func (r *Resolver) store(uri string, token *Token, fetched time.Time) {
	current := now(r.Verifier.Clock)
	expires := fetched.Add(r.ttl(token.TTL))

	// ASVS v5.0.0-9.2.1: A token is only used within its validity period. It is not cached beyond its 'exp'.
	if !token.ExpiresAt.IsZero() && token.ExpiresAt.Before(expires) {
		expires = token.ExpiresAt
	}

	if maxAge := r.Verifier.Policy.MaxAge; maxAge > 0 && token.IssuedAt.Add(maxAge).Before(expires) {
		expires = token.IssuedAt.Add(maxAge)
	}

	if !current.Before(expires) {
		return
	}

	if r.entries == nil {
		r.entries = map[string]*resolverEntry{}
	}

	// ASVS v5.0.0-15.2.2: Resource use is bounded. Entries which expired, and then those which expire first, are
	// removed when the cache is full.
	if limit := r.maxEntries(); len(r.entries) >= limit {
		r.evict(current, limit)
	}

	r.entries[uri] = &resolverEntry{token: token, expires: expires}
}

// evict drops the expired entries and then the entries that expire first until one more fits. The caller holds the
// lock.
func (r *Resolver) evict(current time.Time, limit int) {
	for uri, entry := range r.entries {
		if !current.Before(entry.expires) {
			delete(r.entries, uri)
		}
	}

	for len(r.entries) >= limit {
		var (
			first   string
			expires time.Time
		)

		for uri, entry := range r.entries {
			if first == "" || entry.expires.Before(expires) {
				first, expires = uri, entry.expires
			}
		}

		delete(r.entries, first)
	}
}

// ttl bounds the ttl claim by MinTTL and MaxTTL, MaxTTL taking precedence; a token without ttl is cached for MinTTL.
// Section 11.5.
func (r *Resolver) ttl(ttl time.Duration) time.Duration {
	minTTL, maxTTL := r.MinTTL, r.MaxTTL

	if minTTL <= 0 {
		minTTL = DefaultMinTTL
	}

	if maxTTL <= 0 {
		maxTTL = DefaultMaxTTL
	}

	return min(max(ttl, minTTL), maxTTL)
}

func (r *Resolver) maxEntries() int {
	if r.MaxEntries <= 0 {
		return DefaultMaxEntries
	}

	return r.MaxEntries
}

var (
	_ Checker = (*Resolver)(nil)
)
