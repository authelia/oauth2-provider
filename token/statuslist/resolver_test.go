// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestResolver_Cache(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 16, map[uint64]uint8{3: StatusInvalid})

	testCases := []struct {
		name    string
		ttl     time.Duration
		exp     time.Duration
		hit     time.Duration
		refetch time.Duration
	}{
		{"ShouldCacheForTTL", time.Hour, 24 * time.Hour, 59 * time.Minute, time.Hour},
		{"ShouldRaiseTTLToMinTTL", time.Second, 24 * time.Hour, 59 * time.Second, DefaultMinTTL},
		{"ShouldCutTTLToMaxTTL", 30 * 24 * time.Hour, 40 * 24 * time.Hour, 23 * time.Hour, DefaultMaxTTL},
		{"ShouldCacheWithoutTTLForMinTTL", 0, 24 * time.Hour, 59 * time.Second, DefaultMinTTL},
		{"ShouldCacheUntilExpiry", time.Hour, 10 * time.Minute, 9 * time.Minute, 10 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newTestClock()
			fetcher := &testFetcher{}
			fetcher.set(testURI, issueTestToken(t, pki, testURI, list, tc.ttl, tc.exp))

			resolver := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher}
			reference := &Reference{URI: testURI, Index: 3}

			status, err := resolver.CheckStatus(t.Context(), reference)
			require.NoError(t, err)
			assert.Equal(t, StatusInvalid, status)
			assert.Equal(t, int64(1), fetcher.calls.Load())

			clock.Advance(tc.hit)

			status, err = resolver.CheckStatus(t.Context(), &Reference{URI: testURI, Index: 2})
			require.NoError(t, err)
			assert.Equal(t, StatusValid, status)
			assert.Equal(t, int64(1), fetcher.calls.Load())

			fetcher.set(testURI, issueTestTokenAt(t, pki, testURI, list, clock.Now(), time.Hour, 24*time.Hour))
			clock.Advance(tc.refetch - tc.hit)

			status, err = resolver.CheckStatus(t.Context(), reference)
			require.NoError(t, err)
			assert.Equal(t, StatusInvalid, status)
			assert.Equal(t, int64(2), fetcher.calls.Load())
		})
	}
}

func TestResolver_TTLFromFetch(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, map[uint64]uint8{1: StatusInvalid})
	clock := newTestClock()
	fetcher := &testSlowFetcher{testFetcher: &testFetcher{}, clock: clock, delay: 10 * time.Minute}
	fetcher.set(testURI, issueTestTokenAt(t, pki, testURI, list, clock.Now(), time.Hour, 24*time.Hour))

	resolver := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher}
	reference := &Reference{URI: testURI, Index: 1}

	_, err := resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)

	clock.Advance(49 * time.Minute)

	_, err = resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, int64(1), fetcher.calls.Load())

	clock.Advance(time.Minute)

	status, err := resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, StatusInvalid, status)
	assert.Equal(t, int64(2), fetcher.calls.Load())
}

func TestResolver_TTLBounds(t *testing.T) {
	testCases := []struct {
		name     string
		minTTL   time.Duration
		maxTTL   time.Duration
		ttl      time.Duration
		expected time.Duration
	}{
		{"ShouldUseDefaultsWithoutBounds", 0, 0, time.Hour, time.Hour},
		{"ShouldRaiseToMinTTL", 2 * time.Minute, 0, time.Second, 2 * time.Minute},
		{"ShouldCutToMaxTTL", 0, time.Hour, 2 * time.Hour, time.Hour},
		{"ShouldCutToMaxTTLBelowDefaultMinTTL", 0, 10 * time.Second, time.Hour, 10 * time.Second},
		{"ShouldCacheWithoutTTLForMaxTTLBelowDefaultMinTTL", 0, 10 * time.Second, 0, 10 * time.Second},
		{"ShouldPreferMaxTTLOverHigherMinTTL", 2 * time.Minute, time.Minute, 0, time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &Resolver{MinTTL: tc.minTTL, MaxTTL: tc.maxTTL}

			assert.Equal(t, tc.expected, resolver.ttl(tc.ttl))
		})
	}
}

func TestResolver_Eviction(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)
	clock := newTestClock()
	fetcher := &testFetcher{}

	uris := make([]string, DefaultMaxEntries+1)

	for i := range uris {
		uris[i] = fmt.Sprintf("https://example.com/statuslists/%d", i)

		ttl := time.Hour + time.Duration(i)*time.Minute
		if i == 5 {
			ttl = 2 * time.Minute
		}

		fetcher.set(uris[i], issueTestToken(t, pki, uris[i], list, ttl, 24*time.Hour))
	}

	resolver := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher}

	for _, uri := range uris {
		_, err := resolver.CheckStatus(t.Context(), &Reference{URI: uri})
		require.NoError(t, err)
	}

	assert.Equal(t, int64(DefaultMaxEntries+1), fetcher.calls.Load())
	assert.Len(t, resolver.entries, DefaultMaxEntries)
	assert.NotContains(t, resolver.entries, uris[5])

	for _, i := range []int{0, 4, 6, DefaultMaxEntries} {
		_, err := resolver.CheckStatus(t.Context(), &Reference{URI: uris[i]})
		require.NoError(t, err)
	}

	assert.Equal(t, int64(DefaultMaxEntries+1), fetcher.calls.Load())

	_, err := resolver.CheckStatus(t.Context(), &Reference{URI: uris[5]})
	require.NoError(t, err)
	assert.Equal(t, int64(DefaultMaxEntries+2), fetcher.calls.Load())
	assert.Len(t, resolver.entries, DefaultMaxEntries)

	small := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher, MaxEntries: 2}

	for _, i := range []int{1, 2} {
		_, err = small.CheckStatus(t.Context(), &Reference{URI: uris[i]})
		require.NoError(t, err)
	}

	clock.Advance(time.Hour + time.Minute)

	_, err = small.CheckStatus(t.Context(), &Reference{URI: uris[3]})
	require.NoError(t, err)
	assert.Len(t, small.entries, 2)
	assert.Contains(t, small.entries, uris[2])
	assert.Contains(t, small.entries, uris[3])
}

func TestResolver_Expiry(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, map[uint64]uint8{1: StatusInvalid})
	clock := newTestClock()
	fetcher := &testFetcher{}
	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 10*time.Minute))

	resolver := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher}
	reference := &Reference{URI: testURI, Index: 1}

	_, err := resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)

	clock.Advance(10*time.Minute - time.Second)

	_, err = resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, int64(1), fetcher.calls.Load())

	clock.Advance(time.Second)

	status, err := resolver.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrExpired)
	assert.Equal(t, StatusValid, status)
	assert.Equal(t, int64(2), fetcher.calls.Load())

	fetcher.set(testURI, issueTestTokenAt(t, pki, testURI, list, clock.Now(), time.Hour, time.Hour))

	status, err = resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, StatusInvalid, status)
	assert.Equal(t, int64(3), fetcher.calls.Load())

	stale := &Resolver{Verifier: pki.verifier(clock), Fetcher: fetcher}
	stale.Verifier.Policy.MaxAge = 30 * time.Minute

	_, err = stale.CheckStatus(t.Context(), reference)
	require.NoError(t, err)

	clock.Advance(30*time.Minute - time.Second)

	_, err = stale.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, int64(4), fetcher.calls.Load())

	clock.Advance(time.Second)

	_, err = stale.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, int64(5), fetcher.calls.Load())

	clock.Advance(time.Second)

	_, err = stale.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrStale)
	assert.Equal(t, int64(6), fetcher.calls.Load())
}

func TestResolver_SingleFlight(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, map[uint64]uint8{1: StatusInvalid})
	fetcher := &testFetcher{release: make(chan struct{})}
	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 24*time.Hour))

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}

	var (
		wg       sync.WaitGroup
		statuses = make([]uint8, 32)
		errs     = make([]error, 32)
		started  sync.WaitGroup
	)

	started.Add(32)

	for i := range 32 {
		wg.Go(func() {
			started.Done()

			statuses[i], errs[i] = resolver.CheckStatus(context.Background(), &Reference{URI: testURI, Index: 1})
		})
	}

	started.Wait()
	time.Sleep(50 * time.Millisecond)
	close(fetcher.release)
	wg.Wait()

	assert.Equal(t, int64(1), fetcher.calls.Load())

	for i := range 32 {
		assert.NoError(t, errs[i])
		assert.Equal(t, StatusInvalid, statuses[i])
	}
}

func TestResolver_SingleFlightWaiterContext(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)
	fetcher := &testFetcher{release: make(chan struct{})}
	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 24*time.Hour))

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}

	leader := make(chan error, 1)

	go func() {
		_, err := resolver.CheckStatus(context.Background(), &Reference{URI: testURI})
		leader <- err
	}()

	require.Eventually(t, func() bool { return fetcher.calls.Load() == 1 }, time.Second, time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := resolver.CheckStatus(ctx, &Reference{URI: testURI})
	assert.ErrorIs(t, err, ErrFetch)
	assert.ErrorIs(t, err, context.Canceled)

	close(fetcher.release)
	require.NoError(t, <-leader)
	assert.Equal(t, int64(1), fetcher.calls.Load())
}

func TestResolver_SingleFlightLeaderCancelled(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, map[uint64]uint8{1: StatusInvalid})
	fetcher := &testFetcher{release: make(chan struct{})}
	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 24*time.Hour))

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}

	ctx, cancel := context.WithCancel(context.Background())
	leader := make(chan error, 1)

	go func() {
		_, err := resolver.CheckStatus(ctx, &Reference{URI: testURI, Index: 1})
		leader <- err
	}()

	require.Eventually(t, func() bool { return fetcher.calls.Load() == 1 }, time.Second, time.Millisecond)

	type result struct {
		status uint8
		err    error
	}

	waiter := make(chan result, 1)

	go func() {
		status, err := resolver.CheckStatus(context.Background(), &Reference{URI: testURI, Index: 1})
		waiter <- result{status, err}
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	assert.ErrorIs(t, <-leader, context.Canceled)

	close(fetcher.release)

	actual := <-waiter
	require.NoError(t, actual.err)
	assert.Equal(t, StatusInvalid, actual.status)
	assert.Equal(t, int64(2), fetcher.calls.Load())
}

func TestResolver_SingleFlightFetchDeadline(t *testing.T) {
	pki := newTestPKI(t)
	fetcher := &testFetcher{release: make(chan struct{}), err: fmt.Errorf("client timeout: %w", context.DeadlineExceeded)}

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}

	var (
		wg   sync.WaitGroup
		errs = make([]error, 8)
	)

	for i := range 8 {
		wg.Go(func() {
			_, errs[i] = resolver.CheckStatus(context.Background(), &Reference{URI: testURI, Index: 1})
		})
	}

	require.Eventually(t, func() bool {
		resolver.mu.Lock()
		defer resolver.mu.Unlock()

		call, ok := resolver.inflight[testURI]

		return ok && call.waiters == 7
	}, 5*time.Second, time.Millisecond)

	close(fetcher.release)
	wg.Wait()

	assert.Equal(t, int64(1), fetcher.calls.Load())

	for i := range 8 {
		assert.ErrorIs(t, errs[i], ErrFetch)
		assert.ErrorIs(t, errs[i], context.DeadlineExceeded)
	}
}

func TestResolver_FailureNotCached(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 8, nil)
	fetcher := &testFetcher{err: errTestRead}

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}
	reference := &Reference{URI: testURI}

	_, err := resolver.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrFetch)
	assert.ErrorIs(t, err, errTestRead)

	_, err = resolver.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrFetch)
	assert.Equal(t, int64(2), fetcher.calls.Load())

	fetcher.mu.Lock()
	fetcher.err = nil
	fetcher.mu.Unlock()

	fetcher.set(testURI, signTestToken(t, pki.otherKey, jose.ES256, map[string]any{"typ": TokenType, "x5c": testChainHeader(pki.leaf, pki.intermediate)}, testClaims(t, list)))

	_, err = resolver.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrTokenInvalid)

	_, err = resolver.CheckStatus(t.Context(), reference)
	assert.ErrorIs(t, err, ErrTokenInvalid)
	assert.Equal(t, int64(4), fetcher.calls.Load())

	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 24*time.Hour))

	_, err = resolver.CheckStatus(t.Context(), reference)
	require.NoError(t, err)
	assert.Equal(t, int64(5), fetcher.calls.Load())
	assert.Empty(t, resolver.inflight)
}

func TestResolver_OutOfBounds(t *testing.T) {
	pki := newTestPKI(t)
	list := newTestList(t, 1, 16, map[uint64]uint8{15: StatusInvalid})
	fetcher := &testFetcher{}
	fetcher.set(testURI, issueTestToken(t, pki, testURI, list, time.Hour, 24*time.Hour))

	resolver := &Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: fetcher}

	status, err := resolver.CheckStatus(t.Context(), &Reference{URI: testURI, Index: 15})
	require.NoError(t, err)
	assert.Equal(t, StatusInvalid, status)

	_, err = resolver.CheckStatus(t.Context(), &Reference{URI: testURI, Index: 16})
	assert.ErrorIs(t, err, ErrIndexOutOfBounds)
}

func TestResolver_Misconfigured(t *testing.T) {
	pki := newTestPKI(t)

	_, err := (&Resolver{Verifier: pki.verifier(newTestClock()), Fetcher: &testFetcher{}}).CheckStatus(t.Context(), nil)
	assert.ErrorIs(t, err, ErrInvalidReference)

	_, err = (&Resolver{Verifier: pki.verifier(newTestClock())}).CheckStatus(t.Context(), &Reference{URI: testURI})
	assert.ErrorIs(t, err, ErrFetch)

	_, err = (&Resolver{Fetcher: &testFetcher{}}).CheckStatus(t.Context(), &Reference{URI: testURI})
	assert.ErrorIs(t, err, ErrTokenInvalid)

	var resolver *Resolver

	_, err = resolver.CheckStatus(t.Context(), &Reference{URI: testURI})
	assert.ErrorIs(t, err, ErrTokenInvalid)
}
