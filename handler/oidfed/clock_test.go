// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
)

func TestConfigClock(t *testing.T) {
	t.Run("ShouldDecideTheTimeWithTheClockOfTheConfig", func(t *testing.T) {
		var offset atomic.Int64

		offset.Store(int64(5 * time.Second))

		provider := &testClockProvider{}

		e := newTestEnv(t, func(e *testEnv) {
			provider.clock = testClockFunc(func() time.Time { return e.f.Now().Add(time.Duration(offset.Load())) })

			e.config.MaxLifespan, e.config.Clock = time.Minute, provider
		})

		ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

		_, err := e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
		require.NoError(t, err)

		record := e.record(t, testRP)

		require.NotNil(t, record)
		assert.True(t, record.RegisteredAt.Equal(e.f.Now().Add(5*time.Second)))
		assert.True(t, record.ExpiresAt.Equal(e.f.Now().Add(time.Minute+5*time.Second)))
		assert.True(t, provider.saw(t.Name()))

		e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

		client, err := e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
		require.NoError(t, err)

		assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())

		offset.Store(int64(time.Minute + 5*time.Second))

		client, err = e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
		require.NoError(t, err)

		assert.Equal(t, []string{testRP + "/next"}, client.GetRedirectURIs())
	})

	t.Run("ShouldUseTheClockOfTheChainsWithoutAClockOfTheConfig", func(t *testing.T) {
		e := newTestEnv(t)

		opts := e.resolver.options(t.Context())

		assert.Equal(t, e.f.Now(), e.resolver.now(t.Context()))
		assert.Equal(t, e.f.Now(), opts.Clock.Now())
	})

	t.Run("ShouldUseTheSystemTimeWhenTheProviderHasNoClock", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.Clock = &testClockProvider{} })

		e.f.SetNow(time.Unix(1700000000, 0))

		assert.WithinDuration(t, time.Now(), e.resolver.now(t.Context()), time.Minute)
		assert.Equal(t, clock.Real{}, e.resolver.options(t.Context()).Clock)
	})

	t.Run("ShouldGiveTheOptionsOfACallTheClockOfTheConfig", func(t *testing.T) {
		at := time.Unix(1700000000, 0)

		e := newTestEnv(t, func(e *testEnv) {
			e.config.Clock = &testClockProvider{clock: testClockFunc(func() time.Time { return at })}
		})

		opts := e.resolver.options(t.Context())

		assert.Equal(t, at, opts.Clock.Now())
		assert.Equal(t, e.f.Now(), e.config.Chains.Options().Clock.Now())
	})
}

func TestConfigClockOfEvidence(t *testing.T) {
	at := time.Unix(1700000000, 0)

	e := newTestEnv(t, func(e *testEnv) {
		e.f.SetNow(at)

		e.config.Clock = testContextClock{clock: testClockFunc(func() time.Time { return at })}
	})

	ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

	_, err := e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
	require.NoError(t, err)

	e.provider.OpenIDFederationClientRegistrationTypes = []string{oauth2.OpenIDFederationRegistrationTypeExplicit}

	_, err = e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
	requireUnregistered(t, err)
}

func TestConfigClockOfSuppliedChains(t *testing.T) {
	supplied := func(e *testEnv) []string { return e.rp.Chain(testA) }

	changed := func(e *testEnv) (chain []string) {
		chain = e.rp.Chain(testA)

		e.setMetadata(map[string]any{"client_name": "Changed"})

		return chain
	}

	marked := func(e *testEnv) []string {
		e.setMarks(e.mark(t, testMarkType, 10*time.Minute))

		return e.rp.Chain(testA)[:2]
	}

	required := func(e *testEnv) { e.config.RequiredTrustMarks = []string{testMarkType} }

	testCases := []struct {
		name    string
		offset  time.Duration
		setup   func(e *testEnv)
		chain   func(e *testEnv) []string
		err     *oauth2.RFC6749Error
		unasked bool
	}{
		{"ShouldUseATrustChainBeforeItExpiresByTheClock", 29 * time.Minute, nil, supplied, nil, true},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, nil, supplied, oauth2.ErrInvalidTrustChain, false},
		{"ShouldConfirmATrustChainAtTheTimeOfTheClock", 29 * time.Minute, nil, changed, nil, true},
		{"ShouldObtainTheTrustAnchorOfATrustMarkAtTheTimeOfTheClock", 9 * time.Minute, required, marked, nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewRealChains(t, tc.offset, tc.setup)

			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), tc.chain(e), nil), testRP)

			if tc.unasked {
				assert.Zero(t, e.f.Requests(testHostA))
			}

			if tc.err == nil {
				require.NoError(t, err)
			} else {
				requireRefused(t, err, tc.err)
			}
		})
	}
}

func TestConfigClockOfChains(t *testing.T) {
	required := func(e *testEnv) { e.config.RequiredTrustMarks = []string{testMarkType} }

	testCases := []struct {
		name   string
		offset time.Duration
		setup  func(e *testEnv)
		err    *oauth2.RFC6749Error
	}{
		{"ShouldResolveBeforeTheTrustChainExpiresByTheClock", 29 * time.Minute, nil, nil},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, nil, oauth2.ErrInvalidTrustChain},
		{"ShouldAcceptATrustMarkBeforeItExpiresByTheClock", 9 * time.Minute, required, nil},
		{"ShouldRefuseATrustMarkWhichIsExpiredByTheClock", 10 * time.Minute, required, oauth2.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewRealChains(t, tc.offset, tc.setup)

			e.setMarks(e.mark(t, testMarkType, 10*time.Minute))

			client, err := e.resolve(t)

			if tc.err == nil {
				require.NoError(t, err)
				assert.Equal(t, testRP, client.GetID())
			} else {
				requireRefused(t, err, tc.err)
			}

			assert.Nil(t, e.config.Chains.Options().Clock)
		})
	}
}

func TestConfigClockOfPeerChains(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		err    *oauth2.RFC6749Error
	}{
		{"ShouldAcceptAPeerTrustChainBeforeItExpiresByTheClock", 29 * time.Minute, nil},
		{"ShouldRefuseAPeerTrustChainWhichIsExpiredByTheClock", 30 * time.Minute, oauth2.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewRealChains(t, tc.offset, nil)

			_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testA)), testRP)

			if tc.err == nil {
				require.NoError(t, err)
			} else {
				requireRefused(t, err, tc.err)
			}
		})
	}
}

func TestConfigClockOfTheEntityConfiguration(t *testing.T) {
	e := newTestEnv(t, func(e *testEnv) {
		e.f.SetNow(time.Unix(1700000000, 0))

		chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher:      &federation.HTTPFetcher{Client: e.f.HTTPClient()},
			TrustAnchors: []federation.TrustAnchor{e.a.TrustAnchor(), e.b.TrustAnchor()},
			Options:      &federation.Options{Clock: testClockFunc(func() time.Time { return e.f.Now().Add(48 * time.Hour) })},
		})
		require.NoError(t, err)

		e.config.Chains, e.config.TrustMarks = chains, &federation.TrustMarkValidator{Chains: chains}
		e.config.Clock = &testClockProvider{clock: testClockFunc(e.f.Now)}
	})

	client, err := e.resolveWith(t, e.rp.Chain(testA))
	require.NoError(t, err)

	assert.Equal(t, testRP, client.GetID())
	require.NotNil(t, e.record(t, testRP))

	e.f.SetNow(e.f.Now().Add(time.Minute))

	e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }))

	client, err = e.resolveWith(t, e.rp.Chain(testA))
	require.NoError(t, err)

	assert.Equal(t, testRP, client.GetID())
	assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
}

func TestIsEntityClock(t *testing.T) {
	e := newTestEnv(t, func(e *testEnv) {
		e.f.SetNow(time.Unix(1700000000, 0))

		e.config.Clock = testContextClock{clock: testClockFunc(e.f.Now)}
	})

	ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

	_, err := e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
	require.NoError(t, err)

	e.resolver.config.AllowedDomainSuffixes = []string{"other.example"}

	_, err = e.resolver.ResolveOpenIDFederationClient(ctx, testRP)
	requireRefused(t, err, oauth2.ErrInvalidTrustChain)
}

func TestPruneClock(t *testing.T) {
	at := time.Unix(1700000000, 0)

	e := newTestEnv(t, func(e *testEnv) {
		e.config.Clock = testContextClock{clock: testClockFunc(func() time.Time { return at })}
	})

	storage := &testPruneStorage{OpenIDFederationStorage: e.resolver.config.Storage, pruned: make(chan testPrune, 1)}

	e.resolver.config.Storage = storage

	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), testClockKey{}, t.Name()))

	e.resolver.prune(ctx)

	cancel()

	select {
	case pruned := <-storage.pruned:
		assert.True(t, pruned.before.Equal(at.Add(-evidenceLifespan)))
		assert.Equal(t, t.Name(), pruned.value)
		assert.NoError(t, pruned.err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the expired registrations were not deleted")
	}
}

func TestFixedClock(t *testing.T) {
	at := time.Unix(1700000000, 0).In(time.FixedZone("", 3600))

	assert.Equal(t, at, fixedClock{now: at}.Now())
	assert.Equal(t, at.UTC(), fixedClock{now: at}.NowUTC())
}

type testClockKey struct{}

type testClockProvider struct {
	mu    sync.Mutex
	clock clock.Clock
	seen  []any
}

func (p *testClockProvider) GetClock(ctx context.Context) (c clock.Clock) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.seen = append(p.seen, ctx.Value(testClockKey{}))

	return p.clock
}

func (p *testClockProvider) saw(value any) (saw bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, seen := range p.seen {
		if seen == value {
			return true
		}
	}

	return false
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}

func testRealChains(t *testing.T, e *testEnv) {
	t.Helper()

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: e.f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{e.a.TrustAnchor(), e.b.TrustAnchor()},
	})
	require.NoError(t, err)

	e.config.Chains, e.config.TrustMarks = chains, &federation.TrustMarkValidator{Chains: chains}
}

func testNewRealChains(t *testing.T, offset time.Duration, setup func(e *testEnv)) (e *testEnv) {
	t.Helper()

	e = newTestEnv(t, func(e *testEnv) {
		e.f.SetNow(time.Unix(1700000000, 0))

		testRealChains(t, e)

		e.config.Clock = &testClockProvider{clock: testClockFunc(func() time.Time { return e.f.Now().Add(offset) })}

		if setup != nil {
			setup(e)
		}
	})

	e.a.SetLifetime(30 * time.Minute)
	e.b.SetLifetime(30 * time.Minute)

	return e
}

type testPrune struct {
	before time.Time
	value  any
	err    error
}

type testPruneStorage struct {
	oauth2.OpenIDFederationStorage

	pruned chan testPrune
}

func (s *testPruneStorage) DeleteExpiredOpenIDFederationRegistrations(ctx context.Context, before time.Time) (err error) {
	s.pruned <- testPrune{before: before, value: ctx.Value(testClockKey{}), err: ctx.Err()}

	return nil
}

type testContextClock struct {
	clock clock.Clock
}

func (p testContextClock) GetClock(ctx context.Context) (c clock.Clock) {
	if ctx.Value(testClockKey{}) == nil {
		return nil
	}

	return p.clock
}
