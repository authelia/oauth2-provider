// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestConfigClock(t *testing.T) {
	t.Run("ShouldDecideTheTimeWithTheClockOfTheConfig", func(t *testing.T) {
		f := federationtest.New(t)

		at := time.Unix(1900000000, 0)

		provider := &testClockProvider{clock: testClockFunc(func() time.Time { return at })}

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour
		config.Subordinates = entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))
		config.Clock = provider

		e, err := entity.New(config)
		require.NoError(t, err)

		assert.False(t, provider.saw(t.Name()))

		ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

		compact, err := e.EntityConfiguration(ctx)
		require.NoError(t, err)

		claims := testSegment(t, compact, 1)

		assert.EqualValues(t, at.Unix(), claims["iat"])
		assert.EqualValues(t, at.Add(time.Hour).Unix(), claims["exp"])
		assert.True(t, provider.saw(t.Name()))

		provider.forget()

		compact, err = e.SubordinateStatement(ctx, testLeafID)
		require.NoError(t, err)

		claims = testSegment(t, compact, 1)

		assert.EqualValues(t, at.Unix(), claims["iat"])
		assert.EqualValues(t, at.Add(time.Hour).Unix(), claims["exp"])
		assert.True(t, provider.saw(t.Name()))
	})

	t.Run("ShouldUseTheClockOfTheOptionsWithoutAClockOfTheConfig", func(t *testing.T) {
		f := federationtest.New(t)

		f.SetNow(time.Unix(1900000000, 0))

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.EqualValues(t, 1900000000, claims["iat"])
	})

	t.Run("ShouldUseTheSystemTimeWhenTheProviderHasNoClock", func(t *testing.T) {
		f := federationtest.New(t)

		f.SetNow(time.Unix(1900000000, 0))

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour
		config.Clock = &testClockProvider{}

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.InDelta(t, time.Now().Unix(), claims["iat"], 60)
	})

	t.Run("ShouldUseTheSystemTimeWithoutAClock", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour
		config.Options = nil

		claims := testSegment(t, testConfiguration(t, config), 1)

		assert.InDelta(t, time.Now().Unix(), claims["iat"], 60)
	})
}

func TestConfigClockOfChains(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		status int
		marks  int
	}{
		{"ShouldResolveBeforeTheTrustMarkExpiresByTheClock", 9 * time.Minute, http.StatusOK, 1},
		{"ShouldOmitATrustMarkWhichIsExpiredByTheClock", 10 * time.Minute, http.StatusOK, 0},
		{"ShouldResolveBeforeTheTrustChainExpiresByTheClock", 29 * time.Minute, http.StatusOK, 0},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, http.StatusBadRequest, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := testNewResolver(t, func(r *testResolver) {
				r.f.SetNow(time.Unix(1700000000, 0))

				chains := testRealChains(t, r.f, r.ta, r.ta2)

				r.config.Resolver.Chains = chains
				r.config.Resolver.TrustMarks.Chains = chains
				r.config.Resolver.TrustMarks.Options = nil
				r.config.Clock = &testClockProvider{clock: testClockFunc(func() time.Time { return r.f.Now().Add(tc.offset) })}

				r.issuerConfig.TrustMarkIssuer.Types[testMarkType] = entity.TrustMarkType{Lifespan: 10 * time.Minute}
			})

			r.leaf.SetLifetime(30 * time.Minute)
			r.setMarks(t, r.issue(t, testMarkType))

			recorder := r.resolve(t, testLeafID, testAnchorID)

			require.Equal(t, tc.status, recorder.Code, recorder.Body.String())

			if tc.status != http.StatusOK {
				assert.Contains(t, recorder.Body.String(), "invalid_trust_chain")

				return
			}

			marks, _ := testSegment(t, recorder.Body.String(), 1)["trust_marks"].([]any)

			assert.Len(t, marks, tc.marks)
		})
	}
}

func TestConfigClockOfClientAuthenticationChains(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		status int
	}{
		{"ShouldAuthenticateBeforeTheTrustChainExpiresByTheClock", 29 * time.Minute, http.StatusOK},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var f *federationtest.Federation

			now := func() time.Time { return f.Now().Add(tc.offset) }

			a := testNewAuthAt(t, now, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
				f = a.f

				f.SetNow(time.Unix(1700000000, 0))

				a.config.ClientAuthentication.Chains = testRealChains(t, a.f, a.f.Entity(testAnchorID))
				a.config.Options = nil
				a.config.Clock = &testClockProvider{clock: testClockFunc(now)}
			})

			a.f.Entity(testLeafID).SetLifetime(30 * time.Minute)

			fetch := testAuthEndpoints()[0]

			recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

			assert.Equal(t, tc.status, recorder.Code, recorder.Body.String())
		})
	}
}

func TestConfigClockOfSharedDiscovery(t *testing.T) {
	r := testNewResolver(t, func(r *testResolver) {
		r.f.SetNow(time.Unix(1700000000, 0))

		chains := testRealChains(t, r.f, r.ta, r.ta2)

		r.config.Resolver.Chains = chains
		r.config.Resolver.TrustMarks.Chains = chains
		r.config.Resolver.TrustMarks.Options = nil
		r.config.Resolver.Cache = entity.NewMemoryResolveCache(testContextClock{clock: r.f})
		r.config.Clock = testContextClock{clock: r.f}
	})

	request := httptest.NewRequestWithContext(context.WithValue(t.Context(), testClockKey{}, t.Name()), http.MethodGet, testResolveTarget(testLeafID, testAnchorID), nil)

	recorder := httptest.NewRecorder()

	r.e.ServeResolve(recorder, request)

	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

	assert.EqualValues(t, r.f.Now().Unix(), testSegment(t, recorder.Body.String(), 1)["iat"])
}

func TestMemoryReplayClockProvider(t *testing.T) {
	testCases := []struct {
		name     string
		offset   time.Duration
		lifespan time.Duration
		err      error
	}{
		{"ShouldRefuseAReplayWhenTheClockIsBehindTheSystemTime", -time.Hour, time.Minute, entity.ErrClientAssertionReplayed},
		{"ShouldRefuseAReplayWhenTheClockIsAheadOfTheSystemTime", time.Hour, time.Minute, entity.ErrClientAssertionReplayed},
		{"ShouldRefuseAReplayOfARecordWhichIsExpiredByTheClock", time.Hour, -30 * time.Second, entity.ErrClientAssertionReplayed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &testClockProvider{clock: testClockFunc(func() time.Time { return time.Now().Add(tc.offset) })}

			replay := entity.NewMemoryReplay(provider)

			ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

			expires := time.Now().Add(tc.offset + tc.lifespan)

			require.NoError(t, replay.Record(ctx, testLeafID, "a", expires))

			assert.True(t, provider.saw(t.Name()))
			assert.Equal(t, tc.err, replay.Record(ctx, testLeafID, "a", expires))
		})
	}

	t.Run("ShouldUseTheSystemTimeWhenTheProviderHasNoClock", func(t *testing.T) {
		replay := entity.NewMemoryReplay(&testClockProvider{})

		require.NoError(t, replay.Record(t.Context(), testLeafID, "a", time.Now().Add(time.Minute)))

		assert.Equal(t, entity.ErrClientAssertionReplayed, replay.Record(t.Context(), testLeafID, "a", time.Now().Add(time.Minute)))
	})
}

func TestMemoryResolveCacheClockProvider(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		usable time.Duration
		ok     bool
	}{
		{"ShouldKeepByAClockBehindTheSystemTime", -2 * time.Hour, time.Hour, true},
		{"ShouldNotKeepByAClockAheadOfTheSystemTime", 2 * time.Hour, -time.Hour, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &testClockProvider{clock: testClockFunc(func() time.Time { return time.Now().Add(tc.offset) })}

			cache := entity.NewMemoryResolveCache(provider)

			resolution := &entity.Resolution{
				Response:    &federation.ResolveResponse{Issuer: testResolverID, Subject: testLeafID},
				UsableUntil: time.Now().Add(tc.offset + tc.usable),
			}

			cache.Set(context.WithValue(t.Context(), testClockKey{}, "set"), testLeafID, testAnchorID, resolution)

			_, ok := cache.Get(context.WithValue(t.Context(), testClockKey{}, "get"), testLeafID, testAnchorID)

			assert.Equal(t, tc.ok, ok)
			assert.True(t, provider.saw("set"))
			assert.True(t, provider.saw("get"))
		})
	}
}

func testRealChains(t *testing.T, f *federationtest.Federation, anchors ...*federationtest.Entity) (chains *federation.ChainResolver) {
	t.Helper()

	config := federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: f.HTTPClient()}}

	for _, anchor := range anchors {
		config.TrustAnchors = append(config.TrustAnchors, anchor.TrustAnchor())
	}

	chains, err := federation.NewChainResolver(config)
	require.NoError(t, err)

	return chains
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

func (p *testClockProvider) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.seen = nil
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}

func (f testClockFunc) GetClock(_ context.Context) (c clock.Clock) {
	return f
}
