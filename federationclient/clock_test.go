// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
)

func TestConfigClock(t *testing.T) {
	t.Run("ShouldDecideTheTimeWithTheClockOfTheConfig", func(t *testing.T) {
		e := newTestEnvironment(t)

		var offset atomic.Int64

		provider := &testClockProvider{clock: testClockFunc(func() time.Time { return e.f.Now().Add(time.Duration(offset.Load())) })}

		config := e.config()
		config.Clock = provider

		client, err := federationclient.New(config)
		require.NoError(t, err)

		assert.False(t, provider.saw(t.Name()))

		ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

		resolved, err := client.Provider(ctx, testProviderID)
		require.NoError(t, err)

		assert.True(t, provider.saw(t.Name()))

		provider.forget()

		_, err = client.CommonTrustAnchors(ctx, resolved)
		require.NoError(t, err)

		assert.True(t, provider.saw(t.Name()))

		offset.Store(int64(resolved.ExpiresAt.Sub(e.f.Now()) - time.Second))

		_, err = client.CommonTrustAnchors(ctx, resolved)
		require.NoError(t, err)

		offset.Store(int64(resolved.ExpiresAt.Sub(e.f.Now())))

		_, err = client.CommonTrustAnchors(ctx, resolved)
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		_, err = config.Chains.ValidateTrustChain(resolved.TrustChain)
		require.NoError(t, err)
	})

	t.Run("ShouldDateARequestObjectWithTheClockOfTheConfig", func(t *testing.T) {
		e := newTestRequestEnvironment(t)

		provider := &testClockProvider{clock: testClockFunc(func() time.Time { return e.f.Now().Add(5 * time.Second) })}

		config := e.config()
		config.Clock = provider

		client, err := federationclient.New(config)
		require.NoError(t, err)

		resolved, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		provider.forget()

		request, err := client.RequestObject(context.WithValue(t.Context(), testClockKey{}, t.Name()), resolved, federationclient.RequestObjectOptions{})
		require.NoError(t, err)

		_, payload := testVerified(t, request, &e.key.PublicKey)

		assert.EqualValues(t, e.f.Now().Add(5*time.Second).Unix(), payload["iat"])
		assert.True(t, provider.saw(t.Name()))
	})

	t.Run("ShouldUseTheSystemTimeWhenTheProviderHasNoClock", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.f.SetNow(time.Unix(1700000000, 0))

		config := e.config()

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		config.Clock = &testClockProvider{}

		client, err = federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Provider(t.Context(), testProviderID)
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldUseTheSystemTimeForChainsWhenTheProviderHasNoClock", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.f.SetNow(time.Now())

		past := testClockFunc(func() time.Time { return time.Unix(1700000000, 0) })

		chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher:      &federation.HTTPFetcher{Client: e.f.HTTPClient()},
			TrustAnchors: e.anchors,
			Options:      &federation.Options{Clock: past},
		})
		require.NoError(t, err)

		config := e.config()
		config.Chains = chains

		client, err := federationclient.New(config)
		require.NoError(t, err)

		_, err = client.Provider(t.Context(), testProviderID)
		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)

		config.Clock = &testClockProvider{}

		client, err = federationclient.New(config)
		require.NoError(t, err)

		provider, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, testProviderID, provider.EntityID)
	})
}

func TestConfigClockOfChains(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		err    error
	}{
		{"ShouldAcceptBeforeTheTrustChainExpiresByTheClock", 29 * time.Minute, nil},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name+"/OfTheProvider", func(t *testing.T) {
			e := newTestEnvironment(t)

			e.f.SetNow(time.Unix(1700000000, 0))
			e.f.Entity(testProviderID).SetLifetime(30 * time.Minute)

			config := testRealChains(t, e.f, e.config(), e.anchors, tc.offset)

			client, err := federationclient.New(config)
			require.NoError(t, err)

			_, err = client.Provider(t.Context(), testProviderID)

			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}

			assert.Nil(t, config.Chains.Options().Clock)
		})

		t.Run(tc.name+"/OfTheRelyingParty", func(t *testing.T) {
			e := newTestRequestEnvironment(t)

			e.f.SetNow(time.Unix(1700000000, 0))
			e.f.Entity(testClientID).SetLifetime(30 * time.Minute)

			config := testRealChains(t, e.f, e.config(), e.anchors, tc.offset)

			client, err := federationclient.New(config)
			require.NoError(t, err)

			resolved, err := client.Provider(t.Context(), testProviderID)
			require.NoError(t, err)

			_, err = client.RequestObject(t.Context(), resolved, federationclient.RequestObjectOptions{TrustChain: e.f.Entity(testClientID).Chain(testAnchorID)})

			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}

			assert.Nil(t, config.Chains.Options().Clock)
		})
	}
}

func TestConfigClockOfRegistrationChains(t *testing.T) {
	t.Run("ShouldRegisterAtTheTimeOfTheClock", func(t *testing.T) {
		e := newTestRegistrar(t)

		e.f.SetNow(time.Unix(1700000000, 0))

		config := testRealChains(t, e.f, e.config(), e.anchors, 0)

		client, err := federationclient.New(config)
		require.NoError(t, err)

		provider, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		_, err = client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		assert.NotEmpty(t, e.sent(t, 1)[0].statement.TrustChainHeader())
		assert.Nil(t, config.Chains.Options().Clock)
	})

	t.Run("ShouldAcceptAnotherTrustAnchorAtTheTimeOfTheClock", func(t *testing.T) {
		e := newTestRegistrar(t)

		e.f.SetNow(time.Unix(1700000000, 0))
		e.f.Entity(testIntermediateID).SetAuthorityHints(testAnchorID, testOtherAnchorID)

		config := testRealChains(t, e.f, e.config(), e.anchors, 0)

		client, err := federationclient.New(config)
		require.NoError(t, err)

		provider, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.Fail("rp.example", http.StatusServiceUnavailable)
		e.f.Handle("tb.example", e.superior(t, testOtherAnchorID, testIntermediateID))

		e.answer.claims = func(claims map[string]any) { claims["trust_anchor"] = testOtherAnchorID }

		registration, err := client.Register(t.Context(), provider, testRegistrationRequest())
		require.NoError(t, err)

		assert.Equal(t, testOtherAnchorID, registration.TrustAnchor)
	})
}

func TestConfigClockOfAuthorityHintChains(t *testing.T) {
	e := newTestRegistrar(t)

	const id = "https://in.example"

	e.f.SetNow(time.Unix(1700000000, 0))
	e.f.AddEntity(id, testAnchorID)
	e.f.Fail("in.example", http.StatusServiceUnavailable)

	client, err := federationclient.New(testRealChains(t, e.f, e.config(), e.anchors, 0))
	require.NoError(t, err)

	provider, err := client.Provider(t.Context(), testProviderID)
	require.NoError(t, err)

	request := testRegistrationRequest()
	request.AuthorityHints = []string{testIntermediateID, id}

	_, err = client.Register(t.Context(), provider, request)

	require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
	assert.NotErrorIs(t, err, federation.ErrInvalidTrustChain)
	assert.ErrorContains(t, err, id)
}

func testRealChains(t *testing.T, f *federationtest.Federation, config federationclient.Config, anchors []federation.TrustAnchor, offset time.Duration) (changed federationclient.Config) {
	t.Helper()

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: f.HTTPClient()}, TrustAnchors: anchors})
	require.NoError(t, err)

	config.Chains = chains
	config.Clock = &testClockProvider{clock: testClockFunc(func() time.Time { return f.Now().Add(offset) })}

	return config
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
