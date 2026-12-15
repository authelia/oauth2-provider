// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
)

func TestRegistrationConfigClockOfChains(t *testing.T) {
	testCases := []struct {
		name   string
		offset time.Duration
		header string
		code   string
	}{
		{"ShouldRegisterBeforeTheTrustChainExpiresByTheClock", 29 * time.Minute, "", ""},
		{"ShouldRefuseATrustChainWhichIsExpiredByTheClock", 30 * time.Minute, "", "invalid_trust_chain"},
		{"ShouldAcceptATrustChainOfTheRequestBeforeItExpiresByTheClock", 29 * time.Minute, "trust_chain", ""},
		{"ShouldRefuseATrustChainOfTheRequestWhichIsExpiredByTheClock", 30 * time.Minute, "trust_chain", "invalid_trust_chain"},
		{"ShouldAcceptAPeerTrustChainBeforeItExpiresByTheClock", 29 * time.Minute, "peer_trust_chain", ""},
		{"ShouldRefuseAPeerTrustChainWhichIsExpiredByTheClock", 30 * time.Minute, "peer_trust_chain", "invalid_trust_chain"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.f.SetNow(time.Unix(1700000000, 0))

				testRealChains(t, e)

				e.config.RequireTrustChain = tc.header == "trust_chain"
				e.config.Clock = &testClockProvider{clock: testClockFunc(func() time.Time { return e.f.Now().Add(tc.offset) })}
			})

			e.a.SetLifetime(30 * time.Minute)
			e.b.SetLifetime(30 * time.Minute)

			var header map[string]any

			switch tc.header {
			case "trust_chain":
				header = map[string]any{tc.header: e.rp.Chain(testA)}
			case "peer_trust_chain":
				header = map[string]any{tc.header: e.op.Chain(testA)}
			}

			_, err := e.handler.process(t.Context(), federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, header)))

			if tc.code == "" {
				require.NoError(t, err)
				assert.NotNil(t, e.record(t, testRP))
			} else {
				requireFederationError(t, err, tc.code)
				assert.Nil(t, e.record(t, testRP))
			}
		})
	}
}

func TestRegistrationWhichExpiredWhileItWaitedForTheStorage(t *testing.T) {
	e := newTestEnv(t, func(e *testEnv) {
		e.config.MaxLifespan = time.Minute

		e.store = &testAdvancingStore{testStore: e.store, advance: func() { e.f.SetNow(e.f.Now().Add(time.Minute)) }}
	})

	_, err := e.resolve(t)
	requireRefused(t, err, oauth2.ErrInvalidTrustChain)
	assert.Nil(t, e.record(t, testRP))
}

func TestRegistrationConfigClock(t *testing.T) {
	var offset atomic.Int64

	offset.Store(int64(5 * time.Second))

	provider := &testClockProvider{}

	e := newExplicitEnv(t, func(e *testEnv) {
		provider.clock = testClockFunc(func() time.Time { return e.f.Now().Add(time.Duration(offset.Load())) })

		e.config.Clock = provider
	})

	ctx := context.WithValue(t.Context(), testClockKey{}, t.Name())

	compact, err := e.handler.process(ctx, federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, nil)))
	require.NoError(t, err)

	response, err := federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationResponse, e.f.Options())
	require.NoError(t, err)

	record := e.record(t, testRP)

	require.NotNil(t, record)
	assert.Equal(t, e.f.Now().Add(5*time.Second).Unix(), response.IssuedAt)
	assert.True(t, record.RegisteredAt.Equal(e.f.Now().Add(5*time.Second)))
	assert.True(t, provider.saw(t.Name()))

	lasting := e.request(t, e.rp, func(claims map[string]any) { claims["exp"] = e.f.Now().Add(2 * evidenceLifespan).Unix() }, nil)

	offset.Store(int64(evidenceLifespan))

	_, err = e.handler.process(ctx, federation.MediaTypeEntityStatement, []byte(lasting))
	requireFederationError(t, err, "invalid_request", "issued more than 24 hours ago")
}

type testAdvancingStore struct {
	testStore

	advance func()
}

func (s *testAdvancingStore) CountOpenIDFederationRegistrations(ctx context.Context, domain string) (count int, err error) {
	s.advance()

	return s.testStore.CountOpenIDFederationRegistrations(ctx, domain)
}
