// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestFederationClock(t *testing.T) {
	f := federationtest.New(t)

	at := time.Unix(1700000000, 0).In(time.FixedZone("", 3600))

	f.SetNow(at)

	var provided clock.Clock = f

	assert.Equal(t, at, provided.Now())
	assert.Equal(t, at.UTC(), provided.NowUTC())
	assert.Equal(t, time.UTC, provided.NowUTC().Location())
	assert.Same(t, f, f.Options().Clock)
}

func TestOptionsClockOfAValidation(t *testing.T) {
	f := federationtest.New(t)

	anchor := f.AddEntity("https://ta.example")

	statement, err := federation.ParseEntityStatement(anchor.Configuration(), federation.KindEntityStatement, f.Options())
	require.NoError(t, err)

	expires := time.Unix(statement.ExpiresAt, 0)

	testCases := []struct {
		name string
		at   time.Time
		err  bool
	}{
		{"ShouldAcceptBeforeTheExpirationByTheClock", expires.Add(-time.Second), false},
		{"ShouldRefuseAtTheExpirationByTheClock", expires, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &federation.Options{Clock: testClockFunc(func() time.Time { return tc.at })}

			_, err := federation.ValidateTrustChain([]string{anchor.Configuration()}, []federation.TrustAnchor{anchor.TrustAnchor()}, opts)

			if tc.err {
				assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestWithClock(t *testing.T) {
	s := testNewSimple(t)

	s.f.SetNow(time.Unix(1700000000, 0))

	resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Options = nil })

	chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithClock(s.f))
	require.NoError(t, err)

	raw := make([]string, len(chain.Statements))

	for i, statement := range chain.Statements {
		raw[i] = statement.Compact()
	}

	before := testClockFunc(func() time.Time { return chain.ExpiresAt.Add(-time.Second) })
	expired := testClockFunc(func() time.Time { return chain.ExpiresAt })

	testCases := []struct {
		name  string
		clock clock.Clock
		err   bool
	}{
		{"ShouldUseTheClockOfTheOptionsWithANilClock", nil, true},
		{"ShouldAcceptAtTheTimeOfTheClock", s.f, false},
		{"ShouldAcceptBeforeTheExpirationByTheClock", before, false},
		{"ShouldRefuseAtTheExpirationByTheClock", expired, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, rerr := resolver.Resolve(t.Context(), testLeafID, federation.WithClock(tc.clock))
			_, aerr := resolver.ResolveAll(t.Context(), testLeafID, federation.WithClock(tc.clock))
			_, verr := resolver.ValidateTrustChain(raw, federation.WithClock(tc.clock))
			_, herr := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw), federation.WithClock(tc.clock))

			for _, err := range []error{rerr, aerr, verr, herr} {
				if tc.err {
					assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}

	t.Run("ShouldKeepTheLastClockWhichIsNotNil", func(t *testing.T) {
		_, err := resolver.ValidateTrustChain(raw, federation.WithClock(before), federation.WithClock(nil))

		assert.NoError(t, err)
	})

	t.Run("ShouldNotChangeTheOptionsOfTheResolver", func(t *testing.T) {
		_, err := resolver.ValidateTrustChain(raw, federation.WithClock(before))
		require.NoError(t, err)

		_, err = resolver.ValidateTrustChain(raw)

		assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)
	})
}

func TestWithTrustMarkClock(t *testing.T) {
	m := testNewMarks(t)

	m.f.SetNow(time.Unix(1700000000, 0))

	m.validator.Options = nil

	m.validator.Chains = testNewResolver(t, m.f, func(config *federation.ChainResolverConfig) { config.Options = nil }, m.ta)

	m.tmi.SetLifetime(30 * time.Minute)

	expiring := m.mark(t, m.tmi, testLeafID, testMarkListed, testPut("exp", m.f.Now().Add(10*time.Minute).Unix()))
	lasting := m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))

	anchor := m.anchor(t)

	testCases := []struct {
		name  string
		mark  string
		clock clock.Clock
		err   error
	}{
		{"ShouldUseTheClockOfTheOptionsWithANilClock", expiring, nil, federation.ErrInvalidTrustAnchor},
		{"ShouldAcceptAtTheTimeOfTheClock", expiring, m.f, nil},
		{"ShouldAcceptBeforeTheMarkExpiresByTheClock", expiring, testClockFunc(func() time.Time { return m.f.Now().Add(10*time.Minute - time.Second) }), nil},
		{"ShouldRefuseAMarkWhichIsExpiredByTheClock", expiring, testClockFunc(func() time.Time { return m.f.Now().Add(10 * time.Minute) }), federation.ErrInvalidTrustChain},
		{"ShouldAcceptBeforeTheChainOfTheIssuerExpiresByTheClock", lasting, testClockFunc(func() time.Time { return m.f.Now().Add(30*time.Minute - time.Second) }), nil},
		{"ShouldRefuseWhenTheChainOfTheIssuerIsExpiredByTheClock", lasting, testClockFunc(func() time.Time { return m.f.Now().Add(30 * time.Minute) }), federation.ErrInvalidTrustChain},
		{"ShouldRefuseATrustAnchorWhichIsExpiredByTheClock", lasting, testClockFunc(func() time.Time { return m.f.Now().Add(time.Hour) }), federation.ErrInvalidTrustAnchor},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := m.validator.Validate(t.Context(), tc.mark, testLeafID, anchor, federation.WithTrustMarkClock(tc.clock))

			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}
