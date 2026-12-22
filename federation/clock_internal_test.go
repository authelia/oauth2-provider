// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2/clock"
)

func TestOptionsClock(t *testing.T) {
	at := time.Unix(1700000000, 0).In(time.FixedZone("", 3600))

	t.Run("ShouldUseTheClockOfTheOptions", func(t *testing.T) {
		opts := &Options{Clock: testClockFunc(func() time.Time { return at })}

		assert.Equal(t, at, opts.now())
	})

	t.Run("ShouldUseTheSystemTimeWithoutAClock", func(t *testing.T) {
		var absent *Options

		assert.WithinDuration(t, time.Now(), absent.now(), time.Minute)
		assert.WithinDuration(t, time.Now(), (&Options{}).now(), time.Minute)
	})

	t.Run("ShouldFreezeTheTimeOfTheClock", func(t *testing.T) {
		calls := 0

		opts := &Options{ClockSkew: time.Minute, Clock: testClockFunc(func() time.Time {
			calls++

			return at.Add(time.Duration(calls) * time.Hour)
		})}

		frozen := atOneTime(opts)

		assert.Equal(t, at.Add(time.Hour), frozen.now())
		assert.Equal(t, at.Add(time.Hour), frozen.Clock.Now())
		assert.Equal(t, at.Add(time.Hour).UTC(), frozen.Clock.NowUTC())
		assert.Equal(t, time.UTC, frozen.Clock.NowUTC().Location())
		assert.Equal(t, time.Minute, frozen.ClockSkew)
		assert.Equal(t, 1, calls)
	})
}

func TestMemoryStatementCacheClock(t *testing.T) {
	t.Run("ShouldUseTheSystemTimeWithoutAClock", func(t *testing.T) {
		cache := newMemoryStatementCache(4, nil)

		assert.Equal(t, clock.Real{}, cache.clock)

		cache.Set(t.Context(), "https://a.example", "https://b.example", "kept", time.Now().Add(time.Hour))
		cache.Set(t.Context(), "https://a.example", "https://c.example", "expired", time.Now().Add(-time.Hour))

		compact, ok := cache.Get(t.Context(), "https://a.example", "https://b.example")

		assert.True(t, ok)
		assert.Equal(t, "kept", compact)

		_, ok = cache.Get(t.Context(), "https://a.example", "https://c.example")

		assert.False(t, ok)
	})

	t.Run("ShouldUseTheClock", func(t *testing.T) {
		at := time.Unix(1700000000, 0)

		cache := newMemoryStatementCache(4, testClockFunc(func() time.Time { return at }))

		cache.Set(t.Context(), "https://a.example", "https://b.example", "kept", at.Add(time.Second))

		_, ok := cache.Get(t.Context(), "https://a.example", "https://b.example")

		assert.True(t, ok)

		at = at.Add(time.Second)

		_, ok = cache.Get(t.Context(), "https://a.example", "https://b.example")

		assert.False(t, ok)
	})
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}
