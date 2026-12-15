// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestCallers(t *testing.T) {
	now := time.Unix(1700000000, 0)

	keys := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "a"}}}

	id := func(i int) string { return fmt.Sprintf("https://rp%d.example", i) }

	resolved := func(i int, at time.Time) caller {
		return caller{id: id(i), keys: keys, from: at, until: at.Add(ClientAuthenticationMaxAge), expires: at.Add(time.Hour)}
	}

	kept := func(c *callers, i int, at time.Time) bool {
		_, ok := c.get(id(i), at)

		return ok
	}

	t.Run("ShouldKeepNoMoreThanTheLimitAndForgetTheOneUsedLeastRecently", func(t *testing.T) {
		c := &callers{}

		for i := range ClientAuthenticationLimit {
			c.set(resolved(i, now), now)
		}

		require.True(t, kept(c, 0, now))

		for i := range 2 {
			c.set(resolved(ClientAuthenticationLimit+i, now), now)
		}

		assert.Len(t, c.entries, ClientAuthenticationLimit)
		assert.Equal(t, ClientAuthenticationLimit, c.recent.Len())

		for i, expected := range map[int]bool{0: true, 1: false, 2: false, 3: true, ClientAuthenticationLimit + 1: true} {
			assert.Equal(t, expected, kept(c, i, now), id(i))
		}
	})

	t.Run("ShouldNeverForgetAClientWhichWasVerifiedForOneWhichWasNot", func(t *testing.T) {
		c := &callers{}

		for i := range ClientAuthenticationLimit {
			c.set(resolved(i, now), now)

			if i%2 == 0 {
				c.prove(resolved(i, now), now)
			}
		}

		for i := range 2 * ClientAuthenticationLimit {
			c.set(resolved(ClientAuthenticationLimit+i, now), now)
		}

		assert.Len(t, c.entries, ClientAuthenticationLimit)

		for i := range ClientAuthenticationLimit {
			assert.Equal(t, i%2 == 0, kept(c, i, now), id(i))
		}

		for i := range ClientAuthenticationLimit {
			c.prove(resolved(i, now), now)
		}

		c.set(resolved(-1, now), now)

		assert.False(t, kept(c, -1, now))
		assert.Len(t, c.entries, ClientAuthenticationLimit)

		c.prove(resolved(-1, now), now)

		assert.True(t, kept(c, -1, now))
		assert.Len(t, c.entries, ClientAuthenticationLimit)
		assert.Equal(t, ClientAuthenticationLimit, c.recent.Len())
	})

	t.Run("ShouldUseTheKeysOnlyForTheirTimeAndKeepThemForTheKnownAge", func(t *testing.T) {
		c := &callers{}

		c.set(resolved(0, now), now)

		testCases := []struct {
			at     time.Duration
			usable bool
			kept   bool
		}{
			{0, true, true},
			{ClientAuthenticationMaxAge - time.Nanosecond, true, true},
			{ClientAuthenticationMaxAge, false, true},
			{ClientAuthenticationKnownAge - time.Nanosecond, false, true},
		}

		for _, tc := range testCases {
			entry, ok := c.get(id(0), now.Add(tc.at))

			assert.Equal(t, tc.kept, ok, tc.at)
			assert.Equal(t, tc.usable, entry.usable(now.Add(tc.at)), tc.at)
			assert.Same(t, keys, entry.keys)
			assert.False(t, entry.proven)
		}

		assert.False(t, kept(c, 0, now.Add(ClientAuthenticationKnownAge)))
		assert.Empty(t, c.entries)

		c.set(resolved(0, now), now)

		assert.False(t, kept(c, 0, now.Add(-time.Second)))
		assert.Empty(t, c.entries)
	})

	t.Run("ShouldKnowAClientWhichWasVerifiedUntilItIsForgotten", func(t *testing.T) {
		c := &callers{}

		c.set(resolved(0, now), now)
		c.prove(resolved(0, now), now)

		later := now.Add(time.Hour)

		entry, ok := c.get(id(0), later)

		require.True(t, ok)
		assert.True(t, entry.proven)
		assert.False(t, entry.usable(later))

		c.set(resolved(0, later), later)

		entry, ok = c.get(id(0), later)

		require.True(t, ok)
		assert.True(t, entry.proven)
		assert.True(t, entry.usable(later))

		c.forget(id(0))

		assert.False(t, kept(c, 0, later))

		c.set(resolved(0, later), later)

		entry, _ = c.get(id(0), later)

		assert.False(t, entry.proven)
	})

	t.Run("ShouldForgetTheClientsPastTheKnownAgeBeforeOthers", func(t *testing.T) {
		c := &callers{}

		c.set(resolved(0, now), now)
		c.prove(resolved(0, now), now)

		later := now.Add(ClientAuthenticationKnownAge)

		for i := 1; i < ClientAuthenticationLimit; i++ {
			c.set(resolved(i, later), later)
			c.prove(resolved(i, later), later)
		}

		c.set(resolved(-1, later), later)

		assert.True(t, kept(c, -1, later))
		assert.True(t, kept(c, 1, later))
		assert.Len(t, c.entries, ClientAuthenticationLimit)
	})
}

func TestMemoryReplayEntries(t *testing.T) {
	now := time.Unix(1700000000, 0)

	replay := NewMemoryReplay(testClockFunc(func() time.Time { return now }))

	for i := range 100 {
		require.NoError(t, replay.Record(t.Context(), "https://rp.example", fmt.Sprint(i), now.Add(time.Duration(i)*memoryReplaySweep)))
	}

	assert.Len(t, replay.entries, 100)

	now = now.Add(50 * memoryReplaySweep)

	require.NoError(t, replay.Record(t.Context(), "https://rp.example", "next", now.Add(time.Minute)))

	assert.Len(t, replay.entries, 52)
	assert.ErrorIs(t, replay.Record(t.Context(), "https://rp.example", "49", now), ErrClientAssertionReplayed)

	now = now.Add(memoryReplaySweep)

	assert.NoError(t, replay.Record(t.Context(), "https://rp.example", "49", now.Add(time.Minute)))
	assert.ErrorIs(t, replay.Record(t.Context(), "https://rp.example", "50", now), ErrClientAssertionReplayed)
	assert.Len(t, replay.entries, 52)
}

func TestMemoryReplayClockUnderLock(t *testing.T) {
	var (
		replay *MemoryReplay
		locked bool
	)

	replay = NewMemoryReplay(testClockFunc(func() time.Time {
		if locked = !replay.mu.TryLock(); !locked {
			replay.mu.Unlock()
		}

		return time.Unix(1700000000, 0)
	}))

	require.NoError(t, replay.Record(t.Context(), "https://rp.example", "a", time.Unix(1700000060, 0)))

	assert.True(t, locked)
}

func TestHasCredentials(t *testing.T) {
	testCases := []struct {
		name     string
		query    string
		expected bool
	}{
		{"ShouldNotFindThemInAnEmptyQuery", "", false},
		{"ShouldNotFindThemInOtherParameters", "sub=https%3A%2F%2Frp.example&assertion=a&client_assertion_types=b", false},
		{"ShouldNotFindThemInAValue", "sub=client_assertion", false},
		{"ShouldFindTheAssertion", "sub=a&client_assertion=b", true},
		{"ShouldFindTheAssertionType", "client_assertion_type=b", true},
		{"ShouldFindANameWithoutAValue", "a=b&client_assertion", true},
		{"ShouldFindANameWhichIsEncoded", "client%5Fassertion=b", true},
		{"ShouldFindANameAfterASemicolon", "a=b;client_assertion=c", true},
		{"ShouldFindANameBesideOneWhichIsNotEncoded", "a=%zz&client_assertion_type=c", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, hasCredentials(tc.query))
		})
	}
}
