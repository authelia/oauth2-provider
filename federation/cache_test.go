// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryStatementCache(t *testing.T) {
	start := time.Unix(1767710984, 0)

	t.Run("ShouldReturnStatementUntilItExpires", func(t *testing.T) {
		now := start
		cache := newMemoryStatementCache(4, testClockFunc(func() time.Time { return now }))

		cache.Set(t.Context(), "https://a.example", "https://b.example", "statement", start.Add(time.Minute))

		actual, ok := cache.Get(t.Context(), "https://a.example", "https://b.example")
		assert.True(t, ok)
		assert.Equal(t, "statement", actual)

		now = start.Add(time.Minute - time.Nanosecond)

		_, ok = cache.Get(t.Context(), "https://a.example", "https://b.example")
		assert.True(t, ok)

		now = start.Add(time.Minute)

		actual, ok = cache.Get(t.Context(), "https://a.example", "https://b.example")
		assert.False(t, ok)
		assert.Empty(t, actual)
		assert.Empty(t, cache.entries)
		assert.Equal(t, 0, cache.recent.Len())
	})

	t.Run("ShouldCompareIssuerAndSubjectAsExactStrings", func(t *testing.T) {
		cache := newMemoryStatementCache(4, testClockFunc(func() time.Time { return start }))

		cache.Set(t.Context(), "https://a.example", "https://b.example", "statement", start.Add(time.Minute))

		for _, key := range [][2]string{
			{"https://b.example", "https://a.example"}, {"https://a.example/", "https://b.example"}, {"https://a.example", "https://b.example/"},
			{"https://A.example", "https://b.example"}, {"https://a.example", "https://a.example"}, {"", ""},
		} {
			_, ok := cache.Get(t.Context(), key[0], key[1])
			assert.False(t, ok)
		}
	})

	t.Run("ShouldNotKeepStatementWhichIsExpired", func(t *testing.T) {
		cache := newMemoryStatementCache(4, testClockFunc(func() time.Time { return start }))

		cache.Set(t.Context(), "https://a.example", "https://b.example", "kept", start.Add(time.Minute))

		for _, expires := range []time.Time{start, start.Add(-time.Second), {}} {
			cache.Set(t.Context(), "https://a.example", "https://a.example", "statement", expires)

			assert.Len(t, cache.entries, 1)
			assert.Equal(t, 1, cache.recent.Len())

			_, ok := cache.Get(t.Context(), "https://a.example", "https://a.example")
			assert.False(t, ok)
		}

		cache.Set(t.Context(), "https://a.example", "https://b.example", "expired", start)

		_, ok := cache.Get(t.Context(), "https://a.example", "https://b.example")
		assert.False(t, ok)
		assert.Empty(t, cache.entries)
	})

	t.Run("ShouldKeepTheStatementWhichWasSetLast", func(t *testing.T) {
		cache := newMemoryStatementCache(4, testClockFunc(func() time.Time { return start }))

		cache.Set(t.Context(), "https://a.example", "https://b.example", "first", start.Add(time.Minute))
		cache.Set(t.Context(), "https://a.example", "https://b.example", "second", start.Add(time.Hour))

		actual, ok := cache.Get(t.Context(), "https://a.example", "https://b.example")
		assert.True(t, ok)
		assert.Equal(t, "second", actual)
		assert.Len(t, cache.entries, 1)
		assert.Equal(t, 1, cache.recent.Len())
	})

	t.Run("ShouldRemoveExpiredStatementsBeforeTheLeastRecentlyUsed", func(t *testing.T) {
		now := start
		cache := newMemoryStatementCache(3, testClockFunc(func() time.Time { return now }))

		cache.Set(t.Context(), "https://a.example", "1", "one", start.Add(time.Hour))
		cache.Set(t.Context(), "https://a.example", "2", "two", start.Add(time.Minute))
		cache.Set(t.Context(), "https://a.example", "3", "three", start.Add(time.Hour))

		now = start.Add(time.Minute)

		cache.Set(t.Context(), "https://a.example", "4", "four", start.Add(time.Hour))

		for subject, expected := range map[string]bool{"1": true, "2": false, "3": true, "4": true} {
			_, ok := cache.Get(t.Context(), "https://a.example", subject)
			assert.Equal(t, expected, ok, subject)
		}
	})

	t.Run("ShouldRemoveTheLeastRecentlyUsedStatementAtTheLimit", func(t *testing.T) {
		cache := newMemoryStatementCache(3, testClockFunc(func() time.Time { return start }))

		for _, subject := range []string{"1", "2", "3"} {
			cache.Set(t.Context(), "https://a.example", subject, subject, start.Add(time.Hour))
		}

		_, ok := cache.Get(t.Context(), "https://a.example", "1")
		require.True(t, ok)

		cache.Set(t.Context(), "https://a.example", "4", "4", start.Add(time.Hour))

		for subject, expected := range map[string]bool{"1": true, "2": false, "3": true, "4": true} {
			_, ok = cache.Get(t.Context(), "https://a.example", subject)
			assert.Equal(t, expected, ok, subject)
		}

		assert.Len(t, cache.entries, 3)
		assert.Equal(t, 3, cache.recent.Len())
	})

	t.Run("ShouldNeverKeepMoreStatementsThanTheLimit", func(t *testing.T) {
		cache := NewMemoryStatementCache().(*memoryStatementCache)

		for i := range 2 * MemoryStatementCacheLimit {
			cache.Set(t.Context(), "https://a.example", fmt.Sprintf("https://%d.example", i), "statement", time.Now().Add(time.Hour))
		}

		assert.Len(t, cache.entries, MemoryStatementCacheLimit)
		assert.Equal(t, MemoryStatementCacheLimit, cache.recent.Len())

		_, ok := cache.Get(t.Context(), "https://a.example", "https://0.example")
		assert.False(t, ok)

		_, ok = cache.Get(t.Context(), "https://a.example", fmt.Sprintf("https://%d.example", 2*MemoryStatementCacheLimit-1))
		assert.True(t, ok)
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		cache := newMemoryStatementCache(8, nil)

		var wg sync.WaitGroup

		for i := range 8 {
			wg.Go(func() {
				for j := range 200 {
					subject := fmt.Sprintf("https://%d.example", (i+j)%16)

					cache.Set(t.Context(), "https://a.example", subject, subject, time.Now().Add(time.Hour))

					if actual, ok := cache.Get(t.Context(), "https://a.example", subject); ok {
						assert.Equal(t, subject, actual)
					}
				}
			})
		}

		wg.Wait()

		assert.LessOrEqual(t, len(cache.entries), 8)
	})
}

func TestDiscoveryVerify(t *testing.T) {
	f := testNewFederation(t)

	parse := func(compact string) (statement *EntityStatement) {
		statement, err := ParseEntityStatement(compact, KindEntityStatement, testOptions(testChainNow))
		require.NoError(t, err)

		return statement
	}

	statement, forged := parse(f.anchor.subordinate(t, f.intermediate)), parse(f.forged.subordinate(t, f.intermediate))
	keys, other, same := f.anchor.public(), f.forged.public(), f.anchor.public()

	d := &discovery{verified: map[verification]error{}}

	refused := d.verify(statement, other)

	require.Error(t, refused)
	require.NoError(t, d.verify(statement, keys))
	require.NoError(t, d.verify(statement, same))
	require.Error(t, d.verify(forged, keys))
	require.NoError(t, d.verify(forged, other))

	assert.Len(t, d.verified, 5)
	assert.Same(t, refused, d.verify(statement, other))
	assert.Len(t, d.verified, 5)

	remembered := fmt.Errorf("remembered")

	d.verified[verification{statement, keys}] = remembered

	assert.Same(t, remembered, d.verify(statement, keys))
	assert.NoError(t, d.verify(statement, same))
	assert.NoError(t, d.verify(forged, other))
}

func TestTrustChainIntermediates(t *testing.T) {
	configuration := &EntityStatement{Issuer: "https://a.example", Subject: "https://a.example"}
	subordinate := &EntityStatement{Issuer: "https://a.example", Subject: "https://b.example"}

	testCases := []struct {
		name     string
		have     []*EntityStatement
		expected int
	}{
		{"ShouldCountNoneInEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration}, 0},
		{"ShouldCountNoneWithoutEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration, subordinate}, 0},
		{"ShouldCountNoneWithEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration, subordinate, configuration}, 0},
		{"ShouldCountOneWithoutEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration, subordinate, subordinate}, 1},
		{"ShouldCountOneWithEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration, subordinate, subordinate, configuration}, 1},
		{"ShouldCountTwoWithoutEntityConfigurationOfTrustAnchor", []*EntityStatement{configuration, subordinate, subordinate, subordinate}, 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, (&TrustChain{Statements: tc.have}).intermediates())
		})
	}
}
