// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestResolveMarks(t *testing.T) {
	const (
		issued  = "https://ta.example/marks/issued"
		owned   = "https://ta.example/marks/owned"
		unknown = "https://ta.example/marks/unknown"
	)

	anchor := &federation.EntityStatement{
		TrustMarkIssuers: map[string][]string{issued: {}},
		TrustMarkOwners:  map[string]federation.TrustMarkOwner{owned: {Subject: "https://owner.example"}},
	}

	entries := func(markType, prefix string, count int) (entries []federation.TrustMarkEntry) {
		for i := range count {
			entries = append(entries, federation.TrustMarkEntry{Type: markType, TrustMark: fmt.Sprintf("%s%d", prefix, i)})
		}

		return entries
	}

	names := func(prefix string, count int) (marks []string) {
		for _, entry := range entries("", prefix, count) {
			marks = append(marks, entry.TrustMark)
		}

		return marks
	}

	join := func(lists ...[]federation.TrustMarkEntry) (entries []federation.TrustMarkEntry) {
		for _, list := range lists {
			entries = append(entries, list...)
		}

		return entries
	}

	testCases := []struct {
		name     string
		have     []federation.TrustMarkEntry
		anchor   *federation.EntityStatement
		expected []string
		ok       bool
	}{
		{"ShouldReturnNoneOfNone", nil, anchor, nil, true},
		{"ShouldTakeTheRecognizedTrustMarkWhichIsEleventh", join(entries(unknown, "u", 10), entries(issued, "i", 1), entries(unknown, "v", 1)), anchor, names("i", 1), true},
		{"ShouldTakeRecognizedTrustMarksInTheOrderOfTheSubject", join(entries(unknown, "u", 2), entries(owned, "o", 1), entries(unknown, "v", 1), entries(issued, "i", 2)), anchor, []string{"o0", "i0", "i1"}, true},
		{"ShouldRecognizeATypeOfTrustMarkOwners", join(entries(unknown, "u", 10), entries(owned, "o", 1)), anchor, names("o", 1), true},
		{"ShouldTakeAsManyRecognizedTrustMarksAsTheLimit", join(entries(unknown, "u", 3), entries(issued, "i", 5), entries(owned, "o", 5)), anchor, append(names("i", 5), names("o", 5)...), true},
		{"ShouldRefuseMoreRecognizedTrustMarksThanTheLimit", join(entries(issued, "i", 6), entries(owned, "o", 5)), anchor, nil, false},
		{"ShouldTakeNoUnrecognizedTrustMark", entries(unknown, "u", 12), anchor, nil, true},
		{"ShouldCountARecognizedTrustMarkWhichIsRepeatedOnce", join(entries(issued, "i", 10), entries(issued, "i", 10), entries(unknown, "u", 1)), anchor, names("i", 10), true},
		{"ShouldRecognizeNoneWithoutTheTrustAnchor", entries(issued, "i", 12), nil, nil, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, ok := resolveMarks(tc.have, tc.anchor)

			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestResolveFailures(t *testing.T) {
	now := time.Unix(1700000000, 0)

	key := func(i int) resolveKey {
		return resolveKey{subject: fmt.Sprintf("https://rp%d.example", i), anchor: "https://ta.example"}
	}

	filled := func() (r *resolving) {
		r = &resolving{}

		for i := range ResolveFailureLimit + 10 {
			r.remember(key(i), federation.ErrNotFound, now)
		}

		return r
	}

	t.Run("ShouldRememberNoFailureWhichWasNotGiven", func(t *testing.T) {
		r := &resolving{}

		assert.LessOrEqual(t, ResolveFailureAge, 30*time.Second)
		assert.Nil(t, r.remembered(key(0), now))
	})

	t.Run("ShouldRememberNoMoreThanTheLimit", func(t *testing.T) {
		r := filled()

		assert.Len(t, r.failures, ResolveFailureLimit)
		assert.Equal(t, ResolveFailureLimit, r.failed.Len())

		assert.Nil(t, r.remembered(key(9), now))
		assert.Same(t, federation.ErrNotFound, r.remembered(key(10), now))
		assert.Same(t, federation.ErrNotFound, r.remembered(key(ResolveFailureLimit+9), now))
	})

	t.Run("ShouldRememberTheLastFailureOfOneSubjectAndTrustAnchor", func(t *testing.T) {
		r := filled()

		r.remember(key(10), federation.ErrInvalidTrustChain, now.Add(time.Second))

		assert.Len(t, r.failures, ResolveFailureLimit)
		assert.Equal(t, ResolveFailureLimit, r.failed.Len())
		assert.Same(t, federation.ErrInvalidTrustChain, r.remembered(key(10), now.Add(ResolveFailureAge)))
		assert.Nil(t, r.remembered(resolveKey{subject: key(10).subject, anchor: "https://ta2.example"}, now))
	})

	t.Run("ShouldForgetAFailureAfterTheAge", func(t *testing.T) {
		r := filled()

		assert.Same(t, federation.ErrNotFound, r.remembered(key(11), now.Add(ResolveFailureAge-time.Nanosecond)))
		assert.Nil(t, r.remembered(key(11), now.Add(ResolveFailureAge)))
		assert.Nil(t, r.remembered(key(12), now.Add(-time.Nanosecond)))
		assert.Nil(t, r.remembered(key(11), now))
		assert.Nil(t, r.remembered(key(12), now))

		assert.Len(t, r.failures, ResolveFailureLimit-2)
		assert.Equal(t, ResolveFailureLimit-2, r.failed.Len())
	})
}

func TestMemoryResolveCacheBytes(t *testing.T) {
	until := time.Now().Add(time.Hour)

	subject := func(i int) string { return fmt.Sprintf("https://rp%d.example", i) }

	resolution := func(i, bytes int) *Resolution {
		return &Resolution{Response: &federation.ResolveResponse{Subject: subject(i), TrustChain: []string{strings.Repeat("a", bytes)}}, UsableUntil: until}
	}

	kept := func(cache *MemoryResolveCache, i int) bool {
		_, ok := cache.Get(t.Context(), subject(i), "a")

		return ok
	}

	cache := newMemoryResolveCache(nil, 100, 4000)

	for i := range 3 {
		cache.Set(t.Context(), subject(i), "a", resolution(i, 1000))
	}

	assert.Greater(t, cache.bytes, 3000)
	assert.LessOrEqual(t, cache.bytes, 4000)

	// The resolution which was returned least recently is removed first.
	require.True(t, kept(cache, 0))

	cache.Set(t.Context(), subject(3), "a", resolution(3, 1000))

	assert.LessOrEqual(t, cache.bytes, 4000)
	assert.True(t, kept(cache, 0))
	assert.False(t, kept(cache, 1))
	assert.True(t, kept(cache, 2))
	assert.True(t, kept(cache, 3))

	// A resolution which is larger than the limit is not kept, and removes no other.
	cache.Set(t.Context(), subject(3), "a", resolution(3, 4000))

	assert.False(t, kept(cache, 3))
	assert.True(t, kept(cache, 0))
	assert.True(t, kept(cache, 2))

	cache.Set(t.Context(), subject(4), "a", resolution(4, 2500))

	assert.LessOrEqual(t, cache.bytes, 4000)
	assert.False(t, kept(cache, 0))
	assert.True(t, kept(cache, 2))
	assert.True(t, kept(cache, 4))

	for i := range 5 {
		cache.Set(t.Context(), subject(i), "a", nil)
	}

	assert.Zero(t, cache.bytes)
	assert.Empty(t, cache.entries)
	assert.Zero(t, cache.recent.Len())
}

func TestResolveAnchor(t *testing.T) {
	const (
		anchorID   = "https://ta.example"
		leafID     = "https://rp.example"
		resolverID = "https://resolver.example"
	)

	f := federationtest.New(t)

	ta, leaf := f.AddEntity(anchorID), f.AddEntity(leafID, anchorID)

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{ta.TrustAnchor()},
		Options:      f.Options(),
	})
	require.NoError(t, err)

	e, err := New(Config{
		EntityID:       resolverID,
		Signer:         f.AddEntity(resolverID, anchorID).Signer(),
		AuthorityHints: func(context.Context) ([]string, error) { return []string{anchorID}, nil },
		Endpoints:      Endpoints{Resolve: resolverID + "/resolve"},
		Resolver:       &ResolverConfig{Chains: chains, Cache: NewMemoryResolveCache(nil)},
		Options:        f.Options(),
	})
	require.NoError(t, err)

	raw := leaf.Chain(anchorID)

	require.Len(t, raw, 3)

	t.Run("ShouldUseTheEntityConfigurationOfTheTrustChain", func(t *testing.T) {
		chain, err := federation.ValidateTrustChain(raw, []federation.TrustAnchor{ta.TrustAnchor()}, f.Options())
		require.NoError(t, err)

		configuration, err := e.anchor(t.Context(), chain)
		require.NoError(t, err)

		assert.Same(t, chain.Statements[2], configuration)
		assert.Zero(t, f.Requests(""))
	})

	t.Run("ShouldObtainTheEntityConfigurationWhichTheTrustChainDoesNotHave", func(t *testing.T) {
		chain, err := federation.ValidateTrustChain(raw[:2], []federation.TrustAnchor{ta.TrustAnchor()}, f.Options())
		require.NoError(t, err)

		configuration, err := e.anchor(t.Context(), chain)
		require.NoError(t, err)

		assert.True(t, configuration.IsEntityConfiguration())
		assert.Equal(t, anchorID, configuration.Issuer)
		assert.Equal(t, raw[2], configuration.Compact())
		assert.Equal(t, 1, f.Requests(""))
		assert.Equal(t, 1, f.Requests("ta.example"))

		for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound} {
			f.Fail("ta.example", status)

			_, err = e.anchor(t.Context(), chain)

			assert.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		}
	})
}
