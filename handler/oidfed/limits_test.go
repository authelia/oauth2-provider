// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
)

func TestLimits(t *testing.T) {
	get := func(e *testEnv, id string, chain ...string) (err error) {
		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(context.Background(), chain, nil), id)

		return err
	}

	// occupy starts a resolution of each identifier, whose host does not answer until the test ends.
	occupy := func(t *testing.T, e *testEnv, ids ...string) {
		t.Helper()

		var wg sync.WaitGroup

		release := make(chan struct{})

		t.Cleanup(func() {
			close(release)

			wg.Wait()
		})

		for _, id := range ids {
			started := make(chan struct{}, 1)

			e.f.Handle(strings.TrimPrefix(id, "https://"), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				started <- struct{}{}

				<-release

				rw.WriteHeader(http.StatusNotFound)
			}))

			wg.Go(func() { _ = get(e, id) })

			<-started
		}
	}

	t.Run("ShouldBoundResolutionsOfOneDomain", func(t *testing.T) {
		e := newTestEnv(t)

		one := e.f.AddEntity("https://one.rp.example", testA)

		require.NoError(t, get(e, testRP))

		e.f.SetNow(e.f.Now().Add(time.Hour))

		occupy(t, e, "https://x1.rp.example", "https://x2.rp.example")

		before := e.f.Requests("")

		requireUndetermined(t, get(e, "https://x3.rp.example"))
		requireUndetermined(t, get(e, one.ID()))
		assert.Equal(t, 0, e.f.Requests("")-before)

		// Another domain, a valid Trust Chain and a registration which is stored are not held back.
		requireNotFound(t, get(e, testStranger))

		one.SetMetadata(nil)

		requireRefused(t, get(e, one.ID(), one.Chain(testA)...), oauth2.ErrInvalidMetadata)
		require.NoError(t, get(e, testRP))
	})

	t.Run("ShouldBoundAllResolutions", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxConcurrentResolutions = 4 })

		other := e.f.AddEntity("https://other.example", testA)

		other.SetMetadata(nil)

		requireNotFound(t, get(e, "https://document.example"))

		e.f.SetNow(e.f.Now().Add(absentLifespan))

		occupy(t, e, "https://x1.example", "https://x2.example")

		requireUndetermined(t, get(e, testStranger))
		requireUndetermined(t, get(e, testRP))

		// An answer of the last hour is used in place of the limit, which is not an answer itself.
		_, _, answered := e.resolver.answers.get(testStranger, e.f.Now())
		assert.False(t, answered)

		requireNotFound(t, get(e, "https://document.example"))
		assert.Equal(t, 1, e.f.Requests("document.example"))

		require.NoError(t, get(e, testRP, e.rp.Chain(testA)...))
	})

	t.Run("ShouldNotUseAnAnswerWhichIsOlderThanAnHour", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxConcurrentResolutions = 2 })

		requireNotFound(t, get(e, "https://document.example"))

		e.f.SetNow(e.f.Now().Add(staleLifespan))

		occupy(t, e, "https://x1.example")

		requireUndetermined(t, get(e, "https://document.example"))
	})

	// An entity which is known is refused, as it could otherwise be a client by its document without a Trust Chain.
	t.Run("ShouldRefuseAnIdentifierWithEvidenceAtALimit", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxConcurrentResolutions = 2 })

		e.f.AddEntity(testStranger)

		requireRefused(t, get(e, testStranger), oauth2.ErrInvalidTrustChain)

		e.f.SetNow(e.f.Now().Add(refusalLifespan))

		occupy(t, e, "https://x1.example")

		requireRefused(t, get(e, testStranger), oauth2.ErrTemporarilyUnavailable)
		requireRefused(t, get(e, "https://x2.example", "a.b.c"), oauth2.ErrTemporarilyUnavailable)
		requireUndetermined(t, get(e, "https://x2.example"))
	})

	t.Run("ShouldRefuseAnEntityWhichIsStoredAtALimit", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.ResolutionRatePerDomain, e.config.ResolutionBurstPerDomain = 0.0001, 1 })

		require.NoError(t, get(e, testRP))

		e.f.SetNow(e.f.Now().Add(time.Hour))
		e.resolver.evidence = newMemory[bool](0, memorySize, memoryDomainSize)

		requireRefused(t, get(e, testRP), oauth2.ErrTemporarilyUnavailable)
	})

	// The limit is reached by the registration which was stored after the request was sent.
	t.Run("ShouldRefuseAtTheLimitOfTheDomainWhenTheRegistrationIsStored", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) {
			e.config.MaxRegistrationsPerDomain = 1
			e.config.Policy = func(ctx context.Context, _ *federation.TrustChain, _ []*federation.TrustMark) error {
				return e.store.SetOpenIDFederationRegistration(ctx, &oauth2.OpenIDFederationRegistration{ID: "https://one.rp.example", Domain: testHostRP, ExpiresAt: e.f.Now().Add(time.Hour)})
			}
		})

		requireRefused(t, get(e, testRP), oauth2.ErrTemporarilyUnavailable)
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldStartTheRateAgainWhenTheClockWentBack", func(t *testing.T) {
		l := newLimiter(&Config{MaxConcurrentResolutions: 8, MaxConcurrentResolutionsPerDomain: 8, ResolutionRatePerDomain: 1, ResolutionBurstPerDomain: 1})

		now := time.Unix(1700000000, 0)

		for _, tc := range []struct {
			at      time.Time
			reached bool
		}{
			{now, false},
			{now.Add(-time.Hour), true},
			{now.Add(time.Second - time.Hour), false},
			{now.Add(time.Second - time.Hour), true},
		} {
			assert.Equal(t, tc.reached, l.acquire("rp.example", tierStored, tc.at) != "")
		}
	})

	t.Run("ShouldBoundTheRateOfOneDomain", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.ResolutionRatePerDomain, e.config.ResolutionBurstPerDomain = 1, 4 })

		require.NoError(t, get(e, testRP))

		e.f.SetNow(e.f.Now().Add(time.Hour))

		requireNotFound(t, get(e, "https://x1.rp.example"))
		requireNotFound(t, get(e, "https://x2.rp.example"))

		before := e.f.Requests("")

		requireUndetermined(t, get(e, "https://x3.rp.example"))
		assert.Equal(t, 0, e.f.Requests("")-before)

		// Half of the burst is left for a registration which is stored.
		require.NoError(t, get(e, testRP))

		e.f.SetNow(e.f.Now().Add(time.Second))

		requireUndetermined(t, get(e, "https://x3.rp.example"))

		e.f.SetNow(e.f.Now().Add(time.Second))

		requireNotFound(t, get(e, "https://x3.rp.example"))
		requireNotFound(t, get(e, testStranger))
	})

	t.Run("ShouldBoundTheRegistrationsOfOneDomain", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxRegistrationsPerDomain = 1 })

		one := e.f.AddEntity("https://one.rp.example", testA)

		require.NoError(t, get(e, testRP))

		before := e.f.Requests("")

		requireUndetermined(t, get(e, one.ID()))
		requireRefused(t, get(e, one.ID(), one.Chain(testA)...), oauth2.ErrTemporarilyUnavailable)
		require.NoError(t, get(e, testRP))
		assert.Equal(t, 0, e.f.Requests("")-before)

		e.f.SetNow(e.f.Now().Add(time.Hour))

		require.NoError(t, get(e, testRP))
	})

	// The registration of the identifier has its place already.
	t.Run("ShouldUpdateARegistrationAtTheLimitOfTheDomain", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTestEnv(t, func(e *testEnv) {
				e.config.MaxRegistrationsPerDomain = 2
				e.config.RequireTrustChain = required
			})

			require.NoError(t, get(e, testRP, e.rp.Chain(testA)...))
			require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), &oauth2.OpenIDFederationRegistration{ID: "https://one.rp.example", Domain: testHostRP, ExpiresAt: e.f.Now().Add(time.Hour)}))

			e.f.SetNow(e.f.Now().Add(time.Second))
			e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

			client, err := e.resolveWith(t, e.rp.Chain(testA))
			require.NoError(t, err)
			assert.Equal(t, []string{testRP + "/next"}, client.GetRedirectURIs())
			assert.Equal(t, []string{testRP + "/next"}, e.record(t, testRP).Metadata.RedirectURIs)
		}
	})

	t.Run("ShouldRenewAnExpiredRegistrationAtTheLimitOfTheDomain", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxRegistrationsPerDomain = 2 })

		require.NoError(t, get(e, testRP))
		require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), &oauth2.OpenIDFederationRegistration{ID: "https://one.rp.example", Domain: testHostRP, ExpiresAt: e.f.Now().Add(72 * time.Hour)}))

		e.f.SetNow(e.f.Now().Add(25 * time.Hour))

		require.NoError(t, get(e, testRP))
		assert.True(t, e.f.Now().Before(e.record(t, testRP).ExpiresAt))
	})

	// The registration is deleted and its place is taken while the update is resolved.
	t.Run("ShouldHoldTheLimitOfTheDomainForAnUpdateWhoseRegistrationWasDeleted", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTestEnv(t, func(e *testEnv) {
				e.config.MaxRegistrationsPerDomain = 2
				e.config.RequireTrustChain = required
			})

			require.NoError(t, get(e, testRP, e.rp.Chain(testA)...))
			require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), &oauth2.OpenIDFederationRegistration{ID: "https://one.rp.example", Domain: testHostRP, ExpiresAt: e.f.Now().Add(time.Hour)}))

			e.mu.Lock()
			e.hook = func(*federation.TrustChain) {
				require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))
				require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), &oauth2.OpenIDFederationRegistration{ID: "https://two.rp.example", Domain: testHostRP, ExpiresAt: e.f.Now().Add(time.Hour)}))
			}
			e.mu.Unlock()

			e.f.SetNow(e.f.Now().Add(time.Second))
			e.setMetadata(map[string]any{"redirect_uris": []string{testRP + "/next"}})

			// The registration which was read is served, and is not stored again.
			client, err := e.resolveWith(t, e.rp.Chain(testA))
			require.NoError(t, err)
			assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
			assert.Nil(t, e.record(t, testRP))

			count, err := e.store.CountOpenIDFederationRegistrations(t.Context(), testHostRP)
			require.NoError(t, err)
			assert.Equal(t, 2, count)
		}
	})

	t.Run("ShouldNotCountTheRegistrationsWithoutASlot", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) {
			e.config.ResolutionRatePerDomain, e.config.ResolutionBurstPerDomain = 0.0001, 1
		})

		counts := &e.config.Storage.(*faultyStorage).counts

		requireNotFound(t, get(e, "https://x0.rp.example"))

		before := counts.Load()
		require.EqualValues(t, 1, before)

		for i := range 8 {
			requireUndetermined(t, get(e, fmt.Sprintf("https://x%d.rp.example", i+1)))
		}

		assert.Equal(t, before, counts.Load())
	})

	t.Run("ShouldUseATrustChainAgainOnceTheDomainHasRoom", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxRegistrationsPerDomain = 1 })

		one := e.f.AddEntity("https://one.rp.example", testA)

		one.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		require.NoError(t, get(e, testRP))

		chain := one.Chain(testA)

		requireRefused(t, get(e, one.ID(), chain...), oauth2.ErrTemporarilyUnavailable)
		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))
		require.NoError(t, get(e, one.ID(), chain...))
	})

	t.Run("ShouldNotBoundTheRegistrationsWhenTheLimitIsNegative", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.MaxRegistrationsPerDomain = -1 })

		require.NoError(t, get(e, testRP))
		assert.Equal(t, 0, e.resolver.config.MaxRegistrationsPerDomain)
		requireNotFound(t, get(e, "https://one.rp.example"))
	})

	t.Run("ShouldHoldTheLimitsForConcurrentRegistrations", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) {
			e.config.MaxRegistrationsPerDomain = 3
			e.config.MaxConcurrentResolutionsPerDomain = 12
			e.config.MaxConcurrentResolutions = 24
		})

		var (
			wg     sync.WaitGroup
			active atomic.Int64
			most   atomic.Int64
			made   atomic.Int64
		)

		for i := range 24 {
			id := fmt.Sprintf("https://n%d.rp.example", i)

			configuration := func() string {
				entity := e.f.AddEntity(id, testA)

				entity.SetMetadata(map[string]map[string]any{"openid_relying_party": e.metadata(nil)})

				return entity.Configuration()
			}()

			e.f.Handle(strings.TrimPrefix(id, "https://"), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				n := active.Add(1)

				defer active.Add(-1)

				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}

				time.Sleep(5 * time.Millisecond)

				testWriteStatement(rw, configuration)
			}))

			wg.Go(func() {
				if get(e, id) == nil {
					made.Add(1)
				}
			})
		}

		wg.Wait()

		count, err := e.store.CountOpenIDFederationRegistrations(t.Context(), testHostRP)
		require.NoError(t, err)

		assert.Equal(t, 3, count)
		assert.Equal(t, int64(3), made.Load())
		assert.LessOrEqual(t, most.Load(), int64(6))

		e.resolver.limits.mu.Lock()
		defer e.resolver.limits.mu.Unlock()

		assert.Zero(t, e.resolver.limits.active)
		assert.Empty(t, e.resolver.limits.domains)
	})
}

func TestMemory(t *testing.T) {
	now := time.Unix(1700000000, 0)

	t.Run("ShouldForgetAfterTheLifespan", func(t *testing.T) {
		m := newMemory[bool](time.Minute, 4, 4)

		m.add("a", "d", true, now)

		value, at, ok := m.get("a", now.Add(time.Minute-1))
		assert.True(t, value)
		assert.True(t, ok)
		assert.Equal(t, now, at)

		_, _, ok = m.get("a", now.Add(time.Minute))
		assert.False(t, ok)
	})

	t.Run("ShouldEvictTheOldest", func(t *testing.T) {
		m := newMemory[bool](time.Minute, 3, 3)

		for i, key := range []string{"a", "b", "c", "a", "d"} {
			m.add(key, key, true, now.Add(time.Duration(i)))
		}

		for key, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
			_, _, ok := m.get(key, now)
			assert.Equal(t, want, ok, key)
		}
	})

	t.Run("ShouldNotLetOneDomainEvictAnother", func(t *testing.T) {
		m := newMemory[bool](time.Minute, 8, 2)

		m.add("victim", "victim.example", true, now)

		for i := range 100 {
			m.add(fmt.Sprint(i), "flood.example", true, now)
		}

		_, _, ok := m.get("victim", now)
		assert.True(t, ok)
		assert.Len(t, m.entries, 3)
		assert.Equal(t, 3, m.order.Len())
	})

	t.Run("ShouldRemove", func(t *testing.T) {
		m := newMemory[bool](time.Minute, 8, 2)

		m.add("a", "d", true, now)
		m.remove("a")
		m.remove("a")

		_, _, ok := m.get("a", now)
		assert.False(t, ok)
		assert.Empty(t, m.domains)
	})
}

func TestRegistrableDomain(t *testing.T) {
	for id, want := range map[string]string{
		"https://a.b.Example.com./x":    "example.com",
		"https://a.b.example.co.uk":     "example.co.uk",
		"https://localhost":             "localhost",
		"https://192.0.2.1:8443":        "192.0.2.1",
		"https://[::ffff:192.0.2.1]":    "192.0.2.1",
		"https://[2001:db8:1:2::3]/x":   "2001:db8:1::/48",
		"https://tenant.github.io/path": "tenant.github.io",
	} {
		assert.Equal(t, want, registrableDomain(id), id)
	}
}
