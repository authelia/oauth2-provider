// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
)

// TestExplicitRegistrationLimits has requests of entities without a registration, whose superior does not answer.
func TestExplicitRegistrationLimits(t *testing.T) {
	both := func(e *testEnv) { e.types = []string{"automatic", "explicit"} }

	ids := func(count int, format string) (ids []string) {
		for i := range count {
			ids = append(ids, fmt.Sprintf(format, i))
		}

		return ids
	}

	t.Run("ShouldNotTakeThePlacesOfFirstAutomaticLookups", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		e.hang(t, ids(DefaultMaxConcurrentResolutions/2, "https://x%d.example")...)

		_, err := e.resolve(t)
		require.NoError(t, err)
	})

	t.Run("ShouldNotLoseItsPlacesToFirstAutomaticLookups", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		defer e.occupy(t)()

		e.accept(t, e.request(t, e.rp, nil, nil))
	})

	t.Run("ShouldNotTakeThePlacesOfTheDomain", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		e.hang(t, ids(DefaultMaxConcurrentResolutionsPerDomain/2, "https://x%d.rp.example")...)

		_, err := e.resolve(t)
		require.NoError(t, err)
	})

	t.Run("ShouldNotLoseThePlacesOfTheDomainToFirstAutomaticLookups", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		for range DefaultMaxConcurrentResolutionsPerDomain / 2 {
			require.Empty(t, e.resolver.limits.acquire(testHostRP, tierUnknown, e.f.Now()))
		}

		require.NotEmpty(t, e.resolver.limits.acquire(testHostRP, tierUnknown, e.f.Now()))

		e.accept(t, e.request(t, e.rp, nil, nil))
	})

	t.Run("ShouldHaveItsOwnRateForADomain", func(t *testing.T) {
		rate := func(e *testEnv) {
			both(e)

			e.config.ResolutionRatePerDomain, e.config.ResolutionBurstPerDomain = 0.0001, 1
		}

		e := newExplicitEnv(t, rate)

		e.refused(t, e.stranger(t, "https://two.rp.example"), http.StatusBadRequest, "invalid_trust_chain")
		e.refused(t, e.stranger(t, "https://three.rp.example"), http.StatusServiceUnavailable, "temporarily_unavailable")

		_, err := e.resolve(t)
		require.NoError(t, err)

		e = newExplicitEnv(t, rate)

		_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), "https://one.rp.example")
		requireNotFound(t, err)

		_, err = e.resolver.ResolveOpenIDFederationClient(t.Context(), "https://two.rp.example")
		requireUndetermined(t, err)

		e.accept(t, e.request(t, e.rp, nil, nil))
	})

	t.Run("ShouldHoldTheConfiguredNumbers", func(t *testing.T) {
		e := newExplicitEnv(t, both, func(e *testEnv) { e.config.MaxConcurrentResolutions = 3 })

		release := e.hang(t, ids(2, "https://x%d.rp.example")...)

		// Two more are permitted for the domain, and one more in all.
		more := e.hang(t, "https://x2.rp.example")

		before := e.f.Requests("")

		e.refused(t, e.stranger(t, "https://y.example"), http.StatusServiceUnavailable, "temporarily_unavailable")
		assert.Equal(t, before, e.f.Requests(""))

		release()
		more()

		e.refused(t, e.stranger(t, "https://z.example"), http.StatusBadRequest, "invalid_trust_chain")

		e = newExplicitEnv(t, both)

		e.hang(t, ids(DefaultMaxConcurrentResolutionsPerDomain, "https://x%d.rp.example")...)
		e.refused(t, e.stranger(t, "https://y.rp.example"), http.StatusServiceUnavailable, "temporarily_unavailable")
		e.refused(t, e.stranger(t, "https://y.example"), http.StatusBadRequest, "invalid_trust_chain")
	})

	// The reserved places are those which a stored registration and a valid Trust Chain had before.
	t.Run("ShouldKeepTheReservedPlaces", func(t *testing.T) {
		e := newExplicitEnv(t, both)

		e.accept(t, e.request(t, e.rp, nil, nil))
		e.f.SetNow(e.f.Now().Add(time.Second))

		im := e.f.Entity(testIM)
		im.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		chain := append([]string{e.request(t, im, nil, nil)}, im.Chain(testB)[1:]...)

		for i := range DefaultMaxConcurrentResolutions {
			require.Empty(t, e.resolver.limiter(tierExplicit).acquire(fmt.Sprintf("x%d.example", i), tierExplicit, e.f.Now()))
		}

		defer e.occupy(t)()

		e.refused(t, e.stranger(t, "https://y.example"), http.StatusServiceUnavailable, "temporarily_unavailable")
		e.accept(t, e.request(t, e.rp, nil, nil))

		contentType, body := e.body(t, chain)

		recorder := e.send(t, contentType, string(body))
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	})

	t.Run("ShouldReleaseEachPlaceOnce", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			hook   func(ctx context.Context)
			status int
			code   string
		}{
			{"Return", func(context.Context) {}, http.StatusOK, ""},
			{"Panic", func(context.Context) { panic("hidden") }, http.StatusInternalServerError, "server_error"},
			{"Goexit", func(context.Context) { runtime.Goexit() }, http.StatusInternalServerError, "server_error"},
			{"Time", func(ctx context.Context) { <-ctx.Done() }, http.StatusServiceUnavailable, "temporarily_unavailable"},
		} {
			for name, stored := range map[string]bool{"WithoutARegistration": false, "WithARegistration": true} {
				t.Run(tc.name+"/"+name, func(t *testing.T) {
					var (
						faulty atomic.Bool
						calls  atomic.Int32
					)

					e := newExplicitEnv(t, both, func(e *testEnv) {
						e.config.ResolutionTimeout = 200 * time.Millisecond
						e.config.Policy = func(ctx context.Context, _ *federation.TrustChain, _ []*federation.TrustMark) (err error) {
							if !faulty.Load() {
								return nil
							}

							calls.Add(1)

							tc.hook(ctx)

							return ctx.Err()
						}
					})

					if stored {
						e.accept(t, e.request(t, e.rp, nil, nil))
						e.f.SetNow(e.f.Now().Add(time.Second))
					}

					faulty.Store(true)

					recorder := e.send(t, federation.MediaTypeEntityStatement, e.request(t, e.rp, nil, nil))

					require.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)

					assert.Equal(t, stored || tc.status == http.StatusOK, e.record(t, testRP) != nil)
					assert.Equal(t, int32(1), calls.Load())
					assert.Equal(t, tc.status, recorder.Code, recorder.Body.String())
					assert.Contains(t, recorder.Body.String(), tc.code)
					assert.NotContains(t, recorder.Body.String(), "hidden")
				})
			}
		}
	})
}

// stranger returns the request of an entity which publishes nothing and whose superior does not know it.
func (e *explicitEnv) stranger(t *testing.T, id string) (compact string) {
	t.Helper()

	entity := e.f.AddEntity(id, testLeaf)
	entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

	compact = e.request(t, entity, nil, nil)

	e.f.Entity(testLeaf).RemoveSubordinate(id)
	e.f.Fail(strings.TrimPrefix(id, "https://"), http.StatusNotFound)

	return compact
}

// hang sends a request of each identifier, whose host answers that nothing is published, and whose superior does not
// answer until release is called or the test ends.
func (e *explicitEnv) hang(t *testing.T, ids ...string) (release func()) {
	t.Helper()

	var wg sync.WaitGroup

	end := make(chan struct{})

	release = sync.OnceFunc(func() {
		close(end)

		wg.Wait()
	})

	t.Cleanup(release)

	for _, id := range ids {
		host := strings.TrimPrefix(id, "https://")

		started := make(chan struct{}, 1)

		e.f.Handle("superior-of-"+host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			started <- struct{}{}

			<-end

			rw.WriteHeader(http.StatusNotFound)
		}))

		entity := e.f.AddEntity(id, "https://superior-of-"+host)
		entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		request := e.request(t, entity, nil, nil)

		e.f.Fail(host, http.StatusNotFound)

		wg.Go(func() { e.sendWith(context.Background(), federation.MediaTypeEntityStatement, request) })

		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatalf("the request of %q did not get a place", id)
		}
	}

	return release
}
