// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

// TestResolveWithInstances has two instances with one store.
func TestResolveWithInstances(t *testing.T) {
	for name, newStore := range map[string]func() testStore{
		"Memory":          func() testStore { return storage.NewMemoryStore() },
		"HydratingMemory": func() testStore { return storage.NewHydratingMemoryStore() },
	} {
		t.Run(name, func(t *testing.T) {
			testInstances(t, func(t *testing.T) *testEnv {
				return newTestEnv(t, func(e *testEnv) { e.store = newStore() })
			})
		})
	}
}

func testInstances(t *testing.T, newTest func(t *testing.T) *testEnv) {
	for _, tc := range []struct {
		name     string
		existing bool
		chain    bool
	}{
		{"ShouldNotReplaceALaterFirstRegistration", false, false},
		{"ShouldNotReplaceALaterFirstRegistrationFromATrustChain", false, true},
		{"ShouldNotReplaceALaterReplacement", true, false},
		{"ShouldNotReplaceALaterReplacementFromATrustChain", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTest(t)

			if tc.existing {
				_, err := e.resolve(t)
				require.NoError(t, err)

				e.f.SetNow(e.record(t, testRP).ExpiresAt.Add(time.Second))
			}

			e.setMetadata(map[string]any{"redirect_uris": []string{testOther}})

			var (
				once  sync.Once
				chain []string
			)

			if tc.chain {
				chain = e.rp.Chain(testA)
			}

			slow := e.instance(t, func() {
				once.Do(func() {
					e.f.SetNow(e.f.Now().Add(time.Minute))
					e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

					client, err := e.resolve(t)

					assert.NoError(t, err)
					assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
				})
			})

			client, err := slow.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), testRP)
			require.NoError(t, err)
			assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
			assert.Equal(t, []string{testNext}, e.record(t, testRP).Metadata.RedirectURIs)
		})
	}

	t.Run("ShouldRegisterAgainWhenTheRegistrationWasRemoved", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.record(t, testRP).ExpiresAt.Add(time.Second))

		var writes atomic.Int64

		slow := e.instance(t, func() {
			if writes.Add(1) == 1 {
				assert.NoError(t, e.store.DeleteOpenIDFederationRegistration(context.Background(), testRP))
			}
		})

		_, err = slow.ResolveOpenIDFederationClient(t.Context(), testRP)
		require.NoError(t, err)
		assert.EqualValues(t, 2, writes.Load())
		assert.True(t, e.record(t, testRP).ExpiresAt.After(e.f.Now()))
	})

	t.Run("ShouldStopWhenEveryWriteIsRefused", func(t *testing.T) {
		e := newTest(t)

		var writes atomic.Int64

		slow := e.instance(t, func() { writes.Add(1) })

		e.fault("set", fmt.Errorf("a wrapped error: %w", oauth2.ErrSerializationFailure))

		_, err := slow.ResolveOpenIDFederationClient(t.Context(), testRP)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
		assert.EqualValues(t, 2*storeAttempts, writes.Load())
		assert.Nil(t, e.record(t, testRP))
		assert.Equal(t, http.StatusServiceUnavailable, oauth2.ErrorToRFC6749Error(err).CodeField)
	})

	t.Run("ShouldServeParallelRequests", func(t *testing.T) {
		e := newTest(t)

		instances := []*Resolver{e.instance(t, nil), e.instance(t, nil), e.instance(t, nil)}

		old := e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

		var wg sync.WaitGroup

		for i := range 24 {
			wg.Go(func() {
				var chain []string

				if i%2 == 0 {
					chain = old
				}

				client, err := instances[i%len(instances)].ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), testRP)
				if assert.NoError(t, err) {
					assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
				}
			})
		}

		wg.Wait()

		assert.Equal(t, []string{testNext}, e.record(t, testRP).Metadata.RedirectURIs)
	})
}

// instance returns another Resolver with the store of the environment, which calls before ahead of each write.
func (e *testEnv) instance(t *testing.T, before func()) (resolver *Resolver) {
	t.Helper()

	config := e.config
	config.Storage = &slowStorage{OpenIDFederationStorage: e.config.Storage, before: before}

	resolver, err := NewResolver(config)
	require.NoError(t, err)

	return resolver
}

type slowStorage struct {
	oauth2.OpenIDFederationStorage

	before func()
}

func (s *slowStorage) SetOpenIDFederationRegistration(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (err error) {
	if s.before != nil {
		s.before()
	}

	return s.OpenIDFederationStorage.SetOpenIDFederationRegistration(ctx, registration)
}
