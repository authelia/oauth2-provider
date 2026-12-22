// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/storage"
)

func TestResolveOpenIDFederationClientKeys(t *testing.T) {
	stores := []struct {
		name  string
		store func() testStore
	}{
		{"MemoryStore", func() testStore { return storage.NewMemoryStore() }},
		{"HydratingMemoryStore", func() testStore { return storage.NewHydratingMemoryStore() }},
	}

	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) { testResolveOpenIDFederationClientKeys(t, s.store) })
	}
}

//nolint:gocyclo
func testResolveOpenIDFederationClientKeys(t *testing.T, store func() testStore) {
	setup := func(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv, lost *testErrors) {
		t.Helper()

		lost = &testErrors{}

		e = newTestEnv(t, append([]func(e *testEnv){func(e *testEnv) { e.store, e.config.OnError = store(), lost.add }}, mutate...)...)

		_, err := e.resolve(t)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		return e, lost
	}

	rotate := func(t *testing.T, e *testEnv) {
		t.Helper()

		e.key = testKey(t, "rotated", "sig")
		e.setMetadata(nil)
	}

	keys := func(e *testEnv, kid string) (client oauth2.Client, err error) {
		return e.resolver.ResolveOpenIDFederationClientKeys(t.Context(), testRP, kid)
	}

	// Section 12.1.1.1.2.
	t.Run("ShouldReplaceTheRegistrationAndReturnTheClientWithTheKey", func(t *testing.T) {
		e, lost := setup(t)
		stored := e.record(t, testRP)

		rotate(t, e)

		before := e.f.Requests(testHostRP)

		client, err := keys(e, "rotated")
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testRP, client.GetID())
		assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)

		record := e.record(t, testRP)
		assert.Equal(t, []string{"rotated"}, testKeyIDs(record))
		assert.Equal(t, "automatic", record.RegistrationType)
		assert.Equal(t, stored.TrustAnchor, record.TrustAnchor)

		served, err := e.resolve(t)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, served))

		lost.require(t)
	})

	// Section 5.2.1.
	t.Run("ShouldUseTheSignedJWKSWhichChanged", func(t *testing.T) {
		e, _ := setup(t, func(e *testEnv) {
			e.setMetadata(map[string]any{"jwks": nil, "signed_jwks_uri": testSignedJWKS})
			e.serveJWKS(t, e.rp, time.Hour, testKey(t, "signed", "sig"))
		})

		require.Equal(t, []string{"signed"}, testKeyIDs(e.record(t, testRP)))

		e.serveJWKS(t, e.rp, time.Hour, testKey(t, "rotated", "sig"))

		client, err := keys(e, "rotated")
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))
	})

	// Section 18.1.
	t.Run("ShouldResolveOnceInSixtySeconds", func(t *testing.T) {
		e, _ := setup(t)

		before := e.f.Requests("")

		_, err := keys(e, "random-1")
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		resolved := e.f.Requests("") - before
		require.NotZero(t, resolved)

		_, err = keys(e, "random-2")
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		require.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), "less than 60 seconds ago")
		assert.Equal(t, resolved, e.f.Requests("")-before)

		// The key which the entity publishes meanwhile is not obtained either.
		rotate(t, e)

		_, err = keys(e, "rotated")
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		assert.Equal(t, resolved, e.f.Requests("")-before)
		assert.Equal(t, []string{"rp"}, testKeyIDs(e.record(t, testRP)))

		e.f.SetNow(e.f.Now().Add(unknownKeyInterval - time.Second))

		_, err = keys(e, "rotated")
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		assert.Equal(t, resolved, e.f.Requests("")-before)

		e.f.SetNow(e.f.Now().Add(time.Second))

		client, err := keys(e, "rotated")
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
	})

	t.Run("ShouldKeepTheRegistrationAndReportTheResolutionWhichFailed", func(t *testing.T) {
		testCases := []struct {
			name string
			fail func(e *testEnv)
			err  *oauth2.RFC6749Error
		}{
			{"ShouldKeepItWhenTheEntityDoesNotAnswer", func(e *testEnv) { e.f.Fail(testHostRP, http.StatusServiceUnavailable) }, oauth2.ErrTemporarilyUnavailable},
			{"ShouldKeepItWhenTheEntityPublishesNothing", func(e *testEnv) { e.f.Fail(testHostRP, http.StatusNotFound) }, oauth2.ErrInvalidTrustChain},
			{"ShouldKeepItWhenNoSuperiorAnswers", func(e *testEnv) {
				e.f.Fail(testHostA, http.StatusServiceUnavailable)
				e.f.Fail(testHostIM, http.StatusServiceUnavailable)
			}, oauth2.ErrTemporarilyUnavailable},
			{"ShouldKeepItWhenThePolicyRefuses", func(e *testEnv) {
				e.mu.Lock()
				defer e.mu.Unlock()

				e.refuse = errors.New("refused")
			}, oauth2.ErrInvalidTrustChain},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, lost := setup(t)
				stored := e.record(t, testRP)

				rotate(t, e)
				tc.fail(e)

				_, err := keys(e, "rotated")
				require.True(t, oauth2.IsOutermostError(err, tc.err), "%+v", oauth2.ErrorToDebugRFC6749Error(err))

				record := e.record(t, testRP)
				assert.Equal(t, []string{"rp"}, testKeyIDs(record))
				assert.Equal(t, stored.RegisteredAt, record.RegisteredAt)

				lost.require(t, "was not replaced for a JWT with an unknown 'kid'")

				served, err := e.resolve(t)
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, []string{"rp"}, testClientKeyIDs(t, served))

				lost.take()
			})
		}
	})

	t.Run("ShouldReturnTheRegistrationWhichAnotherInstanceStoredWithoutARequest", func(t *testing.T) {
		e, _ := setup(t)

		rotate(t, e)

		_, err := keys(e, "rotated")
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		other, err := NewResolver(e.config)
		require.NoError(t, err)

		before := e.f.Requests("")

		for range 2 {
			client, err := other.ResolveOpenIDFederationClientKeys(t.Context(), testRP, "rotated")
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
		}

		assert.Equal(t, 0, e.f.Requests("")-before)
	})

	t.Run("ShouldAnswerEveryCallWhichWaitsFromOneResolution", func(t *testing.T) {
		e, _ := setup(t)

		rotate(t, e)

		entered, release := e.block()

		calls, before := e.policies(), e.f.Requests(testHostRP)

		var (
			wg, ready sync.WaitGroup
			returned  atomic.Int32
			errs      [4]error
		)

		call := func(i int) {
			var client oauth2.Client

			if client, errs[i] = keys(e, "rotated"); errs[i] == nil && len(testClientKeyIDs(t, client)) != 1 {
				errs[i] = assert.AnError
			}

			returned.Add(1)
		}

		wg.Go(func() { call(0) })

		// The resolution is in progress, so that every later call waits for it.
		<-entered

		for i := 1; i < len(errs); i++ {
			ready.Add(1)

			wg.Go(func() {
				ready.Done()
				call(i)
			})
		}

		ready.Wait()
		assert.Zero(t, returned.Load())

		close(release)
		wg.Wait()

		for _, err := range errs {
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		}

		assert.Equal(t, 1, e.policies()-calls)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
	})

	t.Run("ShouldResolveForTheCallsWhichWaitWhenTheRequestWhichStartedItEnds", func(t *testing.T) {
		e, _ := setup(t)

		rotate(t, e)

		entered, release := e.block()

		ctx, cancel := context.WithCancel(t.Context())

		started := make(chan error, 1)

		go func() {
			_, err := e.resolver.ResolveOpenIDFederationClientKeys(ctx, testRP, "rotated")

			started <- err
		}()

		<-entered
		cancel()

		require.True(t, oauth2.IsOutermostError(<-started, oauth2.ErrTemporarilyUnavailable))

		waited := make(chan error, 1)

		go func() {
			client, err := keys(e, "rotated")
			if err == nil && len(testClientKeyIDs(t, client)) != 1 {
				err = assert.AnError
			}

			waited <- err
		}()

		// The call which waits is not answered before the resolution ends.
		select {
		case err := <-waited:
			require.Fail(t, "the call returned before the resolution ended", "%+v", err)
		default:
		}

		close(release)

		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(<-waited))
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))
	})

	// Section 18.1.
	t.Run("ShouldNotCountAResolutionWhichSentNoRequest", func(t *testing.T) {
		t.Run("ShouldResolveForATrustChainAfterARequestWithoutTheOneWhichIsRequired", func(t *testing.T) {
			lost := &testErrors{}

			e := newTestEnv(t, func(e *testEnv) { e.store, e.config.OnError, e.config.RequireTrustChain = store(), lost.add, true })

			_, err := e.resolveWith(t, e.rp.Chain(testA))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			rotate(t, e)

			before := e.f.Requests("")

			for _, kid := range []string{"random-1", "rotated"} {
				_, err = keys(e, kid)
				require.True(t, oauth2.IsOutermostError(err, oauth2.ErrNotFound) || oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustChain), "%+v", oauth2.ErrorToDebugRFC6749Error(err))
			}

			assert.Equal(t, 0, e.f.Requests("")-before)
			assert.Equal(t, []string{"rp"}, testKeyIDs(e.record(t, testRP)))

			lost.require(t)

			client, err := e.resolver.ResolveOpenIDFederationClientKeys(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rp.Chain(testA), nil), testRP, "rotated")
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
			assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))
		})

		t.Run("ShouldReportAFailureOfTheServer", func(t *testing.T) {
			e, lost := setup(t)

			rotate(t, e)

			before := e.f.Requests("")

			// The 'trust_chain' is read after the resolution began, and before it has a place in the limits.
			_, err := e.resolver.ResolveOpenIDFederationClientKeys(testPanicContext{Context: t.Context()}, testRP, "rotated")
			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrServerError), "%+v", oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, 0, e.f.Requests("")-before)
			assert.Equal(t, []string{"rp"}, testKeyIDs(e.record(t, testRP)))

			lost.require(t, "was not replaced for a JWT with an unknown 'kid'")
		})

		t.Run("ShouldResolveAfterALimitWhichWasReached", func(t *testing.T) {
			e, lost := setup(t)

			rotate(t, e)

			domain, taken := registrableDomain(testRP), 0

			for e.resolver.limits.acquire(domain, tierStored, e.f.Now()) == "" {
				taken++
			}

			before := e.f.Requests("")

			_, err := keys(e, "rotated")
			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%+v", oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, 0, e.f.Requests("")-before)

			lost.require(t)

			for range taken {
				e.resolver.limits.release(domain)
			}

			// The rate of the domain is used up as well.
			e.f.SetNow(e.f.Now().Add(unknownKeyInterval / 2))

			client, err := keys(e, "rotated")
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			assert.Equal(t, []string{"rotated"}, testClientKeyIDs(t, client))
		})
	})

	t.Run("ShouldNotWriteARegistrationWhichDidNotChange", func(t *testing.T) {
		e, _ := setup(t)
		stored := e.record(t, testRP)

		before := e.f.Requests(testHostRP)

		_, err := keys(e, "random")
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
		assert.Equal(t, stored, e.record(t, testRP))
	})

	t.Run("ShouldNotResolve", func(t *testing.T) {
		testCases := []struct {
			name  string
			setup func(t *testing.T, e *testEnv)
			id    string
			kid   string
		}{
			{"ShouldNotResolveWithoutAKeyIdentifier", nil, testRP, ""},
			{"ShouldNotResolveAnIdentifierWhichIsNotAnEntityIdentifier", nil, "rp", "rotated"},
			{"ShouldNotResolveAnEntityWithoutARegistration", nil, testLeaf, "rotated"},
			{"ShouldNotResolveAnExpiredRegistration", func(t *testing.T, e *testEnv) {
				e.f.SetNow(e.record(t, testRP).ExpiresAt)
			}, testRP, "rotated"},
			{"ShouldNotResolveAnExplicitRegistration", func(t *testing.T, e *testEnv) {
				e.explicit(t)
				require.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
			}, testRP, "rotated"},
			{"ShouldNotResolveARegistrationWithAJWKSURI", func(t *testing.T, e *testEnv) {
				e.setMetadata(map[string]any{"jwks": nil, "jwks_uri": testRP + "/jwks"})
				e.f.SetNow(e.f.Now().Add(time.Second))

				_, err := e.resolveWith(t, e.rp.Chain(testA))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				require.Equal(t, testRP+"/jwks", e.record(t, testRP).Metadata.JSONWebKeysURI)
			}, testRP, "rotated"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, lost := setup(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })

				if tc.setup != nil {
					tc.setup(t, e)
				}

				stored := e.record(t, tc.id)

				rotate(t, e)

				before := e.f.Requests("")

				client, err := e.resolver.ResolveOpenIDFederationClientKeys(t.Context(), tc.id, tc.kid)
				require.ErrorIs(t, err, oauth2.ErrInvalidClient)
				assert.Nil(t, client)
				assert.Equal(t, 0, e.f.Requests("")-before)
				assert.Equal(t, stored, e.record(t, tc.id))

				lost.take()
			})
		}
	})
}

// block makes the Policy wait: entered receives once for each call, which returns when release is closed.
func (e *testEnv) block() (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})

	e.mu.Lock()
	defer e.mu.Unlock()

	e.hook = func(*federation.TrustChain) {
		entered <- struct{}{}

		<-release
	}

	return entered, release
}

func testKeyIDs(registration *oauth2.OpenIDFederationRegistration) (kids []string) {
	if registration == nil || registration.Metadata == nil || registration.Metadata.JSONWebKeys == nil {
		return nil
	}

	for _, key := range registration.Metadata.JSONWebKeys.Keys {
		kids = append(kids, key.KeyID)
	}

	return kids
}

func testClientKeyIDs(t *testing.T, client oauth2.Client) (kids []string) {
	t.Helper()

	holder, ok := client.(interface{ GetJSONWebKeys() *jose.JSONWebKeySet })
	require.True(t, ok)

	keys := holder.GetJSONWebKeys()
	require.NotNil(t, keys)

	for _, key := range keys.Keys {
		kids = append(kids, key.KeyID)
	}

	return kids
}

type testPanicContext struct {
	context.Context
}

func (c testPanicContext) Value(key any) (value any) {
	if strings.Contains(fmt.Sprintf("%T", key), "TrustChain") {
		panic("the context failed")
	}

	return c.Context.Value(key)
}
