// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/storage"
)

const (
	testNext  = testRP + "/next"
	testOther = testRP + "/other"
)

// TestResolveReplayedTrustChain sends a Trust Chain which the RP made earlier, as anyone who saw it can.
func TestResolveReplayedTrustChain(t *testing.T) {
	for _, s := range []struct {
		name  string
		store func() testStore
	}{
		{"Memory", func() testStore { return storage.NewMemoryStore() }},
		{"HydratingMemory", func() testStore { return storage.NewHydratingMemoryStore() }},
	} {
		t.Run(s.name, func(t *testing.T) {
			newTest := func(t *testing.T, mutate ...func(e *testEnv)) *testEnv {
				return newTestEnv(t, append([]func(e *testEnv){func(e *testEnv) { e.store = s.store() }}, mutate...)...)
			}

			testReplayedTrustChain(t, newTest)
			testReplayedTrustChainRace(t, newTest)
			testDiscoveryRace(t, newTest)
			testFailedRegistration(t, newTest)
			testPublishedConfiguration(t, newTest)
			testUnvouchedConfiguration(t, newTest)
			testFailedTrustChain(t, newTest)
			testTrustChainToAnotherAnchor(t, newTest)
		})
	}
}

func testReplayedTrustChain(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	// setup registers the RP with what it publishes a minute after the Trust Chain it returns was made.
	setup := func(t *testing.T, mutate ...func(e *testEnv)) (e *testEnv, old []string) {
		t.Helper()

		e = newTest(t, mutate...)
		old = e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.key = testKey(t, "rp-next", "sig")
		e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

		_, err := e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		return e, old
	}

	for _, tc := range []struct {
		name string
		end  func(e *testEnv, record *oauth2.OpenIDFederationRegistration)
	}{
		{"ShouldDiscoverWhenTheRegistrationIsExpired", func(e *testEnv, record *oauth2.OpenIDFederationRegistration) { record.ExpiresAt = e.f.Now() }},
		{"ShouldDiscoverWhenTheTrustAnchorIsNoLongerTrusted", func(_ *testEnv, record *oauth2.OpenIDFederationRegistration) {
			record.TrustAnchor = "https://gone.example"
		}},
		{"ShouldDiscoverWhenTheRegistrationHasNoMetadata", func(_ *testEnv, record *oauth2.OpenIDFederationRegistration) { record.Metadata = nil }},
		{"ShouldDiscoverWhenTheRegistrationTypeIsNotConfigured", func(_ *testEnv, record *oauth2.OpenIDFederationRegistration) { record.RegistrationType = "explicit" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, old := setup(t)

			record := e.record(t, testRP)
			tc.end(e, record)
			require.NoError(t, e.put(t.Context(), record))

			for _, chain := range [][]string{old, nil} {
				client, err := e.resolveWith(t, chain)
				require.NoError(t, err)
				assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
				assert.Equal(t, "rp-next", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)
			}
		})
	}

	t.Run("ShouldRefuseWhenATrustChainIsRequired", func(t *testing.T) {
		e, old := setup(t, func(e *testEnv) { e.config.RequireTrustChain, e.config.MaxLifespan = true, time.Minute })

		stored := e.record(t, testRP)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err := e.resolveWith(t, old)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.Equal(t, stored, e.record(t, testRP))
		assert.Equal(t, 1, e.f.Requests(""))
	})

	// The same Trust Chain names the Trust Anchor, and the statements are obtained again.
	t.Run("ShouldObtainTheStatementsAgainForTheSameTrustChainWhenTheRegistrationIsExpired", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

		chain := e.rp.Chain(testB)

		for i := range 2 {
			_, err := e.resolveWith(t, chain)
			require.NoError(t, err)

			assert.Equal(t, i+1, e.f.Requests(testHostRP))
			assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)

			e.f.SetNow(e.f.Now().Add(time.Minute))
		}

		assert.Equal(t, 2, e.policies())
	})

	// An entity adds its present Entity Configuration to statements of its superiors which it keeps.
	t.Run("ShouldObtainTheStatementsOfTheSuperiorsForALaterEntityConfiguration", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

			e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther}})

			kept := e.rp.Chain(testA)

			e.f.SetNow(e.f.Now().Add(time.Minute))
			e.a.SetPolicyFor(testRP, redirectPolicy(testOther))

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(time.Minute))

			if expired {
				e.f.SetNow(e.f.Now().Add(10 * time.Minute))
			}

			e.key = testKey(t, "rp-next", "sig")
			e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther}})

			before := e.f.Requests(testHostRP)

			client, err := e.resolveWith(t, append([]string{e.rp.Configuration()}, kept[1:]...))
			require.NoError(t, err)
			assert.Equal(t, []string{testOther}, client.GetRedirectURIs())
			assert.Equal(t, "rp-next", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)
			assert.Equal(t, before+1, e.f.Requests(testHostRP))
			assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
		}
	})

	// The stored Trust Chain has one path only, so a statement of another path can not be compared with it.
	t.Run("ShouldNotUseAnOldStatementAfterARequestChoseAnotherAnchor", func(t *testing.T) {
		e := newTest(t)

		e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther}})

		old := e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.a.SetPolicyFor(testRP, redirectPolicy(testOther))

		_, err := e.resolve(t)
		require.NoError(t, err)

		_, err = e.resolveWith(t, e.rp.Chain(testB))
		require.NoError(t, err)
		require.Equal(t, testB, e.record(t, testRP).TrustAnchor)

		client, err := e.resolveWith(t, append([]string{e.rp.Configuration()}, old[1:]...))
		require.NoError(t, err)
		assert.Equal(t, []string{testOther}, client.GetRedirectURIs())
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldNotKeepAKeyWhichTheEntityReplacedBeyondMaxLifespan", func(t *testing.T) {
		for _, anchors := range [][]string{{testB, testA}, {testA}} {
			e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

			old := e.rp.Chain(testA)

			_, err := e.resolveWith(t, old)
			require.NoError(t, err)

			replay := map[string][]string{testA: old, testB: e.rp.Chain(testB)}

			e.f.SetNow(e.f.Now().Add(time.Second))
			e.key = testKey(t, "rp-next", "sig")
			e.setMetadata(nil)

			for i := range 4 {
				e.f.SetNow(e.f.Now().Add(30 * time.Second))

				_, err = e.resolveWith(t, replay[anchors[i%len(anchors)]])
				require.NoError(t, err)
			}

			client, err := e.resolve(t)
			require.NoError(t, err)
			assert.Equal(t, "rp-next", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)
		}
	})

	t.Run("ShouldKeepTheRegistrationWhenTheSuperiorsAreUnavailable", func(t *testing.T) {
		for _, anchor := range []string{testA, testB} {
			e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

			_, err := e.resolve(t)
			require.NoError(t, err)

			stored := e.record(t, testRP)

			e.f.Fail(testHostA, http.StatusServiceUnavailable)
			e.f.Fail(testHostB, http.StatusServiceUnavailable)

			if anchor == testA {
				e.f.SetNow(e.f.Now().Add(time.Minute))
			}

			client, err := e.resolveWith(t, e.rp.Chain(anchor))
			require.NoError(t, err)
			assert.Equal(t, testRP, client.GetID())
			assert.Equal(t, stored, e.record(t, testRP))

			// One which is expired is not served in place of the failure.
			e.f.SetNow(e.f.Now().Add(10 * time.Minute))

			_, err = e.resolveWith(t, e.rp.Chain(anchor))
			requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
			assert.Equal(t, stored, e.record(t, testRP))
		}
	})

	t.Run("ShouldNotServeARegistrationWhichExpiredWhileItWasBeingReplaced", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

		_, err := e.resolve(t)
		require.NoError(t, err)

		stored := e.record(t, testRP)

		started, release := make(chan struct{}, 1), make(chan struct{})

		e.f.Handle(testHostB, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			select {
			case started <- struct{}{}:
			default:
			}

			<-release

			rw.WriteHeader(http.StatusServiceUnavailable)
		}))

		chain, done := e.rp.Chain(testB), make(chan error, 1)

		go func() {
			_, err := e.resolveWith(t, chain)

			done <- err
		}()

		<-started

		e.f.SetNow(e.f.Now().Add(10 * time.Minute))

		close(release)

		requireRefused(t, <-done, oauth2.ErrTemporarilyUnavailable)
		assert.Equal(t, stored, e.record(t, testRP))
	})

	// Nothing is obtained from the superiors, so their statements are those of the request.
	t.Run("ShouldUseATrustChainWhichIsNotOlderWhenOneIsRequired", func(t *testing.T) {
		var lost testErrors

		e := newTest(t, func(e *testEnv) {
			e.config.RequireTrustChain, e.config.MaxLifespan, e.config.OnError = true, time.Minute, lost.add
		})

		chain := e.rp.Chain(testA)

		for range 2 {
			_, err := e.resolveWith(t, chain)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(time.Minute))
		}

		e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

		client, err := e.resolveWith(t, append([]string{e.rp.Configuration()}, chain[1:]...))
		require.NoError(t, err)
		assert.Equal(t, []string{testNext}, client.GetRedirectURIs())

		_, err = e.resolveWith(t, e.rp.Chain(testB))
		require.NoError(t, err)
		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = e.resolveWith(t, e.rp.Chain(testB))
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
		lost.require(t)

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)
		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
		lost.require(t, "is older than that of the stored registration")

		_, err = e.resolve(t)
		require.NoError(t, err)

		assert.Equal(t, 5, e.policies())
		assert.Equal(t, 5, e.f.Requests(testHostRP))
		assert.Equal(t, 2, e.f.Requests(testHostIM))
		assert.Equal(t, 7, e.f.Requests(""))
	})

	// The time of an explicit registration is that of a request and not of the Entity Configuration of the entity.
	t.Run("ShouldNotCompareWithAnExplicitRegistration", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTest(t, func(e *testEnv) {
				e.types = []string{"explicit", "automatic"}
				e.config.RequireTrustChain, e.config.MaxLifespan = required, time.Minute
			})

			published := e.rp.Chain(testB)

			e.f.SetNow(e.f.Now().Add(time.Minute))
			e.explicit(t)
			e.f.SetNow(e.f.Now().Add(time.Minute))

			_, err := e.resolveWith(t, published)
			require.NoError(t, err)
			assert.Equal(t, "automatic", e.record(t, testRP).RegistrationType)
			assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
			assert.Equal(t, required, e.f.Requests("") == 2)
		}
	})

	t.Run("ShouldNotReadTheStatementCacheForAStoredRegistration", func(t *testing.T) {
		e := newTest(t)

		e.cached(t, func(config *Config) { config.MaxLifespan = 2 * time.Minute })

		e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther, testNext}})

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.a.SetPolicyFor(testRP, redirectPolicy(testOther))

		client, err := e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)
		assert.Equal(t, []string{testOther}, client.GetRedirectURIs())

		e.f.SetNow(e.f.Now().Add(3 * time.Minute))
		e.a.SetPolicyFor(testRP, redirectPolicy(testNext))

		client, err = e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
	})

	t.Run("ShouldNotReadTheStatementCacheForTheTrustAnchorWhichTheTrustChainLeavesOut", func(t *testing.T) {
		e := newTest(t)

		e.a.SetClaim("trust_mark_issuers", map[string][]string{testMarkType: {testB}})
		e.cached(t, func(*Config) {})

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.a.SetClaim("trust_mark_issuers", map[string][]string{testMarkType: {testA}})
		e.setMarks(e.mark(t, testMarkType, time.Hour))
		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		e.config.RequiredTrustMarks = []string{testMarkType}

		e.resolver, err = NewResolver(e.config)
		require.NoError(t, err)

		chain := e.rp.Chain(testA)

		_, err = e.resolveWith(t, chain[:len(chain)-1])
		require.NoError(t, err)
	})

	// An entity which reissues its Entity Configuration with an earlier time is registered again by discovery.
	t.Run("ShouldReplaceWithAnOlderEntityConfigurationWhichWasDiscovered", func(t *testing.T) {
		e := newTest(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		record := e.record(t, testRP)
		record.IssuedAt, record.ExpiresAt = record.IssuedAt.Add(time.Hour), e.f.Now()
		require.NoError(t, e.put(t.Context(), record))

		_, err = e.resolve(t)
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).IssuedAt.Equal(e.f.Now()))
	})
}

// The registration which is later is stored while the one from the Trust Chain of the request is made.
func testReplayedTrustChainRace(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	for _, tc := range []struct {
		name     string
		mixed    bool
		expired  bool
		required bool
		policies int
	}{
		{"ShouldServeTheLaterRegistrationOfARace", false, false, false, 2},
		{"ShouldServeTheRegistrationOfTheSameTimeOfARace", true, false, false, 2},
		{"ShouldDiscoverWhenTheLaterRegistrationOfARaceIsExpired", false, true, false, 3},
		{"ShouldDiscoverWhenTheRegistrationOfTheSameTimeOfARaceIsExpired", true, true, false, 3},
		{"ShouldRefuseWhenATrustChainIsRequiredAfterARace", false, true, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				later *oauth2.OpenIDFederationRegistration
				lost  testErrors
			)

			e := newTest(t, func(e *testEnv) {
				e.config.RequireTrustChain, e.config.OnError = tc.required, lost.add

				policy := e.config.Policy

				e.config.Policy = func(ctx context.Context, chain *federation.TrustChain, marks []*federation.TrustMark) error {
					if later != nil {
						if err := e.put(ctx, later); err != nil {
							return err
						}

						later = nil
					}

					return policy(ctx, chain, marks)
				}
			})

			e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther}})

			old := e.rp.Chain(testA)

			e.f.SetNow(e.f.Now().Add(time.Minute))
			e.a.SetPolicyFor(testRP, redirectPolicy(testOther))

			_, err := e.resolveWith(t, e.rp.Chain(testA))
			require.NoError(t, err)

			record := e.record(t, testRP)
			require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

			if tc.expired {
				record.ExpiresAt = e.f.Now().UTC()
			}

			if tc.mixed {
				old[0] = e.rp.Configuration()
			}

			later = record

			client, err := e.resolveWith(t, old)

			assert.Equal(t, tc.policies, e.policies())

			if tc.mixed {
				lost.require(t)
			} else {
				lost.require(t, "is older than that of the stored registration")
			}

			if tc.required {
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)

				record.Version = e.record(t, testRP).Version

				assert.Equal(t, record, e.record(t, testRP))

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []string{testOther}, client.GetRedirectURIs())
		})
	}
}

// A discovery which obtained an earlier Entity Configuration does not take back what was stored in the meantime.
func testDiscoveryRace(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	t.Run("ShouldServeTheLaterRegistrationOfARaceWithADiscovery", func(t *testing.T) {
		var later *oauth2.OpenIDFederationRegistration

		e := newTest(t, func(e *testEnv) {
			e.config.Policy = func(ctx context.Context, _ *federation.TrustChain, _ []*federation.TrustMark) error {
				if later == nil {
					return nil
				}

				return e.put(ctx, later)
			}
		})

		_, err := e.resolve(t)
		require.NoError(t, err)

		record := e.record(t, testRP)
		record.IssuedAt = record.IssuedAt.Add(time.Second)
		record.Metadata.RedirectURIs = []string{testNext}

		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		later = record

		client, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, []string{testNext}, client.GetRedirectURIs())

		later.Version = e.record(t, testRP).Version

		assert.Equal(t, later, e.record(t, testRP))
	})
}

// An expired registration is what an old statement is recognized by, so a resolution which failed does not end it.
func testFailedRegistration(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	t.Run("ShouldNotRegisterAnEntityWhichLeftTheFederationFromAnOldTrustChain", func(t *testing.T) {
		for _, required := range []bool{false, true} {
			e := newTest(t, func(e *testEnv) {
				e.config.RequireTrustChain, e.config.MaxLifespan = required, 10*time.Minute
			})

			old := e.rp.Chain(testA)

			e.f.SetNow(e.f.Now().Add(time.Minute))

			_, err := e.resolveWith(t, e.rp.Chain(testA))
			require.NoError(t, err)

			e.a.RemoveSubordinate(testRP)
			e.im.RemoveSubordinate(testRP)
			e.f.SetNow(e.f.Now().Add(10 * time.Minute))

			for _, chain := range [][]string{nil, old, nil} {
				_, err = e.resolveWith(t, chain)
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)

				e.f.SetNow(e.f.Now().Add(refusalLifespan))
			}
		}
	})

	t.Run("ShouldNotRegisterAnEntityWhichLeftTheFederationFromTheStatementCache", func(t *testing.T) {
		e := newTest(t)

		e.cached(t, func(config *Config) { config.MaxLifespan = 10 * time.Minute })

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.a.RemoveSubordinate(testRP)
		e.im.RemoveSubordinate(testRP)
		e.f.SetNow(e.f.Now().Add(10 * time.Minute))

		for range 3 {
			_, err = e.resolve(t)
			requireRefused(t, err, oauth2.ErrInvalidTrustChain)

			e.f.SetNow(e.f.Now().Add(refusalLifespan))
		}
	})

	t.Run("ShouldNotTakeAnEntityBackWhichDidNotPublishItsConfigurationOnce", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

		old := e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.key = testKey(t, "rp-next", "sig")
		e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(10 * time.Minute))
		e.f.Fail(testHostRP, http.StatusNotFound)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)

		e.f.SetNow(e.f.Now().Add(refusalLifespan))
		e.f.Fail(testHostRP, 0)

		for _, chain := range [][]string{old, nil} {
			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
			assert.Equal(t, "rp-next", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)
		}
	})
}

// The Entity Configuration which the entity publishes is used for an update when it is not older than that of the
// Trust Chain.
func testPublishedConfiguration(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	t.Run("ShouldNotKeepAReplacedKeyForASeriesOfTrustChains", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

		series := make([][]string, 5)

		for i := range series {
			series[i] = e.rp.Chain(testA)

			if i == 0 {
				_, err := e.resolveWith(t, series[0])
				require.NoError(t, err)
			}

			e.f.SetNow(e.f.Now().Add(time.Second))
		}

		e.key = testKey(t, "rp-next", "sig")
		e.setMetadata(nil)

		for _, chain := range series[1:] {
			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, "rp-next", client.(*Client).GetJSONWebKeys().Keys[0].KeyID)

			e.f.SetNow(e.f.Now().Add(time.Minute))
		}
	})

	// setup returns a Trust Chain which is later than the registration and is not the one the entity publishes.
	setup := func(t *testing.T) (e *testEnv, chain []string) {
		t.Helper()

		e = newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

		return e, e.rp.Chain(testA)
	}

	for _, tc := range []struct {
		name  string
		serve func(t *testing.T, e *testEnv) (compact string)
	}{
		{"ShouldUseTheTrustChainWhenThePublishedOneIsOlder", func(_ *testing.T, e *testEnv) string {
			now := e.f.Now()

			defer e.f.SetNow(now)

			e.f.SetNow(now.Add(-time.Second))

			return e.rp.Configuration()
		}},
		{"ShouldUseTheTrustChainWhenThePublishedOneIsNotAStatement", func(*testing.T, *testEnv) string { return "a.b.c" }},
		{"ShouldUseTheTrustChainWhenThePublishedOneIsOfAnotherEntity", func(_ *testing.T, e *testEnv) string { return e.a.Configuration() }},
		{"ShouldUseTheTrustChainWhenThePublishedOneIsNotSigned", func(_ *testing.T, e *testEnv) string {
			compact := e.rp.Configuration()

			return compact[:len(compact)-8] + "AAAAAAAA"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, chain := setup(t)

			e.setMetadata(map[string]any{"redirect_uris": []string{testOther}})

			compact := tc.serve(t, e)

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, compact) }))

			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
		})
	}

	// The key of the stored registration signed the Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	t.Run("ShouldUseTheTrustChainOnlyWhileTheEntityDoesNotAnswerAndRememberNothing", func(t *testing.T) {
		for status, expected := range map[int]string{http.StatusNotFound: testCallback, http.StatusGone: testCallback, http.StatusServiceUnavailable: testNext} {
			e, chain := setup(t)

			e.resolver.evidence = newMemory[bool](0, memorySize, memoryDomainSize)
			e.f.Fail(testHostRP, status)

			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, []string{expected}, client.GetRedirectURIs())

			_, _, answered := e.resolver.answers.get(testRP, e.f.Now())
			assert.False(t, answered)
		}
	})

	t.Run("ShouldLeaveTimeForTheSuperiorsWhenTheEntityDoesNotAnswer", func(t *testing.T) {
		e, chain := setup(t)

		e.config.ResolutionTimeout = time.Second

		var err error

		e.resolver, err = NewResolver(e.config)
		require.NoError(t, err)

		e.f.Handle(testHostRP, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))

		client, err := e.resolveWith(t, chain)
		require.NoError(t, err)
		assert.Equal(t, []string{testNext}, client.GetRedirectURIs())
	})
}

func testUnvouchedConfiguration(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	for _, tc := range []struct {
		name     string
		after    time.Duration
		replaced bool
		revoked  bool
		expected string
	}{
		{"ShouldUseTheTrustChainWhenNoSuperiorKnowsTheKeyOfThePublishedOne", time.Minute, false, false, testNext},
		{"ShouldUseTheTrustChainOfAnExpiredRegistrationWhenNoSuperiorKnowsTheKeyOfThePublishedOne", 11 * time.Minute, false, false, testNext},
		{"ShouldRefuseARevokedEntityWhenNoSuperiorKnowsTheKeyOfThePublishedOne", 11 * time.Minute, false, true, ""},
		{"ShouldKeepTheRegistrationWhenTheKeyOfTheTrustChainIsNotPublished", time.Minute, true, false, testCallback},
		{"ShouldRefuseAnExpiredRegistrationWhenTheKeyOfTheTrustChainIsNotPublished", 11 * time.Minute, true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lost testErrors

			e := newTest(t, func(e *testEnv) {
				e.config.MaxLifespan = 10 * time.Minute
				e.config.OnError = lost.add
			})

			_, err := e.resolve(t)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(tc.after))
			e.setMetadata(map[string]any{"redirect_uris": []string{testNext}})

			chain := e.rp.Chain(testA)

			other := federationtest.New(t)
			other.SetNow(e.f.Now())
			other.AddEntity(testA)

			impostor := other.AddEntity(testRP, testA)

			// The fixture gives the first key of an entity the same value every time.
			impostor.AddKey()
			impostor.SignWithNewKey()

			if tc.replaced {
				impostor.RemoveOldKeys()
			}

			impostor.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

			compact := impostor.Configuration()

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, compact) }))

			if tc.revoked {
				e.a.RemoveSubordinate(testRP)
				e.im.RemoveSubordinate(testRP)
			}

			client, err := e.resolveWith(t, chain)

			if tc.expected == "" {
				requireRefused(t, err, oauth2.ErrInvalidTrustChain)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []string{tc.expected}, client.GetRedirectURIs())
			require.Eventually(t, func() bool { return len(lost.take()) != 0 }, 5*time.Second, time.Millisecond)
		})
	}
}

func testFailedTrustChain(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	const sibling = "https://sibling.rp.example"

	for _, tc := range []struct {
		name   string
		stored bool
		after  time.Duration
		anchor string
		fail   func(e *testEnv)
		want   *oauth2.RFC6749Error
	}{
		{"ShouldTryAFailedUpdateOnce", true, time.Minute, testA, func(e *testEnv) { e.refuse = federation.ErrInvalidTrustChain }, nil},
		{"ShouldTryAnUpdateWhichFailedForNowOnce", true, time.Minute, testA, func(e *testEnv) { e.refuse = federation.ErrTemporarilyUnavailable }, nil},
		{"ShouldTryAnUpdateWhichKeepsTheRegistrationOnce", true, 0, testB, func(e *testEnv) {
			configuration := e.rp.Configuration()

			e.f.SetNow(e.f.Now().Add(time.Second))

			record, err := e.store.GetOpenIDFederationRegistration(context.Background(), testRP)
			if err != nil {
				panic(err)
			}

			// The entity publishes one which is older than the registration and the Trust Chain.
			record.IssuedAt = e.f.Now()

			if err = e.put(context.Background(), record); err != nil {
				panic(err)
			}

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, configuration) }))
		}, nil},
		{"ShouldTryARefusedTrustChainOfAnExpiredRegistrationOnce", true, 10 * time.Minute, testA, func(e *testEnv) { e.refuse = federation.ErrInvalidTrustChain }, oauth2.ErrInvalidTrustChain},
		{"ShouldTryATrustChainOfAnExpiredRegistrationWhichFailedForNowOnce", true, 10 * time.Minute, testA, func(e *testEnv) { e.refuse = federation.ErrTemporarilyUnavailable }, oauth2.ErrTemporarilyUnavailable},
		{"ShouldTryARefusedTrustChainWithoutARegistrationOnce", false, 0, testA, func(e *testEnv) { e.refuse = federation.ErrInvalidTrustChain }, oauth2.ErrInvalidTrustChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = 10 * time.Minute })

			other := e.f.AddEntity(sibling, testA)
			other.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

			if tc.stored {
				_, err := e.resolve(t)
				require.NoError(t, err)
			}

			e.f.SetNow(e.f.Now().Add(tc.after))

			tc.fail(e)

			chain, policies := e.rp.Chain(tc.anchor), e.policies()

			send := func() {
				t.Helper()

				_, err := e.resolveWith(t, chain)

				if tc.want == nil {
					require.NoError(t, err)
				} else {
					requireRefused(t, err, tc.want)
				}
			}

			send()

			requests := e.f.Requests("")

			for range 99 {
				send()
			}

			assert.Equal(t, requests, e.f.Requests(""))
			assert.Equal(t, policies+1, e.policies())

			// The limits of the domain are left for its other entities.
			e.refuse = nil

			_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), sibling)
			require.NoError(t, err)

			// It is tried again when the memory ends.
			e.f.SetNow(e.f.Now().Add(refusalLifespan))

			policies = e.policies()

			client, err := e.resolveWith(t, chain)
			require.NoError(t, err)
			assert.Equal(t, testRP, client.GetID())
			assert.Equal(t, policies+1, e.policies())
		})
	}

	t.Run("ShouldNotWaitAgainForASuperiorWhichDoesNotAnswer", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.ResolutionTimeout = 200 * time.Millisecond })

		_, err := e.resolve(t)
		require.NoError(t, err)

		var asked atomic.Int64

		hang := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			asked.Add(1)

			<-r.Context().Done()
		})

		e.f.Handle(testHostA, hang)
		e.f.Handle(testHostB, hang)
		e.f.SetNow(e.f.Now().Add(time.Minute))

		chain := e.rp.Chain(testA)

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)

		before := asked.Load()
		require.NotZero(t, before)

		for range 100 {
			_, err = e.resolveWith(t, chain)
			require.NoError(t, err)
		}

		assert.Equal(t, before, asked.Load())
	})

	t.Run("ShouldNotAnswerAPlainRequestWithTheFailureOfATrustChain", func(t *testing.T) {
		for _, refuse := range []error{federation.ErrInvalidTrustChain, federation.ErrTemporarilyUnavailable} {
			e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

			_, err := e.resolve(t)
			require.NoError(t, err)

			chain := e.rp.Chain(testB)

			e.f.SetNow(e.f.Now().Add(time.Minute))
			e.refuse = refuse

			// It has the hints of the request with the peer Trust Chain alone.
			_, err = e.resolveWith(t, chain)
			require.Error(t, err)

			e.refuse = nil

			_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldNotRefuseAnExpiredRegistrationWithTheFailureOfAnUpdate", func(t *testing.T) {
		e := newTest(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(50 * time.Second))
		e.refuse = federation.ErrTemporarilyUnavailable

		chain := e.rp.Chain(testA)

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(10 * time.Second))
		e.refuse = nil

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)
	})

	t.Run("ShouldNotRememberAFailureOfTheStorage", func(t *testing.T) {
		e := newTest(t)

		chain := e.rp.Chain(testA)

		e.fault("set", errors.New("the storage is not available"))

		_, err := e.resolveWith(t, chain)
		require.True(t, oauth2.IsOutermostError(err, oauth2.ErrServerError), "%v", err)

		delete(e.faults, "set")

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)
	})

	t.Run("ShouldNotLetChangesOfTheTrustAnchorTakeTheShareOfOtherTrustChains", func(t *testing.T) {
		e := newTest(t)

		other := e.f.AddEntity(sibling, testA)
		other.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		_, err := e.resolve(t)
		require.NoError(t, err)

		chains := [][]string{e.rp.Chain(testB), e.rp.Chain(testA)}

		for i := range 60 {
			_, err = e.resolveWith(t, chains[i%2])
			require.NoError(t, err)
		}

		_, err = e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), other.Chain(testA), nil), sibling)
		require.NoError(t, err)
	})

	// A request which started again as another one registered the entity says nothing about its Trust Chain.
	t.Run("ShouldNotRememberATrustChainWhichWasNotUsedAfterARace", func(t *testing.T) {
		var later *oauth2.OpenIDFederationRegistration

		e := newTest(t, func(e *testEnv) {
			e.config.Policy = func(ctx context.Context, _ *federation.TrustChain, _ []*federation.TrustMark) error {
				if later == nil {
					return nil
				}

				return e.put(ctx, later)
			}
		})

		chain := e.rp.Chain(testA)

		_, err := e.resolveWith(t, chain)
		require.NoError(t, err)

		later = e.record(t, testRP)
		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)

		later = nil

		require.NoError(t, e.store.DeleteOpenIDFederationRegistration(t.Context(), testRP))

		_, err = e.resolveWith(t, chain)
		require.NoError(t, err)
	})
}

func testTrustChainToAnotherAnchor(t *testing.T, newTest func(t *testing.T, mutate ...func(e *testEnv)) *testEnv) {
	// setup lets an anonymous request choose the Trust Anchor B, through which the RP has another redirect URI.
	setup := func(t *testing.T) (e *testEnv) {
		t.Helper()

		e = newTest(t)

		e.setMetadata(map[string]any{"redirect_uris": []string{testCallback, testOther}})
		e.im.SetPolicyFor(testRP, redirectPolicy(testOther))

		client, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testB)), testRP)
		require.NoError(t, err)
		require.Equal(t, []string{testOther}, client.GetRedirectURIs())
		require.Equal(t, testB, e.record(t, testRP).TrustAnchor)

		return e
	}

	t.Run("ShouldReplaceTheTrustAnchorWhichAnAnonymousRequestChose", func(t *testing.T) {
		for _, peer := range []bool{false, true} {
			e := setup(t)

			var own []string

			if peer {
				own = e.op.Chain(testA)
			}

			client, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), e.rp.Chain(testA), own), testRP)
			require.NoError(t, err)
			assert.Equal(t, []string{testCallback, testOther}, client.GetRedirectURIs())
			assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)
		}
	})

	t.Run("ShouldNotReplaceTheTrustAnchorWithAnOlderTrustChain", func(t *testing.T) {
		e := newTest(t)

		old := e.rp.Chain(testB)

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err := e.resolve(t)
		require.NoError(t, err)

		_, err = e.resolveWith(t, old)
		require.NoError(t, err)
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldNotReplaceTheTrustAnchorForAPeerTrustChainAlone", func(t *testing.T) {
		e := setup(t)

		_, err := e.resolver.ResolveOpenIDFederationClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), nil, e.op.Chain(testA)), testRP)
		require.NoError(t, err)
		assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
	})
}

// cached replaces the resolver by one whose ChainResolver has a StatementCache.
func (e *testEnv) cached(t *testing.T, mutate func(config *Config)) {
	t.Helper()

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: e.f.HTTPClient()},
		Options:      e.f.Options(),
		Cache:        federation.NewMemoryStatementCache(),
		TrustAnchors: []federation.TrustAnchor{e.a.TrustAnchor(), e.b.TrustAnchor()},
	})
	require.NoError(t, err)

	e.config.Chains = chains

	mutate(&e.config)

	e.resolver, err = NewResolver(e.config)
	require.NoError(t, err)
}

func redirectPolicy(uri string) (policy federation.MetadataPolicy) {
	return federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"redirect_uris": {"value": []byte(`["` + uri + `"]`)}}}
}
