// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
)

const (
	testClientID       = "https://rp.example"
	testProviderID     = "https://op.example"
	testProviderHost   = "op.example"
	testIntermediateID = "https://im.example"
	testAnchorID       = "https://ta.example"
	testOtherAnchorID  = "https://tb.example"
	testThirdAnchorID  = "https://tc.example"
	testEvilID         = "https://evil.example"

	testMemoryLifespan = 30 * time.Second
)

var errTest = errors.New("the storage is not available")

func TestNew(t *testing.T) {
	dial := (&net.Dialer{}).DialContext

	testCases := []struct {
		name   string
		change func(config *federationclient.Config)
		err    string
	}{
		{"ShouldAcceptConfig", func(_ *federationclient.Config) {}, ""},
		{"ShouldAcceptTransportWithDialContext", func(config *federationclient.Config) {
			config.HTTPClient = testHTTPClient(&http.Transport{DialContext: dial})
		}, ""},
		{"ShouldAcceptMaxConcurrentResolutions", func(config *federationclient.Config) { config.MaxConcurrentResolutions = 1 }, ""},
		{"ShouldRefuseNegativeMaxConcurrentResolutions", func(config *federationclient.Config) { config.MaxConcurrentResolutions = -1 }, "MaxConcurrentResolutions"},
		{"ShouldAcceptMaxConcurrentResolutionsPerDomain", func(config *federationclient.Config) { config.MaxConcurrentResolutionsPerDomain = 1 }, ""},
		{"ShouldRefuseNegativeMaxConcurrentResolutionsPerDomain", func(config *federationclient.Config) { config.MaxConcurrentResolutionsPerDomain = -1 }, "MaxConcurrentResolutionsPerDomain"},
		{"ShouldRefuseNoEntityID", func(config *federationclient.Config) { config.EntityID = "" }, "EntityID"},
		{"ShouldRefuseEntityIDWithHTTP", func(config *federationclient.Config) { config.EntityID = "http://rp.example" }, "EntityID"},
		{"ShouldRefuseNilSigner", func(config *federationclient.Config) { config.Signer = nil }, "Signer"},
		{"ShouldRefuseTypedNilSigner", func(config *federationclient.Config) { config.Signer = (*federation.StaticSigner)(nil) }, "Signer"},
		{"ShouldRefuseNilProtocolKeys", func(config *federationclient.Config) { config.ProtocolKeys = nil }, "ProtocolKeys"},
		{"ShouldRefuseNilChains", func(config *federationclient.Config) { config.Chains = nil }, "Chains"},
		{"ShouldRefuseChainsWhichNewChainResolverDidNotReturn", func(config *federationclient.Config) { config.Chains = &federation.ChainResolver{} }, "Chains"},
		{"ShouldRefuseNilStorage", func(config *federationclient.Config) { config.Storage = nil }, "Storage"},
		{"ShouldRefuseTypedNilStorage", func(config *federationclient.Config) { config.Storage = (*testStorage)(nil) }, "Storage"},
		{"ShouldRefuseNilHTTPClient", func(config *federationclient.Config) { config.HTTPClient = nil }, "HTTPClient"},
		{"ShouldRefuseEmptyHTTPClient", func(config *federationclient.Config) { config.HTTPClient = &retryablehttp.Client{} }, "HTTPClient"},
		{"ShouldRefuseDefaultHTTPClient", func(config *federationclient.Config) {
			config.HTTPClient = &retryablehttp.Client{HTTPClient: http.DefaultClient}
		}, "HTTPClient"},
		{"ShouldRefuseTypedNilTransport", func(config *federationclient.Config) {
			config.HTTPClient = testHTTPClient((*http.Transport)(nil))
		}, "HTTPClient"},
		{"ShouldRefuseDefaultTransport", func(config *federationclient.Config) { config.HTTPClient = testHTTPClient(http.DefaultTransport) }, "HTTPClient"},
		{"ShouldRefuseRetryableHTTPNewClient", func(config *federationclient.Config) { config.HTTPClient = retryablehttp.NewClient() }, "HTTPClient"},
		{"ShouldRefuseTransportWithoutDialContext", func(config *federationclient.Config) { config.HTTPClient = testHTTPClient(&http.Transport{}) }, "HTTPClient"},
		{"ShouldRefuseTransportWithProxy", func(config *federationclient.Config) {
			config.HTTPClient = testHTTPClient(&http.Transport{DialContext: dial, Proxy: func(_ *http.Request) (*url.URL, error) { return nil, nil }})
		}, "HTTPClient"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnvironment(t)
			config := e.config()

			tc.change(&config)

			client, err := federationclient.New(config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, client)

				return
			}

			require.ErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, tc.err)
			assert.Nil(t, client)
		})
	}
}

func TestProvider(t *testing.T) {
	other := map[string]any{"issuer": testEvilID, "token_endpoint": "https://op.example/token"}

	t.Run("ShouldReturnResolvedMetadata", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.f.Entity(testIntermediateID).SetPolicyFor(testProviderID, federation.MetadataPolicy{
			federation.EntityTypeOpenIDProvider: {"token_endpoint": {"value": []byte(`"https://op.example/other"`)}},
		})

		provider, err := e.client(t).Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, testProviderID, provider.EntityID)
		assert.Equal(t, federation.EntityTypeOpenIDProvider, provider.EntityType)
		assert.Equal(t, testAnchorID, provider.TrustAnchor)
		assert.Equal(t, e.f.Entity(testProviderID).Chain(testAnchorID), provider.TrustChain)
		assert.Equal(t, testMetadata("other"), provider.Metadata)
		assert.True(t, provider.ExpiresAt.Equal(e.f.Now().Add(federationtest.DefaultLifetime)))
	})

	testCases := []struct {
		name       string
		metadata   federation.Metadata
		constrain  []string
		entityType string
		err        error
	}{
		{"ShouldFallBackToAuthorizationServer", federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: testMetadata("as")}, nil, federation.EntityTypeOAuthAuthorizationServer, nil},
		{"ShouldPreferOpenIDProvider", federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: testMetadata("as"), federation.EntityTypeOpenIDProvider: testMetadata("op")}, nil, federation.EntityTypeOpenIDProvider, nil},
		// 1.0 Section 6.2.3: an OpenID Provider which its superiors refuse as one is not used as an authorization server.
		{"ShouldRefuseOpenIDProviderWhichIsNotAllowed", federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: testMetadata("as"), federation.EntityTypeOpenIDProvider: testMetadata("op")}, []string{federation.EntityTypeOAuthAuthorizationServer}, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseAuthorizationServerWhichIsNotAllowed", federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: testMetadata("as")}, []string{federation.EntityTypeOpenIDProvider}, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseOtherIssuerOfOpenIDProvider", federation.Metadata{federation.EntityTypeOpenIDProvider: other}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseOtherIssuerOfAuthorizationServer", federation.Metadata{federation.EntityTypeOAuthAuthorizationServer: other}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldNotFallBackFromOtherIssuer", federation.Metadata{federation.EntityTypeOpenIDProvider: other, federation.EntityTypeOAuthAuthorizationServer: testMetadata("as")}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseIssuerWithTrailingSlash", federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testProviderID + "/"}}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseNoIssuer", federation.Metadata{federation.EntityTypeOpenIDProvider: {"token_endpoint": "https://op.example/token"}}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseIssuerWhichIsNotString", federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": []string{testProviderID}}}, nil, "", federation.ErrInvalidMetadata},
		{"ShouldRefuseEntityWhichIsNotProvider", federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "x"}}, nil, "", federation.ErrInvalidMetadata},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnvironment(t)

			e.f.Entity(testProviderID).SetMetadata(tc.metadata)

			if tc.constrain != nil {
				e.f.Entity(testIntermediateID).SetConstraintsFor(testProviderID, &federation.Constraints{AllowedEntityTypes: &tc.constrain})
			}

			provider, err := e.client(t).Provider(t.Context(), testProviderID)

			if tc.err == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.entityType, provider.EntityType)
				assert.Equal(t, tc.metadata[tc.entityType], provider.Metadata)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.Nil(t, provider)
			assert.Zero(t, e.made.KeptProviders())
		})
	}

	t.Run("ShouldTellThatSuperiorsDoNotAllowProvider", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.f.Entity(testIntermediateID).SetConstraintsFor(testProviderID, &federation.Constraints{AllowedEntityTypes: &[]string{}})

		_, err := e.client(t).Provider(t.Context(), testProviderID)

		require.ErrorContains(t, err, "do not allow the Entity Type 'openid_provider'")
	})

	t.Run("ShouldRefuseProviderWithoutTrustChain", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.f.AddEntity(testEvilID, "https://unknown.example").SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testEvilID}})

		provider, err := e.client(t).Provider(t.Context(), testEvilID)

		require.Error(t, err)
		assert.Nil(t, provider)
		assert.Zero(t, e.made.KeptProviders())
	})

	t.Run("ShouldRefuseProviderWithoutEntityConfiguration", func(t *testing.T) {
		e := newTestEnvironment(t)

		provider, err := e.client(t).Provider(t.Context(), testEvilID)

		require.ErrorIs(t, err, federation.ErrNotFound)
		assert.NotErrorIs(t, err, federationclient.ErrNotRegistered)
		assert.Nil(t, provider)
		assert.Zero(t, e.made.KeptProviders())
	})

	for name, id := range map[string]string{
		"ShouldRefuseNoIdentifier":                    "",
		"ShouldRefuseIdentifierWithHTTP":              "http://op.example",
		"ShouldRefuseIdentifierWithQuery":             "https://op.example?a=b",
		"ShouldRefuseIdentifierWhichIsLongerThan2048": "https://op.example/" + strings.Repeat("a", 2030),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnvironment(t)

			provider, err := e.client(t).Provider(t.Context(), id)

			require.ErrorIs(t, err, federation.ErrInvalidRequest)
			assert.Nil(t, provider)
			assert.Zero(t, e.f.Requests(""))
		})
	}

	t.Run("ShouldRefuseClientWhichNewDidNotReturn", func(t *testing.T) {
		provider, err := (&federationclient.Client{}).Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrServerError)
		assert.Nil(t, provider)
	})
}

func TestProviderKept(t *testing.T) {
	t.Run("ShouldMakeNoRequestUntilRequestObjectDoesNotFit", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		requests := e.f.Requests("")

		e.f.SetNow(first.ExpiresAt.Add(-federationclient.DefaultRequestObjectLifespan - time.Second))

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, requests, e.f.Requests(""))

		e.f.SetNow(first.ExpiresAt.Add(-federationclient.DefaultRequestObjectLifespan))

		third, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Greater(t, e.f.Requests(""), requests)
		assert.True(t, third.ExpiresAt.After(first.ExpiresAt))

		assert.Equal(t, third, e.kept(testAnchorID))
	})

	t.Run("ShouldResolveExpiredProvider", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		// 1.0 Section 12.3: the Trust Chain is not used past its expiration.
		e.f.SetNow(first.ExpiresAt)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.True(t, second.ExpiresAt.After(first.ExpiresAt))
	})

	t.Run("ShouldResolveAgainInAnotherClient", func(t *testing.T) {
		e := newTestEnvironment(t)

		e.storage.getRegistration = func(_ context.Context, _ string) (*federationclient.Registration, error) { panic("test") }

		first, err := e.client(t).Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		requests := e.f.Requests(testProviderHost)

		second, err := e.client(t).Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, 2*requests, e.f.Requests(testProviderHost))
		assert.Zero(t, e.storage.registrations.Load())
	})

	t.Run("ShouldFailInAnotherClientWhileSuperiorDoesNotAnswer", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(first.ExpiresAt.Add(-time.Minute))
		e.f.Fail("im.example", http.StatusServiceUnavailable)

		// The last valid Trust Chain is used by the Client which resolved it, and by no other.
		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)

		provider, err := e.client(t).Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Nil(t, provider)
	})

	t.Run("ShouldKeepNoMoreThanTheLimit", func(t *testing.T) {
		e := newTestEnvironment(t)

		id := func(i int) string { return fmt.Sprintf("https://o%d.example", i) }

		for i := range federationclient.MaxKeptProviders + 1 {
			e.f.AddEntity(id(i), testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": id(i)}})
		}

		client := e.client(t)

		for i := range federationclient.MaxKeptProviders {
			_, err := client.Provider(t.Context(), id(i))
			require.NoError(t, err)
		}

		// The one which was used least recently is removed, and is resolved again when it is used.
		_, err := client.Provider(t.Context(), id(0))
		require.NoError(t, err)

		_, err = client.Provider(t.Context(), id(federationclient.MaxKeptProviders))
		require.NoError(t, err)

		assert.Equal(t, federationclient.MaxKeptProviders, client.KeptProviders())
		assert.Equal(t, 1, e.f.Requests("o0.example"))
		assert.Equal(t, 1, e.f.Requests("o1.example"))

		_, err = client.Provider(t.Context(), id(1))

		require.NoError(t, err)
		assert.Equal(t, 2, e.f.Requests("o1.example"))
		assert.Equal(t, federationclient.MaxKeptProviders, client.KeptProviders())
	})

	t.Run("ShouldRefuseProviderWhichLeftTheFederation", func(t *testing.T) {
		e := newTestEnvironment(t)

		// The Entity Configuration expires first, while the StatementCache still has the Subordinate Statement.
		e.cache = federation.NewMemoryStatementCache()
		e.f.Entity(testProviderID).SetLifetime(time.Minute)

		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.Entity(testIntermediateID).RemoveSubordinate(testProviderID)
		e.f.SetNow(first.ExpiresAt)

		provider, err := client.Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.Nil(t, provider)
		assert.Equal(t, first, e.kept(testAnchorID))
	})

	t.Run("ShouldReadStatementCacheForOtherProvider", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.cache = federation.NewMemoryStatementCache()

		e.f.AddEntity("https://oq.example", testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": "https://oq.example"}})

		client := e.client(t)

		_, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		requests := e.f.Requests("ta.example")

		_, err = client.Provider(t.Context(), "https://oq.example")

		require.NoError(t, err)
		assert.Equal(t, requests, e.f.Requests("ta.example"))
	})

	t.Run("ShouldNotReturnExpiredProviderWithinClockSkew", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.skew = time.Minute

		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		requests := e.f.Requests("")

		e.f.SetNow(first.ExpiresAt)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Greater(t, e.f.Requests(""), requests)
		assert.True(t, second.ExpiresAt.After(e.f.Now()))
	})

	t.Run("ShouldRefuseProviderWhichIsExpiredWhenItIsResolved", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.skew = time.Minute

		e.f.Entity(testProviderID).SetLifetime(-time.Second)

		provider, err := e.client(t).Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.Nil(t, provider)
		assert.Zero(t, e.made.KeptProviders())
	})

	t.Run("ShouldRefuseProviderWhichExpiresBeforeItIsReturned", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		// 1.0 Section 12.3: the time moves between the end of the resolution and the return.
		client.ExpireWhenKept(testKey(testAnchorID))

		provider, err := client.Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrInvalidTrustChain)
		assert.Nil(t, provider)
		assert.NotNil(t, e.kept(testAnchorID))
	})

	t.Run("ShouldNotShareMemoryWithCaller", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		expected := *first
		expected.TrustChain = append([]string(nil), first.TrustChain...)
		expected.Metadata = testMetadata("op")

		requests := e.f.Requests("")

		for range 2 {
			testChangeProvider(first)

			first, err = client.Provider(t.Context(), testProviderID)

			require.NoError(t, err)
			assert.Equal(t, &expected, first)
			assert.Equal(t, requests, e.f.Requests(""))
		}
	})
}

func TestProviderConcurrent(t *testing.T) {
	t.Run("ShouldResolveOnceForEveryCaller", func(t *testing.T) {
		e := newTestEnvironment(t)
		gate := e.gate()
		client := e.client(t)

		const callers = 16

		var joined atomic.Int64

		client.OnJoin(func() { joined.Add(1) })

		var (
			wg        sync.WaitGroup
			mu        sync.Mutex
			providers []*federationclient.Provider
		)

		for range callers {
			wg.Go(func() {
				provider, err := client.Provider(t.Context(), testProviderID)
				if assert.NoError(t, err) {
					mu.Lock()
					defer mu.Unlock()

					providers = append(providers, provider)
				}
			})
		}

		testNext(t, gate.entered)

		require.Eventually(t, func() bool { return joined.Load() == callers-1 }, 10*time.Second, time.Millisecond)

		close(gate.open)
		wg.Wait()

		assert.Equal(t, 1, e.f.Requests(testProviderHost))
		assert.Equal(t, 1, client.KeptProviders())
		assert.EqualValues(t, callers-1, joined.Load())
		require.Len(t, providers, callers)

		for i, provider := range providers {
			for _, other := range providers[:i] {
				assert.NotSame(t, other, provider)
			}
		}

		testChangeProvider(providers[0])

		for _, provider := range providers[1:] {
			assert.Equal(t, testMetadata("op"), provider.Metadata)
			assert.Equal(t, e.f.Entity(testProviderID).Chain(testAnchorID), provider.TrustChain)
		}
	})

	t.Run("ShouldNotEndResolutionWithTheContextOfACaller", func(t *testing.T) {
		e := newTestEnvironment(t)
		gate := e.gate()
		client := e.client(t)

		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan error, 1)

		go func() {
			_, err := client.Provider(ctx, testProviderID)
			first <- err
		}()

		testNext(t, gate.entered)

		go func() {
			_, err := client.Provider(t.Context(), testProviderID)
			second <- err
		}()

		cancel()

		require.ErrorIs(t, <-first, context.Canceled)

		close(gate.open)

		require.NoError(t, <-second)
		assert.Equal(t, 1, e.f.Requests(testProviderHost))
	})

	t.Run("ShouldNotStartResolutionForContextWhichEnded", func(t *testing.T) {
		e := newTestEnvironment(t)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := e.client(t).Provider(ctx, testProviderID)

		require.ErrorIs(t, err, context.Canceled)

		client := e.client(t)

		kept, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		require.Equal(t, kept, e.kept(e.anchorIDs()...))

		provider, err := client.Provider(ctx, testProviderID)

		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, provider)
		assert.Equal(t, 1, e.f.Requests(testProviderHost))
	})

	t.Run("ShouldBoundResolutionsOfUnknownProviders", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.concurrent = 1

		gate := e.gate()
		gate.only = testEvilID

		client := e.client(t)

		known, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(known.ExpiresAt)

		e.f.AddEntity("https://oq.example", testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": "https://oq.example"}})

		done := make(chan error, 1)

		go func() {
			_, err := client.Provider(t.Context(), testEvilID)
			done <- err
		}()

		testNext(t, gate.entered)

		provider, err := client.Provider(t.Context(), "https://oq.example")

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Nil(t, provider)
		assert.Zero(t, e.f.Requests("oq.example"))

		// A provider which was resolved before has no part in the limit, expired or not.
		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		close(gate.open)

		require.ErrorIs(t, <-done, federation.ErrNotFound)

		_, err = client.Provider(t.Context(), "https://oq.example")
		require.NoError(t, err)
	})
}

func TestProviderConcurrentPerDomain(t *testing.T) {
	e := newTestEnvironment(t)
	e.concurrent, e.domain = 3, 2

	gate := e.gate()
	gate.only = ""

	client := e.client(t)
	done := make(chan error, 3)

	start := func(id string) {
		go func() {
			_, err := client.Provider(t.Context(), id)
			done <- err
		}()

		testNext(t, gate.entered)
	}

	start("https://a.evil.example/1")
	start("https://b.evil.example/2")

	_, err := client.Provider(t.Context(), testEvilID)

	require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
	require.ErrorContains(t, err, "domain")

	start("https://unknown.example")

	_, err = client.Provider(t.Context(), testProviderID)

	require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
	assert.NotContains(t, err.Error(), "domain")

	close(gate.open)

	for range 3 {
		require.ErrorIs(t, <-done, federation.ErrNotFound)
	}

	_, err = client.Provider(t.Context(), testEvilID)

	require.ErrorIs(t, err, federation.ErrNotFound)

	_, err = client.Provider(t.Context(), testProviderID)

	require.NoError(t, err)
}

func TestProviderConcurrentPerDomainDefault(t *testing.T) {
	e := newTestEnvironment(t)

	gate := e.gate()
	gate.only = ""

	client := e.client(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	for i := range federationclient.DefaultMaxConcurrentResolutionsPerDomain {
		go func() { _, _ = client.Provider(ctx, fmt.Sprintf("https://evil.example/%d", i)) }()

		testNext(t, gate.entered)
	}

	_, err := client.Provider(t.Context(), testEvilID)

	require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
	require.ErrorContains(t, err, "domain")

	close(gate.open)
}

func TestProviderFailure(t *testing.T) {
	t.Run("ShouldRememberFailureOfProviderWhichDoesNotAnswer", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		e.f.Fail(testProviderHost, http.StatusServiceUnavailable)

		_, err := client.Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		require.Equal(t, 1, e.f.Requests(testProviderHost))

		e.f.Fail(testProviderHost, 0)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

		provider, err := client.Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
		assert.Nil(t, provider)
		assert.Equal(t, 1, e.f.Requests(testProviderHost))

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)
	})

	t.Run("ShouldForgetFailureWhenTheClockIsSetBack", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		e.f.Fail(testProviderHost, http.StatusServiceUnavailable)

		_, err := client.Provider(t.Context(), testProviderID)
		require.Error(t, err)

		e.f.Fail(testProviderHost, 0)
		e.f.SetNow(e.f.Now().Add(-time.Second))

		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)
	})

	t.Run("ShouldKeepTheLastFailures", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		for i := range 1025 {
			_, err := client.Provider(t.Context(), fmt.Sprintf("https://unknown.example/%d", i))
			require.ErrorIs(t, err, federation.ErrNotFound)
		}

		require.Equal(t, 1025, e.f.Requests("unknown.example"))

		_, err := client.Provider(t.Context(), "https://unknown.example/1")

		require.Error(t, err)
		assert.Equal(t, 1025, e.f.Requests("unknown.example"))

		_, err = client.Provider(t.Context(), "https://unknown.example/0")

		require.Error(t, err)
		assert.Equal(t, 1026, e.f.Requests("unknown.example"))
	})

	t.Run("ShouldReturnErrorWhenFetcherPanics", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.concurrent = 1
		e.panics = &atomic.Bool{}
		e.panics.Store(true)

		client := e.client(t)

		provider, err := client.Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrServerError)
		assert.Nil(t, provider)

		e.panics.Store(false)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)
	})
}

func TestProviderRenewal(t *testing.T) {
	prepare := func(t *testing.T, e *testEnvironment) (client *federationclient.Client, first *federationclient.Provider, reported chan error) {
		t.Helper()

		reported = make(chan error, 8)

		e.onError = func(_ context.Context, err error) { reported <- err }

		client = e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(first.ExpiresAt.Add(-time.Minute))

		return client, first, reported
	}

	failures := []struct {
		name    string
		fail    func(e *testEnvironment)
		refusal error
	}{
		{"ShouldReturnKeptProviderWhileProviderDoesNotAnswer", func(e *testEnvironment) { e.f.Fail(testProviderHost, http.StatusServiceUnavailable) }, federation.ErrTemporarilyUnavailable},
		{"ShouldReturnKeptProviderWhichLeftTheFederation", func(e *testEnvironment) { e.f.Entity(testIntermediateID).RemoveSubordinate(testProviderID) }, federation.ErrInvalidTrustChain},
		{"ShouldReturnKeptProviderWhileFetcherPanics", func(e *testEnvironment) { e.panics.Store(true) }, federation.ErrServerError},
	}

	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnvironment(t)
			e.panics = &atomic.Bool{}

			client, first, reported := prepare(t, e)

			tc.fail(e)

			for range 2 {
				for range 3 {
					provider, err := client.Provider(t.Context(), testProviderID)

					require.NoError(t, err)
					assert.Equal(t, first, provider)
				}

				// One attempt is made and told of for every 30 seconds.
				require.ErrorIs(t, testReceived(t, reported), tc.refusal)
				assert.Empty(t, reported)

				e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

				_, err := client.Provider(t.Context(), testProviderID)

				require.NoError(t, err)
				assert.Empty(t, reported)

				e.f.SetNow(e.f.Now().Add(time.Second))
			}

			_, err := client.Provider(t.Context(), testProviderID)
			require.ErrorIs(t, err, tc.refusal)
		})
	}

	t.Run("ShouldNotWaitForProviderWhichHangs", func(t *testing.T) {
		e := newTestEnvironment(t)

		client, first, reported := prepare(t, e)

		configuration := e.f.Entity(testProviderID).Configuration()
		entered, open := make(chan struct{}, 8), make(chan struct{})

		e.f.Handle(testProviderHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}

			<-open

			testHandler(configuration).ServeHTTP(rw, r)
		}))

		release := sync.OnceFunc(func() { close(open) })
		defer release()

		started := time.Now()

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.GreaterOrEqual(t, time.Since(started), 1500*time.Millisecond)

		// The time which is waited is that from the start of the resolution, which goes on.
		started = time.Now()

		third, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, third)
		assert.Less(t, time.Since(started), time.Second)
		assert.Len(t, entered, 1)

		release()

		require.Eventually(t, func() bool { return e.kept(testAnchorID).ExpiresAt.After(first.ExpiresAt) }, 5*time.Second, 5*time.Millisecond)

		fourth, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.True(t, fourth.ExpiresAt.After(first.ExpiresAt))
		assert.Len(t, entered, 1)
		assert.Empty(t, reported)
	})

	t.Run("ShouldWaitWhenKeptProviderExpiresMeanwhile", func(t *testing.T) {
		e := newTestEnvironment(t)

		client, first, _ := prepare(t, e)

		e.f.SetNow(first.ExpiresAt.Add(-time.Second))

		configuration := e.f.Entity(testProviderID).Configuration()

		e.f.Handle(testProviderHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			time.Sleep(2500 * time.Millisecond)

			testHandler(configuration).ServeHTTP(rw, r)
		}))

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.True(t, second.ExpiresAt.After(first.ExpiresAt))
	})

	t.Run("ShouldNotReplaceKeptProviderByOneWithoutHintedTrustAnchor", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t, testOtherAnchorID)

		client, first, reported := prepare(t, e)
		require.Equal(t, testOtherAnchorID, first.TrustAnchor)

		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, first, e.kept(e.anchorIDs()...))
		require.ErrorIs(t, testReceived(t, reported), federation.ErrTemporarilyUnavailable)

		e.f.SetNow(first.ExpiresAt.Add(-time.Second))

		second, err = client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)

		// The other one is used from the time at which the kept one is expired.
		requests := e.f.Requests("")
		e.f.SetNow(first.ExpiresAt)

		third, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, requests, e.f.Requests(""))
		assert.Equal(t, testAnchorID, third.TrustAnchor)
		assert.Equal(t, first, e.kept(e.anchorIDs()...))
	})

	t.Run("ShouldReplaceKeptProviderWhoseTrustAnchorIsNoLongerHinted", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)

		reported := make(chan error, 8)

		e.onError = func(_ context.Context, err error) { reported <- err }

		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)
		require.Equal(t, testAnchorID, first.TrustAnchor)
		require.Equal(t, first, e.kept(e.anchorIDs()...))

		op := e.f.Entity(testProviderID)

		op.SetClaim("trust_anchor_hints", []string{testOtherAnchorID})
		op.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testMetadata("changed")})

		e.f.Fail("tb.example", http.StatusServiceUnavailable)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan + time.Second))

		second, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())
		require.NoError(t, err)

		failure := testReceived(t, reported)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan + time.Second))

		third, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

		require.NoError(t, err)
		require.ErrorIs(t, failure, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, testAnchorID, second.TrustAnchor)
		assert.Equal(t, "https://op.example/changed", second.Metadata["token_endpoint"])
		assert.Equal(t, "https://op.example/changed", third.Metadata["token_endpoint"])
		assert.Nil(t, e.kept(e.anchorIDs()...))
	})

	// The Trust Chain never has the RequestObjectLifespan of 5 minutes left.
	t.Run("ShouldRestForHalfOfWhatIsLeftOfShortTrustChain", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.f.Entity(testAnchorID).SetLifetime(4 * time.Minute)

		client := e.client(t)

		for i := range 3 {
			for _, after := range []time.Duration{0, testMemoryLifespan, 2*time.Minute - testMemoryLifespan - time.Second} {
				e.f.SetNow(e.f.Now().Add(after))

				_, err := client.Provider(t.Context(), testProviderID)
				require.NoError(t, err)

				assert.Equal(t, i+1, e.f.Requests(testProviderHost))
			}

			e.f.SetNow(e.f.Now().Add(time.Second))
		}
	})

	t.Run("ShouldRestForHalfOfWhatIsLeftWhenExpirationDoesNotMove", func(t *testing.T) {
		e := newTestEnvironment(t)

		fixed := e.f.Now().Add(8 * time.Minute)

		e.f.Entity(testProviderID).SetClaim("exp", fixed.Unix())

		client := e.client(t)

		call := func(at time.Duration, requests int) {
			t.Helper()

			e.f.SetNow(fixed.Add(-at))

			for range 3 {
				provider, err := client.Provider(t.Context(), testProviderID)

				require.NoError(t, err)
				assert.Equal(t, fixed.Unix(), provider.ExpiresAt.Unix())
			}

			assert.Equal(t, requests, e.f.Requests(testProviderHost))
		}

		call(8*time.Minute, 1)
		call(5*time.Minute+time.Second, 1)

		// The rest is half of what is left, and at least 30 seconds.
		call(5*time.Minute, 2)
		call(4*time.Minute+30*time.Second, 2)
		call(2*time.Minute+31*time.Second, 2)
		call(2*time.Minute+30*time.Second, 3)
		call(time.Minute+16*time.Second, 3)
		call(time.Minute+15*time.Second, 4)
		call(38*time.Second, 4)
		call(37*time.Second, 5)
		call(8*time.Second, 5)
		call(7*time.Second, 6)
	})

	// Anyone can cause a call with WithRefresh.
	for name, fail := range map[string]func(e *testEnvironment){
		"ShouldKeepLongerRestAfterRefreshWhichFailed":         func(e *testEnvironment) { e.f.Fail(testProviderHost, http.StatusServiceUnavailable) },
		"ShouldKeepLongerRestAfterRefreshOfProviderWhichLeft": func(e *testEnvironment) { e.f.Entity(testIntermediateID).RemoveSubordinate(testProviderID) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnvironment(t)
			e.f.Entity(testAnchorID).SetLifetime(4 * time.Minute)

			reported := make(chan error, 8)

			e.onError = func(_ context.Context, err error) { reported <- err }

			client := e.client(t)

			first, err := client.Provider(t.Context(), testProviderID)
			require.NoError(t, err)

			fail(e)

			e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

			_, err = client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())
			require.NoError(t, err)
			require.Error(t, testReceived(t, reported))

			requests := e.f.Requests("")

			for range 2 {
				e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

				provider, err := client.Provider(t.Context(), testProviderID)

				require.NoError(t, err)
				assert.Equal(t, first, provider)
			}

			assert.Equal(t, requests, e.f.Requests(""))
			assert.Never(t, func() bool { return len(reported) != 0 }, 50*time.Millisecond, 5*time.Millisecond)

			// Half of the 4 minutes is over.
			e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

			_, err = client.Provider(t.Context(), testProviderID)

			require.NoError(t, err)
			assert.Greater(t, e.f.Requests(""), requests)
			require.Error(t, testReceived(t, reported))
		})
	}

	// The leeway for a time in the future is 10 seconds, so that the kept Trust Chain is still valid.
	t.Run("ShouldNotRestForLongerAfterClockWasSetBack", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.f.Entity(testAnchorID).SetLifetime(4 * time.Minute)

		client := e.client(t)

		_, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(-5 * time.Second))

		_, err = client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, 2, e.f.Requests(testProviderHost))
	})

	t.Run("ShouldRefreshProviderWhichRestsForLonger", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.f.Entity(testAnchorID).SetLifetime(4 * time.Minute)

		client := e.client(t)

		_, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

		_, err = client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())
		require.NoError(t, err)
		assert.Equal(t, 1, e.f.Requests(testProviderHost))

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())
		require.NoError(t, err)
		assert.Equal(t, 2, e.f.Requests(testProviderHost))
	})
}

func TestProviderRefresh(t *testing.T) {
	change := func(e *testEnvironment, name string) {
		e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testMetadata(name)})
	}

	t.Run("ShouldResolveAtMostOnceIn30Seconds", func(t *testing.T) {
		e := newTestEnvironment(t)
		client := e.client(t)

		_, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		change(e, "changed")

		// What was resolved less than 30 seconds ago is returned.
		for _, after := range []time.Duration{0, testMemoryLifespan - time.Second} {
			e.f.SetNow(e.f.Now().Add(after))

			provider, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

			require.NoError(t, err)
			assert.Equal(t, testMetadata("op"), provider.Metadata)
		}

		e.f.SetNow(e.f.Now().Add(time.Second))

		for range 3 {
			provider, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

			require.NoError(t, err)
			assert.Equal(t, testMetadata("changed"), provider.Metadata)
		}

		assert.Equal(t, 2, e.f.Requests(testProviderHost))

		provider, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, testMetadata("changed"), provider.Metadata)
	})

	t.Run("ShouldReturnFormerProviderWhenItFails", func(t *testing.T) {
		e := newTestEnvironment(t)

		reported := make(chan error, 8)

		e.onError = func(_ context.Context, err error) { reported <- err }

		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))
		e.f.Fail(testProviderHost, http.StatusServiceUnavailable)

		second, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

		require.NoError(t, err)
		assert.Equal(t, first.TrustChain, second.TrustChain)
		require.ErrorIs(t, testReceived(t, reported), federation.ErrTemporarilyUnavailable)

		e.f.Fail(testProviderHost, 0)
		e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

		third, err := client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

		require.NoError(t, err)
		assert.NotEqual(t, first.TrustChain, third.TrustChain)
	})

	t.Run("ShouldNotReadStatementCache", func(t *testing.T) {
		e := newTestEnvironment(t)
		e.cache = federation.NewMemoryStatementCache()

		_, err := e.client(t).Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		change(e, "changed")

		provider, err := e.client(t).Provider(t.Context(), testProviderID, federationclient.WithRefresh())

		require.NoError(t, err)
		assert.Equal(t, testMetadata("changed"), provider.Metadata)
	})
}

func TestProviderTrustAnchors(t *testing.T) {
	remove := func(ids ...string) func(f *federationtest.Federation) {
		return func(f *federationtest.Federation) {
			for _, id := range ids {
				f.Entity(id).SetConstraintsFor(testProviderID, &federation.Constraints{AllowedEntityTypes: &[]string{}})
			}
		}
	}

	// The Trust Chains to the Trust Anchors ta, tb and tc have none, one and two Intermediate Entities.
	testCases := []struct {
		name     string
		hints    []string
		anchors  []string
		change   func(f *federationtest.Federation)
		expected string
		err      error
	}{
		{"ShouldReturnShortestTrustChain", nil, nil, nil, testAnchorID, nil},
		{"ShouldResolveToRequestedTrustAnchor", nil, []string{testOtherAnchorID}, nil, testOtherAnchorID, nil},
		{"ShouldResolveToShortestOfRequestedTrustAnchors", nil, []string{testThirdAnchorID, testOtherAnchorID, testThirdAnchorID}, nil, testOtherAnchorID, nil},
		{"ShouldNotUseOtherThanRequestedTrustAnchor", nil, []string{testOtherAnchorID}, remove(testIntermediateID), "", federation.ErrInvalidMetadata},
		{"ShouldNotUseHintWhichIsNotRequested", []string{testOtherAnchorID}, []string{testAnchorID}, nil, testAnchorID, nil},
		// 1.0 Section 12: the RP should choose a Trust Anchor in common with the OP, when possible.
		{"ShouldPreferTrustAnchorOfHints", []string{testEvilID, testOtherAnchorID}, nil, nil, testOtherAnchorID, nil},
		{"ShouldPreferHintsOfRequestedTrustAnchors", []string{testThirdAnchorID}, []string{testOtherAnchorID, testThirdAnchorID}, nil, testThirdAnchorID, nil},
		{"ShouldReturnShortestTrustChainOfHints", []string{testOtherAnchorID, testAnchorID}, nil, nil, testAnchorID, nil},
		{"ShouldReturnTrustChainWhenHintsNameNoTrustAnchor", []string{testEvilID}, nil, nil, testAnchorID, nil},
		{"ShouldReturnTrustChainWhenTrustAnchorOfHintsIsNotReached", []string{testOtherAnchorID}, nil, func(f *federationtest.Federation) {
			f.Entity(testIntermediateID).RemoveSubordinate(testProviderID)
		}, testAnchorID, nil},
		{"ShouldReturnTrustChainWhenTrustAnchorOfHintsDoesNotAllowProvider", []string{testOtherAnchorID}, nil, remove(testIntermediateID), testAnchorID, nil},
		{"ShouldTryOtherTrustAnchorWhenFirstDoesNotAllowProvider", nil, nil, remove(testAnchorID), testOtherAnchorID, nil},
		{"ShouldTryEveryTrustAnchor", nil, nil, remove(testAnchorID, testIntermediateID), testThirdAnchorID, nil},
		{"ShouldTryEveryTrustAnchorOfHintsBeforeOthers", []string{testOtherAnchorID, testThirdAnchorID}, nil, remove(testIntermediateID), testThirdAnchorID, nil},
		{"ShouldTryOtherThanHintsWhenNoneAllowsProvider", []string{testAnchorID, testOtherAnchorID}, nil, remove(testAnchorID, testIntermediateID), testThirdAnchorID, nil},
		{"ShouldReturnFailureWhenNoTrustAnchorAllowsProvider", nil, nil, remove(testAnchorID, testIntermediateID, "https://in.example"), "", federation.ErrInvalidMetadata},
		{"ShouldReturnFailureWhenNoHintAllowsProviderAndThereIsNoOther", []string{testAnchorID, testOtherAnchorID, testThirdAnchorID}, nil, remove(testAnchorID, testIntermediateID, "https://in.example"), "", federation.ErrInvalidMetadata},
		{"ShouldRefuseWhenHintedTrustAnchorDoesNotAnswerAndFirstDoesNotAllowProvider", []string{testOtherAnchorID}, nil, func(f *federationtest.Federation) {
			remove(testAnchorID)(f)
			f.Fail("tb.example", http.StatusServiceUnavailable)
		}, "", federation.ErrTemporarilyUnavailable},
		{"ShouldRefuseWhenOtherTrustAnchorDoesNotAnswer", nil, []string{testAnchorID, testOtherAnchorID}, func(f *federationtest.Federation) {
			remove(testAnchorID)(f)
			f.Fail("tb.example", http.StatusServiceUnavailable)
		}, "", federation.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t, tc.hints...)

			if tc.change != nil {
				tc.change(e.f)
			}

			provider, err := e.client(t).Provider(t.Context(), testProviderID, testWithTrustAnchors(tc.anchors)...)

			assert.Equal(t, 1, e.f.Requests(testProviderHost))

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, provider)
				assert.Zero(t, e.made.KeptProviders())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, provider.TrustAnchor)
		})
	}

	t.Run("ShouldTryOtherTrustAnchorWhenFirstTrustChainIsExpired", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)
		e.skew = time.Minute

		e.f.Entity(testAnchorID).SetLifetime(-time.Second)

		provider, err := e.client(t).Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, testOtherAnchorID, provider.TrustAnchor)
	})

	for name, tc := range map[string]struct{ anchor, superior string }{
		"ShouldRefuseWhenFirstTrustChainOfHintsIsExpiredAndOtherIsNotAllowed": {testOtherAnchorID, "https://in.example"},
		"ShouldRefuseWhenLastTrustChainOfHintsIsExpiredAndOtherIsNotAllowed":  {testThirdAnchorID, testIntermediateID},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t, testOtherAnchorID, testThirdAnchorID)
			e.skew = time.Minute

			remove(testAnchorID, tc.superior)(e.f)
			e.f.Entity(tc.anchor).SetLifetime(-time.Second)

			provider, err := e.client(t).Provider(t.Context(), testProviderID)

			require.ErrorContains(t, err, "expired")
			assert.Nil(t, provider)
		})
	}

	t.Run("ShouldResolveAtMostFourTimes", func(t *testing.T) {
		f := federationtest.New(t)
		e := &testEnvironment{f: f, storage: &testStorage{Storage: federationclient.NewMemoryStorage()}}

		ids := make([]string, 6)

		for i := range ids {
			ids[i] = fmt.Sprintf("https://t%d.example", i)
			e.anchors = append(e.anchors, f.AddEntity(ids[i]).TrustAnchor())
		}

		f.AddEntity(testProviderID, ids...).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testMetadata("op")})

		remove(ids...)(f)

		_, err := e.client(t).Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrInvalidMetadata)

		// Each resolution after the first fetches the statements of the Trust Anchors which are left, as nothing is cached.
		assert.Equal(t, 2*(6+5+4+3)+1, f.Requests(""))
	})

	t.Run("ShouldResolveEntityWhichIsNotProviderOnce", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)

		e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "x"}})

		_, err := e.client(t).Provider(t.Context(), testProviderID)

		require.ErrorIs(t, err, federation.ErrInvalidMetadata)
		assert.Zero(t, e.f.Requests("tb.example"))
	})

	t.Run("ShouldHoldOnePlaceForEveryTrustAnchor", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)
		e.concurrent, e.domain = 1, 1

		remove(testAnchorID, testIntermediateID)(e.f)

		provider, err := e.client(t).Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, testThirdAnchorID, provider.TrustAnchor)
	})

	for name, ids := range map[string][]string{
		"ShouldRefuseNoTrustAnchor":                 {},
		"ShouldRefuseUnknownTrustAnchor":            {testEvilID},
		"ShouldRefuseUnknownTrustAnchorBesideOther": {testAnchorID, testEvilID},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t)

			provider, err := e.client(t).Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(ids...))

			require.ErrorIs(t, err, federation.ErrInvalidTrustAnchor)
			assert.Nil(t, provider)
			assert.Zero(t, e.f.Requests(""))
		})
	}
}

func TestProviderWithoutHintedTrustAnchor(t *testing.T) {
	// The hints are the Trust Anchors which the OP trusts. It is a member of ta alone, and one superior never answers.
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		t.Run(fmt.Sprintf("ShouldReturnFirstTrustChainWhileSuperiorAnswers%d", status), func(t *testing.T) {
			e := newTestEnvironment(t, testEvilID)
			e.anchors = append(e.anchors, e.f.AddEntity(testOtherAnchorID).TrustAnchor())

			e.f.Entity(testProviderID).SetClaim("trust_anchor_hints", []string{testOtherAnchorID})
			e.f.Fail("evil.example", status)

			client := e.client(t)

			for i := range 3 {
				requests := e.f.Requests(testProviderHost)

				for range 2 {
					provider, err := client.Provider(t.Context(), testProviderID)

					require.NoError(t, err)
					assert.Equal(t, testAnchorID, provider.TrustAnchor)
					assert.Equal(t, e.f.Now().Add(federationtest.DefaultLifetime).Unix(), provider.ExpiresAt.Unix())

					testChangeProvider(provider)
				}

				assert.Equal(t, requests+1, e.f.Requests(testProviderHost), i)
				assert.Zero(t, e.made.KeptProviders())

				e.f.SetNow(e.f.Now().Add(testMemoryLifespan - time.Second))

				_, err := client.Provider(t.Context(), testProviderID)

				require.NoError(t, err)
				assert.Equal(t, requests+1, e.f.Requests(testProviderHost), i)

				e.f.SetNow(e.f.Now().Add(time.Second))
			}
		})
	}

	testCases := []struct {
		name    string
		fail    func(e *testEnvironment)
		recover func(e *testEnvironment)
	}{
		{"ShouldResolveToHintedTrustAnchorWhichAnswersAgain",
			func(e *testEnvironment) { e.f.Fail("tb.example", http.StatusServiceUnavailable) },
			func(e *testEnvironment) { e.f.Fail("tb.example", 0) },
		},
		{"ShouldResolveToHintedTrustAnchorWhichIsNoLongerExpired",
			func(e *testEnvironment) { e.f.Entity(testOtherAnchorID).SetLifetime(-time.Second) },
			func(e *testEnvironment) { e.f.Entity(testOtherAnchorID).SetLifetime(time.Hour) },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t, testOtherAnchorID)
			e.skew = time.Minute

			client := e.client(t)

			tc.fail(e)

			provider, err := client.Provider(t.Context(), testProviderID)

			require.NoError(t, err)
			assert.Equal(t, testAnchorID, provider.TrustAnchor)

			tc.recover(e)

			provider, err = client.Provider(t.Context(), testProviderID)

			require.NoError(t, err)
			assert.Equal(t, testAnchorID, provider.TrustAnchor)
			assert.Zero(t, e.made.KeptProviders())

			e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

			provider, err = client.Provider(t.Context(), testProviderID)

			require.NoError(t, err)
			assert.Equal(t, testOtherAnchorID, provider.TrustAnchor)
			assert.Equal(t, provider, e.kept(e.anchorIDs()...))
		})
	}

	t.Run("ShouldNotReturnFirstTrustChainWhichExpired", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t, testOtherAnchorID)
		client := e.client(t)

		e.f.Entity(testAnchorID).SetLifetime(10 * time.Second)
		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		e.f.SetNow(first.ExpiresAt)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.True(t, second.ExpiresAt.After(first.ExpiresAt))
	})

	t.Run("ShouldKeepFirstTrustChainAsKnownProvider", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t, testOtherAnchorID)
		e.concurrent = 1

		e.gate().only = testEvilID

		client := e.client(t)

		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		for i := range 1100 {
			_, err = client.Provider(t.Context(), fmt.Sprintf("https://unknown%d.example", i))
			require.ErrorIs(t, err, federation.ErrNotFound)
		}

		ended := make(chan struct{})

		go func() {
			defer close(ended)

			_, _ = client.Provider(context.WithoutCancel(t.Context()), testEvilID)
		}()

		testNext(t, e.gated.entered)

		e.f.SetNow(e.f.Now().Add(testMemoryLifespan + time.Second))
		e.f.Fail(testProviderHost, http.StatusServiceUnavailable)

		requests := e.f.Requests(testProviderHost)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, requests+1, e.f.Requests(testProviderHost))

		close(e.gated.open)
		<-ended
	})

	t.Run("ShouldKeepExpiredFirstTrustChainAsKnownProvider", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t, testOtherAnchorID)
		e.concurrent = 1

		e.gate().only = testEvilID

		client := e.client(t)

		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		ended := make(chan struct{})

		go func() {
			defer close(ended)

			_, _ = client.Provider(context.WithoutCancel(t.Context()), testEvilID)
		}()

		testNext(t, e.gated.entered)

		e.f.SetNow(first.ExpiresAt)

		second, err := client.Provider(t.Context(), testProviderID)

		require.NoError(t, err)
		assert.True(t, second.ExpiresAt.After(first.ExpiresAt))

		close(e.gated.open)
		<-ended
	})
}

func TestProviderOnError(t *testing.T) {
	type event struct {
		ctx context.Context
		err error
	}

	const value = testContextKey("value")

	prepare := func(t *testing.T, e *testEnvironment) (client *federationclient.Client, events chan event) {
		t.Helper()

		events = make(chan event, 64)
		e.onError = func(ctx context.Context, err error) { events <- event{ctx, err} }

		return e.client(t), events
	}

	t.Run("ShouldTellOfHintedTrustAnchorWhichDoesNotAnswerOnce", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t, testOtherAnchorID)
		client, events := prepare(t, e)

		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), value, "x"))

		for range 3 {
			_, err := client.Provider(ctx, testProviderID)
			require.NoError(t, err)
		}

		cancel()

		told := testNext(t, events)

		require.ErrorIs(t, told.err, federation.ErrTemporarilyUnavailable)
		require.ErrorContains(t, told.err, testProviderID)
		require.ErrorContains(t, told.err, testAnchorID)
		assert.Equal(t, "x", told.ctx.Value(value))

		_, ok := told.ctx.Deadline()
		assert.True(t, ok)
		assert.Empty(t, events)
	})

	t.Run("ShouldNotTellOfErrorWhichIsReturned", func(t *testing.T) {
		e := newTestEnvironment(t)
		client, events := prepare(t, e)

		_, err := client.Provider(t.Context(), testEvilID)
		require.Error(t, err)

		_, err = client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		assert.Never(t, func() bool { return len(events) != 0 }, 50*time.Millisecond, 5*time.Millisecond)
	})

	for name, hook := range map[string]func(ctx context.Context, client *federationclient.Client){
		"ShouldNotWaitForHook": func(ctx context.Context, _ *federationclient.Client) { <-ctx.Done() },
		"ShouldRecoverPanic":   func(_ context.Context, _ *federationclient.Client) { panic("test") },
		"ShouldHoldNoLock":     func(ctx context.Context, client *federationclient.Client) { _, _ = client.Provider(ctx, testEvilID) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t, testOtherAnchorID)
			e.concurrent = 1

			// The hook is told of the hinted Trust Anchor which does not answer.
			e.f.Fail("tb.example", http.StatusServiceUnavailable)

			var client *federationclient.Client

			entered, left := make(chan struct{}, 8), make(chan struct{}, 8)

			e.onError = func(ctx context.Context, _ error) {
				defer func() { left <- struct{}{} }()

				entered <- struct{}{}

				// The place of the resolution is free while the hook runs.
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()

				hook(ctx, client)
			}

			client = e.client(t)

			_, err := client.Provider(t.Context(), testProviderID)
			require.NoError(t, err)

			testNext(t, entered)

			if name != "ShouldNotWaitForHook" {
				testNext(t, left)
			}

			_, err = client.Provider(t.Context(), testProviderID)
			require.NoError(t, err)

			_, err = client.Provider(t.Context(), "https://unknown.example")
			require.ErrorIs(t, err, federation.ErrNotFound)

			if name == "ShouldNotWaitForHook" {
				assert.Empty(t, left)
			}
		})
	}
}

func TestProviderKeys(t *testing.T) {
	t.Run("ShouldKeepProviderForEachSetOfTrustAnchors", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)
		client := e.client(t)

		first, err := client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		second, err := client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(testOtherAnchorID))
		require.NoError(t, err)

		requests := e.f.Requests("")

		for range 2 {
			provider, err := client.Provider(t.Context(), testProviderID, nil, federationclient.WithTrustAnchors(testThirdAnchorID, testOtherAnchorID), federationclient.WithTrustAnchors(testAnchorID))

			require.NoError(t, err)
			assert.Equal(t, first, provider)

			provider, err = client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(testOtherAnchorID))

			require.NoError(t, err)
			assert.Equal(t, second, provider)
		}

		assert.Equal(t, requests, e.f.Requests(""))
	})

	t.Run("ShouldKeepFailureForEachSetOfTrustAnchors", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)
		client := e.client(t)

		e.f.Fail("tb.example", http.StatusServiceUnavailable)

		_, err := client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(testOtherAnchorID))
		require.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)

		_, err = client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(testAnchorID))
		require.NoError(t, err)
	})

	t.Run("ShouldNotShareResolutionOfOtherTrustAnchors", func(t *testing.T) {
		e := newTestAnchorsEnvironment(t)
		gate := e.gate()
		client := e.client(t)
		done := make(chan string, 2)

		for _, id := range []string{testAnchorID, testOtherAnchorID} {
			go func() {
				provider, err := client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(id))
				if assert.NoError(t, err) {
					done <- provider.TrustAnchor
				} else {
					done <- ""
				}
			}()
		}

		testNext(t, gate.entered)
		testNext(t, gate.entered)

		close(gate.open)

		assert.ElementsMatch(t, []string{testAnchorID, testOtherAnchorID}, []string{<-done, <-done})
	})
}

func TestCommonTrustAnchors(t *testing.T) {
	candidates := []struct {
		name     string
		hints    []string
		anchor   string
		expected []string
	}{
		{"ShouldReturnEveryTrustAnchorWithoutHints", nil, testAnchorID, []string{testAnchorID, testThirdAnchorID, testOtherAnchorID}},
		{"ShouldReturnTrustAnchorOfProviderFirst", nil, testOtherAnchorID, []string{testOtherAnchorID, testThirdAnchorID, testAnchorID}},
		{"ShouldReturnHints", []string{testEvilID, testAnchorID, testThirdAnchorID}, testAnchorID, []string{testAnchorID, testThirdAnchorID}},
		{"ShouldReturnHintsWithoutTrustAnchorOfProvider", []string{testAnchorID, testThirdAnchorID}, testOtherAnchorID, []string{testThirdAnchorID, testAnchorID}},
		{"ShouldReturnNoneWhenHintsNameNone", []string{testEvilID}, testAnchorID, nil},
	}

	for _, tc := range candidates {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestAnchorsEnvironment(t, tc.hints...)
			client := e.client(t)

			provider, err := client.Provider(t.Context(), testProviderID, federationclient.WithTrustAnchors(tc.anchor))
			require.NoError(t, err)

			requests := e.f.Requests("")

			anchors, err := client.CommonTrustAnchors(t.Context(), provider)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, anchors)
			assert.Equal(t, requests, e.f.Requests(""))
		})
	}

	testCases := []struct {
		name   string
		change func(e *testEnvironment, provider *federationclient.Provider) *federationclient.Provider
		err    error
	}{
		{"ShouldRefuseNil", func(_ *testEnvironment, _ *federationclient.Provider) *federationclient.Provider { return nil }, federation.ErrServerError},
		{"ShouldRefuseExpiredWithinClockSkew", func(e *testEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			e.f.SetNow(provider.ExpiresAt)

			provider.ExpiresAt = provider.ExpiresAt.Add(time.Hour)

			return provider
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseTrustChainOfOtherEntity", func(_ *testEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			provider.EntityID = testEvilID

			return provider
		}, federation.ErrInvalidTrustChain},
		{"ShouldRefuseTrustAnchorWhichIsNotConfigured", func(e *testEnvironment, provider *federationclient.Provider) *federationclient.Provider {
			e.f.AddEntity(testOtherAnchorID)

			provider.TrustChain = e.f.Entity(testProviderID).Chain(testOtherAnchorID)

			return provider
		}, federation.ErrInvalidTrustAnchor},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnvironment(t, testOtherAnchorID)
			e.skew = time.Minute

			client := e.client(t)

			provider, err := client.Provider(t.Context(), testProviderID)
			require.NoError(t, err)

			anchors, err := client.CommonTrustAnchors(t.Context(), tc.change(e, provider))

			require.ErrorIs(t, err, tc.err)
			assert.Nil(t, anchors)
		})
	}

	t.Run("ShouldRefuseClientWhichNewDidNotReturn", func(t *testing.T) {
		_, err := (&federationclient.Client{}).CommonTrustAnchors(t.Context(), &federationclient.Provider{})

		require.ErrorIs(t, err, federation.ErrServerError)
	})
}

func newTestAnchorsEnvironment(t *testing.T, hints ...string) (e *testEnvironment) {
	t.Helper()

	f := federationtest.New(t)

	first, second, third := f.AddEntity(testAnchorID), f.AddEntity(testOtherAnchorID), f.AddEntity(testThirdAnchorID)

	f.AddEntity(testIntermediateID, testOtherAnchorID)
	f.AddEntity("https://in.example", "https://io.example")
	f.AddEntity("https://io.example", testThirdAnchorID)

	op := f.AddEntity(testProviderID, testAnchorID, testIntermediateID, "https://in.example")

	op.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testMetadata("op")})

	if len(hints) != 0 {
		op.SetClaim("trust_anchor_hints", hints)
	}

	return &testEnvironment{f: f, storage: &testStorage{Storage: federationclient.NewMemoryStorage()}, anchors: []federation.TrustAnchor{third.TrustAnchor(), second.TrustAnchor(), first.TrustAnchor()}}
}

func testWithTrustAnchors(ids []string) (opts []federationclient.ProviderOption) {
	if ids == nil {
		return nil
	}

	return []federationclient.ProviderOption{federationclient.WithTrustAnchors(ids...)}
}

func testKey(anchors ...string) (key string) {
	slices.Sort(anchors)

	sum := sha256.Sum256([]byte(testClientID + "\x00" + testProviderID + "\x00" + strings.Join(anchors, "\x00")))

	return hex.EncodeToString(sum[:])
}

func (e *testEnvironment) anchorIDs() (ids []string) {
	for _, anchor := range e.anchors {
		ids = append(ids, anchor.EntityID)
	}

	return ids
}

type testEnvironment struct {
	f          *federationtest.Federation
	storage    *testStorage
	made       *federationclient.Client
	anchors    []federation.TrustAnchor
	cache      federation.StatementCache
	gated      *testGate
	panics     *atomic.Bool
	skew       time.Duration
	concurrent int
	domain     int
	onError    func(ctx context.Context, err error)
}

type testContextKey string

func newTestEnvironment(t *testing.T, superiors ...string) (e *testEnvironment) {
	t.Helper()

	f := federationtest.New(t)
	anchor := f.AddEntity(testAnchorID)

	f.AddEntity(testIntermediateID, testAnchorID)
	f.AddEntity(testProviderID, append([]string{testIntermediateID}, superiors...)...).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: testMetadata("op")})

	return &testEnvironment{f: f, storage: &testStorage{Storage: federationclient.NewMemoryStorage()}, anchors: []federation.TrustAnchor{anchor.TrustAnchor()}}
}

func (e *testEnvironment) gate() (gate *testGate) {
	e.gated = &testGate{entered: make(chan struct{}, 64), open: make(chan struct{}), only: testProviderID}

	return e.gated
}

func (e *testEnvironment) config() (config federationclient.Config) {
	opts := e.f.Options()
	opts.ClockSkew = e.skew

	var fetcher federation.Fetcher = &federation.HTTPFetcher{Client: e.f.HTTPClient()}

	if e.gated != nil {
		e.gated.Fetcher, fetcher = fetcher, e.gated
	}

	if e.panics != nil {
		fetcher = testPanicking{Fetcher: fetcher, panics: e.panics}
	}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: e.anchors, Options: opts, Cache: e.cache})
	if err != nil {
		panic(err)
	}

	return federationclient.Config{
		EntityID: testClientID,
		Signer:   e.f.Entity(testProviderID).Signer(),
		ProtocolKeys: func(_ context.Context, _ federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) {
			return nil, errTest
		},
		Chains:                            chains,
		HTTPClient:                        e.f.HTTPClient(),
		Storage:                           e.storage,
		MaxConcurrentResolutions:          e.concurrent,
		MaxConcurrentResolutionsPerDomain: e.domain,
		OnError:                           e.onError,
	}
}

func (e *testEnvironment) client(t *testing.T) (client *federationclient.Client) {
	t.Helper()

	client, err := federationclient.New(e.config())
	require.NoError(t, err)

	e.made = client

	return client
}

func (e *testEnvironment) kept(anchors ...string) (provider *federationclient.Provider) {
	return e.made.KeptProvider(testKey(anchors...))
}

type testStorage struct {
	federationclient.Storage

	getRegistration func(ctx context.Context, key string) (registration *federationclient.Registration, err error)
	setRegistration func(ctx context.Context, key string, registration *federationclient.Registration) (err error)
	registrations   atomic.Int64
}

func (s *testStorage) GetRegistration(ctx context.Context, key string) (registration *federationclient.Registration, err error) {
	if s.getRegistration != nil {
		return s.getRegistration(ctx, key)
	}

	return s.Storage.GetRegistration(ctx, key)
}

func (s *testStorage) SetRegistration(ctx context.Context, key string, registration *federationclient.Registration) (err error) {
	s.registrations.Add(1)

	if s.setRegistration != nil {
		return s.setRegistration(ctx, key, registration)
	}

	return s.Storage.SetRegistration(ctx, key, registration)
}

type testGate struct {
	federation.Fetcher

	only    string
	entered chan struct{}
	open    chan struct{}
}

func (g *testGate) EntityConfiguration(ctx context.Context, id string) (compact string, err error) {
	if g.only == "" || id == g.only {
		g.entered <- struct{}{}

		select {
		case <-g.open:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	return g.Fetcher.EntityConfiguration(ctx, id)
}

type testPanicking struct {
	federation.Fetcher

	panics *atomic.Bool
}

func (p testPanicking) EntityConfiguration(ctx context.Context, id string) (compact string, err error) {
	if p.panics.Load() {
		panic("the fetcher")
	}

	return p.Fetcher.EntityConfiguration(ctx, id)
}

func testHTTPClient(transport http.RoundTripper) (client *retryablehttp.Client) {
	return &retryablehttp.Client{HTTPClient: &http.Client{Transport: transport}}
}

func testMetadata(name string) (metadata map[string]any) {
	return map[string]any{"issuer": testProviderID, "token_endpoint": "https://op.example/" + name, "token_endpoint_auth_methods_supported": []any{"private_key_jwt"}}
}
