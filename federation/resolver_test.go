// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestNewChainResolver(t *testing.T) {
	f := federationtest.New(t)
	anchor := f.AddEntity(testAnchorID).TrustAnchor()
	fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}

	testCases := []struct {
		name string
		have federation.ChainResolverConfig
		ok   bool
	}{
		{"ShouldAcceptDefaults", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}}, true},
		{"ShouldAcceptMaxPathLengthOfTen", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxPathLength: 10}, true},
		{"ShouldRefuseMaxPathLengthOfEleven", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxPathLength: 11}, false},
		{"ShouldRefuseNegativeMaxPathLength", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxPathLength: -1}, false},
		{"ShouldRefuseNegativeMaxAuthorityHints", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxAuthorityHints: -1}, false},
		{"ShouldRefuseNegativeMaxFetches", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxFetches: -1}, false},
		{"ShouldAcceptMaxDuration", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxDuration: time.Second}, true},
		{"ShouldRefuseNegativeMaxDuration", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor}, MaxDuration: -time.Second}, false},
		{"ShouldRefuseNilFetcher", federation.ChainResolverConfig{TrustAnchors: []federation.TrustAnchor{anchor}}, false},
		{"ShouldAcceptHTTPFetcherWithDialContext", testFetcherConfig(anchor, &http.Transport{DialContext: (&net.Dialer{}).DialContext}), true},
		{"ShouldAcceptOtherFetcher", federation.ChainResolverConfig{Fetcher: struct{ *federation.HTTPFetcher }{}, TrustAnchors: []federation.TrustAnchor{anchor}}, true},
		{"ShouldRefuseNilHTTPFetcher", federation.ChainResolverConfig{Fetcher: (*federation.HTTPFetcher)(nil), TrustAnchors: []federation.TrustAnchor{anchor}}, false},
		{"ShouldRefuseHTTPFetcherWithoutClient", federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{}, TrustAnchors: []federation.TrustAnchor{anchor}}, false},
		{"ShouldRefuseHTTPFetcherWithRetryableHTTPNewClient", federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: resilient.New()}, TrustAnchors: []federation.TrustAnchor{anchor}}, false},
		{"ShouldRefuseHTTPFetcherWithDefaultTransport", testFetcherConfig(anchor, http.DefaultTransport), false},
		{"ShouldRefuseHTTPFetcherWithoutTransport", testFetcherConfig(anchor, nil), false},
		{"ShouldRefuseHTTPFetcherWithoutDialContext", testFetcherConfig(anchor, &http.Transport{}), false},
		{"ShouldRefuseNoTrustAnchor", federation.ChainResolverConfig{Fetcher: fetcher}, false},
		{"ShouldRefuseEmptyTrustAnchors", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{}}, false},
		{"ShouldRefuseTrustAnchorWithoutKeys", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{{EntityID: testAnchorID}}}, false},
		{"ShouldRefuseTrustAnchorWithEmptyKeys", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{{EntityID: testAnchorID, Keys: &jose.JSONWebKeySet{}}}}, false},
		{"ShouldRefuseTrustAnchorWithInvalidIdentifier", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{{EntityID: "http://ta.example", Keys: anchor.Keys}}}, false},
		{"ShouldRefuseTrustAnchorTwice", federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: []federation.TrustAnchor{anchor, anchor}}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resolver, err := federation.NewChainResolver(tc.have)

			if tc.ok {
				require.NoError(t, err)
				assert.NotNil(t, resolver)

				return
			}

			testAssertError(t, err, federation.ErrServerError)
			assert.Nil(t, resolver)
		})
	}

	t.Run("ShouldCopyTheTrustAnchorsAndTheOptions", func(t *testing.T) {
		copied := []struct {
			name   string
			mutate func(config *federation.ChainResolverConfig)
		}{
			{"ShouldCopyTheAlgorithms", func(config *federation.ChainResolverConfig) { config.Options.Algorithms[0] = jose.HS256 }},
			{"ShouldCopyTheCriticalClaims", func(config *federation.ChainResolverConfig) { config.Options.CriticalClaims[0] = "x_other" }},
			{"ShouldCopyTheTrustAnchors", func(config *federation.ChainResolverConfig) { config.TrustAnchors[0].EntityID = testIntermediateID }},
			{"ShouldCopyTheKeysOfATrustAnchor", func(config *federation.ChainResolverConfig) { config.TrustAnchors[0].Keys.Keys[0].KeyID = "other" }},
			{"ShouldCopyTheKeyOperationsOfAKey", func(config *federation.ChainResolverConfig) { config.TrustAnchors[0].Keys.Keys[0].KeyOps[0] = "sign" }},
			{"ShouldCopyTheMaterialOfAKey", func(config *federation.ChainResolverConfig) {
				config.TrustAnchors[0].Keys.Keys[0].Key.(ed25519.PublicKey)[0] ^= 0xff
			}},
		}

		for _, tc := range copied {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				s.ta.SetClaim("crit", []string{"x_critical"})
				s.ta.SetClaim("x_critical", true)

				config := federation.ChainResolverConfig{
					Fetcher:      &federation.HTTPFetcher{Client: s.f.HTTPClient()},
					TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()},
					Options:      &federation.Options{Clock: s.f, Algorithms: []jose.SignatureAlgorithm{jose.EdDSA}, CriticalClaims: []string{"x_critical"}},
				}

				key := &config.TrustAnchors[0].Keys.Keys[0]

				key.Key, key.KeyOps = slices.Clone(key.Key.(ed25519.PublicKey)), []string{"verify"}

				resolver, err := federation.NewChainResolver(config)
				require.NoError(t, err)

				tc.mutate(&config)

				chain, err := resolver.Resolve(t.Context(), testLeafID)
				require.NoError(t, err)

				assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
			})
		}
	})

	t.Run("ShouldRefuseResolverWhichWasNotMade", func(t *testing.T) {
		var resolver *federation.ChainResolver

		_, err := resolver.Resolve(t.Context(), testLeafID)
		testAssertError(t, err, federation.ErrServerError)

		_, err = (&federation.ChainResolver{}).ResolveAll(t.Context(), testLeafID)
		testAssertError(t, err, federation.ErrServerError)
	})
}

func TestChainResolverOptionsAreACopy(t *testing.T) {
	const anchor = "https://ta.example"

	f := federationtest.New(t)
	ta := f.AddEntity(anchor)
	leaf := f.AddEntity("https://leaf.example", anchor)

	resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{ta.TrustAnchor()},
		Options:      &federation.Options{Clock: f, Algorithms: []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA}, TrustMarkTypes: map[string][]string{anchor: {"a"}}},
	})
	require.NoError(t, err)

	opts := resolver.Options()

	for i := range opts.Algorithms {
		opts.Algorithms[i] = jose.PS512
	}

	opts.TrustMarkTypes[anchor][0] = "b"

	assert.Equal(t, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA}, resolver.Options().Algorithms)
	assert.Equal(t, map[string][]string{anchor: {"a"}}, resolver.Options().TrustMarkTypes)

	_, err = resolver.ValidateTrustChain(leaf.Chain(anchor))
	assert.NoError(t, err)

	assert.NotNil(t, (*federation.ChainResolver)(nil).Options())
}

func TestResolve(t *testing.T) {
	t.Run("ShouldResolveWithFiveRequestsAndThenNoneWithTheCache", func(t *testing.T) {
		s := testNewSimple(t)

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) {
			config.Cache = federation.NewMemoryStatementCache()
		})

		chain, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testLeafID, chain.Subject)
		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
		assert.Equal(t, s.f.Now().Add(federationtest.DefaultLifetime), chain.ExpiresAt)
		assert.Equal(t, 5, s.f.Requests(""))
		assert.Equal(t, 1, s.f.Requests(testLeafHost))
		assert.Equal(t, 2, s.f.Requests(testIntermediate))
		assert.Equal(t, 2, s.f.Requests(testAnchorHost))

		again, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, chain.Raw(), again.Raw())
		assert.Equal(t, 5, s.f.Requests(""))

		all, err := resolver.ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)
		require.Len(t, all, 1)

		assert.Equal(t, chain.Raw(), all[0].Raw())
		assert.Equal(t, 5, s.f.Requests(""))
	})

	t.Run("ShouldResolveWithFiveRequestsEveryTimeWithoutTheCache", func(t *testing.T) {
		s := testNewSimple(t)
		resolver := s.resolver(t, nil)

		for i := 1; i <= 2; i++ {
			_, err := resolver.Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			assert.Equal(t, 5*i, s.f.Requests(""))
		}
	})

	t.Run("ShouldReadFetchEndpointFromConfigurationOfSuperior", func(t *testing.T) {
		s := testNewSimple(t)

		var query string

		s.im.SetFetchEndpoint("https://fetch.example/custom?tenant=1")
		s.f.Handle("fetch.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery

			testWriteStatement(rw, s.im.SubordinateStatement(r.URL.Query().Get("sub")))
		}))

		chain, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Equal(t, 1, s.f.Requests("fetch.example"))
		assert.Equal(t, 1, s.f.Requests(testIntermediate))
		assert.Equal(t, "tenant=1&sub=https%3A%2F%2Frp.example", query)
	})

	t.Run("ShouldRefuseSubordinateStatementAboutSubjectWithTrailingSlash", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.AddEntity(testLeafID+"/", testIntermediateID)
		s.im.SetFetchEndpoint("https://fetch.example/fetch")
		s.f.Handle("fetch.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, s.im, map[string]any{
				"iss": testIntermediateID, "sub": testLeafID + "/", "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys,
			}))
		}))

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "does not have the 'iss' and 'sub' Claims which were requested")
		assert.Equal(t, 1, s.f.Requests("fetch.example"))
	})

	t.Run("ShouldRefuseSubordinateStatementOfAnotherIssuer", func(t *testing.T) {
		s := testNewSimple(t)

		other := s.f.AddEntity("https://other.example")

		s.f.AddEntity("https://rp2.example", "https://other.example", testIntermediateID)
		s.im.SetFetchEndpoint("https://fetch.example/fetch")
		s.f.Handle("fetch.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, other.SubordinateStatement("https://rp2.example"))
		}))

		_, err := s.resolver(t, nil).Resolve(t.Context(), "https://rp2.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "does not have the 'iss' and 'sub' Claims which were requested")
	})

	t.Run("ShouldRefuseConfigurationOfSubjectWithoutTrailingSlash", func(t *testing.T) {
		s := testNewSimple(t)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID+"/")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "does not have the 'iss' and 'sub' Claims which were requested")
		assert.Equal(t, 1, s.f.Requests(""))
	})

	t.Run("ShouldRefuseConfigurationOfIntermediateWithTrailingSlash", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints(testIntermediateID + "/")

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 2, s.f.Requests(""))
	})

	t.Run("ShouldUseOnlyTheTrustAnchorsWhichAreNamed", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		tb := f.AddEntity("https://tb.example")
		f.AddEntity(testLeafID, testAnchorID, "https://tb.example")

		resolver := testNewResolver(t, f, nil, ta, tb)

		chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors("https://tb.example"))
		require.NoError(t, err)

		assert.Equal(t, "https://tb.example", chain.TrustAnchor)
		assert.Equal(t, 0, f.Requests(testAnchorHost))

		chain, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors("https://unknown.example", testAnchorID))
		require.NoError(t, err)

		assert.Equal(t, testAnchorID, chain.TrustAnchor)

		chain, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors("https://tb.example"), federation.WithTrustChain(f.Entity(testLeafID).Chain(testAnchorID)))
		require.NoError(t, err)

		assert.Equal(t, "https://tb.example", chain.TrustAnchor)

		all, err := resolver.ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)
		assert.Len(t, all, 2)

		all, err = resolver.ResolveAll(t.Context(), testLeafID, federation.WithTrustAnchors(testAnchorID))
		require.NoError(t, err)
		assert.Len(t, all, 1)
	})

	t.Run("ShouldRefuseTrustAnchorsWhichAreNotConfigured", func(t *testing.T) {
		s := testNewSimple(t)
		resolver := s.resolver(t, nil)

		_, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors(testEvilID))
		testAssertError(t, err, federation.ErrInvalidTrustAnchor)

		_, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors())
		testAssertError(t, err, federation.ErrInvalidTrustAnchor)

		_, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors(testEvilID), federation.WithTrustChain(s.rp.Chain(testAnchorID)))
		testAssertError(t, err, federation.ErrInvalidTrustAnchor)

		assert.Equal(t, 0, s.f.Requests(""))
	})

	t.Run("ShouldTreatTrustAnchorWhichIsNotNamedAsAnIntermediate", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		tb := f.AddEntity("https://tb.example", testAnchorID)
		f.AddEntity(testLeafID, "https://tb.example")

		resolver := testNewResolver(t, f, nil, ta, tb)

		chain, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)
		assert.Equal(t, "https://tb.example", chain.TrustAnchor)

		chain, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustAnchors(testAnchorID))
		require.NoError(t, err)
		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Len(t, chain.Statements, 4)
	})

	t.Run("ShouldReturnTheShorterTrustChain", func(t *testing.T) {
		s := testNewSimple(t)

		direct := s.f.AddEntity("https://direct.example", testIntermediateID, testAnchorID)
		resolver := s.resolver(t, nil)

		chain, err := resolver.Resolve(t.Context(), direct.ID())
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 3)
		assert.Equal(t, 3, s.f.Requests(""))
		assert.Equal(t, 0, s.f.Requests(testIntermediate))

		all, err := resolver.ResolveAll(t.Context(), direct.ID())
		require.NoError(t, err)
		require.Len(t, all, 2)

		assert.Len(t, all[0].Statements, 3)
		assert.Len(t, all[1].Statements, 4)
	})

	t.Run("ShouldReturnTheTrustChainWhichExpiresLaterOfTwoOfTheSameLength", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		f.AddEntity("https://short.example", testAnchorID).SetLifetime(30 * time.Minute)
		f.AddEntity("https://long.example", testAnchorID)
		f.AddEntity(testLeafID, "https://short.example", "https://long.example")

		resolver := testNewResolver(t, f, nil, ta)

		chain, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, "https://long.example", chain.Statements[1].Issuer)
		assert.Equal(t, f.Now().Add(time.Hour), chain.ExpiresAt)

		all, err := resolver.ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)
		require.Len(t, all, 2)

		assert.Equal(t, "https://long.example", all[0].Statements[1].Issuer)
		assert.Equal(t, "https://short.example", all[1].Statements[1].Issuer)
		assert.Equal(t, f.Now().Add(30*time.Minute), all[1].ExpiresAt)
	})

	t.Run("ShouldResolveSubjectWhichIsATrustAnchorToItsEntityConfiguration", func(t *testing.T) {
		f := federationtest.New(t)

		top := f.AddEntity("https://top.example")
		ta := f.AddEntity(testAnchorID, "https://top.example")

		resolver := testNewResolver(t, f, nil, ta, top)

		chain, err := resolver.Resolve(t.Context(), testAnchorID)
		require.NoError(t, err)

		assert.Equal(t, []string{ta.Configuration()}, chain.Raw())
		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Equal(t, 1, f.Requests(""))

		all, err := resolver.ResolveAll(t.Context(), testAnchorID)
		require.NoError(t, err)
		assert.Len(t, all, 1)

		chain, err = resolver.Resolve(t.Context(), testAnchorID, federation.WithTrustAnchors("https://top.example"))
		require.NoError(t, err)
		assert.Equal(t, "https://top.example", chain.TrustAnchor)
		assert.Len(t, chain.Statements, 3)
	})

	t.Run("ShouldNotKeepStatementWhichWasAcceptedWithinTheClockSkewAfterItExpired", func(t *testing.T) {
		s := testNewSimple(t)

		s.im.SetLifetime(-time.Minute)

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) {
			config.Cache = federation.NewMemoryStatementCache()
			config.Options = &federation.Options{Clock: s.f, ClockSkew: time.Hour}
		})

		for i := 1; i <= 2; i++ {
			chain, err := resolver.Resolve(t.Context(), testLeafID)
			require.NoError(t, err)

			assert.Equal(t, s.f.Now().Add(-time.Minute), chain.ExpiresAt)
			assert.Equal(t, 1, s.f.Requests(testLeafHost))
			assert.Equal(t, 2*i, s.f.Requests(testIntermediate))
			assert.Equal(t, 2, s.f.Requests(testAnchorHost))
		}
	})

	t.Run("ShouldResolveConcurrently", func(t *testing.T) {
		s := testNewSimple(t)

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) {
			config.Cache = federation.NewMemoryStatementCache()
		})

		expected := s.rp.Chain(testAnchorID)

		var wg sync.WaitGroup

		for range 8 {
			wg.Go(func() {
				chain, err := resolver.Resolve(t.Context(), testLeafID)

				if assert.NoError(t, err) {
					assert.Equal(t, expected, chain.Raw())
				}
			})
		}

		wg.Wait()

		assert.LessOrEqual(t, s.f.Requests(""), 40)
	})

	t.Run("ShouldRefuseSubjectWhichIsNotAnEntityIdentifier", func(t *testing.T) {
		s := testNewSimple(t)

		for _, subject := range []string{"", "http://rp.example", "https://rp.example%E2%80%8B", "https://rp.example#f"} {
			_, err := s.resolver(t, nil).Resolve(t.Context(), subject)
			testAssertError(t, err, federation.ErrInvalidRequest)
		}

		assert.Equal(t, 0, s.f.Requests(""))
	})

	t.Run("ShouldResolveMetadataAndApplyConstraints", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "rp", "contacts": []any{"a@rp.example"}}})
		s.ta.SetPolicyFor(testIntermediateID, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"contacts": {"add": []byte(`["ops@ta.example"]`)}}})

		limit := 1

		s.ta.SetConstraintsFor(testIntermediateID, &federation.Constraints{MaxPathLength: &limit})

		chain, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, []any{"a@rp.example", "ops@ta.example"}, chain.Metadata[federation.EntityTypeOpenIDRelyingParty]["contacts"])

		below := s.f.AddEntity("https://below.example", testLeafID)

		_, err = s.resolver(t, nil).Resolve(t.Context(), below.ID())
		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})
}

func TestResolveLimits(t *testing.T) {
	t.Run("ShouldInspectNoMoreAuthorityHintsThanMaxAuthorityHints", func(t *testing.T) {
		s := testNewSimple(t)

		hints := make([]string, 0, 50)

		for i := range 50 {
			hints = append(hints, fmt.Sprintf("https://h%d.example", i))
		}

		s.rp.SetAuthorityHints(hints...)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 1+federation.DefaultMaxAuthorityHints, s.f.Requests(""))
		assert.Equal(t, 1, s.f.Requests("h4.example"))
		assert.Equal(t, 0, s.f.Requests("h5.example"))

		before := s.f.Requests("")

		_, err = s.resolver(t, func(config *federation.ChainResolverConfig) { config.MaxAuthorityHints = 2 }).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 3, s.f.Requests("")-before)
	})

	t.Run("ShouldInspectRepeatedAuthorityHintOnce", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints("https://h0.example", "https://h0.example", "https://h0.example")

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 1, s.f.Requests("h0.example"))
	})

	t.Run("ShouldEndRingAndNotUseTheHintWhichLoops", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		f.AddEntity("https://a.example", "https://b.example")
		f.AddEntity("https://b.example", "https://a.example")

		_, err := testNewResolver(t, f, nil, ta).ResolveAll(t.Context(), "https://a.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 1, f.Requests("a.example"))
		assert.Equal(t, 1, f.Requests("b.example"))
	})

	t.Run("ShouldResolveThroughRingWhichHasAWayOut", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		f.AddEntity("https://a.example", "https://b.example")
		f.AddEntity("https://b.example", "https://a.example", "https://c.example", testAnchorID)
		f.AddEntity("https://c.example", "https://b.example", "https://a.example")

		all, err := testNewResolver(t, f, nil, ta).ResolveAll(t.Context(), "https://a.example")
		require.NoError(t, err)
		require.Len(t, all, 1)

		assert.Len(t, all[0].Statements, 4)
		assert.Equal(t, 1, f.Requests("a.example"))
		assert.Equal(t, 1, f.Requests("c.example"))
	})

	t.Run("ShouldAbandonDepthBeyondMaxPathLength", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		f.AddEntity("https://i3.example", testAnchorID)
		f.AddEntity("https://i2.example", "https://i3.example")
		f.AddEntity("https://i1.example", "https://i2.example")
		f.AddEntity(testLeafID, "https://i1.example")

		_, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength = 2 }, ta).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 3, f.Requests(""))
		assert.Equal(t, 0, f.Requests("i3.example"))
		assert.Equal(t, 0, f.Requests(testAnchorHost))

		chain, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength = 3 }, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 6)
	})

	t.Run("ShouldAbandonDeepHintGraph", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		for i := range 30 {
			f.AddEntity(fmt.Sprintf("https://d%d.example", i), fmt.Sprintf("https://d%d.example", i+1))
		}

		_, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength, config.MaxFetches = 10, 100 }, ta).Resolve(t.Context(), "https://d0.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 11, f.Requests(""))
	})

	t.Run("ShouldNotReserveAFetchForATrustAnchorWhichIsNotNeeded", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		other := f.AddEntity("https://other.example")
		f.AddEntity("https://i2.example", testAnchorID)
		f.AddEntity("https://i1.example", "https://i2.example").SetAuthorityHints(testAnchorID, "https://i2.example")
		f.AddEntity(testLeafID, "https://i1.example")

		chain, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxFetches = 8 }, other, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Len(t, chain.Statements, 5)
		assert.Equal(t, 8, f.Requests(""))
		assert.Equal(t, 0, f.Requests("other.example"))
	})

	t.Run("ShouldNeverExceedMaxFetches", func(t *testing.T) {
		for limit := 1; limit <= 4; limit++ {
			s := testNewSimple(t)

			_, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.MaxFetches = limit }).Resolve(t.Context(), testLeafID)

			testAssertError(t, err, federation.ErrTemporarilyUnavailable)
			assert.Equal(t, 1, s.f.Requests(""))
		}

		s := testNewSimple(t)

		_, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.MaxFetches = 5 }).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, 5, s.f.Requests(""))
	})

	t.Run("ShouldNeverExceedMaxFetchesInWideHintGraph", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		wide := func(below string) (ids []string) {
			for i := range 8 {
				ids = append(ids, fmt.Sprintf("https://w%d%s.example", i, below))
			}

			return ids
		}

		for _, first := range wide("") {
			for _, second := range wide("-" + first[len("https://"):len(first)-len(".example")]) {
				f.AddEntity(second, wide("-"+second[len("https://"):len(second)-len(".example")])...)
			}

			f.AddEntity(first, wide("-"+first[len("https://"):len(first)-len(".example")])...)
		}

		f.AddEntity(testLeafID, wide("")...)

		client := f.HTTPClient()
		client.RetryMax = 5
		client.RetryWaitMin, client.RetryWaitMax = time.Millisecond, time.Millisecond

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: client}, TrustAnchors: []federation.TrustAnchor{ta.TrustAnchor()}, Options: f.Options(),
		})
		require.NoError(t, err)

		_, err = resolver.ResolveAll(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 16, f.Requests(""))
	})

	t.Run("ShouldFollowNoMorePathsThanArePermittedInHintGraphWhichConverges", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		wide := func(level int) (ids []string) {
			for i := range 2 {
				ids = append(ids, fmt.Sprintf("https://w%d-%d.example", level, i))
			}

			return ids
		}

		for level := range 11 {
			for _, id := range wide(level) {
				f.AddEntity(id, wide(level+1)...)
			}
		}

		f.AddEntity(testLeafID, wide(0)...)

		cache := &testCache{}

		for _, id := range append(wide(0), append(wide(1), append(wide(2), append(wide(3), wide(4)...)...)...)...) {
			cache.Set(t.Context(), id, id, f.Entity(id).Configuration(), f.Now().Add(time.Hour))
		}

		started := time.Now()

		_, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) {
			config.Cache, config.MaxPathLength, config.MaxAuthorityHints, config.MaxFetches = cache, 10, 2, 60
		}, ta).ResolveAll(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "more candidate Trust Chains than are inspected")
		assert.Less(t, f.Requests(""), 60)
		assert.LessOrEqual(t, cache.gets, 2*(60*2+60+1))
		assert.Less(t, time.Since(started), 10*time.Second)
	})

	t.Run("ShouldNeverExceedMaxFetchesWhenEveryHostFailsAndTheClientRetries", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.Fail(testIntermediate, http.StatusServiceUnavailable)

		client := s.f.HTTPClient()
		client.RetryMax = 5
		client.RetryWaitMin, client.RetryWaitMax = time.Millisecond, time.Millisecond

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: client}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(), MaxFetches: 5,
		})
		require.NoError(t, err)

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 2, s.f.Requests(""))
		assert.Equal(t, 1, s.f.Requests(testIntermediate))
	})

	t.Run("ShouldRefuseEntityConfigurationWithHintWhichIsNotAnEntityIdentifier", func(t *testing.T) {
		for _, hint := range []string{"http://im.example", "https://im.example#f", "https://im.example%E2%80%8B", "https://user@im.example", "im.example"} {
			s := testNewSimple(t)

			s.rp.SetAuthorityHints(hint, testIntermediateID)

			_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.Equal(t, 1, s.f.Requests(""))
		}
	})

	t.Run("ShouldValidateNoMoreTrustChainsThanMaxFetches", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		layer := func(name string) (ids []string) {
			for i := range 3 {
				ids = append(ids, fmt.Sprintf("https://%s%d.example", name, i))
			}

			return ids
		}

		for _, id := range layer("b") {
			f.AddEntity(id, testAnchorID)
		}

		for _, id := range layer("a") {
			f.AddEntity(id, layer("b")...)
		}

		f.AddEntity(testLeafID, layer("a")...)

		cache := federation.NewMemoryStatementCache()

		all, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.Cache, config.MaxFetches = cache, 40 }, ta).ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, all, 9)
		assert.Equal(t, 23, f.Requests(""))

		all, err = testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.Cache, config.MaxFetches = cache, 4 }, ta).ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, all, 4)
		assert.Equal(t, 23, f.Requests(""))

		chain, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxFetches = 40 }, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 5)
	})
}

func TestResolveAuthorityHints(t *testing.T) {
	t.Run("ShouldMatchTrustAnchorAnywhereInAuthorityHints", func(t *testing.T) {
		testCases := []struct {
			name  string
			hints []string
		}{
			{"ShouldMatchTrustAnchorAsSixthOfSix", []string{"https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example", testAnchorID}},
			{"ShouldMatchTrustAnchorAfterFiveCopiesOfAHint", []string{"https://h0.example", "https://h0.example", "https://h0.example", "https://h0.example", "https://h0.example", testAnchorID}},
			{"ShouldMatchTrustAnchorAfterMoreHintsThanAreFollowed", []string{"https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example", "https://h5.example", "https://h6.example", testAnchorID}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				s.f.AddEntity("https://direct.example", testAnchorID).SetAuthorityHints(tc.hints...)

				chain, err := s.resolver(t, nil).Resolve(t.Context(), "https://direct.example")
				require.NoError(t, err)

				assert.Equal(t, testAnchorID, chain.TrustAnchor)
				assert.Len(t, chain.Statements, 3)
				assert.Equal(t, 3, s.f.Requests(""))
			})
		}
	})

	t.Run("ShouldFollowHintsAfterRepeatedHints", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints("https://h0.example", "https://h0.example", "https://h1.example", "https://h1.example", "https://h2.example", "https://h3.example", testIntermediateID)

		chain, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, testAnchorID, chain.TrustAnchor)
		assert.Equal(t, 9, s.f.Requests(""))
	})

	t.Run("ShouldDescribeAuthorityHintsWhichWereNotFollowed", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints("https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example", testIntermediateID)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.ErrorContains(t, err, "more 'authority_hints' values than are followed")
		assert.Equal(t, 0, s.f.Requests(testIntermediate))

		for _, hints := range [][]string{
			{"https://h0.example"},
			{"https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example", testLeafID},
			{"https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example", "https://h4.example", testAnchorID},
		} {
			s.rp.SetAuthorityHints(hints...)

			_, err = s.resolver(t, nil).Resolve(t.Context(), testLeafID)

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.NotContains(t, err.Error(), "more 'authority_hints' values than are followed")
		}
	})
}

func TestResolveHostileSuperiors(t *testing.T) {
	hostile := func(f *federationtest.Federation, name string) (id string) {
		first := make([]string, 0, 5)

		for i := range 5 {
			second := make([]string, 0, 5)

			for j := range 5 {
				second = append(second, fmt.Sprintf("https://%s-%d-%d.example", name, i, j))

				f.AddEntity(second[j]).SetFetchEndpoint(second[j] + "/fetch")
			}

			first = append(first, fmt.Sprintf("https://%s-%d.example", name, i))

			f.AddEntity(first[i], second...)
		}

		f.AddEntity("https://"+name+".example", first...)

		return "https://" + name + ".example"
	}

	testCases := []struct {
		name     string
		at       []string
		hostile  int
		resolved [2]int
	}{
		{"ShouldResolveBesideOneAtSubject", []string{"rp"}, 1, [2]int{3, 3}},
		{"ShouldResolveBesideTwoAtSubject", []string{"rp"}, 2, [2]int{2, 2}},
		{"ShouldResolveBesideFourAtSubject", []string{"rp"}, 4, [2]int{2, 2}},
		{"ShouldResolveBesideOneAtFirstIntermediate", []string{"i1"}, 1, [2]int{4, 4}},
		{"ShouldResolveBesideTwoAtFirstIntermediate", []string{"i1"}, 2, [2]int{3, 3}},
		{"ShouldResolveBesideFourAtFirstIntermediate", []string{"i1"}, 4, [2]int{3, 3}},
		{"ShouldResolveBesideOneAtSecondIntermediate", []string{"i2"}, 1, [2]int{5, 5}},
		{"ShouldResolveBesideTwoAtSecondIntermediate", []string{"i2"}, 2, [2]int{4, 4}},
		{"ShouldResolveBesideFourAtSecondIntermediate", []string{"i2"}, 4, [2]int{4, 4}},
		{"ShouldResolveBesideOneAtSubjectAndFirstIntermediate", []string{"rp", "i1"}, 1, [2]int{3, 3}},
		{"ShouldResolveBesideTwoAtSubjectAndFirstIntermediate", []string{"rp", "i1"}, 2, [2]int{2, 2}},
		{"ShouldResolveBesideFourAtSubjectAndFirstIntermediate", []string{"rp", "i1"}, 4, [2]int{2, 1}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := federationtest.New(t)

			ta := f.AddEntity(testAnchorID)

			for intermediates := 1; intermediates <= 5; intermediates++ {
				for order, last := range []bool{false, true} {
					if intermediates == 1 && slices.Contains(tc.at, "i2") {
						continue
					}

					name := fmt.Sprintf("%d intermediates, honest hint last %t", intermediates, last)

					variant := fmt.Sprintf("-%d-%d", intermediates, order)

					hints := func(at, honest string) (hints []string) {
						if slices.Contains(tc.at, at) {
							for i := range tc.hostile {
								hints = append(hints, hostile(f, fmt.Sprintf("h%s%d%s", at, i, variant)))
							}
						}

						if last {
							return append(hints, honest)
						}

						return append([]string{honest}, hints...)
					}

					superior := testAnchorID

					for i := intermediates; i >= 1; i-- {
						id := fmt.Sprintf("https://i%d%s.example", i, variant)

						f.AddEntity(id, hints(fmt.Sprintf("i%d", i), superior)...)

						superior = id
					}

					subject := "https://rp" + variant + ".example"

					rp := f.AddEntity(subject, hints("rp", superior)...)

					before := f.Requests("")

					chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), subject)

					assert.LessOrEqual(t, f.Requests("")-before, federation.DefaultMaxFetches, name)

					before = f.Requests("")

					all, errAll := testNewResolver(t, f, nil, ta).ResolveAll(t.Context(), subject)

					assert.LessOrEqual(t, f.Requests("")-before, federation.DefaultMaxFetches, name)

					if intermediates > tc.resolved[order] {
						testAssertError(t, err, federation.ErrTemporarilyUnavailable)
						testAssertError(t, errAll, federation.ErrTemporarilyUnavailable)

						continue
					}

					require.NoError(t, err, name)
					require.NoError(t, errAll, name)
					require.Len(t, all, 1, name)

					assert.Equal(t, rp.Chain(testAnchorID), chain.Raw(), name)
					assert.Equal(t, chain.Raw(), all[0].Raw(), name)
				}
			}
		})
	}
}

func TestResolveRequestOrder(t *testing.T) {
	t.Run("ShouldValidateEveryTrustChainOfALevelBeforeTheNextLevelIsRequested", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		subject := make([]string, 0, 5)

		for i := range 4 {
			hints := make([]string, 0, 5)

			for j := range 5 {
				hints = append(hints, fmt.Sprintf("https://h%d-%d.example", i, j))

				f.AddEntity(hints[j])
			}

			subject = append(subject, fmt.Sprintf("https://h%d.example", i))

			f.AddEntity(subject[i], hints...)
		}

		f.AddEntity("https://i1.example", testAnchorID)
		f.AddEntity(testLeafID, append(subject, "https://i1.example")...)

		chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 4)
		assert.Equal(t, 9, f.Requests(""))
		assert.Equal(t, 0, f.Requests("h0-0.example"))
	})

	t.Run("ShouldResolveHonestPathBesideBranchWhichTakesEveryRequestItCan", func(t *testing.T) {
		hostile := func(f *federationtest.Federation) {
			first := make([]string, 0, 5)

			for i := range 5 {
				second := make([]string, 0, 5)

				for j := range 5 {
					second = append(second, fmt.Sprintf("https://h%d-%d.example", i, j))

					f.AddEntity(second[j]).SetFetchEndpoint(second[j] + "/fetch")
				}

				first = append(first, fmt.Sprintf("https://h%d.example", i))

				f.AddEntity(first[i], second...)
			}

			f.AddEntity("https://h.example", first...)
		}

		testCases := []struct {
			name         string
			subject      []string
			intermediate []string
		}{
			{"ShouldResolveWithHonestSuperiorFirst", []string{"https://i1.example", "https://h.example"}, []string{"https://i2.example"}},
			{"ShouldResolveWithHostileSuperiorFirst", []string{"https://h.example", "https://i1.example"}, []string{"https://i2.example"}},
			{"ShouldResolveWithHostileSuperiorOfHonestIntermediateLast", []string{"https://i1.example"}, []string{"https://i2.example", "https://h.example"}},
			{"ShouldResolveWithHostileSuperiorOfHonestIntermediateFirst", []string{"https://i1.example"}, []string{"https://h.example", "https://i2.example"}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				f := federationtest.New(t)

				ta := f.AddEntity(testAnchorID)

				hostile(f)

				f.AddEntity("https://i3.example", testAnchorID)
				f.AddEntity("https://i2.example", "https://i3.example")
				f.AddEntity("https://i1.example", tc.intermediate...)

				rp := f.AddEntity(testLeafID, tc.subject...)

				chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), testLeafID)
				require.NoError(t, err)

				assert.Equal(t, rp.Chain(testAnchorID), chain.Raw())
				assert.LessOrEqual(t, f.Requests(""), federation.DefaultMaxFetches)

				before := f.Requests("")

				all, err := testNewResolver(t, f, nil, ta).ResolveAll(t.Context(), testLeafID)
				require.NoError(t, err)
				require.Len(t, all, 1)

				assert.Equal(t, chain.Raw(), all[0].Raw())
				assert.LessOrEqual(t, f.Requests("")-before, federation.DefaultMaxFetches)
			})
		}
	})

	t.Run("ShouldResolveBesideBranchesWhichEnded", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		f.AddEntity("https://i3.example", testAnchorID)
		f.AddEntity("https://i2.example", "https://i3.example")
		f.AddEntity("https://i1.example", "https://i2.example")
		f.AddEntity(testLeafID, "https://dead0.example", "https://dead1.example", "https://dead2.example", "https://dead3.example", "https://i1.example")

		chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 6)
		assert.Equal(t, 13, f.Requests(""))
	})

	t.Run("ShouldResolveBesideBranchWhichEndedAndBranchWhichTakesEveryRequestItCan", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		for i := range 5 {
			hints := make([]string, 0, 5)

			for j := range 5 {
				hints = append(hints, fmt.Sprintf("https://h%d-%d.example", i, j))

				f.AddEntity(hints[j]).SetFetchEndpoint(hints[j] + "/fetch")
			}

			f.AddEntity(fmt.Sprintf("https://h%d.example", i), hints...)
		}

		f.AddEntity("https://h.example", "https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example")
		f.AddEntity("https://dead3.example")
		f.AddEntity("https://dead2.example", "https://dead3.example")
		f.AddEntity("https://dead1.example", "https://dead2.example")
		f.AddEntity("https://i3.example", testAnchorID)
		f.AddEntity("https://i2.example", "https://i3.example")
		f.AddEntity("https://i1.example", "https://i2.example")
		f.AddEntity(testLeafID, "https://dead1.example", "https://h.example", "https://i1.example")

		chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 6)
		assert.Equal(t, federation.DefaultMaxFetches, f.Requests(""))
	})

	t.Run("ShouldReturnTrustChainOfTheSameLengthWhichExpiresLast", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		other := f.AddEntity("https://ta2.example")

		f.AddEntity("https://a2.example", testAnchorID)
		f.AddEntity("https://a1.example", "https://a2.example").SetLifetime(time.Minute)
		f.AddEntity("https://b2.example", "https://ta2.example")
		f.AddEntity("https://b1.example", "https://b2.example")
		f.AddEntity("https://c3.example")
		f.AddEntity("https://c2.example", "https://c3.example")
		f.AddEntity("https://c1.example", "https://c2.example")
		f.AddEntity(testLeafID, "https://a1.example", "https://b1.example", "https://c1.example")

		mutate := func(config *federation.ChainResolverConfig) { config.MaxFetches = 17 }

		chain, err := testNewResolver(t, f, mutate, ta, other).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, "https://ta2.example", chain.TrustAnchor)
		assert.Equal(t, 0, f.Requests("c3.example"))

		before := f.Requests("")

		all, err := testNewResolver(t, f, mutate, ta, other).ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)
		require.Len(t, all, 2)

		assert.Equal(t, chain.Raw(), all[0].Raw())
		assert.Equal(t, testAnchorID, all[1].TrustAnchor)
		assert.LessOrEqual(t, f.Requests("")-before, 17)
	})

	t.Run("ShouldKeepRequestsForTheSubordinateStatementsOfOneTrustChain", func(t *testing.T) {
		testCases := []struct {
			name     string
			limit    int
			chains   int
			requests int
		}{
			{"ShouldNotRequestSuperiorWhoseTrustChainCouldNotBeRequested", 7, 1, 5},
			{"ShouldRequestSuperiorWhoseTrustChainCanBeRequested", 8, 2, 8},
			{"ShouldRequestNoMoreWithALargerLimit", 9, 2, 8},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				f := federationtest.New(t)

				ta := f.AddEntity(testAnchorID)

				f.AddEntity("https://i2.example", testAnchorID)
				f.AddEntity("https://i1.example", testAnchorID, "https://i2.example")
				f.AddEntity(testLeafID, "https://i1.example")

				all, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxFetches = tc.limit }, ta).ResolveAll(t.Context(), testLeafID)
				require.NoError(t, err)

				assert.Len(t, all, tc.chains)
				assert.Equal(t, tc.requests, f.Requests(""))
			})
		}
	})

	t.Run("ShouldReturnTemporarilyUnavailableWhenTrustChainCouldNotBeRequested", func(t *testing.T) {
		for _, limit := range []int{6, 7} {
			f := federationtest.New(t)

			ta := f.AddEntity(testAnchorID)

			f.AddEntity("https://other.example").SetAuthorityHints(testAnchorID)
			f.AddEntity("https://i1.example", testAnchorID)
			f.AddEntity(testLeafID, "https://other.example", "https://i1.example")

			_, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxFetches = limit }, ta).Resolve(t.Context(), testLeafID)

			if limit == 7 {
				require.NoError(t, err)
			} else {
				testAssertError(t, err, federation.ErrTemporarilyUnavailable)
			}

			assert.Equal(t, limit, f.Requests(""))
		}
	})

	t.Run("ShouldLetOnePathUseAllOfMaxFetches", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		f.AddEntity("https://d8.example", testAnchorID)

		for i := 7; i >= 1; i-- {
			f.AddEntity(fmt.Sprintf("https://d%d.example", i), fmt.Sprintf("https://d%d.example", i+1))
		}

		f.AddEntity(testLeafID, "https://d1.example")

		_, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength, config.MaxFetches = 8, 18 }, ta).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 8, f.Requests(""))

		before := f.Requests("")

		chain, err := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength, config.MaxFetches = 8, 19 }, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Len(t, chain.Statements, 11)
		assert.Equal(t, 19, f.Requests("")-before)
	})

	t.Run("ShouldReturnTheShorterTrustChainBesideBranchWhichTakesEveryRequestItCan", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)

		for i := range 5 {
			f.AddEntity(fmt.Sprintf("https://h%d.example", i)).SetFetchEndpoint(fmt.Sprintf("https://h%d.example/fetch", i))
		}

		f.AddEntity("https://h.example", "https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example")
		f.AddEntity("https://long2.example", testAnchorID)
		f.AddEntity("https://long1.example", "https://long2.example")
		f.AddEntity("https://short.example", testAnchorID)
		f.AddEntity(testLeafID, "https://h.example", "https://long1.example", "https://short.example")

		chain, err := testNewResolver(t, f, nil, ta).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, "https://short.example", chain.Statements[1].Issuer)
		assert.Equal(t, 0, f.Requests("long2.example"))
		assert.Equal(t, 0, f.Requests("h0.example"))

		before := f.Requests("")

		all, err := testNewResolver(t, f, nil, ta).ResolveAll(t.Context(), testLeafID)
		require.NoError(t, err)
		require.Len(t, all, 2)

		assert.Equal(t, chain.Raw(), all[0].Raw())
		assert.Equal(t, "https://long1.example", all[1].Statements[1].Issuer)
		assert.LessOrEqual(t, f.Requests("")-before, federation.DefaultMaxFetches)
	})
}

func TestResolveOptions(t *testing.T) {
	t.Run("ShouldMakeNoRequestWithValidTrustChain", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		for _, raw := range [][]string{s.rp.Chain(testAnchorID), s.rp.Chain(testAnchorID)[:3]} {
			chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw))
			require.NoError(t, err)

			assert.Equal(t, raw, chain.Raw())

			all, err := resolver.ResolveAll(t.Context(), testLeafID, federation.WithTrustChain(raw), federation.WithTrustAnchors(testAnchorID))
			require.NoError(t, err)
			require.Len(t, all, 1)

			assert.Equal(t, raw, all[0].Raw())
		}

		assert.Equal(t, 0, s.f.Requests(""))
		assert.Empty(t, cache.keys())
		assert.Equal(t, 0, cache.gets)
	})

	t.Run("ShouldNotReadTheCacheForFreshStatements", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		_, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		old := cache.get(testIntermediateID, testLeafID)

		s.f.SetNow(s.f.Now().Add(time.Second))

		before, gets := s.f.Requests(""), cache.gets

		chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithFreshStatements())
		require.NoError(t, err)

		assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 5, s.f.Requests("")-before)
		assert.Equal(t, gets, cache.gets)
		assert.NotEqual(t, old, cache.get(testIntermediateID, testLeafID))
		assert.Equal(t, chain.Raw()[1], cache.get(testIntermediateID, testLeafID))

		s.f.Fail(testAnchorHost, http.StatusServiceUnavailable)

		_, err = resolver.ResolveAll(t.Context(), testLeafID, federation.WithFreshStatements())
		testAssertError(t, err, federation.ErrTemporarilyUnavailable)

		_, err = resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)
	})

	t.Run("ShouldDiscoverWhenTrustChainIsRefused", func(t *testing.T) {
		testCases := []struct {
			name string
			have func(s *testSimple) (raw []string)
		}{
			{"ShouldRefuseChainWithoutSubordinateStatement", func(s *testSimple) []string { return s.rp.Chain(testAnchorID)[:1] }},
			{"ShouldRefuseChainOutOfOrder", func(s *testSimple) []string {
				raw := s.rp.Chain(testAnchorID)

				return []string{raw[0], raw[2], raw[1], raw[3]}
			}},
			{"ShouldRefuseChainWhichIsNotSigned", func(s *testSimple) []string {
				raw := s.rp.Chain(testAnchorID)
				raw[1] = raw[1][:len(raw[1])-8] + "AAAAAAAA"

				return raw
			}},
			{"ShouldRefuseChainOfAnotherSubject", func(s *testSimple) []string { return s.im.Chain(testAnchorID) }},
			{"ShouldRefuseChainOfAnotherSubjectBelowTheSameSuperior", func(s *testSimple) []string {
				return s.f.AddEntity("https://rp2.example", testIntermediateID).Chain(testAnchorID)
			}},
			{"ShouldRefuseChainOfSubjectWithTrailingSlash", func(s *testSimple) []string {
				return s.f.AddEntity(testLeafID+"/", testIntermediateID).Chain(testAnchorID)
			}},
			{"ShouldRefuseChainToEntityWhichIsNotATrustAnchor", func(s *testSimple) []string {
				evil := s.f.AddEntity(testEvilID)

				return s.f.AddEntity("https://rp2.example", testEvilID).Chain(evil.ID())
			}},
			{"ShouldRefuseChainWhichIsExpired", func(s *testSimple) []string {
				now := s.f.Now()

				s.f.SetNow(now.Add(-2 * time.Hour))

				raw := s.rp.Chain(testAnchorID)

				s.f.SetNow(now)

				return raw
			}},
			{"ShouldRefuseEmptyStatement", func(_ *testSimple) []string { return []string{""} }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)
				raw := tc.have(s)

				chain, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw))
				require.NoError(t, err)

				assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
				assert.Equal(t, 5, s.f.Requests(""))
			})
		}
	})

	t.Run("ShouldRefuseTrustChainWithMoreIntermediatesThanMaxPathLength", func(t *testing.T) {
		f := federationtest.New(t)

		ta := f.AddEntity(testAnchorID)
		f.AddEntity("https://i2.example", testAnchorID)
		f.AddEntity("https://i1.example", "https://i2.example")
		rp := f.AddEntity(testLeafID, "https://i1.example")

		one := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength = 1 }, ta)
		two := testNewResolver(t, f, func(config *federation.ChainResolverConfig) { config.MaxPathLength = 2 }, ta)

		for i, raw := range [][]string{rp.Chain(testAnchorID), rp.Chain(testAnchorID)[:4]} {
			chain, err := two.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw))
			require.NoError(t, err)

			assert.Equal(t, raw, chain.Raw())
			assert.Equal(t, 2*i, f.Requests(""))

			_, err = one.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw))

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.Equal(t, 2*i+2, f.Requests(""))
		}
	})

	t.Run("ShouldSkipFetchOfSubjectWithEntityConfiguration", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		now := s.f.Now()

		s.f.SetNow(now.Add(-time.Minute))

		supplied := s.rp.Configuration()

		s.f.SetNow(now)

		require.NotEqual(t, supplied, s.rp.Configuration())

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithEntityConfiguration(supplied))
		require.NoError(t, err)

		assert.Equal(t, supplied, chain.Raw()[0])
		assert.Equal(t, supplied, chain.Statements[0].Compact())
		assert.Equal(t, 0, s.f.Requests(testLeafHost))
		assert.Equal(t, 4, s.f.Requests(""))
		assert.Equal(t, [][2]string{{testIntermediateID, testIntermediateID}, {testIntermediateID, testLeafID}, {testAnchorID, testIntermediateID}, {testAnchorID, testAnchorID}}, cache.keys())

		chain, err = resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, s.rp.Configuration(), chain.Raw()[0])
		assert.Equal(t, 1, s.f.Requests(testLeafHost))
		assert.Equal(t, 5, s.f.Requests(""))
	})

	t.Run("ShouldRefuseEntityConfigurationWhichIsNotOfTheSubject", func(t *testing.T) {
		testCases := []struct {
			name string
			have func(s *testSimple) (compact string)
		}{
			{"ShouldRefuseEmpty", func(_ *testSimple) string { return "" }},
			{"ShouldRefuseAnotherEntity", func(s *testSimple) string { return s.im.Configuration() }},
			{"ShouldRefuseSubordinateStatement", func(s *testSimple) string { return s.im.SubordinateStatement(testLeafID) }},
			{"ShouldRefuseSubjectWithTrailingSlash", func(s *testSimple) string {
				return s.f.AddEntity(testLeafID+"/", testIntermediateID).Configuration()
			}},
			{"ShouldRefuseSignatureOfAnotherKey", func(s *testSimple) string {
				return testSign(t, s.im, map[string]any{
					"iss": testLeafID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys,
					"authority_hints": []string{testIntermediateID},
				})
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID, federation.WithEntityConfiguration(tc.have(s)))

				testAssertError(t, err, federation.ErrInvalidTrustChain)
				assert.Equal(t, 0, s.f.Requests(""))
			})
		}
	})

	t.Run("ShouldDiscoverFromEntityConfigurationWhenTrustChainBeginsWithAnother", func(t *testing.T) {
		s := testNewSimple(t)

		now := s.f.Now()

		s.f.SetNow(now.Add(-time.Minute))

		raw := s.rp.Chain(testAnchorID)

		s.f.SetNow(now)

		supplied := s.rp.Configuration()

		require.NotEqual(t, supplied, raw[0])

		resolver := s.resolver(t, nil)

		chain, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw), federation.WithEntityConfiguration(supplied))
		require.NoError(t, err)

		assert.Equal(t, supplied, chain.Raw()[0])
		assert.Equal(t, 4, s.f.Requests(""))

		chain, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(raw), federation.WithEntityConfiguration(raw[0]))
		require.NoError(t, err)

		assert.Equal(t, raw, chain.Raw())
		assert.Equal(t, 4, s.f.Requests(""))
	})
}

func TestResolveExpiryOfKeys(t *testing.T) {
	s := testNewSimple(t)

	keys, err := s.rp.Signer().PublicKeys(t.Context())
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)

	data, err := json.Marshal(keys.Keys[0])
	require.NoError(t, err)

	var key map[string]any

	require.NoError(t, json.Unmarshal(data, &key))

	expires := s.f.Now().Add(5 * time.Second)

	key["exp"] = expires.Unix()

	s.rp.SetClaim("jwks", map[string]any{"keys": []any{key}})

	cache := federation.NewMemoryStatementCache()
	resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

	chain, err := resolver.Resolve(t.Context(), testLeafID)
	require.NoError(t, err)

	assert.Equal(t, expires.Unix(), chain.ExpiresAt.Unix())
	assert.Greater(t, time.Unix(chain.Statements[0].ExpiresAt, 0).Unix(), expires.Unix())

	requests := s.f.Requests("")

	chain, err = resolver.Resolve(t.Context(), testLeafID)
	require.NoError(t, err)

	assert.Equal(t, expires.Unix(), chain.ExpiresAt.Unix())
	assert.Equal(t, requests, s.f.Requests(""))

	all, err := resolver.ResolveAll(t.Context(), testLeafID)
	require.NoError(t, err)
	require.Len(t, all, 1)

	assert.Equal(t, expires.Unix(), all[0].ExpiresAt.Unix())

	static, err := resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(chain.Raw()))
	require.NoError(t, err)

	assert.Equal(t, expires.Unix(), static.ExpiresAt.Unix())
}

func TestResolveErrors(t *testing.T) {
	t.Run("ShouldReturnNotFoundOnlyWhenSubjectPublishesNoEntityConfiguration", func(t *testing.T) {
		status := func(code int) func(s *testSimple) http.HandlerFunc {
			return func(_ *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) {
					rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)
					rw.WriteHeader(code)

					if code != http.StatusNoContent {
						_, _ = rw.Write([]byte("REMOTE-TEXT"))
					}
				}
			}
		}

		statement := func(claims func(s *testSimple) (signer *federationtest.Entity, claims map[string]any)) func(s *testSimple) http.HandlerFunc {
			return func(s *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) {
					signer, values := claims(s)

					testWriteStatement(rw, testSign(t, signer, values))
				}
			}
		}

		valid := func(s *testSimple) map[string]any {
			return map[string]any{
				"iss": testLeafID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys,
				"authority_hints": []string{testIntermediateID},
			}
		}

		testCases := []struct {
			name     string
			handler  func(s *testSimple) http.HandlerFunc
			expected *federation.Error
		}{
			{"ShouldReturnNotFoundForNotFound", status(http.StatusNotFound), federation.ErrNotFound},
			{"ShouldReturnNotFoundForGone", status(http.StatusGone), federation.ErrNotFound},
			{"ShouldReturnTemporarilyUnavailableForUnauthorized", status(http.StatusUnauthorized), federation.ErrTemporarilyUnavailable},
			{"ShouldReturnTemporarilyUnavailableForForbidden", status(http.StatusForbidden), federation.ErrTemporarilyUnavailable},
			{"ShouldReturnTemporarilyUnavailableForBadRequest", status(http.StatusBadRequest), federation.ErrTemporarilyUnavailable},
			{"ShouldReturnNotFoundForFound", func(_ *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, r *http.Request) {
					http.Redirect(rw, r, testIntermediateID, http.StatusFound)
				}
			}, federation.ErrNotFound},
			{"ShouldReturnNotFoundForNoContent", status(http.StatusNoContent), federation.ErrNotFound},
			{"ShouldReturnNotFoundForAnotherContentType", func(s *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) {
					rw.Header().Set("Content-Type", "application/jwt")

					_, _ = rw.Write([]byte(s.rp.Configuration()))
				}
			}, federation.ErrNotFound},
			{"ShouldResolveStatementWhichIsValid", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				return s.rp, valid(s)
			}), nil},
			{"ShouldReturnInvalidTrustChainForBodyWhichIsNotAJWT", func(_ *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "REMOTE-TEXT") }
			}, federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForEmptyBody", func(_ *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "") }
			}, federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForBodyOverMaxBodyBytes", func(_ *testSimple) http.HandlerFunc {
				return func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, strings.Repeat("a", 70000)) }
			}, federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForStatementWhichIsExpired", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				claims := valid(s)
				claims["exp"] = s.f.Now().Add(-time.Minute).Unix()

				return s.rp, claims
			}), federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForStatementOfAnotherKey", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				return s.im, valid(s)
			}), federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForStatementAboutAnotherEntity", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				claims := valid(s)
				claims["iss"], claims["sub"] = testLeafID+"/", testLeafID+"/"

				return s.rp, claims
			}), federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForSubordinateStatement", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				claims := valid(s)
				claims["iss"] = testIntermediateID

				delete(claims, "authority_hints")

				return s.rp, claims
			}), federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForHintWhichIsNotAnEntityIdentifier", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				claims := valid(s)
				claims["authority_hints"] = []string{testIntermediateID, "http://im.example"}

				return s.rp, claims
			}), federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForStatementWithoutKeys", statement(func(s *testSimple) (*federationtest.Entity, map[string]any) {
				claims := valid(s)

				delete(claims, "jwks")

				return s.rp, claims
			}), federation.ErrInvalidTrustChain},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				s.f.Handle(testLeafHost, tc.handler(s))

				_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

				if tc.expected == nil {
					require.NoError(t, err)

					return
				}

				testAssertError(t, err, tc.expected)
				assert.Equal(t, 1, s.f.Requests(""))

				var actual *federation.Error

				require.ErrorAs(t, err, &actual)
				assert.NotContains(t, actual.Description, "REMOTE-TEXT")
			})
		}
	})

	t.Run("ShouldReturnTemporarilyUnavailableUnlessTheFetchEndpointSaysNotPublished", func(t *testing.T) {
		testCases := []struct {
			name     string
			status   int
			expected *federation.Error
		}{
			{"ShouldReturnInvalidTrustChainForNotFound", http.StatusNotFound, federation.ErrInvalidTrustChain},
			{"ShouldReturnInvalidTrustChainForGone", http.StatusGone, federation.ErrInvalidTrustChain},
			{"ShouldReturnTemporarilyUnavailableForBadRequest", http.StatusBadRequest, federation.ErrTemporarilyUnavailable},
			{"ShouldReturnTemporarilyUnavailableForUnauthorized", http.StatusUnauthorized, federation.ErrTemporarilyUnavailable},
			{"ShouldReturnTemporarilyUnavailableForForbidden", http.StatusForbidden, federation.ErrTemporarilyUnavailable},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				configuration := s.im.Configuration()

				s.f.Handle(testIntermediate, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/.well-known/openid-federation" {
						testWriteStatement(rw, configuration)

						return
					}

					rw.Header().Set("Content-Type", "application/json")
					rw.WriteHeader(tc.status)

					_, _ = rw.Write([]byte(`{"error":"invalid_client","error_description":"REMOTE-TEXT"}`))
				}))

				_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

				testAssertError(t, err, tc.expected)

				var actual *federation.Error

				require.ErrorAs(t, err, &actual)
				assert.NotContains(t, actual.Description, "REMOTE-TEXT")
			})
		}
	})

	t.Run("ShouldReturnWithinMaxDuration", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.Handle(testIntermediate, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient(), Timeout: time.Minute}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(),
			MaxDuration: 100 * time.Millisecond,
		})
		require.NoError(t, err)

		started := time.Now()

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Less(t, time.Since(started), 10*time.Second)
		assert.Equal(t, 1, s.f.Requests(testIntermediate))
	})

	t.Run("ShouldReturnWithinMaxDurationWhenAnEndpointDoesNotAnswer", func(t *testing.T) {
		testCases := []struct {
			name string
			host string
			path string
		}{
			{"ShouldReturnWhenSubjectDoesNotAnswer", testLeafHost, federation.WellKnownPath},
			{"ShouldReturnWhenTrustAnchorDoesNotAnswer", testAnchorHost, federation.WellKnownPath},
			{"ShouldReturnWhenFetchEndpointDoesNotAnswer", testAnchorHost, federationtest.FetchPath},
			{"ShouldReturnWhenFetchEndpointOfIntermediateDoesNotAnswer", testIntermediate, federationtest.FetchPath},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)

				s.f.Handle(tc.host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case tc.path:
						<-r.Context().Done()
					case federationtest.FetchPath:
						testWriteStatement(rw, s.f.Entity("https://"+tc.host).SubordinateStatement(r.URL.Query().Get("sub")))
					default:
						testWriteStatement(rw, s.f.Entity("https://"+tc.host).Configuration())
					}
				}))

				resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
					Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient(), Timeout: time.Minute}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(),
					MaxDuration: 100 * time.Millisecond,
				})
				require.NoError(t, err)

				started := time.Now()

				_, err = resolver.Resolve(t.Context(), testLeafID)

				testAssertError(t, err, federation.ErrTemporarilyUnavailable)
				assert.ErrorContains(t, err, "within the time which is permitted")
				assert.Less(t, time.Since(started), 10*time.Second)
			})
		}
	})

	t.Run("ShouldReturnWithinMaxDurationOverEveryRequest", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints("https://h0.example", "https://h1.example", "https://h2.example", "https://h3.example", "https://h4.example")

		for i := range 5 {
			s.f.Handle(fmt.Sprintf("h%d.example", i), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			}))
		}

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient(), Timeout: 300 * time.Millisecond}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(),
			MaxDuration: 750 * time.Millisecond,
		})
		require.NoError(t, err)

		started := time.Now()

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Less(t, time.Since(started), 1400*time.Millisecond)
		assert.Less(t, s.f.Requests(""), 6)
	})

	t.Run("ShouldReturnTrustChainsWhichWereValidatedWithinMaxDuration", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.AddEntity("https://slow.example", testAnchorID)
		s.f.Handle("slow.example", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		s.f.AddEntity("https://rp2.example", testAnchorID, "https://slow.example")

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient(), Timeout: time.Minute}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(),
			MaxDuration: 100 * time.Millisecond,
		})
		require.NoError(t, err)

		started := time.Now()

		all, err := resolver.ResolveAll(t.Context(), "https://rp2.example")
		require.NoError(t, err)
		require.Len(t, all, 1)

		assert.Len(t, all[0].Statements, 3)
		assert.Equal(t, 1, s.f.Requests("slow.example"))
		assert.Less(t, time.Since(started), 10*time.Second)
	})

	t.Run("ShouldReturnContextErrorWithoutCodeWhenMaxDurationEndsAsWell", func(t *testing.T) {
		s := testNewSimple(t)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &testFetcher{parent: ctx, cancel: cancel}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, MaxDuration: 20 * time.Millisecond,
		})
		require.NoError(t, err)

		_, err = resolver.Resolve(ctx, testLeafID)

		testAssertContextError(t, err, context.Canceled)
	})

	t.Run("ShouldReturnInvalidTrustChainWithoutPathToTrustAnchor", func(t *testing.T) {
		testCases := []struct {
			name     string
			setup    func(s *testSimple) (subject string)
			requests int
		}{
			{"ShouldRefuseSubjectWithoutAuthorityHints", func(s *testSimple) string { return s.f.AddEntity("https://alone.example").ID() }, 1},
			{"ShouldRefuseSubjectBelowEntityWhichIsNotATrustAnchor", func(s *testSimple) string {
				s.f.AddEntity(testEvilID)

				return s.f.AddEntity("https://rp2.example", testEvilID).ID()
			}, 2},
			{"ShouldRefuseSubjectWhichTheSuperiorDoesNotKnow", func(s *testSimple) string {
				unknown := s.f.AddEntity("https://unknown.example")
				unknown.SetAuthorityHints(testIntermediateID)

				return unknown.ID()
			}, 5},
			{"ShouldRefuseIntermediateWhichDoesNotHintTheTrustAnchor", func(s *testSimple) string {
				s.im.SetAuthorityHints()

				return testLeafID
			}, 2},
			{"ShouldRefuseIntermediateWhichHintsAnotherSuperior", func(s *testSimple) string {
				s.f.AddEntity(testEvilID)
				s.im.SetAuthorityHints(testEvilID)

				return testLeafID
			}, 3},
			{"ShouldRefuseSuperiorWithoutFetchEndpoint", func(s *testSimple) string {
				s.im.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"federation_fetch_endpoint": 1}})

				return testLeafID
			}, 2},
			{"ShouldRefuseTrustChainWhichIsExpired", func(s *testSimple) string {
				s.im.SetLifetime(-time.Minute)

				return testLeafID
			}, 2},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)
				cache := &testCache{}

				_, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache }).Resolve(t.Context(), tc.setup(s))

				testAssertError(t, err, federation.ErrInvalidTrustChain)
				assert.Equal(t, tc.requests, s.f.Requests(""))
				assert.Empty(t, cache.keys())
			})
		}
	})

	t.Run("ShouldReturnInvalidMetadataWhenTheMetadataPolicyOfTheTrustChainFails", func(t *testing.T) {
		conflict := federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"client_name": {"one_of": []byte(`["other"]`)}}}

		s := testNewSimple(t)
		cache := &testCache{}

		s.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "rp"}})
		s.ta.SetPolicyFor(testIntermediateID, conflict)

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		_, err := resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidMetadata)
		assert.Equal(t, 5, s.f.Requests(""))
		assert.Empty(t, cache.keys())

		s.f.AddEntity("https://im2.example").SetAuthorityHints(testAnchorID)
		s.rp.SetAuthorityHints("https://im2.example", testIntermediateID)

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidMetadata)

		s.f.AddEntity("https://im3.example", testAnchorID)
		s.f.AddEntity("https://rp3.example", testIntermediateID, "https://im3.example").SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "rp"}})
		s.im.SetPolicyFor("https://rp3.example", conflict)

		chain, err := resolver.Resolve(t.Context(), "https://rp3.example")
		require.NoError(t, err)

		assert.Equal(t, "https://im3.example", chain.Statements[1].Issuer)

		s.f.Fail("im2.example", http.StatusServiceUnavailable)

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldReturnInvalidTrustChainWhenTheFetcherReturnsInvalidMetadata", func(t *testing.T) {
		s := testNewSimple(t)

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) {
			config.Fetcher = &testRefusingFetcher{Fetcher: config.Fetcher, err: federation.ErrInvalidMetadata.WithDescription("The metadata of the fetch endpoint is malformed.")}
		})

		_, err := resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldReturnTemporarilyUnavailableWhenFetchFailsForATransientReason", func(t *testing.T) {
		for _, host := range []string{testLeafHost, testIntermediate, testAnchorHost} {
			for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusRequestTimeout} {
				s := testNewSimple(t)

				s.f.Fail(host, status)

				_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

				testAssertError(t, err, federation.ErrTemporarilyUnavailable)
				assert.Equal(t, 1, s.f.Requests(host))
			}
		}
	})

	t.Run("ShouldResolveThroughAnotherPathWhenSuperiorIsUnavailable", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.AddEntity("https://down.example", testAnchorID)
		s.f.Fail("down.example", http.StatusServiceUnavailable)
		s.f.AddEntity("https://rp2.example", "https://down.example", testIntermediateID)

		chain, err := s.resolver(t, nil).Resolve(t.Context(), "https://rp2.example")
		require.NoError(t, err)

		assert.Equal(t, testIntermediateID, chain.Statements[1].Issuer)
	})

	t.Run("ShouldReturnTemporarilyUnavailableWhenServerNeverAnswers", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.Handle(testIntermediate, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))

		resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher: &federation.HTTPFetcher{Client: s.f.HTTPClient(), Timeout: time.Second}, TrustAnchors: []federation.TrustAnchor{s.ta.TrustAnchor()}, Options: s.f.Options(),
		})
		require.NoError(t, err)

		_, err = resolver.Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 1, s.f.Requests(testIntermediate))
	})

	t.Run("ShouldReturnContextErrorWithoutCode", func(t *testing.T) {
		s := testNewSimple(t)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := s.resolver(t, nil).Resolve(ctx, testLeafID)

		testAssertContextError(t, err, context.Canceled)
		assert.Equal(t, 0, s.f.Requests(""))

		ctx, cancel = context.WithCancel(t.Context())

		s.f.Handle(testIntermediate, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			cancel()

			<-r.Context().Done()
		}))

		_, err = s.resolver(t, nil).ResolveAll(ctx, testLeafID)

		testAssertContextError(t, err, context.Canceled)
		assert.Equal(t, 2, s.f.Requests(""))

		ctx, cancel = context.WithTimeout(t.Context(), time.Nanosecond)
		defer cancel()

		<-ctx.Done()

		_, err = s.resolver(t, nil).Resolve(ctx, testLeafID)

		testAssertContextError(t, err, context.DeadlineExceeded)
	})

	t.Run("ShouldNotDescribeErrorWithTextOfAnotherParty", func(t *testing.T) {
		s := testNewSimple(t)

		s.rp.SetAuthorityHints("https://remote-text.example")

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		var actual *federation.Error

		require.ErrorAs(t, err, &actual)
		assert.NotContains(t, actual.Description, "remote-text")
	})
}

func TestResolveAttacks(t *testing.T) {
	t.Run("ShouldNotRequestFetchEndpointWhichIsNotRequested", func(t *testing.T) {
		for _, endpoint := range []string{
			"http://victim.example/fetch", "https://user:pass@victim.example/fetch", "https://victim.example/fetch#f", "https://victim.example%E2%80%8B/fetch", "//victim.example/fetch", "/fetch",
		} {
			for _, superior := range []string{testIntermediateID, testAnchorID} {
				s := testNewSimple(t)

				s.f.Entity(superior).SetFetchEndpoint(endpoint)

				_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

				testAssertError(t, err, federation.ErrInvalidTrustChain)
				assert.Equal(t, 0, s.f.Requests("victim.example"))
				assert.LessOrEqual(t, s.f.Requests(""), 3)
			}
		}
	})

	t.Run("ShouldRefuseStatementOfFetchEndpointOfAnotherHostWhichTheSuperiorDidNotSign", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)

		s.im.SetFetchEndpoint("https://evil.example/fetch")
		s.f.Handle(testEvilHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, evil, map[string]any{
				"iss": testIntermediateID, "sub": testLeafID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.rp.TrustAnchor().Keys,
			}))
		}))

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 1, s.f.Requests(testEvilHost))
	})

	t.Run("ShouldNotRequestFetchEndpointOfSuperiorWhichTheTrustAnchorDoesNotKnow", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		evil.SetAuthorityHints(testAnchorID)
		evil.SetFetchEndpoint("https://victim.example/fetch?attack=1")

		s.f.AddEntity("https://rp2.example", testEvilID)

		_, err := s.resolver(t, nil).Resolve(t.Context(), "https://rp2.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 0, s.f.Requests("victim.example"))
		assert.Equal(t, 4, s.f.Requests(""))
	})

	t.Run("ShouldNotRequestFetchEndpointOfEntityConfigurationWhichTheSuperiorDidNotVouchFor", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		keys, err := evil.Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		s.f.Handle(testIntermediate, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, evil, map[string]any{
				"iss": testIntermediateID, "sub": testIntermediateID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": keys,
				"authority_hints": []string{testAnchorID},
				"metadata":        map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": "https://victim.example/fetch"}},
			}))
		}))

		_, err = s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 0, s.f.Requests("victim.example"))
		assert.Equal(t, 4, s.f.Requests(""))
	})

	t.Run("ShouldNotRequestFetchEndpointOfTrustAnchorWhichTheConfiguredKeysDidNotSign", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		keys, err := evil.Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		s.f.Handle(testAnchorHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, evil, map[string]any{
				"iss": testAnchorID, "sub": testAnchorID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": keys,
				"metadata": map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": "https://victim.example/fetch"}},
			}))
		}))

		_, err = s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 0, s.f.Requests("victim.example"))
		assert.Equal(t, 3, s.f.Requests(""))

		_, err = s.resolver(t, nil).Resolve(t.Context(), testAnchorID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldNotRequestFetchEndpointOfEntityConfigurationWhichIsNotSelfSigned", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)

		s.f.Handle(testIntermediate, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, evil, map[string]any{
				"iss": testIntermediateID, "sub": testIntermediateID, "iat": s.f.Now().Unix(), "exp": s.f.Now().Add(time.Hour).Unix(), "jwks": s.im.TrustAnchor().Keys,
				"authority_hints": []string{testAnchorID},
				"metadata":        map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": "https://victim.example/fetch"}},
			}))
		}))

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 2, s.f.Requests(""))
	})

	t.Run("ShouldNotUseStatementOfTheCacheWhichAnotherPartyStored", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		keys, err := evil.Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		expires := s.f.Now().Add(time.Hour)

		claims := func(iss, sub string) map[string]any {
			return map[string]any{"iss": iss, "sub": sub, "iat": s.f.Now().Unix(), "exp": expires.Unix(), "jwks": keys}
		}

		cache := &testCache{}

		cache.Set(t.Context(), testAnchorID, testIntermediateID, testSign(t, evil, claims(testAnchorID, testIntermediateID)), expires)
		cache.Set(t.Context(), testIntermediateID, testLeafID, testSign(t, evil, claims(testIntermediateID, testLeafID)), expires)
		cache.Set(t.Context(), testLeafID, testLeafID, evil.Configuration(), expires)
		cache.Set(t.Context(), testAnchorID, testAnchorID, "REMOTE-TEXT", expires)

		chain, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache }).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 5, s.f.Requests(""))
		assert.Equal(t, s.rp.Chain(testAnchorID)[1], cache.get(testIntermediateID, testLeafID))
		assert.Equal(t, s.rp.Chain(testAnchorID)[2], cache.get(testAnchorID, testIntermediateID))
	})

	t.Run("ShouldNotFollowHintsOfStatementOfTheCacheWhichIsAboutAnotherEntity", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		evil.SetAuthorityHints("https://victim.example")

		cache := &testCache{}

		cache.Set(t.Context(), testLeafID, testLeafID, evil.Configuration(), s.f.Now().Add(time.Hour))
		cache.Set(t.Context(), testIntermediateID, testIntermediateID, evil.Configuration(), s.f.Now().Add(time.Hour))

		chain, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache }).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 0, s.f.Requests("victim.example"))
		assert.Equal(t, 5, s.f.Requests(""))
	})

	t.Run("ShouldNotRequestFetchEndpointWhichAStatementOfTheCacheVouchesForWithoutTheSignatureOfTheSuperior", func(t *testing.T) {
		s := testNewSimple(t)

		evil := s.f.AddEntity(testEvilID)
		keys, err := evil.Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		expires := s.f.Now().Add(time.Hour)

		s.f.AddEntity("https://rp2.example", "https://mid.example")
		s.f.Handle("mid.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			testWriteStatement(rw, testSign(t, evil, map[string]any{
				"iss": "https://mid.example", "sub": "https://mid.example", "iat": s.f.Now().Unix(), "exp": expires.Unix(), "jwks": keys,
				"authority_hints": []string{testIntermediateID},
				"metadata":        map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": "https://victim.example/fetch"}},
			}))
		}))

		cache := &testCache{}

		cache.Set(t.Context(), testIntermediateID, "https://mid.example", testSign(t, evil, map[string]any{
			"iss": testIntermediateID, "sub": "https://mid.example", "iat": s.f.Now().Unix(), "exp": expires.Unix(), "jwks": keys,
		}), expires)

		_, err = s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache }).Resolve(t.Context(), "https://rp2.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 0, s.f.Requests("victim.example"))
	})

	t.Run("ShouldNotStoreStatementsOfARequestOrOfARefusedTrustChain", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		evil := s.f.AddEntity(testEvilID, testAnchorID)
		evil.SetAuthorityHints(testAnchorID)

		s.f.AddEntity("https://rp2.example", testEvilID)
		s.f.Entity(testAnchorID).SetConstraintsFor(testEvilID, &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{".permitted.example"}}})

		_, err := resolver.Resolve(t.Context(), "https://rp2.example")

		testAssertError(t, err, federation.ErrInvalidTrustChain)
		assert.Equal(t, 5, s.f.Requests(""))
		assert.Empty(t, cache.keys())

		_, err = resolver.Resolve(t.Context(), testLeafID, federation.WithTrustChain(s.rp.Chain(testAnchorID)))
		require.NoError(t, err)

		assert.Empty(t, cache.keys())

		_, err = resolver.Resolve(t.Context(), testLeafID, federation.WithEntityConfiguration(s.rp.Configuration()))
		require.NoError(t, err)

		assert.NotContains(t, cache.keys(), [2]string{testLeafID, testLeafID})
		assert.Len(t, cache.keys(), 4)
	})

	t.Run("ShouldRetryWithoutTheCacheWhenASuperiorRolledItsKey", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		_, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)
		require.Equal(t, 5, s.f.Requests(""))

		s.im.RotateKey()
		s.f.AddEntity("https://rp2.example", testIntermediateID)

		chain, err := resolver.Resolve(t.Context(), "https://rp2.example")
		require.NoError(t, err)

		assert.Equal(t, s.f.Entity("https://rp2.example").Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 5+2+3, s.f.Requests(""))
		assert.Equal(t, s.im.Configuration(), cache.get(testIntermediateID, testIntermediateID))

		uncached := s.resolver(t, nil)

		s.ta.RotateKey()

		_, err = resolver.Resolve(t.Context(), "https://rp3.example")
		testAssertError(t, err, federation.ErrNotFound)

		s.f.AddEntity("https://rp3.example", testIntermediateID)

		_, err = resolver.Resolve(t.Context(), "https://rp3.example")
		require.NoError(t, err)

		_, err = uncached.Resolve(t.Context(), "https://rp3.example")
		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldRetryWithoutTheCacheWhenASuperiorMovedItsFetchEndpoint", func(t *testing.T) {
		testCases := []struct {
			name     string
			status   int
			served   bool
			expected *federation.Error
			requests int
		}{
			{"ShouldFetchFromTheNewEndpointWhenTheOldOneIsNotFound", http.StatusNotFound, true, nil, 6},
			{"ShouldFetchFromTheNewEndpointWhenTheOldOneIsUnavailable", http.StatusServiceUnavailable, true, nil, 0},
			{"ShouldRefuseWhenTheNewEndpointRefusesAndTheOldOneIsUnavailable", http.StatusServiceUnavailable, false, federation.ErrInvalidTrustChain, 0},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				s := testNewSimple(t)
				cache := &testCache{}

				resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

				_, err := resolver.Resolve(t.Context(), testLeafID)
				require.NoError(t, err)

				s.im.SetFetchEndpoint("https://fetch.example/moved")
				s.f.FailEndpoint(testIntermediateID+federationtest.FetchPath, tc.status)
				s.f.Handle("fetch.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					if !tc.served {
						rw.Header().Set("Content-Type", "application/json")
						rw.WriteHeader(http.StatusNotFound)

						_, _ = rw.Write([]byte(`{"error":"not_found"}`))

						return
					}

					testWriteStatement(rw, s.im.SubordinateStatement(r.URL.Query().Get("sub")))
				}))
				s.f.AddEntity("https://rp2.example", testIntermediateID)

				before := s.f.Requests("")

				chain, err := resolver.Resolve(t.Context(), "https://rp2.example")

				assert.Equal(t, 1, s.f.Requests("fetch.example"))

				if tc.requests != 0 {
					assert.Equal(t, tc.requests, s.f.Requests("")-before)
				}

				if tc.expected != nil {
					testAssertError(t, err, tc.expected)

					return
				}

				require.NoError(t, err)

				assert.Equal(t, s.f.Entity("https://rp2.example").Chain(testAnchorID), chain.Raw())
			})
		}
	})

	t.Run("ShouldResolveThroughEveryStepOfTheKeyRolloverOfATrustAnchor", func(t *testing.T) {
		s := testNewSimple(t)

		before := s.resolver(t, nil)

		resolves := func(resolver *federation.ChainResolver, expected bool) {
			t.Helper()

			_, err := resolver.Resolve(t.Context(), testLeafID)

			if expected {
				assert.NoError(t, err)
			} else {
				testAssertError(t, err, federation.ErrInvalidTrustChain)
			}
		}

		// Section 11.2 step 1.
		s.ta.AddKey()

		both := s.resolver(t, nil)

		require.Len(t, s.ta.TrustAnchor().Keys.Keys, 2)

		// Section 11.2 step 2.
		resolves(before, true)
		resolves(both, true)

		// Section 11.2 step 3.
		s.ta.SignWithNewKey()

		after := s.resolver(t, nil)

		resolves(before, false)
		resolves(both, true)
		resolves(after, true)

		// Section 11.2 step 4.
		s.ta.RemoveOldKeys()

		require.Len(t, s.ta.TrustAnchor().Keys.Keys, 1)

		resolves(before, false)
		resolves(both, true)
		resolves(after, true)
		resolves(s.resolver(t, nil), true)
	})

	t.Run("ShouldResolveThroughEveryStepOfTheKeyRolloverOfAnIntermediateWithTheCache", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		for i, step := range []func(){func() {}, s.im.AddKey, s.im.SignWithNewKey, s.im.RemoveOldKeys} {
			step()

			subject := s.f.AddEntity(fmt.Sprintf("https://step%d.example", i), testIntermediateID)

			chain, err := resolver.Resolve(t.Context(), subject.ID())
			require.NoError(t, err, "step %d", i)

			assert.Equal(t, testAnchorID, chain.TrustAnchor)
		}
	})

	t.Run("ShouldRefuseSubjectWhichTheSuperiorRemoved", func(t *testing.T) {
		s := testNewSimple(t)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		s.im.RemoveSubordinate(testLeafID)

		_, err = s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrInvalidTrustChain)
	})

	t.Run("ShouldReturnTemporarilyUnavailableWhenOnlyTheFetchEndpointFails", func(t *testing.T) {
		s := testNewSimple(t)

		s.f.FailEndpoint(testAnchorID+federationtest.FetchPath, http.StatusServiceUnavailable)

		_, err := s.resolver(t, nil).Resolve(t.Context(), testLeafID)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 2, s.f.Requests(testAnchorHost))
		assert.Equal(t, 1, s.f.Requests(testIntermediate))
	})

	t.Run("ShouldRetryWithoutTheCacheWithinMaxFetches", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		_, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache }).Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		s.im.RotateKey()
		s.f.AddEntity("https://rp2.example", testIntermediateID)

		before := s.f.Requests("")

		_, err = s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache, config.MaxFetches = cache, 4 }).Resolve(t.Context(), "https://rp2.example")

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Equal(t, 2, s.f.Requests("")-before)

		before = s.f.Requests("")

		chain, err := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache, config.MaxFetches = cache, 5 }).Resolve(t.Context(), "https://rp2.example")
		require.NoError(t, err)

		assert.Equal(t, s.f.Entity("https://rp2.example").Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 5, s.f.Requests("")-before)
	})

	t.Run("ShouldValidateStatementOfTheCacheWhichExpired", func(t *testing.T) {
		s := testNewSimple(t)
		cache := &testCache{}

		resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

		_, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		s.f.SetNow(s.f.Now().Add(2 * time.Hour))

		chain, err := resolver.Resolve(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, s.rp.Chain(testAnchorID), chain.Raw())
		assert.Equal(t, 10, s.f.Requests(""))
	})
}

func TestChainResolverEntityConfiguration(t *testing.T) {
	s := testNewSimple(t)

	cache := &testCache{}

	resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Cache = cache })

	testCases := []struct {
		name     string
		resolver *federation.ChainResolver
		id       string
		status   int
		requests int
		err      *federation.Error
	}{
		{name: "ShouldReturnEntityConfiguration", resolver: resolver, id: testLeafID, requests: 1},
		{name: "ShouldReportEntityConfigurationWhichIsNotPublished", resolver: resolver, id: testLeafID + "/none", requests: 1, err: federation.ErrNotFound},
		{name: "ShouldReportEndpointWhichIsUnavailable", resolver: resolver, id: testLeafID, status: http.StatusServiceUnavailable, requests: 1, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldRefuseIdentifierWithoutARequest", resolver: resolver, id: "http://" + testLeafHost, err: federation.ErrInvalidRequest},
		{name: "ShouldRefuseResolverWhichIsNil", id: testLeafID, err: federation.ErrServerError},
		{name: "ShouldRefuseResolverWhichWasNotMade", resolver: &federation.ChainResolver{}, id: testLeafID, err: federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s.f.Fail(testLeafHost, tc.status)

			defer s.f.Fail(testLeafHost, 0)

			before := s.f.Requests("")

			compact, err := tc.resolver.EntityConfiguration(t.Context(), tc.id)

			assert.Equal(t, tc.requests, s.f.Requests("")-before)
			assert.Empty(t, cache.keys())

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.Empty(t, compact)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, s.rp.Configuration(), compact)
		})
	}

	t.Run("ShouldReturnContextErrorWithoutACode", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())

		cancel()

		_, err := resolver.EntityConfiguration(ctx, testLeafID)

		var e *federation.Error

		require.ErrorIs(t, err, context.Canceled)
		assert.NotErrorAs(t, err, &e)
	})

	t.Run("ShouldReturnWhatTheEntityPublishesWithoutValidation", func(t *testing.T) {
		s.f.Handle(testLeafHost, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }))

		defer s.f.Handle(testLeafHost, nil)

		compact, err := resolver.EntityConfiguration(t.Context(), testLeafID)
		require.NoError(t, err)

		assert.Equal(t, "a.b.c", compact)
	})
}

func TestChainResolverOptions(t *testing.T) {
	s := testNewSimple(t)

	resolver := s.resolver(t, func(config *federation.ChainResolverConfig) { config.Options.ClockSkew = time.Minute })

	opts := resolver.Options()

	require.NotNil(t, opts)
	assert.Equal(t, time.Minute, opts.ClockSkew)
	assert.Equal(t, s.f.Now(), opts.Clock.Now())

	opts.ClockSkew = time.Hour

	assert.Equal(t, time.Minute, resolver.Options().ClockSkew)
	assert.Equal(t, &federation.Options{}, s.resolver(t, func(config *federation.ChainResolverConfig) { config.Options = nil }).Options())
	assert.Equal(t, &federation.Options{}, (*federation.ChainResolver)(nil).Options())
}

type testSimple struct {
	f  *federationtest.Federation
	ta *federationtest.Entity
	im *federationtest.Entity
	rp *federationtest.Entity
}

type testCache struct {
	mu      sync.Mutex
	entries map[[2]string]string
	gets    int
}

type testFetcher struct {
	parent context.Context
	cancel context.CancelFunc
}

type testRefusingFetcher struct {
	federation.Fetcher

	err error
}

func (f *testFetcher) EntityConfiguration(ctx context.Context, _ string) (compact string, err error) {
	<-ctx.Done()

	f.cancel()

	<-f.parent.Done()

	return "", ctx.Err()
}

func (f *testFetcher) SubordinateStatement(ctx context.Context, _, _, _ string) (compact string, err error) {
	return f.EntityConfiguration(ctx, "")
}

func (f *testRefusingFetcher) SubordinateStatement(_ context.Context, _, _, _ string) (compact string, err error) {
	return "", f.err
}

func testNewSimple(t *testing.T) (s *testSimple) {
	t.Helper()

	s = &testSimple{f: federationtest.New(t)}

	s.ta = s.f.AddEntity(testAnchorID)
	s.im = s.f.AddEntity(testIntermediateID, testAnchorID)
	s.rp = s.f.AddEntity(testLeafID, testIntermediateID)

	return s
}

func (s *testSimple) resolver(t *testing.T, mutate func(config *federation.ChainResolverConfig)) (resolver *federation.ChainResolver) {
	t.Helper()

	return testNewResolver(t, s.f, mutate, s.ta)
}

func testNewResolver(t *testing.T, f *federationtest.Federation, mutate func(config *federation.ChainResolverConfig), anchors ...*federationtest.Entity) (resolver *federation.ChainResolver) {
	t.Helper()

	config := federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: f.HTTPClient()}, Options: f.Options()}

	for _, anchor := range anchors {
		config.TrustAnchors = append(config.TrustAnchors, anchor.TrustAnchor())
	}

	if mutate != nil {
		mutate(&config)
	}

	resolver, err := federation.NewChainResolver(config)
	require.NoError(t, err)

	return resolver
}

func testSign(t *testing.T, entity *federationtest.Entity, claims map[string]any) (compact string) {
	t.Helper()

	compact, err := federation.Sign(context.Background(), entity.Signer(), federation.TypeEntityStatement, claims, nil)
	if err != nil {
		t.Errorf("the Entity Statement could not be signed: %v", err)
	}

	return compact
}

func testWriteStatement(rw http.ResponseWriter, compact string) {
	rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

	_, _ = rw.Write([]byte(compact))
}

func (c *testCache) Get(_ context.Context, issuer, subject string) (compact string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.gets++

	compact, ok = c.entries[[2]string{issuer, subject}]

	return compact, ok
}

func (c *testCache) Set(_ context.Context, issuer, subject, compact string, _ time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		c.entries = map[[2]string]string{}
	}

	c.entries[[2]string{issuer, subject}] = compact
}

func (c *testCache) get(issuer, subject string) (compact string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.entries[[2]string{issuer, subject}]
}

func (c *testCache) keys() (keys [][2]string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key := range c.entries {
		keys = append(keys, key)
	}

	slices.SortFunc(keys, func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})

	return keys
}

func testFetcherConfig(anchor federation.TrustAnchor, transport http.RoundTripper) (config federation.ChainResolverConfig) {
	return federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: &resilient.Client{HTTPClient: &http.Client{Transport: transport}}},
		TrustAnchors: []federation.TrustAnchor{anchor},
	}
}
