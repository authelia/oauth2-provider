// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestFederationIssuerTrustChain(t *testing.T) {
	testCases := []struct {
		name   string
		issuer string
		kid    string
		setup  func(provider *FederationIssuerTrustChain)
		anchor string
		err    error
		text   string
	}{
		{name: "ShouldResolve", issuer: testFederationIssuer},
		{name: "ShouldResolveRestricted", issuer: testFederationIssuer, setup: func(provider *FederationIssuerTrustChain) {
			provider.TrustAnchors = []string{testFederationOtherAnchor}
		}, anchor: testFederationOtherAnchor},
		{name: "ShouldRefuseUnknownEntity", issuer: "https://unknown.example.com", err: federation.ErrNotFound},
		{name: "ShouldRefuseInvalidIdentifier", issuer: "http://credential-issuer.example.com", err: federation.ErrInvalidRequest},
		{name: "ShouldRefuseWithoutResolver", issuer: testFederationIssuer, setup: func(provider *FederationIssuerTrustChain) {
			provider.Chains = nil
		}, err: errFederationNoChainResolver},
		{name: "ShouldRefuseWithoutEntityTypes", issuer: testFederationIssuer, setup: func(provider *FederationIssuerTrustChain) {
			provider.EntityTypes = nil
		}, text: "has no entity types"},
		{name: "ShouldRefuseUnpublishedKeyID", issuer: testFederationIssuer, kid: "issuer-2", text: "publishes no signing key with the 'kid' of the signer"},
		{name: "ShouldRefuseOtherEntityType", issuer: testFederationIssuer, setup: func(provider *FederationIssuerTrustChain) {
			provider.EntityTypes = []string{federation.EntityTypeOpenIDWalletProvider}
		}, text: "publishes no signing key with the 'kid' of the signer"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFederationIssuerFixture(t)
			provider := fixture.Provider()

			if tc.setup != nil {
				tc.setup(provider)
			}

			kid := tc.kid
			if kid == "" {
				kid = "issuer-1"
			}

			raw, expiresAt, err := provider.GetCredentialIssuerTrustChain(t.Context(), tc.issuer, kid)

			if tc.err != nil || tc.text != "" {
				assert.Nil(t, raw)
				assert.Zero(t, expiresAt)

				if tc.err != nil {
					assert.ErrorIs(t, err, tc.err)
				}

				if tc.text != "" {
					assert.ErrorContains(t, err, tc.text)
				}

				return
			}

			require.NoError(t, err)

			chain, err := fixture.chains.ValidateTrustChain(raw, federation.WithClock(fixture.harness.clock))
			require.NoError(t, err)

			assert.Equal(t, testFederationIssuer, chain.Subject)
			assert.Equal(t, chain.ExpiresAt, expiresAt)

			if tc.anchor != "" {
				assert.Equal(t, tc.anchor, chain.TrustAnchor)
			}
		})
	}
}

func TestFederationIssuerTrustChain_Memoise(t *testing.T) {
	fixture := newFederationIssuerFixture(t)
	provider := fixture.Provider()
	start := fixture.harness.clock.now

	first, firstExpiresAt, ferr := provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-1")
	resolved := fixture.federation.Requests("")

	fixture.harness.clock.now = start.Add(30 * time.Minute)

	kept, keptExpiresAt, kerr := provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-1")
	afterKept := fixture.federation.Requests("")

	_, _, oerr := provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-2")
	afterOther := fixture.federation.Requests("")

	fixture.harness.clock.now = start.Add(federationtest.DefaultLifetime - 30*time.Second)

	refreshed, _, rerr := provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-1")
	afterRefresh := fixture.federation.Requests("")

	assert.NoError(t, ferr)
	assert.NoError(t, kerr)
	assert.Error(t, oerr)
	assert.NoError(t, rerr)
	assert.NotZero(t, resolved)
	assert.Equal(t, first, kept)
	assert.Equal(t, firstExpiresAt, keptExpiresAt)
	assert.Equal(t, resolved, afterKept)
	assert.Greater(t, afterOther, afterKept)
	assert.Greater(t, afterRefresh, afterOther)
	assert.Equal(t, first, refreshed)
}

func TestFederationIssuerTrustChain_Concurrent(t *testing.T) {
	fixture := newFederationIssuerFixture(t)
	provider := fixture.Provider()

	const callers = 8

	var wg sync.WaitGroup

	results := make([][]string, callers)
	errs := make([]error, callers)

	for i := range callers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			results[i], _, errs[i] = provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-1")
		}()
	}

	wg.Wait()

	kept, _, kerr := provider.GetCredentialIssuerTrustChain(t.Context(), testFederationIssuer, "issuer-1")

	for i := range callers {
		assert.NoError(t, errs[i])
		assert.Equal(t, kept, results[i])
	}

	assert.NoError(t, kerr)
}

func TestFederationIssuerTrustChain_ResolveWithoutLock(t *testing.T) {
	fixture := newFederationIssuerFixture(t)
	fetcher := &blockingFetcher{Fetcher: fixture.fetcher, entered: make(chan struct{}), release: make(chan struct{})}
	fetcher.block.Store(true)

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{Fetcher: fetcher, TrustAnchors: fixture.anchors, Options: fixture.federation.Options()})
	require.NoError(t, err)

	provider := fixture.Provider()
	provider.Chains = chains

	blocked := make(chan error, 1)

	go func() {
		_, _, berr := provider.GetCredentialIssuerTrustChain(context.Background(), testFederationIssuer, "issuer-1")
		blocked <- berr
	}()

	<-fetcher.entered

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	cancelled := make(chan error, 1)

	go func() {
		_, _, cerr := provider.GetCredentialIssuerTrustChain(ctx, testFederationIssuer, "issuer-1")
		cancelled <- cerr
	}()

	var cerr error

	select {
	case cerr = <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled request waited behind a resolution in progress")
	}

	fetcher.block.Store(false)
	close(fetcher.release)

	berr := <-blocked

	assert.ErrorIs(t, cerr, context.Canceled)
	assert.NoError(t, berr)
}

type blockingFetcher struct {
	federation.Fetcher

	block   atomic.Bool
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (f *blockingFetcher) EntityConfiguration(ctx context.Context, id string) (string, error) {
	if err := f.wait(ctx); err != nil {
		return "", err
	}

	return f.Fetcher.EntityConfiguration(ctx, id)
}

func (f *blockingFetcher) SubordinateStatement(ctx context.Context, issuer, endpoint, subject string) (string, error) {
	if err := f.wait(ctx); err != nil {
		return "", err
	}

	return f.Fetcher.SubordinateStatement(ctx, issuer, endpoint, subject)
}

func (f *blockingFetcher) wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if !f.block.Load() {
		return nil
	}

	f.once.Do(func() { close(f.entered) })

	select {
	case <-f.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type federationIssuerFixture struct {
	harness    *testKeyAttestationHarness
	federation *federationtest.Federation
	chains     *federation.ChainResolver
	fetcher    federation.Fetcher
	anchors    []federation.TrustAnchor
}

func newFederationIssuerFixture(t *testing.T) *federationIssuerFixture {
	t.Helper()

	h := newTestKeyAttestationHarness(t)

	f := federationtest.New(t)
	f.SetNow(h.clock.now)

	anchor := f.AddEntity(testFederationAnchor)
	other := f.AddEntity(testFederationOtherAnchor)

	issuer := f.AddEntity(testFederationIssuer, testFederationAnchor, testFederationOtherAnchor)

	signing := newTestProofKey(t, elliptic.P256())

	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &signing.PublicKey, KeyID: "issuer-1", Algorithm: string(jose.ES256), Use: "sig"}}})
	require.NoError(t, err)

	var jwks map[string]any

	require.NoError(t, json.Unmarshal(raw, &jwks))

	issuer.SetMetadata(federation.Metadata{
		federation.EntityTypeFederationEntity:       {},
		federation.EntityTypeOpenIDCredentialIssuer: {"jwks": jwks},
	})

	fetcher := &federation.HTTPFetcher{Client: f.HTTPClient()}
	anchors := []federation.TrustAnchor{anchor.TrustAnchor(), other.TrustAnchor()}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      fetcher,
		TrustAnchors: anchors,
		Options:      f.Options(),
	})
	require.NoError(t, err)

	return &federationIssuerFixture{harness: h, federation: f, chains: chains, fetcher: fetcher, anchors: anchors}
}

func (f *federationIssuerFixture) Provider() *FederationIssuerTrustChain {
	return &FederationIssuerTrustChain{Chains: f.chains, EntityTypes: []string{federation.EntityTypeOpenIDCredentialIssuer}, Clock: f.harness.config}
}
