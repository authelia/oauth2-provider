// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestKeyAttestation_FederationResolver(t *testing.T) {
	errRefused := errors.New("wallet provider is not certified")

	testCases := []struct {
		name   string
		header func(fixture *federationAttestationFixture, header map[string]any)
		key    func(fixture *federationAttestationFixture) *ecdsa.PrivateKey
		setup  func(fixture *federationAttestationFixture, resolver *FederationKeyAttestationResolver)
		claims func(claims map[string]any)
		err    error
		debug  string
	}{
		{name: "ShouldResolve"},
		{name: "ShouldPreferCertificateChain", header: func(fixture *federationAttestationFixture, header map[string]any) {
			header["x5c"] = testX5C(fixture.harness.pki.leaf)
		}, key: func(fixture *federationAttestationFixture) *ecdsa.PrivateKey {
			return fixture.harness.pki.leafKey.(*ecdsa.PrivateKey)
		}},
		{name: "ShouldPreferCertificateChainOverInvalidTrustChain", header: func(fixture *federationAttestationFixture, header map[string]any) {
			header["x5c"] = testX5C(fixture.harness.pki.leaf)
			header["trust_chain"] = []any{"not a statement"}
		}, key: func(fixture *federationAttestationFixture) *ecdsa.PrivateKey {
			return fixture.harness.pki.leafKey.(*ecdsa.PrivateKey)
		}},
		{name: "ShouldResolveWithoutIssuer", claims: func(claims map[string]any) {
			delete(claims, "iss")
		}},
		{name: "ShouldRefuseIssuerOtherThanSubject", claims: func(claims map[string]any) {
			claims["iss"] = testFederationIssuer
		}, debug: "'iss' claim is not the subject of its trust chain"},
		{name: "ShouldRefuseNonStringIssuer", claims: func(claims map[string]any) {
			claims["iss"] = 1
		}, debug: "'iss' claim is not the subject of its trust chain"},
		{name: "ShouldRefuseWithoutKeyID", header: func(_ *federationAttestationFixture, header map[string]any) {
			delete(header, "kid")
		}, debug: "without a 'kid' header"},
		{name: "ShouldRefuseUnknownKeyID", header: func(_ *federationAttestationFixture, header map[string]any) {
			header["kid"] = "wp-2"
		}, debug: "publishes no signing key with the 'kid' header"},
		{name: "ShouldRefuseWithoutTrustChain", header: func(_ *federationAttestationFixture, header map[string]any) {
			delete(header, "trust_chain")
		}, debug: "no 'trust_chain' header"},
		{name: "ShouldRefuseEmptyTrustChain", header: func(_ *federationAttestationFixture, header map[string]any) {
			header["trust_chain"] = []any{}
		}, debug: "no 'trust_chain' header"},
		{name: "ShouldRefuseTrustChainOfStrings", header: func(_ *federationAttestationFixture, header map[string]any) {
			header["trust_chain"] = []any{1}
		}, debug: "not an array of strings"},
		{name: "ShouldRefuseOtherSigningKey", key: func(_ *federationAttestationFixture) *ecdsa.PrivateKey {
			return newTestProofKey(t, elliptic.P256())
		}, err: x5c.ErrSignature},
		{name: "ShouldRefuseOtherEntityType", setup: func(_ *federationAttestationFixture, resolver *FederationKeyAttestationResolver) {
			resolver.EntityTypes = []string{federation.EntityTypeOpenIDCredentialIssuer}
		}, debug: "publishes no signing key"},
		{name: "ShouldRefuseUntrustedAnchor", setup: func(fixture *federationAttestationFixture, resolver *FederationKeyAttestationResolver) {
			resolver.Chains = fixture.resolver(t, fixture.federation.Entity(testFederationOtherAnchor))
		}, debug: "trust chain is not valid"},
		{name: "ShouldRefuseExpiredTrustChain", setup: func(fixture *federationAttestationFixture, _ *FederationKeyAttestationResolver) {
			fixture.federation.SetNow(fixture.harness.clock.now.Add(-2 * time.Hour))
			fixture.chain = fixture.federation.Entity(testFederationWalletProvider).Chain(testFederationAnchor)
		}, debug: "trust chain is not valid"},
		{name: "ShouldRefuseByAccept", setup: func(_ *federationAttestationFixture, resolver *FederationKeyAttestationResolver) {
			resolver.Accept = func(_ context.Context, _ oauth2.Client, _ *federation.TrustChain) error { return errRefused }
		}, err: errRefused},
		{name: "ShouldRefuseWithoutResolver", setup: func(_ *federationAttestationFixture, resolver *FederationKeyAttestationResolver) {
			resolver.Chains = nil
		}, debug: "has no chain resolver"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFederationAttestationFixture(t)
			resolver := fixture.Resolver()

			var accepted *federation.TrustChain

			resolver.Accept = func(_ context.Context, client oauth2.Client, chain *federation.TrustChain) error {
				assert.Equal(t, "wallet", client.GetID())

				accepted = chain

				return nil
			}

			if tc.setup != nil {
				tc.setup(fixture, resolver)
			}

			fixture.harness.config.CredentialIssuer.KeyAttestations.Resolver = resolver

			header := map[string]any{"typ": "key-attestation+jwt", "alg": "ES256", "kid": "wp-1", "trust_chain": fixture.chain}

			if tc.header != nil {
				tc.header(fixture, header)
			}

			key := fixture.signing
			if tc.key != nil {
				key = tc.key(fixture)
			}

			result, err := fixture.harness.validate(oauth2.CredentialProofTypeJWT, mintTestJWS(t, key, header, fixture.harness.claims(tc.claims)))

			switch {
			case tc.err == nil && tc.debug == "":
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				require.Len(t, result.Attestations, 1)

				if tc.header == nil && tc.claims == nil {
					assert.Nil(t, result.Attestations[0].Chain)
					require.NotNil(t, accepted)
					assert.Equal(t, testFederationWalletProvider, accepted.Subject)
					assert.Equal(t, testFederationAnchor, accepted.TrustAnchor)
				}
			default:
				assert.Nil(t, result)
				assert.ErrorIs(t, err, oauth2.ErrInvalidProof)

				if tc.err != nil {
					assert.ErrorIs(t, err, tc.err)
				}

				if tc.debug != "" {
					assert.Contains(t, oauth2.ErrorToRFC6749Error(err).Debug(), tc.debug)
				}
			}
		})
	}
}

func TestKeyProof_TrustChainRefused(t *testing.T) {
	h := newTestKeyAttestationHarness(t)

	result, err := h.strategy.ValidateCredentialProofs(t.Context(), h.client, h.configuration(), jwtProofs(h.proof(h.holder, "", map[string]any{"trust_chain": []any{"eyJ"}})))

	assert.Nil(t, result)
	assert.ErrorIs(t, err, oauth2.ErrInvalidProof)
}

type federationAttestationFixture struct {
	harness    *testKeyAttestationHarness
	federation *federationtest.Federation
	signing    *ecdsa.PrivateKey
	chain      []string
}

func newFederationAttestationFixture(t *testing.T) *federationAttestationFixture {
	t.Helper()

	h := newTestKeyAttestationHarness(t)

	f := federationtest.New(t)
	f.SetNow(h.clock.now)

	f.AddEntity(testFederationAnchor)
	f.AddEntity(testFederationOtherAnchor)

	provider := f.AddEntity(testFederationWalletProvider, testFederationAnchor)

	signing := newTestProofKey(t, elliptic.P256())

	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &signing.PublicKey, KeyID: "wp-1", Algorithm: string(jose.ES256), Use: "sig"}}})
	require.NoError(t, err)

	var jwks map[string]any

	require.NoError(t, json.Unmarshal(raw, &jwks))

	provider.SetMetadata(federation.Metadata{
		federation.EntityTypeFederationEntity:     {},
		federation.EntityTypeOpenIDWalletProvider: {"jwks": jwks},
	})

	return &federationAttestationFixture{harness: h, federation: f, signing: signing, chain: provider.Chain(testFederationAnchor)}
}

func (f *federationAttestationFixture) Resolver() *FederationKeyAttestationResolver {
	return &FederationKeyAttestationResolver{
		Chains:      f.resolver(f.harness.t, f.federation.Entity(testFederationAnchor)),
		EntityTypes: []string{federation.EntityTypeOpenIDWalletProvider},
		Clock:       f.harness.config,
	}
}

func (f *federationAttestationFixture) resolver(t *testing.T, anchors ...*federationtest.Entity) *federation.ChainResolver {
	t.Helper()

	config := federation.ChainResolverConfig{Fetcher: &federation.HTTPFetcher{Client: f.federation.HTTPClient()}, Options: f.federation.Options()}

	for _, anchor := range anchors {
		config.TrustAnchors = append(config.TrustAnchors, anchor.TrustAnchor())
	}

	chains, err := federation.NewChainResolver(config)
	require.NoError(t, err)

	return chains
}
