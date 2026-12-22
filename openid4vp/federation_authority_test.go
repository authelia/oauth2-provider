// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

func TestFederationAuthorityMatcher(t *testing.T) {
	testCases := []struct {
		name     string
		values   []string
		mutate   func(fixture *federationAuthorityFixture, matcher *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential)
		expected bool
		err      error
	}{
		{name: "ShouldMatchTrustAnchor", values: []string{testFederationAnchor}, expected: true},
		{name: "ShouldMatchIntermediate", values: []string{testFederationIntermediate}, expected: true},
		{name: "ShouldMatchSubject", values: []string{testFederationIssuer}, expected: true},
		{name: "ShouldMatchAfterInvalidValue", values: []string{"not an entity identifier", testFederationAnchor}, expected: true},
		{name: "ShouldMatchJSONWebKey", values: []string{testFederationAnchor}, mutate: func(fixture *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential) {
			credential.IssuerKey = &jose.JSONWebKey{Key: fixture.key.Public().Key}
		}, expected: true},
		{name: "ShouldNotMatchUnrelatedTrustAnchor", values: []string{testFederationOtherAnchor}},
		{name: "ShouldNotMatchUnknownEntity", values: []string{"https://unknown.example.com"}},
		{name: "ShouldNotMatchKeyAbsentFromJWKS", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential) {
			credential.IssuerKey = newTestKey(t).Public()
		}},
		{name: "ShouldNotMatchOtherEntityType", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, matcher *openid4vp.FederationAuthorityMatcher, _ *dcql.Credential) {
			matcher.EntityTypes = []string{federation.EntityTypeOpenIDCredentialVerifier}
		}},
		{name: "ShouldNotMatchWithoutEntityTypes", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, matcher *openid4vp.FederationAuthorityMatcher, _ *dcql.Credential) {
			matcher.EntityTypes = nil
		}},
		{name: "ShouldNotMatchIssuerOutsideFederation", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential) {
			credential.Issuer = "did:example:123"
		}},
		{name: "ShouldNotMatchWithoutIssuer", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential) {
			credential.Issuer = ""
		}},
		{name: "ShouldNotMatchWithoutIssuerKey", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, credential *dcql.Credential) {
			credential.IssuerKey = nil
		}},
		{name: "ShouldNotMatchExpiredTrustChain", values: []string{testFederationAnchor}, mutate: func(fixture *federationAuthorityFixture, matcher *openid4vp.FederationAuthorityMatcher, _ *dcql.Credential) {
			matcher.Clock = federationClock{now: fixture.federation.Now().Add(2 * time.Hour)}
		}},
		{name: "ShouldFailUnavailableFederation", values: []string{testFederationAnchor}, mutate: func(fixture *federationAuthorityFixture, _ *openid4vp.FederationAuthorityMatcher, _ *dcql.Credential) {
			fixture.federation.Fail("issuer.example.com", http.StatusServiceUnavailable)
		}, err: federation.ErrTemporarilyUnavailable},
		{name: "ShouldFailWithoutResolver", values: []string{testFederationAnchor}, mutate: func(_ *federationAuthorityFixture, matcher *openid4vp.FederationAuthorityMatcher, _ *dcql.Credential) {
			matcher.Chains = nil
		}, err: openid4vp.ErrInvalidConfig},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFederationAuthorityFixture(t)
			matcher := fixture.Matcher()
			credential := &dcql.Credential{Issuer: testFederationIssuer, IssuerKey: fixture.key.Public().Key}

			if tc.mutate != nil {
				tc.mutate(fixture, matcher, credential)
			}

			matched, err := matcher.MatchAuthority(t.Context(), tc.values, credential)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, matched)
		})
	}
}

func TestFederationAuthorityMatcher_NilCredential(t *testing.T) {
	fixture := newFederationAuthorityFixture(t)

	matched, err := fixture.Matcher().MatchAuthority(t.Context(), []string{testFederationAnchor}, nil)

	assert.NoError(t, err)
	assert.False(t, matched)
}

func TestValidateVPToken_TrustedAuthoritiesFederation(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			capture := &captureAuthorityMatcher{matched: true}

			var wallet *testWallet

			fixture := newTokenFixtureWithWallet(t, store, func(config *openid4vp.Config, w *testWallet) {
				wallet = w
				config.Authorities = map[string]dcql.AuthorityMatcher{dcql.AuthorityTypeOpenIDFederation: capture}
			}, newPIDQuery())

			fixture.Transaction.Query.Credentials[0].TrustedAuthorities = []dcql.TrustedAuthoritiesQuery{{Type: dcql.AuthorityTypeOpenIDFederation, Values: []string{testFederationAnchor}}}

			credential := fixture.Wallet.PID()
			credential.Claims["iss"] = testFederationIssuer

			presentation := fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

			require.NoError(t, err)
			require.NotNil(t, capture.credential)

			assert.Len(t, outcome.Presentations["pid"], 1)
			assert.Equal(t, []string{testFederationAnchor}, capture.values)
			assert.Equal(t, testFederationIssuer, capture.credential.Issuer)
			assert.Equal(t, wallet.Issuer.LeafKey.Public(), capture.credential.IssuerKey)
		})
	}
}

type federationClock struct {
	now time.Time
}

func (c federationClock) Now() time.Time {
	return c.now
}

func (c federationClock) NowUTC() time.Time {
	return c.now.UTC()
}

func (c federationClock) GetClock(_ context.Context) clock.Clock {
	return c
}

type captureAuthorityMatcher struct {
	matched    bool
	values     []string
	credential *dcql.Credential
}

func (m *captureAuthorityMatcher) MatchAuthority(_ context.Context, values []string, credential *dcql.Credential) (bool, error) {
	m.values, m.credential = values, credential

	return m.matched, nil
}

type federationAuthorityFixture struct {
	federation *federationtest.Federation
	chains     *federation.ChainResolver
	key        *jose.JSONWebKey
}

func newFederationAuthorityFixture(t *testing.T) *federationAuthorityFixture {
	t.Helper()

	f := federationtest.New(t)

	anchor := f.AddEntity(testFederationAnchor)
	other := f.AddEntity(testFederationOtherAnchor)

	f.AddEntity(testFederationIntermediate, testFederationAnchor)

	issuer := f.AddEntity(testFederationIssuer, testFederationIntermediate)

	private := newTestKey(t)
	key := &jose.JSONWebKey{Key: private, KeyID: "issuer-key", Algorithm: string(jose.ES256), Use: "sig"}

	issuer.SetMetadata(federation.Metadata{
		federation.EntityTypeFederationEntity:       {},
		federation.EntityTypeOpenIDCredentialIssuer: {"jwks": testPublicJWKS(t, key)},
	})

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{anchor.TrustAnchor(), other.TrustAnchor()},
		Options:      f.Options(),
	})
	require.NoError(t, err)

	return &federationAuthorityFixture{federation: f, chains: chains, key: key}
}

func (f *federationAuthorityFixture) Matcher() *openid4vp.FederationAuthorityMatcher {
	return &openid4vp.FederationAuthorityMatcher{
		Chains:      f.chains,
		EntityTypes: []string{federation.EntityTypeOpenIDCredentialIssuer},
		Clock:       federationClock{now: f.federation.Now()},
	}
}

func testPublicJWKS(t *testing.T, keys ...*jose.JSONWebKey) map[string]any {
	t.Helper()

	set := jose.JSONWebKeySet{}

	for _, key := range keys {
		set.Keys = append(set.Keys, key.Public())
	}

	raw, err := json.Marshal(set)
	require.NoError(t, err)

	var value map[string]any

	require.NoError(t, json.Unmarshal(raw, &value))

	return value
}
