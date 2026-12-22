// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestOpenIDFederationTrustChainContext(t *testing.T) {
	t.Run("ShouldReturnNilWithoutTheValue", func(t *testing.T) {
		chain, peer := OpenIDFederationTrustChainFromContext(t.Context())

		assert.Nil(t, chain)
		assert.Nil(t, peer)
	})

	t.Run("ShouldRoundTripBothChains", func(t *testing.T) {
		ctx := WithOpenIDFederationTrustChain(t.Context(), []string{"a", "b", "c"}, []string{"d", "e"})

		chain, peer := OpenIDFederationTrustChainFromContext(ctx)

		assert.Equal(t, []string{"a", "b", "c"}, chain)
		assert.Equal(t, []string{"d", "e"}, peer)
	})

	t.Run("ShouldRoundTripOneChain", func(t *testing.T) {
		chain, peer := OpenIDFederationTrustChainFromContext(WithOpenIDFederationTrustChain(t.Context(), []string{"a"}, nil))

		assert.Equal(t, []string{"a"}, chain)
		assert.Nil(t, peer)

		chain, peer = OpenIDFederationTrustChainFromContext(WithOpenIDFederationTrustChain(t.Context(), nil, []string{"d"}))

		assert.Nil(t, chain)
		assert.Equal(t, []string{"d"}, peer)
	})

	t.Run("ShouldReturnNilForEmptyChains", func(t *testing.T) {
		chain, peer := OpenIDFederationTrustChainFromContext(WithOpenIDFederationTrustChain(t.Context(), []string{}, []string{}))

		assert.Nil(t, chain)
		assert.Nil(t, peer)
	})

	t.Run("ShouldCopyWhatGoesIn", func(t *testing.T) {
		in, inPeer := []string{"a", "b"}, []string{"d"}

		ctx := WithOpenIDFederationTrustChain(t.Context(), in, inPeer)

		in[0], inPeer[0] = "x", "y"

		chain, peer := OpenIDFederationTrustChainFromContext(ctx)

		assert.Equal(t, []string{"a", "b"}, chain)
		assert.Equal(t, []string{"d"}, peer)
	})

	t.Run("ShouldCopyWhatComesOut", func(t *testing.T) {
		ctx := WithOpenIDFederationTrustChain(t.Context(), []string{"a", "b"}, []string{"d"})

		chain, peer := OpenIDFederationTrustChainFromContext(ctx)

		chain[0], peer[0] = "x", "y"

		_ = append(chain[:1], "z")

		chain, peer = OpenIDFederationTrustChainFromContext(ctx)

		assert.Equal(t, []string{"a", "b"}, chain)
		assert.Equal(t, []string{"d"}, peer)
	})

	t.Run("ShouldReplaceAnEarlierValue", func(t *testing.T) {
		outer := WithOpenIDFederationTrustChain(t.Context(), []string{"a"}, []string{"d"})
		inner := WithOpenIDFederationTrustChain(outer, []string{"b"}, nil)

		chain, peer := OpenIDFederationTrustChainFromContext(inner)

		assert.Equal(t, []string{"b"}, chain)
		assert.Nil(t, peer)

		chain, peer = OpenIDFederationTrustChainFromContext(outer)

		assert.Equal(t, []string{"a"}, chain)
		assert.Equal(t, []string{"d"}, peer)
	})

	t.Run("ShouldNotReadAValueStoredUnderAnotherKey", func(t *testing.T) {
		ctx := context.WithValue(t.Context(), ContextKey("openIDFederationTrustChain"), []string{"a"})

		chain, peer := OpenIDFederationTrustChainFromContext(ctx)

		assert.Nil(t, chain)
		assert.Nil(t, peer)
	})
}

func TestOpenIDFederationRegistrationJSON(t *testing.T) {
	zone := time.FixedZone("", 10*60*60)

	testCases := []struct {
		name string
		have OpenIDFederationRegistration
	}{
		{"ShouldRoundTripTheZeroValue", OpenIDFederationRegistration{}},
		{
			"ShouldRoundTripEveryMember",
			OpenIDFederationRegistration{
				ID:               "https://rp.example",
				RegistrationType: OpenIDFederationRegistrationTypeAutomatic,
				TrustAnchor:      "https://ta.example",
				TrustChain:       []string{"a.b.c", "d.e.f", "g.h.i"},
				Metadata: &ClientRegistrationMetadata{
					RedirectURIs:            []string{"https://rp.example/cb"},
					TokenEndpointAuthMethod: "private_key_jwt",
					GrantTypes:              []string{"authorization_code"},
					JSONWebKeysURI:          "https://rp.example/jwks.json",
				},
				Domain:       "rp.example",
				IssuedAt:     time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC),
				RequestedAt:  time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC),
				RegisteredAt: time.Date(2026, 12, 13, 1, 2, 4, 123456789, time.UTC),
				ExpiresAt:    time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC),

				ClientSecretDigest: "digest",
			},
		},
		{
			"ShouldRoundTripAnExplicitRegistrationWithAnEmptyChain",
			OpenIDFederationRegistration{
				ID:               "https://rp.example/a",
				RegistrationType: OpenIDFederationRegistrationTypeExplicit,
				TrustChain:       []string{},
				Metadata:         &ClientRegistrationMetadata{},
				ExpiresAt:        time.Date(2026, 12, 14, 1, 2, 3, 0, zone),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(&tc.have)
			require.NoError(t, err)

			var actual OpenIDFederationRegistration

			require.NoError(t, json.Unmarshal(data, &actual))

			assert.Equal(t, tc.have.ID, actual.ID)
			assert.Equal(t, tc.have.RegistrationType, actual.RegistrationType)
			assert.Equal(t, tc.have.TrustAnchor, actual.TrustAnchor)
			assert.Equal(t, tc.have.TrustChain, actual.TrustChain)
			assert.Equal(t, tc.have.Metadata, actual.Metadata)
			assert.Equal(t, tc.have.Domain, actual.Domain)
			assert.Equal(t, tc.have.ClientSecretDigest, actual.ClientSecretDigest)
			assert.True(t, tc.have.IssuedAt.Equal(actual.IssuedAt))
			assert.True(t, tc.have.RequestedAt.Equal(actual.RequestedAt))
			assert.True(t, tc.have.RegisteredAt.Equal(actual.RegisteredAt))
			assert.True(t, tc.have.ExpiresAt.Equal(actual.ExpiresAt))
			assert.Equal(t, tc.have.IssuedAt.IsZero(), actual.IssuedAt.IsZero())
			assert.Equal(t, tc.have.RegisteredAt.IsZero(), actual.RegisteredAt.IsZero())
			assert.Equal(t, tc.have.ExpiresAt.IsZero(), actual.ExpiresAt.IsZero())

			again, err := json.Marshal(&actual)
			require.NoError(t, err)

			assert.JSONEq(t, string(data), string(again))
		})
	}

	t.Run("ShouldUseTheMemberNames", func(t *testing.T) {
		data, err := json.Marshal(&testCases[1].have)
		require.NoError(t, err)

		var members map[string]json.RawMessage

		require.NoError(t, json.Unmarshal(data, &members))

		names := make([]string, 0, len(members))

		for name := range members {
			names = append(names, name)
		}

		assert.ElementsMatch(t, []string{"id", "registration_type", "trust_anchor", "trust_chain", "metadata", "domain", "issued_at", "requested_at", "registered_at", "expires_at", "version", "client_secret_digest"}, names)
	})
}

func TestOpenIDFederationErrors(t *testing.T) {
	testCases := []struct {
		name   string
		have   *RFC6749Error
		code   string
		status int
	}{
		{"ShouldDefineInvalidTrustChain", ErrInvalidTrustChain, "invalid_trust_chain", http.StatusBadRequest},
		{"ShouldDefineInvalidTrustAnchor", ErrInvalidTrustAnchor, "invalid_trust_anchor", http.StatusNotFound},
		{"ShouldDefineInvalidMetadata", ErrInvalidMetadata, "invalid_metadata", http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.code, tc.have.ErrorField)
			assert.Equal(t, tc.status, tc.have.CodeField)
			assert.NotEmpty(t, tc.have.DescriptionField)

			assert.False(t, IsOutermostError(tc.have, ErrNotFound))
			assert.False(t, IsOutermostError(tc.have, ErrInvalidClientMetadata))
			assert.True(t, IsOutermostError(tc.have.WithDebug("debug"), tc.have))

			for _, other := range testCases {
				assert.Equal(t, other.have == tc.have, IsOutermostError(tc.have, other.have))
			}
		})
	}
}

func TestOpenIDFederationConfig(t *testing.T) {
	t.Run("ShouldHaveNoDefaults", func(t *testing.T) {
		config := &Config{}

		assert.Nil(t, config.GetOpenIDFederationClientResolver(t.Context()))
		assert.Nil(t, config.GetOpenIDFederationHTTPClient(t.Context()))
		assert.Nil(t, config.GetOpenIDFederationJWKSFetcherStrategy(t.Context()))
		assert.Nil(t, config.GetOpenIDFederationClientRegistrationTypes(t.Context()))
		assert.Nil(t, config.GetOpenIDFederationMetadata(t.Context()))
		assert.Nil(t, config.GetOpenIDFederationReservedIdentifiers(t.Context()))
		assert.Empty(t, config.GetEndpointURLs(t.Context()).FederationRegistration)
	})

	t.Run("ShouldReturnTheFields", func(t *testing.T) {
		resolver := &stubFederationResolver{}
		client := retryablehttp.NewClient()
		strategy := NewDefaultJWKSFetcherStrategy()
		metadata := &OpenIDFederationMetadata{OrganizationName: "Example"}

		config := &Config{
			EndpointURLs:                            EndpointURLs{FederationRegistration: "https://as.example.com/federation/registration"},
			OpenIDFederationClientResolver:          resolver,
			OpenIDFederationHTTPClient:              client,
			OpenIDFederationJWKSFetcherStrategy:     strategy,
			OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic, OpenIDFederationRegistrationTypeExplicit},
			OpenIDFederationMetadata:                metadata,
			OpenIDFederationReservedIdentifiers:     []string{"https://ta.example"},
		}

		assert.Same(t, resolver, config.GetOpenIDFederationClientResolver(t.Context()))
		assert.Same(t, client, config.GetOpenIDFederationHTTPClient(t.Context()))
		assert.Same(t, strategy, config.GetOpenIDFederationJWKSFetcherStrategy(t.Context()))
		assert.Equal(t, []string{"automatic", "explicit"}, config.GetOpenIDFederationClientRegistrationTypes(t.Context()))
		assert.Same(t, metadata, config.GetOpenIDFederationMetadata(t.Context()))
		assert.Equal(t, []string{"https://ta.example"}, config.GetOpenIDFederationReservedIdentifiers(t.Context()))
		assert.Equal(t, "https://as.example.com/federation/registration", config.GetEndpointURLs(t.Context()).FederationRegistration)
	})

	t.Run("ShouldImplementTheProviders", func(t *testing.T) {
		var config any = &Config{}

		_, ok := config.(OpenIDFederationConfigProvider)
		assert.True(t, ok)

		_, ok = config.(OpenIDFederationReservedIdentifiersProvider)
		assert.True(t, ok)
	})

	t.Run("ShouldNameTheRegistrationTypes", func(t *testing.T) {
		assert.Equal(t, "automatic", OpenIDFederationRegistrationTypeAutomatic)
		assert.Equal(t, "explicit", OpenIDFederationRegistrationTypeExplicit)
		assert.Equal(t, "federation_registration_endpoint", consts.DiscoveryFederationRegistrationEndpoint)
	})

	t.Run("ShouldNotExposeTheFederationRegistrationEndpointByName", func(t *testing.T) {
		urls := EndpointURLs{FederationRegistration: "https://as.example.com/federation/registration"}

		for _, name := range []EndpointName{EndpointToken, EndpointRevocation, EndpointIntrospection, EndpointPushedAuthorizationRequest, EndpointDeviceAuthorization, EndpointUserInfo, EndpointRegistration, EndpointEndSession, EndpointBackChannelAuthentication} {
			assert.Empty(t, urls.URLs(name))
		}
	})
}

func TestOpenIDFederationClientInterface(t *testing.T) {
	var client Client = newStubFederationClient("https://rp.example", OpenIDFederationRegistrationTypeExplicit)

	federation, ok := client.(OpenIDFederationClient)

	require.True(t, ok)
	assert.Equal(t, OpenIDFederationRegistrationTypeExplicit, federation.GetOpenIDFederationRegistrationType())
	assert.Equal(t, OpenIDFederationRegistrationTypeExplicit, jwt.OpenIDFederationRegistrationType(client))
	assert.False(t, jwt.IsClientIDMetadataDocumentClient(client))
}
