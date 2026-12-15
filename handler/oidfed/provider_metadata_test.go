// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/oidfed"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	testProviderHost   = "op.example"
	testProviderID     = "https://" + testProviderHost
	testProviderAnchor = "https://ta.example"
)

func TestProviderMetadata(t *testing.T) {
	provider := newTestAuthorizationServer(testProviderID)

	document, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, document.SignedMetadata)

	signed := document.SignedMetadata

	t.Run("ShouldBeTheDocumentWithoutSignedMetadata", func(t *testing.T) {
		actual, err := oidfed.ProviderMetadata(document)
		require.NoError(t, err)

		assertIsDocument(t, document, actual)
		assert.Equal(t, signed, document.SignedMetadata)
		assert.Equal(t, []any{"automatic", "explicit"}, actual["client_registration_types_supported"])
		assert.Equal(t, testProviderID+"/register", actual["federation_registration_endpoint"])
		assert.Contains(t, actual, "userinfo_endpoint")
	})

	t.Run("ShouldBeTheAuthorizationServerDocumentWithoutSignedMetadata", func(t *testing.T) {
		server, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, server.SignedMetadata)

		actual, err := oidfed.AuthorizationServerMetadata(server)
		require.NoError(t, err)

		assertIsDocument(t, server, actual)
		assert.NotEmpty(t, server.SignedMetadata)
		assert.NotContains(t, actual, "userinfo_endpoint")
	})

	public := gen.MustES256Key().Public()

	testCases := []struct {
		name   string
		mutate func(metadata *oauth2.OAuth2AuthorizationServerMetadata)
		err    string
	}{
		{"ShouldRefuseNoIssuer", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.Issuer = "" }, "Entity Identifier"},
		{"ShouldRefuseAnIssuerWithTheHTTPScheme", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.Issuer = "http://op.example" }, "Entity Identifier"},
		{"ShouldRefuseAnIssuerWithUserinfo", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.Issuer = "https://a@op.example" }, "Entity Identifier"},
		{"ShouldRefuseAJWKSURIWithTheHTTPScheme", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.JWKSURI = "http://op.example/jwks.json" }, "'jwks_uri'"},
		{"ShouldRefuseASignedJWKSURIWithTheHTTPScheme", func(m *oauth2.OAuth2AuthorizationServerMetadata) {
			m.OpenIDFederationMetadata = &oauth2.OpenIDFederationMetadata{SignedJWKSURI: "http://op.example/signed"}
		}, "'signed_jwks_uri'"},
		{"ShouldRefuseAJWKSURIWhichIsNotAURL", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.JWKSURI = "https://a b/" }, "'jwks_uri'"},
		{"ShouldRefuseAJWKSURIWithoutAHost", func(m *oauth2.OAuth2AuthorizationServerMetadata) { m.JWKSURI = "https:/jwks.json" }, "'jwks_uri'"},
		{"ShouldRefuseAPrivateKey", func(m *oauth2.OAuth2AuthorizationServerMetadata) {
			m.OpenIDFederationMetadata = &oauth2.OpenIDFederationMetadata{JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: gen.MustES256Key(), KeyID: "a"}}}}
		}, "'jwks'"},
		{"ShouldRefuseAnEncryptionKeyBesideAKeyWithoutAUse", func(m *oauth2.OAuth2AuthorizationServerMetadata) {
			m.OpenIDFederationMetadata = &oauth2.OpenIDFederationMetadata{JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "a"}, {Key: public, KeyID: "b", Algorithm: "ECDH-ES", Use: "enc"}}}}
		}, "'jwks'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			changed := *document

			tc.mutate(&changed.OAuth2AuthorizationServerMetadata)

			actual, err := oidfed.ProviderMetadata(&changed)
			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, actual)

			actual, err = oidfed.AuthorizationServerMetadata(&changed.OAuth2AuthorizationServerMetadata)
			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, actual)
		})
	}

	t.Run("ShouldRefuseNil", func(t *testing.T) {
		_, err := oidfed.ProviderMetadata(nil)
		require.ErrorContains(t, err, "nil")

		_, err = oidfed.AuthorizationServerMetadata(nil)
		require.ErrorContains(t, err, "nil")
	})
}

func TestProviderMetadataInATrustChain(t *testing.T) {
	provider := newTestAuthorizationServer(testProviderID)

	document, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
	require.NoError(t, err)

	f, anchor, op := newTestProviderFederation(t)

	policy := federation.MetadataPolicy{federation.EntityTypeOpenIDProvider: {
		"organization_name":                     {"value": json.RawMessage(`"Federation Member"`)},
		"contacts":                              {"add": json.RawMessage(`["support@ta.example"]`)},
		"token_endpoint_auth_methods_supported": {"subset_of": json.RawMessage(`["private_key_jwt","self_signed_tls_client_auth"]`)},
		"client_registration_types_supported":   {"superset_of": json.RawMessage(`["automatic"]`), "essential": json.RawMessage(`true`)},
	}}

	anchor.SetPolicyFor(testProviderID, policy)

	config := newTestProviderEntityConfig(f, op, oidfed.EntityMetadata(provider.NewOpenIDConnectProviderMetadata, map[string]any{"organization_name": "Example"}))

	e, err := entity.New(config)
	require.NoError(t, err)

	compact, err := e.EntityConfiguration(t.Context())
	require.NoError(t, err)

	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
	require.NoError(t, err)

	assert.Equal(t, testProviderID, statement.Issuer)
	assert.Equal(t, statement.Issuer, statement.Metadata[federation.EntityTypeOpenIDProvider]["issuer"])
	assert.Equal(t, map[string]any{"organization_name": "Example"}, statement.Metadata[federation.EntityTypeFederationEntity])
	assertIsDocument(t, document, statement.Metadata[federation.EntityTypeOpenIDProvider])

	f.Handle(testProviderHost, http.HandlerFunc(e.ServeEntityConfiguration))

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		TrustAnchors: []federation.TrustAnchor{anchor.TrustAnchor()},
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		Options:      f.Options(),
	})
	require.NoError(t, err)

	chain, err := chains.Resolve(t.Context(), testProviderID)
	require.NoError(t, err)

	resolved := chain.Metadata[federation.EntityTypeOpenIDProvider]

	assert.Equal(t, testProviderID, resolved["issuer"])
	assert.Equal(t, "Federation Member", resolved["organization_name"])
	assert.ElementsMatch(t, []any{"ops@op.example", "support@ta.example"}, resolved["contacts"])
	assert.Equal(t, []any{"private_key_jwt"}, resolved["token_endpoint_auth_methods_supported"])
	assert.Equal(t, []any{"automatic", "explicit"}, resolved["client_registration_types_supported"])
	assert.Equal(t, testProviderID+"/register", resolved["federation_registration_endpoint"])
	assert.Equal(t, testProviderID+"/jwks.json", resolved["jwks_uri"])
	assert.Equal(t, testProviderID+"/signed_jwks.jose", resolved["signed_jwks_uri"])
	assert.Contains(t, resolved, "jwks")
}

func TestEntityMetadataIssuer(t *testing.T) {
	testCases := []struct {
		name   string
		issuer string
		err    string
	}{
		{"ShouldPublishTheIssuerWhichIsTheEntityIdentifier", testProviderID, ""},
		{"ShouldFailForAnotherIssuer", "https://other.example", "is not the Entity Identifier of the Entity"},
		{"ShouldFailForTheIssuerWithATrailingSlash", testProviderID + "/", "is not the Entity Identifier of the Entity"},
		{"ShouldFailForAnIssuerWhichIsNotAnEntityIdentifier", "http://op.example", "is not the Entity Identifier of the Entity"},
		{"ShouldFailWithoutAnIssuer", "", "has no metadata parameter 'issuer'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, op := newTestProviderFederation(t)

			metadata := func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) {
				return &oauth2.OpenIDConnectProviderMetadata{OAuth2AuthorizationServerMetadata: oauth2.OAuth2AuthorizationServerMetadata{Issuer: tc.issuer}}, nil
			}

			e, err := entity.New(newTestProviderEntityConfig(f, op, oidfed.EntityMetadata(metadata, nil)))

			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				assert.Nil(t, e)

				return
			}

			require.NoError(t, err)

			compact, err := e.EntityConfiguration(t.Context())
			require.NoError(t, err)

			statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, f.Options())
			require.NoError(t, err)

			assert.Equal(t, federation.Metadata{federation.EntityTypeOpenIDProvider: {"issuer": testProviderID}}, statement.Metadata)
		})
	}
}

func TestEntityMetadataFailure(t *testing.T) {
	cause := errors.New("the keys are not available")

	testCases := []struct {
		name     string
		provider func(ctx context.Context) (metadata *oauth2.OpenIDConnectProviderMetadata, err error)
		err      string
	}{
		{"ShouldReportAnError", func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) { return nil, cause }, cause.Error()},
		{"ShouldReportNil", func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) { return nil, nil }, "nil"},
		{"ShouldReportANilFunction", nil, "nil"},
		{"ShouldReportMetadataWhichIsRefused", func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) {
			return &oauth2.OpenIDConnectProviderMetadata{OAuth2AuthorizationServerMetadata: oauth2.OAuth2AuthorizationServerMetadata{Issuer: testProviderID, JWKSURI: "http://op.example/jwks.json"}}, nil
		}, "'jwks_uri'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := oidfed.EntityMetadata(tc.provider, nil)(t.Context())
			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, metadata)

			f, _, op := newTestProviderFederation(t)

			config := newTestProviderEntityConfig(f, op, oidfed.EntityMetadata(tc.provider, nil))

			var reported atomic.Value

			config.OnError = func(_ context.Context, err error) { reported.Store(err.Error()) }

			e, err := entity.New(config)
			require.NoError(t, err)

			assert.Contains(t, reported.Load(), tc.err)

			_, err = e.EntityConfiguration(t.Context())
			require.ErrorIs(t, err, federation.ErrServerError)
		})
	}

	t.Run("ShouldWrapTheError", func(t *testing.T) {
		_, err := oidfed.EntityMetadata(testCases[0].provider, nil)(t.Context())
		assert.ErrorIs(t, err, cause)
	})

	t.Run("ShouldServeTheLastEntityConfigurationUntilItIsTooOld", func(t *testing.T) {
		f, _, op := newTestProviderFederation(t)

		var failing atomic.Bool

		provider := func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) {
			if failing.Load() {
				return nil, cause
			}

			return &oauth2.OpenIDConnectProviderMetadata{OAuth2AuthorizationServerMetadata: oauth2.OAuth2AuthorizationServerMetadata{Issuer: testProviderID}}, nil
		}

		config := newTestProviderEntityConfig(f, op, oidfed.EntityMetadata(provider, nil))
		config.Lifespan = 10 * time.Hour

		e, err := entity.New(config)
		require.NoError(t, err)

		first, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)

		failing.Store(true)

		f.SetNow(f.Now().Add(90 * time.Minute))

		again, err := e.EntityConfiguration(t.Context())
		require.NoError(t, err)
		assert.Equal(t, first, again)

		f.SetNow(f.Now().Add(time.Hour))

		_, err = e.EntityConfiguration(t.Context())
		require.ErrorIs(t, err, federation.ErrServerError)
	})

	t.Run("ShouldGiveTheContextOfTheBuild", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())

		_, err := oidfed.EntityMetadata(func(ctx context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) {
			cancel()
			<-ctx.Done()

			return nil, ctx.Err()
		}, nil)(ctx)

		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestEntityMetadataInformational(t *testing.T) {
	provider := func(context.Context) (*oauth2.OpenIDConnectProviderMetadata, error) {
		return &oauth2.OpenIDConnectProviderMetadata{OAuth2AuthorizationServerMetadata: oauth2.OAuth2AuthorizationServerMetadata{Issuer: testProviderID}}, nil
	}

	t.Run("ShouldNotShareMemory", func(t *testing.T) {
		informational := map[string]any{"organization_name": "Example", "contacts": []string{"ops@op.example"}}

		source := oidfed.EntityMetadata(provider, informational)

		informational["organization_name"] = "changed"
		informational["contacts"].([]string)[0] = "changed"

		expected := map[string]any{"organization_name": "Example", "contacts": []any{"ops@op.example"}}

		metadata, err := source(t.Context())
		require.NoError(t, err)
		assert.Equal(t, expected, metadata[federation.EntityTypeFederationEntity])

		metadata[federation.EntityTypeFederationEntity]["contacts"].([]any)[0] = "changed"

		metadata, err = source(t.Context())
		require.NoError(t, err)
		assert.Equal(t, expected, metadata[federation.EntityTypeFederationEntity])
	})

	t.Run("ShouldHaveNoFederationEntityWithoutIt", func(t *testing.T) {
		metadata, err := oidfed.EntityMetadata(provider, nil)(t.Context())
		require.NoError(t, err)
		assert.NotContains(t, metadata, federation.EntityTypeFederationEntity)
	})

	t.Run("ShouldRefuseAValueWhichIsNotJSON", func(t *testing.T) {
		_, err := oidfed.EntityMetadata(provider, map[string]any{"a": func() {}})(t.Context())
		require.ErrorContains(t, err, "federation_entity")
	})
}

func assertIsDocument(t *testing.T, document any, actual map[string]any) {
	t.Helper()

	raw, err := json.Marshal(document)
	require.NoError(t, err)

	expected := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &expected))

	delete(expected, "signed_metadata")

	raw, err = json.Marshal(expected)
	require.NoError(t, err)

	published, err := json.Marshal(actual)
	require.NoError(t, err)

	assert.JSONEq(t, string(raw), string(published))
	assert.NotContains(t, actual, "signed_metadata")

	for name, value := range actual {
		assert.NotNil(t, value, name)
	}
}

func newTestAuthorizationServer(issuer string) (provider oauth2.Provider) {
	config := &oauth2.Config{
		Issuer: issuer,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization:          issuer + "/authorize",
			Token:                  issuer + "/token",
			UserInfo:               issuer + "/userinfo",
			JWKS:                   issuer + "/jwks.json",
			FederationRegistration: issuer + "/register",
		},
		RFC7591ClientRegistrationGlobalSecret:   []byte("a-completely-different-secret-at-least-32b"),
		OpenIDFederationClientRegistrationTypes: []string{"automatic", "explicit"},
		OpenIDFederationClientResolver:          &oidfed.Resolver{},
		OpenIDFederationHTTPClient:              oauth2.NewSpecialUseAddressGuardedHTTPClient(),
		OpenIDFederationJWKSFetcherStrategy:     oauth2.NewDefaultJWKSFetcherStrategy(),
		OpenIDFederationMetadata: &oauth2.OpenIDFederationMetadata{
			OrganizationName: "Example",
			Contacts:         []string{"ops@op.example"},
			SignedJWKSURI:    issuer + "/signed_jwks.jose",
			JWKS:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: gen.MustES256Key().Public(), KeyID: "a", Use: "sig", Algorithm: "ES256"}}},
		},
	}

	key := gen.MustRSAKey()

	config.DiscoveryMetadataSigningStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

	return compose.ComposeAllEnabled(config, storage.NewMemoryStore(), key)
}

func newTestProviderFederation(t *testing.T) (f *federationtest.Federation, anchor, op *federationtest.Entity) {
	t.Helper()

	f = federationtest.New(t)

	return f, f.AddEntity(testProviderAnchor), f.AddEntity(testProviderID, testProviderAnchor)
}

func newTestProviderEntityConfig(f *federationtest.Federation, op *federationtest.Entity, metadata func(ctx context.Context) (metadata federation.Metadata, err error)) (config entity.Config) {
	return entity.Config{
		EntityID:       testProviderID,
		Signer:         op.Signer(),
		AuthorityHints: func(context.Context) (hints []string, err error) { return []string{testProviderAnchor}, nil },
		Metadata:       metadata,
		Options:        f.Options(),
	}
}
