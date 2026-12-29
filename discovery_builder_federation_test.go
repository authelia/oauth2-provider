// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestDiscoveryOpenIDFederation(t *testing.T) {
	public := gen.MustES256Key().Public()

	testCases := []struct {
		name     string
		mutate   func(config *oauth2.Config)
		types    []any
		endpoint string
		err      string
	}{
		{"ShouldAdvertiseBothTypes", func(*oauth2.Config) {}, []any{"automatic", "explicit"}, testFederationRegistration, ""},
		{"ShouldAdvertiseAutomatic", func(c *oauth2.Config) {
			c.OpenIDFederationClientRegistrationTypes = []string{"automatic"}
			c.EndpointURLs.FederationRegistration = ""
		}, []any{"automatic"}, "", ""},
		{"ShouldAdvertiseExplicit", func(c *oauth2.Config) { c.OpenIDFederationClientRegistrationTypes = []string{"explicit"} }, []any{"explicit"}, testFederationRegistration, ""},
		{"ShouldAdvertiseARepeatedTypeOnce", func(c *oauth2.Config) {
			c.OpenIDFederationClientRegistrationTypes = []string{"explicit", "automatic", "explicit"}
		}, []any{"automatic", "explicit"}, testFederationRegistration, ""},
		{"ShouldPermitAnEndpointWithAPortAndAQuery", func(c *oauth2.Config) {
			c.EndpointURLs.FederationRegistration = "https://auth.example.com:8443/register?tenant=a"
		}, []any{"automatic", "explicit"}, "https://auth.example.com:8443/register?tenant=a", ""},
		{"ShouldPermitMetadataWhichAgrees", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.ClientRegistrationTypesSupported = []string{"explicit", "automatic"}
			c.OpenIDFederationMetadata.FederationRegistrationEndpoint = testFederationRegistration
		}, []any{"automatic", "explicit"}, testFederationRegistration, ""},
		{"ShouldAdvertiseAutomaticWithSelfSignedCertificatesOnly", func(c *oauth2.Config) {
			c.TokenEndpointAuthMethods = []string{"self_signed_tls_client_auth"}
			c.ClientAssertionSigningAlgValues = []string{"HS256"}
		}, []any{"automatic", "explicit"}, testFederationRegistration, ""},
		{"ShouldAdvertiseAutomaticWithPrivateKeyJWTOnly", func(c *oauth2.Config) {
			c.TokenEndpointAuthMethods = []string{"private_key_jwt"}
			c.ClientAssertionSigningAlgValues = []string{"HS256", "ES256"}
		}, []any{"automatic", "explicit"}, testFederationRegistration, ""},
		{"ShouldAdvertiseExplicitWithoutAMethodOfAutomatic", func(c *oauth2.Config) {
			c.OpenIDFederationClientRegistrationTypes = []string{"explicit"}
			c.TokenEndpointAuthMethods = []string{"client_secret_basic"}
		}, []any{"explicit"}, testFederationRegistration, ""},
		{"ShouldRejectAutomaticWithClientSecretsOnly", func(c *oauth2.Config) {
			c.TokenEndpointAuthMethods = []string{"client_secret_basic", "client_secret_jwt"}
		}, nil, "", testFederationNoMethod},
		{"ShouldRejectAutomaticWithPrivateKeyJWTAndOnlySymmetricAlgorithms", func(c *oauth2.Config) {
			c.TokenEndpointAuthMethods = []string{"private_key_jwt"}
			c.ClientAssertionSigningAlgValues = []string{"HS256", "none"}
		}, nil, "", testFederationNoMethod},
		{"ShouldRejectAutomaticWithAnAlgorithmWhichIsNotKnown", func(c *oauth2.Config) {
			c.TokenEndpointAuthMethods = []string{"private_key_jwt"}
			c.ClientAssertionSigningAlgValues = []string{"other"}
		}, nil, "", testFederationNoMethod},
		{"ShouldRejectAutomaticWithoutMutualTLSAndOnlySymmetricAlgorithms", func(c *oauth2.Config) {
			c.MTLSEnabled = false
			c.ClientAssertionSigningAlgValues = []string{"HS256"}
		}, nil, "", testFederationNoMethod},
		{"ShouldRejectAutomaticWithAnAlgorithmWhichTheFAPI2SecurityProfileRefuses", func(c *oauth2.Config) {
			c.FAPI2SecurityProfile = true
			c.TokenEndpointAuthMethods = []string{"private_key_jwt"}
			c.ClientAssertionSigningAlgValues = []string{"RS256"}
		}, nil, "", "lists a JWT client authentication method in 'token_endpoint_auth_methods_supported' but no 'token_endpoint_auth_signing_alg_values_supported'"},
		{"ShouldRejectAKeyOfBothPurposesWithoutAUse", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: gen.MustES256Key().Public(), KeyOps: []string{"verify", "deriveKey"}}}}
		}, nil, "", "has a key without a 'use' which is a signing key and an encryption key"},
		{"ShouldRejectAnHTTPJWKSURI", func(c *oauth2.Config) { c.EndpointURLs.JWKS = "http://auth.example.com/jwks.json" }, nil, "", "requires the 'jwks_uri' value 'http://auth.example.com/jwks.json' to be"},
		{"ShouldRejectAJWKSURIWithoutAHost", func(c *oauth2.Config) { c.EndpointURLs.JWKS = "https:/jwks.json" }, nil, "", "requires the 'jwks_uri' value"},
		{"ShouldRejectAJWKSURIWhichIsNotAURL", func(c *oauth2.Config) { c.EndpointURLs.JWKS = "https://a b/" }, nil, "", "requires the 'jwks_uri' value"},
		{"ShouldRejectAnEndpointWithASpaceInItsQuery", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration += "?a=b c" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithAQueryWhichIsNotASCII", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration += "?a=\u00e9" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnUnknownType", func(c *oauth2.Config) { c.OpenIDFederationClientRegistrationTypes = []string{"automatic", "manual"} }, nil, "", "the client registration type 'manual' of OpenIDFederationClientRegistrationTypes is not 'automatic' or 'explicit'"},
		{"ShouldRejectAnEmptyType", func(c *oauth2.Config) { c.OpenIDFederationClientRegistrationTypes = []string{""} }, nil, "", "the client registration type '' of OpenIDFederationClientRegistrationTypes is not"},
		{"ShouldRejectATypeInAnotherCase", func(c *oauth2.Config) { c.OpenIDFederationClientRegistrationTypes = []string{"Automatic"} }, nil, "", "the client registration type 'Automatic'"},
		{"ShouldRejectAutomaticWithoutAResolver", func(c *oauth2.Config) {
			c.OpenIDFederationClientRegistrationTypes = []string{"automatic"}
			c.EndpointURLs.FederationRegistration = ""
			c.OpenIDFederationClientResolver = nil
		}, nil, "", "requires the OpenIDFederationClientResolver"},
		{"ShouldRejectExplicitWithoutAResolver", func(c *oauth2.Config) {
			c.OpenIDFederationClientRegistrationTypes = []string{"explicit"}
			c.OpenIDFederationClientResolver = nil
		}, nil, "", "requires the OpenIDFederationClientResolver"},
		{"ShouldRejectATypedNilResolver", func(c *oauth2.Config) { c.OpenIDFederationClientResolver = (*federationResolver)(nil) }, nil, "", "requires the OpenIDFederationClientResolver"},
		{"ShouldRejectANilHTTPClient", func(c *oauth2.Config) { c.OpenIDFederationHTTPClient = nil }, nil, "", "requires the OpenIDFederationHTTPClient"},
		{"ShouldRejectAnHTTPClientWithoutItsHTTPClient", func(c *oauth2.Config) { c.OpenIDFederationHTTPClient = &resilient.Client{} }, nil, "", "requires the OpenIDFederationHTTPClient"},
		{"ShouldRejectAnHTTPClientWithoutATransport", func(c *oauth2.Config) {
			c.OpenIDFederationHTTPClient = &resilient.Client{HTTPClient: &http.Client{}}
		}, nil, "", "the OpenIDFederationHTTPClient is refused: the HTTP client has no Transport"},
		{"ShouldRejectAnHTTPClientWithAProxy", func(c *oauth2.Config) { c.OpenIDFederationHTTPClient = resilient.New() }, nil, "", "the OpenIDFederationHTTPClient is refused: the Transport of the HTTP client has a Proxy"},
		{"ShouldRejectAnHTTPClientWhichDialsEveryAddress", func(c *oauth2.Config) {
			c.OpenIDFederationHTTPClient = &resilient.Client{HTTPClient: &http.Client{Transport: &http.Transport{}}}
		}, nil, "", "the OpenIDFederationHTTPClient is refused: the Transport of the HTTP client has neither"},
		{"ShouldRejectANilJWKSFetcher", func(c *oauth2.Config) { c.OpenIDFederationJWKSFetcherStrategy = nil }, nil, "", "requires the OpenIDFederationJWKSFetcherStrategy"},
		{"ShouldRejectATypedNilJWKSFetcher", func(c *oauth2.Config) {
			c.OpenIDFederationJWKSFetcherStrategy = (*oauth2.DefaultJWKSFetcherStrategy)(nil)
		}, nil, "", "requires the OpenIDFederationJWKSFetcherStrategy"},
		{"ShouldRejectExplicitWithoutTheEndpoint", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration = "" }, nil, "", "but the FederationRegistration of the EndpointURLs is empty"},
		{"ShouldRejectTheEndpointWithoutExplicit", func(c *oauth2.Config) { c.OpenIDFederationClientRegistrationTypes = []string{"automatic"} }, nil, "", "has a 'federation_registration_endpoint' but"},
		{"ShouldRejectAnHTTPEndpoint", func(c *oauth2.Config) {
			c.EndpointURLs.FederationRegistration = "http://auth.example.com/register"
		}, nil, "", "requires the 'federation_registration_endpoint' value 'http://auth.example.com/register' to be"},
		{"ShouldRejectARelativeEndpoint", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration = "/register" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithoutAHost", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration = "https:///register" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWhichIsNotAURL", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration = "https://a b/%zz" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithAFragment", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration += "#a" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithAnEmptyFragment", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration += "#" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithAnIPv6Zone", func(c *oauth2.Config) { c.EndpointURLs.FederationRegistration = "https://[fe80::1%25en0]/register" }, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithAPortOutOfRange", func(c *oauth2.Config) {
			c.EndpointURLs.FederationRegistration = "https://auth.example.com:99999/register"
		}, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWhichIsNotEncoded", func(c *oauth2.Config) {
			c.EndpointURLs.FederationRegistration = "https://auth.example.com/register client"
		}, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectAnEndpointWithUserinfo", func(c *oauth2.Config) {
			c.EndpointURLs.FederationRegistration = "https://user:password@auth.example.com/register"
		}, nil, "", "requires the 'federation_registration_endpoint' value"},
		{"ShouldRejectMetadataWithOtherTypes", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.ClientRegistrationTypesSupported = []string{"automatic"}
		}, nil, "", "'client_registration_types_supported' of the OpenIDFederationMetadata"},
		{"ShouldRejectMetadataWithAnotherEndpoint", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.FederationRegistrationEndpoint = "https://other.example.com/register"
		}, nil, "", "'federation_registration_endpoint' of the OpenIDFederationMetadata"},
		{"ShouldRejectMetadataWithAnHTTPSignedJWKSURI", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.SignedJWKSURI = "http://auth.example.com/signed_jwks.jose"
		}, nil, "", "requires the 'signed_jwks_uri' value"},
		{"ShouldRejectAnEmptyJWKS", func(c *oauth2.Config) { c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{} }, nil, "", "the 'jwks' of the OpenIDFederationMetadata has no key"},
		{"ShouldRejectAPrivateKey", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: gen.MustES256Key(), KeyID: "a"}}}
		}, nil, "", "the key at index 0 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
		{"ShouldRejectAnIncompletePublicKey", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &ecdsa.PublicKey{}, KeyID: "a"}}}
		}, nil, "", "the key at index 0 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
		{"ShouldRejectASymmetricKey", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "a"}, {Key: []byte("secret"), KeyID: "b"}}}
		}, nil, "", "the key at index 1 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
		{"ShouldRejectAKeyWithoutAUseBesideAnEncryptionKey", func(c *oauth2.Config) {
			c.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "a"}, {Key: public, KeyID: "b", Use: "enc"}}}
		}, nil, "", "has an encryption key and a key without a 'use'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newFederationDiscoveryConfig()

			tc.mutate(config)

			for name, metadata := range buildFederationDocuments(t, config, tc.err) {
				if tc.err != "" {
					continue
				}

				members := marshalMembers(t, metadata)

				assert.Equal(t, tc.types, members[consts.DiscoveryClientRegistrationTypesSupported], name)
				assert.Equal(t, "Example", members[consts.DiscoveryOrganizationName], name)
				assert.Equal(t, testFederationSignedJWKS, members[consts.DiscoverySignedJWKSURI], name)

				if tc.endpoint == "" {
					assert.NotContains(t, members, consts.DiscoveryFederationRegistrationEndpoint, name)
				} else {
					assert.Equal(t, tc.endpoint, members[consts.DiscoveryFederationRegistrationEndpoint], name)
				}
			}
		})
	}
}

func TestDiscoveryOpenIDFederationAcceptsTheKeysOfParseJWKS(t *testing.T) {
	ec, other := gen.MustES256Key().Public(), gen.MustES256Key().Public()

	testCases := []struct {
		name     string
		keys     []jose.JSONWebKey
		accepted bool
	}{
		{"ShouldAcceptAKeyWithoutALabel", []jose.JSONWebKey{{Key: ec, KeyID: "a"}}, true},
		{"ShouldAcceptKeysWithAUse", []jose.JSONWebKey{{Key: ec, KeyID: "a", Use: "sig"}, {Key: other, KeyID: "b", Use: "enc"}}, true},
		{"ShouldAcceptASigningKeyBesideAKeyWithoutALabel", []jose.JSONWebKey{{Key: ec, KeyID: "a", Use: "sig"}, {Key: other, KeyID: "b"}}, true},
		{"ShouldAcceptOneEncryptionKeyWithoutAUse", []jose.JSONWebKey{{Key: ec, KeyID: "a", Algorithm: "ECDH-ES"}}, true},
		{"ShouldAcceptTwoEncryptionKeysOfWhichOneHasNoUse", []jose.JSONWebKey{{Key: ec, KeyID: "a", Use: "enc"}, {Key: other, KeyID: "b", Algorithm: "ECDH-ES"}}, true},
		{"ShouldAcceptTwoEncryptionKeysWithoutAUse", []jose.JSONWebKey{{Key: ec, KeyID: "a", Algorithm: "ECDH-ES"}, {Key: other, KeyID: "b", Algorithm: "ECDH-ES"}}, true},
		{"ShouldAcceptTwoKeysWithOneIdentifier", []jose.JSONWebKey{{Key: ec, KeyID: "a"}, {Key: other, KeyID: "a"}}, true},
		{"ShouldAcceptKeysWithoutAnIdentifier", []jose.JSONWebKey{{Key: ec}, {Key: other}}, true},
		{"ShouldRefuseAnEncryptionKeyByAlgorithmBesideAKeyWithoutALabel", []jose.JSONWebKey{{Key: ec, KeyID: "a", Algorithm: "ECDH-ES"}, {Key: other, KeyID: "b"}}, false},
		{"ShouldRefuseAnEncryptionKeyByOperationsBesideASigningKey", []jose.JSONWebKey{{Key: ec, KeyID: "a", KeyOps: []string{"deriveKey"}}, {Key: other, KeyID: "b", Use: "sig"}}, false},
		{"ShouldRefuseAKeyOfBothPurposesWithoutAUse", []jose.JSONWebKey{{Key: ec, KeyID: "a", KeyOps: []string{"verify", "deriveKey"}}}, false},
		{"ShouldRefuseAPrivateKey", []jose.JSONWebKey{{Key: ec, KeyID: "a"}, {Key: gen.MustES256Key(), KeyID: "b"}}, false},
		{"ShouldRefuseASymmetricKey", []jose.JSONWebKey{{Key: ec, KeyID: "a"}, {Key: []byte("a-secret-of-thirty-two-characters"), KeyID: "b"}}, false},
		{"ShouldRefuseNoKey", nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwks := &jose.JSONWebKeySet{Keys: tc.keys}

			raw, err := json.Marshal(jwks)
			require.NoError(t, err)

			_, _, err = federation.ParseJWKS(raw, nil)
			assert.Equal(t, tc.accepted, err == nil, "ParseJWKS: %v", err)

			config := newFederationDiscoveryConfig()
			config.OpenIDFederationMetadata.JWKS = jwks

			metadata, err := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey()).NewOAuth2AuthorizationServerMetadata(t.Context())
			assert.Equal(t, tc.accepted, err == nil, "the builder: %v", err)

			if tc.accepted && err == nil {
				published, err := json.Marshal(metadata.JWKS)
				require.NoError(t, err)
				assert.JSONEq(t, string(raw), string(published))
			}
		})
	}
}

func TestDiscoveryOpenIDFederationRefusesASmallKey(t *testing.T) {
	ec := gen.MustES256Key().Public()

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     []jose.JSONWebKey
		parsed   bool
		expected string
	}{
		{"ShouldRefuseASmallKeyBesideAnother", []jose.JSONWebKey{{Key: &weak.PublicKey, KeyID: "a"}, {Key: ec, KeyID: "b"}}, true, "the key at index 0 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
		{"ShouldRefuseASmallKeyAfterAnother", []jose.JSONWebKey{{Key: ec, KeyID: "a"}, {Key: &weak.PublicKey, KeyID: "b"}}, true, "the key at index 1 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
		{"ShouldRefuseOnlyASmallKey", []jose.JSONWebKey{{Key: &weak.PublicKey, KeyID: "a"}}, false, "the key at index 0 of the 'jwks' of the OpenIDFederationMetadata is not a valid public key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			keys := make([]json.RawMessage, len(tc.have))

			for i, key := range tc.have {
				keys[i], err = jose.MarshalJSONWebKey(key, jose.WithLimits(jose.Limits{MinRSAModulusBits: 1024}))
				require.NoError(t, err)
			}

			raw, err := json.Marshal(map[string]any{"keys": keys})
			require.NoError(t, err)

			_, _, err = federation.ParseJWKS(raw, nil)
			assert.Equal(t, tc.parsed, err == nil, "ParseJWKS: %v", err)

			config := newFederationDiscoveryConfig()
			config.OpenIDFederationMetadata.JWKS = &jose.JSONWebKeySet{Keys: tc.have}

			_, err = compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey()).NewOAuth2AuthorizationServerMetadata(t.Context())
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestDiscoveryOpenIDFederationMembers(t *testing.T) {
	config := newFederationDiscoveryConfig()

	config.OpenIDFederationMetadata = nil

	for name, metadata := range buildFederationDocuments(t, config, "") {
		assert.Equal(t, map[string]any{
			"client_registration_types_supported": []any{"automatic", "explicit"},
			"federation_registration_endpoint":    testFederationRegistration,
		}, addedMembers(t, metadata), name)
	}

	config.OpenIDFederationMetadata = fullFederationMetadata()

	for name, metadata := range buildFederationDocuments(t, config, "") {
		added := addedMembers(t, metadata)

		keys, ok := added["jwks"].(map[string]any)["keys"].([]any)
		require.True(t, ok)
		require.Len(t, keys, 1)
		assert.Equal(t, "a", keys[0].(map[string]any)["kid"])

		delete(added, "jwks")

		assert.Equal(t, map[string]any{
			"client_registration_types_supported": []any{"automatic", "explicit"},
			"federation_registration_endpoint":    testFederationRegistration,
			"signed_jwks_uri":                     testFederationSignedJWKS,
			"organization_name":                   "Example",
			"display_name":                        "Example Login",
			"description":                         "The login of Example.",
			"keywords":                            []any{"login"},
			"contacts":                            []any{"ops@example.com"},
			"logo_uri":                            "https://example.com/logo.svg",
			"information_uri":                     "https://example.com/information",
			"organization_uri":                    "https://example.com",
			"policy_uri":                          "https://example.com/policy",
		}, added, name)
	}
}

func TestDiscoveryOpenIDFederationWithoutATypeChangesNothing(t *testing.T) {
	common := func(config *oauth2.Config) *oauth2.Config {
		config.TokenEndpointAuthMethods = []string{"client_secret_basic"}
		config.EndpointURLs.JWKS = "http://auth.example.com/jwks.json"

		return config
	}

	plain := buildFederationDocuments(t, common(newDiscoveryOpenIDConfig(gen.MustRSAKey())), "")

	testCases := []struct {
		name  string
		types []string
	}{
		{"ShouldIgnoreTheRestWithNilTypes", nil},
		{"ShouldIgnoreTheRestWithEmptyTypes", []string{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := common(newFederationDiscoveryConfig())

			config.OpenIDFederationClientRegistrationTypes = tc.types
			config.EndpointURLs.FederationRegistration = "http://auth.example.com/register#a"
			config.OpenIDFederationHTTPClient = nil
			config.OpenIDFederationMetadata = &oauth2.OpenIDFederationMetadata{ClientRegistrationTypesSupported: []string{"automatic"}, JWKS: &jose.JSONWebKeySet{}, OrganizationName: "Example"}

			for name, metadata := range buildFederationDocuments(t, config, "") {
				expected, err := json.Marshal(plain[name])
				require.NoError(t, err)

				actual, err := json.Marshal(metadata)
				require.NoError(t, err)

				assert.Equal(t, string(expected), string(actual), name)
			}

			provider, ok := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey()).(*oauth2.Fosite)
			require.True(t, ok)

			counting := &countingFederationConfig{Config: config}
			provider.Config = counting

			metadata, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
			require.NoError(t, err)

			assert.Nil(t, metadata.OpenIDFederationMetadata)
			assert.Equal(t, 1, counting.types)
			assert.Zero(t, counting.other)
		})
	}
}

func TestDiscoveryOpenIDFederationWithoutAJWKSURI(t *testing.T) {
	config := newFederationDiscoveryConfig()
	config.EndpointURLs.JWKS = ""

	metadata, err := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey()).NewOAuth2AuthorizationServerMetadata(t.Context())
	require.NoError(t, err)

	assert.Empty(t, metadata.JWKSURI)
	require.NotNil(t, metadata.OpenIDFederationMetadata)
}

func TestDiscoveryOpenIDFederationWithoutTheProvider(t *testing.T) {
	config := newFederationDiscoveryConfig()

	provider, ok := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey()).(*oauth2.Fosite)
	require.True(t, ok)

	provider.Config = struct{ oauth2.Configurator }{config}

	metadata, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
	require.NoError(t, err)

	assert.Nil(t, metadata.OpenIDFederationMetadata)
}

func TestDiscoveryOpenIDFederationDoesNotShareMemory(t *testing.T) {
	config := newFederationDiscoveryConfig()

	config.OpenIDFederationMetadata = fullFederationMetadata()
	config.OpenIDFederationMetadata.JWKS.Keys[0].KeyOps = []string{"verify"}
	config.OpenIDFederationMetadata.ClientRegistrationTypesSupported = []string{"explicit", "automatic"}

	before, err := json.Marshal(config.OpenIDFederationMetadata)
	require.NoError(t, err)

	for _, metadata := range buildFederationDocuments(t, config, "") {
		published := metadata.OpenIDFederationMetadata

		require.NotNil(t, published)

		published.OrganizationName = "overwritten"
		published.ClientRegistrationTypesSupported[0] = "overwritten"
		published.Keywords[0] = "overwritten"
		published.Contacts[0] = "overwritten"
		published.JWKS.Keys[0].KeyOps[0] = "overwritten"

		published.JWKS.Keys[0].KeyID = "overwritten"

		key, ok := published.JWKS.Keys[0].Key.(*ecdsa.PublicKey)
		require.True(t, ok)

		configured, ok := config.OpenIDFederationMetadata.JWKS.Keys[0].Key.(*ecdsa.PublicKey)
		require.True(t, ok)

		assert.NotSame(t, configured, key)
	}

	after, err := json.Marshal(config.OpenIDFederationMetadata)
	require.NoError(t, err)

	assert.Equal(t, string(before), string(after))
	assert.Equal(t, []string{"automatic", "explicit"}, config.OpenIDFederationClientRegistrationTypes)
}

func newFederationDiscoveryConfig() (config *oauth2.Config) {
	config = newDiscoveryOpenIDConfig(gen.MustRSAKey())

	config.EndpointURLs.FederationRegistration = testFederationRegistration
	config.OpenIDFederationClientRegistrationTypes = []string{"automatic", "explicit"}
	config.OpenIDFederationClientResolver = &federationResolver{}
	config.OpenIDFederationHTTPClient = oauth2.NewSpecialUseAddressGuardedHTTPClient()
	config.OpenIDFederationJWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy()
	config.OpenIDFederationMetadata = &oauth2.OpenIDFederationMetadata{OrganizationName: "Example", SignedJWKSURI: testFederationSignedJWKS}

	return config
}

func fullFederationMetadata() (metadata *oauth2.OpenIDFederationMetadata) {
	return &oauth2.OpenIDFederationMetadata{
		SignedJWKSURI:    testFederationSignedJWKS,
		JWKS:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: gen.MustES256Key().Public(), KeyID: "a", Use: "sig"}}},
		OrganizationName: "Example",
		DisplayName:      "Example Login",
		Description:      "The login of Example.",
		Keywords:         []string{"login"},
		Contacts:         []string{"ops@example.com"},
		LogoURI:          "https://example.com/logo.svg",
		InformationURI:   "https://example.com/information",
		OrganizationURI:  "https://example.com",
		PolicyURI:        "https://example.com/policy",
	}
}

func buildFederationDocuments(t *testing.T, config *oauth2.Config, expected string) (documents map[string]*oauth2.OpenIDConnectProviderMetadata) {
	t.Helper()

	provider := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

	server, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
	openid, oerr := provider.NewOpenIDConnectProviderMetadata(t.Context())

	if expected != "" {
		require.ErrorContains(t, err, expected)
		require.ErrorContains(t, oerr, expected)
		assert.Nil(t, server)
		assert.Nil(t, openid)

		return nil
	}

	require.NoError(t, err)
	require.NoError(t, oerr)

	return map[string]*oauth2.OpenIDConnectProviderMetadata{
		"oauth2": {OAuth2AuthorizationServerMetadata: *server},
		"openid": openid,
	}
}

func addedMembers(t *testing.T, metadata *oauth2.OpenIDConnectProviderMetadata) (added map[string]any) {
	t.Helper()

	without := *metadata
	without.OpenIDFederationMetadata = nil

	added = marshalMembers(t, metadata)

	for name := range marshalMembers(t, without) {
		delete(added, name)
	}

	return added
}

type federationResolver struct{}

func (*federationResolver) ResolveOpenIDFederationClient(context.Context, string) (client oauth2.Client, err error) {
	return nil, oauth2.ErrNotFound
}

type countingFederationConfig struct {
	*oauth2.Config

	types int
	other int
}

func (c *countingFederationConfig) GetOpenIDFederationClientRegistrationTypes(ctx context.Context) (types []string) {
	c.types++

	return c.Config.GetOpenIDFederationClientRegistrationTypes(ctx)
}

func (c *countingFederationConfig) GetOpenIDFederationClientResolver(ctx context.Context) (resolver oauth2.OpenIDFederationClientResolver) {
	c.other++

	return c.Config.GetOpenIDFederationClientResolver(ctx)
}

func (c *countingFederationConfig) GetOpenIDFederationHTTPClient(ctx context.Context) (client *resilient.Client) {
	c.other++

	return c.Config.GetOpenIDFederationHTTPClient(ctx)
}

func (c *countingFederationConfig) GetOpenIDFederationJWKSFetcherStrategy(ctx context.Context) (strategy jwt.JWKSFetcherStrategy) {
	c.other++

	return c.Config.GetOpenIDFederationJWKSFetcherStrategy(ctx)
}

func (c *countingFederationConfig) GetOpenIDFederationMetadata(ctx context.Context) (metadata *oauth2.OpenIDFederationMetadata) {
	c.other++

	return c.Config.GetOpenIDFederationMetadata(ctx)
}
