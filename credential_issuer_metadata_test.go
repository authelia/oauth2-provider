// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
)

func TestNewCredentialIssuerMetadata(t *testing.T) {
	t.Run("ShouldBuildWithBinding", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].Extra = map[string]any{"custom": "value"}

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		require.NoError(t, err)

		data, err := json.Marshal(metadata)

		require.NoError(t, err)

		expected := `{
			"credential_issuer": "https://issuer.example.com",
			"credential_endpoint": "https://issuer.example.com/credential",
			"nonce_endpoint": "https://issuer.example.com/nonce",
			"batch_credential_issuance": {"batch_size": 10},
			"display": [{"name": "Example Issuer", "locale": "en-US", "logo": {"uri": "https://issuer.example.com/issuer.png"}}],
			"credential_configurations_supported": {
				"IdentityCredential": {
					"format": "dc+sd-jwt",
					"scope": "identity_credential",
					"credential_signing_alg_values_supported": ["ES256"],
					"cryptographic_binding_methods_supported": ["jwk"],
					"proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
					"vct": "urn:eudi:pid:1",
					"credential_metadata": {
						"display": [{
							"name": "Identity Credential",
							"locale": "en-US",
							"logo": {"uri": "https://issuer.example.com/logo.png", "alt_text": "a logo"},
							"description": "An identity credential.",
							"background_color": "#12107c",
							"text_color": "#FFFFFF"
						}],
						"claims": [
							{"path": ["given_name"], "mandatory": true, "display": [{"name": "Given Name", "locale": "en-US"}, {"name": "Vorname", "locale": "de-DE"}]},
							{"path": ["family_name"]}
						]
					},
					"custom": "value"
				}
			}
		}`

		var actual map[string]any

		require.NoError(t, json.Unmarshal(data, &actual))

		assert.JSONEq(t, expected, string(data))
		assert.NotContains(t, actual, "authorization_servers")
	})

	t.Run("ShouldOmitBindingParametersWithoutBinding", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].CryptographicBindingMethodsSupported = nil
		config.Configurations[0].ProofSigningAlgValuesSupported = nil
		config.BatchSize = 0
		config.Display = nil

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		require.NoError(t, err)

		data, err := json.Marshal(metadata)

		require.NoError(t, err)

		var (
			actual        map[string]any
			configuration map[string]any
		)

		require.NoError(t, json.Unmarshal(data, &actual))
		require.IsType(t, map[string]any{}, actual["credential_configurations_supported"])

		configuration = actual["credential_configurations_supported"].(map[string]any)["IdentityCredential"].(map[string]any)

		assert.NotContains(t, actual, "nonce_endpoint")
		assert.NotContains(t, actual, "batch_credential_issuance")
		assert.NotContains(t, actual, "display")
		assert.NotContains(t, configuration, "proof_types_supported")
		assert.NotContains(t, configuration, "cryptographic_binding_methods_supported")
	})

	t.Run("ShouldAdvertiseTheDeferredCredentialEndpoint", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.DeferredCredentialEndpoint = testCredentialIssuer + "/deferred_credential"

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())
		require.NoError(t, err)

		data, err := json.Marshal(metadata)
		require.NoError(t, err)

		var actual map[string]any

		require.NoError(t, json.Unmarshal(data, &actual))

		assert.Equal(t, testCredentialIssuer+"/deferred_credential", actual["deferred_credential_endpoint"])
	})

	t.Run("ShouldAdvertiseTheNotificationEndpointWhenNotificationsAreEnabled", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.NotificationEndpoint = testCredentialIssuer + "/notification"

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}, Store: storage.NewMemoryStore()}

		withoutHandler, err := provider.NewCredentialIssuerMetadata(t.Context())
		require.NoError(t, err)

		config.Notifications = &testCredentialNotificationHandler{}

		enabled, err := provider.NewCredentialIssuerMetadata(t.Context())
		require.NoError(t, err)

		data, err := json.Marshal(enabled)
		require.NoError(t, err)

		var actual map[string]any

		require.NoError(t, json.Unmarshal(data, &actual))

		assert.Equal(t, "", withoutHandler.NotificationEndpoint)
		assert.Equal(t, testCredentialIssuer+"/notification", actual["notification_endpoint"])
	})

	t.Run("ShouldFilterProofAlgorithmsBySecurityProfile", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].ProofSigningAlgValuesSupported = append(config.Configurations[0].ProofSigningAlgValuesSupported, "RS256")

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config, FAPI2SecurityProfile: true}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		require.NoError(t, err)
		assert.Equal(t, []string{"ES256"}, metadata.CredentialConfigurationsSupported["IdentityCredential"].ProofTypesSupported[CredentialProofTypeJWT].ProofSigningAlgValuesSupported)
	})

	t.Run("ShouldFailWhenSecurityProfileFiltersEveryProofAlgorithm", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{"RS256"}

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config, FAPI2SecurityProfile: true}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		assert.Nil(t, metadata)
		require.ErrorIs(t, err, ErrServerError)
		assert.Equal(t, "The credential configuration 'IdentityCredential' has no proof signing algorithm the security profile permits.", ErrorToRFC6749Error(err).DebugField)
	})

	t.Run("ShouldFailWithNilConfig", func(t *testing.T) {
		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		assert.Nil(t, metadata)
		assert.ErrorIs(t, err, ErrServerError)
	})

	t.Run("ShouldFailWithInvalidConfig", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].VCT = ""

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		assert.Nil(t, metadata)
		assert.ErrorIs(t, err, ErrServerError)
	})
}

func TestNewCredentialIssuerMetadata_KeyAttestations(t *testing.T) {
	proofTypes := func(t *testing.T, mutate func(config *CredentialIssuerConfig)) string {
		config := testCredentialIssuerConfig()
		config.KeyAttestations = &CredentialKeyAttestationConfig{Anchors: &testMetadataAnchors{}}

		mutate(config)

		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: config}}

		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		require.NoError(t, ErrorToDebugRFC6749Error(err))

		data, err := json.Marshal(metadata.CredentialConfigurationsSupported["IdentityCredential"].ProofTypesSupported)

		require.NoError(t, err)

		return string(data)
	}

	testCases := []struct {
		name     string
		have     *KeyAttestationRequirement
		expected string
	}{
		{
			"ShouldPublishTheRequirementOnTheJWTProofType",
			&KeyAttestationRequirement{KeyStorage: []string{"iso_18045_moderate"}, UserAuthentication: []string{"iso_18045_moderate"}},
			`{"jwt":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{"key_storage":["iso_18045_moderate"],"user_authentication":["iso_18045_moderate"]}}}`,
		},
		{
			"ShouldPublishAnEmptyRequirement",
			&KeyAttestationRequirement{},
			`{"jwt":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{}}}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := proofTypes(t, func(config *CredentialIssuerConfig) {
				config.Configurations[0].KeyAttestationsRequired = tc.have
			})

			assert.JSONEq(t, tc.expected, actual)
		})
	}

	t.Run("ShouldPublishTheAttestationProofType", func(t *testing.T) {
		actual := proofTypes(t, func(config *CredentialIssuerConfig) {
			config.Configurations[0].KeyAttestationsRequired = &KeyAttestationRequirement{KeyStorage: []string{"iso_18045_high"}}
			config.Configurations[0].AttestationProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES384}
		})

		assert.JSONEq(t, `{"jwt":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{"key_storage":["iso_18045_high"]}},"attestation":{"proof_signing_alg_values_supported":["ES384"],"key_attestations_required":{"key_storage":["iso_18045_high"]}}}`, actual)
	})

	t.Run("ShouldNotChangeTheOutputWithoutEither", func(t *testing.T) {
		actual := proofTypes(t, func(config *CredentialIssuerConfig) {})

		assert.Equal(t, `{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}`, actual)
	})
}

func TestWriteCredentialIssuerMetadata(t *testing.T) {
	provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, CredentialIssuer: testCredentialIssuerConfig()}}

	t.Run("ShouldWriteTheDocument", func(t *testing.T) {
		metadata, err := provider.NewCredentialIssuerMetadata(t.Context())

		require.NoError(t, err)

		rw := httptest.NewRecorder()

		provider.WriteCredentialIssuerMetadata(t.Context(), rw, httptest.NewRequest(http.MethodGet, "/", nil), metadata)

		var actual map[string]any

		require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &actual))

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, "application/json;charset=UTF-8", rw.Header().Get(consts.HeaderContentType))
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.Equal(t, testCredentialIssuer, actual["credential_issuer"])
	})

	t.Run("ShouldWriteServerErrorForNilMetadata", func(t *testing.T) {
		rw := httptest.NewRecorder()

		provider.WriteCredentialIssuerMetadata(t.Context(), rw, httptest.NewRequest(http.MethodGet, "/", nil), nil)

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.Empty(t, rw.Body.Bytes())
	})
}

func TestCredentialIssuerMetadataURL(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   string
		expected string
	}{
		{"ShouldInsertBeforePath", "https://example.com/tenant", "https://example.com/.well-known/openid-credential-issuer/tenant"},
		{"ShouldInsertWithoutPath", "https://example.com", "https://example.com/.well-known/openid-credential-issuer"},
		{"ShouldReturnEmptyForRelative", "/tenant", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, CredentialIssuerMetadataURL(tc.issuer))
		})
	}
}

func TestSupportedScopesCredentialIssuer(t *testing.T) {
	issuer := testCredentialIssuerConfig()
	other := *issuer.Configurations[0]
	other.ID = "Other"
	other.Scope = "other_credential"
	issuer.Configurations = append(issuer.Configurations, &other)

	config := newDiscoveryAllEnabledConfig()
	config.CredentialIssuer = issuer
	provider := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

	metadata, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())

	require.NoError(t, err)
	assert.Subset(t, metadata.ScopesSupported, []string{"identity_credential", "other_credential", "profile"})
	assert.Subset(t, SupportedScopes(t.Context(), config), []string{"identity_credential", "other_credential", "profile"})
}
