// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestApplyFAPI1SecurityProfile(t *testing.T) {
	t.Run("ShouldApplyBaseline", func(t *testing.T) {
		config := &oauth2.Config{
			EnablePKCEPlainChallengeMethod:           true,
			AccessTokenURIQueryParameterEnabled:      true,
			AllowInsecureRedirectURIForPublicClients: true,
			TokenEndpointAuthMethods:                 []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodNone},
			IntrospectionEndpointAuthMethods:         []string{consts.ClientAuthMethodClientSecretBasic, consts.AuthSchemeBearer},
		}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileBaseline)

		assert.Equal(t, oauth2.FAPI1SecurityProfileBaseline, config.FAPI1SecurityProfile)
		assert.True(t, config.EnforcePKCE)
		assert.False(t, config.EnablePKCEPlainChallengeMethod)
		assert.False(t, config.AccessTokenURIQueryParameterEnabled)
		assert.False(t, config.AllowInsecureRedirectURIForPublicClients)
		assert.False(t, config.RequireSignedRequestObject)
		assert.Equal(t, []string{consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodNone}, config.TokenEndpointAuthMethods)
		assert.Equal(t, append(append([]string{}, oauth2.FAPI1BaselineClientAuthMethods...), consts.ClientAuthMethodNone), config.RevocationEndpointAuthMethods)
		assert.Equal(t, append(append([]string{}, oauth2.FAPI1BaselineClientAuthMethods...), consts.ClientAuthMethodNone, consts.AuthSchemeBearer), config.IntrospectionEndpointAuthMethods)
	})

	t.Run("ShouldApplyAdvanced", func(t *testing.T) {
		config := &oauth2.Config{
			RequireSignedRequestObjectSkipPushedAuthorizationRequests: true,
			RequestObjectMaximumLifetime:                              2 * time.Hour,
			EnableRSA15KeyManagement:                                  true,
			TokenEndpointAuthMethods:                                  []string{consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT},
			ClientAssertionSigningAlgValues:                           []string{string(jose.RS256), string(jose.PS256)},
			RequestObjectSigningAlgValues:                             []string{string(jose.EdDSA)},
			AuthorizationSignedResponseAlgValues:                      []string{string(jose.RS256), string(jose.ES256)},
			RequestObjectEncryptionAlgValues:                          []string{string(jose.RSA1_5), string(jose.RSA_OAEP_256)},
			ResponseEncryptionAlgValues:                               map[oauth2.ResponseEncryptionTarget][]string{oauth2.ResponseEncryptionTargetIDToken: {string(jose.RSA1_5)}},
		}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileAdvanced)

		assert.Equal(t, oauth2.FAPI1SecurityProfileAdvanced, config.FAPI1SecurityProfile)
		assert.False(t, config.EnforcePKCE)
		assert.True(t, config.RequireSignedRequestObject)
		assert.False(t, config.RequireSignedRequestObjectSkipPushedAuthorizationRequests)
		assert.True(t, config.RequireRequestObjectAudienceAndLifetime)
		assert.Equal(t, time.Duration(0), config.RequestObjectMaximumLifetime)
		assert.True(t, config.EnforceSenderConstrainedAccessTokens)
		assert.False(t, config.EnableRSA15KeyManagement)
		assert.Equal(t, []string{consts.ClientAuthMethodPrivateKeyJWT}, config.TokenEndpointAuthMethods)
		assert.Equal(t, oauth2.FAPI1AdvancedClientAuthMethods, config.RevocationEndpointAuthMethods)
		assert.Equal(t, []string{string(jose.PS256)}, config.ClientAssertionSigningAlgValues)
		assert.Equal(t, oauth2.FAPI1AdvancedSigningAlgValues, config.RequestObjectSigningAlgValues)
		assert.Equal(t, []string{string(jose.ES256)}, config.AuthorizationSignedResponseAlgValues)
		assert.Nil(t, config.IntrospectionSignedResponseAlgValues)
		assert.Equal(t, []string{string(jose.RSA_OAEP_256)}, config.RequestObjectEncryptionAlgValues)
		assert.Nil(t, config.ResponseEncryptionAlgValues[oauth2.ResponseEncryptionTargetIDToken])
	})

	t.Run("ShouldSetUnsetIntrospectionMethods", func(t *testing.T) {
		config := &oauth2.Config{}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileAdvanced)

		assert.Equal(t, append(append([]string{}, oauth2.FAPI1AdvancedClientAuthMethods...), consts.AuthSchemeBearer, consts.AuthSchemeDPoP), config.IntrospectionEndpointAuthMethods)
	})

	t.Run("ShouldKeepATokenOnlyIntrospectionList", func(t *testing.T) {
		config := &oauth2.Config{IntrospectionEndpointAuthMethods: []string{consts.AuthSchemeBearer}}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileBaseline)

		assert.Equal(t, []string{consts.AuthSchemeBearer}, config.IntrospectionEndpointAuthMethods)
	})

	t.Run("ShouldKeepAStricterProfile", func(t *testing.T) {
		config := &oauth2.Config{FAPI1SecurityProfile: oauth2.FAPI1SecurityProfileAdvanced}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileBaseline)

		assert.Equal(t, oauth2.FAPI1SecurityProfileAdvanced, config.FAPI1SecurityProfile)
		assert.True(t, config.RequireSignedRequestObject)
	})

	t.Run("ShouldDoNothingForNone", func(t *testing.T) {
		config := &oauth2.Config{AccessTokenURIQueryParameterEnabled: true}

		ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileNone)

		assert.True(t, config.AccessTokenURIQueryParameterEnabled)
		assert.NoError(t, ValidateFAPI1SecurityProfile(context.Background(), config, oauth2.FAPI1SecurityProfileNone))
		assert.NoError(t, ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileNone))
		assert.NoError(t, ValidateFAPI1SecurityProfileClient(&oauth2.DefaultClient{}, oauth2.FAPI1SecurityProfileNone))
	})
}

func TestValidateFAPI1SecurityProfile(t *testing.T) {
	testCases := []struct {
		name       string
		profile    oauth2.FAPI1SecurityProfile
		modify     func(config *oauth2.Config)
		factories  []Factory
		strategies func(config *oauth2.Config) []any
		expected   []string
	}{
		{
			name:    "ShouldPassBaseline",
			profile: oauth2.FAPI1SecurityProfileBaseline,
		},
		{
			name:    "ShouldPassAdvanced",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
		},
		{
			name:       "ShouldPassAdvancedWithPermittedSigners",
			profile:    oauth2.FAPI1SecurityProfileAdvanced,
			strategies: func(config *oauth2.Config) []any { return []any{newFAPI2TestSigner(config, jose.PS256)} },
		},
		{
			name:      "ShouldPassWithStorageBackedIntrospection",
			profile:   oauth2.FAPI1SecurityProfileAdvanced,
			factories: []Factory{OAuth2TokenIntrospectionFactory},
		},
		{
			name:     "ShouldRejectATokenEndpointWithoutAPermittedMethod",
			profile:  oauth2.FAPI1SecurityProfileAdvanced,
			modify:   func(config *oauth2.Config) { config.TokenEndpointAuthMethods = []string{"unsupported_method"} },
			expected: []string{"FAPI 1.0 Advanced Section 5.2.2: confidential clients must be supported, but the token endpoint accepts the client authentication methods '', none of which is a permitted confidential client method"},
		},
		{
			name:     "ShouldRejectABaselineTokenEndpointOnlyForPublicClients",
			profile:  oauth2.FAPI1SecurityProfileBaseline,
			modify:   func(config *oauth2.Config) { config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodNone} },
			expected: []string{"FAPI 1.0 Baseline Section 5.2.2: confidential clients must be supported, but the token endpoint accepts the client authentication methods 'none', none of which is a permitted confidential client method"},
		},
		{
			name:     "ShouldRejectAServerNotHeldToTheProfile",
			profile:  oauth2.FAPI1SecurityProfileAdvanced,
			modify:   func(config *oauth2.Config) { config.FAPI1SecurityProfile = oauth2.FAPI1SecurityProfileBaseline },
			expected: []string{"FAPI 1.0 Advanced Section 5.2.2: the authorization server must be held to FAPI 1.0 Advanced, but FAPI1SecurityProfile is 'FAPI 1.0 Baseline'"},
		},
		{
			name:      "ShouldRejectTheImplicitFlow",
			profile:   oauth2.FAPI1SecurityProfileBaseline,
			factories: []Factory{OAuth2AuthorizeImplicitFactory},
			expected:  []string{"FAPI 1.0 Baseline Section 5.2.2: the response type must be 'code' or 'code id_token', but the '*oauth2.AuthorizeImplicitGrantTypeHandler' authorize endpoint handler is registered"},
		},
		{
			name:    "ShouldRejectAClientSecretMethod",
			profile: oauth2.FAPI1SecurityProfileBaseline,
			modify: func(config *oauth2.Config) {
				config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodClientSecretBasic}
			},
			expected: []string{"FAPI 1.0 Baseline Section 5.2.2: the token endpoint accepts the client authentication methods 'client_secret_basic'"},
		},
		{
			name:    "ShouldRejectClientSecretJWTForAdvanced",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			modify: func(config *oauth2.Config) {
				config.RevocationEndpointAuthMethods = []string{consts.ClientAuthMethodClientSecretJWT}
			},
			expected: []string{"FAPI 1.0 Advanced Section 5.2.2: the revocation endpoint accepts the client authentication methods 'client_secret_jwt'"},
		},
		{
			name:    "ShouldRejectWithoutEnforcedPKCE",
			profile: oauth2.FAPI1SecurityProfileBaseline,
			modify: func(config *oauth2.Config) {
				config.EnforcePKCE = false
				config.EnablePKCEPlainChallengeMethod = true
			},
			expected: []string{
				"FAPI 1.0 Baseline Section 5.2.2: PKCE is required, but EnforcePKCE is not set",
				"FAPI 1.0 Baseline Section 5.2.2: PKCE must use S256, but EnablePKCEPlainChallengeMethod is set",
			},
		},
		{
			name:     "ShouldRejectQueryAccessTokens",
			profile:  oauth2.FAPI1SecurityProfileBaseline,
			modify:   func(config *oauth2.Config) { config.AccessTokenURIQueryParameterEnabled = true },
			expected: []string{"FAPI 1.0 Baseline Section 6.2.1: access tokens in the URI query must not be accepted"},
		},
		{
			name:     "ShouldRejectInsecurePublicRedirectURIs",
			profile:  oauth2.FAPI1SecurityProfileBaseline,
			modify:   func(config *oauth2.Config) { config.AllowInsecureRedirectURIForPublicClients = true },
			expected: []string{"FAPI 1.0 Baseline Section 5.2.2: redirect URIs must use the 'https' scheme"},
		},
		{
			name:      "ShouldRejectStatelessIntrospectionAlone",
			profile:   oauth2.FAPI1SecurityProfileBaseline,
			factories: []Factory{OAuth2StatelessJWTIntrospectionFactory},
			expected:  []string{"FAPI 1.0 Baseline Section 6.2.1: the revocation status of access tokens must be verified"},
		},
		{
			name:    "ShouldRejectAnUnsignedRequestObject",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			modify: func(config *oauth2.Config) {
				config.RequireSignedRequestObject = false
				config.RequireSignedRequestObjectSkipPushedAuthorizationRequests = true
				config.RequireRequestObjectAudienceAndLifetime = false
				config.RequestObjectMaximumLifetime = 2 * time.Hour
				config.Issuer = ""
			},
			expected: []string{
				"FAPI 1.0 Advanced Section 5.2.2: a signed request object is required, but RequireSignedRequestObject is not set",
				"FAPI 1.0 Advanced Section 5.2.2: a signed request object is required, but RequireSignedRequestObjectSkipPushedAuthorizationRequests is set",
				"FAPI 1.0 Advanced Section 5.2.2: the request object must contain the 'aud', 'nbf' and 'exp' claims",
				"FAPI 1.0 Advanced Section 5.2.2: the request object lifetime must be at most 1h0m0s, but is 2h0m0s",
				"FAPI 1.0 Advanced Section 5.2.2: the request object 'aud' claim must be the issuer, but Issuer is not set",
			},
		},
		{
			name:    "ShouldRejectWithoutMTLS",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			modify: func(config *oauth2.Config) {
				config.MTLSEnabled = false
				config.EnforceSenderConstrainedAccessTokens = false
			},
			expected: []string{
				"FAPI 1.0 Advanced Section 5.2.2: only sender-constrained access tokens may be issued",
				"FAPI 1.0 Advanced Section 5.2.2: RFC 8705 must be supported for sender-constrained access tokens, but mTLS is not enabled",
			},
		},
		{
			name:    "ShouldRejectNonPermittedAlgorithms",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			modify: func(config *oauth2.Config) {
				config.ClientAssertionSigningAlgValues = []string{string(jose.EdDSA)}
				config.RequestObjectSigningAlgValues = []string{string(jose.RS256)}
				config.AuthorizationSignedResponseAlgValues = []string{string(jose.HS256)}
			},
			strategies: func(config *oauth2.Config) []any { return []any{newFAPI2TestSigner(config, jose.RS256)} },
			expected: []string{
				"FAPI 1.0 Advanced Section 8.6: the client assertion algorithms 'EdDSA' include one not permitted",
				"FAPI 1.0 Advanced Section 8.6: the request object algorithms 'RS256' include one not permitted",
				"FAPI 1.0 Advanced Section 8.6: the authorization response algorithms 'HS256' include one not permitted",
				"FAPI 1.0 Advanced Section 8.6: the strategy 1 signing algorithms 'RS256' include one not permitted",
			},
		},
		{
			name:    "ShouldRejectRSA15",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			modify: func(config *oauth2.Config) {
				config.EnableRSA15KeyManagement = true
				config.RequestObjectEncryptionAlgValues = []string{string(jose.RSA1_5)}
			},
			expected: []string{
				"FAPI 1.0 Advanced Section 8.6.1: the RSA1_5 algorithm must not be used, but EnableRSA15KeyManagement is set",
				"FAPI 1.0 Advanced Section 8.6.1: the RSA1_5 algorithm must not be used, but the request object encryption algorithms are 'RSA1_5'",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newFAPI1Config()

			ApplyFAPI1SecurityProfile(config, tc.profile)

			if tc.modify != nil {
				tc.modify(config)
			}

			composeFAPI1(t, config, tc.factories...)

			var strategies []any

			if tc.strategies != nil {
				strategies = tc.strategies(config)
			}

			err := ValidateFAPI1SecurityProfile(context.Background(), config, tc.profile, strategies...)

			if len(tc.expected) == 0 {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)

			for _, expected := range tc.expected {
				assert.Contains(t, err.Error(), expected)
			}
		})
	}
}

func TestValidateFAPI1SecurityProfileMissingHandlers(t *testing.T) {
	config := newFAPI1Config()

	ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileAdvanced)

	Compose(config, storage.NewMemoryStore(), NewOAuth2HMACStrategy(config), PushedAuthorizeHandlerFactory)

	err := ValidateFAPI1SecurityProfile(context.Background(), config, oauth2.FAPI1SecurityProfileAdvanced)
	require.Error(t, err)

	for _, expected := range []string{
		"FAPI 1.0 Advanced Section 5.2.2: the authorization code grant handler is not registered",
		"FAPI 1.0 Advanced Section 5.2.2: PKCE is required for pushed authorization requests, but the PKCE handler is not registered",
		"FAPI 1.0 Advanced Section 5.2.2: the 'code id_token' response type or the 'jwt' response mode must be supported",
		"FAPI 1.0 Advanced Section 5.2.2: RFC 8705 must be supported for sender-constrained access tokens, but the mTLS certificate-bound access token handler is not registered",
	} {
		assert.Contains(t, err.Error(), expected)
	}
}

func TestValidateFAPI1SecurityProfileJARM(t *testing.T) {
	const missing = "FAPI 1.0 Advanced Section 5.2.2: the 'code id_token' response type or the 'jwt' response mode must be supported"

	testCases := []struct {
		name     string
		handlers oauth2.ResponseModeHandlers
		jarm     bool
		rejected bool
	}{
		{name: "ShouldPassWithAJARMStrategy", jarm: true},
		{name: "ShouldRejectWithoutAJARMStrategy", rejected: true},
		{name: "ShouldRejectHandlersNotSupportingJWT", jarm: true, handlers: oauth2.ResponseModeHandlers{&fapi1QueryOnlyResponseModeHandler{}}, rejected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newFAPI1Config()
			config.ResponseModeHandlers = tc.handlers

			if tc.jarm {
				config.JWTSecuredAuthorizeResponseModeStrategy = &jwt.DefaultStrategy{Config: config}
			}

			ApplyFAPI1SecurityProfile(config, oauth2.FAPI1SecurityProfileAdvanced)

			Compose(config, storage.NewMemoryStore(), NewOAuth2HMACStrategy(config), OAuth2AuthorizeExplicitFactory, RFC8705Factory)

			err := ValidateFAPI1SecurityProfile(context.Background(), config, oauth2.FAPI1SecurityProfileAdvanced)

			if !tc.rejected {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
		})
	}
}

func TestValidateFAPI1SecurityProfileWithoutTheProfile(t *testing.T) {
	config := newFAPI1Config()
	config.RFC7591ClientRegistrationGlobalSecret = []byte("a-completely-different-secret-at-least-32b")

	ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

	err := ValidateFAPI1SecurityProfile(context.Background(), config, oauth2.FAPI1SecurityProfileBaseline)
	require.Error(t, err)

	for _, expected := range []string{
		"the authorization server must be held to FAPI 1.0 Baseline",
		"the response type must be 'code' or 'code id_token'",
		"the token endpoint accepts the client authentication methods",
	} {
		assert.Contains(t, err.Error(), expected)
	}
}

func TestValidateFAPI1SecurityProfileClientSupport(t *testing.T) {
	t.Run("ShouldPass", func(t *testing.T) {
		config := newFAPI1Config()

		composeFAPI1(t, config)

		assert.NoError(t, ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileBaseline))
		assert.NoError(t, ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileAdvanced, newFAPI2TestSigner(config, jose.ES256)))
	})

	t.Run("ShouldPassATokenEndpointOnlyForPublicBaselineClients", func(t *testing.T) {
		config := newFAPI1Config()
		config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodNone}

		composeFAPI1(t, config)

		assert.NoError(t, ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileBaseline))
	})

	t.Run("ShouldPassWithHandlersOnlyUnprofiledClientsUse", func(t *testing.T) {
		config := newFAPI1Config()

		composeFAPI1(t, config, OAuth2AuthorizeImplicitFactory)

		assert.NoError(t, ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileBaseline))
	})

	t.Run("ShouldReportWhatClientsRelyOn", func(t *testing.T) {
		config := newFAPI1Config()
		config.Issuer = ""
		config.MTLSEnabled = false
		config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodClientSecretBasic}

		composeFAPI1(t, config, OAuth2StatelessJWTIntrospectionFactory)

		err := ValidateFAPI1SecurityProfileClientSupport(context.Background(), config, oauth2.FAPI1SecurityProfileAdvanced, newFAPI2TestSigner(config, jose.RS256))
		require.Error(t, err)

		for _, expected := range []string{
			"FAPI 1.0 Advanced Section 5.2.2: the token endpoint accepts the client authentication methods 'client_secret_basic', none of which is permitted",
			"FAPI 1.0 Advanced Section 5.2.2: the request object 'aud' claim must be the issuer, but Issuer is not set",
			"FAPI 1.0 Advanced Section 5.2.2: RFC 8705 must be supported for sender-constrained access tokens, but mTLS is not enabled",
			"FAPI 1.0 Advanced Section 8.6: the strategy 1 signing algorithms 'RS256' include none permitted",
			"FAPI 1.0 Advanced Section 6.2.1: the revocation status of access tokens must be verified",
		} {
			assert.Contains(t, err.Error(), expected)
		}
	})
}

func TestValidateFAPI1SecurityProfileClient(t *testing.T) {
	testCases := []struct {
		name     string
		profile  oauth2.FAPI1SecurityProfile
		client   *oauth2.DefaultRegisteredClient
		expected []string
	}{
		{
			name:    "ShouldPassBaselineCode",
			profile: oauth2.FAPI1SecurityProfileBaseline,
			client:  newFAPI1TestClient([]string{consts.ResponseTypeAuthorizationCodeFlow}, nil),
		},
		{
			name:    "ShouldPassAdvancedHybrid",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			client:  newFAPI1TestClient([]string{consts.ResponseTypeHybridFlowIDToken}, nil),
		},
		{
			name:    "ShouldPassAdvancedCodeWithJWT",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			client:  newFAPI1TestClient([]string{consts.ResponseTypeAuthorizationCodeFlow}, []oauth2.ResponseModeType{oauth2.ResponseModeJWT}),
		},
		{
			name:     "ShouldRejectAdvancedCodeWithoutJWT",
			profile:  oauth2.FAPI1SecurityProfileAdvanced,
			client:   newFAPI1TestClient([]string{consts.ResponseTypeAuthorizationCodeFlow}, []oauth2.ResponseModeType{oauth2.ResponseModeQuery}),
			expected: []string{"FAPI 1.0 Advanced Section 5.2.2: the client 'fapi1' must register a response type FAPI 1.0 Advanced permits, but it registers 'code'"},
		},
		{
			name:    "ShouldRejectAnInsecureRedirectURIAndAPublicClient",
			profile: oauth2.FAPI1SecurityProfileAdvanced,
			client: func() *oauth2.DefaultRegisteredClient {
				client := newFAPI1TestClient([]string{consts.ResponseTypeHybridFlowIDToken}, nil)
				client.Public = true
				client.RedirectURIs = []string{"http://127.0.0.1/cb"}
				client.EnforcePKCEChallengeMethod = true
				client.PKCEChallengeMethod = consts.PKCEChallengeMethodPlain

				return client
			}(),
			expected: []string{
				"the client 'fapi1' must be confidential, but it is public",
				"the client 'fapi1' must register redirect URIs using the 'https' scheme, but it registers 'http://127.0.0.1/cb'",
				"the client 'fapi1' requires the PKCE code challenge method 'plain', but only 'S256' is permitted",
			},
		},
		{
			name:    "ShouldPassAnUppercaseHTTPSScheme",
			profile: oauth2.FAPI1SecurityProfileBaseline,
			client: func() *oauth2.DefaultRegisteredClient {
				client := newFAPI1TestClient([]string{consts.ResponseTypeAuthorizationCodeFlow}, nil)
				client.RedirectURIs = []string{"HTTPS://client.example.com/cb"}

				return client
			}(),
		},
		{
			name:    "ShouldRejectAnInvalidRedirectURI",
			profile: oauth2.FAPI1SecurityProfileBaseline,
			client: func() *oauth2.DefaultRegisteredClient {
				client := newFAPI1TestClient([]string{consts.ResponseTypeAuthorizationCodeFlow}, nil)
				client.RedirectURIs = []string{"https://client.example.com/%zz", "https:///cb"}

				return client
			}(),
			expected: []string{
				"the client 'fapi1' must register redirect URIs using the 'https' scheme, but it registers 'https://client.example.com/%zz'",
				"the client 'fapi1' must register redirect URIs using the 'https' scheme, but it registers 'https:///cb'",
			},
		},
		{
			name:     "ShouldRejectTheImplicitResponseType",
			profile:  oauth2.FAPI1SecurityProfileBaseline,
			client:   newFAPI1TestClient([]string{consts.ResponseTypeImplicitFlowToken}, nil),
			expected: []string{"FAPI 1.0 Baseline Section 5.2.2: the client 'fapi1' must register a response type FAPI 1.0 Baseline permits, but it registers 'token'"},
		},
	}

	t.Run("ShouldRejectAdvancedCodeForAClientWithoutResponseModes", func(t *testing.T) {
		client := &oauth2.DefaultClient{ID: "fapi1", RedirectURIs: []string{"https://client.example.com/cb"}, ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow}}

		err := ValidateFAPI1SecurityProfileClient(client, oauth2.FAPI1SecurityProfileAdvanced)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the client 'fapi1' must register a response type FAPI 1.0 Advanced permits, but it registers 'code'")
	})

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFAPI1SecurityProfileClient(tc.client, tc.profile)

			if len(tc.expected) == 0 {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)

			for _, expected := range tc.expected {
				assert.Contains(t, err.Error(), expected)
			}
		})
	}
}

type fapi1QueryOnlyResponseModeHandler struct {
	oauth2.DefaultResponseModeHandler
}

func (h *fapi1QueryOnlyResponseModeHandler) ResponseModes() oauth2.ResponseModeTypes {
	return oauth2.ResponseModeTypes{oauth2.ResponseModeQuery}
}

func (h *fapi1QueryOnlyResponseModeHandler) ResponseModesSupported(context.Context) oauth2.ResponseModeTypes {
	return h.ResponseModes()
}

func newFAPI1TestClient(responseTypes []string, responseModes []oauth2.ResponseModeType) *oauth2.DefaultRegisteredClient {
	return &oauth2.DefaultRegisteredClient{
		DefaultClient: &oauth2.DefaultClient{
			ID:            "fapi1",
			RedirectURIs:  []string{"https://client.example.com/cb"},
			ResponseTypes: responseTypes,
		},
		ResponseModes: responseModes,
	}
}

func newFAPI1Config() *oauth2.Config {
	return &oauth2.Config{
		Issuer:       "https://as.example.com",
		MTLSEnabled:  true,
		GlobalSecret: []byte("some-cool-secret-that-is-32bytes"),
	}
}

func composeFAPI1(t *testing.T, config *oauth2.Config, extra ...Factory) {
	t.Helper()

	key := gen.MustRSAKey()

	keyGetter := func(context.Context) (any, error) {
		return key, nil
	}

	strategy := &jwt.DefaultStrategy{
		Config: config,
		Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
	}

	factories := append([]Factory{
		OAuth2AuthorizeExplicitFactory,
		OAuth2RefreshTokenGrantFactory,
		PushedAuthorizeHandlerFactory,
		OpenIDConnectExplicitFactory,
		OpenIDConnectHybridFactory,
		OpenIDConnectRefreshFactory,
		OAuth2PKCEFactory,
		RFC8705Factory,
	}, extra...)

	Compose(
		config,
		storage.NewMemoryStore(),
		&CommonStrategy{
			CoreStrategy:               NewOAuth2HMACStrategy(config),
			OpenIDConnectTokenStrategy: NewOpenIDConnectStrategy(keyGetter, strategy, config),
			Strategy:                   strategy,
		},
		factories...,
	)
}
