// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestDiscoveryAlgorithmsEndToEnd(t *testing.T) {
	servers := []struct {
		name  string
		keys  func(key jose.JSONWebKey) bool
		setup func(config *oauth2.Config)
		every bool
	}{
		{
			name:  "ShouldPerformEveryAlgorithm",
			keys:  func(_ jose.JSONWebKey) bool { return true },
			setup: func(config *oauth2.Config) { config.EnableRSA15KeyManagement = true },
			every: true,
		},
		{
			name: "ShouldAgreeWithoutExperimentalKeys",
			keys: func(key jose.JSONWebKey) bool {
				return !slices.Contains(experimentalSignatureAlgorithms(), key.Algorithm) && !slices.Contains(experimentalKeyAlgorithms(), key.Algorithm)
			},
		},
		{
			name: "ShouldAgreeWithConfiguredAlgorithms",
			keys: func(_ jose.JSONWebKey) bool { return true },
			setup: func(config *oauth2.Config) {
				signature, encryption := []string{string(jose.ES256), string(jose.ML_DSA_65)}, []string{string(jose.ECDH_ES), string(jose.HPKE_3_KE), string(jose.HPKE_0)}

				config.ClientAssertionSigningAlgValues = signature
				config.RequestObjectSigningAlgValues = signature
				config.DPoPAllowedJWSAlgorithms = signature
				config.CIBARequestSigningAlgValues = signature
				config.AuthorizationSignedResponseAlgValues = signature
				config.IntrospectionSignedResponseAlgValues = signature
				config.RequestObjectEncryptionAlgValues = encryption
				config.ResponseEncryptionAlgValues = map[oauth2.ResponseEncryptionTarget][]string{
					oauth2.ResponseEncryptionTargetIDToken:       encryption,
					oauth2.ResponseEncryptionTargetUserInfo:      encryption,
					oauth2.ResponseEncryptionTargetAuthorization: encryption,
					oauth2.ResponseEncryptionTargetIntrospection: encryption,
				}
			},
		},
		{
			name:  "ShouldAgreeUnderTheFAPI2SecurityProfile",
			keys:  func(_ jose.JSONWebKey) bool { return true },
			setup: func(config *oauth2.Config) { config.FAPI2SecurityProfile = true },
		},
		{
			name:  "ShouldAgreeUnderTheFAPI1AdvancedSecurityProfile",
			keys:  func(_ jose.JSONWebKey) bool { return true },
			setup: func(config *oauth2.Config) { config.FAPI1SecurityProfile = oauth2.FAPI1SecurityProfileAdvanced },
		},
	}

	serverKeys, clientKeys := discoveryJWKs(t), discoveryJWKs(t)

	for _, server := range servers {
		t.Run(server.name, func(t *testing.T) {
			keys := slices.DeleteFunc(slices.Clone(serverKeys), func(key jose.JSONWebKey) bool { return !server.keys(key) })

			fixture := func(t *testing.T) (f *discoveryAlgorithmFixture) {
				t.Helper()

				f = newDiscoveryAlgorithmFixture(t, keys, clientKeys)

				if server.setup != nil {
					server.setup(f.config)
				}

				return f
			}

			advertised := fixture(t).members(t)

			for member := range advertised {
				assert.True(t, slices.ContainsFunc(discoveryAlgorithmTestCases(), func(tc discoveryAlgorithmTestCase) bool { return tc.member == member }), "the member '%s' has no test case which performs its algorithms", member)
			}

			for _, tc := range discoveryAlgorithmTestCases() {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					for _, alg := range advertised[tc.member] {
						if alg != consts.JSONWebTokenAlgNone {
							assert.Contains(t, tc.algs, alg)
						}
					}

					for _, alg := range tc.algs {
						f := fixture(t)

						if server.every {
							assert.Contains(t, advertised[tc.member], alg)
						}

						if slices.Contains(advertised[tc.member], alg) {
							assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.register(t, withIDTokenAlg(tc.metadata(alg)))), alg)
							assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(tc.perform(t, f, alg)), alg)

							continue
						}

						if metadata := tc.metadata(alg); metadata != nil {
							assert.ErrorIs(t, f.register(t, withIDTokenAlg(metadata)), oauth2.ErrInvalidClientMetadata, alg)
						}

						assert.Error(t, tc.perform(t, f, alg), alg)
					}
				})
			}
		})
	}
}

func TestDiscoveryContentEncryptionEndToEnd(t *testing.T) {
	targets := map[string]oauth2.ResponseEncryptionTarget{
		"id_token_encryption_alg_values_supported":      oauth2.ResponseEncryptionTargetIDToken,
		"userinfo_encryption_alg_values_supported":      oauth2.ResponseEncryptionTargetUserInfo,
		"authorization_encryption_alg_values_supported": oauth2.ResponseEncryptionTargetAuthorization,
		"introspection_encryption_alg_values_supported": oauth2.ResponseEncryptionTargetIntrospection,
	}

	alg := string(jose.ECDH_ES)

	keys := discoveryJWKs(t)

	for _, tc := range discoveryAlgorithmTestCases() {
		target, ok := targets[tc.member]
		if !ok && tc.member != "request_object_encryption_alg_values_supported" {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			f := newDiscoveryAlgorithmFixture(t, keys, keys)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.register(t, withIDTokenAlg(tc.metadata(alg)))))
			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tc.perform(t, f, alg)))

			f.config.ResponseEncryptionEncValues = map[oauth2.ResponseEncryptionTarget][]string{target: {string(jose.A256GCM)}}
			f.config.RequestObjectEncryptionEncValues = []string{string(jose.A256GCM)}

			err := f.register(t, withIDTokenAlg(tc.metadata(alg)))
			require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
			assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "'A128CBC-HS256', which applies by default")
			assert.Error(t, tc.perform(t, f, alg))

			assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.register(t, withIDTokenAlg(tc.metadata(string(jose.HPKE_0))))))
			assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(tc.perform(t, f, string(jose.HPKE_0))))
		})
	}
}

func TestDiscoveryOmittedIDTokenAlgorithm(t *testing.T) {
	testCases := []struct {
		name  string
		scope string
		fapi2 bool
		err   bool
	}{
		{name: "ShouldRegisterWhenRS256IsAdvertised"},
		{name: "ShouldNotRegisterWhenRS256IsNotAdvertised", fapi2: true, err: true},
		{name: "ShouldNotRegisterOpenIDScopeWhenRS256IsNotAdvertised", scope: "openid", fapi2: true, err: true},
		{name: "ShouldRegisterAClientWhichCanNotRequestAnIDToken", scope: "email", fapi2: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDiscoveryAlgorithmFixture(t, discoveryIssuerJWKs(), nil)
			f.config.FAPI2SecurityProfile = tc.fapi2

			assert.Equal(t, !tc.fapi2, slices.Contains(f.members(t)["id_token_signing_alg_values_supported"], string(jose.RS256)))

			_, issue := f.idToken(t)
			err := f.register(t, &oauth2.ClientRegistrationMetadata{Scope: tc.scope})

			if tc.err {
				assert.Error(t, issue)
				require.ErrorIs(t, err, oauth2.ErrInvalidClientMetadata)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "'RS256', which applies by default when 'id_token_signed_response_alg' is omitted")

				return
			}

			assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		})
	}
}

func TestDiscoveryExperimentalAlgorithmsNotAdvertised(t *testing.T) {
	public := func(keys []jose.JSONWebKey) (out []jose.JSONWebKey) {
		for _, key := range keys {
			out = append(out, key.Public())
		}

		return out
	}

	testCases := []struct {
		name  string
		keys  func(t *testing.T) []jose.JSONWebKey
		setup func(config *oauth2.Config)
		algs  []string
	}{
		{
			name: "ShouldNotAdvertiseWithoutAKey",
			keys: func(_ *testing.T) []jose.JSONWebKey { return nil },
			algs: slices.Concat(experimentalSignatureAlgorithms(), experimentalKeyAlgorithms()),
		},
		{
			name: "ShouldNotAdvertiseWithAKeyOfAnotherType",
			keys: func(_ *testing.T) (keys []jose.JSONWebKey) {
				for _, alg := range experimentalSignatureAlgorithms() {
					keys = append(keys, jose.JSONWebKey{Key: gen.MustES256Key(), KeyID: alg, Algorithm: alg, Use: consts.JSONWebTokenUseSignature})
				}

				for _, alg := range experimentalKeyAlgorithms() {
					keys = append(keys, jose.JSONWebKey{Key: gen.MustRSAKey(), KeyID: alg, Algorithm: alg, Use: consts.JSONWebTokenUseEncryption})
				}

				return keys
			},
			algs: slices.Concat(experimentalSignatureAlgorithms(), experimentalKeyAlgorithms()),
		},
		{
			name: "ShouldNotAdvertiseEncryptionWithAPublicKey",
			keys: func(t *testing.T) []jose.JSONWebKey { return public(experimentalJWKs(t)) },
			algs: experimentalKeyAlgorithms(),
		},
		{
			name:  "ShouldNotAdvertiseSignaturesUnderTheFAPI2SecurityProfile",
			keys:  experimentalJWKs,
			setup: func(config *oauth2.Config) { config.FAPI2SecurityProfile = true },
			algs:  slices.Concat(experimentalSignatureAlgorithms(), []string{string(jose.RS256), string(jose.HS256), consts.JSONWebTokenAlgNone}),
		},
		{
			name:  "ShouldNotAdvertiseSignaturesUnderTheFAPI1AdvancedSecurityProfile",
			keys:  experimentalJWKs,
			setup: func(config *oauth2.Config) { config.FAPI1SecurityProfile = oauth2.FAPI1SecurityProfileAdvanced },
			algs:  slices.Concat(experimentalSignatureAlgorithms(), []string{string(jose.RS256), string(jose.HS256), consts.JSONWebTokenAlgNone}),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDiscoveryAlgorithmFixture(t, slices.Concat(discoveryIssuerJWKs(), tc.keys(t)), nil)

			if tc.setup != nil {
				tc.setup(f.config)
			}

			for member, algs := range f.members(t) {
				for _, alg := range tc.algs {
					assert.NotContains(t, algs, alg, member)
				}
			}
		})
	}

	t.Run("ShouldNotAdvertiseAListedRequestObjectEncryptionWithoutAKey", func(t *testing.T) {
		f := newDiscoveryAlgorithmFixture(t, discoveryIssuerJWKs(), nil)
		f.config.RequestObjectEncryptionAlgValues = []string{string(jose.A256KW), string(jose.HPKE_0_KE), string(jose.HPKE_0)}

		assert.Equal(t, []string{string(jose.A256KW)}, f.members(t)["request_object_encryption_alg_values_supported"])
	})
}

type discoveryAlgorithmTestCase struct {
	name     string
	member   string
	algs     []string
	metadata func(alg string) *oauth2.ClientRegistrationMetadata
	perform  func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error
}

func discoveryAlgorithmTestCases() []discoveryAlgorithmTestCase {
	signature, asymmetric, encryption := discoverySignatureAlgorithms(true), discoverySignatureAlgorithms(false), discoveryKeyAlgorithms()

	return []discoveryAlgorithmTestCase{
		{
			"ShouldSignIDToken", "id_token_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{IDTokenSignedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.IDTokenSignedResponseAlg = alg

				return f.open(t, f.idToken, alg, "")
			},
		},
		{
			"ShouldEncryptIDToken", "id_token_encryption_alg_values_supported", encryption,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{IDTokenSignedResponseAlg: string(jose.ES256), IDTokenEncryptedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.IDTokenSignedResponseAlg, f.client.IDTokenEncryptedResponseAlg = string(jose.ES256), alg

				return f.open(t, f.idToken, string(jose.ES256), alg)
			},
		},
		{
			"ShouldSignUserinfo", "userinfo_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{UserinfoSignedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.UserinfoSignedResponseAlg = alg

				return f.open(t, f.userinfo, alg, "")
			},
		},
		{
			"ShouldEncryptUserinfo", "userinfo_encryption_alg_values_supported", encryption,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{UserinfoSignedResponseAlg: string(jose.ES256), UserinfoEncryptedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.UserinfoSignedResponseAlg, f.client.UserinfoEncryptedResponseAlg = string(jose.ES256), alg

				return f.open(t, f.userinfo, string(jose.ES256), alg)
			},
		},
		{
			"ShouldSignAuthorizationResponse", "authorization_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{AuthorizationSignedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.AuthorizationSignedResponseAlg = alg

				return f.open(t, f.authorization, alg, "")
			},
		},
		{
			"ShouldEncryptAuthorizationResponse", "authorization_encryption_alg_values_supported", encryption,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{AuthorizationSignedResponseAlg: string(jose.ES256), AuthorizationEncryptedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.AuthorizationSignedResponseAlg, f.client.AuthorizationEncryptedResponseAlg = string(jose.ES256), alg

				return f.open(t, f.authorization, string(jose.ES256), alg)
			},
		},
		{
			"ShouldSignIntrospectionResponse", "introspection_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{IntrospectionSignedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.IntrospectionSignedResponseAlg = alg

				return f.open(t, f.introspection, alg, "")
			},
		},
		{
			"ShouldEncryptIntrospectionResponse", "introspection_encryption_alg_values_supported", encryption,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{IntrospectionSignedResponseAlg: string(jose.ES256), IntrospectionEncryptedResponseAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.IntrospectionSignedResponseAlg, f.client.IntrospectionEncryptedResponseAlg = string(jose.ES256), alg

				return f.open(t, f.introspection, string(jose.ES256), alg)
			},
		},
		{
			"ShouldVerifyRequestObject", "request_object_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{RequestObjectSigningAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.RequestObjectSigningAlg = alg

				return f.requestObject(t, f.sign(t, alg, consts.JSONWebTokenTypeJWT, f.requestObjectClaims()))
			},
		},
		{
			"ShouldDecryptRequestObject", "request_object_encryption_alg_values_supported", encryption,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{RequestObjectSigningAlg: string(jose.ES256), RequestObjectEncryptionAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.RequestObjectSigningAlg, f.client.RequestObjectEncryptionAlg = string(jose.ES256), alg

				recipient := f.secretJWK(t, alg, consts.JSONWebTokenUseEncryption)

				if recipient == nil {
					recipient = new(findJWK(t, slices.Concat(f.server, f.keys), alg).Public())
				}

				token, _, err := jwt.EncodeNestedCompactEncrypted(t.Context(), f.requestObjectClaims(), &jwt.Headers{}, &jwt.Headers{}, findJWK(t, f.keys, string(jose.ES256)), recipient, jwt.DefaultContentEncryption(alg))
				require.NoError(t, err)

				return f.requestObject(t, token)
			},
		},
		{
			"ShouldVerifyTokenEndpointAssertion", "token_endpoint_auth_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{TokenEndpointAuthMethod: discoveryAssertionMethod(alg), TokenEndpointAuthSigningAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.TokenEndpointAuthMethod, f.client.TokenEndpointAuthSigningAlg = discoveryAssertionMethod(alg), alg

				_, _, err := f.provider.(*oauth2.Fosite).AuthenticateClientWithAuthHandler(t.Context(), newDiscoveryFormRequest("https://auth.example.com/token", nil), f.assertion(t, alg), f.config.GetTokenEndpointClientAuthStrategy(t.Context()))

				return err
			},
		},
		{
			"ShouldVerifyRevocationEndpointAssertion", "revocation_endpoint_auth_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{RevocationEndpointAuthMethod: discoveryAssertionMethod(alg), RevocationEndpointAuthSigningAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.RevocationEndpointAuthMethod, f.client.RevocationEndpointAuthSigningAlg = discoveryAssertionMethod(alg), alg

				_, _, err := f.provider.(*oauth2.Fosite).AuthenticateClientWithAuthHandler(t.Context(), newDiscoveryFormRequest("https://auth.example.com/token", nil), f.assertion(t, alg), f.config.GetRevocationEndpointClientAuthStrategy(t.Context()))

				return err
			},
		},
		{
			"ShouldVerifyIntrospectionEndpointAssertion", "introspection_endpoint_auth_signing_alg_values_supported", signature,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{IntrospectionEndpointAuthMethod: discoveryAssertionMethod(alg), IntrospectionEndpointAuthSigningAlg: alg}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.IntrospectionEndpointAuthMethod, f.client.IntrospectionEndpointAuthSigningAlg = discoveryAssertionMethod(alg), alg

				_, _, err := f.provider.(*oauth2.Fosite).AuthenticateClientWithAuthHandler(t.Context(), newDiscoveryFormRequest("https://auth.example.com/token", nil), f.assertion(t, alg), f.config.GetIntrospectionEndpointClientAuthStrategy(t.Context()))

				return err
			},
		},
		{
			"ShouldVerifyDPoPProof", "dpop_signing_alg_values_supported", asymmetric,
			func(_ string) *oauth2.ClientRegistrationMetadata { return nil },
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				_, err := f.config.GetDPoPStrategy(t.Context()).ValidateDPoPProof(t.Context(), http.MethodPost, "https://auth.example.com/token", f.proof(t, alg), false)

				return err
			},
		},
		{
			"ShouldVerifyBackChannelRequest", "backchannel_authentication_request_signing_alg_values_supported", asymmetric,
			func(alg string) *oauth2.ClientRegistrationMetadata {
				return &oauth2.ClientRegistrationMetadata{
					GrantTypes:                                 []string{consts.GrantTypeAuthorizationCode, string(oauth2.GrantTypeCIBA)},
					TokenEndpointAuthMethod:                    consts.ClientAuthMethodPrivateKeyJWT,
					BackChannelTokenDeliveryMode:               consts.CIBAModePoll,
					BackChannelAuthenticationRequestSigningAlg: alg,
				}
			},
			func(t *testing.T, f *discoveryAlgorithmFixture, alg string) error {
				f.client.BackChannelAuthenticationRequestSigningAlg = alg

				form := f.assertion(t, string(jose.ES256))
				form.Set(consts.FormParameterRequest, f.sign(t, alg, consts.JSONWebTokenTypeJWT, jwt.MapClaims{
					consts.ClaimIssuer:                 f.client.ID,
					consts.ClaimAudience:               f.config.Issuer,
					consts.ClaimJWTID:                  uuid.NewString(),
					consts.FormParameterBindingMessage: "W4SCT",
					consts.ClaimIssuedAt:               time.Now().Unix(),
					consts.ClaimNotBefore:              time.Now().Unix(),
					consts.ClaimExpirationTime:         time.Now().Add(time.Minute).Unix(),
					consts.FormParameterScope:          consts.ScopeOpenID,
					consts.FormParameterLoginHint:      "alice",
				}))

				_, err := f.provider.NewBackChannelAuthenticationRequest(t.Context(), newDiscoveryFormRequest("https://auth.example.com/bc-authorize", form), openid.NewDefaultSession())

				return err
			},
		},
	}
}

type discoveryAlgorithmFixture struct {
	config   *oauth2.Config
	provider oauth2.Provider
	strategy *jwt.DefaultStrategy
	server   []jose.JSONWebKey
	keys     []jose.JSONWebKey
	client   *oauth2.DefaultRegisteredClient
}

func newDiscoveryAlgorithmFixture(t *testing.T, keys, client []jose.JSONWebKey) (f *discoveryAlgorithmFixture) {
	t.Helper()

	f = &discoveryAlgorithmFixture{
		config: newDiscoveryAllEnabledConfig(),
		keys:   client,
		server: keys,
	}

	f.strategy = &jwt.DefaultStrategy{Config: f.config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: f.server})}

	f.config.JWTStrategy = f.strategy
	f.config.JWTSecuredAuthorizeResponseModeStrategy = f.strategy
	f.config.IntrospectionJWTResponseStrategy = f.strategy
	f.config.EndpointURLs.BackChannelAuthentication = "https://auth.example.com/bc-authorize"
	f.config.RevocationEndpointAuthSigningAlgValues = nil
	f.config.IntrospectionEndpointAuthMethods = []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT}
	f.config.RevocationEndpointAuthMethods = f.config.IntrospectionEndpointAuthMethods
	f.config.RequirePushedAuthorizationRequests = false
	f.config.RFC7591ClientRegistrationGrantTypes = []string{consts.GrantTypeAuthorizationCode, string(oauth2.GrantTypeCIBA)}

	clients := &jose.JSONWebKeySet{}

	for _, key := range f.keys {
		clients.Keys = append(clients.Keys, key.Public())
	}

	f.client = &oauth2.DefaultRegisteredClient{
		DefaultClient: &oauth2.DefaultClient{
			ID:            "test",
			ClientSecret:  oauth2.NewPlainTextClientSecret(testDiscoveryClientSecret),
			RedirectURIs:  []string{"https://client.example.com/callback"},
			ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
			GrantTypes:    []string{consts.GrantTypeAuthorizationCode, string(oauth2.GrantTypeCIBA)},
			Scopes:        []string{consts.ScopeOpenID},
		},
		JSONWebKeys:                  clients,
		TokenEndpointAuthMethod:      consts.ClientAuthMethodPrivateKeyJWT,
		BackChannelTokenDeliveryMode: consts.CIBAModePoll,
	}

	store := storage.NewMemoryStore()
	store.Clients["test"] = f.client

	f.provider = compose.Compose(f.config, store,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2HMACStrategy(f.config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(nil, f.strategy, f.config),
			Strategy:                   f.strategy,
		},
		slices.Concat([]compose.Factory{
			compose.OAuth2AuthorizeExplicitFactory,
			compose.OpenIDConnectExplicitFactory,
			compose.OAuth2TokenIntrospectionFactory,
			compose.OAuth2TokenRevocationFactory,
			compose.DPoPTokenFactory,
			compose.RFC7591ClientRegistrationFactory,
		}, compose.CIBAFactories())...,
	)

	return f
}

func (f *discoveryAlgorithmFixture) members(t *testing.T) (members map[string][]string) {
	t.Helper()

	metadata, err := f.provider.NewOpenIDConnectProviderMetadata(t.Context())
	require.NoError(t, err)

	members = map[string][]string{}

	for member, value := range marshalMembers(t, metadata) {
		if !strings.HasSuffix(member, "alg_values_supported") {
			continue
		}

		for _, alg := range value.([]any) {
			members[member] = append(members[member], alg.(string))
		}
	}

	return members
}

func (f *discoveryAlgorithmFixture) secretJWK(t *testing.T, alg, use string) (key *jose.JSONWebKey) {
	t.Helper()

	if !jwt.IsSignedJWTClientSecretAlgStr(alg) && !jwt.IsEncryptedJWTClientSecretAlgStr(alg) {
		return nil
	}

	enc := ""

	if use == consts.JSONWebTokenUseEncryption {
		enc = string(jwt.DefaultContentEncryption(alg))
	}

	key, err := jwt.NewClientSecretJWK(t.Context(), []byte(testDiscoveryClientSecret), "", alg, enc, use)
	require.NoError(t, err)

	return key
}

func (f *discoveryAlgorithmFixture) clientJWK(t *testing.T, alg, use string) (key *jose.JSONWebKey) {
	t.Helper()

	if key = f.secretJWK(t, alg, use); key != nil {
		return key
	}

	return findJWK(t, f.keys, alg)
}

func (f *discoveryAlgorithmFixture) register(t *testing.T, metadata *oauth2.ClientRegistrationMetadata) error {
	t.Helper()

	if metadata == nil {
		return nil
	}

	metadata.RedirectURIs = f.client.RedirectURIs
	metadata.JSONWebKeys = f.client.JSONWebKeys

	return rfc7591.NewLocalValidator(f.config).ValidateClientRegistrationMetadata(t.Context(), nil, metadata)
}

func (f *discoveryAlgorithmFixture) proof(t *testing.T, alg string) (proof string) {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: findJWK(t, f.keys, alg).Key}, (&jose.SignerOptions{EmbedJWK: true}).WithType(consts.JSONWebTokenTypeDPoP))
	require.NoError(t, err)

	payload, err := json.Marshal(map[string]any{
		consts.ClaimJWTID:      uuid.NewString(),
		consts.ClaimHTTPMethod: http.MethodPost,
		consts.ClaimHTTPURI:    "https://auth.example.com/token",
		consts.ClaimIssuedAt:   time.Now().Unix(),
	})
	require.NoError(t, err)

	object, err := signer.Sign(payload)
	require.NoError(t, err)

	proof, err = object.CompactSerialize()
	require.NoError(t, err)

	return proof
}

func (f *discoveryAlgorithmFixture) sign(t *testing.T, alg, typ string, claims jwt.MapClaims) (token string) {
	t.Helper()

	token, _, err := jwt.EncodeCompactSigned(t.Context(), claims, &jwt.Headers{Extra: map[string]any{consts.JSONWebTokenHeaderType: typ}}, f.clientJWK(t, alg, consts.JSONWebTokenUseSignature))
	require.NoError(t, err)

	return token
}

func (f *discoveryAlgorithmFixture) open(t *testing.T, issue func(t *testing.T) (string, error), sigAlg, encAlg string) error {
	t.Helper()

	token, err := issue(t)
	if err != nil {
		return err
	}

	if encAlg != "" {
		require.True(t, jwt.IsEncryptedJWT(token))

		jwe, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{jose.KeyAlgorithm(encAlg)}, jwt.ContentEncryptionAlgorithms)
		require.NoError(t, err)

		plaintext, err := jwe.Decrypt(f.clientJWK(t, encAlg, consts.JSONWebTokenUseEncryption))
		require.NoError(t, err)

		token = string(plaintext)
	}

	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(sigAlg)})
	require.NoError(t, err)

	key := f.secretJWK(t, sigAlg, consts.JSONWebTokenUseSignature)

	if key == nil {
		key = new(findJWK(t, f.server, sigAlg).Public())
	}

	_, err = jws.Verify(key)
	require.NoError(t, err)

	return nil
}

func (f *discoveryAlgorithmFixture) idToken(t *testing.T) (token string, err error) {
	t.Helper()

	session := openid.NewDefaultSession()
	session.Claims.Subject = "alice"

	request := oauth2.NewAccessRequest(session)
	request.Client = f.client
	request.Form = url.Values{}

	return compose.NewOpenIDConnectStrategy(nil, f.strategy, f.config).GenerateIDToken(t.Context(), time.Hour, request)
}

func (f *discoveryAlgorithmFixture) userinfo(t *testing.T) (token string, err error) {
	t.Helper()

	rw := httptest.NewRecorder()

	f.provider.WriteUserinfoResponse(t.Context(), rw, &oauth2.UserinfoRequest{Client: f.client}, &oauth2.UserinfoClaims{Subject: "alice"})

	return recordedToken(rw)
}

func (f *discoveryAlgorithmFixture) authorization(t *testing.T) (token string, err error) {
	t.Helper()

	requester := oauth2.NewAuthorizeRequest()
	requester.Client = f.client
	requester.RedirectURI = &url.URL{Scheme: "https", Host: "client.example.com", Path: "/callback"}
	requester.ResponseTypes = oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow}
	requester.ResponseMode = oauth2.ResponseModeQueryJWT

	responder := oauth2.NewAuthorizeResponse()
	responder.AddParameter(consts.FormParameterAuthorizationCode, "code")

	rw := httptest.NewRecorder()

	f.provider.WriteAuthorizeResponse(t.Context(), rw, requester, responder)

	location, err := rw.Result().Location()
	if err != nil {
		return "", errors.New(rw.Body.String())
	}

	return location.Query().Get(consts.FormParameterResponse), nil
}

func (f *discoveryAlgorithmFixture) introspection(t *testing.T) (token string, err error) {
	t.Helper()

	rw := httptest.NewRecorder()

	f.provider.WriteIntrospectionResponse(t.Context(), rw, &oauth2.IntrospectionResponse{Client: f.client})

	return recordedToken(rw)
}

func (f *discoveryAlgorithmFixture) requestObjectClaims() jwt.MapClaims {
	return jwt.MapClaims{
		consts.ClaimIssuer:               f.client.ID,
		consts.ClaimAudience:             f.config.Issuer,
		consts.FormParameterClientID:     f.client.ID,
		consts.FormParameterResponseType: consts.ResponseTypeAuthorizationCodeFlow,
		consts.FormParameterResponseMode: string(oauth2.ResponseModeJWT),
		consts.FormParameterScope:        consts.ScopeOpenID,
		consts.FormParameterNonce:        "a-nonce-for-openid",
		consts.FormParameterRedirectURI:  f.client.RedirectURIs[0],
		consts.FormParameterState:        "abcdefghijkl",
		consts.ClaimNotBefore:            time.Now().Unix(),
		consts.ClaimExpirationTime:       time.Now().Add(time.Minute).Unix(),
	}
}

func (f *discoveryAlgorithmFixture) requestObject(t *testing.T, token string) error {
	t.Helper()

	query := url.Values{
		consts.FormParameterClientID:     {f.client.ID},
		consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterScope:        {consts.ScopeOpenID},
		consts.FormParameterRequest:      {token},
	}

	_, err := f.provider.NewAuthorizeRequest(t.Context(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://auth.example.com/authorize?"+query.Encode(), nil))

	return err
}

func (f *discoveryAlgorithmFixture) assertion(t *testing.T, alg string) url.Values {
	t.Helper()

	return url.Values{
		consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
		consts.FormParameterClientAssertion: {f.sign(t, alg, jwt.JSONWebTokenTypeClientAuthentication, jwt.MapClaims{
			consts.ClaimIssuer:         f.client.ID,
			consts.ClaimSubject:        f.client.ID,
			consts.ClaimAudience:       f.config.Issuer,
			consts.ClaimJWTID:          uuid.NewString(),
			consts.ClaimExpirationTime: time.Now().Add(time.Minute).Unix(),
		})},
	}
}

func recordedToken(rw *httptest.ResponseRecorder) (token string, err error) {
	if rw.Code != http.StatusOK {
		return "", errors.New(rw.Body.String())
	}

	return rw.Body.String(), nil
}

func withIDTokenAlg(metadata *oauth2.ClientRegistrationMetadata) *oauth2.ClientRegistrationMetadata {
	if metadata != nil && metadata.IDTokenSignedResponseAlg == "" {
		metadata.IDTokenSignedResponseAlg = string(jose.ES256)
	}

	return metadata
}

func discoveryAssertionMethod(alg string) string {
	if jwt.IsSignedJWTClientSecretAlgStr(alg) {
		return consts.ClientAuthMethodClientSecretJWT
	}

	return consts.ClientAuthMethodPrivateKeyJWT
}

func newDiscoveryFormRequest(target string, form url.Values) (r *http.Request) {
	r = httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	return r
}

func findJWK(t *testing.T, keys []jose.JSONWebKey, alg string) (key *jose.JSONWebKey) {
	t.Helper()

	i := slices.IndexFunc(keys, func(key jose.JSONWebKey) bool { return key.Algorithm == alg })
	require.NotEqual(t, -1, i, alg)

	return &keys[i]
}

func discoverySignatureAlgorithms(symmetric bool) (algs []string) {
	for _, alg := range slices.Concat(jwt.SignatureAlgorithms, jwt.MLDSASignatureAlgorithms) {
		if symmetric || !jwt.IsSignedJWTClientSecretAlg(alg) {
			algs = append(algs, string(alg))
		}
	}

	return algs
}

func discoveryKeyAlgorithms() (algs []string) {
	algs = append(algs, string(jose.RSA1_5))

	for _, alg := range jwt.EncryptionKeyAlgorithms {
		algs = append(algs, string(alg))
	}

	return append(algs, experimentalKeyAlgorithms()...)
}

func experimentalSignatureAlgorithms() (algs []string) {
	for _, alg := range jwt.MLDSASignatureAlgorithms {
		algs = append(algs, string(alg))
	}

	return algs
}

func experimentalKeyAlgorithms() (algs []string) {
	for _, alg := range slices.Concat(jwt.HPKEEncryptionKeyAlgorithms, jwt.HPKEIntegratedEncryptionAlgorithms, jwt.HPKEPostQuantumEncryptionKeyAlgorithms) {
		algs = append(algs, string(alg))
	}

	return algs
}

func discoveryIssuerJWKs() []jose.JSONWebKey {
	return []jose.JSONWebKey{
		{Key: gen.MustRSAKey(), KeyID: "rs256", Algorithm: string(jose.RS256), Use: consts.JSONWebTokenUseSignature},
		{Key: gen.MustES256Key(), KeyID: "es256", Algorithm: string(jose.ES256), Use: consts.JSONWebTokenUseSignature},
	}
}

func discoveryJWKs(t *testing.T) (keys []jose.JSONWebKey) {
	t.Helper()

	for _, alg := range slices.Concat(discoverySignatureAlgorithms(false), discoveryKeyAlgorithms()) {
		key := jose.JSONWebKey{KeyID: alg, Algorithm: alg, Use: consts.JSONWebTokenUseSignature}

		switch {
		case jwt.IsEncryptedJWTClientSecretAlgStr(alg), slices.Contains(experimentalSignatureAlgorithms(), alg), slices.Contains(experimentalKeyAlgorithms(), alg):
			continue
		case strings.HasPrefix(alg, "RSA"):
			key.Key, key.Use = gen.MustRSAKey(), consts.JSONWebTokenUseEncryption
		case strings.HasPrefix(alg, "ECDH"):
			key.Key, key.Use = gen.MustES256Key(), consts.JSONWebTokenUseEncryption
		case strings.HasPrefix(alg, "ES"):
			curve := map[string]elliptic.Curve{string(jose.ES256): elliptic.P256(), string(jose.ES384): elliptic.P384(), string(jose.ES512): elliptic.P521()}[alg]

			private, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)

			key.Key = private
		case strings.HasPrefix(alg, "Ed"):
			_, private, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)

			key.Key = private
		default:
			key.Key = gen.MustRSAKey()
		}

		keys = append(keys, key)
	}

	return append(keys, experimentalJWKs(t)...)
}

func experimentalJWKs(t *testing.T) (keys []jose.JSONWebKey) {
	t.Helper()

	add := func(use string, generate func() (any, error), algs ...string) {
		for _, alg := range algs {
			key, err := generate()
			require.NoError(t, err)

			keys = append(keys, jose.JSONWebKey{Key: key, KeyID: alg, Algorithm: alg, Use: use})
		}
	}

	// RFC 9964 Section 5.
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		add(consts.JSONWebTokenUseSignature, func() (any, error) { return mldsa.GenerateKey(params) }, params.String())
	}

	// draft-ietf-jose-hpke-encrypt-22 Section 4.
	for _, ec := range []struct {
		curve elliptic.Curve
		algs  []string
	}{
		{elliptic.P256(), []string{string(jose.HPKE_0), string(jose.HPKE_0_KE), string(jose.HPKE_7), string(jose.HPKE_7_KE)}},
		{elliptic.P384(), []string{string(jose.HPKE_1), string(jose.HPKE_1_KE)}},
		{elliptic.P521(), []string{string(jose.HPKE_2), string(jose.HPKE_2_KE)}},
	} {
		add(consts.JSONWebTokenUseEncryption, func() (any, error) { return ecdsa.GenerateKey(ec.curve, rand.Reader) }, ec.algs...)
	}

	add(consts.JSONWebTokenUseEncryption, func() (any, error) { return ecdh.X25519().GenerateKey(rand.Reader) }, string(jose.HPKE_3), string(jose.HPKE_3_KE), string(jose.HPKE_4))

	// draft-ietf-jose-hpke-pq-pqt-02 Section 4.
	for alg, kem := range map[jose.KeyAlgorithm]hpke.KEM{jose.HPKE_8_KE: hpke.MLKEM768P256(), jose.HPKE_9_KE: hpke.MLKEM768X25519(), jose.HPKE_10_KE: hpke.MLKEM1024P384(), jose.HPKE_12_KE: hpke.MLKEM768(), jose.HPKE_13_KE: hpke.MLKEM1024()} {
		add(consts.JSONWebTokenUseEncryption, func() (any, error) { return kem.GenerateKey() }, string(alg))
	}

	return keys
}
