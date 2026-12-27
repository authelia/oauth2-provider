// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestWellKnownURLs(t *testing.T) {
	testCases := []struct {
		name, issuer, insert, append string
		err                          bool
	}{
		{name: "ShouldHandleNoPath", issuer: "https://ex.com", insert: "https://ex.com/.well-known/oauth-authorization-server", append: "https://ex.com/.well-known/oauth-authorization-server"},
		{name: "ShouldStripTrailingSlash", issuer: "https://ex.com/tenant/", insert: "https://ex.com/.well-known/oauth-authorization-server/tenant", append: "https://ex.com/tenant/.well-known/oauth-authorization-server"},
		{name: "ShouldHandleMultipleSegments", issuer: "https://ex.com/a/b", insert: "https://ex.com/.well-known/oauth-authorization-server/a/b", append: "https://ex.com/a/b/.well-known/oauth-authorization-server"},
		{name: "ShouldPreserveEncodedQuestionMark", issuer: "https://ex.com/a%3Fb", insert: "https://ex.com/.well-known/oauth-authorization-server/a%3Fb", append: "https://ex.com/a%3Fb/.well-known/oauth-authorization-server"},
		{name: "ShouldPreserveEncodedHash", issuer: "https://ex.com/a%23b", insert: "https://ex.com/.well-known/oauth-authorization-server/a%23b", append: "https://ex.com/a%23b/.well-known/oauth-authorization-server"},
		{name: "ShouldPreserveEncodedSlash", issuer: "https://ex.com/a%2Fb", insert: "https://ex.com/.well-known/oauth-authorization-server/a%2Fb", append: "https://ex.com/a%2Fb/.well-known/oauth-authorization-server"},
		{name: "ShouldRejectQuery", issuer: "https://ex.com?x=1", err: true},
		{name: "ShouldRejectFragment", issuer: "https://ex.com/a#f", err: true},
		{name: "ShouldRejectRelative", issuer: "/a", err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ins, err1 := oauth2.WellKnownURLInsert(tc.issuer, oauth2.WellKnownOAuthAuthorizationServerSuffix)
			app, err2 := oauth2.WellKnownURLAppend(tc.issuer, oauth2.WellKnownOAuthAuthorizationServerSuffix)

			if tc.err {
				assert.Error(t, err1)
				assert.Error(t, err2)

				return
			}

			require.NoError(t, err1)
			require.NoError(t, err2)
			assert.Equal(t, tc.insert, ins)
			assert.Equal(t, tc.append, app)
		})
	}

	app, err := oauth2.WellKnownURLAppend("https://ex.com/tenant/", oauth2.WellKnownOpenIDConfigurationSuffix)
	require.NoError(t, err)
	assert.Equal(t, "https://ex.com/tenant/.well-known/openid-configuration", app)
}

func TestDiscoveryHookRuns(t *testing.T) {
	hook := &discoveryTestHook{}
	config := newDiscoveryAllEnabledConfig()
	config.DiscoveryMetadataHooks = []oauth2.DiscoveryMetadataHook{hook}

	provider := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

	metadata, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
	require.NoError(t, err)

	assert.Equal(t, 1, hook.calls)
	assert.Equal(t, "https://auth.example.com/check", marshalMembers(t, metadata)["check_session_iframe"])

	oauth, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
	require.NoError(t, err)

	assert.Equal(t, 2, hook.calls)
	assert.NotContains(t, marshalMembers(t, oauth), "check_session_iframe")

	hook.err = errors.New("boom")

	_, err = provider.NewOpenIDConnectProviderMetadata(t.Context())
	assert.Error(t, err)
}

func TestDiscoveryHookFAPI2SecurityProfileWithoutRS256(t *testing.T) {
	config := newDiscoveryAllEnabledConfig()
	config.FAPI2SecurityProfile = true
	config.RevocationEndpointAuthSigningAlgValues = []string{string(jose.ES256)}
	config.DiscoveryMetadataHooks = []oauth2.DiscoveryMetadataHook{&discoveryMutateHook{mutate: func(m *oauth2.OpenIDConnectProviderMetadata) {
		m.IDTokenSigningAlgValuesSupported = []string{string(jose.ES256)}
	}}}

	provider := composeDiscoveryOpenID(config, newDiscoveryES256Strategy(config))

	metadata, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
	require.NoError(t, err)

	assert.Equal(t, []string{string(jose.ES256)}, metadata.IDTokenSigningAlgValuesSupported)
}

func TestDiscoveryHookFAPI2SecurityProfileWithoutIDTokenAlgorithms(t *testing.T) {
	config := newDiscoveryAllEnabledConfig()
	config.FAPI2SecurityProfile = true
	config.RevocationEndpointAuthSigningAlgValues = []string{string(jose.ES256)}
	config.DiscoveryMetadataHooks = []oauth2.DiscoveryMetadataHook{&discoveryMutateHook{mutate: func(m *oauth2.OpenIDConnectProviderMetadata) {
		m.IDTokenSigningAlgValuesSupported = nil
	}}}

	provider := composeDiscoveryOpenID(config, newDiscoveryES256Strategy(config))

	_, err := provider.NewOpenIDConnectProviderMetadata(t.Context())

	assert.EqualError(t, err, "the discovery metadata hooks produced invalid metadata: the openid provider metadata requires 'id_token_signing_alg_values_supported'")
}

func TestDiscoverySigningFAPI2SecurityProfile(t *testing.T) {
	testCases := []struct {
		name     string
		keys     []jose.JSONWebKey
		expected string
		err      string
	}{
		{
			name: "ShouldSignWithAPermittedAlgorithmOverRS256",
			keys: []jose.JSONWebKey{
				{Key: gen.MustRSAKey(), KeyID: "rsa", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.RS256)},
				{Key: gen.MustES256Key(), KeyID: "ec", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.ES256)},
			},
			expected: string(jose.ES256),
		},
		{
			name: "ShouldErrorWithoutAPermittedAlgorithm",
			keys: []jose.JSONWebKey{
				{Key: gen.MustRSAKey(), KeyID: "rsa", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.RS256)},
			},
			err: "unable to sign the discovery metadata: the signing strategy has no signing algorithm the security profile permits",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newDiscoveryAllEnabledConfig()
			config.FAPI2SecurityProfile = true
			config.RevocationEndpointAuthSigningAlgValues = []string{string(jose.ES256)}
			config.DiscoveryMetadataSigningStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: tc.keys})}

			provider := composeDiscoveryOpenID(config, newDiscoveryES256Strategy(config))

			metadata, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)

			raw, err := base64.RawURLEncoding.DecodeString(strings.Split(metadata.SignedMetadata, ".")[0])
			require.NoError(t, err)

			header := map[string]any{}
			require.NoError(t, json.Unmarshal(raw, &header))

			assert.Equal(t, tc.expected, header["alg"])
		})
	}
}

func TestDiscoveryHookInvalidMetadataErrors(t *testing.T) {
	testCases := []struct {
		name   string
		openid bool
		mutate func(metadata *oauth2.OpenIDConnectProviderMetadata)
		err    string
	}{
		{"ShouldErrorIssuerRemoved", false, func(m *oauth2.OpenIDConnectProviderMetadata) { m.Issuer = "" }, "the discovery metadata hooks produced invalid metadata: the 'issuer' must be 'https://auth.example.com' but it is ''"},
		{"ShouldErrorIssuerChanged", true, func(m *oauth2.OpenIDConnectProviderMetadata) { m.Issuer = "https://changed.example.com" }, "the discovery metadata hooks produced invalid metadata: the 'issuer' must be 'https://auth.example.com' but it is 'https://changed.example.com'"},
		{"ShouldErrorResponseTypesRemoved", false, func(m *oauth2.OpenIDConnectProviderMetadata) { m.ResponseTypesSupported = nil }, "the discovery metadata hooks produced invalid metadata: the authorization server metadata requires 'response_types_supported' but no handler supports a response type"},
		{"ShouldErrorTokenEndpointRemoved", false, func(m *oauth2.OpenIDConnectProviderMetadata) { m.TokenEndpoint = "" }, "the discovery metadata hooks produced invalid metadata: the authorization server metadata requires a 'token_endpoint' as a grant type other than 'implicit' is supported"},
		{"ShouldErrorJWKSURIRemoved", true, func(m *oauth2.OpenIDConnectProviderMetadata) { m.JWKSURI = "" }, "the discovery metadata hooks produced invalid metadata: the openid provider metadata requires a 'jwks_uri'"},
		{"ShouldErrorRS256Removed", true, func(m *oauth2.OpenIDConnectProviderMetadata) {
			m.IDTokenSigningAlgValuesSupported = []string{string(jose.ES256)}
		}, "the discovery metadata hooks produced invalid metadata: the openid provider metadata requires 'id_token_signing_alg_values_supported' to include 'RS256'"},
		{"ShouldErrorSubjectTypesRemoved", true, func(m *oauth2.OpenIDConnectProviderMetadata) { m.SubjectTypesSupported = nil }, "the discovery metadata hooks produced invalid metadata: the openid provider metadata requires 'subject_types_supported'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newDiscoveryAllEnabledConfig()
			config.DiscoveryMetadataHooks = []oauth2.DiscoveryMetadataHook{&discoveryMutateHook{mutate: tc.mutate}}

			provider := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

			var (
				metadata any
				err      error
			)

			if tc.openid {
				metadata, err = provider.NewOpenIDConnectProviderMetadata(t.Context())
			} else {
				metadata, err = provider.NewOAuth2AuthorizationServerMetadata(t.Context())
			}

			assert.Nil(t, metadata)
			assert.EqualError(t, err, tc.err)
		})
	}
}

func TestDiscoverySignedMetadata(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   func() *jwt.DefaultIssuer
		expected string
		err      string
	}{
		{
			"ShouldSignWithRS256",
			func() *jwt.DefaultIssuer {
				return jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())
			},
			"RS256",
			"",
		},
		{
			"ShouldPreferRS256",
			func() *jwt.DefaultIssuer {
				return jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
					{Key: gen.MustES256Key(), KeyID: "ec", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.ES256)},
					{Key: gen.MustRSAKey(), KeyID: "rsa", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.RS256)},
				}})
			},
			"RS256",
			"",
		},
		{
			"ShouldSignWithES256WhenOnlyES256",
			func() *jwt.DefaultIssuer {
				return jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
					{Key: gen.MustES256Key(), KeyID: "ec", Use: jwt.JSONWebTokenUseSignature, Algorithm: string(jose.ES256)},
				}})
			},
			"ES256",
			"",
		},
		{
			"ShouldErrorWithoutSigningAlgorithms",
			func() *jwt.DefaultIssuer {
				return jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{})
			},
			"",
			"unable to sign the discovery metadata: the signing strategy has no signing algorithms",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newDiscoveryAllEnabledConfig()
			config.DiscoveryMetadataSigningStrategy = &jwt.DefaultStrategy{Config: config, Issuer: tc.issuer()}

			provider := compose.ComposeAllEnabled(config, storage.NewMemoryStore(), gen.MustRSAKey())

			metadata, err := provider.NewOpenIDConnectProviderMetadata(t.Context())
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)

				_, err = provider.NewOAuth2AuthorizationServerMetadata(t.Context())
				assert.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.NotEmpty(t, metadata.SignedMetadata)

			oauth, err := provider.NewOAuth2AuthorizationServerMetadata(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, oauth.SignedMetadata)

			for _, token := range []string{metadata.SignedMetadata, oauth.SignedMetadata} {
				header := testDecodeJWTHeader(t, token)

				assert.Equal(t, tc.expected, header["alg"])

				claims := testDecodeJWTPayload(t, token)

				assert.Equal(t, "https://auth.example.com", claims["iss"])
				assert.Contains(t, claims, "token_endpoint")
				assert.NotContains(t, claims, "signed_metadata")
			}
		})
	}
}

func TestWriteDiscoveryResponse(t *testing.T) {
	provider := compose.ComposeAllEnabled(newDiscoveryAllEnabledConfig(), storage.NewMemoryStore(), gen.MustRSAKey())

	rw := httptest.NewRecorder()
	provider.WriteDiscoveryResponse(t.Context(), rw, map[string]any{"issuer": "https://auth.example.com"})

	assert.Equal(t, http.StatusOK, rw.Code)
	assert.Equal(t, "application/json;charset=UTF-8", rw.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"issuer":"https://auth.example.com"}`, rw.Body.String())

	rw = httptest.NewRecorder()
	provider.WriteDiscoveryResponse(t.Context(), rw, map[string]any{"x": make(chan int)})

	assert.Equal(t, http.StatusInternalServerError, rw.Code)
	assert.Empty(t, rw.Body.String())
}

type discoveryTestHook struct {
	calls int
	err   error
}

func (h *discoveryTestHook) HandleDiscoveryMetadata(_ context.Context, metadata *oauth2.OpenIDConnectProviderMetadata) error {
	h.calls++

	if h.err != nil {
		return h.err
	}

	metadata.OpenIDConnectSessionManagementMetadata = &oauth2.OpenIDConnectSessionManagementMetadata{CheckSessionIFrame: "https://auth.example.com/check"}

	return nil
}

type discoveryMutateHook struct {
	mutate func(metadata *oauth2.OpenIDConnectProviderMetadata)
}

func (h *discoveryMutateHook) HandleDiscoveryMetadata(_ context.Context, metadata *oauth2.OpenIDConnectProviderMetadata) error {
	h.mutate(metadata)

	return nil
}

func newDiscoveryES256Strategy(config *oauth2.Config) *jwt.DefaultStrategy {
	return &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: gen.MustES256Key(), KeyID: "es256", Algorithm: string(jose.ES256), Use: jwt.JSONWebTokenUseSignature},
	}})}
}
