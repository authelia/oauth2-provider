// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestEndpointAuthMethodsEnforced(t *testing.T) {
	testCases := []struct {
		name     string
		config   *Config
		strategy EndpointClientAuthStrategy
		hint     string
	}{
		{"ShouldEnforceAtTheIntrospectionEndpoint", &Config{IntrospectionEndpointAuthMethods: []string{consts.ClientAuthMethodPrivateKeyJWT}}, &IntrospectionEndpointClientAuthStrategy{}, "introspection"},
		{"ShouldEnforceAtTheRevocationEndpoint", &Config{RevocationEndpointAuthMethods: []string{consts.ClientAuthMethodPrivateKeyJWT}}, &RevocationEndpointClientAuthStrategy{}, "revocation"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := authenticateWithMethodsConfig(t, tc.config, tc.strategy)
			require.Error(t, err)

			assert.True(t, errors.Is(err, ErrInvalidClient))
			assert.Contains(t, ErrorToRFC6749Error(err).HintField, tc.hint)

			assert.NoError(t, authenticateWithMethodsConfig(t, tc.config, &TokenEndpointClientAuthStrategy{}))
		})
	}
}

func TestTokenEndpointAuthMethodsNarrowed(t *testing.T) {
	config := &Config{TokenEndpointAuthMethods: []string{consts.ClientAuthMethodClientSecretPost}}

	err := authenticateWithMethodsConfig(t, config, &TokenEndpointClientAuthStrategy{})
	require.Error(t, err)

	assert.True(t, errors.Is(err, ErrInvalidClient))
	assert.Contains(t, ErrorToRFC6749Error(err).HintField, "token")

	assert.NoError(t, authenticateWithMethodsConfig(t, config, &IntrospectionEndpointClientAuthStrategy{}))

	config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodClientSecretBasic}

	assert.NoError(t, authenticateWithMethodsConfig(t, config, &TokenEndpointClientAuthStrategy{}))
	assert.Equal(t, []string{consts.ClientAuthMethodClientSecretBasic}, SupportedTokenEndpointAuthMethods(t.Context(), config))
}

func TestSupportedEndpointAuthMethods(t *testing.T) {
	base := []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretPost, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodNone}

	config := &Config{
		TokenEndpointAuthMethods:         []string{consts.ClientAuthMethodClientSecretBasic},
		RevocationEndpointAuthMethods:    []string{consts.ClientAuthMethodPrivateKeyJWT},
		IntrospectionEndpointAuthMethods: []string{consts.ClientAuthMethodClientSecretPost},
	}

	testCases := []struct {
		name     string
		config   *Config
		endpoint ClientAuthEndpoint
		expected []string
	}{
		{"ShouldReturnTheConfiguredTokenMethods", config, ClientAuthEndpointToken, []string{consts.ClientAuthMethodClientSecretBasic}},
		{"ShouldReturnTheConfiguredRevocationMethods", config, ClientAuthEndpointRevocation, []string{consts.ClientAuthMethodPrivateKeyJWT}},
		{"ShouldReturnTheConfiguredIntrospectionMethods", config, ClientAuthEndpointIntrospection, []string{consts.ClientAuthMethodClientSecretPost}},
		{"ShouldFallBackToTheStrategyForRevocation", &Config{}, ClientAuthEndpointRevocation, base},
		{"ShouldFallBackToTheStrategyForIntrospection", &Config{}, ClientAuthEndpointIntrospection, base},
		{"ShouldFallBackToTheStrategyForAnUnknownEndpoint", config, ClientAuthEndpoint("userinfo"), base},
		{"ShouldDropAMethodTheStrategyDoesNotSupport", &Config{TokenEndpointAuthMethods: []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodPrivateKeyJWT, "private_key_jw"}}, ClientAuthEndpointToken, []string{consts.ClientAuthMethodPrivateKeyJWT}},
		{"ShouldKeepAnMTLSMethodWhenMTLSIsEnabled", &Config{MTLSEnabled: true, TokenEndpointAuthMethods: []string{consts.ClientAuthMethodTLSClientAuth}}, ClientAuthEndpointToken, []string{consts.ClientAuthMethodTLSClientAuth}},
		{"ShouldKeepAccessTokenTypesForIntrospection", &Config{IntrospectionEndpointAuthMethods: []string{consts.AuthSchemeBearer, consts.AuthSchemeDPoP, consts.ClientAuthMethodPrivateKeyJWT}}, ClientAuthEndpointIntrospection, []string{consts.AuthSchemeBearer, consts.AuthSchemeDPoP, consts.ClientAuthMethodPrivateKeyJWT}},
		{"ShouldDropAccessTokenTypesForRevocation", &Config{RevocationEndpointAuthMethods: []string{consts.AuthSchemeBearer, consts.ClientAuthMethodPrivateKeyJWT}}, ClientAuthEndpointRevocation, []string{consts.ClientAuthMethodPrivateKeyJWT}},
		{"ShouldReturnEmptyWhenNoConfiguredMethodIsSupported", &Config{TokenEndpointAuthMethods: []string{consts.ClientAuthMethodTLSClientAuth}}, ClientAuthEndpointToken, []string{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, SupportedEndpointAuthMethods(t.Context(), tc.config, tc.endpoint))
		})
	}
}

func TestIsAccessTokenTypeAuthMethod(t *testing.T) {
	testCases := []struct {
		name     string
		method   string
		expected bool
	}{
		{"ShouldAcceptBearer", consts.AuthSchemeBearer, true},
		{"ShouldAcceptDPoP", consts.AuthSchemeDPoP, true},
		{"ShouldRefuseClientSecretBasic", consts.ClientAuthMethodClientSecretBasic, false},
		{"ShouldRefusePrivateKeyJWT", consts.ClientAuthMethodPrivateKeyJWT, false},
		{"ShouldRefuseNone", consts.ClientAuthMethodNone, false},
		{"ShouldRefuseTLSClientAuth", consts.ClientAuthMethodTLSClientAuth, false},
		{"ShouldRefuseLowercaseBearer", "bearer", false},
		{"ShouldRefuseEmpty", "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsAccessTokenTypeAuthMethod(tc.method))
		})
	}
}

func TestSupportedEndpointAuthSigningAlgValues(t *testing.T) {
	config := &Config{
		ClientAssertionSigningAlgValues:           []string{"RS256", "ES256"},
		RevocationEndpointAuthSigningAlgValues:    []string{"PS256"},
		IntrospectionEndpointAuthSigningAlgValues: []string{"EdDSA"},
	}

	testCases := []struct {
		name     string
		config   *Config
		endpoint ClientAuthEndpoint
		expected []string
	}{
		{"ShouldUseTheClientAssertionAlgorithmsForToken", config, ClientAuthEndpointToken, []string{"RS256", "ES256"}},
		{"ShouldReturnTheConfiguredRevocationAlgorithms", config, ClientAuthEndpointRevocation, []string{"PS256"}},
		{"ShouldReturnTheConfiguredIntrospectionAlgorithms", config, ClientAuthEndpointIntrospection, []string{"EdDSA"}},
		{"ShouldFallBackForRevocation", &Config{ClientAssertionSigningAlgValues: []string{"RS256"}}, ClientAuthEndpointRevocation, []string{"RS256"}},
		{"ShouldFallBackForIntrospection", &Config{ClientAssertionSigningAlgValues: []string{"RS256"}}, ClientAuthEndpointIntrospection, []string{"RS256"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, SupportedEndpointAuthSigningAlgValues(t.Context(), tc.config, tc.endpoint))
		})
	}
}

func TestAuthMethodsSupportedMTLS(t *testing.T) {
	base := []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretPost, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodNone}

	off := &DefaultClientAuthenticationStrategy{Config: &Config{}}
	assert.Equal(t, base, off.AuthMethodsSupported(t.Context()))

	on := &DefaultClientAuthenticationStrategy{Config: &Config{MTLSEnabled: true}}
	assert.Equal(t, append(append([]string{}, base...), consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth), on.AuthMethodsSupported(t.Context()))

	forwardedWithoutRoots := &DefaultClientAuthenticationStrategy{Config: &Config{MTLSEnabled: true, MTLSClientCertificateHeader: "X-Forwarded-Tls-Client-Cert"}}
	assert.Equal(t, append(append([]string{}, base...), consts.ClientAuthMethodSelfSignedTLSClientAuth), forwardedWithoutRoots.AuthMethodsSupported(t.Context()))

	forwardedWithRoots := &DefaultClientAuthenticationStrategy{Config: &Config{MTLSEnabled: true, MTLSClientCertificateHeader: "X-Forwarded-Tls-Client-Cert", MTLSClientCertificateRoots: x509.NewCertPool()}}
	assert.Equal(t, append(append([]string{}, base...), consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth), forwardedWithRoots.AuthMethodsSupported(t.Context()))

	config := &Config{}
	assert.Equal(t, base, SupportedTokenEndpointAuthMethods(t.Context(), config))
}

func TestUnconfiguredEndpointListsUnchanged(t *testing.T) {
	config := &Config{}

	assert.Nil(t, config.GetTokenEndpointAuthMethods(t.Context()))
	assert.Nil(t, config.GetRevocationEndpointAuthMethods(t.Context()))
	assert.Nil(t, config.GetIntrospectionEndpointAuthMethods(t.Context()))
	assert.Nil(t, config.GetRevocationEndpointAuthSigningAlgValues(t.Context()))
	assert.Nil(t, config.GetIntrospectionEndpointAuthSigningAlgValues(t.Context()))

	testCases := []struct {
		name     string
		strategy EndpointClientAuthStrategy
	}{
		{"ShouldAuthenticateAtTheTokenEndpoint", &TokenEndpointClientAuthStrategy{}},
		{"ShouldAuthenticateAtTheRevocationEndpoint", &RevocationEndpointClientAuthStrategy{}},
		{"ShouldAuthenticateAtTheIntrospectionEndpoint", &IntrospectionEndpointClientAuthStrategy{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NoError(t, authenticateWithMethodsConfig(t, config, tc.strategy))
		})
	}
}

func TestEndpointAuthSigningAlgValuesReplaceAllowList(t *testing.T) {
	const audience = "https://as.example.com"

	key := gen.MustRSAKey()

	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "kid-foo", Use: "sig", Algorithm: "RS256", Key: &key.PublicKey}}}

	claims := jwt.MapClaims{
		consts.ClaimSubject:        "test",
		consts.ClaimIssuer:         "test",
		consts.ClaimJWTID:          "12345",
		consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
		consts.ClaimAudience:       []string{audience},
	}

	form := url.Values{
		consts.FormParameterClientAssertion:     []string{mustGenerateClientAssertion(t, claims, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", key)},
		consts.FormParameterClientAssertionType: []string{consts.ClientAssertionTypeJWTBearer},
	}

	testCases := []struct {
		name     string
		config   *Config
		strategy EndpointClientAuthStrategy
		err      bool
	}{
		{"ShouldRejectRevocationAssertionOutsideList", &Config{RevocationEndpointAuthSigningAlgValues: []string{"ES256"}}, &RevocationEndpointClientAuthStrategy{}, true},
		{"ShouldAcceptRevocationAssertionInsideList", &Config{RevocationEndpointAuthSigningAlgValues: []string{"RS256"}}, &RevocationEndpointClientAuthStrategy{}, false},
		{"ShouldRejectIntrospectionAssertionOutsideList", &Config{IntrospectionEndpointAuthSigningAlgValues: []string{"ES256"}}, &IntrospectionEndpointClientAuthStrategy{}, true},
		{"ShouldNotApplyRevocationListAtToken", &Config{RevocationEndpointAuthSigningAlgValues: []string{"ES256"}}, &TokenEndpointClientAuthStrategy{}, false},
		{"ShouldReplaceGlobalAllowList", &Config{ClientAssertionSigningAlgValues: []string{"ES256"}, RevocationEndpointAuthSigningAlgValues: []string{"RS256"}}, &RevocationEndpointClientAuthStrategy{}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.config.JWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy()
			tc.config.Issuer = audience
			tc.config.JWTStrategy = &jwt.DefaultStrategy{Config: tc.config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

			store := storage.NewMemoryStore()
			store.Clients["test"] = &DefaultJARClient{
				DefaultClient:           &DefaultClient{ID: "test"},
				JSONWebKeys:             set,
				TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT,
			}

			provider := &Fosite{Store: store, Config: tc.config}

			_, _, err := provider.AuthenticateClientWithAuthHandler(t.Context(), &http.Request{Header: http.Header{}}, form, tc.strategy)

			if tc.err {
				require.Error(t, err)

				return
			}

			require.NoError(t, ErrorToDebugRFC6749Error(err))
		})
	}
}

func TestIntrospectionBearerCredentialHonorsAuthMethods(t *testing.T) {
	testCases := []struct {
		name      string
		methods   []string
		scheme    string
		challenge string
	}{
		{"ShouldRejectBearerWhenOnlyPrivateKeyJWTListed", []string{consts.ClientAuthMethodPrivateKeyJWT}, "Bearer", `Bearer error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons.", DPoP algs="ES256"`},
		{"ShouldAcceptBearerWhenBearerListed", []string{"Bearer"}, "Bearer", ""},
		{"ShouldRejectDPoPWhenOnlyBearerListed", []string{"Bearer"}, "DPoP", `Bearer, DPoP error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons.", algs="ES256"`},
		{"ShouldAcceptBearerWithNoList", nil, "Bearer", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{
				IntrospectionEndpointAuthMethods: tc.methods,
				TokenIntrospectionHandlers:       TokenIntrospectionHandlers{&bearerIntrospector{}},
				DPoPEnabled:                      true,
				DPoPAllowedJWSAlgorithms:         []string{"ES256"},
			}

			provider := &Fosite{Store: storage.NewMemoryStore(), Config: config}

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/introspect", strings.NewReader(url.Values{consts.FormParameterToken: {"target"}}.Encode()))
			r.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
			r.Header.Set(consts.HeaderAuthorization, tc.scheme+" caller-token")

			_, err := provider.NewIntrospectionRequest(t.Context(), r, &DefaultSession{})

			if tc.challenge != "" {
				require.ErrorIs(t, err, ErrInvalidToken)
				assert.Contains(t, ErrorToRFC6749Error(err).HintField, "introspection")

				rw := httptest.NewRecorder()

				provider.WriteIntrospectionError(t.Context(), rw, r, err)

				assert.Equal(t, http.StatusUnauthorized, rw.Code)
				assert.Equal(t, tc.challenge, rw.Header().Get(consts.HeaderWWWAuthenticate))
				assert.Contains(t, rw.Body.String(), `"error":"invalid_token"`)

				return
			}

			assert.False(t, errors.Is(err, ErrInvalidToken))
		})
	}
}

func TestIntrospectionIgnoresTheDPoPSchemeWhenDPoPDisabled(t *testing.T) {
	testCases := []struct {
		name      string
		dpop      bool
		disabled  bool
		expected  error
		code      int
		challenge string
	}{
		{name: "ShouldFallBackToClientAuthentication", expected: ErrInvalidClient, code: http.StatusUnauthorized, challenge: `Basic realm="oauth2"`},
		{name: "ShouldChallengeWithoutErrorWhenClientAuthenticationIsDisabled", disabled: true, expected: ErrInvalidToken, code: http.StatusUnauthorized, challenge: `Bearer`},
		{name: "ShouldReadTheCredentialWhenDPoPEnabled", dpop: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			introspector := &countingBearerIntrospector{}

			config := &Config{
				TokenIntrospectionHandlers:              TokenIntrospectionHandlers{introspector},
				DPoPEnabled:                             tc.dpop,
				IntrospectionEndpointClientAuthDisabled: tc.disabled,
			}

			provider := &Fosite{Store: storage.NewMemoryStore(), Config: config}

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/introspect", strings.NewReader(url.Values{consts.FormParameterToken: {"target"}}.Encode()))
			r.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
			r.Header.Set(consts.HeaderAuthorization, "DPoP caller-token")

			_, err := provider.NewIntrospectionRequest(t.Context(), r, &DefaultSession{})

			assert.Equal(t, tc.dpop, introspector.tokens["caller-token"])

			if tc.dpop {
				return
			}

			require.ErrorIs(t, err, tc.expected)

			rw := httptest.NewRecorder()

			provider.WriteIntrospectionError(t.Context(), rw, r, err)

			assert.Equal(t, tc.code, rw.Code)
			assert.True(t, strings.HasPrefix(rw.Header().Get(consts.HeaderWWWAuthenticate), tc.challenge), rw.Header().Get(consts.HeaderWWWAuthenticate))

			if tc.challenge == "Bearer" {
				assert.Equal(t, tc.challenge, rw.Header().Get(consts.HeaderWWWAuthenticate))
			}
		})
	}
}

func TestCustomEndpointStrategyAuthMethodsEnforced(t *testing.T) {
	config := &Config{IntrospectionEndpointAuthMethods: []string{consts.ClientAuthMethodPrivateKeyJWT}}

	err := authenticateWithMethodsConfig(t, config, &customEndpointClientAuthStrategy{&IntrospectionEndpointClientAuthStrategy{}})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidClient))
}

type customEndpointClientAuthStrategy struct {
	*IntrospectionEndpointClientAuthStrategy
}

func (s *customEndpointClientAuthStrategy) Name() string { return "introspection" }

type bearerIntrospector struct{}

func (i *bearerIntrospector) IntrospectToken(_ context.Context, _ string, _ TokenUse, request AccessRequester, _ []string) (TokenUse, error) {
	request.SetSession(&DefaultSession{Subject: "peter"})

	return AccessToken, nil
}

type countingBearerIntrospector struct {
	bearerIntrospector

	tokens map[string]bool
}

func (i *countingBearerIntrospector) IntrospectToken(ctx context.Context, token string, use TokenUse, request AccessRequester, scopes []string) (TokenUse, error) {
	if i.tokens == nil {
		i.tokens = map[string]bool{}
	}

	i.tokens[token] = true

	return i.bearerIntrospector.IntrospectToken(ctx, token, use, request, scopes)
}

func authenticateWithMethodsConfig(t *testing.T, config *Config, strategy EndpointClientAuthStrategy) error {
	t.Helper()

	store := storage.NewMemoryStore()
	store.Clients["test"] = &DefaultClient{ID: "test", ClientSecret: NewPlainTextClientSecret(authMethodsTestSecret)}

	provider := &Fosite{Store: store, Config: config}

	r := &http.Request{Header: clientBasicAuthHeader("test", authMethodsTestSecret)}

	_, _, err := provider.AuthenticateClientWithAuthHandler(t.Context(), r, url.Values{}, strategy)

	return err
}
