// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2/token/jwt"
)

func TestConfig_GetIDTokenValidationStrategy(t *testing.T) {
	c := &Config{}
	assert.Nil(t, c.GetIDTokenValidationStrategy(t.Context()))

	strategy := &testTokenValidationStrategy{}
	c.IDTokenValidationStrategy = strategy

	assert.Same(t, strategy, c.GetIDTokenValidationStrategy(t.Context()))
}

func TestEndpointURLsURLs(t *testing.T) {
	urls := EndpointURLs{
		Token:                      "https://as/token",
		Revocation:                 "https://as/revoke",
		Introspection:              "https://as/introspect",
		PushedAuthorizationRequest: "https://as/par",
		DeviceAuthorization:        "https://as/device",
		UserInfo:                   "https://as/userinfo",
		Registration:               "https://as/register",
		EndSession:                 "https://as/logout",
		MutualTLSAliases: RFC8705MutualTLSEndpointAliases{
			Token:                      "https://mtls/token",
			Revocation:                 "https://mtls/revoke",
			Introspection:              "https://mtls/introspect",
			PushedAuthorizationRequest: "https://mtls/par",
			DeviceAuthorization:        "https://mtls/device",
			UserInfo:                   "https://mtls/userinfo",
			Registration:               "https://mtls/register",
			EndSession:                 "https://mtls/logout",
		},
	}

	testCases := []struct {
		name     string
		urls     EndpointURLs
		endpoint EndpointName
		expected []string
	}{
		{"ShouldReturnTheToken", urls, EndpointToken, []string{"https://as/token", "https://mtls/token"}},
		{"ShouldReturnTheRevocation", urls, EndpointRevocation, []string{"https://as/revoke", "https://mtls/revoke"}},
		{"ShouldReturnTheIntrospection", urls, EndpointIntrospection, []string{"https://as/introspect", "https://mtls/introspect"}},
		{"ShouldReturnThePushedAuthorizationRequest", urls, EndpointPushedAuthorizationRequest, []string{"https://as/par", "https://mtls/par"}},
		{"ShouldReturnTheDeviceAuthorization", urls, EndpointDeviceAuthorization, []string{"https://as/device", "https://mtls/device"}},
		{"ShouldReturnTheUserInfo", urls, EndpointUserInfo, []string{"https://as/userinfo", "https://mtls/userinfo"}},
		{"ShouldReturnTheRegistration", urls, EndpointRegistration, []string{"https://as/register", "https://mtls/register"}},
		{"ShouldReturnTheEndSession", urls, EndpointEndSession, []string{"https://as/logout", "https://mtls/logout"}},
		{"ShouldOmitAnEmptyAlias", EndpointURLs{Token: "https://as/token"}, EndpointToken, []string{"https://as/token"}},
		{"ShouldOmitAnEmptyURL", EndpointURLs{MutualTLSAliases: RFC8705MutualTLSEndpointAliases{Token: "https://mtls/token"}}, EndpointToken, []string{"https://mtls/token"}},
		{"ShouldReturnNilWhenBothAreEmpty", EndpointURLs{}, EndpointToken, nil},
		{"ShouldReturnNilForAnUnknownEndpoint", urls, EndpointName("authorization"), nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.urls.URLs(tc.endpoint))
		})
	}

	assert.Equal(t, "https://as/register", (&Config{EndpointURLs: urls}).GetRFC7591ClientRegistrationEndpointURL(context.Background()))
}

func TestConfigGetAuthorizeCodeLifespan(t *testing.T) {
	testCases := []struct {
		name     string
		lifespan time.Duration
		expected time.Duration
	}{
		{"ShouldDefaultToTwoMinutes", 0, time.Minute * 2},
		{"ShouldUseConfiguredLifespan", time.Minute * 15, time.Minute * 15},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{AuthorizeCodeLifespan: tc.lifespan}

			assert.Equal(t, tc.expected, config.GetAuthorizeCodeLifespan(t.Context()))
		})
	}
}

func TestConfigGetRFC8628CodeLifespan(t *testing.T) {
	testCases := []struct {
		name     string
		lifespan time.Duration
		expected time.Duration
	}{
		{"ShouldDefaultToTenMinutes", 0, time.Minute * 10},
		{"ShouldDefaultToTenMinutesWhenNegative", -time.Minute, time.Minute * 10},
		{"ShouldUseConfiguredLifespan", time.Minute * 3, time.Minute * 3},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{RFC8628CodeLifespan: tc.lifespan}

			assert.Equal(t, tc.expected, config.GetRFC8628CodeLifespan(t.Context()))
		})
	}
}

func TestConfigRFC8628CrossDeviceDefaults(t *testing.T) {
	config := &Config{}

	assert.Equal(t, 0, config.GetRFC8628SlowDownLimit(t.Context()))
	assert.False(t, config.GetRFC8628VerificationURIComplete(t.Context()))
	assert.True(t, config.GetRFC8628UserCodeSubjectBinding(t.Context()))
	assert.Nil(t, config.GetRFC8628UserCodeRateLimiter(t.Context()))

	config = &Config{RFC8628SlowDownLimit: 3, RFC8628EnableVerificationURIComplete: true, RFC8628DisableUserCodeSubjectBinding: true}

	assert.Equal(t, 3, config.GetRFC8628SlowDownLimit(t.Context()))
	assert.True(t, config.GetRFC8628VerificationURIComplete(t.Context()))
	assert.False(t, config.GetRFC8628UserCodeSubjectBinding(t.Context()))
}

func TestConfigBackChannelLogoutDefaults(t *testing.T) {
	config := &Config{}

	assert.Nil(t, config.GetBackChannelLogoutTokenStrategy(t.Context()))
	assert.Equal(t, time.Minute*2, config.GetBackChannelLogoutLifespan(t.Context()))
	assert.Equal(t, 10, config.GetBackChannelLogoutConcurrency(t.Context()))
}

func TestConfigBackChannelLogoutOverrides(t *testing.T) {
	config := &Config{
		BackChannelLogoutLifespan:    time.Minute,
		BackChannelLogoutConcurrency: 3,
	}

	assert.Equal(t, time.Minute, config.GetBackChannelLogoutLifespan(t.Context()))
	assert.Equal(t, 3, config.GetBackChannelLogoutConcurrency(t.Context()))
}

func TestConfigBackChannelLogoutNonPositiveFallsBackToDefaults(t *testing.T) {
	config := &Config{
		BackChannelLogoutLifespan:    -time.Second,
		BackChannelLogoutConcurrency: -1,
	}

	assert.Equal(t, time.Minute*2, config.GetBackChannelLogoutLifespan(t.Context()))
	assert.Equal(t, 10, config.GetBackChannelLogoutConcurrency(t.Context()))
}

func TestConfigMTLS(t *testing.T) {
	config := &Config{}

	assert.False(t, config.GetMTLSEnabled(context.TODO()))
	assert.False(t, config.GetMTLSEnforce(context.TODO()))
	assert.Empty(t, config.GetMTLSClientCertificateHeader(context.TODO()))
	assert.Empty(t, config.GetMTLSClientCertificateChainHeader(context.TODO()))
	assert.Nil(t, config.GetMTLSClientCertificateRoots(context.TODO()))
	assert.Nil(t, config.GetMTLSClientCertificateIntermediates(context.TODO()))

	config = &Config{MTLSEnforce: true}

	assert.True(t, config.GetMTLSEnabled(context.TODO()))
	assert.True(t, config.GetMTLSEnforce(context.TODO()))

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()

	config = &Config{MTLSEnabled: true, MTLSEnforce: true, MTLSClientCertificateHeader: "X-Forwarded-Tls-Client-Cert", MTLSClientCertificateChainHeader: "Client-Cert-Chain", MTLSClientCertificateRoots: roots, MTLSClientCertificateIntermediates: intermediates}

	assert.True(t, config.GetMTLSEnabled(context.TODO()))
	assert.True(t, config.GetMTLSEnforce(context.TODO()))
	assert.Equal(t, "X-Forwarded-Tls-Client-Cert", config.GetMTLSClientCertificateHeader(context.TODO()))
	assert.Equal(t, "Client-Cert-Chain", config.GetMTLSClientCertificateChainHeader(context.TODO()))
	assert.Same(t, roots, config.GetMTLSClientCertificateRoots(context.TODO()))
	assert.Same(t, intermediates, config.GetMTLSClientCertificateIntermediates(context.TODO()))

	var provider MTLSConfigProvider

	assert.Implements(t, &provider, config)
}

func TestConfigRFC7591ClientRegistrationEndpointAudiencesAndScopes(t *testing.T) {
	ctx := context.Background()

	t.Run("Defaults", func(t *testing.T) {
		config := &Config{}

		assert.Empty(t, config.GetRFC7591ClientRegistrationEndpointAudiences(ctx))
		assert.Equal(t, []string{"authelia:oauth2:dynamic-client-registration"}, config.GetRFC7591ClientRegistrationScopes(ctx))
	})

	t.Run("Configured", func(t *testing.T) {
		config := &Config{
			RFC7591ClientRegistrationEndpointAudiences: []string{"https://auth.example.com/register", "urn:example:register"},
			RFC7591ClientRegistrationScopes:            []string{"urn:example:register", "urn:example:admin"},
		}

		assert.Equal(t, []string{"https://auth.example.com/register", "urn:example:register"}, config.GetRFC7591ClientRegistrationEndpointAudiences(ctx))
		assert.Equal(t, []string{"urn:example:register", "urn:example:admin"}, config.GetRFC7591ClientRegistrationScopes(ctx))
	})

	t.Run("ExplicitlyEmptyScopesStillDefaults", func(t *testing.T) {
		config := &Config{RFC7591ClientRegistrationScopes: []string{}}

		assert.Equal(t, []string{"authelia:oauth2:dynamic-client-registration"}, config.GetRFC7591ClientRegistrationScopes(ctx))
	})
}

func TestConfigAllowedIntrospectionScopes(t *testing.T) {
	ctx := context.Background()

	t.Run("Defaults", func(t *testing.T) {
		config := &Config{}

		assert.Equal(t, []string{"authelia:oauth2:token_introspection"}, config.GetAllowedIntrospectionScopes(ctx))
	})

	t.Run("Configured", func(t *testing.T) {
		config := &Config{AllowedIntrospectionScopes: []string{"urn:example:introspect"}}

		assert.Equal(t, []string{"urn:example:introspect"}, config.GetAllowedIntrospectionScopes(ctx))
	})

	t.Run("ExplicitlyEmptyStillDefaults", func(t *testing.T) {
		config := &Config{AllowedIntrospectionScopes: []string{}}

		assert.Equal(t, []string{"authelia:oauth2:token_introspection"}, config.GetAllowedIntrospectionScopes(ctx))
	})
}

func TestConfigIntrospectionEndpointClientAuthDisabled(t *testing.T) {
	ctx := context.Background()

	t.Run("DefaultsToEnabled", func(t *testing.T) {
		assert.False(t, (&Config{}).GetIntrospectionEndpointClientAuthDisabled(ctx))
	})

	t.Run("Configured", func(t *testing.T) {
		assert.True(t, (&Config{IntrospectionEndpointClientAuthDisabled: true}).GetIntrospectionEndpointClientAuthDisabled(ctx))
	})
}

func TestConfigIntrospectionTokenTypeEnabled(t *testing.T) {
	ctx := context.Background()

	t.Run("DefaultsToDisabled", func(t *testing.T) {
		assert.False(t, (&Config{}).GetIntrospectionTokenTypeEnabled(ctx))
	})

	t.Run("Configured", func(t *testing.T) {
		assert.True(t, (&Config{IntrospectionTokenTypeEnabled: true}).GetIntrospectionTokenTypeEnabled(ctx))
	})
}

func TestConfigAccessTokenURIQueryParameterEnabled(t *testing.T) {
	ctx := context.Background()

	t.Run("DefaultsToDisabled", func(t *testing.T) {
		assert.False(t, (&Config{}).GetAccessTokenURIQueryParameterEnabled(ctx))
	})

	t.Run("Configured", func(t *testing.T) {
		assert.True(t, (&Config{AccessTokenURIQueryParameterEnabled: true}).GetAccessTokenURIQueryParameterEnabled(ctx))
	})
}

func TestConfigRFC7591ClientRegistrationMetadataStrategy(t *testing.T) {
	config := &Config{}

	assert.Nil(t, config.GetRFC7591ClientRegistrationMetadataStrategy(t.Context()))

	strategy := &testClientRegistrationMetadataStrategy{}
	config.RFC7591ClientRegistrationMetadataStrategy = strategy

	assert.Same(t, strategy, config.GetRFC7591ClientRegistrationMetadataStrategy(t.Context()))
}

func TestConfig_LazyDefaultsAreConcurrencySafe(t *testing.T) {
	getters := map[string]func(c *Config) any{
		"FormPostResponseWriter": func(c *Config) any {
			return c.GetFormPostResponseWriter(t.Context())
		},
		"ResponseModeHandlers": func(c *Config) any {
			return c.GetResponseModeHandlers(t.Context())
		},
		"JWTStrategy": func(c *Config) any {
			return c.GetJWTStrategy(t.Context())
		},
		"ScopeStrategy": func(c *Config) any {
			return c.GetScopeStrategy(t.Context())
		},
		"AudienceStrategy": func(c *Config) any {
			return c.GetAudienceStrategy(t.Context())
		},
		"ResourceStrategy": func(c *Config) any {
			return c.GetResourceStrategy(t.Context())
		},
		"JWKSFetcherStrategy": func(c *Config) any {
			return c.GetJWKSFetcherStrategy(t.Context())
		},
		"AuthorizeErrorFieldResponseStrategy": func(c *Config) any {
			return c.GetAuthorizeErrorFieldResponseStrategy(t.Context())
		},
		"TokenEndpointClientAuthStrategy": func(c *Config) any {
			return c.GetTokenEndpointClientAuthStrategy(t.Context())
		},
		"IntrospectionEndpointClientAuthStrategy": func(c *Config) any {
			return c.GetIntrospectionEndpointClientAuthStrategy(t.Context())
		},
		"RevocationEndpointClientAuthStrategy": func(c *Config) any {
			return c.GetRevocationEndpointClientAuthStrategy(t.Context())
		},
	}

	for name, get := range getters {
		t.Run(name, func(t *testing.T) {
			const n = 4

			c := &Config{}

			var wg sync.WaitGroup

			wg.Add(n)

			for range n {
				go func() {
					defer wg.Done()

					assert.NotNil(t, get(c))
				}()
			}

			wg.Wait()
		})
	}
}

func TestConfig_GetDPoPAllowedJWSAlgorithmsEdDSAValues(t *testing.T) {
	algs := (&Config{}).GetDPoPAllowedJWSAlgorithms(t.Context())

	assert.Contains(t, algs, "EdDSA", "RFC 8037 Section 3.1 polymorphic identifier")
	assert.Contains(t, algs, "Ed25519", "RFC 9864 Table 2 fully-specified identifier")
	assert.NotContains(t, algs, "Ed448", "registered by RFC 9864 but not implemented by authelia.com/provider/jose")

	assert.Equal(t, []string{"a"}, (&Config{DPoPAllowedJWSAlgorithms: []string{"a"}}).GetDPoPAllowedJWSAlgorithms(t.Context()))
}

func TestConfig_GetOIDCKeyBindingEnabled(t *testing.T) {
	config := &Config{}

	assert.False(t, config.GetOIDCKeyBindingEnabled(t.Context()))

	config.OIDCKeyBindingEnabled = true

	assert.True(t, config.GetOIDCKeyBindingEnabled(t.Context()))

	var _ OIDCKeyBindingConfigProvider = config
}

func TestConfigJWEPBES2Count(t *testing.T) {
	testCases := []struct {
		name             string
		config           *Config
		minimum, maximum int
	}{
		{"ShouldReturnDefaults", &Config{}, jwt.DefaultJWEPBES2CountMinimum, jwt.DefaultJWEPBES2CountMaximum},
		{"ShouldReturnDefaultsWhenNotPositive", &Config{JWEPBES2CountMinimum: -1, JWEPBES2CountMaximum: -1}, jwt.DefaultJWEPBES2CountMinimum, jwt.DefaultJWEPBES2CountMaximum},
		{"ShouldReturnConfigured", &Config{JWEPBES2CountMinimum: 1000, JWEPBES2CountMaximum: 300000}, 1000, 300000},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var provider jwt.JWEPBES2CountProvider = tc.config

			assert.Equal(t, tc.minimum, provider.GetJWEPBES2CountMinimum(t.Context()))
			assert.Equal(t, tc.maximum, provider.GetJWEPBES2CountMaximum(t.Context()))
		})
	}
}

func TestConfigGetAuthorizationDetailsTypeHandlers(t *testing.T) {
	config := &Config{}
	assert.Empty(t, config.GetAuthorizationDetailsTypeHandlers(context.Background()))

	handler := &testAuthorizationDetailsTypeHandler{typ: "a"}
	config.AuthorizationDetailsTypeHandlers = []AuthorizationDetailsTypeHandler{handler, nil}

	assert.Equal(t, map[string]AuthorizationDetailsTypeHandler{"a": handler}, config.GetAuthorizationDetailsTypeHandlers(context.Background()))
}

func TestConfig_IDJAG(t *testing.T) {
	config := &Config{}

	assert.Equal(t, 5*time.Minute, config.GetIDJAGLifespan(context.Background()))
	assert.False(t, config.GetIDJAGSingleUse(context.Background()))
	assert.Equal(t, time.Duration(0), config.GetIDJAGAccessTokenAllowance(context.Background()))

	config.IDJAGLifespan = time.Minute
	config.IDJAGSingleUse = true
	config.IDJAGAccessTokenAllowance = time.Hour

	assert.Equal(t, time.Minute, config.GetIDJAGLifespan(context.Background()))
	assert.True(t, config.GetIDJAGSingleUse(context.Background()))
	assert.Equal(t, time.Hour, config.GetIDJAGAccessTokenAllowance(context.Background()))
}

type testClientRegistrationMetadataStrategy struct{}

func (s *testClientRegistrationMetadataStrategy) FilterClientRegistrationMetadata(ctx context.Context, client Client, metadata *ClientRegistrationMetadata) (err error) {
	return nil
}

type testTokenValidationStrategy struct{}

func (s *testTokenValidationStrategy) ValidateIDToken(ctx context.Context, request Requester, token string, opts ...IDTokenValidationOpt) (claims jwt.MapClaims, err error) {
	return nil, nil
}

type testAuthorizationDetailsTypeHandler struct{ typ string }

func (h *testAuthorizationDetailsTypeHandler) Type() string { return h.typ }

func (h *testAuthorizationDetailsTypeHandler) Validate(context.Context, Requester, AuthorizationDetail) error {
	return nil
}

func (h *testAuthorizationDetailsTypeHandler) Assign(_ context.Context, _ AccessRequester, granted, _ AuthorizationDetails) (AuthorizationDetails, error) {
	return granted, nil
}
