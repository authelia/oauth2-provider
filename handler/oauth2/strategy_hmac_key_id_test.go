// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestHMACKeyIDCoreStrategyTokens(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldHandleWithoutPrefix", have: ""},
		{name: "ShouldHandleWithPrefix", have: "authelia_%s_", expected: "authelia_%s_"},
		{name: "ShouldHandleWithoutPrefixWhenItHasNoPart", have: "authelia_"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := newHMACKeyIDTestConfig()
			strategy := NewHMACKeyIDCoreStrategy(config, tc.have)
			request := newHMACKeyIDTestRequest(nil)

			tokens := map[string]string{}

			for _, kind := range []string{"at", "rt", "ac", "dc", "ar", "cr"} {
				token, signature, err := generateHMACKeyIDTestToken(ctx, strategy, request, kind)
				require.NoError(t, err)

				id := "global-1"
				if kind == "cr" {
					id = "registration-1"
				}

				assert.True(t, strings.HasPrefix(token, strings.ReplaceAll(tc.expected, "%s", kind)+id+"_"), "got %q", token)
				assert.Equal(t, signature, signatureHMACKeyIDTestToken(ctx, t, strategy, kind, token))
				require.NoError(t, validateHMACKeyIDTestToken(ctx, strategy, request, kind, token))

				tokens[kind] = token
			}

			code, signature, err := strategy.GenerateRFC8628UserCode(ctx)
			require.NoError(t, err)

			actual, err := strategy.RFC8628UserCodeSignature(ctx, code)
			require.NoError(t, err)
			assert.Equal(t, signature, actual)

			config.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "global-1", Secret: config.GlobalSecret}}
			config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"

			for kind, token := range tokens {
				assert.NoError(t, validateHMACKeyIDTestToken(ctx, strategy, request, kind, token), kind)
			}

			token, _, err := strategy.GenerateAccessToken(ctx, request)
			require.NoError(t, err)
			assert.Contains(t, token, "global-2_")
			assert.NoError(t, strategy.ValidateAccessToken(ctx, request, token))

			config.RotatedGlobalSecretKeys = nil

			for _, kind := range []string{"at", "rt", "ac", "dc", "ar"} {
				assert.ErrorIs(t, validateHMACKeyIDTestToken(ctx, strategy, request, kind, tokens[kind]), oauth2.ErrTokenSignatureMismatch, kind)
			}

			assert.NoError(t, strategy.ValidateAccessToken(ctx, request, token))
			assert.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, tokens["cr"]))
		})
	}
}

func TestHMACKeyIDCoreStrategyOtherStrategies(t *testing.T) {
	testCases := []struct {
		name      string
		issuer    func(config HMACCoreStrategyConfigurator, prefix string) *HMACCoreStrategy
		validator func(config HMACCoreStrategyConfigurator, prefix string) *HMACCoreStrategy
		setup     func(config *oauth2.Config)
		have      string
		validate  string
		expected  bool
	}{
		{
			name:      "ShouldRejectAccessTokenOfHMACCoreStrategy",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDCoreStrategy,
			have:      "at",
		},
		{
			name:      "ShouldRejectClientRegistrationTokenOfHMACCoreStrategy",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDCoreStrategy,
			have:      "cr",
		},
		{
			name:      "ShouldRejectAccessTokenWithHMACCoreStrategy",
			issuer:    NewHMACKeyIDCoreStrategy,
			validator: NewHMACCoreStrategy,
			have:      "at",
		},
		{
			name:      "ShouldAcceptOwnAccessTokenWithFallback",
			issuer:    NewHMACKeyIDFallbackCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "at",
			expected:  true,
		},
		{
			name:      "ShouldAcceptAccessTokenOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "at",
			expected:  true,
		},
		{
			name:      "ShouldAcceptRefreshTokenOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "rt",
			expected:  true,
		},
		{
			name:      "ShouldAcceptAuthorizeCodeOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "ac",
			expected:  true,
		},
		{
			name:      "ShouldAcceptDeviceCodeOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "dc",
			expected:  true,
		},
		{
			name:      "ShouldAcceptDeviceCodeOfHMACCoreStrategyWithFallbackAfterRotation",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "global-1", Secret: config.GlobalSecret}}
				config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"
			},
			have:     "dc",
			expected: true,
		},
		{
			name:      "ShouldAcceptCIBAAuthRequestIDOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "ar",
			expected:  true,
		},
		{
			name:      "ShouldAcceptCIBAAuthRequestIDOfHMACCoreStrategyWithFallbackAfterRotation",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "global-1", Secret: config.GlobalSecret}}
				config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"
			},
			have:     "ar",
			expected: true,
		},
		{
			name:      "ShouldAcceptClientRegistrationTokenOfHMACCoreStrategyWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "cr",
			expected:  true,
		},
		{
			name:      "ShouldAcceptAccessTokenOfHMACCoreStrategyWithFallbackAfterRotation",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "global-1", Secret: config.GlobalSecret}}
				config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"
			},
			have:     "at",
			expected: true,
		},
		{
			name:      "ShouldRejectAccessTokenOfHMACCoreStrategyWithFallbackAfterTheSecretIsRemoved",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"
			},
			have: "at",
		},
		{
			name:      "ShouldAcceptClientRegistrationTokenOfHMACCoreStrategyWithFallbackAfterRotation",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.RFC7591ClientRegistrationRotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "registration-1", Secret: config.RFC7591ClientRegistrationGlobalSecret}}
				config.RFC7591ClientRegistrationGlobalSecret, config.RFC7591ClientRegistrationGlobalSecretKeyID = []byte("yet-another-registration-secret-32-bytes!"), "registration-2"
			},
			have:     "cr",
			expected: true,
		},
		{
			name:      "ShouldRejectClientRegistrationTokenOfHMACCoreStrategyAsAccessTokenWithFallback",
			issuer:    NewHMACCoreStrategy,
			validator: NewHMACKeyIDFallbackCoreStrategy,
			have:      "cr",
			validate:  "at",
		},
		{
			name:      "ShouldRejectClientRegistrationTokenAsAccessToken",
			issuer:    NewHMACKeyIDCoreStrategy,
			validator: NewHMACKeyIDCoreStrategy,
			setup: func(config *oauth2.Config) {
				config.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "registration-1", Secret: []byte("some-other-secret-that-is-at-least-32-bytes")}}
			},
			have:     "cr",
			validate: "at",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := newHMACKeyIDTestConfig()
			request := newHMACKeyIDTestRequest(nil)

			token, signature, err := generateHMACKeyIDTestToken(ctx, tc.issuer(config, "authelia_%s_"), request, tc.have)
			require.NoError(t, err)

			if tc.setup != nil {
				tc.setup(config)
			}

			kind := tc.have

			if tc.validate != "" {
				kind = tc.validate
				token = strings.Replace(token, "authelia_"+tc.have+"_", "authelia_"+kind+"_", 1)
			}

			strategy := tc.validator(config, "authelia_%s_")

			assert.Equal(t, signature, signatureHMACKeyIDTestToken(ctx, t, strategy, kind, token))

			err = validateHMACKeyIDTestToken(ctx, strategy, request, kind, token)

			if tc.expected {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestHMACKeyIDCoreStrategyClientRegistrationTokenKeys(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(config *oauth2.Config, previous oauth2.HMACKey)
		expected error
	}{
		{
			name: "ShouldValidateWithTheCurrentKey",
			have: func(config *oauth2.Config, previous oauth2.HMACKey) {},
		},
		{
			name: "ShouldValidateAfterTheGlobalKeyIsRotated",
			have: func(config *oauth2.Config, previous oauth2.HMACKey) {
				config.GlobalSecret, config.GlobalSecretKeyID = []byte("an-entirely-new-global-secret-at-least-32b"), "global-2"
			},
		},
		{
			name: "ShouldValidateWithARotatedClientRegistrationKey",
			have: func(config *oauth2.Config, previous oauth2.HMACKey) {
				config.RFC7591ClientRegistrationGlobalSecret, config.RFC7591ClientRegistrationGlobalSecretKeyID = []byte("yet-another-registration-secret-32-bytes!"), "registration-2"
				config.RFC7591ClientRegistrationRotatedGlobalSecretKeys = []oauth2.HMACKey{previous}
			},
		},
		{
			name: "ShouldFailWhenTheKeyIsOnlyARotatedGlobalKey",
			have: func(config *oauth2.Config, previous oauth2.HMACKey) {
				config.RFC7591ClientRegistrationGlobalSecret, config.RFC7591ClientRegistrationGlobalSecretKeyID = []byte("yet-another-registration-secret-32-bytes!"), "registration-2"
				config.RotatedGlobalSecretKeys = []oauth2.HMACKey{previous}
			},
			expected: oauth2.ErrTokenSignatureMismatch,
		},
		{
			name: "ShouldFailWhenTheKeyIsRemoved",
			have: func(config *oauth2.Config, previous oauth2.HMACKey) {
				config.RFC7591ClientRegistrationGlobalSecret, config.RFC7591ClientRegistrationGlobalSecretKeyID = []byte("yet-another-registration-secret-32-bytes!"), "registration-2"
			},
			expected: oauth2.ErrTokenSignatureMismatch,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := newHMACKeyIDTestConfig()
			strategy := NewHMACKeyIDCoreStrategy(config, "authelia_%s_")
			request := newHMACKeyIDTestRequest(nil)

			token, _, err := strategy.GenerateClientRegistrationToken(ctx, request)
			require.NoError(t, err)

			tc.have(config, oauth2.HMACKey{ID: config.RFC7591ClientRegistrationGlobalSecretKeyID, Secret: config.RFC7591ClientRegistrationGlobalSecret})

			err = strategy.ValidateClientRegistrationToken(ctx, request, token)

			if tc.expected == nil {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

func TestHMACKeyIDCoreStrategyRequiresKeyID(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(config *oauth2.Config)
		expected map[string]string
	}{
		{
			name: "ShouldGenerateWithBothKeyIDs",
			have: func(config *oauth2.Config) {},
			expected: map[string]string{
				"at": "",
				"dc": "",
				"cr": "",
			},
		},
		{
			name: "ShouldFailWithoutGlobalSecretKeyID",
			have: func(config *oauth2.Config) {
				config.GlobalSecretKeyID = ""
			},
			expected: map[string]string{
				"at": "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
				"dc": "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
				"cr": "",
			},
		},
		{
			name: "ShouldFailWithoutClientRegistrationSecretKeyID",
			have: func(config *oauth2.Config) {
				config.RFC7591ClientRegistrationGlobalSecretKeyID = ""
			},
			expected: map[string]string{
				"at": "",
				"dc": "",
				"cr": "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newHMACKeyIDTestConfig()

			tc.have(config)

			strategy := NewHMACKeyIDCoreStrategy(config, "")

			for kind, expected := range tc.expected {
				_, _, err := generateHMACKeyIDTestToken(t.Context(), strategy, newHMACKeyIDTestRequest(nil), kind)

				if expected == "" {
					assert.NoError(t, err, kind)
				} else {
					assert.EqualError(t, err, expected, kind)
				}
			}
		})
	}
}

func TestHMACKeyIDCoreStrategyWithJWTProfileCoreStrategy(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "ShouldHandleWithoutPrefix", have: ""},
		{name: "ShouldHandleWithPrefix", have: "authelia_%s_"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := newHMACKeyIDTestConfig()
			request := newHMACKeyIDTestRequest(nil)

			strategy := &JWTProfileCoreStrategy{HMACCoreStrategy: NewHMACKeyIDCoreStrategy(config, tc.have), Config: config}

			token, signature, err := strategy.GenerateAccessToken(ctx, request)
			require.NoError(t, err)

			possible, _ := strategy.IsPossiblyJWTProfileAccessToken(ctx, token)

			assert.False(t, possible)
			assert.Equal(t, signature, strategy.AccessTokenSignature(ctx, token))
			assert.NoError(t, strategy.ValidateAccessToken(ctx, request, token))
		})
	}
}

func TestHMACKeyIDCoreStrategyClientAlgorithm(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:      []byte(strings.Repeat("a", 32)),
		GlobalSecretKeyID: "global-256",
		HMACAlgorithm:     oauth2.HMACAlgorithmHS256,
		AdditionalGlobalSecretKeys: []oauth2.HMACKey{
			{ID: "global-512", Algorithm: oauth2.HMACAlgorithmHS512, Secret: []byte(strings.Repeat("b", 64))},
		},
		RFC7591ClientRegistrationGlobalSecret:      []byte(strings.Repeat("c", 32)),
		RFC7591ClientRegistrationGlobalSecretKeyID: "registration-256",
	}

	testCases := []struct {
		name     string
		strategy *HMACCoreStrategy
		have     oauth2.Client
		expected string
		length   int
		err      string
	}{
		{
			name:     "ShouldUseConfiguredAlgorithmWithoutClient",
			strategy: NewHMACKeyIDCoreStrategy(config, "authelia_%s_"),
			expected: "global-256_",
			length:   sha256.Size,
		},
		{
			name:     "ShouldUseConfiguredAlgorithmForPlainClient",
			strategy: NewHMACKeyIDCoreStrategy(config, "authelia_%s_"),
			have:     &oauth2.DefaultClient{},
			expected: "global-256_",
			length:   sha256.Size,
		},
		{
			name:     "ShouldUseConfiguredAlgorithmForClientWithoutOne",
			strategy: NewHMACKeyIDCoreStrategy(config, "authelia_%s_"),
			have:     &hmacAlgorithmTestClient{DefaultClient: &oauth2.DefaultClient{}},
			expected: "global-256_",
			length:   sha256.Size,
		},
		{
			name:     "ShouldUseClientAlgorithm",
			strategy: NewHMACKeyIDCoreStrategy(config, "authelia_%s_"),
			have:     &hmacAlgorithmTestClient{DefaultClient: &oauth2.DefaultClient{}, algorithm: oauth2.HMACAlgorithmHS512},
			expected: "global-512_",
			length:   sha512.Size,
		},
		{
			name:     "ShouldUseClientAlgorithmWithFallback",
			strategy: NewHMACKeyIDFallbackCoreStrategy(config, "authelia_%s_"),
			have:     &hmacAlgorithmTestClient{DefaultClient: &oauth2.DefaultClient{}, algorithm: oauth2.HMACAlgorithmHS512},
			expected: "global-512_",
			length:   sha512.Size,
		},
		{
			name:     "ShouldFailWhenClientAlgorithmHasNoKey",
			strategy: NewHMACKeyIDCoreStrategy(config, "authelia_%s_"),
			have:     &hmacAlgorithmTestClient{DefaultClient: &oauth2.DefaultClient{}, algorithm: oauth2.HMACAlgorithmHS384},
			err:      "a secret key for signing HS384 is expected to be defined, but none was",
		},
		{
			name:     "ShouldIgnoreClientAlgorithmWithHMACCoreStrategy",
			strategy: NewHMACCoreStrategy(config, "authelia_%s_"),
			have:     &hmacAlgorithmTestClient{DefaultClient: &oauth2.DefaultClient{}, algorithm: oauth2.HMACAlgorithmHS384},
			length:   sha512.Size256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			request := newHMACKeyIDTestRequest(tc.have)

			for _, kind := range []string{"at", "rt", "ac"} {
				token, signature, err := generateHMACKeyIDTestToken(ctx, tc.strategy, request, kind)

				if tc.err != "" {
					assert.EqualError(t, err, tc.err, kind)
					assert.Empty(t, token, kind)

					continue
				}

				require.NoError(t, err, kind)
				assert.True(t, strings.HasPrefix(token, "authelia_"+kind+"_"+tc.expected), "got %q", token)

				raw, err := base64.RawURLEncoding.DecodeString(signature)
				require.NoError(t, err, kind)
				assert.Len(t, raw, tc.length, kind)

				assert.NoError(t, validateHMACKeyIDTestToken(ctx, tc.strategy, request, kind, token), kind)
			}

			if tc.expected == "" {
				return
			}

			token, _, err := tc.strategy.GenerateRFC8628DeviceCode(ctx)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(token, "authelia_dc_global-256_"), "got %q", token)

			token, _, err = tc.strategy.GenerateClientRegistrationToken(ctx, request)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(token, "authelia_cr_registration-256_"), "got %q", token)
		})
	}
}

func TestHMACCoreStrategyRFC8628UserCodeFallbackSignatures(t *testing.T) {
	testCases := []struct {
		name     string
		strategy func(config HMACCoreStrategyConfigurator, prefix string) *HMACCoreStrategy
		have     *oauth2.Config
		expected bool
		err      string
	}{
		{
			name:     "ShouldReturnSignatureOfHMACCoreStrategyWithFallback",
			strategy: NewHMACKeyIDFallbackCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 40)), GlobalSecretKeyID: "global-1"},
			expected: true,
		},
		{
			name:     "ShouldReturnSignatureOfHMACCoreStrategyWithFallbackAndAlgorithm",
			strategy: NewHMACKeyIDFallbackCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 64)), GlobalSecretKeyID: "global-1", HMACAlgorithm: oauth2.HMACAlgorithmHS512},
			expected: true,
		},
		{
			name:     "ShouldReturnNoneWithFallbackWhenTheSignaturesAreTheSame",
			strategy: NewHMACKeyIDFallbackCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 32)), GlobalSecretKeyID: "global-1"},
		},
		{
			name:     "ShouldReturnNoneWithHMACKeyIDCoreStrategy",
			strategy: NewHMACKeyIDCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 40)), GlobalSecretKeyID: "global-1"},
		},
		{
			name:     "ShouldReturnNoneWithHMACCoreStrategy",
			strategy: NewHMACCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 40)), GlobalSecretKeyID: "global-1"},
		},
		{
			name:     "ShouldFailWithFallbackWithoutKeyID",
			strategy: NewHMACKeyIDFallbackCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 40))},
			err:      "the identifier of the secret key for signing HMAC is expected to be 8 to 64 of the characters A-Z, a-z, 0-9 and '-', got ''",
		},
		{
			name:     "ShouldFailWithFallbackWithShortSecret",
			strategy: NewHMACKeyIDFallbackCoreStrategy,
			have:     &oauth2.Config{GlobalSecret: []byte(strings.Repeat("a", 31)), GlobalSecretKeyID: "global-1"},
			err:      "secret for signing HMAC is expected to be at least 32 byte long, got 31 byte",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			for _, strategy := range []interface {
				RFC8628UserCodeFallbackSignatures(ctx context.Context, code string) (signatures []string, err error)
			}{
				tc.strategy(tc.have, ""),
				&JWTProfileCoreStrategy{HMACCoreStrategy: tc.strategy(tc.have, ""), Config: tc.have},
			} {
				actual, err := strategy.RFC8628UserCodeFallbackSignatures(ctx, "bcdf-ghjk")

				if tc.err != "" {
					assert.EqualError(t, err, tc.err)
					assert.Nil(t, actual)

					continue
				}

				require.NoError(t, err)

				if !tc.expected {
					assert.Nil(t, actual)

					continue
				}

				expected, err := NewHMACCoreStrategy(tc.have, "").RFC8628UserCodeSignature(ctx, "BCDFGHJK")
				require.NoError(t, err)

				assert.Equal(t, []string{expected}, actual)

				signature, err := tc.strategy(tc.have, "").RFC8628UserCodeSignature(ctx, "BCDFGHJK")
				require.NoError(t, err)

				assert.NotEqual(t, expected, signature)
			}
		})
	}
}

func newHMACKeyIDTestConfig() *oauth2.Config {
	return &oauth2.Config{
		GlobalSecret:                               []byte("super-duper-secret-that-is-at-least-32-bytes"),
		GlobalSecretKeyID:                          "global-1",
		RFC7591ClientRegistrationGlobalSecret:      []byte("a-completely-different-secret-at-least-32b"),
		RFC7591ClientRegistrationGlobalSecretKeyID: "registration-1",
	}
}

func newHMACKeyIDTestRequest(client oauth2.Client) *oauth2.Request {
	request := oauth2.NewRequest()
	request.RequestedAt = time.Now().UTC()
	request.Client = client
	request.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{
			oauth2.AccessToken:       time.Now().UTC().Add(time.Hour),
			oauth2.RefreshToken:      time.Now().UTC().Add(time.Hour),
			oauth2.AuthorizeCode:     time.Now().UTC().Add(time.Hour),
			oauth2.DeviceCode:        time.Now().UTC().Add(time.Hour),
			oauth2.CIBAAuthRequestID: time.Now().UTC().Add(time.Hour),
		},
	}

	return request
}

func generateHMACKeyIDTestToken(ctx context.Context, strategy *HMACCoreStrategy, request oauth2.Requester, kind string) (token, signature string, err error) {
	switch kind {
	case "at":
		return strategy.GenerateAccessToken(ctx, request)
	case "rt":
		return strategy.GenerateRefreshToken(ctx, request)
	case "ac":
		return strategy.GenerateAuthorizeCode(ctx, request)
	case "dc":
		return strategy.GenerateRFC8628DeviceCode(ctx)
	case "ar":
		return strategy.GenerateCIBAAuthRequestID(ctx)
	default:
		return strategy.GenerateClientRegistrationToken(ctx, request)
	}
}

func validateHMACKeyIDTestToken(ctx context.Context, strategy *HMACCoreStrategy, request oauth2.Requester, kind, token string) (err error) {
	switch kind {
	case "at":
		return strategy.ValidateAccessToken(ctx, request, token)
	case "rt":
		return strategy.ValidateRefreshToken(ctx, request, token)
	case "ac":
		return strategy.ValidateAuthorizeCode(ctx, request, token)
	case "dc":
		return strategy.ValidateRFC8628DeviceCode(ctx, request, token)
	case "ar":
		return strategy.ValidateCIBAAuthRequestID(ctx, request, token)
	default:
		return strategy.ValidateClientRegistrationToken(ctx, request, token)
	}
}

func signatureHMACKeyIDTestToken(ctx context.Context, t *testing.T, strategy *HMACCoreStrategy, kind, token string) (signature string) {
	t.Helper()

	var err error

	switch kind {
	case "at":
		return strategy.AccessTokenSignature(ctx, token)
	case "rt":
		return strategy.RefreshTokenSignature(ctx, token)
	case "ac":
		return strategy.AuthorizeCodeSignature(ctx, token)
	case "dc":
		signature, err = strategy.RFC8628DeviceCodeSignature(ctx, token)
	case "ar":
		signature, err = strategy.CIBAAuthRequestIDSignature(ctx, token)
	default:
		return strategy.ClientRegistrationTokenSignature(ctx, token)
	}

	require.NoError(t, err)

	return signature
}

type hmacAlgorithmTestClient struct {
	*oauth2.DefaultClient

	algorithm string
}

func (c *hmacAlgorithmTestClient) GetHMACAlgorithm() string {
	return c.algorithm
}
