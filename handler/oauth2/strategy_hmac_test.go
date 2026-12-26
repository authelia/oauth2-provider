// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/hmac"
)

func TestNewHMACSHAStrategy(t *testing.T) {
	testCases := []struct {
		name       string
		have       string
		expectedAT string
		expectedRT string
		expectedAC string
		expected   string
	}{
		{
			"ShouldHandleCustom",
			"example_%s_",
			"example_at_",
			"example_rt_",
			"example_ac_",
			"",
		},
		{
			"ShouldHandleDefault",
			"",
			"",
			"",
			"",
			"",
		},
		{
			"ShouldHandleInvalidPrefix",
			"example_%s_%s_",
			"",
			"",
			"",
			"the prefix must contain a single '%s' but contains 2",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := NewHMACCoreStrategy(nil, tc.have)

			require.NotNil(t, actual)
			assert.Equal(t, tc.expectedAT, actual.getPrefix(tokenPrefixPartAccessToken))
			assert.Equal(t, tc.expectedRT, actual.getPrefix(tokenPrefixPartRefreshToken))
			assert.Equal(t, tc.expectedAC, actual.getPrefix(tokenPrefixPartAuthorizeCode))
		})
	}
}

func TestHMACCoreStrategyTokens(t *testing.T) {
	strategy := &HMACCoreStrategy{
		Enigma: &hmac.HMACStrategy{Config: &oauth2.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
		Config: &oauth2.Config{
			AccessTokenLifespan:   time.Hour * 24,
			AuthorizeCodeLifespan: time.Hour * 24,
		},
		usePrefix: true,
		prefix:    "authelia_%s_",
	}

	kinds := []struct {
		name      string
		prefix    string
		generate  func(ctx context.Context, r oauth2.Requester) (token, signature string, err error)
		validate  func(ctx context.Context, r oauth2.Requester, token string) error
		opaque    func(ctx context.Context, token string) bool
		malformed string
		expired   string
	}{
		{
			"AccessToken",
			"authelia_at_",
			strategy.GenerateAccessToken,
			strategy.ValidateAccessToken,
			strategy.IsOpaqueAccessToken,
			"The token provided is expired, revoked, malformed, or invalid for other reasons. Provided Token does not appear to be an Access Token.",
			"Token expired. Access Token expired at '1972-11-07 16:00:00 +0000 UTC'.",
		},
		{
			"RefreshToken",
			"authelia_rt_",
			strategy.GenerateRefreshToken,
			strategy.ValidateRefreshToken,
			strategy.IsOpaqueRefreshToken,
			"The token provided is expired, revoked, malformed, or invalid for other reasons. Provided Token does not appear to be a Refresh Token.",
			"Token expired. Refresh Token expired at '1972-11-07 16:00:00 +0000 UTC'.",
		},
		{
			"AuthorizeCode",
			"authelia_ac_",
			strategy.GenerateAuthorizeCode,
			strategy.ValidateAuthorizeCode,
			strategy.IsOpaqueAuthorizeCode,
			"The token provided is expired, revoked, malformed, or invalid for other reasons. Provided Token does not appear to be an Authorization Code.",
			"Token expired. Authorize Code expired at '1972-11-07 16:00:00 +0000 UTC'.",
		},
	}

	testCases := []struct {
		name    string
		expires time.Time
		expired bool
	}{
		{"ShouldPassValid", time.Now().UTC().Add(time.Hour), false},
		{"ShouldFailExpired", time.Unix(90000000, 0).UTC(), true},
	}

	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					have := &oauth2.Request{
						Client: &oauth2.DefaultClient{
							ClientSecret: mustNewBCryptClientSecretPlain("foobarfoobarfoobarfoobar"),
						},
						Session: &oauth2.DefaultSession{
							ExpiresAt: map[oauth2.TokenType]time.Time{
								oauth2.AccessToken:   tc.expires,
								oauth2.AuthorizeCode: tc.expires,
								oauth2.RefreshToken:  tc.expires,
							},
						},
					}

					token, signature, err := kind.generate(t.Context(), have)
					require.NoError(t, err)
					assert.Equal(t, strings.Split(token, ".")[1], signature)
					assert.Contains(t, token, kind.prefix)

					if tc.expired {
						err = kind.validate(t.Context(), have, token)

						assert.EqualError(t, err, oauth2.ErrTokenExpired.Error())
						assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), kind.expired)

						return
					}

					assert.NoError(t, kind.validate(t.Context(), have, token))
					assert.True(t, kind.opaque(t.Context(), token))

					trimmed := strings.TrimPrefix(token, kind.prefix)

					assert.False(t, kind.opaque(t.Context(), trimmed))
					assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(kind.validate(t.Context(), have, trimmed)), kind.malformed)
				})
			}
		})
	}
}

func TestHMACRefreshTokenExpiryDeadline(t *testing.T) {
	strategy := &HMACCoreStrategy{
		Enigma:    &hmac.HMACStrategy{Config: &oauth2.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
		Config:    &oauth2.Config{},
		usePrefix: true,
		prefix:    "authelia_%s_",
	}

	now := time.Now().UTC()

	r := &oauth2.Request{
		Client: &oauth2.DefaultClient{},
		Session: &oauth2.DefaultSession{
			ExpiresAt:      map[oauth2.TokenType]time.Time{oauth2.RefreshToken: now.Add(time.Hour)},
			ExpiryDeadline: now.Add(-time.Second),
		},
	}

	token, _, err := strategy.GenerateRefreshToken(t.Context(), r)
	require.NoError(t, err)

	err = strategy.ValidateRefreshToken(t.Context(), r, token)

	require.ErrorIs(t, err, oauth2.ErrTokenExpired)
	assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "Refresh Token expired at ")
}

func TestHMACCoreStrategyClientRegistrationToken(t *testing.T) {
	ctx := t.Context()
	strategy := NewHMACCoreStrategy(&oauth2.Config{
		GlobalSecret:                          []byte("super-duper-secret-that-is-at-least-32-bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
	}, "authelia_%s_")

	request := oauth2.NewRequest()
	request.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(time.Hour)},
	}

	token, signature, err := strategy.GenerateClientRegistrationToken(ctx, request)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(token, "authelia_cr_"), "got %q", token)
	assert.Equal(t, signature, strategy.ClientRegistrationTokenSignature(ctx, token))
	assert.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, token))

	assert.Empty(t, strategy.AccessTokenSignature(ctx, token))
	assert.Error(t, strategy.ValidateAccessToken(ctx, request, token))

	accessToken, _, err := strategy.GenerateAccessToken(ctx, request)
	require.NoError(t, err)

	assert.Empty(t, strategy.ClientRegistrationTokenSignature(ctx, accessToken))
	assert.Error(t, strategy.ValidateClientRegistrationToken(ctx, request, accessToken))
}

func TestHMACCoreStrategyClientRegistrationTokenExpiry(t *testing.T) {
	ctx := t.Context()
	strategy := NewHMACCoreStrategy(&oauth2.Config{
		GlobalSecret:                          []byte("super-duper-secret-that-is-at-least-32-bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
	}, "authelia_%s_")

	expired := oauth2.NewRequest()
	expired.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(-time.Minute)},
	}

	token, _, err := strategy.GenerateClientRegistrationToken(ctx, expired)
	require.NoError(t, err)
	assert.ErrorIs(t, strategy.ValidateClientRegistrationToken(ctx, expired, token), oauth2.ErrTokenExpired)

	zero := oauth2.NewRequest()
	zero.Session = &oauth2.DefaultSession{}

	zeroToken, _, err := strategy.GenerateClientRegistrationToken(ctx, zero)
	require.NoError(t, err)
	assert.Error(t, strategy.ValidateClientRegistrationToken(ctx, zero, zeroToken))
}

func TestJWTProfileCoreStrategyClientRegistrationTokenIsAlwaysOpaque(t *testing.T) {
	ctx := t.Context()

	config := &oauth2.Config{
		GlobalSecret:                          []byte("super-duper-secret-that-is-at-least-32-bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
		EnforceJWTProfileAccessTokens:         true,
	}

	hmac := NewHMACCoreStrategy(config, "authelia_%s_")
	strategy := &JWTProfileCoreStrategy{HMACCoreStrategy: hmac, Config: config}

	request := oauth2.NewRequest()
	request.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(time.Hour)},
	}

	token, signature, err := strategy.GenerateClientRegistrationToken(ctx, request)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(token, "authelia_cr_"), "got %q", token)
	assert.Equal(t, signature, strategy.ClientRegistrationTokenSignature(ctx, token))
	assert.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, token))
}

func TestClientRegistrationTokenUsesItsOwnSecret(t *testing.T) {
	ctx := t.Context()

	config := &oauth2.Config{
		GlobalSecret:                          []byte("super-duper-secret-that-is-at-least-32-bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
	}

	strategy := NewHMACCoreStrategy(config, "authelia_%s_")

	request := oauth2.NewRequest()
	request.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(time.Hour)},
	}

	token, _, err := strategy.GenerateClientRegistrationToken(ctx, request)
	require.NoError(t, err)
	require.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, token))

	config.GlobalSecret = []byte("an-entirely-new-global-secret-at-least-32b")

	assert.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, token))

	config.RFC7591ClientRegistrationGlobalSecret = []byte("yet-another-registration-secret-32-bytes!")

	assert.Error(t, strategy.ValidateClientRegistrationToken(ctx, request, token))

	config.RFC7591ClientRegistrationRotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "previous", Secret: []byte("a-completely-different-secret-at-least-32b")}}

	assert.NoError(t, strategy.ValidateClientRegistrationToken(ctx, request, token))
}

func TestHMACCoreStrategyRejectsClientRegistrationTokenOpsWithoutNewHMACCoreStrategy(t *testing.T) {
	ctx := t.Context()

	strategy := &HMACCoreStrategy{
		Enigma: &hmac.HMACStrategy{Config: &oauth2.Config{GlobalSecret: []byte("super-duper-secret-that-is-at-least-32-bytes")}},
		Config: &oauth2.Config{},
	}

	request := oauth2.NewRequest()
	request.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(time.Hour)},
	}

	_, _, err := strategy.GenerateClientRegistrationToken(ctx, request)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NewHMACCoreStrategy")

	err = strategy.ValidateClientRegistrationToken(ctx, request, "irrelevant-token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NewHMACCoreStrategy")

	assert.Empty(t, strategy.ClientRegistrationTokenSignature(ctx, "irrelevant-token"))
}

func TestHMACCoreStrategyRFC8628UserCodeSignature(t *testing.T) {
	strategy := NewHMACCoreStrategy(&oauth2.Config{
		GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
	}, "authelia_%s_")

	code, signature, err := strategy.GenerateRFC8628UserCode(t.Context())
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{"ShouldMatchGeneratedCode", code, true},
		{"ShouldMatchLowerCase", strings.ToLower(code), true},
		{"ShouldMatchWithDash", code[:4] + "-" + code[4:], true},
		{"ShouldMatchWithSpacesAndLowerCase", " " + strings.ToLower(code[:4]) + " " + strings.ToLower(code[4:]) + " ", true},
		{"ShouldNotMatchDifferentCode", code[1:] + code[:1], false},
		{"ShouldNotMatchTruncatedCode", code[:7], false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := strategy.RFC8628UserCodeSignature(t.Context(), tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, actual == signature)
		})
	}
}

func mustNewBCryptClientSecretPlain(rawSecret string) *oauth2.BCryptClientSecret {
	if secret, err := oauth2.NewBCryptClientSecretPlain(rawSecret, 4); err != nil {
		panic(err)
	} else {
		return secret
	}
}
