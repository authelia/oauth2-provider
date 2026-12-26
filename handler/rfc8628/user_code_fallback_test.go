// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8628_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8628"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestUserAuthorizeHandlerUserCodeFallback(t *testing.T) {
	testCases := []struct {
		name      string
		issuer    func(config hoauth2.HMACCoreStrategyConfigurator, prefix string) *hoauth2.HMACCoreStrategy
		have      func(config hoauth2.HMACCoreStrategyConfigurator, prefix string) *hoauth2.HMACCoreStrategy
		algorithm string
		length    int
		expected  error
	}{
		{
			name:   "ShouldFindUserCodeOfHMACCoreStrategyWithFallback",
			issuer: hoauth2.NewHMACCoreStrategy,
			have:   hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			length: 40,
		},
		{
			name:      "ShouldFindUserCodeOfHMACCoreStrategyWithFallbackAndAlgorithm",
			issuer:    hoauth2.NewHMACCoreStrategy,
			have:      hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			algorithm: oauth2.HMACAlgorithmHS512,
			length:    64,
		},
		{
			name:   "ShouldFindUserCodeOfHMACCoreStrategyWithFallbackAnd32ByteSecret",
			issuer: hoauth2.NewHMACCoreStrategy,
			have:   hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			length: 32,
		},
		{
			name:   "ShouldFindOwnUserCodeWithFallback",
			issuer: hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			have:   hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			length: 40,
		},
		{
			name:   "ShouldFindUserCodeOfFallbackWithHMACKeyIDCoreStrategy",
			issuer: hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			have:   hoauth2.NewHMACKeyIDCoreStrategy,
			length: 40,
		},
		{
			name:   "ShouldFindUserCodeOfHMACKeyIDCoreStrategyWithFallback",
			issuer: hoauth2.NewHMACKeyIDCoreStrategy,
			have:   hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			length: 40,
		},
		{
			name:   "ShouldFindUserCodeOfHMACCoreStrategyWithHMACKeyIDCoreStrategyAnd32ByteSecret",
			issuer: hoauth2.NewHMACCoreStrategy,
			have:   hoauth2.NewHMACKeyIDCoreStrategy,
			length: 32,
		},
		{
			name:     "ShouldNotFindUserCodeOfHMACCoreStrategyWithHMACKeyIDCoreStrategy",
			issuer:   hoauth2.NewHMACCoreStrategy,
			have:     hoauth2.NewHMACKeyIDCoreStrategy,
			length:   40,
			expected: oauth2.ErrUserCodeUnknown,
		},
		{
			name:     "ShouldNotFindUserCodeOfHMACCoreStrategyWithFallbackOfAnotherSecret",
			issuer:   hoauth2.NewHMACCoreStrategy,
			have:     newUserCodeFallbackOtherSecretStrategy,
			length:   40,
			expected: oauth2.ErrUserCodeUnknown,
		},
	}

	for name, newStore := range crossDeviceStores() {
		for _, tc := range testCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				store := newStore()
				config := newUserCodeFallbackConfig(tc.algorithm, tc.length)

				request := oauth2.NewDeviceAuthorizeRequest()
				request.SetSession(&oauth2.DefaultSession{})
				request.Client = &oauth2.DefaultClient{ID: "device", GrantTypes: oauth2.Arguments{consts.GrantTypeOAuthDeviceCode}}

				response := oauth2.NewDeviceAuthorizeResponse()

				issuer := &DeviceAuthorizeHandler{Storage: store, Strategy: tc.issuer(config, ""), Config: config}

				require.NoError(t, issuer.HandleRFC8628DeviceAuthorizeEndpointRequest(t.Context(), request, response))

				handler := &UserAuthorizeHandler{Storage: store, Strategy: tc.have(config, ""), Config: config}

				actual := newUserCodeRequest(response.GetUserCode(), "alice")

				err := handler.HandleRFC8628UserAuthorizeEndpointRequest(t.Context(), actual)

				if tc.expected != nil {
					assert.ErrorIs(t, err, tc.expected)

					return
				}

				require.NoError(t, err)
				assert.Equal(t, request.GetUserCodeSignature(), actual.GetUserCodeSignature())
				assert.Equal(t, request.GetDeviceCodeSignature(), actual.GetDeviceCodeSignature())
			})
		}
	}
}

func TestDeviceAuthorizeHandlerDoesNotReuseALiveUserCodeOfTheFallback(t *testing.T) {
	const taken = "BCDFGHJK"

	testCases := []struct {
		name     string
		have     func(config hoauth2.HMACCoreStrategyConfigurator, prefix string) *hoauth2.HMACCoreStrategy
		expected int
	}{
		{
			name:     "ShouldRegenerateWithFallback",
			have:     hoauth2.NewHMACKeyIDFallbackCoreStrategy,
			expected: 2,
		},
		{
			name:     "ShouldNotRegenerateWithoutFallback",
			have:     hoauth2.NewHMACKeyIDCoreStrategy,
			expected: 1,
		},
	}

	for name, newStore := range crossDeviceStores() {
		for _, tc := range testCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				store := newStore()
				config := newUserCodeFallbackConfig("", 40)
				legacy := hoauth2.NewHMACCoreStrategy(config, "")

				takenSig, err := legacy.RFC8628UserCodeSignature(t.Context(), taken)
				require.NoError(t, err)

				_, ownerSig, err := legacy.GenerateRFC8628DeviceCode(t.Context())
				require.NoError(t, err)

				owner := oauth2.NewDeviceAuthorizeRequest()
				owner.SetSession(&oauth2.DefaultSession{})
				owner.SetDeviceCodeSignature(ownerSig)
				owner.SetUserCodeSignature(takenSig)
				owner.SetStatus(oauth2.DeviceAuthorizeStatusNew)
				require.NoError(t, store.CreateDeviceCodeSession(t.Context(), ownerSig, owner))

				strategy := &fixedUserCodeFallbackStrategy{HMACCoreStrategy: tc.have(config, ""), codes: []string{taken}}

				handler := DeviceAuthorizeHandler{Storage: store, Strategy: strategy, Config: config}

				request := oauth2.NewDeviceAuthorizeRequest()
				request.SetSession(&oauth2.DefaultSession{})

				response := oauth2.NewDeviceAuthorizeResponse()

				require.NoError(t, handler.HandleRFC8628DeviceAuthorizeEndpointRequest(t.Context(), request, response))

				assert.Equal(t, tc.expected, strategy.calls)
				assert.Equal(t, tc.expected == 1, response.GetUserCode() == taken)
				assert.NotEqual(t, takenSig, request.GetUserCodeSignature())
			})
		}
	}
}

func newUserCodeFallbackConfig(algorithm string, length int) *oauth2.Config {
	return &oauth2.Config{
		GlobalSecret:                               []byte(strings.Repeat("a", length)),
		GlobalSecretKeyID:                          "global-1",
		HMACAlgorithm:                              algorithm,
		RFC7591ClientRegistrationGlobalSecret:      []byte(strings.Repeat("b", length)),
		RFC7591ClientRegistrationGlobalSecretKeyID: "registration-1",
		RFC8628CodeLifespan:                        time.Minute,
		RFC8628UserVerificationURL:                 "https://example.com/device",
	}
}

func newUserCodeFallbackOtherSecretStrategy(config hoauth2.HMACCoreStrategyConfigurator, prefix string) *hoauth2.HMACCoreStrategy {
	other := newUserCodeFallbackConfig("", 40)
	other.GlobalSecret = []byte(strings.Repeat("c", 40))

	return hoauth2.NewHMACKeyIDFallbackCoreStrategy(other, prefix)
}

type fixedUserCodeFallbackStrategy struct {
	*hoauth2.HMACCoreStrategy

	codes []string
	calls int
}

func (s *fixedUserCodeFallbackStrategy) GenerateRFC8628UserCode(ctx context.Context) (code string, signature string, err error) {
	if s.calls < len(s.codes) {
		code = s.codes[s.calls]
		s.calls++

		signature, err = s.RFC8628UserCodeSignature(ctx, code)

		return code, signature, err
	}

	s.calls++

	return s.HMACCoreStrategy.GenerateRFC8628UserCode(ctx)
}
