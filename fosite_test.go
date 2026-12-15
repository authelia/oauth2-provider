// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/par"
	"authelia.com/provider/oauth2/handler/rfc8628"
)

func TestNewFosite(t *testing.T) {
	testCases := []struct {
		name   string
		store  Storage
		config Configurator
	}{
		{
			name:   "ShouldConstructWithNilStoreAndConfig",
			store:  nil,
			config: nil,
		},
		{
			name:   "ShouldConstructWithDefaultConfig",
			store:  nil,
			config: new(Config),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := New(tc.store, tc.config)
			require.NotNil(t, actual)
			assert.Equal(t, tc.store, actual.Store)
			assert.Equal(t, tc.config, actual.Config)
		})
	}
}

func TestHandlersAppend(t *testing.T) {
	t.Run("ResponseModeHandlers", func(t *testing.T) {
		testHandlersAppend[ResponseModeHandlers, ResponseModeHandler](t, (*ResponseModeHandlers).Append, &DefaultResponseModeHandler{}, &DefaultResponseModeHandler{})
	})

	t.Run("ResponseModeParameterHandlers", func(t *testing.T) {
		testHandlersAppend[ResponseModeParameterHandlers, ResponseModeParameterHandler](t, (*ResponseModeParameterHandlers).Append, &RFC9207ResponseModeParameterHandler{}, &RFC9207ResponseModeParameterHandler{})
	})

	t.Run("AuthorizeEndpointHandlers", func(t *testing.T) {
		testHandlersAppend[AuthorizeEndpointHandlers, AuthorizeEndpointHandler](t, (*AuthorizeEndpointHandlers).Append, &oauth2.AuthorizeExplicitGrantHandler{}, &oauth2.AuthorizeExplicitGrantHandler{})
	})

	t.Run("TokenEndpointHandlers", func(t *testing.T) {
		testHandlersAppend[TokenEndpointHandlers, TokenEndpointHandler](t, (*TokenEndpointHandlers).Append, &oauth2.AuthorizeExplicitGrantHandler{}, &oauth2.AuthorizeExplicitGrantHandler{})
	})

	t.Run("TokenIntrospectionHandlers", func(t *testing.T) {
		testHandlersAppend[TokenIntrospectionHandlers, TokenIntrospector](t, (*TokenIntrospectionHandlers).Append, &oauth2.CoreValidator{}, &oauth2.CoreValidator{})
	})

	t.Run("RevocationHandlers", func(t *testing.T) {
		testHandlersAppend[RevocationHandlers, RevocationHandler](t, (*RevocationHandlers).Append, &oauth2.TokenRevocationHandler{}, &oauth2.TokenRevocationHandler{})
	})

	t.Run("PushedAuthorizeEndpointHandlers", func(t *testing.T) {
		testHandlersAppend[PushedAuthorizeEndpointHandlers, PushedAuthorizeEndpointHandler](t, (*PushedAuthorizeEndpointHandlers).Append, &par.PushedAuthorizeHandler{}, &par.PushedAuthorizeHandler{})
	})

	t.Run("RFC8628DeviceAuthorizeEndpointHandlers", func(t *testing.T) {
		testHandlersAppend[RFC8628DeviceAuthorizeEndpointHandlers, RFC8628DeviceAuthorizeEndpointHandler](t, (*RFC8628DeviceAuthorizeEndpointHandlers).Append, &rfc8628.DeviceAuthorizeHandler{}, &rfc8628.DeviceAuthorizeHandler{})
	})

	t.Run("RFC8628UserAuthorizeEndpointHandlers", func(t *testing.T) {
		testHandlersAppend[RFC8628UserAuthorizeEndpointHandlers, RFC8628UserAuthorizeEndpointHandler](t, (*RFC8628UserAuthorizeEndpointHandlers).Append, &rfc8628.UserAuthorizeHandler{}, &rfc8628.UserAuthorizeHandler{})
	})
}

func TestFositeGetMinParameterEntropy(t *testing.T) {
	testCases := []struct {
		name     string
		config   *Config
		expected int
	}{
		{
			name:     "ShouldReturnDefaultWhenUnset",
			config:   new(Config),
			expected: MinParameterEntropy,
		},
		{
			name:     "ShouldReturnConfiguredValue",
			config:   &Config{MinParameterEntropy: 42},
			expected: 42,
		},
		{
			name:     "ShouldReturnDisabledWhenNegativeOne",
			config:   &Config{MinParameterEntropy: -1},
			expected: -1,
		},
		{
			name:     "ShouldReturnDefaultForNegativeOtherThanMinusOne",
			config:   &Config{MinParameterEntropy: -5},
			expected: MinParameterEntropy,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := Fosite{Config: tc.config}
			actual := provider.GetMinParameterEntropy(t.Context())
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func testHandlersAppend[S ~[]H, H any](t *testing.T, appendTo func(*S, H), first, other H) {
	t.Helper()

	testCases := []struct {
		name    string
		appends []H
	}{
		{"ShouldAppendSingleHandler", []H{first}},
		{"ShouldNotAppendDuplicateHandler", []H{first, first}},
		{"ShouldNotAppendDifferentInstanceOfSameType", []H{first, other}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := S{}

			for _, h := range tc.appends {
				appendTo(&actual, h)
			}

			require.Len(t, actual, 1)
			assert.Equal(t, first, actual[0])
		})
	}
}
