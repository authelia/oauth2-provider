// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

func TestWithAllowUnverified(t *testing.T) {
	opts := &StrategyOpts{}
	require.NoError(t, WithAllowUnverified()(opts))
	assert.True(t, opts.allowUnverified)
}

func TestWithHeaders(t *testing.T) {
	headers := &Headers{Extra: map[string]any{"typ": "JWT"}}
	opts := &StrategyOpts{}
	require.NoError(t, WithHeaders(headers)(opts))
	assert.Same(t, headers, opts.headers)
}

func TestWithHeadersJWE(t *testing.T) {
	headers := &Headers{Extra: map[string]any{"typ": "JWT"}}
	opts := &StrategyOpts{}
	require.NoError(t, WithHeadersJWE(headers)(opts))
	assert.Same(t, headers, opts.headersJWE)
}

func TestWithClient(t *testing.T) {
	c := &testClient{id: "abc"}
	opts := &StrategyOpts{}
	require.NoError(t, WithClient(c)(opts))
	assert.Same(t, c, opts.client)
}

func TestWithDecoratedClient(t *testing.T) {
	testCases := []struct {
		name     string
		opt      StrategyOpt
		expected string
	}{
		{"ShouldDecorateValidClientWithIDTokenClient", WithIDTokenClient(&stubIDTokenClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithIDTokenClient", WithIDTokenClient(struct{}{}), ""},
		{"ShouldDecorateValidClientWithUserInfoClient", WithUserInfoClient(&stubUserInfoClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithUserInfoClient", WithUserInfoClient(struct{}{}), ""},
		{"ShouldDecorateValidClientWithIntrospectionClient", WithIntrospectionClient(&stubIntrospectionClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithIntrospectionClient", WithIntrospectionClient(struct{}{}), ""},
		{"ShouldDecorateValidClientWithJARMClient", WithJARMClient(&stubJARMClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithJARMClient", WithJARMClient(struct{}{}), ""},
		{"ShouldDecorateValidClientWithJARClient", WithJARClient(&stubJARClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithJARClient", WithJARClient(struct{}{}), ""},
		{"ShouldDecorateValidClientWithJWTProfileAccessTokenClient", WithJWTProfileAccessTokenClient(&stubJWTProfileAccessTokenClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"}), "sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithJWTProfileAccessTokenClient", WithJWTProfileAccessTokenClient(struct{}{}), ""},
		{"ShouldPreferIntrospectionClientWithStatelessJWTProfileIntrospectionClient", WithStatelessJWTProfileIntrospectionClient(&stubIntrospectionClient{stubBase: stubBase{id: "ix"}, sigKID: "ix-sig"}), "ix-sig"},
		{"ShouldFallbackToJWTProfileAccessTokenClientWithStatelessJWTProfileIntrospectionClient", WithStatelessJWTProfileIntrospectionClient(&stubJWTProfileAccessTokenClient{stubBase: stubBase{id: "at"}, sigKID: "at-sig"}), "at-sig"},
		{"ShouldNotSetClientForUnsupportedTypeWithStatelessJWTProfileIntrospectionClient", WithStatelessJWTProfileIntrospectionClient(struct{}{}), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &StrategyOpts{}
			require.NoError(t, tc.opt(opts))

			if tc.expected == "" {
				assert.Nil(t, opts.client)

				return
			}

			require.NotNil(t, opts.client)
			assert.Equal(t, tc.expected, opts.client.GetSigningKeyID())
		})
	}
}

func TestWithJARClientIsClientSigned(t *testing.T) {
	opts := &StrategyOpts{}
	require.NoError(t, WithJARClient(&stubJARClient{stubBase: stubBase{id: "abc"}, sigKID: "sig"})(opts))
	require.NotNil(t, opts.client)
	assert.True(t, opts.client.IsClientSigned())
}

func TestWithSigAlgorithm(t *testing.T) {
	opts := &StrategyOpts{}
	algs := []jose.SignatureAlgorithm{jose.RS256, jose.ES256}
	require.NoError(t, WithSigAlgorithm(algs...)(opts))
	assert.Equal(t, algs, opts.sigAlgorithm)
}

func TestWithKeyAlgorithm(t *testing.T) {
	opts := &StrategyOpts{}
	algs := []jose.KeyAlgorithm{jose.RSA_OAEP_256, jose.ECDH_ES_A128KW}
	require.NoError(t, WithKeyAlgorithm(algs...)(opts))
	assert.Equal(t, algs, opts.keyAlgorithm)
}

func TestWithContentEncryption(t *testing.T) {
	opts := &StrategyOpts{}
	encs := []jose.ContentEncryption{jose.A128GCM, jose.A256GCM}
	require.NoError(t, WithContentEncryption(encs...)(opts))
	assert.Equal(t, encs, opts.contentEncryption)
}

func TestWithKeyFunc(t *testing.T) {
	called := false
	f := func(ctx context.Context, token *jwt.JSONWebToken, claims MapClaims) (*jose.JSONWebKey, error) {
		called = true

		return nil, nil
	}

	opts := &StrategyOpts{}
	require.NoError(t, WithKeyFunc(f)(opts))
	require.NotNil(t, opts.jwsKeyFunc)

	_, _ = opts.jwsKeyFunc(t.Context(), nil, nil)
	assert.True(t, called, "key func should be invoked")
}

func TestWithKeyFuncReceivesTheClaims(t *testing.T) {
	f := getAlgorithmFixtures(t)

	tokenString, _, err := f.strategy.Encode(t.Context(), MapClaims{ClaimIssuer: "example.com", ClaimSubject: "john"}, WithIssuerSigningAlg("RS256"))
	require.NoError(t, err)

	var actual MapClaims

	token, err := f.strategy.Decode(t.Context(), tokenString, WithKeyFunc(func(_ context.Context, _ *jwt.JSONWebToken, claims MapClaims) (*jose.JSONWebKey, error) {
		actual = claims

		return &jose.JSONWebKey{Key: f.verificationKey(jose.RS256), KeyID: f.signKID(jose.RS256), Use: JSONWebTokenUseSignature}, nil
	}))
	require.NoError(t, err)

	assert.Equal(t, MapClaims{ClaimIssuer: "example.com", ClaimSubject: "john"}, actual)
	assert.Equal(t, actual, token.Claims.ToMapClaims())
}

func TestWithKeyFuncJWE(t *testing.T) {
	called := false
	f := func(ctx context.Context, jwe *jose.JSONWebEncryption, kid, alg string) (*jose.JSONWebKey, error) {
		called = true

		return nil, nil
	}

	opts := &StrategyOpts{}
	require.NoError(t, WithKeyFuncJWE(f)(opts))
	require.NotNil(t, opts.jweKeyFunc)

	_, _ = opts.jweKeyFunc(t.Context(), nil, "", "")
	assert.True(t, called, "key func should be invoked")
}
