// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/openid4vp"
)

func TestNewTransaction_AuthorizationURI(t *testing.T) {
	testCases := []struct {
		name   string
		scheme string
		prefix string
	}{
		{"ShouldUseDefaultScheme", "", "openid4vp://?"},
		{"ShouldUseHAIPScheme", "haip-vp://", "haip-vp://?"},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					identity := newTestPKI(t).Identity(openid4vp.PrefixX509Hash)
					config := newTestConfig(identity)
					config.WalletScheme = tc.scheme
					verifier := &openid4vp.Verifier{Config: config, Store: store}

					handle, err := verifier.NewTransaction(t.Context(), newTestParams())
					require.NoError(t, err)

					record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
					require.NoError(t, err)

					parsed, err := url.Parse(handle.AuthorizationURI)
					require.NoError(t, err)

					metadata := parsed.Query().Get("client_metadata")

					key, ok := record.DecryptionKey.Key.(*ecdsa.PrivateKey)
					require.True(t, ok)

					x := base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32)))
					expectedMetadata := `{"encrypted_response_enc_values_supported":["A128GCM","A256GCM"],"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]}}}`
					expected := tc.prefix + "client_id=" + url.QueryEscape(record.ClientID) + "&client_metadata=" + url.QueryEscape(metadata) + "&request_uri=" + url.QueryEscape("https://rp.example/request/"+record.RequestHandle) + "&request_uri_method=post"

					assert.Equal(t, expected, handle.AuthorizationURI)
					assert.JSONEq(t, expectedMetadata, metadata)
					assert.NotContains(t, handle.AuthorizationURI, "jwks")
					assert.NotContains(t, handle.AuthorizationURI, record.State)
					assert.NotContains(t, handle.AuthorizationURI, x)
				})
			}
		})
	}
}

func TestNewTransaction_UnsignedRequest(t *testing.T) {
	testCases := []struct {
		name         string
		responseMode string
		metadata     []string
	}{
		{"ShouldCarryEncryptedParameters", openid4vp.ResponseModeDirectPostJWT, []string{"encrypted_response_enc_values_supported", "jwks", "vp_formats_supported"}},
		{"ShouldCarryUnencryptedParameters", openid4vp.ResponseModeDirectPost, []string{"vp_formats_supported"}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := newTestConfig(&openid4vp.ClientIdentity{Prefix: openid4vp.PrefixRedirectURI})
					config.AllowUnsignedRequest, config.AllowUnencryptedResponse = true, true
					verifier := &openid4vp.Verifier{Config: config, Store: store}
					params := newTestParams()
					params.ResponseMode = tc.responseMode

					handle, err := verifier.NewTransaction(t.Context(), params)
					require.NoError(t, err)

					record, err := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))
					require.NoError(t, err)

					parsed, err := url.Parse(handle.AuthorizationURI)
					require.NoError(t, err)

					query := parsed.Query()

					var dcqlQuery, metadata map[string]any

					require.NoError(t, json.Unmarshal([]byte(query.Get("dcql_query")), &dcqlQuery))
					require.NoError(t, json.Unmarshal([]byte(query.Get("client_metadata")), &metadata))

					expectedQuery, err := json.Marshal(record.Query)
					require.NoError(t, err)

					keys := make([]string, 0, len(metadata))

					for key := range metadata {
						keys = append(keys, key)
					}

					assert.Equal(t, "openid4vp", parsed.Scheme)
					assert.Len(t, query, 8)
					assert.Equal(t, "vp_token", query.Get("response_type"))
					assert.Equal(t, "redirect_uri:https://rp.example/response", query.Get("client_id"))
					assert.Equal(t, tc.responseMode, query.Get("response_mode"))
					assert.Equal(t, "https://rp.example/response", query.Get("response_uri"))
					assert.Equal(t, record.Nonce, query.Get("nonce"))
					assert.Equal(t, record.State, query.Get("state"))
					assert.JSONEq(t, string(expectedQuery), query.Get("dcql_query"))
					assert.ElementsMatch(t, tc.metadata, keys)
					assert.False(t, query.Has("request_uri"))
					assert.False(t, query.Has("request_uri_method"))
				})
			}
		})
	}
}
