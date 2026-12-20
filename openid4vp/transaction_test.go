// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/storage"
)

func TestConfig_Validate(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(config *openid4vp.Config)
	}{
		{"ShouldRejectMissingIdentity", func(config *openid4vp.Config) { config.Identity = nil }},
		{"ShouldRejectMissingAnchors", func(config *openid4vp.Config) { config.Anchors = nil }},
		{"ShouldRejectMissingPolicy", func(config *openid4vp.Config) { config.Policy = nil }},
		{"ShouldRejectNegativeLifespan", func(config *openid4vp.Config) { config.TransactionLifespan = -time.Minute }},
		{"ShouldRejectNegativeKeyBindingMaxAge", func(config *openid4vp.Config) { config.KeyBindingMaxAge = -time.Minute }},
		{"ShouldRejectNegativeMaxResponseBytes", func(config *openid4vp.Config) { config.MaxResponseBytes = -1 }},
		{"ShouldRejectNegativeMaxPresentationBytes", func(config *openid4vp.Config) { config.MaxPresentationBytes = -1 }},
		{"ShouldRejectNegativeMaxPresentations", func(config *openid4vp.Config) { config.MaxPresentations = -1 }},
		{"ShouldRejectRelativeWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "wallet" }},
		{"ShouldRejectJavaScriptWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "javascript:alert(1)//" }},
		{"ShouldRejectUpperCaseJavaScriptWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "JavaScript://x" }},
		{"ShouldRejectDataWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "data:text/html,x" }},
		{"ShouldRejectVBScriptWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "vbscript:x" }},
		{"ShouldRejectFileWalletScheme", func(config *openid4vp.Config) { config.WalletScheme = "file:///etc/passwd" }},
		{"ShouldRejectWalletSchemeWithFragment", func(config *openid4vp.Config) { config.WalletScheme = "https://wallet.example/authorize#x" }},
		{"ShouldRejectWalletSchemeWithEmptyFragment", func(config *openid4vp.Config) { config.WalletScheme = "haip-vp://#" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash))
			tc.mutate(&config)

			err := config.Validate()

			assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
		})
	}

	redirectCases := []struct {
		name   string
		mutate func(config *openid4vp.Config)
	}{
		{"ShouldRejectEmptyRequestURI", func(config *openid4vp.Config) { config.RequestURI = "" }},
		{"ShouldRejectHTTPRequestURI", func(config *openid4vp.Config) { config.RequestURI = "http://rp.example/request" }},
		{"ShouldRejectRequestURIWithFragment", func(config *openid4vp.Config) { config.RequestURI = "https://rp.example/request#frag" }},
		{"ShouldRejectRelativeRequestURI", func(config *openid4vp.Config) { config.RequestURI = "/request" }},
		{"ShouldRejectEmptyResponseURI", func(config *openid4vp.Config) { config.ResponseURI = "" }},
		{"ShouldRejectHTTPResponseURI", func(config *openid4vp.Config) { config.ResponseURI = "http://rp.example/response" }},
		{"ShouldRejectResponseURIWithFragment", func(config *openid4vp.Config) { config.ResponseURI = "https://rp.example/response#frag" }},
		{"ShouldRejectResponseURIWithoutHost", func(config *openid4vp.Config) { config.ResponseURI = "https:///response" }},
		{"ShouldRejectRequestURIWithUserinfo", func(config *openid4vp.Config) { config.RequestURI = "https://user@rp.example/request" }},
		{"ShouldRejectResponseURIWithUserinfo", func(config *openid4vp.Config) { config.ResponseURI = "https://user:pass@rp.example/response" }},
	}

	for _, tc := range redirectCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash))
			tc.mutate(&config)

			verr := config.Validate()

			verifier := &openid4vp.Verifier{Config: config, Store: storage.NewMemoryStore()}

			handle, err := verifier.NewTransaction(t.Context(), newTestParams())

			assert.NoError(t, verr)
			assert.Nil(t, handle)
			assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
		})
	}

	t.Run("ShouldApplyDefaults", func(t *testing.T) {
		config := newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash))

		err := config.Validate()

		require.NoError(t, err)
		assert.Equal(t, 5*time.Minute, config.TransactionLifespan)
		assert.Equal(t, 5*time.Minute, config.KeyBindingMaxAge)
		assert.Equal(t, int64(1048576), config.MaxResponseBytes)
		assert.Equal(t, 262144, config.MaxPresentationBytes)
		assert.Equal(t, 16, config.MaxPresentations)
		assert.Equal(t, "openid4vp://", config.WalletScheme)
		assert.Equal(t, []string{"ES256"}, algorithms(config.RequestObjectSigningAlgs))
		assert.Equal(t, []string{"ES256"}, algorithms(config.KeyBindingAlgs))
	})

	t.Run("ShouldKeyBindingMaxAgeFollowLifespan", func(t *testing.T) {
		config := newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash))
		config.TransactionLifespan = 2 * time.Minute
		config.WalletScheme = "haip-vp://"

		err := config.Validate()

		require.NoError(t, err)
		assert.Equal(t, 2*time.Minute, config.KeyBindingMaxAge)
		assert.Equal(t, "haip-vp://", config.WalletScheme)
	})
}

func TestNewTransaction(t *testing.T) {
	pattern := regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			identity := newTestPKI(t).Identity(openid4vp.PrefixX509Hash)
			verifier := &openid4vp.Verifier{Config: newTestConfig(identity), Store: store}
			params := newTestParams()

			handle, err := verifier.NewTransaction(ctx, params)
			require.NoError(t, err)

			second, err := verifier.NewTransaction(ctx, newTestParams())
			require.NoError(t, err)

			record, err := store.GetVPTransaction(ctx, openid4vp.Signature(handle.TransactionID))
			require.NoError(t, err)

			other, err := store.GetVPTransaction(ctx, openid4vp.Signature(second.TransactionID))
			require.NoError(t, err)

			encoded, err := json.Marshal(record)
			require.NoError(t, err)

			clientID, err := identity.ClientID("https://rp.example/response")
			require.NoError(t, err)

			values := []string{handle.TransactionID, record.RequestHandle, record.Nonce, record.State, second.TransactionID, other.RequestHandle, other.Nonce, other.State}
			unique := map[string]struct{}{}

			for _, value := range values {
				unique[value] = struct{}{}

				assert.Regexp(t, pattern, value)
			}

			key, ok := record.DecryptionKey.Key.(*ecdsa.PrivateKey)

			require.True(t, ok)
			assert.Len(t, unique, len(values))
			assert.Equal(t, elliptic.P256(), key.Curve)
			assert.Equal(t, record.State, record.DecryptionKey.KeyID)
			assert.Equal(t, "ECDH-ES", record.DecryptionKey.Algorithm)
			assert.Equal(t, "enc", record.DecryptionKey.Use)
			assert.Equal(t, openid4vp.StatusCreated, record.Status)
			assert.Equal(t, openid4vp.FlowSameDevice, record.Flow)
			assert.Equal(t, "direct_post.jwt", record.ResponseMode)
			assert.Equal(t, clientID, record.ClientID)
			assert.Equal(t, "https://rp.example/cb", record.RedirectURI)
			assert.Equal(t, json.RawMessage(`{"session":"abc"}`), record.Context)
			assert.Equal(t, params.Query, record.Query)
			assert.Equal(t, testNow, record.CreatedAt)
			assert.Equal(t, testNow.Add(5*time.Minute), record.ExpiresAt)
			assert.Equal(t, testNow.Add(5*time.Minute), handle.ExpiresAt)
			assert.Equal(t, openid4vp.Signature(handle.TransactionID), record.IDSignature)
			assert.NotEmpty(t, handle.AuthorizationURI)
			assert.Empty(t, record.WalletNonce)
			assert.Nil(t, record.Outcome)
			assert.False(t, strings.Contains(string(encoded), handle.TransactionID))
		})
	}
}

func TestNewTransaction_Params(t *testing.T) {
	testCases := []struct {
		name     string
		prefix   openid4vp.ClientIDPrefix
		config   func(config *openid4vp.Config)
		params   func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams
		expected error
	}{
		{"ShouldRejectNilParams", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return nil }, openid4vp.ErrInvalidParams},
		{"ShouldRejectNilQuery", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Query = nil

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectInvalidQuery", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Query = &dcql.Query{}

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectCrossDeviceNotAllowed", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Flow, params.RedirectURI = openid4vp.FlowCrossDevice, ""

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectCrossDeviceWithRedirectURI", openid4vp.PrefixX509Hash, func(config *openid4vp.Config) { config.AllowCrossDevice = true }, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Flow = openid4vp.FlowCrossDevice

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectDirectPostNotAllowed", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.ResponseMode = openid4vp.ResponseModeDirectPost

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectUnknownFlow", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Flow = "other"

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectUnknownResponseMode", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.ResponseMode = "fragment"

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectSameDeviceWithoutRedirectURI", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.RedirectURI = ""

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldRejectRedirectURIPrefixNotAllowed", openid4vp.PrefixRedirectURI, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return params }, openid4vp.ErrInvalidConfig},
		{"ShouldRejectX509SANDNSPrefixNotAllowed", openid4vp.PrefixX509SANDNS, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return params }, openid4vp.ErrInvalidConfig},
		{"ShouldRejectSigningAlgorithmNotAllowed", openid4vp.PrefixX509Hash, func(config *openid4vp.Config) {
			config.RequestObjectSigningAlgs = []jose.SignatureAlgorithm{jose.ES384}
		}, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return params }, openid4vp.ErrClientIdentity},
		{"ShouldRejectInvalidContext", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Context = json.RawMessage(`{"session":`)

			return params
		}, openid4vp.ErrInvalidParams},
		{"ShouldAcceptNoContext", openid4vp.PrefixX509Hash, nil, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Context = nil

			return params
		}, nil},
		{"ShouldRejectInvalidConfig", openid4vp.PrefixX509Hash, func(config *openid4vp.Config) { config.ResponseURI = "http://rp.example/response" }, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return params }, openid4vp.ErrInvalidConfig},
		{"ShouldAcceptCrossDevice", openid4vp.PrefixX509Hash, func(config *openid4vp.Config) { config.AllowCrossDevice = true }, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams {
			params.Flow, params.RedirectURI = openid4vp.FlowCrossDevice, ""

			return params
		}, nil},
		{"ShouldAcceptX509SANDNS", openid4vp.PrefixX509SANDNS, func(config *openid4vp.Config) { config.AllowX509SANDNS = true }, func(params *openid4vp.TransactionParams) *openid4vp.TransactionParams { return params }, nil},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := newTestConfig(newTestPKI(t).Identity(tc.prefix))

					if tc.config != nil {
						tc.config(&config)
					}

					verifier := &openid4vp.Verifier{Config: config, Store: store}

					handle, err := verifier.NewTransaction(t.Context(), tc.params(newTestParams()))

					if tc.expected != nil {
						assert.ErrorIs(t, err, tc.expected)
						assert.Nil(t, handle)
					} else {
						assert.NoError(t, err)
						assert.NotNil(t, handle)
					}
				})
			}
		})
	}
}

func TestNewTransaction_RedirectURI(t *testing.T) {
	testCases := []struct {
		name        string
		redirectURI string
		expected    error
	}{
		{"ShouldRejectRelative", "/cb", openid4vp.ErrInvalidParams},
		{"ShouldRejectHTTP", "http://rp.example/cb", openid4vp.ErrInvalidParams},
		{"ShouldRejectFragment", "https://rp.example/cb#frag", openid4vp.ErrInvalidParams},
		{"ShouldRejectNoHost", "https:///cb", openid4vp.ErrInvalidParams},
		{"ShouldRejectUserinfo", "https://user:pass@rp.example/cb", openid4vp.ErrInvalidParams},
		{"ShouldRejectUserinfoWithoutPassword", "https://user@rp.example/cb", openid4vp.ErrInvalidParams},
		{"ShouldRejectResponseCode", "https://rp.example/cb?response_code=abc", openid4vp.ErrInvalidParams},
		{"ShouldRejectEmptyResponseCode", "https://rp.example/cb?flow=1&response_code", openid4vp.ErrInvalidParams},
		{"ShouldAcceptQuery", "https://rp.example/cb?flow=1", nil},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					verifier := &openid4vp.Verifier{Config: newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash)), Store: store}
					params := newTestParams()
					params.RedirectURI = tc.redirectURI

					handle, err := verifier.NewTransaction(t.Context(), params)

					if tc.expected != nil {
						assert.ErrorIs(t, err, tc.expected)
						assert.Nil(t, handle)
					} else {
						require.NoError(t, err)

						record, errGet := store.GetVPTransaction(t.Context(), openid4vp.Signature(handle.TransactionID))

						require.NoError(t, errGet)
						assert.Equal(t, tc.redirectURI, record.RedirectURI)
					}
				})
			}
		})
	}
}

func TestNewTransaction_Unsigned(t *testing.T) {
	testCases := []struct {
		name         string
		responseMode string
		key          bool
	}{
		{"ShouldCreateEncrypted", openid4vp.ResponseModeDirectPostJWT, true},
		{"ShouldCreateUnencrypted", openid4vp.ResponseModeDirectPost, false},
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
					assert.Equal(t, openid4vp.StatusRequested, record.Status)
					assert.Equal(t, testNow, record.RequestedAt)
					assert.Equal(t, "redirect_uri:https://rp.example/response", record.ClientID)
					assert.Equal(t, tc.responseMode, record.ResponseMode)
					assert.Equal(t, tc.key, record.DecryptionKey != nil)
					assert.Empty(t, record.RequestHandle)
				})
			}
		})
	}
}

func TestNewTransaction_IdentityInvalid(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			pki := newTestPKI(t)
			identity := pki.Identity(openid4vp.PrefixX509Hash)
			identity.Chain = []*x509.Certificate{pki.Leaf, pki.Root}
			verifier := &openid4vp.Verifier{Config: newTestConfig(identity), Store: store}

			handle, err := verifier.NewTransaction(t.Context(), newTestParams())

			assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
			assert.Nil(t, handle)
		})
	}

	t.Run("ShouldRejectProviderError", func(t *testing.T) {
		verifier := &openid4vp.Verifier{Config: newTestConfig(nil), Store: testStores()["MemoryStore"]}

		handle, err := verifier.NewTransaction(t.Context(), newTestParams())

		assert.ErrorIs(t, err, openid4vp.ErrClientIdentity)
		assert.Nil(t, handle)
	})

	t.Run("ShouldRejectMissingStore", func(t *testing.T) {
		verifier := &openid4vp.Verifier{Config: newTestConfig(newTestPKI(t).Identity(openid4vp.PrefixX509Hash))}

		handle, err := verifier.NewTransaction(t.Context(), newTestParams())

		assert.ErrorIs(t, err, openid4vp.ErrInvalidConfig)
		assert.Nil(t, handle)
	})
}

func TestErrTransactionNotFound(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", openid4vp.ErrTransactionNotFound)

	assert.ErrorIs(t, err, oauth2.ErrNotFound)
	assert.ErrorIs(t, err, openid4vp.ErrTransactionNotFound)
}

func TestNewTransaction_StoreErrors(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			_, err := store.GetVPTransaction(t.Context(), openid4vp.Signature("unknown"))

			assert.ErrorIs(t, err, openid4vp.ErrTransactionNotFound)
			assert.ErrorIs(t, err, oauth2.ErrNotFound)
		})
	}
}

func newTestParams() *openid4vp.TransactionParams {
	return &openid4vp.TransactionParams{
		Query: &dcql.Query{
			Credentials: []dcql.CredentialQuery{
				{ID: "pid", Format: dcql.FormatSDJWTVC, Meta: map[string]any{"vct_values": []any{"urn:eudi:pid:1"}}},
			},
		},
		RedirectURI: "https://rp.example/cb",
		Context:     json.RawMessage(`{"session":"abc"}`),
	}
}
