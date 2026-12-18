// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/rfc9449"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestNewCredentialNonceResponse(t *testing.T) {
	t.Run("ShouldRejectGET", func(t *testing.T) {
		provider := testCredentialNonceProvider(testCredentialIssuerConfig())

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodGet, testCredentialIssuer+"/nonce", nil))

		rw := httptest.NewRecorder()

		provider.WriteCredentialNonceError(t.Context(), rw, httptest.NewRequest(http.MethodGet, testCredentialIssuer+"/nonce", nil), err)

		assert.Nil(t, response)
		assert.Equal(t, "invalid_request", ErrorToRFC6749Error(err).ErrorField)
		assert.Equal(t, http.StatusMethodNotAllowed, rw.Code)
		assert.Equal(t, http.MethodPost, rw.Header().Get(consts.HeaderAllow))
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
	})

	t.Run("ShouldIssueANonceForPOST", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		provider := testCredentialNonceProvider(config)

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil))

		require.NoError(t, err)
		require.NotNil(t, response)
		assert.NotEmpty(t, response.CNonce)
		assert.NoError(t, config.Strategy.ValidateCredentialNonce(t.Context(), response.CNonce))
	})

	t.Run("ShouldNotFindTheEndpointWithoutTheCredentialIssuer", func(t *testing.T) {
		provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer, GlobalSecret: []byte("0123456789abcdef0123456789abcdef")}}

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil))

		assert.Nil(t, response)
		assert.Equal(t, "invalid_request", ErrorToRFC6749Error(err).ErrorField)
		assert.Equal(t, http.StatusNotFound, ErrorToRFC6749Error(err).CodeField)
	})

	t.Run("ShouldNotFindTheEndpointWithoutBinding", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].CryptographicBindingMethodsSupported = nil
		config.Configurations[0].ProofSigningAlgValuesSupported = nil

		provider := testCredentialNonceProvider(config)

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil))

		assert.Nil(t, response)
		assert.Equal(t, "invalid_request", ErrorToRFC6749Error(err).ErrorField)
		assert.Equal(t, http.StatusNotFound, ErrorToRFC6749Error(err).CodeField)
	})

	t.Run("ShouldFailWithoutAStrategy", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		provider := testCredentialNonceProvider(config)
		config.Strategy = nil

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil))

		assert.Nil(t, response)
		assert.ErrorIs(t, err, ErrServerError)
	})

	t.Run("ShouldFailWithAnInvalidConfiguration", func(t *testing.T) {
		config := testCredentialIssuerConfig()
		config.Configurations[0].VCT = ""

		provider := testCredentialNonceProvider(config)

		response, err := provider.NewCredentialNonceResponse(t.Context(), httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil))

		assert.Nil(t, response)
		assert.ErrorIs(t, err, ErrServerError)
	})
}

func TestWriteCredentialNonceResponse(t *testing.T) {
	t.Run("ShouldWriteTheNonceWithoutADPoPNonce", func(t *testing.T) {
		provider := testCredentialNonceProvider(testCredentialIssuerConfig())
		provider.Config.(*Config).DPoPEnabled = true
		provider.Config.(*Config).DPoPStrategy = rfc9449.NewDefaultStrategy(provider.Config.(*Config), storage.NewMemoryStore())

		rw := httptest.NewRecorder()

		provider.WriteCredentialNonceResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil), &CredentialNonceResponse{CNonce: "abc"})

		var actual map[string]any

		require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &actual))

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.Empty(t, rw.Header().Get(consts.HeaderDPoPNonce))
		assert.Equal(t, map[string]any{"c_nonce": "abc"}, actual)
	})

	t.Run("ShouldWriteADPoPNonceWhenRequired", func(t *testing.T) {
		provider := testCredentialNonceProvider(testCredentialIssuerConfig())
		provider.Config.(*Config).DPoPEnabled = true
		provider.Config.(*Config).DPoPNonceRequired = true
		provider.Config.(*Config).DPoPNonceStateless = true
		provider.Config.(*Config).DPoPStrategy = rfc9449.NewDefaultStrategy(provider.Config.(*Config), storage.NewMemoryStore())

		rw := httptest.NewRecorder()

		provider.WriteCredentialNonceResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil), &CredentialNonceResponse{CNonce: "abc"})

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.NotEmpty(t, rw.Header().Get(consts.HeaderDPoPNonce))
	})

	t.Run("ShouldWriteServerErrorForNilResponse", func(t *testing.T) {
		provider := testCredentialNonceProvider(testCredentialIssuerConfig())

		rw := httptest.NewRecorder()

		provider.WriteCredentialNonceResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil), nil)

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
	})
}

func TestWriteCredentialNonceError(t *testing.T) {
	provider := testCredentialNonceProvider(testCredentialIssuerConfig())

	rw := httptest.NewRecorder()

	provider.WriteCredentialNonceError(t.Context(), rw, httptest.NewRequest(http.MethodPost, testCredentialIssuer+"/nonce", nil), ErrInvalidRequest.WithCode(http.StatusNotFound))

	var actual map[string]any

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &actual))

	assert.Equal(t, http.StatusNotFound, rw.Code)
	assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
	assert.Equal(t, "invalid_request", actual["error"])
}

func testCredentialNonceProvider(issuer *CredentialIssuerConfig) *Fosite {
	config := &Config{Issuer: testCredentialIssuer, GlobalSecret: []byte("0123456789abcdef0123456789abcdef"), CredentialIssuer: issuer}

	issuer.Strategy = compose.NewOpenID4VCIStrategy(config)

	return &Fosite{Config: config}
}
