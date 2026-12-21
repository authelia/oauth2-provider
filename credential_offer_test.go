// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestNewCredentialOfferValidation(t *testing.T) {
	testCases := []struct {
		name     string
		params   *CredentialOfferParams
		store    bool
		expected string
	}{
		{"ShouldRefuseNilParams", nil, true, "invalid_request"},
		{"ShouldRefuseNoConfiguration", &CredentialOfferParams{AuthorizationCode: true}, true, "invalid_request"},
		{"ShouldRefuseADuplicateConfiguration", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential", "IdentityCredential"}, AuthorizationCode: true}, true, "invalid_request"},
		{"ShouldRefuseAnUnknownConfiguration", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential", "unknown"}, AuthorizationCode: true}, true, "invalid_request"},
		{"ShouldRefuseAnOfferWithoutAGrant", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}}, true, "invalid_request"},
		{"ShouldRefuseALongTxCodeDescription", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true, TxCodeDescription: strings.Repeat("a", 301)}, true, "invalid_request"},
		{"ShouldRefuseThePreAuthorizedCodeGrant", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, PreAuthorizedCode: true}, true, "invalid_request"},
		{"ShouldFailWithoutTheStorage", &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true}, false, "server_error"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

			if !tc.store {
				provider.Store = nil
			}

			result, err := provider.NewCredentialOffer(t.Context(), tc.params)

			assert.Nil(t, result)
			assert.Equal(t, tc.expected, ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

func TestNewCredentialOfferWithoutTheCredentialIssuer(t *testing.T) {
	provider := &Fosite{Config: &Config{Issuer: testCredentialIssuer}, Store: storage.NewMemoryStore()}

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true})

	assert.Nil(t, result)
	assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
}

func TestNewCredentialOfferAcceptsALongestTxCodeDescription(t *testing.T) {
	provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

	_, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true, TxCodeDescription: strings.Repeat("é", 300)})

	assert.NoError(t, err)
}

func TestNewCredentialOfferURIs(t *testing.T) {
	provider, store, now := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{
		ConfigurationIDs:  []string{"IdentityCredential"},
		AuthorizationCode: true,
		Scopes:            []string{consts.ScopeOffline},
		ClientID:          testCredentialClientID,
		Subject:           "peter",
	})
	require.NoError(t, err)

	byValue := testCredentialOfferURIParameter(t, result.ByValueURI, "credential_offer")
	byReference := testCredentialOfferURIParameter(t, result.ByReferenceURI, "credential_offer_uri")

	decoded := &CredentialOffer{}
	require.NoError(t, json.Unmarshal([]byte(byValue), decoded))

	id := strings.TrimPrefix(byReference, testCredentialOfferEndpoint+"/")

	state, err := store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, err)

	served, err := provider.NewCredentialOfferResponse(t.Context(), httptest.NewRequest(http.MethodGet, byReference, nil), id)
	require.NoError(t, err)

	signature, err := testCredentialOfferStrategy(provider).CredentialOfferHandleSignature(t.Context(), result.Offer.Grants.AuthorizationCode.IssuerState)
	require.NoError(t, err)

	assert.Equal(t, testCredentialIssuer, result.Offer.CredentialIssuer)
	assert.Equal(t, []string{"IdentityCredential"}, result.Offer.CredentialConfigurationIDs)
	assert.NotEmpty(t, result.Offer.Grants.AuthorizationCode.IssuerState)
	assert.Nil(t, result.Offer.Grants.PreAuthorizedCode)
	assert.Empty(t, result.TxCode)
	assert.Equal(t, result.Offer, decoded)
	assert.Equal(t, result.Offer, served)
	assert.Len(t, id, 43)
	assert.Equal(t, signature, state.IssuerStateSignature)
	assert.NotContains(t, string(state.OfferJSON), "tx_code")
	assert.Equal(t, []string{"IdentityCredential"}, state.ConfigurationIDs)
	assert.Equal(t, []string{consts.ScopeOffline}, state.Scopes)
	assert.Equal(t, testCredentialClientID, state.ClientID)
	assert.Equal(t, "peter", state.Subject)
	assert.Equal(t, now.Add(5*time.Minute), state.ExpiresAt)
}

func TestNewCredentialOfferPercentEncodesSpaces(t *testing.T) {
	provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

	provider.Config.(*Config).CredentialIssuer.Configurations[0].ID = "Identity Credential"

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"Identity Credential"}, AuthorizationCode: true})
	require.NoError(t, err)

	raw := strings.TrimPrefix(result.ByValueURI, "openid-credential-offer://?credential_offer=")

	unescaped, err := url.PathUnescape(raw)
	require.NoError(t, err)

	decoded := &CredentialOffer{}
	require.NoError(t, json.Unmarshal([]byte(unescaped), decoded))

	assert.NotContains(t, result.ByValueURI, "+")
	assert.Contains(t, result.ByValueURI, "Identity%20Credential")
	assert.Equal(t, result.Offer, decoded)
	assert.Equal(t, []string{"Identity Credential"}, decoded.CredentialConfigurationIDs)
}

func TestNewCredentialOfferDefaultLifespan(t *testing.T) {
	provider, store, now := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

	provider.Config = &testCredentialOfferRawConfig{Config: provider.Config.(*Config)}

	_, id := testCredentialOffer(t, provider)

	state, err := store.GetCredentialOfferSession(t.Context(), id)
	require.NoError(t, err)

	assert.Equal(t, now.Add(5*time.Minute), state.ExpiresAt)
}

func TestNewCredentialOfferStrategyFailure(t *testing.T) {
	provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

	provider.Config.(*Config).CredentialIssuer.Strategy = &testCredentialOfferFailingStrategy{CredentialIssuerStrategy: testCredentialOfferStrategy(provider)}

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true})

	assert.Nil(t, result)
	assert.Equal(t, "server_error", ErrorToRFC6749Error(err).ErrorField)
	assert.ErrorIs(t, err, errCredentialOfferTestStrategy)
}

func TestNewCredentialOfferWithoutTheOfferEndpoint(t *testing.T) {
	provider, store, _ := testCredentialOfferProvider(t, "")

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true})
	require.NoError(t, err)

	byValue := testCredentialOfferURIParameter(t, result.ByValueURI, "credential_offer")

	decoded := &CredentialOffer{}
	require.NoError(t, json.Unmarshal([]byte(byValue), decoded))

	signature, err := testCredentialOfferStrategy(provider).CredentialOfferHandleSignature(t.Context(), result.Offer.Grants.AuthorizationCode.IssuerState)
	require.NoError(t, err)

	state, err := store.GetCredentialOfferSessionByIssuerState(t.Context(), signature)
	require.NoError(t, err)

	assert.Empty(t, result.ByReferenceURI)
	assert.Equal(t, result.Offer, decoded)
	assert.Empty(t, state.OfferJSON)
}

func TestNewCredentialOfferResponse(t *testing.T) {
	t.Run("ShouldServeRepeatedGETs", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		result, id := testCredentialOffer(t, provider)

		first := testCredentialOfferServe(t, provider, http.MethodGet, id)
		second := testCredentialOfferServe(t, provider, http.MethodGet, id)

		decoded := &CredentialOffer{}
		require.NoError(t, json.Unmarshal(second.Body.Bytes(), decoded))

		assert.Equal(t, http.StatusOK, first.Code)
		assert.Equal(t, http.StatusOK, second.Code)
		assert.Equal(t, consts.CacheControlNoStore, second.Header().Get(consts.HeaderCacheControl))
		assert.Equal(t, consts.ContentTypeApplicationJSON, second.Header().Get(consts.HeaderContentType))
		assert.Equal(t, result.Offer, decoded)
	})

	t.Run("ShouldNotFindAnExpiredOffer", func(t *testing.T) {
		provider, store, now := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		_, id := testCredentialOffer(t, provider)

		store.Clock = func() time.Time { return now.Add(5*time.Minute + time.Second) }
		provider.Config.(*Config).Clock = &testCredentialOfferClock{now: now.Add(5*time.Minute + time.Second)}

		rw := testCredentialOfferServe(t, provider, http.MethodGet, id)

		assert.Equal(t, http.StatusNotFound, rw.Code)
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.Equal(t, "invalid_request", testCredentialOfferErrorField(t, rw))
	})

	t.Run("ShouldNotFindAnUnknownOffer", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		_, err := provider.NewCredentialOfferResponse(t.Context(), httptest.NewRequest(http.MethodGet, testCredentialOfferEndpoint+"/unknown", nil), "unknown")

		rw := testCredentialOfferServe(t, provider, http.MethodGet, "unknown")

		assert.ErrorIs(t, err, ErrNotFound)
		assert.Equal(t, http.StatusNotFound, rw.Code)
		assert.Equal(t, "invalid_request", testCredentialOfferErrorField(t, rw))
	})

	t.Run("ShouldNotFindAConsumedOffer", func(t *testing.T) {
		provider, store, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		_, id := testCredentialOffer(t, provider)

		require.NoError(t, store.ConsumeCredentialOfferIssuerState(t.Context(), id))

		rw := testCredentialOfferServe(t, provider, http.MethodGet, id)

		assert.Equal(t, http.StatusNotFound, rw.Code)
	})

	t.Run("ShouldRefusePOST", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		_, id := testCredentialOffer(t, provider)

		rw := testCredentialOfferServe(t, provider, http.MethodPost, id)

		assert.Equal(t, http.StatusMethodNotAllowed, rw.Code)
		assert.Equal(t, http.MethodGet, rw.Header().Get(consts.HeaderAllow))
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
	})

	t.Run("ShouldNotFindTheEndpointWhenItIsNotConfigured", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, "")

		rw := testCredentialOfferServe(t, provider, http.MethodGet, "offer")

		assert.Equal(t, http.StatusNotFound, rw.Code)
	})

	t.Run("ShouldFailWithoutTheStorage", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		provider.Store = nil

		rw := testCredentialOfferServe(t, provider, http.MethodGet, "offer")

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
	})

	t.Run("ShouldWriteAnErrorForANilOffer", func(t *testing.T) {
		provider, _, _ := testCredentialOfferProvider(t, testCredentialOfferEndpoint)

		rw := httptest.NewRecorder()

		provider.WriteCredentialOfferResponse(t.Context(), rw, nil)

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
	})
}

func TestValidateCredentialIssuerConfigOfferEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
		valid    bool
	}{
		{"ShouldAcceptNoEndpoint", "", true},
		{"ShouldAcceptAnHTTPSEndpoint", "https://issuer.example.com/offers", true},
		{"ShouldRefuseAnHTTPEndpoint", "http://issuer.example.com/offers", false},
		{"ShouldRefuseAQuery", "https://issuer.example.com/offers?a=b", false},
		{"ShouldRefuseAFragment", "https://issuer.example.com/offers#a", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := testCredentialIssuerConfig()
			config.CredentialEndpoint = testCredentialEndpoint
			config.NonceEndpoint = testCredentialNonceURL
			config.CredentialOfferEndpoint = tc.endpoint

			err := ValidateCredentialIssuerConfig(testCredentialIssuer, config)

			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrServerError)
			}
		})
	}
}

func TestGetCredentialIssuerConfigOfferLifespan(t *testing.T) {
	config := &Config{Issuer: testCredentialIssuer, CredentialIssuer: testCredentialIssuerConfig()}

	actual := config.GetCredentialIssuerConfig(t.Context())

	assert.Equal(t, 5*time.Minute, actual.OfferLifespan)
	assert.Empty(t, actual.CredentialOfferEndpoint)
}

type testCredentialOfferRawConfig struct {
	*Config
}

func (c *testCredentialOfferRawConfig) GetCredentialIssuerConfig(_ context.Context) *CredentialIssuerConfig {
	config := *c.CredentialIssuer
	config.CredentialEndpoint = testCredentialEndpoint
	config.NonceEndpoint = testCredentialNonceURL
	config.OfferLifespan = 0

	return &config
}

type testCredentialOfferFailingStrategy struct {
	CredentialIssuerStrategy
}

func (s *testCredentialOfferFailingStrategy) NewCredentialOfferHandle(_ context.Context) (string, string, error) {
	return "", "", errCredentialOfferTestStrategy
}

type testCredentialOfferClock struct {
	now time.Time
}

func (c *testCredentialOfferClock) Now() time.Time {
	return c.now
}

func (c *testCredentialOfferClock) NowUTC() time.Time {
	return c.now.UTC()
}

func testCredentialOfferProvider(t *testing.T, endpoint string) (*Fosite, *storage.MemoryStore, time.Time) {
	t.Helper()

	now := time.Unix(1_700_000_000, 0).UTC()

	issuer := testCredentialIssuerConfig()
	issuer.CredentialOfferEndpoint = endpoint

	config := &Config{
		Issuer:           testCredentialIssuer,
		GlobalSecret:     []byte("0123456789abcdef0123456789abcdef"),
		CredentialIssuer: issuer,
		Clock:            &testCredentialOfferClock{now: now},
	}

	issuer.Strategy = compose.NewOpenID4VCIStrategy(config)

	store := storage.NewMemoryStore()
	store.Clock = func() time.Time { return now }

	return &Fosite{Config: config, Store: store}, store, now
}

func testCredentialOfferStrategy(provider *Fosite) CredentialIssuerStrategy {
	return provider.Config.(*Config).CredentialIssuer.Strategy
}

func testCredentialOffer(t *testing.T, provider *Fosite) (*CredentialOfferResult, string) {
	t.Helper()

	result, err := provider.NewCredentialOffer(t.Context(), &CredentialOfferParams{ConfigurationIDs: []string{"IdentityCredential"}, AuthorizationCode: true})
	require.NoError(t, err)

	return result, strings.TrimPrefix(testCredentialOfferURIParameter(t, result.ByReferenceURI, "credential_offer_uri"), testCredentialOfferEndpoint+"/")
}

func testCredentialOfferServe(t *testing.T, provider *Fosite, method, id string) *httptest.ResponseRecorder {
	t.Helper()

	rw := httptest.NewRecorder()

	offer, err := provider.NewCredentialOfferResponse(t.Context(), httptest.NewRequest(method, testCredentialOfferEndpoint+"/"+id, nil), id)
	if err != nil {
		provider.WriteCredentialOfferError(t.Context(), rw, err)

		return rw
	}

	provider.WriteCredentialOfferResponse(t.Context(), rw, offer)

	return rw
}

func testCredentialOfferURIParameter(t *testing.T, uri, name string) string {
	t.Helper()

	u, err := url.Parse(uri)
	require.NoError(t, err)

	require.Equal(t, "openid-credential-offer", u.Scheme)
	require.Len(t, u.Query(), 1)

	return u.Query().Get(name)
}

func testCredentialOfferErrorField(t *testing.T, rw *httptest.ResponseRecorder) string {
	t.Helper()

	body := map[string]any{}

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

	field, _ := body["error"].(string)

	return field
}
