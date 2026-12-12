// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAuthenticateClientPrivateKeyJWTKeySetFetchFailures(t *testing.T) {
	key := gen.MustRSAKey()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "kid-foo", Use: "sig", Algorithm: "RS256", Key: &key.PublicKey}}}

	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		location string
		guard    bool
		timeout  time.Duration
		expected *RFC6749Error
	}{
		{name: "ShouldAuthenticate", handler: func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(jwks) }},
		{name: "ShouldReportServiceUnavailableAsTemporarilyUnavailable", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportTooManyRequestsAsTemporarilyUnavailable", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportARefusedConnectionAsTemporarilyUnavailable", location: "http://127.0.0.1:1/jwks.json", expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportATimeoutAsTemporarilyUnavailable", handler: func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, timeout: 50 * time.Millisecond, expected: ErrTemporarilyUnavailable},
		{name: "ShouldRejectWhenTheKeySetIsNotFound", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, expected: ErrInvalidClient},
		{name: "ShouldRejectWhenTheKeySetIsMalformed", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html></html>")) }, expected: ErrInvalidClient},
		{name: "ShouldRejectWhenTheKeySetLacksTheKey", handler: func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(&jose.JSONWebKeySet{}) }, expected: ErrInvalidClient},
		{name: "ShouldRejectWhenTheGuardRefusesTheLocation", handler: func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(jwks) }, guard: true, expected: ErrInvalidClient},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			location := tc.location

			if tc.handler != nil {
				server := httptest.NewServer(tc.handler)

				t.Cleanup(server.Close)

				location = server.URL + serverFailureKeySetPath
			}

			config := &Config{
				JWKSFetcherStrategy:           NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient())),
				Issuer:                        "token-url",
				DisableSpecialUseAddressGuard: !tc.guard,
			}

			config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(jwks)}

			client := &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeysURI: location, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}

			store := storage.NewMemoryStore()
			store.Clients[client.GetID()] = client

			provider := &Fosite{Store: store, Config: config}

			form := url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {mustGenerateClientAssertion(t, jwt.MapClaims{
					consts.ClaimSubject:        "bar",
					consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
					consts.ClaimIssuer:         "bar",
					consts.ClaimJWTID:          "12345",
					consts.ClaimAudience:       "token-url",
				}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", key)},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			}

			ctx := t.Context()

			if tc.timeout != 0 {
				var cancel context.CancelFunc

				ctx, cancel = context.WithTimeout(ctx, tc.timeout)

				t.Cleanup(cancel)
			}

			_, _, err := provider.AuthenticateClientWithAuthHandler(ctx, new(http.Request), form, config.GetTokenEndpointClientAuthStrategy(ctx))

			if tc.expected == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

			rw := httptest.NewRecorder()

			provider.WriteAccessError(t.Context(), rw, nil, err)

			assert.Equal(t, writtenStatus(tc.expected), rw.Code)
			assert.Contains(t, rw.Body.String(), `"error":"`+tc.expected.ErrorField+`"`)

			assertServerFailureKeySetNotDisclosed(t, location, err, rw, tc.expected)

			form.Set(consts.FormParameterToken, "token")

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/introspect", strings.NewReader(form.Encode()))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

			_, err = provider.NewIntrospectionRequest(ctx, r, &DefaultSession{})

			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

			rw = httptest.NewRecorder()

			provider.WriteIntrospectionError(t.Context(), rw, r, err)

			assert.Equal(t, writtenStatus(tc.expected), rw.Code)

			assertServerFailureKeySetNotDisclosed(t, location, err, rw, tc.expected)
		})
	}
}

func TestAuthenticateClientAssertionReplayStoreFailures(t *testing.T) {
	key := gen.MustRSAKey()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "kid-foo", Use: "sig", Algorithm: "RS256", Key: &key.PublicKey}}}

	testCases := []struct {
		name     string
		valid    error
		set      error
		expected *RFC6749Error
	}{
		{name: "ShouldAuthenticate"},
		{name: "ShouldRejectAKnownJTI", valid: ErrJTIKnown, expected: ErrInvalidClient},
		{name: "ShouldRejectAnotherRejectionOfTheCheck", valid: ErrInvalidRequest, expected: ErrInvalidClient},
		{name: "ShouldReportACheckFailureWrappingAKnownJTI", valid: ErrTemporarilyUnavailable.WithWrap(ErrJTIKnown), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportACheckRateLimit", valid: ErrTooManyRequests, expected: ErrTooManyRequests},
		{name: "ShouldReportACheckErrorWhichIsNotAnRFC6749Error", valid: errors.New("connection reset"), expected: ErrServerError},
		{name: "ShouldRejectAKnownJTIWhenRecording", set: ErrJTIKnown, expected: ErrInvalidClient},
		{name: "ShouldReportARecordingFailureWrappingAKnownJTI", set: ErrTemporarilyUnavailable.WithWrap(ErrJTIKnown), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportARecordingFailure", set: ErrTemporarilyUnavailable, expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportARecordingRateLimit", set: ErrTooManyRequests, expected: ErrTooManyRequests},
		{name: "ShouldReportARecordingErrorWhichIsNotAnRFC6749Error", set: errors.New("connection reset"), expected: ErrServerError},
		{name: "ShouldReportAnotherRejectionWhenRecordingAsAServerError", set: ErrInvalidRequest, expected: ErrServerError},
	}

	for name, newStore := range serverFailureStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &Config{Issuer: "token-url"}

					config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(jwks)}

					store, memory := newStore()

					memory.Clients["bar"] = &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwks, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}

					provider := &Fosite{Store: &serverFailureAssertionStore{Storage: store, valid: tc.valid, set: tc.set}, Config: config}

					form := url.Values{
						consts.FormParameterClientID: {"bar"},
						consts.FormParameterClientAssertion: {mustGenerateClientAssertion(t, jwt.MapClaims{
							consts.ClaimSubject:        "bar",
							consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
							consts.ClaimIssuer:         "bar",
							consts.ClaimJWTID:          "12345",
							consts.ClaimAudience:       "token-url",
						}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", key)},
						consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
					}

					_, _, err := provider.AuthenticateClientWithAuthHandler(t.Context(), new(http.Request), form, config.GetTokenEndpointClientAuthStrategy(t.Context()))

					if tc.expected == nil {
						require.NoError(t, ErrorToDebugRFC6749Error(err))

						return
					}

					assert.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))
				})
			}
		})
	}
}

func TestIntrospectionReportsADeferredClientStoreFailure(t *testing.T) {
	const (
		coreHMAC = "HMACCoreStrategy"
		coreJWT  = "JWTProfileCoreStrategy"
	)

	testCases := []struct {
		name     string
		core     string
		stored   bool
		have     error
		code     int
		contains string
		userinfo int
	}{
		{name: "ShouldAnswerActiveWhenTheClientIsNotRegistered", core: coreHMAC, have: ErrNotFound, code: http.StatusOK, contains: `"active":true`, userinfo: http.StatusUnauthorized},
		{name: "ShouldReportAnUnavailableClientStore", core: coreHMAC, have: ErrTemporarilyUnavailable, code: http.StatusServiceUnavailable, contains: "temporarily_unavailable", userinfo: http.StatusUnauthorized},
		{name: "ShouldReportAClientStoreFailureWrappingNotFound", core: coreHMAC, have: ErrTemporarilyUnavailable.WithWrap(ErrNotFound), code: http.StatusServiceUnavailable, contains: "temporarily_unavailable", userinfo: http.StatusUnauthorized},
		{name: "ShouldReportAClientStoreRateLimit", core: coreHMAC, have: ErrTooManyRequests, code: http.StatusTooManyRequests, contains: "too_many_requests", userinfo: http.StatusUnauthorized},
		{name: "ShouldReportAClientStoreErrorWhichIsNotAnRFC6749Error", core: coreHMAC, have: errors.New("connection reset"), code: http.StatusInternalServerError, contains: "server_error", userinfo: http.StatusUnauthorized},
		{name: "ShouldAnswerInactiveWhenTheClientLookupIsRejected", core: coreHMAC, have: ErrInvalidClient, code: http.StatusOK, contains: `"active":false`, userinfo: http.StatusUnauthorized},
		{name: "ShouldDiscardTheFailureWhenTheStoredTokenIsAccepted", core: coreJWT, stored: true, have: ErrTemporarilyUnavailable, code: http.StatusOK, contains: `"active":true`, userinfo: http.StatusServiceUnavailable},
		{name: "ShouldAnswerInactiveWhenTheCoreValidatorRejectsTheToken", core: coreJWT, have: ErrTemporarilyUnavailable, code: http.StatusOK, contains: `"active":false`, userinfo: http.StatusUnauthorized},
	}

	orders := []struct {
		name     string
		reversed bool
	}{
		{"StatelessFirst", false},
		{"CoreFirst", true},
	}

	for name, newStore := range serverFailureStores() {
		for _, order := range orders {
			for _, tc := range testCases {
				t.Run(name+"/"+order.name+"/"+tc.core+"/"+tc.name, func(t *testing.T) {
					config := &Config{
						Issuer:                        "https://as.example.com",
						GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
						AccessTokenLifespan:           time.Hour,
						EnforceJWTProfileAccessTokens: true,
						ScopeStrategy:                 ExactScopeStrategy,
					}

					store, memory := newStore()

					memory.Clients["rs"] = &DefaultClient{ID: "rs", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar")}
					memory.Clients["app"] = &DefaultClient{ID: "app", Scopes: []string{consts.ScopeOpenID}}

					hmacCore := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")
					jwtCore := &hoauth2.JWTProfileCoreStrategy{
						HMACCoreStrategy: hmacCore,
						Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())},
						Config:           config,
					}

					request := NewRequest()
					request.Client = memory.Clients["app"]
					request.Session = &hoauth2.JWTSession{
						JWTClaims: &jwt.JWTClaims{Issuer: config.Issuer, Subject: "peter", IssuedAt: time.Now().UTC(), NotBefore: time.Now().UTC()},
						JWTHeader: &jwt.Headers{Extra: map[string]any{}},
						ExpiresAt: map[TokenType]time.Time{AccessToken: time.Now().UTC().Add(time.Hour)},
						Subject:   "peter",
					}
					request.GrantScope(consts.ScopeOpenID)
					request.GrantAudience("rs")

					token, signature, err := jwtCore.GenerateAccessToken(t.Context(), request)
					require.NoError(t, err)
					require.Equal(t, 2, strings.Count(token, "."))

					if tc.stored {
						require.NoError(t, store.CreateAccessTokenSession(t.Context(), signature, request))
					}

					clients := &serverFailureClientStore{ClientManager: memory, id: "app", err: tc.have}

					var core hoauth2.CoreStrategy = hmacCore

					if tc.core == coreJWT {
						core = jwtCore
					}

					stateless := &hoauth2.StatelessJWTValidator{StatelessJWTStrategy: jwtCore, Config: config, Clients: clients}
					validator := &hoauth2.CoreValidator{CoreStrategy: core, CoreStorage: store, Config: config}

					config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{stateless, validator}

					if order.reversed {
						config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator, stateless}
					}

					provider := &Fosite{Store: clients, Config: config}

					rw := introspectorErrorTestIntrospectedToken(t, provider, token)

					assert.Equal(t, tc.code, rw.Code, rw.Body.String())
					assert.Contains(t, rw.Body.String(), tc.contains)

					rw = introspectorErrorTestUserInfo(t, provider, token)

					assert.Equal(t, tc.userinfo, rw.Code, rw.Body.String())
				})
			}
		}
	}
}

func TestWriteRevocationResponseOutermostDecides(t *testing.T) {
	testCases := []struct {
		name      string
		have      error
		code      int
		expected  string
		challenge bool
	}{
		{name: "ShouldAnswerInvalidRequest", have: ErrInvalidRequest.WithHint("hint"), code: http.StatusBadRequest, expected: "invalid_request"},
		{name: "ShouldAnswerInvalidClient", have: ErrInvalidClient, code: http.StatusBadRequest, expected: "invalid_client"},
		{name: "ShouldAnswerInvalidGrant", have: ErrInvalidGrant, code: http.StatusBadRequest, expected: "invalid_grant"},
		{name: "ShouldAnswerUnauthorizedClient", have: ErrUnauthorizedClient, code: http.StatusBadRequest, expected: "unauthorized_client"},
		{name: "ShouldAnswerUnsupportedGrantType", have: ErrUnsupportedGrantType, code: http.StatusBadRequest, expected: "unsupported_grant_type"},
		{name: "ShouldAnswerInvalidScope", have: ErrInvalidScope, code: http.StatusBadRequest, expected: "invalid_scope"},
		{name: "ShouldAnswerUnsupportedTokenType", have: ErrUnsupportedTokenType, code: http.StatusBadRequest, expected: "unsupported_token_type"},
		{name: "ShouldAnswerTemporarilyUnavailable", have: ErrTemporarilyUnavailable, code: http.StatusServiceUnavailable, expected: "temporarily_unavailable"},
		{name: "ShouldAnswerTooManyRequests", have: ErrTooManyRequests, code: http.StatusTooManyRequests, expected: "too_many_requests"},
		{name: "ShouldAnswerAJoinedError", have: errors.Join(errors.New("revoke"), ErrInvalidGrant), code: http.StatusBadRequest, expected: "invalid_grant"},
		{name: "ShouldAnswerAnUnlistedRejectionAsInvalidRequest", have: ErrInvalidToken, code: http.StatusBadRequest, expected: "invalid_request"},
		{name: "ShouldAnswerNotFoundAsInvalidRequest", have: ErrNotFound, code: http.StatusBadRequest, expected: "invalid_request"},
		{name: "ShouldAnswerAnUnlistedFailureAsServerError", have: ErrMisconfiguration, code: http.StatusInternalServerError, expected: "server_error"},
		{name: "ShouldAnswerAServerErrorWrappingInvalidRequest", have: ErrServerError.WithWrap(ErrInvalidRequest), code: http.StatusInternalServerError, expected: "server_error"},
		{name: "ShouldAnswerAServerErrorWrappingInvalidClient", have: ErrServerError.WithWrap(ErrInvalidClient), code: http.StatusInternalServerError, expected: "server_error"},
		{name: "ShouldAnswerAServerErrorWrappingTemporarilyUnavailable", have: ErrServerError.WithWrap(ErrTemporarilyUnavailable), code: http.StatusInternalServerError, expected: "server_error"},
		{name: "ShouldAnswerTemporarilyUnavailableWrappingInvalidRequest", have: ErrTemporarilyUnavailable.WithWrap(ErrInvalidRequest), code: http.StatusServiceUnavailable, expected: "temporarily_unavailable"},
		{name: "ShouldAnswerInvalidRequestWrappingAServerError", have: ErrInvalidRequest.WithWrap(ErrServerError), code: http.StatusBadRequest, expected: "invalid_request"},
		{name: "ShouldAnswerAnErrorWithoutAnErrorNameAsServerError", have: &RFC6749Error{CodeField: http.StatusBadRequest}, code: http.StatusInternalServerError, expected: "server_error"},
		{name: "ShouldAnswerAnErrorWhichIsNotAnRFC6749ErrorAsServerError", have: errors.New("connection reset"), code: http.StatusInternalServerError, expected: "server_error"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: &Config{}}

			rw := httptest.NewRecorder()

			provider.WriteRevocationResponse(t.Context(), rw, tc.have)

			assert.Equal(t, tc.code, rw.Code)

			var body map[string]any

			require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

			assert.Equal(t, tc.expected, body["error"])
			assert.NotContains(t, body, "error_hint")
			assert.NotContains(t, body, "error_debug")
		})
	}

	t.Run("ShouldSendTheChallengeOfAnInvalidClient", func(t *testing.T) {
		store := storage.NewMemoryStore()

		provider := &Fosite{Store: store, Config: &Config{}}

		r := httptest.NewRequest(http.MethodPost, "https://as.example.com/revoke", strings.NewReader(url.Values{consts.FormParameterToken: {"token"}}.Encode()))
		r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
		r.SetBasicAuth("unknown", "secret")

		err := provider.NewRevocationRequest(t.Context(), r)
		require.ErrorIs(t, err, ErrInvalidClient)

		rw := httptest.NewRecorder()

		provider.WriteRevocationResponse(t.Context(), rw, ErrTemporarilyUnavailable.WithWrap(err))

		assert.Equal(t, http.StatusServiceUnavailable, rw.Code)
		assert.Empty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))

		rw = httptest.NewRecorder()

		provider.WriteRevocationResponse(t.Context(), rw, err)

		assert.Equal(t, http.StatusUnauthorized, rw.Code)
		assert.NotEmpty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
	})
}

func TestNewRevocationRequestOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *RFC6749Error
	}{
		{"ShouldRevoke", nil, nil},
		{"ShouldAnswerInvalidRequestWhenNoHandlerResolvesTheToken", ErrUnknownRequest, ErrInvalidRequest},
		{"ShouldReturnAFailureWrappingADeferral", ErrTemporarilyUnavailable.WithWrap(ErrUnknownRequest), ErrTemporarilyUnavailable},
		{"ShouldReturnAFailure", ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()

			store.Clients["foo"] = &DefaultClient{ID: "foo", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar")}

			provider := &Fosite{Store: store, Config: &Config{RevocationHandlers: RevocationHandlers{&serverFailureRevocationHandler{err: tc.have}}}}

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/revoke", strings.NewReader(url.Values{consts.FormParameterToken: {"token"}}.Encode()))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
			r.SetBasicAuth("foo", "foobarfoobarfoobarfoobar")

			err := provider.NewRevocationRequest(t.Context(), r)

			if tc.expected == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestNewRPInitiatedLogoutRequestReportsServerFailures(t *testing.T) {
	t.Run("ShouldClassifyTheClientLookup", func(t *testing.T) {
		testCases := []struct {
			name     string
			have     error
			expected *RFC6749Error
		}{
			{"ShouldRejectAnUnknownClient", ErrNotFound, ErrInvalidClient},
			{"ShouldReportTemporarilyUnavailable", ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
			{"ShouldReportAFailureWrappingNotFound", ErrServerError.WithWrap(ErrNotFound), ErrServerError},
			{"ShouldReportARateLimit", ErrTooManyRequests, ErrTooManyRequests},
			{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), ErrServerError},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				provider := newLogoutProvider(t)

				provider.Store = &serverFailureClientStore{ClientManager: provider.Store, id: "test-client", err: tc.have}

				_, err := provider.NewRPInitiatedLogoutRequest(t.Context(), newLogoutGet(url.Values{consts.FormParameterClientID: {"test-client"}}))

				assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	})

	t.Run("ShouldClassifyTheIssuerKeySource", func(t *testing.T) {
		testCases := []struct {
			name     string
			have     error
			expected *RFC6749Error
		}{
			{"ShouldRejectWhenTheKeyIsNotFound", &jwt.JWKLookupError{Description: "no such key"}, ErrInvalidRequest},
			{"ShouldReportTemporarilyUnavailable", ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
			{"ShouldReportARateLimit", ErrTooManyRequests, ErrTooManyRequests},
			{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("key store unreachable"), ErrServerError},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				provider, strategy, config := newLogoutProviderWithJWT(t, &DefaultClient{ID: "test-client"})

				hint := mintIDToken(t, strategy, baseHintClaims("test-client"))

				config.IDTokenValidationStrategy = &openid.DefaultIDTokenValidationStrategy{Strategy: &jwt.DefaultStrategy{
					Config: config,
					Issuer: &serverFailureIssuer{Issuer: strategy.(*jwt.DefaultStrategy).Issuer, err: tc.have},
				}}

				_, err := provider.NewRPInitiatedLogoutRequest(t.Context(), newLogoutGet(url.Values{consts.FormParameterIDTokenHint: {hint}}))

				assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	})
}

func TestRequestObjectKeySetFetchFailure(t *testing.T) {
	key := gen.MustRSAKey()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "k", Use: "sig", Algorithm: "RS256", Key: &key.PublicKey}}}

	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		expected *RFC6749Error
	}{
		{"ShouldAccept", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(jwks) }, nil},
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, ErrTemporarilyUnavailable},
		{"ShouldRejectWhenTheKeySetIsNotFound", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, ErrInvalidRequestObject},
		{"ShouldRejectWhenTheKeySetLacksTheKey", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(&jose.JSONWebKeySet{}) }, ErrInvalidRequestObject},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)

			t.Cleanup(server.Close)

			client := &DefaultJARClient{
				DefaultClient: &DefaultClient{
					ID:            "foo",
					RedirectURIs:  []string{"https://client.example.com/cb"},
					ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
					Scopes:        []string{consts.ScopeOpenID},
				},
				JSONWebKeysURI:          server.URL + serverFailureKeySetPath,
				RequestObjectSigningAlg: "RS256",
			}

			store := storage.NewMemoryStore()
			store.Clients[client.GetID()] = client

			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("oauth-authz-req+jwt"))
			require.NoError(t, err)

			payload, err := json.Marshal(map[string]any{consts.FormParameterClientID: "foo", consts.FormParameterResponseType: consts.ResponseTypeAuthorizationCodeFlow})
			require.NoError(t, err)

			signed, err := signer.Sign(payload)
			require.NoError(t, err)

			assertion, err := signed.CompactSerialize()
			require.NoError(t, err)

			form := url.Values{
				consts.FormParameterClientID:     {"foo"},
				consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
				consts.FormParameterScope:        {consts.ScopeOpenID},
				consts.FormParameterRedirectURI:  {"https://client.example.com/cb"},
				consts.FormParameterState:        {"0123456789abcdef"},
				consts.FormParameterRequest:      {assertion},
			}

			r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+form.Encode(), nil)

			provider := &Fosite{Store: store, Config: &Config{
				ScopeStrategy:                 ExactScopeStrategy,
				Issuer:                        "https://auth.example.com",
				JWKSFetcherStrategy:           NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient())),
				DisableSpecialUseAddressGuard: true,
			}}

			requester, err := provider.NewAuthorizeRequest(t.Context(), r)

			if tc.expected == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

			rw := httptest.NewRecorder()

			provider.WriteAuthorizeError(t.Context(), rw, requester, err)

			assert.Equal(t, tc.expected.CodeField, rw.Code)
			assert.Empty(t, rw.Header().Get(consts.HeaderLocation))
			assert.Contains(t, rw.Body.String(), tc.expected.ErrorField)

			assertServerFailureKeySetNotDisclosed(t, client.JSONWebKeysURI, err, rw, tc.expected)
		})
	}
}

func TestBackChannelSignedRequestReplayStoreFailure(t *testing.T) {
	testCases := []struct {
		name     string
		valid    error
		set      error
		expected *RFC6749Error
	}{
		{name: "ShouldAccept"},
		{name: "ShouldRejectAKnownJTI", valid: ErrJTIKnown, expected: ErrInvalidRequest},
		{name: "ShouldRejectAnotherRejectionOfTheCheck", valid: ErrInvalidGrant, expected: ErrInvalidRequest},
		{name: "ShouldReportACheckFailureWrappingAKnownJTI", valid: ErrTemporarilyUnavailable.WithWrap(ErrJTIKnown), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportACheckRateLimit", valid: ErrTooManyRequests, expected: ErrTooManyRequests},
		{name: "ShouldReportACheckErrorWhichIsNotAnRFC6749Error", valid: errors.New("connection reset"), expected: ErrServerError},
		{name: "ShouldRejectAKnownJTIWhenRecording", set: ErrJTIKnown, expected: ErrInvalidRequest},
		{name: "ShouldReportARecordingFailureWrappingAKnownJTI", set: ErrTemporarilyUnavailable.WithWrap(ErrJTIKnown), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportARecordingFailure", set: ErrTemporarilyUnavailable, expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportARecordingRateLimit", set: ErrTooManyRequests, expected: ErrTooManyRequests},
		{name: "ShouldReportARecordingErrorWhichIsNotAnRFC6749Error", set: errors.New("connection reset"), expected: ErrServerError},
	}

	key := gen.MustES256Key()

	for name, newStore := range serverFailureStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					provider := newCIBASignedTestProvider(func() (Storage, *storage.MemoryStore) {
						store, memory := newStore()

						return &serverFailureAssertionStore{Storage: store, valid: tc.valid, set: tc.set}, memory
					}, key)

					now := time.Now()

					request := mustGenerateClientAssertion(t, jwt.MapClaims{
						jwt.ClaimIssuer:                    cibaSignedTestClientES256,
						jwt.ClaimAudience:                  cibaTestIssuer,
						jwt.ClaimExpirationTime:            now.Add(5 * time.Minute).Unix(),
						jwt.ClaimIssuedAt:                  now.Unix(),
						jwt.ClaimNotBefore:                 now.Unix(),
						jwt.ClaimJWTID:                     "jti-" + tc.name,
						consts.FormParameterScope:          "openid profile",
						consts.FormParameterLoginHint:      "alice",
						consts.FormParameterBindingMessage: "W4SCT",
					}, jose.ES256, "", cibaTestKID, key)

					r := httptest.NewRequest(http.MethodPost, cibaTestURL, strings.NewReader(url.Values{consts.FormParameterRequest: {request}}.Encode()))
					r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
					r.SetBasicAuth(cibaSignedTestClientES256, cibaTestSecret)

					_, err := provider.NewBackChannelAuthenticationRequest(t.Context(), r, &DefaultSession{})

					if tc.expected == nil {
						require.NoError(t, ErrorToDebugRFC6749Error(err))

						return
					}

					assert.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))
				})
			}
		})
	}
}

func TestBackChannelSignedRequestKeySetFetchFailure(t *testing.T) {
	key := gen.MustES256Key()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: cibaTestKID, Use: "sig", Algorithm: string(jose.ES256), Key: &key.PublicKey}}}

	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		expected *RFC6749Error
	}{
		{"ShouldAccept", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(jwks) }, nil},
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, ErrTemporarilyUnavailable},
		{"ShouldRejectWhenTheKeySetIsNotFound", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, ErrInvalidRequest},
		{"ShouldRejectWhenTheKeySetLacksTheKey", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(&jose.JSONWebKeySet{}) }, ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)

			t.Cleanup(server.Close)

			location := server.URL + serverFailureKeySetPath

			var memory *storage.MemoryStore

			provider := newCIBASignedTestProvider(func() (Storage, *storage.MemoryStore) {
				memory = storage.NewMemoryStore()

				return memory, memory
			}, key)

			config := provider.Config.(*Config)

			config.JWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient()))
			config.DisableSpecialUseAddressGuard = true

			client := memory.Clients[cibaSignedTestClientES256].(*DefaultRegisteredClient)

			client.JSONWebKeys = nil
			client.JSONWebKeysURI = location

			now := time.Now()

			request := mustGenerateClientAssertion(t, jwt.MapClaims{
				jwt.ClaimIssuer:                    cibaSignedTestClientES256,
				jwt.ClaimAudience:                  cibaTestIssuer,
				jwt.ClaimExpirationTime:            now.Add(5 * time.Minute).Unix(),
				jwt.ClaimIssuedAt:                  now.Unix(),
				jwt.ClaimNotBefore:                 now.Unix(),
				jwt.ClaimJWTID:                     "jti-" + tc.name,
				consts.FormParameterScope:          "openid profile",
				consts.FormParameterLoginHint:      "alice",
				consts.FormParameterBindingMessage: "W4SCT",
			}, jose.ES256, "", cibaTestKID, key)

			r := httptest.NewRequest(http.MethodPost, cibaTestURL, strings.NewReader(url.Values{consts.FormParameterRequest: {request}}.Encode()))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
			r.SetBasicAuth(cibaSignedTestClientES256, cibaTestSecret)

			requester, err := provider.NewBackChannelAuthenticationRequest(t.Context(), r, &DefaultSession{})

			if tc.expected == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

			rw := httptest.NewRecorder()

			provider.WriteBackChannelAuthenticationError(t.Context(), rw, requester, err)

			assert.Equal(t, tc.expected.CodeField, rw.Code)

			assertServerFailureKeySetNotDisclosed(t, location, err, rw, tc.expected)
		})
	}
}

func TestNewRPInitiatedLogoutRequestClassifiesTheUnverifiedHint(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *RFC6749Error
	}{
		{"ShouldRejectAMalformedHint", &jwt.ValidationError{Errors: jwt.ValidationErrorMalformed, Inner: errors.New("malformed")}, ErrInvalidRequest},
		{"ShouldRejectWhenTheKeyIsNotFound", &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: &jwt.JWKLookupError{Description: "no such key"}}, ErrInvalidRequest},
		{"ShouldReportTemporarilyUnavailable", &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: &jwt.IssuerKeyError{Err: ErrTemporarilyUnavailable}}, ErrTemporarilyUnavailable},
		{"ShouldReportARateLimit", &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: &jwt.IssuerKeyError{Err: ErrTooManyRequests}}, ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: &jwt.IssuerKeyError{Err: errors.New("key store unreachable")}}, ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, _, config := newLogoutProviderWithJWT(t, &DefaultClient{ID: "test-client"})

			config.IDTokenValidationStrategy = &serverFailureIDTokenValidationStrategy{err: tc.have}

			_, err := provider.NewRPInitiatedLogoutRequest(t.Context(), newLogoutGet(url.Values{consts.FormParameterIDTokenHint: {"hint"}}))

			assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
		})
	}

	t.Run("ShouldRejectAnEncryptedHintWhichNeedsAClientSecret", func(t *testing.T) {
		provider, _, _ := newLogoutProviderWithJWT(t, &DefaultClient{ID: "test-client"})

		encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: []byte("0123456789abcdef0123456789abcdef")}, nil)
		require.NoError(t, err)

		encrypted, err := encrypter.Encrypt([]byte("hint"))
		require.NoError(t, err)

		hint, err := encrypted.CompactSerialize()
		require.NoError(t, err)

		_, err = provider.NewRPInitiatedLogoutRequest(t.Context(), newLogoutGet(url.Values{consts.FormParameterIDTokenHint: {hint}}))

		assert.True(t, IsOutermostError(err, ErrInvalidRequest), "%v", ErrorToDebugRFC6749Error(err))
	})
}

func TestIssuingATokenEncryptedToAClientDoesNotDiscloseTheKeySetLocation(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", http.StatusTooManyRequests, ErrTemporarilyUnavailable},
		{"ShouldReportNotFoundAsServerError", http.StatusNotFound, ErrServerError},
	}

	grants := []struct {
		name  string
		issue func(t *testing.T, f *serverFailureEncodeFixture) error
	}{
		{"AuthorizationCode", issueServerFailureAuthorizationCode},
		{"GenericCode", issueServerFailureGenericCode},
		{"ClientCredentials", issueServerFailureClientCredentials},
		{"IDToken", issueServerFailureIDToken},
	}

	for _, grant := range grants {
		for _, tc := range testCases {
			t.Run(grant.name+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

				t.Cleanup(server.Close)

				f := newServerFailureEncodeFixture(server.URL + serverFailureKeySetPath)

				err := grant.issue(t, f)

				require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

				rw := httptest.NewRecorder()

				(&Fosite{Store: f.store, Config: f.config}).WriteAccessError(t.Context(), rw, nil, err)

				assert.Equal(t, tc.expected.CodeField, rw.Code)
				assert.Contains(t, rw.Body.String(), `"error":"`+tc.expected.ErrorField+`"`)

				assertServerFailureKeySetNotDisclosed(t, f.client.JSONWebKeysURI, err, rw, tc.expected)
			})
		}
	}
}

func TestJWTSecuredAuthorizeResponseDoesNotDiscloseTheKeySetLocation(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportNotFoundAsServerError", http.StatusNotFound, ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

			t.Cleanup(server.Close)

			location := server.URL + serverFailureKeySetPath

			handler := testNewJARMResponseModeHandler()

			config := handler.Config.(*Config)

			config.JWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient()))
			config.DisableSpecialUseAddressGuard = true

			request := NewAuthorizeRequest()
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultRegisteredClient{
				DefaultClient:                     &DefaultClient{ID: "client", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar")},
				JSONWebKeysURI:                    location,
				AuthorizationSignedResponseAlg:    "RS256",
				AuthorizationEncryptedResponseAlg: string(jose.RSA_OAEP_256),
				AuthorizationEncryptedResponseEnc: string(jose.A256GCM),
			}

			form, err := handler.EncodeResponseForm(t.Context(), ResponseModeQueryJWT, request, url.Values{consts.FormParameterAuthorizationCode: {"code-value"}})

			assert.Empty(t, form)
			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))
			assert.Equal(t, serverFailureKeySetHint, ErrorToRFC6749Error(err).HintField)

			rw := httptest.NewRecorder()

			(&Fosite{Config: config}).WriteAccessError(t.Context(), rw, nil, err)

			assertServerFailureKeySetNotDisclosed(t, location, err, rw, tc.expected)
		})
	}
}

func TestSecurityEventTokenStrategyDoesNotDiscloseTheKeySetLocation(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportNotFoundAsServerError", http.StatusNotFound, ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

			t.Cleanup(server.Close)

			location := server.URL + serverFailureKeySetPath

			config := &Config{
				JWKSFetcherStrategy:           NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient())),
				DisableSpecialUseAddressGuard: true,
			}

			strategy := &DefaultSecurityEventTokenStrategy{Strategy: &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}}

			client := &DefaultRegisteredClient{
				DefaultClient:  &DefaultClient{ID: "rx", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar")},
				JSONWebKeysURI: location,

				SecurityEventTokenEncryptedResponseAlg: string(jose.RSA_OAEP_256),
				SecurityEventTokenEncryptedResponseEnc: string(jose.A256GCM),
			}

			subject, err := jwt.NewSubjectIdentifierOpaque("abc")
			require.NoError(t, err)

			claims, err := jwt.NewSecurityEventTokenClaims("https://tx.example.com", []string{"rx"}, subject, jwt.CAEPSessionRevoked{}, "")
			require.NoError(t, err)

			token, err := strategy.GenerateSecurityEventToken(t.Context(), client, claims)

			assert.Empty(t, token)
			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))
			assert.Equal(t, serverFailureKeySetHint, ErrorToRFC6749Error(err).HintField)

			rw := httptest.NewRecorder()

			(&Fosite{Config: config}).WriteAccessError(t.Context(), rw, nil, err)

			assertServerFailureKeySetNotDisclosed(t, location, err, rw, tc.expected)
		})
	}
}

func TestHandlerDeferralOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		returned *RFC6749Error
	}{
		{name: "ShouldSkipADeferral", have: ErrUnknownRequest},
		{name: "ShouldSkipADeferralWithADebugMessage", have: ErrUnknownRequest.WithDebug("not my grant")},
		{name: "ShouldSkipADeferralWrappingAnotherError", have: ErrUnknownRequest.WithWrap(ErrInvalidGrant)},
		{name: "ShouldSkipADeferralWrappingAFailure", have: ErrUnknownRequest.WithWrap(ErrTemporarilyUnavailable)},
		{name: "ShouldSkipAJoinedDeferral", have: errors.Join(errors.New("skip"), ErrUnknownRequest)},
		{name: "ShouldReturnAFailureWrappingADeferral", have: ErrTemporarilyUnavailable.WithWrap(ErrUnknownRequest), returned: ErrTemporarilyUnavailable},
		{name: "ShouldReturnARejectionWrappingADeferral", have: ErrInvalidGrant.WithWrap(ErrUnknownRequest), returned: ErrInvalidGrant},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()

			store.Clients["foo"] = &DefaultClient{ID: "foo", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar"), GrantTypes: Arguments{"foo"}}

			handler := &serverFailureTokenHandler{err: tc.have}

			provider := &Fosite{Store: store, Config: &Config{
				AudienceStrategy:                     DefaultAudienceStrategy,
				TokenEndpointHandlers:                TokenEndpointHandlers{handler},
				RFC8628UserAuthorizeEndpointHandlers: RFC8628UserAuthorizeEndpointHandlers{handler},
			}}

			t.Run("ShouldApplyToTheAccessRequest", func(t *testing.T) {
				r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", strings.NewReader(url.Values{consts.FormParameterGrantType: {"foo"}}.Encode()))
				r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
				r.SetBasicAuth("foo", "foobarfoobarfoobarfoobar")

				_, err := provider.NewAccessRequest(t.Context(), r, &DefaultSession{})

				if tc.returned == nil {
					assert.True(t, IsOutermostError(err, ErrUnsupportedGrantType), "%v", err)
				} else {
					assert.True(t, IsOutermostError(err, tc.returned), "%v", err)
				}
			})

			t.Run("ShouldApplyToTheAccessResponse", func(t *testing.T) {
				_, err := provider.NewAccessResponse(t.Context(), NewAccessRequest(&DefaultSession{}))

				if tc.returned == nil {
					assert.True(t, IsOutermostError(err, ErrServerError), "%v", err)
				} else {
					assert.True(t, IsOutermostError(err, tc.returned), "%v", err)
				}
			})

			t.Run("ShouldApplyToTheDeviceUserAuthorizeRequest", func(t *testing.T) {
				r := httptest.NewRequest(http.MethodPost, "https://as.example.com/device", strings.NewReader(url.Values{consts.FormParameterUserCode: {"ABCD"}}.Encode()))
				r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

				_, err := provider.NewRFC8628UserAuthorizeRequest(t.Context(), r, &DefaultSession{})

				if tc.returned == nil {
					assert.NoError(t, err)
				} else {
					assert.True(t, IsOutermostError(err, tc.returned), "%v", err)
				}
			})
		})
	}
}

func TestNewAccessRequestDoesNotCountAClientCertificateAsIdentification(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "client"}})

	testCases := []struct {
		name     string
		form     url.Values
		expected *RFC6749Error
	}{
		{"ShouldDiscardTheRejectionWithoutAClientIdentifier", url.Values{consts.FormParameterGrantType: {"foo"}}, nil},
		{"ShouldDiscardTheRejectionWithAnEmptyClientIdentifier", url.Values{consts.FormParameterGrantType: {"foo"}, consts.FormParameterClientID: {""}}, nil},
		{"ShouldReturnTheRejectionWithAClientIdentifier", url.Values{consts.FormParameterGrantType: {"foo"}, consts.FormParameterClientID: {"unknown"}}, ErrInvalidClient},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &serverFailureTokenHandler{skip: true}

			provider := &Fosite{Store: storage.NewMemoryStore(), Config: &Config{
				MTLSEnabled:           true,
				AudienceStrategy:      DefaultAudienceStrategy,
				TokenEndpointHandlers: TokenEndpointHandlers{handler},
			}}

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", strings.NewReader(tc.form.Encode()))
			r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

			_, err := provider.NewAccessRequest(t.Context(), r, &DefaultSession{})

			if tc.expected == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				return
			}

			require.True(t, IsOutermostError(err, tc.expected), "%v", err)

			rw := httptest.NewRecorder()

			provider.WriteAccessError(t.Context(), rw, nil, err)

			assert.Equal(t, http.StatusBadRequest, rw.Code)
			assert.Empty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
		})
	}
}

func TestIssuerDecryptionKeyFailureAtDecodeSites(t *testing.T) {
	recipient := gen.MustRSAKey()

	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &recipient.PublicKey, KeyID: "enc-1"}, (&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	encrypted, err := encrypter.Encrypt([]byte("header.payload.signature"))
	require.NoError(t, err)

	token, err := encrypted.CompactSerialize()
	require.NoError(t, err)

	testCases := []struct {
		name      string
		have      error
		failure   *RFC6749Error
		object    *RFC6749Error
		assertion *RFC6749Error
	}{
		{name: "ShouldRejectWhenTheKeyIsNotFound", have: &jwt.JWKLookupError{Description: "no such key"}, object: ErrInvalidRequestObject, assertion: ErrInvalidClient},
		{name: "ShouldRejectWhenTheKeySourceRejects", have: ErrInvalidRequest.WithHint("kms.internal:8200"), object: ErrInvalidRequestObject, assertion: ErrInvalidClient},
		{name: "ShouldReportTemporarilyUnavailable", have: ErrTemporarilyUnavailable.WithHint("kms.internal:8200"), failure: ErrTemporarilyUnavailable},
		{name: "ShouldReportARateLimit", have: ErrTooManyRequests.WithHint("kms.internal:8200"), failure: ErrTooManyRequests},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("kms.internal:8200 unreachable"), failure: ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{ScopeStrategy: ExactScopeStrategy, Issuer: "https://auth.example.com", RequestObjectEncryptionAlgValues: []string{string(jose.RSA_OAEP_256)}}

			config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: &serverFailureIssuer{Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey()), err: tc.have}}

			store := storage.NewMemoryStore()

			store.Clients["foo"] = &DefaultJARClient{
				DefaultClient: &DefaultClient{
					ID:            "foo",
					RedirectURIs:  []string{"https://client.example.com/cb"},
					ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
					Scopes:        []string{consts.ScopeOpenID},
				},
				JSONWebKeys:             &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "k", Use: "sig", Algorithm: "RS256", Key: &recipient.PublicKey}}},
				RequestObjectSigningAlg: "RS256",
				TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT,
			}

			provider := &Fosite{Store: store, Config: config}

			check := func(t *testing.T, err error, rejection *RFC6749Error, write func(rw *httptest.ResponseRecorder)) {
				t.Helper()

				expected := rejection

				if tc.failure != nil {
					expected = tc.failure
				}

				require.True(t, IsOutermostError(err, expected), "%v", ErrorToDebugRFC6749Error(err))

				rw := httptest.NewRecorder()

				write(rw)

				assert.Equal(t, writtenStatus(expected), rw.Code)
				assert.NotContains(t, rw.Body.String(), "kms.internal")

				if tc.failure != nil {
					assert.Equal(t, "The keys of the authorization server could not be retrieved.", ErrorToRFC6749Error(err).HintField)
				}
			}

			t.Run("ShouldApplyToARequestObject", func(t *testing.T) {
				form := url.Values{
					consts.FormParameterClientID:     {"foo"},
					consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
					consts.FormParameterScope:        {consts.ScopeOpenID},
					consts.FormParameterRedirectURI:  {"https://client.example.com/cb"},
					consts.FormParameterState:        {"0123456789abcdef"},
					consts.FormParameterRequest:      {token},
				}

				r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+form.Encode(), nil)

				requester, err := provider.NewAuthorizeRequest(t.Context(), r)

				check(t, err, tc.object, func(rw *httptest.ResponseRecorder) { provider.WriteAuthorizeError(t.Context(), rw, requester, err) })
			})

			t.Run("ShouldApplyToAClientAssertion", func(t *testing.T) {
				form := url.Values{
					consts.FormParameterClientID:            {"foo"},
					consts.FormParameterClientAssertion:     {token},
					consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
				}

				_, _, err := provider.AuthenticateClientWithAuthHandler(t.Context(), new(http.Request), form, config.GetTokenEndpointClientAuthStrategy(t.Context()))

				check(t, err, tc.assertion, func(rw *httptest.ResponseRecorder) { provider.WriteAccessError(t.Context(), rw, nil, err) })
			})
		})
	}
}

func TestJWTSecuredAuthorizeResponseKeySetFailureKeepsItsStatus(t *testing.T) {
	testCases := []struct {
		name   string
		status int
		code   int
		error  string
	}{
		{"ShouldAnswerTemporarilyUnavailable", http.StatusServiceUnavailable, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"ShouldAnswerServerErrorWhenTheKeySetIsNotFound", http.StatusNotFound, http.StatusInternalServerError, "server_error"},
	}

	for _, mode := range []ResponseModeType{ResponseModeQueryJWT, ResponseModeFragmentJWT, ResponseModeFormPostJWT} {
		for _, tc := range testCases {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

				t.Cleanup(server.Close)

				location := server.URL + serverFailureKeySetPath

				handler := testNewJARMResponseModeHandler()

				config := handler.Config.(*Config)

				config.JWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient()))
				config.DisableSpecialUseAddressGuard = true

				redirectURI, err := url.Parse("https://client.example.com/callback")
				require.NoError(t, err)

				request := NewAuthorizeRequest()
				request.RedirectURI = redirectURI
				request.ResponseMode = mode
				request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
				request.Client = &DefaultRegisteredClient{
					DefaultClient:                     &DefaultClient{ID: "client", ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar")},
					JSONWebKeysURI:                    location,
					AuthorizationSignedResponseAlg:    "RS256",
					AuthorizationEncryptedResponseAlg: string(jose.RSA_OAEP_256),
					AuthorizationEncryptedResponseEnc: string(jose.A256GCM),
				}

				response := NewAuthorizeResponse()
				response.AddParameter(consts.FormParameterAuthorizationCode, "code-value")

				rw := httptest.NewRecorder()

				handler.WriteAuthorizeResponse(t.Context(), rw, request, response)

				assert.Equal(t, tc.code, rw.Code)
				assert.Contains(t, rw.Body.String(), `"error":"`+tc.error+`"`)
				assert.Empty(t, rw.Header().Get(consts.HeaderLocation))
				assert.NotContains(t, rw.Body.String(), "127.0.0.1")
				assert.NotContains(t, rw.Body.String(), serverFailureKeySetPath)
			})
		}
	}
}

type serverFailureTokenHandler struct {
	err  error
	skip bool
}

func (h *serverFailureTokenHandler) PopulateTokenEndpointResponse(_ context.Context, _ AccessRequester, _ AccessResponder) error {
	return h.err
}

func (h *serverFailureTokenHandler) HandleTokenEndpointRequest(_ context.Context, _ AccessRequester) error {
	return h.err
}

func (h *serverFailureTokenHandler) CanSkipClientAuth(_ context.Context, _ AccessRequester) bool {
	return h.skip
}

func (h *serverFailureTokenHandler) CanHandleTokenEndpointRequest(_ context.Context, _ AccessRequester) bool {
	return true
}

func (h *serverFailureTokenHandler) GrantTypesSupported(_ context.Context) []string {
	return []string{"foo"}
}

func (h *serverFailureTokenHandler) CodeChallengeMethodsSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTokenHandler) IDTokenSigningAlgValuesSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTokenHandler) RFC8693TokenTypesSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTokenHandler) HandleRFC8628UserAuthorizeEndpointRequest(_ context.Context, _ DeviceAuthorizeRequester) error {
	return h.err
}

func (h *serverFailureTokenHandler) PopulateRFC8628UserAuthorizeEndpointResponse(_ context.Context, _ DeviceAuthorizeRequester, _ DeviceUserAuthorizeResponder) error {
	return h.err
}

type serverFailureEncodeFixture struct {
	config   *Config
	store    *storage.MemoryStore
	client   *DefaultRegisteredClient
	strategy *hoauth2.JWTProfileCoreStrategy
}

func newServerFailureEncodeFixture(location string) *serverFailureEncodeFixture {
	config := &Config{
		Issuer:                               "https://as.example.com",
		GlobalSecret:                         []byte("foofoofoofoofoofoofoofoofoofoofoo"),
		AccessTokenLifespan:                  time.Hour,
		AuthorizeCodeLifespan:                time.Hour,
		EnforceJWTProfileAccessTokens:        true,
		ScopeStrategy:                        ExactScopeStrategy,
		AudienceStrategy:                     DefaultAudienceStrategy,
		MinParameterEntropy:                  MinParameterEntropy,
		JWTProfileAccessTokenDefaultAudience: []string{"https://rs.example.com"},
		JWKSFetcherStrategy:                  NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureHTTPClient())),
		DisableSpecialUseAddressGuard:        true,
	}

	client := &DefaultRegisteredClient{
		DefaultClient: &DefaultClient{
			ID:           "encrypted",
			ClientSecret: NewPlainTextClientSecret("foobarfoobarfoobarfoobar"),
			GrantTypes:   []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeClientCredentials},
			Scopes:       []string{consts.ScopeOpenID},
			RedirectURIs: []string{"https://client.example.com/cb"},
		},
		JSONWebKeysURI:                  location,
		AccessTokenEncryptedResponseAlg: string(jose.RSA_OAEP_256),
		AccessTokenEncryptedResponseEnc: string(jose.A256GCM),
		IDTokenEncryptedResponseAlg:     string(jose.RSA_OAEP_256),
		IDTokenEncryptedResponseEnc:     string(jose.A256GCM),
	}

	store := storage.NewMemoryStore()

	store.Clients[client.GetID()] = client

	return &serverFailureEncodeFixture{
		config: config,
		store:  store,
		client: client,
		strategy: &hoauth2.JWTProfileCoreStrategy{
			HMACCoreStrategy: hoauth2.NewHMACCoreStrategy(config, "authelia_%s_"),
			Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())},
			Config:           config,
		},
	}
}

func (f *serverFailureEncodeFixture) session() *hoauth2.JWTSession {
	return &hoauth2.JWTSession{
		JWTClaims: &jwt.JWTClaims{Issuer: f.config.Issuer, Subject: "peter", IssuedAt: time.Now().UTC(), NotBefore: time.Now().UTC()},
		JWTHeader: &jwt.Headers{Extra: map[string]any{}},
		ExpiresAt: map[TokenType]time.Time{AccessToken: time.Now().UTC().Add(time.Hour)},
		Subject:   "peter",
	}
}

func issueServerFailureAuthorizationCode(t *testing.T, f *serverFailureEncodeFixture) error {
	t.Helper()

	handler := hoauth2.AuthorizeExplicitGrantHandler{
		CoreStorage:            f.store,
		TokenRevocationStorage: f.store,
		AuthorizeCodeStrategy:  f.strategy,
		AccessTokenStrategy:    f.strategy,
		RefreshTokenStrategy:   f.strategy,
		Config:                 f.config,
	}

	code, signature, err := f.strategy.GenerateAuthorizeCode(t.Context(), nil)
	require.NoError(t, err)

	require.NoError(t, f.store.CreateAuthorizeCodeSession(t.Context(), signature, &AuthorizeRequest{
		Request: Request{
			ID:           "req-id",
			Client:       f.client,
			Form:         url.Values{consts.FormParameterRedirectURI: {"https://client.example.com/cb"}},
			GrantedScope: Arguments{consts.ScopeOpenID},
			Session:      f.session(),
			RequestedAt:  time.Now().UTC(),
		},
	}))

	request := &AccessRequest{
		GrantTypes: Arguments{consts.GrantTypeAuthorizationCode},
		Request: Request{
			Client: f.client,
			Form: url.Values{
				consts.FormParameterAuthorizationCode: {code},
				consts.FormParameterRedirectURI:       {"https://client.example.com/cb"},
			},
			Session:     f.session(),
			RequestedAt: time.Now().UTC(),
		},
	}

	require.NoError(t, ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request)))

	return handler.PopulateTokenEndpointResponse(t.Context(), request, NewAccessResponse())
}

func issueServerFailureGenericCode(t *testing.T, f *serverFailureEncodeFixture) error {
	t.Helper()

	handler := &hoauth2.GenericCodeTokenEndpointHandler{
		CodeTokenEndpointHandler: &serverFailureCodeHandler{requester: &Request{ID: "req-id", Client: f.client, Session: f.session(), RequestedAt: time.Now().UTC()}},
		AccessTokenStrategy:      f.strategy,
		RefreshTokenStrategy:     f.strategy,
		CoreStorage:              f.store,
		TokenRevocationStorage:   f.store,
		Config:                   f.config,
	}

	request := &AccessRequest{
		GrantTypes: Arguments{consts.GrantTypeOAuthDeviceCode},
		Request:    Request{Client: f.client, Session: f.session(), RequestedAt: time.Now().UTC()},
	}

	require.NoError(t, ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request)))

	return handler.PopulateTokenEndpointResponse(t.Context(), request, NewAccessResponse())
}

func issueServerFailureClientCredentials(t *testing.T, f *serverFailureEncodeFixture) error {
	t.Helper()

	handler := &hoauth2.ClientCredentialsGrantHandler{
		HandleHelper: &hoauth2.HandleHelper{AccessTokenStrategy: f.strategy, AccessTokenStorage: f.store, Config: f.config},
		Config:       f.config,
	}

	request := &AccessRequest{
		GrantTypes: Arguments{consts.GrantTypeClientCredentials},
		Request:    Request{Client: f.client, Session: f.session(), RequestedAt: time.Now().UTC()},
	}

	require.NoError(t, ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request)))

	return handler.PopulateTokenEndpointResponse(t.Context(), request, NewAccessResponse())
}

func issueServerFailureIDToken(t *testing.T, f *serverFailureEncodeFixture) error {
	t.Helper()

	strategy := &openid.DefaultStrategy{Strategy: f.strategy.Strategy, Config: f.config}

	request := NewAccessRequest(&openid.DefaultSession{Claims: &jwt.IDTokenClaims{Subject: "peter"}, Headers: &jwt.Headers{}})

	request.Client = f.client

	_, err := strategy.GenerateIDToken(t.Context(), 0, request)

	return err
}

type serverFailureCodeHandler struct {
	requester Requester
}

func (h *serverFailureCodeHandler) ValidateGrantTypes(_ context.Context, _ AccessRequester) error {
	return nil
}

func (h *serverFailureCodeHandler) ValidateCodeAndSession(_ context.Context, _ AccessRequester, _ Requester, _ string) error {
	return nil
}

func (h *serverFailureCodeHandler) GetCodeAndSession(_ context.Context, _ AccessRequester) (string, string, Requester, error) {
	return "code", "signature", h.requester, nil
}

func (h *serverFailureCodeHandler) UpdateLastChecked(_ context.Context, _ AccessRequester, _ Requester) error {
	return nil
}

func (h *serverFailureCodeHandler) InvalidateSession(_ context.Context, _ string, _ Requester) error {
	return nil
}

func (h *serverFailureCodeHandler) CanSkipClientAuth(_ context.Context, _ AccessRequester) bool {
	return false
}

func (h *serverFailureCodeHandler) CanHandleTokenEndpointRequest(_ context.Context, _ AccessRequester) bool {
	return true
}

func (h *serverFailureCodeHandler) DeviceCodeSignature(_ context.Context, code string) (string, error) {
	return code, nil
}

const (
	serverFailureKeySetPath = "/secret/internal/path"
	serverFailureKeySetHint = "The JSON Web Key Set of the client could not be retrieved."
)

func assertServerFailureKeySetNotDisclosed(t *testing.T, location string, err error, rw *httptest.ResponseRecorder, expected *RFC6749Error) {
	t.Helper()

	rfc := ErrorToRFC6749Error(err)

	parsed, perr := url.Parse(location)
	require.NoError(t, perr)

	disclosures := []string{location, serverFailureKeySetPath, parsed.Host, parsed.Hostname(), ":" + parsed.Port(), "http://"}

	exposed := []string{rw.Body.String(), rfc.HintField, rfc.GetDescription(), rfc.DescriptionField}

	for name, values := range rw.Header() {
		exposed = append(exposed, name)
		exposed = append(exposed, values...)
	}

	for _, value := range exposed {
		for _, disclosure := range disclosures {
			assert.NotContains(t, value, disclosure)
		}
	}

	if expected == ErrTemporarilyUnavailable {
		assert.Equal(t, serverFailureKeySetHint, rfc.HintField)
		assert.Contains(t, rfc.DebugField, parsed.Host)
	}
}

type serverFailureIDTokenValidationStrategy struct {
	err error
}

func (s *serverFailureIDTokenValidationStrategy) ValidateIDToken(_ context.Context, _ Requester, _ string, _ ...IDTokenValidationOpt) (jwt.MapClaims, error) {
	return nil, s.err
}

type serverFailureStore interface {
	Storage
	hoauth2.CoreStorage
}

func serverFailureStores() map[string]func() (serverFailureStore, *storage.MemoryStore) {
	return map[string]func() (serverFailureStore, *storage.MemoryStore){
		"MemoryStore": func() (serverFailureStore, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return store, store
		},
		"HydratingMemoryStore": func() (serverFailureStore, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return store, store.MemoryStore
		},
	}
}

func newServerFailureHTTPClient() *retryablehttp.Client {
	client := retryablehttp.NewClient()

	client.RetryMax = 0
	client.Logger = nil
	client.CheckRetry = func(_ context.Context, _ *http.Response, err error) (bool, error) {
		return false, err
	}

	return client
}

type serverFailureAssertionStore struct {
	Storage

	valid error
	set   error
}

func (s *serverFailureAssertionStore) ClientAssertionJWTValid(ctx context.Context, id, jti string) error {
	if s.valid != nil {
		return s.valid
	}

	return s.Storage.ClientAssertionJWTValid(ctx, id, jti)
}

func (s *serverFailureAssertionStore) SetClientAssertionJWT(ctx context.Context, id, jti string, exp time.Time) error {
	if s.set != nil {
		return s.set
	}

	return s.Storage.SetClientAssertionJWT(ctx, id, jti, exp)
}

type serverFailureClientStore struct {
	ClientManager

	id  string
	err error
}

func (s *serverFailureClientStore) GetClient(ctx context.Context, id string) (Client, error) {
	if id == s.id {
		return nil, s.err
	}

	return s.ClientManager.GetClient(ctx, id)
}

type serverFailureRevocationHandler struct {
	err error
}

func (h *serverFailureRevocationHandler) RevokeToken(_ context.Context, _ string, _ TokenType, _ Client) error {
	return h.err
}

type serverFailureIssuer struct {
	jwt.Issuer

	err error
}

func (i *serverFailureIssuer) GetIssuerStrictJWK(_ context.Context, _, _, _ string) (*jose.JSONWebKey, error) {
	return nil, i.err
}

// writtenStatus returns the status an error is written with for a request without the Authorization header, where an
// 'invalid_client' error carries no challenge and so is answered with 400 rather than 401.
func writtenStatus(rfc *RFC6749Error) int {
	if rfc.ErrorField == "invalid_client" && rfc.CodeField == http.StatusUnauthorized {
		return http.StatusBadRequest
	}

	return rfc.CodeField
}
