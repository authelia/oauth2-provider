// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAuthenticateClientRegistrationReportsTokenStoreFailures(t *testing.T) {
	for name, build := range serverFailureTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range serverFailureLookupCases(oauth2.ErrInvalidToken) {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					auth, base, tokens := newServerFailureAuth(build())

					token := mintServerFailureAccessToken(t, ctx, base, tokens)

					_, err := auth.AuthenticateClientRegistrationRequest(ctx, authRequest(t, http.MethodPost, testEndpoint, token), "")
					require.NoError(t, err)

					auth.Store = &failingLookupStore{Storage: base, access: tc.have}

					_, err = auth.AuthenticateClientRegistrationRequest(ctx, authRequest(t, http.MethodPost, testEndpoint, token), "")

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestAuthenticateClientConfigurationReportsTokenStoreFailures(t *testing.T) {
	for name, build := range serverFailureTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range serverFailureLookupCases(oauth2.ErrRequestUnauthorized) {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					auth, base, tokens := newServerFailureAuth(build())

					uri := testEndpoint + "/c1"

					require.NoError(t, base.CreateClient(ctx, &oauth2.DefaultClient{ID: "c1"}))

					token := mintServerFailureManagementToken(t, ctx, base, tokens, uri, "c1")

					_, err := auth.AuthenticateClientRegistrationRequest(ctx, request(http.MethodGet, uri, token), "c1")
					require.NoError(t, err)

					auth.Store = &failingLookupStore{Storage: base, registration: tc.have}

					_, err = auth.AuthenticateClientRegistrationRequest(ctx, request(http.MethodGet, uri, token), "c1")

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestAuthenticateClientRegistrationReportsTokenValidationFailures(t *testing.T) {
	testCases := []struct {
		name          string
		have          error
		registration  *oauth2.RFC6749Error
		configuration *oauth2.RFC6749Error
	}{
		{"ShouldRejectAnExpiredToken", oauth2.ErrTokenExpired, oauth2.ErrInvalidToken, oauth2.ErrRequestUnauthorized},
		{"ShouldRejectACorruptToken", base64.CorruptInputError(3), oauth2.ErrInvalidToken, oauth2.ErrRequestUnauthorized},
		{"ShouldReportAFailureWhichIsNotAnRFC6749Error", errors.New("hmac unavailable"), oauth2.ErrServerError, oauth2.ErrServerError},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWrappingARejection", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrTokenExpired), oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
	}

	for name, build := range serverFailureTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					auth, base, tokens := newServerFailureAuth(build())

					uri := testEndpoint + "/c1"

					require.NoError(t, base.CreateClient(ctx, &oauth2.DefaultClient{ID: "c1"}))

					access := mintServerFailureAccessToken(t, ctx, base, tokens)
					management := mintServerFailureManagementToken(t, ctx, base, tokens, uri, "c1")

					failing := &failingValidationStrategy{HMACCoreStrategy: tokens, err: tc.have}

					auth.AccessTokenStrategy = failing
					auth.Strategy = failing

					_, err := auth.AuthenticateClientRegistrationRequest(ctx, authRequest(t, http.MethodPost, testEndpoint, access), "")

					assert.True(t, oauth2.IsOutermostError(err, tc.registration), "%v", err)

					_, err = auth.AuthenticateClientRegistrationRequest(ctx, request(http.MethodGet, uri, management), "c1")

					assert.True(t, oauth2.IsOutermostError(err, tc.configuration), "%v", err)
				})
			}
		})
	}
}

func TestAuthenticateClientRegistrationJWTReportsCounterKeyStoreFailures(t *testing.T) {
	for _, tc := range serverFailureLookupCases(oauth2.ErrInvalidToken) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			auth, _, store, access := newJWTAuthFixtures(t)

			token := signJWTAuthToken(t, access, jwt.JSONWebTokenTypeAccessToken, nil)

			persistJWTAuthToken(t, store, token)

			_, err := auth.AuthenticateClientRegistrationRequest(ctx, bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")
			require.NoError(t, err)

			auth.Store = &failingLookupStore{Storage: store, access: tc.have}

			_, err = auth.AuthenticateClientRegistrationRequest(ctx, bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestAuthenticateClientRegistrationJWTReportsKeySourceFailures(t *testing.T) {
	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		kid      string
		expected *oauth2.RFC6749Error
		hint     string
	}{
		{
			name:     "ShouldReportServiceUnavailableAsTemporarilyUnavailable",
			handler:  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			expected: oauth2.ErrTemporarilyUnavailable,
			hint:     "The keys of the access token issuer could not be retrieved.",
		},
		{
			name:     "ShouldReportTooManyRequestsAsTemporarilyUnavailable",
			handler:  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
			expected: oauth2.ErrTemporarilyUnavailable,
			hint:     "The keys of the access token issuer could not be retrieved.",
		},
		{
			name:     "ShouldReportNotFoundAsServerError",
			handler:  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
			expected: oauth2.ErrServerError,
			hint:     "The keys of the access token issuer could not be retrieved.",
		},
		{
			name:     "ShouldReportAMalformedKeySetAsServerError",
			handler:  func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html></html>")) },
			expected: oauth2.ErrServerError,
			hint:     "The keys of the access token issuer could not be retrieved.",
		},
		{
			name:     "ShouldRejectAnUnknownKey",
			kid:      "another",
			expected: oauth2.ErrInvalidToken,
			hint:     "The provided Access Token is not valid.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, config, _, _ := newJWTAuthFixtures(t)

			signer := newJWTAuthKeyedSigner(t, config, gen.MustRSAKey(), "trusted-1")

			key := publicJWK(t, signer)

			if tc.kid != "" {
				key.KeyID = tc.kid
			}

			handler := tc.handler

			if handler == nil {
				handler = func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
				}
			}

			server := httptest.NewServer(handler)

			t.Cleanup(server.Close)

			config.JWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(newServerFailureHTTPClient()))
			config.RFC7591ClientRegistrationTrustedIssuers = []oauth2.RFC7591TrustedIssuer{{Issuer: testJWTTrustedIssuer, JSONWebKeysURI: server.URL}}

			token := signJWTAuthToken(t, signer, jwt.JSONWebTokenTypeAccessToken, jwt.MapClaims{jwt.ClaimIssuer: testJWTTrustedIssuer})

			_, err := auth.AuthenticateClientRegistrationRequest(t.Context(), bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, tc.hint, oauth2.ErrorToRFC6749Error(err).HintField)
		})
	}
}

func TestAuthenticateClientRegistrationJWTReportsIssuerKeySourceFailures(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		hint     string
	}{
		{"ShouldRejectWhenTheKeyIsNotFound", &jwt.JWKLookupError{Description: "no such key"}, oauth2.ErrInvalidToken, "The provided Access Token is not valid."},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable.WithHint("kms.internal:8200"), oauth2.ErrTemporarilyUnavailable, "The keys of the authorization server could not be retrieved."},
		{"ShouldReportARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests, "The keys of the authorization server could not be retrieved."},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("key store unreachable"), oauth2.ErrServerError, "The keys of the authorization server could not be retrieved."},
		{"ShouldRejectWhenTheKeySourceRejects", oauth2.ErrInvalidRequest, oauth2.ErrInvalidToken, "The provided Access Token is not valid."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, _, store, access := newJWTAuthFixtures(t)

			token := signJWTAuthToken(t, access, jwt.JSONWebTokenTypeAccessToken, nil)

			persistJWTAuthToken(t, store, token)

			_, err := auth.AuthenticateClientRegistrationRequest(t.Context(), bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")
			require.NoError(t, err)

			strategy := access.Strategy.(*jwt.DefaultStrategy)

			strategy.Issuer = &failingKeyIssuer{Issuer: strategy.Issuer, err: tc.have}

			_, err = auth.AuthenticateClientRegistrationRequest(t.Context(), bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, tc.hint, oauth2.ErrorToRFC6749Error(err).HintField)
		})
	}
}

func TestAuthenticateClientRegistrationJWTReportsDiscoveryFailures(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *oauth2.RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", http.StatusTooManyRequests, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportNotFoundAsServerError", http.StatusNotFound, oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, config, _, _ := newJWTAuthFixtures(t)

			signer := newJWTAuthKeyedSigner(t, config, gen.MustRSAKey(), "discovered-1")

			server := newDiscoveryServer(t, &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicJWK(t, signer)}}, func(d *discoveryServer) { d.status = tc.status })

			config.HTTPClient = newServerFailureHTTPClient()
			config.RFC7591ClientRegistrationTrustedIssuers = []oauth2.RFC7591TrustedIssuer{{Issuer: server.URL}}

			token := signJWTAuthToken(t, signer, jwt.JSONWebTokenTypeAccessToken, jwt.MapClaims{jwt.ClaimIssuer: server.URL})

			_, err := auth.AuthenticateClientRegistrationRequest(t.Context(), bindingRequest(oauth2.BearerAccessToken, token, "", nil), "")

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, "The keys of the access token issuer could not be retrieved.", oauth2.ErrorToRFC6749Error(err).HintField)
		})
	}
}

func TestDiscoverJWKSURIClassifiesFailures(t *testing.T) {
	testCases := []struct {
		name      string
		inserted  int
		appended  int
		transient bool
	}{
		{"ShouldBeTransientWhenBothLocationsAreUnavailable", http.StatusServiceUnavailable, http.StatusBadGateway, true},
		{"ShouldBeTransientWhenTheFirstLocationIsUnavailable", http.StatusServiceUnavailable, http.StatusNotFound, true},
		{"ShouldBeTransientWhenTheSecondLocationIsRateLimited", http.StatusNotFound, http.StatusTooManyRequests, true},
		{"ShouldBeTerminalWhenBothLocationsAreNotFound", http.StatusNotFound, http.StatusForbidden, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration/tenant":
					w.WriteHeader(tc.inserted)
				default:
					w.WriteHeader(tc.appended)
				}
			}))

			t.Cleanup(server.Close)

			_, err := discoverJWKSURI(t.Context(), &oauth2.Config{HTTPClient: newServerFailureHTTPClient()}, server.URL+"/tenant")
			require.Error(t, err)

			assert.Equal(t, tc.transient, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)

			failure, ok := oauth2.IntrospectionServerFailure(err)

			require.True(t, ok)
			assert.Equal(t, tc.transient, oauth2.IsOutermostError(failure, oauth2.ErrTemporarilyUnavailable))
			assert.Equal(t, !tc.transient, oauth2.IsOutermostError(failure, oauth2.ErrServerError))
		})
	}

	t.Run("ShouldBeTransientWhenTheBodyIsInterrupted", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, buffer, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}

			_, _ = buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"issuer\":")
			_ = buffer.Flush()
			_ = conn.Close()
		}))

		t.Cleanup(server.Close)

		_, err := discoverJWKSURI(t.Context(), &oauth2.Config{HTTPClient: newServerFailureHTTPClient()}, server.URL+"/tenant")

		assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)
	})

	t.Run("ShouldBeTerminalWhenTheBodyDoesNotDecode", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))

		t.Cleanup(server.Close)

		_, err := discoverJWKSURI(t.Context(), &oauth2.Config{HTTPClient: newServerFailureHTTPClient()}, server.URL+"/tenant")

		require.Error(t, err)
		assert.False(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)
	})

	t.Run("ShouldBeTransientWhenTheConnectionIsRefused", func(t *testing.T) {
		_, err := discoverJWKSURI(t.Context(), &oauth2.Config{HTTPClient: newServerFailureHTTPClient()}, "http://127.0.0.1:1/tenant")

		assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)
	})
}

func TestJWKSURIDiscoveryReportsAnAbandonedWaitAsTemporarilyUnavailable(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}

		<-release

		w.WriteHeader(http.StatusNotFound)
	}))

	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	config := &oauth2.Config{HTTPClient: newServerFailureHTTPClient()}
	discovery := &jwksURIDiscovery{}
	trusted := oauth2.RFC7591TrustedIssuer{Issuer: server.URL}

	go func() {
		_, _ = discovery.resolve(context.Background(), config, trusted)
	}()

	<-started

	ctx, cancel := context.WithCancel(t.Context())

	cancel()

	_, err := discovery.resolve(ctx, config, trusted)

	require.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestApplySoftwareStatementReportsKeySourceFailures(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *oauth2.RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportNotFoundAsServerError", http.StatusNotFound, oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSoftwareStatementFixture(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

			t.Cleanup(server.Close)

			config := &oauth2.Config{
				RFC7591SoftwareStatementIssuers: []oauth2.RFC7591TrustedIssuer{{Issuer: testStatementIssuer, JSONWebKeysURI: server.URL}},
				JWKSFetcherStrategy:             oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(newServerFailureHTTPClient())),
			}

			err := applySoftwareStatement(t.Context(), config, &oauth2.ClientRegistrationMetadata{SoftwareStatement: fixture.sign(t, nil)})

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, "The keys of the software statement issuer could not be retrieved.", oauth2.ErrorToRFC6749Error(err).HintField)
		})
	}
}

func TestClientConfigurationHandlerClassifiesClientLookupFailures(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		deleted  bool
	}{
		{"ShouldDeleteTheSessionWhenNotFound", oauth2.ErrNotFound, oauth2.ErrRequestUnauthorized, true},
		{"ShouldDeleteTheSessionWhenNotFoundIsWrapped", errors.Join(errors.New("lookup"), oauth2.ErrNotFound), oauth2.ErrRequestUnauthorized, true},
		{"ShouldKeepTheSessionWhenAFailureWrapsNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable, false},
		{"ShouldKeepTheSessionWhenTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable, false},
		{"ShouldKeepTheSessionWhenRateLimited", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests, false},
		{"ShouldKeepTheSessionWhenNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError, false},
		{"ShouldKeepTheSessionWhenAnotherRejection", oauth2.ErrInvalidRequest, oauth2.ErrServerError, false},
	}

	for name, build := range serverFailureTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					handler, registrar, _, _ := newConfigurationHandler(t)

					base := build()

					handler.Store, registrar.Store = base, base

					created := registerClient(t, ctx, registrar)
					signature := handler.Strategy.ClientRegistrationTokenSignature(ctx, created["registration_access_token"].(string))

					handler.Store = &failingLookupStore{Storage: base, client: tc.have}

					requester := oauth2.NewClientConfigurationRequest()
					requester.Method = http.MethodGet
					requester.ClientID = created["client_id"].(string)
					requester.Signature = signature

					err := handler.HandleRFC7592ClientConfigurationEndpointRequest(ctx, requester, oauth2.NewClientRegistrationResponse())

					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)

					_, err = base.GetClientRegistrationTokenSession(ctx, signature, &oauth2.DefaultSession{})

					if tc.deleted {
						assert.ErrorIs(t, err, oauth2.ErrNotFound)
					} else {
						assert.NoError(t, err)
					}
				})
			}
		})
	}
}

func TestClientRegistrationTokenIntrospectorClassifiesStoreFailures(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldDeferWhenNotFound", oauth2.ErrNotFound, oauth2.ErrUnknownRequest},
		{"ShouldReportAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for name, build := range serverFailureTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()

					auth, base, tokens := newServerFailureAuth(build())

					token := mintServerFailureManagementToken(t, ctx, base, tokens, testEndpoint+"/c1", "c1")

					introspector := &ClientRegistrationTokenIntrospector{Store: &failingLookupStore{Storage: base, registration: tc.have}, Strategy: tokens, Config: auth.Config}

					_, err := introspector.IntrospectToken(ctx, token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

type serverFailureLookupCase struct {
	name     string
	have     error
	expected *oauth2.RFC6749Error
}

func serverFailureLookupCases(rejection *oauth2.RFC6749Error) []serverFailureLookupCase {
	return []serverFailureLookupCase{
		{"ShouldRejectWhenNotFound", oauth2.ErrNotFound, rejection},
		{"ShouldRejectWhenInactive", oauth2.ErrInactiveToken, rejection},
		{"ShouldReportAFailureWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
		{"ShouldReportServerError", oauth2.ErrServerError.WithDebug("store"), oauth2.ErrServerError},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequests", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
	}
}

func serverFailureTestStores() map[string]func() Storage {
	return map[string]func() Storage{
		"MemoryStore":          func() Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() Storage { return storage.NewHydratingMemoryStore() },
	}
}

func newServerFailureAuth(store Storage) (*DefaultEndpointAuthStrategy, Storage, *hoauth2.HMACCoreStrategy) {
	config := &oauth2.Config{
		GlobalSecret:                          []byte("super-duper-secret-that-is-at-least-32-bytes"),
		RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
		EndpointURLs:                          oauth2.EndpointURLs{Registration: testEndpoint},
	}

	tokens := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	return NewDefaultEndpointAuthStrategy(config, store, tokens, tokens), store, tokens
}

func mintServerFailureAccessToken(t *testing.T, ctx context.Context, store Storage, strategy hoauth2.AccessTokenStrategy) string {
	t.Helper()

	requester := oauth2.NewRequest()
	requester.Client = &oauth2.DefaultClient{ID: testOnboardingClientID}
	requester.Session = &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: time.Now().UTC().Add(time.Hour)},
	}

	requester.GrantScope(testRegistrationScope)
	requester.GrantAudience(testEndpoint)

	token, signature, err := strategy.GenerateAccessToken(ctx, requester)
	require.NoError(t, err)
	require.NoError(t, store.CreateAccessTokenSession(ctx, signature, requester))

	registerTokenClient(t, ctx, store, requester.Client)

	return token
}

func mintServerFailureManagementToken(t *testing.T, ctx context.Context, store Storage, tokens ClientRegistrationTokenStrategy, audience, id string) string {
	t.Helper()

	session := &oauth2.DefaultSession{Subject: id}

	session.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(time.Hour))

	requester := oauth2.NewRequest()
	requester.Client = &oauth2.DefaultClient{ID: id}
	requester.Session = session
	requester.GrantAudience(audience)

	token, signature, err := tokens.GenerateClientRegistrationToken(ctx, requester)
	require.NoError(t, err)
	require.NoError(t, store.CreateClientRegistrationTokenSession(ctx, signature, requester))

	return token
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

type failingKeyIssuer struct {
	jwt.Issuer

	err error
}

func (i *failingKeyIssuer) GetIssuerStrictJWK(_ context.Context, _, _, _ string) (*jose.JSONWebKey, error) {
	return nil, i.err
}

type failingLookupStore struct {
	Storage

	access       error
	registration error
	client       error
}

func (s *failingLookupStore) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	if s.access != nil {
		return nil, s.access
	}

	return s.Storage.GetAccessTokenSession(ctx, signature, session)
}

func (s *failingLookupStore) GetClientRegistrationTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	if s.registration != nil {
		return nil, s.registration
	}

	return s.Storage.GetClientRegistrationTokenSession(ctx, signature, session)
}

func (s *failingLookupStore) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	if s.client != nil {
		return nil, s.client
	}

	return s.Storage.GetClient(ctx, id)
}

type failingValidationStrategy struct {
	*hoauth2.HMACCoreStrategy

	err error
}

func (s *failingValidationStrategy) ValidateAccessToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return s.err
}

func (s *failingValidationStrategy) ValidateClientRegistrationToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return s.err
}
