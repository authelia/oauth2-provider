// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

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
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestIsOutermostError(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		sentinel error
		expected bool
	}{
		{"ShouldNotMatchNil", nil, ErrNotFound, false},
		{"ShouldNotMatchANilSentinel", ErrNotFound, nil, false},
		{"ShouldMatchTheSentinel", ErrNotFound, ErrNotFound, true},
		{"ShouldMatchADerivedSentinel", ErrNotFound.WithDebug("no row"), ErrNotFound, true},
		{"ShouldMatchAValue", *ErrNotFound, ErrNotFound, true},
		{"ShouldMatchAJoinedSentinel", errors.Join(errors.New("lookup"), ErrNotFound), ErrNotFound, true},
		{"ShouldMatchASentinelWrappedByAnErrorWhichIsNotAnRFC6749Error", &serverFailureTestWrapper{err: ErrNotFound}, ErrNotFound, true},
		{"ShouldNotMatchAFailureWrappingTheSentinel", ErrTemporarilyUnavailable.WithWrap(ErrNotFound), ErrNotFound, false},
		{"ShouldNotMatchARejectionWrappingTheSentinel", ErrInvalidRequest.WithWrap(ErrNotFound), ErrNotFound, false},
		{"ShouldMatchTheOutermostOfANestedChain", ErrTemporarilyUnavailable.WithWrap(ErrNotFound), ErrTemporarilyUnavailable, true},
		{"ShouldNotMatchAnotherStatusOfTheSameName", ErrNotFound.WithCode(http.StatusInternalServerError), ErrNotFound, false},
		{"ShouldNotMatchAnErrorWhichIsNotAnRFC6749Error", errors.New("not_found"), ErrNotFound, false},
		{"ShouldNotTellSentinelsOfTheSameNameAndStatusApart", ErrInvalidToken, ErrTokenExpired, true},
		{"ShouldMatchAPlainSentinel", ErrSerializationFailure, ErrSerializationFailure, true},
		{"ShouldMatchAPlainSentinelWhichIsJoined", errors.Join(errors.New("commit"), ErrSerializationFailure), ErrSerializationFailure, true},
		{"ShouldMatchAPlainSentinelWrappedByARejection", ErrInvalidGrant.WithWrap(ErrInvalidatedAuthorizeCode), ErrInvalidatedAuthorizeCode, true},
		{"ShouldNotMatchAPlainSentinelWrappedByAFailure", ErrServerError.WithWrap(ErrSerializationFailure), ErrSerializationFailure, false},
		{"ShouldNotMatchAPlainSentinelWrappedByARateLimit", ErrTooManyRequests.WithWrap(ErrInvalidatedDeviceCode), ErrInvalidatedDeviceCode, false},
		{"ShouldNotMatchAnotherPlainSentinel", ErrInvalidatedDeviceCode, ErrSerializationFailure, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsOutermostError(tc.have, tc.sentinel))
		})
	}
}

func TestRequestServerFailure(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *RFC6749Error
	}{
		{"ShouldNotReportARejection", ErrInvalidClient, nil},
		{"ShouldNotReportNotFound", ErrNotFound, nil},
		{"ShouldNotReportARejectionWithoutAnErrorNameOfItsOwn", &RFC6749Error{ErrorField: errUnknownErrorName, CodeField: http.StatusBadRequest}, nil},
		{"ShouldReportAServerError", ErrServerError, ErrServerError},
		{"ShouldReportTemporarilyUnavailable", ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportARateLimit", ErrTooManyRequests, ErrTooManyRequests},
		{"ShouldReportAFailureWrappingARejection", ErrTemporarilyUnavailable.WithWrap(ErrNotFound), ErrTemporarilyUnavailable},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			failure, ok := requestServerFailure(tc.have)

			if tc.expected == nil {
				assert.False(t, ok)
				assert.NoError(t, failure)

				return
			}

			require.True(t, ok)
			assert.True(t, IsOutermostError(failure, tc.expected), "%v", failure)
		})
	}
}

func TestKeySourceFailure(t *testing.T) {
	unverifiable := func(inner error) error {
		return &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: inner}
	}

	issuer := func(inner error) error {
		return unverifiable(&jwt.IssuerKeyError{Err: inner})
	}

	testCases := []struct {
		name   string
		have   error
		client *RFC6749Error
		issuer *RFC6749Error
	}{
		{name: "ShouldNotReportNil"},
		{name: "ShouldNotReportAnErrorWhichIsNotAValidationError", have: ErrTemporarilyUnavailable},
		{name: "ShouldNotReportAnInvalidSignature", have: &jwt.ValidationError{Errors: jwt.ValidationErrorSignatureInvalid, Inner: ErrTemporarilyUnavailable}},
		{name: "ShouldNotReportAnUnverifiableTokenWithoutACause", have: &jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable}},
		{name: "ShouldNotReportAKeyWhichIsNotFound", have: unverifiable(&jwt.JWKLookupError{Description: "no such key"})},
		{name: "ShouldReportATransientFailureWrappingAKeyWhichIsNotFound", have: unverifiable(ErrTemporarilyUnavailable.WithWrap(&jwt.JWKLookupError{Description: "no such key"})), client: ErrTemporarilyUnavailable},
		{name: "ShouldNotReportARejectionWrappingAKeyWhichIsNotFound", have: unverifiable(ErrInvalidRequest.WithWrap(&jwt.JWKLookupError{Description: "no such key"}))},
		{name: "ShouldReportAClientTransientFailure", have: unverifiable(ErrTemporarilyUnavailable.WithDebug("timeout")), client: ErrTemporarilyUnavailable},
		{name: "ShouldReportAClientRateLimit", have: unverifiable(ErrTooManyRequests), client: ErrTooManyRequests},
		{name: "ShouldReportAWrappedValidationError", have: &serverFailureTestWrapper{err: unverifiable(ErrTemporarilyUnavailable)}, client: ErrTemporarilyUnavailable},
		{name: "ShouldNotReportAClientKeySetWhichIsNotUsable", have: unverifiable(ErrServerError.WithHint("Expected a successful status code from location 'http://127.0.0.1/jwks'."))},
		{name: "ShouldNotReportAClientErrorWhichIsNotAnRFC6749Error", have: unverifiable(errors.New("no fetcher"))},
		{name: "ShouldReportAnIssuerTransientFailure", have: issuer(ErrTemporarilyUnavailable.WithHint("kms.internal:8200")), issuer: ErrTemporarilyUnavailable},
		{name: "ShouldReportAnIssuerRateLimit", have: issuer(ErrTooManyRequests), issuer: ErrTooManyRequests},
		{name: "ShouldReportAnIssuerServerError", have: issuer(ErrServerError.WithDebug("not found")), issuer: ErrServerError},
		{name: "ShouldReportAnIssuerErrorWhichIsNotAnRFC6749Error", have: issuer(errors.New("key store unreachable")), issuer: ErrServerError},
		{name: "ShouldNotReportAnIssuerRejection", have: issuer(ErrInvalidRequest)},
		{name: "ShouldReportAWrappedIssuerFailure", have: &serverFailureTestWrapper{err: issuer(ErrTemporarilyUnavailable)}, issuer: ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			failure, ok := keySourceFailure(tc.have)

			assert.Equal(t, tc.client != nil, ok)

			if tc.client != nil {
				assert.True(t, IsOutermostError(failure, tc.client), "%v", failure)
				assert.Equal(t, hintClientKeySet, ErrorToRFC6749Error(failure).HintField)
			}

			failure, ok = IssuerKeySourceFailure(tc.have)

			assert.Equal(t, tc.issuer != nil, ok)

			if tc.issuer != nil {
				assert.True(t, IsOutermostError(failure, tc.issuer), "%v", failure)
				assert.Equal(t, "The keys of the authorization server could not be retrieved.", ErrorToRFC6749Error(failure).HintField)
			}

			failure, ok = decodeKeySourceFailure(tc.have)

			assert.Equal(t, tc.client != nil || tc.issuer != nil, ok)

			if ok {
				assert.NotContains(t, ErrorToRFC6749Error(failure).HintField, "127.0.0.1")
				assert.NotContains(t, ErrorToRFC6749Error(failure).HintField, "kms.internal")
			}
		})
	}
}

func TestResolveJWTErrorToRFCErrorReportsAnUnclassifiedFailure(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *RFC6749Error
	}{
		{"ShouldReportAnErrorWhichIsNotAValidationError", errors.New("kms unavailable"), ErrServerError},
		{"ShouldRejectAMalformedAssertion", &jwt.ValidationError{Errors: jwt.ValidationErrorMalformed}, ErrInvalidClient},
		{"ShouldPassThroughATemporaryFailure", ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := resolveJWTErrorToRFCError(tc.have)

			assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestDefaultJWKSFetcherStrategyClassifiesFailures(t *testing.T) {
	testCases := []struct {
		name     string
		handler  http.HandlerFunc
		location string
		expected *RFC6749Error
	}{
		{name: "ShouldReportInternalServerErrorAsTemporarilyUnavailable", handler: serverFailureTestStatus(http.StatusInternalServerError), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportServiceUnavailableAsTemporarilyUnavailable", handler: serverFailureTestStatus(http.StatusServiceUnavailable), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportNotImplementedAsTemporarilyUnavailable", handler: serverFailureTestStatus(http.StatusNotImplemented), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportTooManyRequestsAsTemporarilyUnavailable", handler: serverFailureTestStatus(http.StatusTooManyRequests), expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportNotFoundAsServerError", handler: serverFailureTestStatus(http.StatusNotFound), expected: ErrServerError},
		{name: "ShouldReportForbiddenAsServerError", handler: serverFailureTestStatus(http.StatusForbidden), expected: ErrServerError},
		{name: "ShouldReportARedirectAsServerError", handler: func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) }, expected: ErrServerError},
		{name: "ShouldReportAMalformedBodyAsServerError", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html></html>")) }, expected: ErrServerError},
		{name: "ShouldReportARefusedConnectionAsTemporarilyUnavailable", location: "http://127.0.0.1:1/jwks.json", expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportAnUnsupportedSchemeAsTemporarilyUnavailable", location: "ftp://client.example.com/jwks.json", expected: ErrTemporarilyUnavailable},
		{name: "ShouldReportALocationWhichIsNotAURLAsServerError", location: "$%/19", expected: ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			location := tc.location

			if tc.handler != nil {
				server := httptest.NewServer(tc.handler)

				t.Cleanup(server.Close)

				location = server.URL
			}

			strategy := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient()))

			jwks, err := strategy.Resolve(t.Context(), location, false)

			assert.Nil(t, jwks)
			require.True(t, IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, tc.expected == ErrTemporarilyUnavailable, isTransientFetchFailure(err))
		})
	}

	t.Run("ShouldReportExhaustedRetriesAsTemporarilyUnavailable", func(t *testing.T) {
		server := httptest.NewServer(serverFailureTestStatus(http.StatusServiceUnavailable))

		t.Cleanup(server.Close)

		client := resilient.New()

		client.RetryMax = 0
		client.Logger = nil

		_, err := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(client)).Resolve(t.Context(), server.URL, false)

		assert.True(t, IsOutermostError(err, ErrTemporarilyUnavailable), "%v", err)
	})

	t.Run("ShouldReportAGuardRefusalAsServerError", func(t *testing.T) {
		var hits int

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))

		t.Cleanup(server.Close)

		strategy := SpecialUseAddressGuardJWKSFetcherStrategy(t.Context(), &Config{}, NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient())))

		_, err := strategy.Resolve(t.Context(), server.URL, false)

		require.ErrorIs(t, err, ErrSpecialUseAddress)
		assert.True(t, IsOutermostError(err, ErrServerError), "%v", err)
		assert.False(t, isTransientFetchFailure(err))
		assert.Zero(t, hits)
	})

	t.Run("ShouldReportATimeoutAsTemporarilyUnavailable", func(t *testing.T) {
		release := make(chan struct{})

		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { <-release }))

		t.Cleanup(server.Close)
		t.Cleanup(func() { close(release) })

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)

		t.Cleanup(cancel)

		_, err := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient())).Resolve(ctx, server.URL, false)

		require.True(t, IsOutermostError(err, ErrTemporarilyUnavailable), "%v", err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("ShouldReportAnAbandonedWaitAsTemporarilyUnavailable", func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{}, 1)

		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			started <- struct{}{}

			<-release
		}))

		t.Cleanup(server.Close)
		t.Cleanup(func() { close(release) })

		ctx, cancel := context.WithCancel(t.Context())

		go func() {
			<-started

			cancel()
		}()

		_, err := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient())).Resolve(ctx, server.URL, false)

		require.True(t, IsOutermostError(err, ErrTemporarilyUnavailable), "%v", err)
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("ShouldReportAnInterruptedBodyAsTemporarilyUnavailable", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(serverFailureTestInterruptedBody))

		t.Cleanup(server.Close)

		_, err := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient())).Resolve(t.Context(), server.URL+"/secret/internal/path", false)

		require.True(t, IsOutermostError(err, ErrTemporarilyUnavailable), "%v", err)
		assert.True(t, isTransientFetchFailure(err))
		assert.NotContains(t, ErrorToRFC6749Error(err).HintField, "127.0.0.1")
		assert.NotContains(t, ErrorToRFC6749Error(err).HintField, "/secret/internal/path")
	})

	t.Run("ShouldNotCacheAFailure", func(t *testing.T) {
		status := http.StatusServiceUnavailable

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if status != http.StatusOK {
				w.WriteHeader(status)

				return
			}

			_ = json.NewEncoder(w).Encode(&jose.JSONWebKeySet{})
		}))

		t.Cleanup(server.Close)

		strategy := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient()))

		_, err := strategy.Resolve(t.Context(), server.URL, false)
		require.True(t, IsOutermostError(err, ErrTemporarilyUnavailable), "%v", err)

		status = http.StatusOK

		_, err = strategy.Resolve(t.Context(), server.URL, false)
		require.NoError(t, err)
	})
}

func TestIntrospectTokenReportsADeferredFailure(t *testing.T) {
	deferred := func(failure error) TokenIntrospector {
		return &serverFailureTestIntrospector{err: NewDeferredIntrospectionFailure(failure)}
	}

	accept := &serverFailureTestIntrospector{use: AccessToken}
	unknown := &serverFailureTestIntrospector{err: ErrUnknownRequest}
	reject := &serverFailureTestIntrospector{err: ErrInactiveToken}

	testCases := []struct {
		name          string
		introspectors TokenIntrospectionHandlers
		expected      *RFC6749Error
	}{
		{"ShouldRejectWhenNoIntrospectorResolvesTheToken", TokenIntrospectionHandlers{unknown}, ErrRequestUnauthorized},
		{"ShouldReportTheFailureWhenNoIntrospectorResolvesTheToken", TokenIntrospectionHandlers{deferred(ErrTemporarilyUnavailable)}, ErrTemporarilyUnavailable},
		{"ShouldReportTheFailureAfterADeferral", TokenIntrospectionHandlers{unknown, deferred(ErrTemporarilyUnavailable)}, ErrTemporarilyUnavailable},
		{"ShouldReportTheFailureBeforeADeferral", TokenIntrospectionHandlers{deferred(ErrTooManyRequests), unknown}, ErrTooManyRequests},
		{"ShouldReportTheFirstFailure", TokenIntrospectionHandlers{deferred(ErrTemporarilyUnavailable), deferred(ErrServerError)}, ErrTemporarilyUnavailable},
		{"ShouldDiscardTheFailureWhenALaterIntrospectorAccepts", TokenIntrospectionHandlers{deferred(ErrTemporarilyUnavailable), accept}, nil},
		{"ShouldDiscardTheFailureWhenAnEarlierIntrospectorAccepts", TokenIntrospectionHandlers{accept, deferred(ErrTemporarilyUnavailable)}, nil},
		{"ShouldReturnALaterRejection", TokenIntrospectionHandlers{deferred(ErrTemporarilyUnavailable), reject}, ErrInactiveToken},
		{"ShouldReturnAnEarlierRejection", TokenIntrospectionHandlers{reject, deferred(ErrTemporarilyUnavailable)}, ErrInactiveToken},
		{"ShouldReportAFailureWhichIsNotAnRFC6749Error", TokenIntrospectionHandlers{deferred(errors.New("connection reset"))}, ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: &Config{TokenIntrospectionHandlers: tc.introspectors}}

			use, requester, err := provider.IntrospectToken(t.Context(), "token", AccessToken, &DefaultSession{})

			if tc.expected == nil {
				require.NoError(t, err)
				assert.Equal(t, AccessToken, use)
				assert.NotNil(t, requester)

				return
			}

			assert.Empty(t, use)
			assert.Nil(t, requester)

			if tc.expected == ErrRequestUnauthorized || tc.expected == ErrInactiveToken {
				assert.True(t, IsOutermostError(err, tc.expected), "%v", err)

				_, failed := IntrospectionServerFailure(err)

				assert.False(t, failed)

				return
			}

			failure, failed := IntrospectionServerFailure(err)

			require.True(t, failed)
			assert.True(t, IsOutermostError(failure, tc.expected), "%v", failure)
		})
	}
}

func TestNewDeferredIntrospectionFailure(t *testing.T) {
	err := NewDeferredIntrospectionFailure(ErrTemporarilyUnavailable)

	assert.ErrorIs(t, err, ErrUnknownRequest)
	assert.NotErrorIs(t, err, ErrTemporarilyUnavailable)
	assert.EqualError(t, err, ErrUnknownRequest.Error())
	assert.True(t, IsOutermostError(err, ErrUnknownRequest))

	rfc, ok := AsRFC6749Error(err)

	require.True(t, ok)
	assert.Equal(t, ErrUnknownRequest.ErrorField, rfc.ErrorField)

	_, failed := IntrospectionServerFailure(err)

	assert.False(t, failed)
}

func TestMatchSelfSignedCertificateReportsATransientJWKSFetchFailure(t *testing.T) {
	registered := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "registered"}})
	other := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "other"}, SerialNumber: 2})

	stale := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: other.PublicKey, Certificates: []*x509.Certificate{other}, KeyID: "other"}}}

	testCases := []struct {
		name     string
		fetcher  *serverFailureTestFetcher
		expected *RFC6749Error
	}{
		{"ShouldReportTemporarilyUnavailable", &serverFailureTestFetcher{err: ErrTemporarilyUnavailable.WithDebug("timeout")}, ErrTemporarilyUnavailable},
		{"ShouldReportARateLimit", &serverFailureTestFetcher{err: ErrTooManyRequests}, ErrTooManyRequests},
		{"ShouldRejectWhenTheLocationIsNotUsable", &serverFailureTestFetcher{err: ErrServerError.WithDebug("status 404")}, ErrInvalidClient},
		{"ShouldRejectWhenTheErrorIsNotAnRFC6749Error", &serverFailureTestFetcher{err: errors.New("no fetcher")}, ErrInvalidClient},
		{"ShouldReportTemporarilyUnavailableOnRefresh", &serverFailureTestFetcher{jwks: stale, refresh: ErrTemporarilyUnavailable}, ErrTemporarilyUnavailable},
		{"ShouldRejectWhenTheLocationIsNotUsableOnRefresh", &serverFailureTestFetcher{jwks: stale, refresh: ErrServerError}, ErrInvalidClient},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := matchSelfSignedCertificate(t.Context(), newMTLSJWKSClient(nil, "https://client.example.com/jwks.json"), registered, tc.fetcher, "token")

			assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestAuthenticateClientSelfSignedMTLSDoesNotDiscloseTheKeySetLocation(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{Subject: pkix.Name{CommonName: "registered"}})

	testCases := []struct {
		name     string
		status   int
		expected *RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", http.StatusTooManyRequests, ErrTemporarilyUnavailable},
		{"ShouldRejectWhenTheKeySetIsNotFound", http.StatusNotFound, ErrInvalidClient},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(serverFailureTestStatus(tc.status))

			t.Cleanup(server.Close)

			location := server.URL + "/secret/internal/path"

			store := newMTLSClientStore()
			store.clients["test"] = &DefaultMTLSClient{
				DefaultJARClient: &DefaultJARClient{
					DefaultClient:           &DefaultClient{ID: "test"},
					TokenEndpointAuthMethod: consts.ClientAuthMethodSelfSignedTLSClientAuth,
					JSONWebKeysURI:          location,
				},
			}

			config := &Config{
				MTLSEnabled:                   true,
				JWKSFetcherStrategy:           NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(newServerFailureTestHTTPClient())),
				DisableSpecialUseAddressGuard: true,
			}

			strategy := &DefaultClientAuthenticationStrategy{Store: store, Config: config}

			form := url.Values{consts.FormParameterClientID: []string{"test"}}

			r := &http.Request{Header: http.Header{}, PostForm: form, Form: form, TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}

			_, _, err := strategy.AuthenticateClient(t.Context(), r, form, &TokenEndpointClientAuthStrategy{})

			require.True(t, IsOutermostError(err, tc.expected), "%v", ErrorToDebugRFC6749Error(err))

			rfc := ErrorToRFC6749Error(err)

			rw := httptest.NewRecorder()

			(&Fosite{Config: config}).WriteAccessError(t.Context(), rw, nil, err)

			assert.Equal(t, withClientAuthenticationStatus(httptest.NewRecorder(), tc.expected).CodeField, rw.Code)
			assert.NotContains(t, rw.Body.String(), "127.0.0.1")
			assert.NotContains(t, rw.Body.String(), "/secret/internal/path")
			assert.NotContains(t, rfc.HintField, "127.0.0.1")

			if tc.expected == ErrTemporarilyUnavailable {
				assert.Equal(t, "The JSON Web Key Set of the client could not be retrieved.", rfc.HintField)
				assert.ErrorIs(t, err, ErrTemporarilyUnavailable)
				assert.Contains(t, rfc.DebugField, location)
			}
		})
	}
}

func TestNewBackChannelAuthenticationDecisionRequestLookupOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *RFC6749Error
	}{
		{"ShouldReturnNotFound", ErrNotFound, ErrNotFound},
		{"ShouldRejectADecidedRequest", ErrInvalidatedCIBASession, ErrInvalidRequest},
		{"ShouldPassThroughAFailureWrappingNotFound", ErrTemporarilyUnavailable.WithWrap(ErrNotFound), ErrTemporarilyUnavailable},
		{"ShouldPassThroughAFailureWrappingInvalidated", ErrTemporarilyUnavailable.WithWrap(ErrInvalidatedCIBASession), ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", ErrTooManyRequests, ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Store: &serverFailureTestCIBAStore{err: tc.have}, Config: &Config{}}

			_, err := provider.NewBackChannelAuthenticationDecisionRequest(t.Context(), "request-id", &DefaultSession{})

			assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestStoredBackChannelAuthenticationStatusOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected CIBAStatus
	}{
		{"ShouldReadTheStatus", nil, CIBAStatusDenied},
		{"ShouldReadTheStatusOfADecidedRequest", ErrInvalidatedCIBASession, CIBAStatusDenied},
		{"ShouldAssumeApprovedWhenAFailureWrapsInvalidated", ErrTemporarilyUnavailable.WithWrap(ErrInvalidatedCIBASession), CIBAStatusApproved},
		{"ShouldAssumeApprovedWhenNotFound", ErrNotFound, CIBAStatusApproved},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stored := NewBackChannelAuthenticationRequest()
			stored.SetStatus(CIBAStatusDenied)

			provider := &Fosite{Store: &serverFailureTestCIBAStore{stored: stored, err: tc.have}, Config: &Config{}}

			request := NewBackChannelAuthenticationRequest()
			request.SetID("request-id")

			assert.Equal(t, tc.expected, provider.storedBackChannelAuthenticationStatus(t.Context(), request, &DefaultSession{}))
		})
	}
}

func TestFailBackChannelAuthenticationPushCommitOutermostDecides(t *testing.T) {
	decided := ErrInvalidRequest.WithWrap(ErrCIBADecided)

	testCases := []struct {
		name     string
		handler  error
		commit   error
		expected *RFC6749Error
		result   bool
	}{
		{name: "ShouldReturnTheContentionAnswer", handler: decided, commit: ErrSerializationFailure, expected: ErrInvalidRequest},
		{name: "ShouldReportTheUndeliveredFailureWhenDecided", handler: decided, commit: errors.New("commit failed"), expected: ErrServerError, result: true},
		{name: "ShouldNotReadAFailureWrappingContentionAsContention", handler: decided, commit: ErrTemporarilyUnavailable.WithWrap(ErrSerializationFailure), expected: ErrServerError, result: true},
		{name: "ShouldReturnAFailureWrappingDecided", handler: ErrTemporarilyUnavailable.WithWrap(ErrCIBADecided), commit: errors.New("commit failed"), expected: ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{
				Store:  &serverFailureTestClientStore{},
				Config: &Config{BackChannelAuthenticationDecisionHandlers: BackChannelAuthenticationDecisionHandlers{&serverFailureTestDecisionHandler{err: tc.handler}}},
			}

			request := NewBackChannelAuthenticationRequest()
			request.SetID("request-id")
			request.Client = &DefaultClient{ID: "client"}

			result, err := provider.failBackChannelAuthenticationPushCommit(t.Context(), request, &DefaultSession{}, tc.commit)

			require.True(t, IsOutermostError(err, tc.expected), "%v", err)
			assert.Equal(t, tc.result, result != nil)
		})
	}
}

func TestHandleAccessRequestClientAuthenticationError(t *testing.T) {
	testCases := []struct {
		name       string
		have       error
		identified bool
		skip       bool
		expected   *RFC6749Error
		asked      int
	}{
		{name: "ShouldNotAskWithoutAnError", skip: true},
		{name: "ShouldDiscardARejectionWithoutIdentificationWhenSkippable", have: ErrInvalidClient, skip: true, asked: 1},
		{name: "ShouldReturnARejectionWithIdentificationWhenSkippable", have: ErrInvalidClient, identified: true, skip: true, expected: ErrInvalidClient},
		{name: "ShouldReturnARejectionWhenNotSkippable", have: ErrInvalidClient, expected: ErrInvalidClient, asked: 1},
		{name: "ShouldReturnAFailureWithoutIdentificationWhenSkippable", have: ErrTemporarilyUnavailable, skip: true, expected: ErrTemporarilyUnavailable},
		{name: "ShouldReturnARateLimitWithoutIdentificationWhenSkippable", have: ErrTooManyRequests, skip: true, expected: ErrTooManyRequests},
		{name: "ShouldReturnAnErrorWhichIsNotAnRFC6749ErrorWhenSkippable", have: errors.New("connection reset"), skip: true, expected: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &serverFailureTestTokenHandler{skip: tc.skip}

			provider := &Fosite{Config: &Config{
				AudienceStrategy:      DefaultAudienceStrategy,
				TokenEndpointHandlers: TokenEndpointHandlers{handler},
			}}

			requester := NewAccessRequest(&DefaultSession{})

			requester.GrantTypes = Arguments{"foo"}
			requester.Client = &DefaultClient{}

			_, err := provider.handleAccessRequest(t.Context(), nil, requester, tc.have, tc.identified)

			assert.Equal(t, tc.asked, handler.asked)

			switch {
			case tc.expected != nil:
				assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
			case tc.have == nil:
				assert.NoError(t, ErrorToDebugRFC6749Error(err))
			case isServerFailure(tc.have):
				assert.ErrorIs(t, err, tc.have)
			default:
				assert.NoError(t, ErrorToDebugRFC6749Error(err))
			}
		})
	}
}

type serverFailureTestClientStore struct {
	Storage
}

type serverFailureTestCIBAStore struct {
	Storage

	stored BackChannelAuthenticationRequester
	err    error
}

func (s *serverFailureTestCIBAStore) GetCIBASessionByRequestID(_ context.Context, _ string, _ Session) (BackChannelAuthenticationRequester, error) {
	return s.stored, s.err
}

type serverFailureTestDecisionHandler struct {
	err error
}

func (h *serverFailureTestDecisionHandler) HandleBackChannelAuthenticationDecision(_ context.Context, _ BackChannelAuthenticationRequester, _ *BackChannelAuthenticationDecisionResult) error {
	return h.err
}

type serverFailureTestTokenHandler struct {
	skip  bool
	asked int
}

func (h *serverFailureTestTokenHandler) PopulateTokenEndpointResponse(_ context.Context, _ AccessRequester, _ AccessResponder) error {
	return nil
}

func (h *serverFailureTestTokenHandler) HandleTokenEndpointRequest(_ context.Context, _ AccessRequester) error {
	return nil
}

func (h *serverFailureTestTokenHandler) CanSkipClientAuth(_ context.Context, _ AccessRequester) bool {
	h.asked++

	return h.skip
}

func (h *serverFailureTestTokenHandler) CanHandleTokenEndpointRequest(_ context.Context, _ AccessRequester) bool {
	return true
}

func (h *serverFailureTestTokenHandler) GrantTypesSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTestTokenHandler) CodeChallengeMethodsSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTestTokenHandler) IDTokenSigningAlgValuesSupported(_ context.Context) []string {
	return nil
}

func (h *serverFailureTestTokenHandler) RFC8693TokenTypesSupported(_ context.Context) []string {
	return nil
}

type serverFailureTestWrapper struct {
	err error
}

func (e *serverFailureTestWrapper) Error() string {
	return "wrapped: " + e.err.Error()
}

func (e *serverFailureTestWrapper) Unwrap() error {
	return e.err
}

type serverFailureTestIntrospector struct {
	use TokenUse
	err error
}

func (i *serverFailureTestIntrospector) IntrospectToken(_ context.Context, _ string, _ TokenUse, _ AccessRequester, _ []string) (TokenUse, error) {
	return i.use, i.err
}

type serverFailureTestFetcher struct {
	jwks    *jose.JSONWebKeySet
	err     error
	refresh error
}

func (f *serverFailureTestFetcher) Resolve(_ context.Context, _ string, ignoreCache bool) (*jose.JSONWebKeySet, error) {
	if ignoreCache && f.refresh != nil {
		return nil, f.refresh
	}

	if f.err != nil {
		return nil, f.err
	}

	return f.jwks, nil
}

func serverFailureTestInterruptedBody(w http.ResponseWriter, _ *http.Request) {
	conn, buffer, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}

	_, _ = buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"keys\":")
	_ = buffer.Flush()
	_ = conn.Close()
}

func serverFailureTestStatus(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}
}

func newServerFailureTestHTTPClient() *resilient.Client {
	client := resilient.New()

	client.RetryMax = 0
	client.Logger = nil
	client.CheckRetry = func(_ context.Context, _ *http.Response, err error) (bool, error) {
		return false, err
	}

	return client
}
