// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestTokenExchangeRefreshTokenSubjectDoesNotRevokeOnAFailureWrappingASentinel(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		setup    func(store *faultExchangeStore)
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{
			name:     "ShouldRevokeWhenTheSubjectIsInactive",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(1, oauth2.ErrInactiveToken) },
			expected: oauth2.ErrInvalidRequest,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenASubjectFailureWrapsInactive",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(1, failure(oauth2.ErrInactiveToken)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenASubjectFailureWrapsNotFound",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(1, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenTheSubjectLookupIsRateLimited",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(1, oauth2.ErrTooManyRequests) },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldRevokeWhenTheReadBeforeRotationIsInactive",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(2, oauth2.ErrInactiveToken) },
			expected: oauth2.ErrInvalidRequest,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenTheReadBeforeRotationFailureWrapsInactive",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(2, failure(oauth2.ErrInactiveToken)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenTheReadBeforeRotationFailureWrapsNotFound",
			setup:    func(store *faultExchangeStore) { store.refreshFrom(2, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldRevokeWhenTheRotationIsInactive",
			setup:    func(store *faultExchangeStore) { store.rotate = oauth2.ErrInactiveToken },
			expected: oauth2.ErrInvalidRequest,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenTheRotationFailureWrapsInactive",
			setup:    func(store *faultExchangeStore) { store.rotate = failure(oauth2.ErrInactiveToken) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenTheRotationFailureWrapsNotFound",
			setup:    func(store *faultExchangeStore) { store.rotate = failure(oauth2.ErrNotFound) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotReadAFailureWrappingASerializationFailureAsContention",
			setup:    func(store *faultExchangeStore) { store.rotate = failure(oauth2.ErrSerializationFailure) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughARotationFailureHeldAsAValue",
			setup:    func(store *faultExchangeStore) { store.rotate = *oauth2.ErrTemporarilyUnavailable },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughATransactionFailure",
			setup:    func(store *faultExchangeStore) { store.begin = oauth2.ErrTooManyRequests },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldReportATransactionErrorWhichIsNotAnRFC6749Error",
			setup:    func(store *faultExchangeStore) { store.begin = errors.New("connection reset") },
			expected: oauth2.ErrServerError,
		},
		{
			name: "ShouldNotReadAgainWhenAFailureWrapsContention",
			setup: func(store *faultExchangeStore) {
				store.rotate = failure(oauth2.ErrSerializationFailure)
				store.refreshFrom(3, oauth2.ErrInactiveToken)
			},
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name: "ShouldRevokeWhenTheReadAfterContentionIsInactive",
			setup: func(store *faultExchangeStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrInactiveToken)
			},
			expected: oauth2.ErrInvalidRequest,
			revoked:  true,
		},
		{
			name:     "ShouldAnswerContentionWhenTheReadAfterContentionFindsTheToken",
			setup:    func(store *faultExchangeStore) { store.rotate = oauth2.ErrSerializationFailure },
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name: "ShouldAnswerContentionWhenTheReadAfterContentionIsNotFound",
			setup: func(store *faultExchangeStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrNotFound)
			},
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name: "ShouldAnswerContentionWhenTheReadAfterContentionIsContended",
			setup: func(store *faultExchangeStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrSerializationFailure)
			},
			expected: oauth2.ErrInvalidRequest,
		},
		{
			name: "ShouldPassThroughARateLimitedReadAfterContention",
			setup: func(store *faultExchangeStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrTooManyRequests)
			},
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name: "ShouldNotRevokeWhenTheReadAfterContentionFailureWrapsInactive",
			setup: func(store *faultExchangeStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, failure(oauth2.ErrInactiveToken))
			},
			expected: oauth2.ErrTemporarilyUnavailable,
		},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tokenType := range []string{consts.TokenTypeRFC8693AccessToken, consts.TokenTypeRFC8693RefreshToken} {
			for _, tc := range testCases {
				t.Run(sc.name+"/"+tokenType+"/"+tc.name, func(t *testing.T) {
					f := newRotationFixture(t, sc.newStore())

					store := &faultExchangeStore{rfc8693ExchangeStore: f.store}

					f.access.Storage, f.access.TokenRevocationStorage = store, store
					f.refresh.Storage, f.refresh.TokenRevocationStorage = store, store

					tc.setup(store)

					_, err := f.exchange(t, tokenType)

					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
					assert.Equal(t, tc.revoked, store.revocations > 0)
				})
			}
		}
	}
}

func TestTokenExchangeWithoutRotationPassesAStoreFailureThrough(t *testing.T) {
	testCases := []struct {
		name     string
		setup    func(store *faultExchangeStore)
		expected *oauth2.RFC6749Error
	}{
		{"ShouldPassThroughATransactionFailure", func(store *faultExchangeStore) { store.begin = oauth2.ErrTemporarilyUnavailable }, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportATransactionErrorWhichIsNotAnRFC6749Error", func(store *faultExchangeStore) { store.begin = errors.New("connection reset") }, oauth2.ErrServerError},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				f := newRotationFixture(t, sc.newStore())

				f.config.DisableRefreshTokenRotation = true

				store := &faultExchangeStore{rfc8693ExchangeStore: f.store}

				f.access.Storage, f.access.TokenRevocationStorage = store, store
				f.refresh.Storage, f.refresh.TokenRevocationStorage = store, store

				tc.setup(store)

				_, err := f.exchange(t, consts.TokenTypeRFC8693AccessToken)

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	}
}

func TestCustomJWTMarkErrorOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAnswerInvalidRequestForAKnownJTI", oauth2.ErrJTIKnown, oauth2.ErrInvalidRequest},
		{"ShouldAnswerInvalidRequestForAJoinedKnownJTI", errors.Join(errors.New("insert"), oauth2.ErrJTIKnown), oauth2.ErrInvalidRequest},
		{"ShouldPassThroughAFailureWrappingAKnownJTI", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrJTIKnown), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldAnswerServerErrorForAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCustomJWTConsumeFixture(t, true)
			f.access.Storage = &failingJTIStore{Storage: f.exchange, err: tc.have}

			request := f.request(url.Values{
				consts.FormParameterSubjectTokenType: {"urn:spec:jwt"},
				consts.FormParameterSubjectToken:     {f.token(t, uuid.New().String())},
			})

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.handle(t, request)))

			err := f.populate(t, request, oauth2.NewAccessResponse())

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestExchangeOwnerLookupReportsServerFailures(t *testing.T) {
	const id = "https://client.example.com/cimd.json"

	rebuilt := &oauth2.DefaultClient{
		ID:         id,
		GrantTypes: []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:     []string{consts.ScopeOpenID, consts.ScopeOffline},
	}

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRefuseAClientWhichCanNotBeResolved", oauth2.ErrInvalidClient, oauth2.ErrInvalidRequest},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWrappingTemporarilyUnavailable", oauth2.ErrServerError.WithWrap(oauth2.ErrTemporarilyUnavailable), oauth2.ErrServerError},
		{"ShouldReportAServerError", oauth2.ErrServerError.WithDebug("record store"), oauth2.ErrServerError},
		{"ShouldReportARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)

			cfg.ClientIDMetadataDocumentResolver = &documentResolver{err: tc.have}
			cfg.Issuer = "https://as.example.com"

			request := newExchangeRequest(t, newConfidentialClient(), newSpecSession("alice"), url.Values{
				consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
				consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, rebuilt, "alice", consts.ScopeOpenID)},
			})

			err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), request)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestCustomJWTOwnerLookupReportsServerFailures(t *testing.T) {
	const id = "https://client.example.com/cimd.json"

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRefuseAnUnknownClient", oauth2.ErrNotFound, oauth2.ErrInvalidRequest},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWrappingNotFound", oauth2.ErrServerError.WithWrap(oauth2.ErrNotFound), oauth2.ErrServerError},
		{"ShouldReportARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newSpecConfig(t)
			store := storage.NewExampleStore()

			request := newExchangeRequest(t, store.Clients["my-client"], newSpecSession("peter"), url.Values{
				consts.FormParameterSubjectToken: {signCustomJWTWithKey(t, key, jwt.MapClaims{
					consts.ClaimIssuer:           "https://as.example.com",
					consts.ClaimSubject:          "peter",
					"subject":                    "peter",
					consts.ClaimExpirationTime:   time.Now().Add(time.Minute).Unix(),
					consts.ClaimIssuedAt:         time.Now().Unix(),
					consts.ClaimAudience:         []string{"my-client"},
					consts.ClaimClientIdentifier: id,
				})},
				consts.FormParameterSubjectTokenType:   {"urn:spec:jwt"},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
			})

			handler := &CustomJWTTypeHandler{
				Config:   config,
				Strategy: &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)},
				Storage:  &faultClientStore{MemoryStore: store, id: id, err: tc.have},
			}

			err := handler.HandleTokenEndpointRequest(t.Context(), request)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestIDJAGRequestRefreshTokenSubjectAudienceAliasOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAcceptWhenNoRelationshipIsFound", oauth2.ErrNotFound, nil},
		{"ShouldReportAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)
			cfg.RFC8693TokenTypes[consts.TokenTypeRFC8693IDJAG] = &DefaultTokenType{Name: consts.TokenTypeRFC8693IDJAG}
			cfg.Issuer = idjagAudience

			handler := newRefreshTokenTypeHandler(cfg, store, strategy)
			handler.Storage = &faultRelationshipStore{MemoryStore: store, err: tc.have}

			client := newIDJAGRegisteredClient()

			request := newExchangeRequest(t, client, newSpecSession(idjagSubject), url.Values{
				consts.FormParameterSubjectToken:       {createIDJAGRefreshToken(t, strategy, store, client, []string{idjagScope}, []string{idjagAudience}, nil)},
				consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693RefreshToken},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693IDJAG},
			})
			request.RequestedScope = oauth2.Arguments{idjagScope}
			request.RequestedAudience = oauth2.Arguments{"urn:example:alias"}

			err := handler.HandleTokenEndpointRequest(t.Context(), request)

			if tc.expected == nil {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestCustomJWTIssueDoesNotDiscloseTheKeySetLocation(t *testing.T) {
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
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

			t.Cleanup(server.Close)

			parsed, err := url.Parse(server.URL)
			require.NoError(t, err)

			f := newCustomJWTConsumeFixture(t, false)

			client := retryablehttp.NewClient()

			client.RetryMax = 0
			client.Logger = nil
			client.CheckRetry = func(_ context.Context, _ *http.Response, err error) (bool, error) { return false, err }

			f.config.JWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(client))
			f.config.DisableSpecialUseAddressGuard = true

			request := f.request(url.Values{
				consts.FormParameterSubjectTokenType:   {"urn:spec:jwt"},
				consts.FormParameterSubjectToken:       {f.token(t, uuid.New().String())},
				consts.FormParameterRequestedTokenType: {"urn:spec:jwt"},
			})

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.handle(t, request)))

			registered := f.client.(*oauth2.DefaultRegisteredClient)

			registered.JSONWebKeysURI = server.URL + "/secret/internal/path"
			registered.IDTokenEncryptedResponseAlg = string(jose.RSA_OAEP_256)
			registered.IDTokenEncryptedResponseEnc = string(jose.A256GCM)

			err = f.populate(t, request, oauth2.NewAccessResponse())

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))

			rfc := oauth2.ErrorToRFC6749Error(err)

			rw := httptest.NewRecorder()

			(&oauth2.Fosite{Config: f.config}).WriteAccessError(t.Context(), rw, nil, err)

			assert.Equal(t, tc.expected.CodeField, rw.Code)
			assert.Equal(t, "The JSON Web Key Set of the client could not be retrieved.", rfc.HintField)

			exposed := []string{rw.Body.String(), rfc.HintField, rfc.GetDescription()}

			for name, values := range rw.Header() {
				exposed = append(exposed, name)
				exposed = append(exposed, values...)
			}

			for _, value := range exposed {
				for _, disclosure := range []string{parsed.Host, parsed.Hostname(), ":" + parsed.Port(), "/secret/internal/path", "http://"} {
					assert.NotContains(t, value, disclosure)
				}
			}
		})
	}
}

func TestTxnTokenSelfSignedKeySetFetchFailure(t *testing.T) {
	testCases := []struct {
		name     string
		status   int
		expected *oauth2.RFC6749Error
	}{
		{"ShouldReportServiceUnavailableAsTemporarilyUnavailable", http.StatusServiceUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportTooManyRequestsAsTemporarilyUnavailable", http.StatusTooManyRequests, oauth2.ErrTemporarilyUnavailable},
		{"ShouldRejectWhenTheKeySetIsNotFound", http.StatusNotFound, oauth2.ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTxnSubjectFixture(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))

			t.Cleanup(server.Close)

			parsed, err := url.Parse(server.URL)
			require.NoError(t, err)

			httpClient := retryablehttp.NewClient()

			httpClient.RetryMax = 0
			httpClient.Logger = nil
			httpClient.CheckRetry = func(_ context.Context, _ *http.Response, err error) (bool, error) { return false, err }

			f.config.DisableSpecialUseAddressGuard = true
			f.config.JWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(httpClient))

			client := f.uriClient()
			client.JSONWebKeysURI = server.URL + "/secret/internal/path"

			_, err = f.exchange(t, client, consts.TokenTypeRFC8693SelfSigned, f.selfSigned(t, selfSignedClaims(), nil))

			require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))

			rfc := oauth2.ErrorToRFC6749Error(err)

			rw := httptest.NewRecorder()

			(&oauth2.Fosite{Config: f.config}).WriteAccessError(t.Context(), rw, nil, err)

			assert.Equal(t, tc.expected.CodeField, rw.Code)

			if tc.expected == oauth2.ErrTemporarilyUnavailable {
				assert.Equal(t, "The JSON Web Key Set of the client could not be retrieved.", rfc.HintField)
			}

			for _, value := range []string{rw.Body.String(), rfc.HintField, rfc.GetDescription()} {
				for _, disclosure := range []string{parsed.Host, parsed.Hostname(), ":" + parsed.Port(), "/secret/internal/path", "http://"} {
					assert.NotContains(t, value, disclosure)
				}
			}
		})
	}
}

type faultExchangeStore struct {
	rfc8693ExchangeStore

	refresh func(call int, request oauth2.Requester, err error) (oauth2.Requester, error)
	rotate  error
	begin   error

	refreshCalls int
	revocations  int
}

func (s *faultExchangeStore) refreshFrom(call int, err error) {
	s.refresh = func(current int, request oauth2.Requester, actual error) (oauth2.Requester, error) {
		if current < call {
			return request, actual
		}

		return request, err
	}
}

func (s *faultExchangeStore) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	s.refreshCalls++

	request, err := s.rfc8693ExchangeStore.GetRefreshTokenSession(ctx, signature, session)

	if s.refresh != nil {
		return s.refresh(s.refreshCalls, request, err)
	}

	return request, err
}

func (s *faultExchangeStore) RotateRefreshToken(ctx context.Context, requestID, signature string) error {
	if s.rotate != nil {
		return s.rotate
	}

	return s.rfc8693ExchangeStore.RotateRefreshToken(ctx, requestID, signature)
}

func (s *faultExchangeStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	s.revocations++

	return s.rfc8693ExchangeStore.RevokeRefreshToken(ctx, requestID)
}

func (s *faultExchangeStore) RevokeAccessToken(ctx context.Context, requestID string) error {
	s.revocations++

	return s.rfc8693ExchangeStore.RevokeAccessToken(ctx, requestID)
}

func (s *faultExchangeStore) BeginTX(ctx context.Context) (context.Context, error) {
	return ctx, s.begin
}

func (s *faultExchangeStore) Commit(_ context.Context) error {
	return nil
}

func (s *faultExchangeStore) Rollback(_ context.Context) error {
	return nil
}

type faultClientStore struct {
	*storage.MemoryStore

	id  string
	err error
}

func (s *faultClientStore) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	if id == s.id {
		return nil, s.err
	}

	return s.MemoryStore.GetClient(ctx, id)
}

type faultRelationshipStore struct {
	*storage.MemoryStore

	err error
}

func (s *faultRelationshipStore) GetIDJAGRelationship(_ context.Context, _ oauth2.AccessRequester, _ string) (*oauth2.IDJAGRelationship, error) {
	return nil, s.err
}
