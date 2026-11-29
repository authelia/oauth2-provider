// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestExchangeTokenLookupError(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected error
	}{
		{name: "ShouldAnswerServerErrorForAStorageFailure", err: errors.New("connection refused"), expected: oauth2.ErrServerError},
		{name: "ShouldAnswerServerErrorForASerializationFailure", err: oauth2.ErrSerializationFailure, expected: oauth2.ErrServerError},
		{name: "ShouldPassThroughAServerSideRFCError", err: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", err: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldPassThroughAFailureWrappingAnUnknownToken", err: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldAnswerInvalidRequestForAnUnknownToken", err: oauth2.ErrNotFound, expected: oauth2.ErrInvalidRequest},
		{name: "ShouldAnswerInvalidRequestForAWrappedUnknownToken", err: errorsx.WithStack(oauth2.ErrNotFound), expected: oauth2.ErrInvalidRequest},
		{name: "ShouldAnswerInvalidRequestForARejection", err: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidRequest},
	}

	roles := []struct {
		name string
		form string
		kind string
	}{
		{name: "Subject", form: consts.FormParameterSubjectToken, kind: consts.FormParameterSubjectTokenType},
		{name: "Actor", form: consts.FormParameterActorToken, kind: consts.FormParameterActorTokenType},
	}

	types := []struct {
		name  string
		kind  string
		store func(store rfc8693ExchangeStore, err error) *failingLookupStore
	}{
		{
			name: "AccessToken",
			kind: consts.TokenTypeRFC8693AccessToken,
			store: func(store rfc8693ExchangeStore, err error) *failingLookupStore {
				return &failingLookupStore{rfc8693ExchangeStore: store, access: err}
			},
		},
		{
			name: "RefreshToken",
			kind: consts.TokenTypeRFC8693RefreshToken,
			store: func(store rfc8693ExchangeStore, err error) *failingLookupStore {
				return &failingLookupStore{rfc8693ExchangeStore: store, refresh: err}
			},
		},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tt := range types {
			for _, role := range roles {
				for _, tc := range testCases {
					t.Run(sc.name+"/"+tt.name+"/"+role.name+"/"+tc.name, func(t *testing.T) {
						config, strategy := newBindingExchangeConfig()
						config.RefreshTokenScopes = []string{}
						config.RFC8693TokenTypes[consts.TokenTypeRFC8693RefreshToken] = &DefaultTokenType{Name: consts.TokenTypeRFC8693RefreshToken}

						store := tt.store(sc.newStore(), tc.err)

						request := newLifetimeExchangeRequest(store, consts.TokenTypeRFC8693AccessToken, "unused", consts.TokenTypeRFC8693AccessToken)
						request.Form.Set(role.form, "token")
						request.Form.Set(role.kind, tt.kind)

						var err error

						if tt.kind == consts.TokenTypeRFC8693AccessToken {
							err = newLifetimeAccessTokenHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), request)
						} else {
							request.Form.Set(consts.FormParameterSubjectTokenType, consts.TokenTypeRFC8693RefreshToken)
							request.Form.Set(role.kind, tt.kind)
							err = newLifetimeRefreshTokenHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), request)
						}

						assert.ErrorIs(t, err, tc.expected)

						if !errors.Is(tc.expected, oauth2.ErrInvalidRequest) {
							assert.NotErrorIs(t, err, oauth2.ErrInvalidRequest)
						}
					})
				}
			}
		}
	}
}

func TestCustomJWTMarkError(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected error
	}{
		{name: "ShouldAnswerInvalidRequestForAKnownJTI", err: oauth2.ErrJTIKnown, expected: oauth2.ErrInvalidRequest},
		{name: "ShouldAnswerInvalidRequestForAWrappedKnownJTI", err: errorsx.WithStack(oauth2.ErrJTIKnown), expected: oauth2.ErrInvalidRequest},
		{name: "ShouldAnswerServerErrorForAStorageFailure", err: errors.New("connection refused"), expected: oauth2.ErrServerError},
		{name: "ShouldAnswerServerErrorForASerializationFailure", err: oauth2.ErrSerializationFailure, expected: oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCustomJWTConsumeFixture(t, true)
			f.access.Storage = &failingJTIStore{Storage: f.exchange, err: tc.err}

			request := f.request(url.Values{
				consts.FormParameterSubjectTokenType: {"urn:spec:jwt"},
				consts.FormParameterSubjectToken:     {f.token(t, uuid.New().String())},
			})

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.handle(t, request)))

			response := oauth2.NewAccessResponse()

			assert.ErrorIs(t, f.populate(t, request, response), tc.expected)
			assert.Empty(t, response.GetAccessToken())
			assert.Empty(t, f.store.AccessTokens)
		})
	}
}

func TestExchangeWithoutJTIValidationSkipsTheJTIStore(t *testing.T) {
	testCases := []struct {
		name      string
		requested string
		rotate    bool
	}{
		{name: "ShouldIssueAnAccessTokenWithARefreshToken", requested: consts.TokenTypeRFC8693AccessToken},
		{name: "ShouldIssueAnAccessTokenRotatingTheSubjectRefreshToken", requested: consts.TokenTypeRFC8693AccessToken, rotate: true},
		{name: "ShouldIssueARefreshTokenRotatingTheSubjectRefreshToken", requested: consts.TokenTypeRFC8693RefreshToken, rotate: true},
	}

	for _, sc := range bindingExchangeStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				f := newRefreshSubjectGrantFixture(t, sc.newStore(), true)
				f.client.TokenExchangeRefreshTokenRotationOverride = true
				f.client.TokenExchangeRefreshTokenRotation = tc.rotate

				// No presented token type sets ValidateJTI, so there is no 'jti' to mark.
				failing := &failingJTIStore{Storage: f.store, err: errors.New("connection refused")}

				f.access.Storage = failing
				f.refresh.Storage = failing

				subject := f.mint(t)

				request := f.request(t, subject, tc.requested)

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(f.refresh.HandleTokenEndpointRequest(t.Context(), request)))

				var handler oauth2.TokenEndpointHandler = f.access
				if tc.requested == consts.TokenTypeRFC8693RefreshToken {
					handler = f.refresh
				}

				response := oauth2.NewAccessResponse()

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), request, response)))

				refresh := response.GetAccessToken()

				if tc.requested == consts.TokenTypeRFC8693AccessToken {
					_, err := f.store.GetAccessTokenSession(t.Context(), f.strategy.AccessTokenSignature(t.Context(), response.GetAccessToken()), NewDefaultSession())
					require.NoError(t, err)

					refresh, _ = response.GetExtra(consts.FormParameterRefreshToken).(string)
				}

				require.NotEmpty(t, refresh)

				_, err := f.store.GetRefreshTokenSession(t.Context(), f.strategy.RefreshTokenSignature(t.Context(), refresh), NewDefaultSession())
				require.NoError(t, err)

				_, err = f.store.GetRefreshTokenSession(t.Context(), f.strategy.RefreshTokenSignature(t.Context(), subject), NewDefaultSession())

				if tc.rotate {
					assert.ErrorIs(t, err, oauth2.ErrInactiveToken)
				} else {
					assert.NoError(t, err)
				}
			})
		}
	}
}

func TestCustomJWTSubjectLookupError(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected error
		hint     string
	}{
		{name: "ShouldAnswerServerErrorForAStorageFailure", err: errors.New("connection refused"), expected: oauth2.ErrServerError},
		{name: "ShouldAnswerServerErrorForASerializationFailure", err: oauth2.ErrSerializationFailure, expected: oauth2.ErrServerError},
		{name: "ShouldPassThroughAServerSideRFCError", err: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", err: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldPassThroughAFailureWrappingAnUnknownToken", err: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldAnswerInvalidRequestForAnUnknownSubject", err: oauth2.ErrNotFound, expected: oauth2.ErrInvalidRequest, hint: "The 'subject_token' does not identify a subject."},
		{name: "ShouldKeepARejection", err: oauth2.ErrInvalidRequest.WithHint("No subject found."), expected: oauth2.ErrInvalidRequest, hint: "No subject found."},
		{name: "ShouldAnswerInvalidRequestForACustomUnknownSubject", err: customNotFoundError{}, expected: oauth2.ErrInvalidRequest, hint: "The 'subject_token' does not identify a subject."},
		{name: "ShouldKeepAServerErrorWrappingACustomUnknownSubject", err: oauth2.ErrServerError.WithWrap(customNotFoundError{}), expected: oauth2.ErrServerError},
		{name: "ShouldKeepARejectionAsAValue", err: *oauth2.ErrInvalidRequest.WithHint("No subject found."), expected: oauth2.ErrInvalidRequest, hint: "No subject found."},
		{name: "ShouldKeepAWrappedRejectionAsAValue", err: errorsx.WithStack(*oauth2.ErrAccessDenied), expected: oauth2.ErrAccessDenied},
		{name: "ShouldAnswerInvalidRequestForAnUnknownSubjectAsAValue", err: *oauth2.ErrNotFound, expected: oauth2.ErrInvalidRequest, hint: "The 'subject_token' does not identify a subject."},
		{name: "ShouldPassThroughAServerSideRFCErrorAsAValue", err: *oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldKeepAnOuterValueWrappingAnUnknownSubject", err: *oauth2.ErrAccessDenied.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrAccessDenied},
		{name: "ShouldKeepAnOuterPointerWrappingAValue", err: oauth2.ErrAccessDenied.WithWrap(*oauth2.ErrNotFound), expected: oauth2.ErrAccessDenied},
		{name: "ShouldUseTheFirstRFCErrorOfAJoinedError", err: errors.Join(errors.New("first"), *oauth2.ErrAccessDenied, oauth2.ErrNotFound), expected: oauth2.ErrAccessDenied},
		{name: "ShouldUseACustomAsMethod", err: customRFCError{err: oauth2.ErrAccessDenied}, expected: oauth2.ErrAccessDenied},
		{name: "ShouldUseAWrappedCustomAsMethod", err: errorsx.WithStack(customRFCError{err: oauth2.ErrAccessDenied}), expected: oauth2.ErrAccessDenied},
		{name: "ShouldKeepAnOuterErrorOverACustomAsMethod", err: oauth2.ErrAccessDenied.WithWrap(customRFCError{err: oauth2.ErrNotFound}), expected: oauth2.ErrAccessDenied},
		{name: "ShouldAnswerServerErrorForACustomAsMethodWithoutAMatch", err: customRFCError{}, expected: oauth2.ErrServerError},
		{name: "ShouldNotReportAnUnknownRequest", err: oauth2.ErrUnknownRequest, expected: oauth2.ErrServerError},
		{name: "ShouldKeepARefusalWrappingAnUnknownRequest", err: oauth2.ErrAccessDenied.WithWrap(oauth2.ErrUnknownRequest), expected: oauth2.ErrAccessDenied},
		{name: "ShouldPassThroughAFailureWrappingAnUnknownRequest", err: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrUnknownRequest), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotReportAnUnknownRequestWrappingAnotherError", err: oauth2.ErrUnknownRequest.WithWrap(oauth2.ErrAccessDenied), expected: oauth2.ErrServerError},
		{name: "ShouldNotReportAnUnknownRequestAsAValue", err: *oauth2.ErrUnknownRequest, expected: oauth2.ErrServerError},
		{name: "ShouldAnswerServerErrorForADecodeError", err: base64.CorruptInputError(1), expected: oauth2.ErrServerError},
		{name: "ShouldKeepAServerErrorWrappingAnUnknownSubject", err: oauth2.ErrServerError.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrServerError},
		{name: "ShouldKeepARefusalWrappingAnUnknownSubject", err: oauth2.ErrAccessDenied.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrAccessDenied},
		{name: "ShouldAnswerInvalidRequestForAWrappedUnknownSubject", err: errorsx.WithStack(oauth2.ErrNotFound), expected: oauth2.ErrInvalidRequest, hint: "The 'subject_token' does not identify a subject."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCustomJWTConsumeFixture(t, false)
			f.custom.Storage = &failingSubjectStore{MemoryStore: f.store, err: tc.err}

			request := f.request(url.Values{
				consts.FormParameterSubjectTokenType: {"urn:spec:jwt"},
				consts.FormParameterSubjectToken:     {f.token(t, uuid.New().String())},
			})

			err := f.custom.HandleTokenEndpointRequest(t.Context(), request)

			require.ErrorIs(t, err, tc.expected)
			assert.Equal(t, tc.expected.(*oauth2.RFC6749Error).ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)
			assert.False(t, oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest))
			assert.Nil(t, request.GetSession().(*DefaultSession).GetSubjectToken())

			if tc.hint != "" {
				assert.Equal(t, tc.hint, oauth2.ErrorToRFC6749Error(err).HintField)
			}
		})
	}
}

func TestCustomJWTSubjectLookupErrorKeepsTheStorageCause(t *testing.T) {
	cause := errors.New("connection refused")

	f := newCustomJWTConsumeFixture(t, false)
	f.custom.Storage = &failingSubjectStore{MemoryStore: f.store, err: cause}

	err := f.custom.HandleTokenEndpointRequest(t.Context(), f.request(url.Values{
		consts.FormParameterSubjectTokenType: {"urn:spec:jwt"},
		consts.FormParameterSubjectToken:     {f.token(t, uuid.New().String())},
	}))

	require.ErrorIs(t, err, oauth2.ErrServerError)
	assert.ErrorIs(t, err, cause)
	assert.Contains(t, oauth2.ErrorToRFC6749Error(err).DebugField, cause.Error())
}

type customRFCError struct {
	err *oauth2.RFC6749Error
}

func (e customRFCError) Error() string {
	return "the subject could not be resolved"
}

func (e customRFCError) As(target any) bool {
	rfc, ok := target.(**oauth2.RFC6749Error)
	if !ok || e.err == nil {
		return false
	}

	*rfc = e.err

	return true
}

type customNotFoundError struct{}

func (customNotFoundError) Error() string {
	return "the subject does not exist"
}

func (customNotFoundError) Is(target error) bool {
	return target == oauth2.ErrNotFound //nolint:errorlint
}

type failingSubjectStore struct {
	*storage.MemoryStore

	err error
}

func (s *failingSubjectStore) GetSubjectForTokenExchange(_ context.Context, _ oauth2.Requester, _ map[string]any) (string, error) {
	return "", s.err
}

type failingLookupStore struct {
	rfc8693ExchangeStore

	access, refresh error
}

func (s *failingLookupStore) GetAccessTokenSession(_ context.Context, _ string, _ oauth2.Session) (oauth2.Requester, error) {
	return nil, s.access
}

func (s *failingLookupStore) GetRefreshTokenSession(_ context.Context, _ string, _ oauth2.Session) (oauth2.Requester, error) {
	return nil, s.refresh
}

type failingJTIStore struct {
	Storage

	err error
}

func (s *failingJTIStore) SetTokenExchangeCustomJWTs(_ context.Context, _ []oauth2.TokenExchangeCustomJWT) error {
	return s.err
}
