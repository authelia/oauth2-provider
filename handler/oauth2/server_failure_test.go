// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestIsTokenRejectionOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected bool
	}{
		{"ShouldNotRejectNil", nil, false},
		{"ShouldRejectACorruptToken", base64.CorruptInputError(1), true},
		{"ShouldRejectAnExpiredToken", oauth2.ErrTokenExpired, true},
		{"ShouldRejectAValueError", *oauth2.ErrTokenExpired, true},
		{"ShouldRejectAJoinedRejection", errors.Join(errors.New("validate"), oauth2.ErrTokenSignatureMismatch), true},
		{"ShouldNotRejectAServerError", oauth2.ErrServerError, false},
		{"ShouldNotRejectAValueServerError", *oauth2.ErrServerError, false},
		{"ShouldNotRejectTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, false},
		{"ShouldNotRejectARateLimit", oauth2.ErrTooManyRequests, false},
		{"ShouldNotRejectAFailureWrappingARejection", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrTokenExpired), false},
		{"ShouldNotRejectAFailureWrappingACorruptToken", oauth2.ErrServerError.WithWrap(base64.CorruptInputError(1)), false},
		{"ShouldNotRejectAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsTokenRejection(tc.have))
		})
	}
}

func TestIsIntactToken(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected bool
	}{
		{"ShouldBeIntactWhenValid", nil, true},
		{"ShouldBeIntactWhenExpired", oauth2.ErrTokenExpired.WithDebug("expired"), true},
		{"ShouldBeIntactWhenTheDeviceCodeExpired", oauth2.ErrDeviceExpiredToken, true},
		{"ShouldBeIntactWhenAnExpiryIsJoined", errors.Join(errors.New("validate"), oauth2.ErrTokenExpired), true},
		{"ShouldNotBeIntactWhenTheSignatureMismatches", oauth2.ErrTokenSignatureMismatch, false},
		{"ShouldNotBeIntactWhenAFailureWrapsAnExpiry", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrTokenExpired), false},
		{"ShouldNotBeIntactWhenARejectionWrapsAnExpiry", oauth2.ErrTokenSignatureMismatch.WithWrap(oauth2.ErrDeviceExpiredToken), false},
		{"ShouldNotBeIntactWhenNotAnRFC6749Error", errors.New("connection reset"), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsIntactToken(tc.have))
		})
	}
}

func TestIsInvalidatedCode(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected bool
	}{
		{"ShouldMatchAnInvalidatedAuthorizeCode", oauth2.ErrInvalidatedAuthorizeCode, true},
		{"ShouldMatchAnInvalidatedDeviceCode", oauth2.ErrInvalidatedDeviceCode, true},
		{"ShouldMatchAnInvalidatedCIBASession", oauth2.ErrInvalidatedCIBASession, true},
		{"ShouldMatchAJoinedSentinel", errors.Join(errors.New("lookup"), oauth2.ErrInvalidatedDeviceCode), true},
		{"ShouldNotMatchAFailureWrappingTheSentinel", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInvalidatedDeviceCode), false},
		{"ShouldNotMatchARateLimitWrappingTheSentinel", oauth2.ErrTooManyRequests.WithWrap(oauth2.ErrInvalidatedCIBASession), false},
		{"ShouldNotMatchNotFound", oauth2.ErrNotFound, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, isInvalidatedCode(tc.have))
		})
	}
}

func TestRefreshTokenGrantHandlerClassifiesLookupFailures(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		validate error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldRevokeWhenInactive", have: oauth2.ErrInactiveToken, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldRejectWhenNotFound", have: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldNotRevokeWhenAFailureWrapsInactive", have: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInactiveToken), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRejectWhenAFailureWrapsNotFound", have: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughTemporarilyUnavailable", have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), expected: oauth2.ErrServerError},
		{name: "ShouldRejectWhenValidationRejects", validate: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAValidationFailure", validate: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAValidationRateLimit", validate: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAValidationErrorWhichIsNotAnRFC6749Error", validate: errors.New("hmac unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldPassThroughAValidationFailureOfAnInactiveToken", have: oauth2.ErrInactiveToken, validate: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				f := newFaultRefreshFixture(t, s.new(), false)

				if tc.have != nil {
					f.store.refresh = func(_ int, request oauth2.Requester, _ error) (oauth2.Requester, error) {
						return request, tc.have
					}
				}

				if tc.validate != nil {
					f.handler.RefreshTokenStrategy = &faultRefreshTokenStrategy{RefreshTokenStrategy: &hmacshaStrategy, err: tc.validate}
				}

				err := f.handler.HandleTokenEndpointRequest(t.Context(), f.request())

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, f.store.revocations > 0)
			})
		}
	}
}

func TestRevokeRequestTokens(t *testing.T) {
	testCases := []struct {
		name     string
		access   error
		refresh  error
		expected *oauth2.RFC6749Error
		contains []string
		revoked  int
	}{
		{name: "ShouldRevoke", revoked: 2},
		{name: "ShouldAcceptARequestWithoutTokens", access: oauth2.ErrNotFound, refresh: oauth2.ErrNotFound},
		{name: "ShouldReportTheAccessTokenFailure", revoked: 1, access: errors.New("connection reset"), expected: oauth2.ErrServerError, contains: []string{"access tokens: connection reset"}},
		{name: "ShouldReportTheRefreshTokenFailure", revoked: 1, refresh: errors.New("connection reset"), expected: oauth2.ErrServerError, contains: []string{"refresh tokens: connection reset"}},
		{name: "ShouldReportBothFailures", access: errors.New("first"), refresh: errors.New("second"), expected: oauth2.ErrServerError, contains: []string{"access tokens: first", "refresh tokens: second"}},
		{name: "ShouldPassThroughATemporaryFailure", revoked: 1, access: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAFailureWhichWrapsNotFound", revoked: 1, access: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &faultStore{serializationStorage: storage.NewMemoryStore(), revokeAccess: tc.access, revokeRefresh: tc.refresh}

			err := RevokeRequestTokens(t.Context(), store, "request")
			replay := revokeCodeGrant(t.Context(), store, "request")

			assert.Equal(t, 2*tc.revoked, store.revocations)

			if tc.expected == nil {
				require.NoError(t, err)
				assert.True(t, oauth2.IsOutermostError(replay, oauth2.ErrInvalidGrant), "%v", replay)
				assert.Equal(t, "The authorization code has already been used.", oauth2.ErrorToRFC6749Error(replay).HintField)

				return
			}

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			assert.True(t, oauth2.IsOutermostError(replay, tc.expected), "%v", replay)

			for _, expected := range tc.contains {
				assert.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), expected)
			}
		})
	}
}

func TestRefreshTokenGrantHandlerClassifiesRotationFailures(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		disabled bool
		setup    func(store *faultStore)
		expected *oauth2.RFC6749Error
		revoked  bool
		reads    int
	}{
		{
			name:     "ShouldRevokeWhenTheReadIsInactive",
			setup:    func(store *faultStore) { store.refreshFrom(2, oauth2.ErrInactiveToken) },
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenTheReadFailureWrapsInactive",
			setup:    func(store *faultStore) { store.refreshFrom(2, failure(oauth2.ErrInactiveToken)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenTheReadFailureWrapsNotFound",
			setup:    func(store *faultStore) { store.refreshFrom(2, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldRevokeWhenTheRotationIsInactive",
			setup:    func(store *faultStore) { store.rotate = oauth2.ErrInactiveToken },
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenTheRotationFailureWrapsInactive",
			setup:    func(store *faultStore) { store.rotate = failure(oauth2.ErrInactiveToken) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenTheRotationFailureWrapsNotFound",
			setup:    func(store *faultStore) { store.rotate = failure(oauth2.ErrNotFound) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughARotationRateLimit",
			setup:    func(store *faultStore) { store.rotate = oauth2.ErrTooManyRequests },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldReportARotationErrorWhichIsNotAnRFC6749Error",
			setup:    func(store *faultStore) { store.rotate = errors.New("connection reset") },
			expected: oauth2.ErrServerError,
		},
		{
			name:     "ShouldNotReadAFailureWrappingASerializationFailureAsContention",
			setup:    func(store *faultStore) { store.rotate = failure(oauth2.ErrSerializationFailure) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name: "ShouldNotReadAgainWhenAFailureWrapsContention",
			setup: func(store *faultStore) {
				store.rotate = failure(oauth2.ErrSerializationFailure)
				store.refreshFrom(3, oauth2.ErrInactiveToken)
			},
			expected: oauth2.ErrTemporarilyUnavailable,
			reads:    2,
		},
		{
			name:     "ShouldAnswerContentionWhenTheReadAfterContentionFindsTheToken",
			setup:    func(store *faultStore) { store.rotate = oauth2.ErrSerializationFailure },
			expected: oauth2.ErrInvalidRequest,
			reads:    3,
		},
		{
			name: "ShouldAnswerContentionWhenTheReadAfterContentionIsNotFound",
			setup: func(store *faultStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrNotFound)
			},
			expected: oauth2.ErrInvalidRequest,
			reads:    3,
		},
		{
			name: "ShouldAnswerContentionWhenTheReadAfterContentionIsContended",
			setup: func(store *faultStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrSerializationFailure)
			},
			expected: oauth2.ErrInvalidRequest,
			reads:    3,
		},
		{
			name: "ShouldPassThroughARateLimitedReadAfterContention",
			setup: func(store *faultStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrTooManyRequests)
			},
			expected: oauth2.ErrTooManyRequests,
			reads:    3,
		},
		{
			name: "ShouldNotRevokeWhenTheReadAfterContentionFailureWrapsInactive",
			setup: func(store *faultStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, failure(oauth2.ErrInactiveToken))
			},
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name: "ShouldRevokeWhenTheReadAfterContentionIsInactive",
			setup: func(store *faultStore) {
				store.rotate = oauth2.ErrSerializationFailure
				store.refreshFrom(3, oauth2.ErrInactiveToken)
			},
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldRejectWithoutRotationWhenTheReadIsInactive",
			disabled: true,
			setup:    func(store *faultStore) { store.refreshFrom(2, oauth2.ErrInactiveToken) },
			expected: oauth2.ErrInvalidGrant,
		},
		{
			name:     "ShouldNotRejectWithoutRotationWhenTheReadFailureWrapsInactive",
			disabled: true,
			setup:    func(store *faultStore) { store.refreshFrom(2, failure(oauth2.ErrInactiveToken)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWithoutRotationWhenTheReadFailureWrapsNotFound",
			disabled: true,
			setup:    func(store *faultStore) { store.refreshFrom(2, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotSwallowWithoutRotationARevocationFailureWrappingNotFound",
			disabled: true,
			setup:    func(store *faultStore) { store.revokeAccess = failure(oauth2.ErrNotFound) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				f := newFaultRefreshFixture(t, s.new(), tc.disabled)

				request := f.request()

				require.NoError(t, f.handler.HandleTokenEndpointRequest(t.Context(), request))

				tc.setup(f.store)

				err := f.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, f.store.revocations > 0)

				if tc.reads != 0 {
					assert.Equal(t, tc.reads, f.store.refreshCalls)
				}
			})
		}
	}
}

func TestRefreshTokenGrantHandlerPassesIssuanceFailuresThrough(t *testing.T) {
	testCases := []struct {
		name     string
		disabled bool
		setup    func(f *faultRefreshFixture)
		expected *oauth2.RFC6749Error
	}{
		{
			name: "ShouldPassThroughAnAccessTokenFailure",
			setup: func(f *faultRefreshFixture) {
				f.handler.AccessTokenStrategy = &faultGenerateStrategy{CoreStrategy: &hmacshaStrategy, access: oauth2.ErrTemporarilyUnavailable}
			},
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name: "ShouldReportAnAccessTokenErrorWhichIsNotAnRFC6749Error",
			setup: func(f *faultRefreshFixture) {
				f.handler.AccessTokenStrategy = &faultGenerateStrategy{CoreStrategy: &hmacshaStrategy, access: errors.New("signer unavailable")}
			},
			expected: oauth2.ErrServerError,
		},
		{
			name: "ShouldPassThroughARefreshTokenFailure",
			setup: func(f *faultRefreshFixture) {
				f.handler.RefreshTokenStrategy = &faultGenerateStrategy{CoreStrategy: &hmacshaStrategy, refresh: oauth2.ErrTooManyRequests}
			},
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldPassThroughATransactionFailure",
			setup:    func(f *faultRefreshFixture) { f.store.begin = oauth2.ErrTemporarilyUnavailable },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughATransactionFailureWithoutRotation",
			disabled: true,
			setup:    func(f *faultRefreshFixture) { f.store.begin = oauth2.ErrTemporarilyUnavailable },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				f := newFaultRefreshFixture(t, s.new(), tc.disabled)

				request := f.request()

				require.NoError(t, f.handler.HandleTokenEndpointRequest(t.Context(), request))

				tc.setup(f)

				err := f.handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	}
}

func TestRevokeRefreshTokenFamilyClassifiesFailures(t *testing.T) {
	testCases := []struct {
		name     string
		setup    func(store *faultStore)
		expected *oauth2.RFC6749Error
	}{
		{"ShouldIgnoreARefreshTokenWhichIsNotFound", func(store *faultStore) { store.revokeRefresh = oauth2.ErrNotFound }, nil},
		{"ShouldIgnoreAnAccessTokenWhichIsNotFound", func(store *faultStore) { store.revokeAccess = oauth2.ErrNotFound }, nil},
		{"ShouldReportARefreshTokenFailureWrappingNotFound", func(store *faultStore) {
			store.revokeRefresh = oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound)
		}, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAnAccessTokenFailureWrappingNotFound", func(store *faultStore) {
			store.revokeAccess = oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound)
		}, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportARateLimit", func(store *faultStore) { store.revokeRefresh = oauth2.ErrTooManyRequests }, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", func(store *faultStore) { store.revokeAccess = errors.New("connection reset") }, oauth2.ErrServerError},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				f := newFaultRefreshFixture(t, s.new(), false)

				tc.setup(f.store)

				err := RevokeRefreshTokenFamily(t.Context(), f.store, f.signature, f.original)

				if tc.expected == nil {
					require.NoError(t, err)

					return
				}

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	}
}

func TestHandleRefreshTokenStorageError(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAnswerContentionAsInvalidRequest", oauth2.ErrSerializationFailure, oauth2.ErrInvalidRequest},
		{"ShouldAnswerNotFoundAsInvalidRequest", oauth2.ErrNotFound, oauth2.ErrInvalidRequest},
		{"ShouldAnswerInactiveAsInvalidRequest", oauth2.ErrInactiveToken, oauth2.ErrInvalidRequest},
		{"ShouldReportAFailureWrappingContention", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrSerializationFailure), oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAFailureWrappingInactive", oauth2.ErrServerError.WithWrap(oauth2.ErrInactiveToken), oauth2.ErrServerError},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := handleRefreshTokenStorageError(t.Context(), nil, tc.have)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestAuthorizeExplicitGrantHandlerDoesNotRevokeOnAFailureWrappingASentinel(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		populate bool
		setup    func(store *faultStore)
		expected *oauth2.RFC6749Error
		revoked  bool
		reads    int
	}{
		{
			name:     "ShouldRevokeWhenTheCodeIsInvalidated",
			setup:    func(store *faultStore) { store.codeFrom(1, oauth2.ErrInvalidatedAuthorizeCode) },
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenAFailureWrapsInvalidated",
			setup:    func(store *faultStore) { store.codeFrom(1, failure(oauth2.ErrInvalidatedAuthorizeCode)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenAFailureWrapsNotFound",
			setup:    func(store *faultStore) { store.codeFrom(1, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughTemporarilyUnavailable",
			setup:    func(store *faultStore) { store.codeFrom(1, oauth2.ErrTemporarilyUnavailable) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldPassThroughARateLimit",
			setup:    func(store *faultStore) { store.codeFrom(1, oauth2.ErrTooManyRequests) },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldReportAnErrorWhichIsNotAnRFC6749Error",
			setup:    func(store *faultStore) { store.codeFrom(1, errors.New("connection reset")) },
			expected: oauth2.ErrServerError,
		},
		{
			name:     "ShouldPassThroughARateLimitBeforeIssuing",
			populate: true,
			setup:    func(store *faultStore) { store.codeFrom(2, oauth2.ErrTooManyRequests) },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldPassThroughAnInvalidationRateLimit",
			populate: true,
			setup:    func(store *faultStore) { store.invalidate = oauth2.ErrTooManyRequests },
			expected: oauth2.ErrTooManyRequests,
		},
		{
			name:     "ShouldPassThroughAnUnavailableAccessTokenStore",
			populate: true,
			setup:    func(store *faultStore) { store.createAccess = oauth2.ErrTemporarilyUnavailable },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldRevokeWhenTheCodeIsInvalidatedBeforeIssuing",
			populate: true,
			setup:    func(store *faultStore) { store.codeFrom(2, oauth2.ErrInvalidatedAuthorizeCode) },
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenAFailureWrapsInvalidatedBeforeIssuing",
			populate: true,
			setup:    func(store *faultStore) { store.codeFrom(2, failure(oauth2.ErrInvalidatedAuthorizeCode)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldNotRejectWhenAFailureWrapsNotFoundBeforeIssuing",
			populate: true,
			setup:    func(store *faultStore) { store.codeFrom(2, failure(oauth2.ErrNotFound)) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldRevokeWhenTheInvalidationIsInvalidated",
			populate: true,
			setup:    func(store *faultStore) { store.invalidate = oauth2.ErrInvalidatedAuthorizeCode },
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotRevokeWhenTheInvalidationFailureWrapsInvalidated",
			populate: true,
			setup:    func(store *faultStore) { store.invalidate = failure(oauth2.ErrInvalidatedAuthorizeCode) },
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name:     "ShouldRevokeWhenTheReadAfterContentionIsInvalidated",
			populate: true,
			setup: func(store *faultStore) {
				store.invalidate = oauth2.ErrSerializationFailure
				store.codeFrom(3, oauth2.ErrInvalidatedAuthorizeCode)
			},
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
		},
		{
			name:     "ShouldNotProbeWhenAFailureWrapsContention",
			populate: true,
			setup: func(store *faultStore) {
				store.invalidate = failure(oauth2.ErrSerializationFailure)
				store.codeFrom(3, oauth2.ErrInvalidatedAuthorizeCode)
			},
			expected: oauth2.ErrTemporarilyUnavailable,
			reads:    2,
		},
		{
			name:     "ShouldNotProbeWhenAnAccessTokenStoreFailureWrapsContention",
			populate: true,
			setup: func(store *faultStore) {
				store.createAccess = failure(oauth2.ErrSerializationFailure)
				store.codeFrom(3, oauth2.ErrInvalidatedAuthorizeCode)
			},
			expected: oauth2.ErrTemporarilyUnavailable,
			reads:    2,
		},
		{
			name:     "ShouldRevokeWhenTheAccessTokenStoreIsContendedAndTheCodeIsInvalidated",
			populate: true,
			setup: func(store *faultStore) {
				store.createAccess = oauth2.ErrSerializationFailure
				store.codeFrom(3, oauth2.ErrInvalidatedAuthorizeCode)
			},
			expected: oauth2.ErrInvalidGrant,
			revoked:  true,
			reads:    3,
		},
		{
			name:     "ShouldNotRevokeWhenTheReadAfterContentionFailureWrapsInvalidated",
			populate: true,
			setup: func(store *faultStore) {
				store.invalidate = oauth2.ErrSerializationFailure
				store.codeFrom(3, failure(oauth2.ErrInvalidatedAuthorizeCode))
			},
			expected: oauth2.ErrServerError,
		},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}
				strategy := &hmacshaStrategy

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				handler := AuthorizeExplicitGrantHandler{
					CoreStorage:            store,
					TokenRevocationStorage: store,
					AuthorizeCodeStrategy:  strategy,
					AccessTokenStrategy:    strategy,
					RefreshTokenStrategy:   strategy,
					Config: &oauth2.Config{
						ScopeStrategy:         oauth2.HierarchicScopeStrategy,
						AudienceStrategy:      oauth2.DefaultAudienceStrategy,
						AccessTokenLifespan:   time.Minute,
						AuthorizeCodeLifespan: time.Minute,
					},
				}

				code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAuthorizeCodeSession(t.Context(), signature, &oauth2.AuthorizeRequest{
					Request: oauth2.Request{
						ID:           "req-id",
						Client:       client,
						Form:         url.Values{consts.FormParameterRedirectURI: {"https://client.example.com/cb"}},
						GrantedScope: oauth2.Arguments{"foo"},
						Session:      &oauth2.DefaultSession{},
						RequestedAt:  time.Now().UTC(),
					},
				}))

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request: oauth2.Request{
						Client: client,
						Form: url.Values{
							consts.FormParameterAuthorizationCode: {code},
							consts.FormParameterRedirectURI:       {"https://client.example.com/cb"},
						},
						Session:     &oauth2.DefaultSession{},
						RequestedAt: time.Now().UTC(),
					},
				}

				tc.setup(store)

				err = handler.HandleTokenEndpointRequest(t.Context(), request)

				if tc.populate {
					require.NoError(t, err)

					err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
				}

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, store.revocations > 0)

				if tc.reads != 0 {
					assert.Equal(t, tc.reads, store.codeCalls)
				}
			})
		}
	}
}

func TestAuthorizeExplicitGrantHandlerClassifiesCodeValidationFailures(t *testing.T) {
	testCases := []struct {
		name     string
		replayed bool
		from     int
		have     error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldRejectACodeWhichIsNotValid", from: 1, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectACorruptCode", from: 1, have: base64.CorruptInputError(1), expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAValidationFailure", from: 1, have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAValidationRateLimit", from: 1, have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAValidationErrorWhichIsNotAnRFC6749Error", from: 1, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldRejectACodeWhichIsNotValidBeforeIssuing", from: 2, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAValidationFailureBeforeIssuing", from: 2, have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAValidationErrorWhichIsNotAnRFC6749ErrorBeforeIssuing", from: 2, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldRevokeForAReplayedCode", replayed: true, from: 2, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldRevokeForAReplayedExpiredCode", replayed: true, from: 1, have: oauth2.ErrTokenExpired, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldNotRevokeForAReplayedCodeWhichIsNotIntact", replayed: true, from: 1, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldNotRevokeWhenAReplayedCodeCouldNotBeValidated", replayed: true, from: 1, have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRevokeWhenTheReplayValidationErrorIsNotAnRFC6749Error", replayed: true, from: 1, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}

				strategy := &faultCodeStrategy{CoreStrategy: &hmacshaStrategy, err: tc.have, from: tc.from}

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				handler := AuthorizeExplicitGrantHandler{
					CoreStorage:            store,
					TokenRevocationStorage: store,
					AuthorizeCodeStrategy:  strategy,
					AccessTokenStrategy:    strategy,
					RefreshTokenStrategy:   strategy,
					Config: &oauth2.Config{
						ScopeStrategy:         oauth2.HierarchicScopeStrategy,
						AudienceStrategy:      oauth2.DefaultAudienceStrategy,
						AccessTokenLifespan:   time.Minute,
						AuthorizeCodeLifespan: time.Minute,
					},
				}

				code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAuthorizeCodeSession(t.Context(), signature, &oauth2.AuthorizeRequest{
					Request: oauth2.Request{
						ID:           "req-id",
						Client:       client,
						Form:         url.Values{consts.FormParameterRedirectURI: {"https://client.example.com/cb"}},
						GrantedScope: oauth2.Arguments{"foo"},
						Session:      &oauth2.DefaultSession{},
						RequestedAt:  time.Now().UTC(),
					},
				}))

				if tc.replayed {
					store.codeFrom(1, oauth2.ErrInvalidatedAuthorizeCode)
				}

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request: oauth2.Request{
						Client: client,
						Form: url.Values{
							consts.FormParameterAuthorizationCode: {code},
							consts.FormParameterRedirectURI:       {"https://client.example.com/cb"},
						},
						Session:     &oauth2.DefaultSession{},
						RequestedAt: time.Now().UTC(),
					},
				}

				err = handler.HandleTokenEndpointRequest(t.Context(), request)
				if err == nil {
					err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
				}

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, store.revocations > 0)
			})
		}
	}
}

func TestAuthorizeExplicitGrantHandlerReportsAnUnavailableSecretAsAServerError(t *testing.T) {
	for _, s := range memoryStoreCases[serializationStorage]() {
		t.Run(s.name, func(t *testing.T) {
			store := s.new()

			config := &faultSecretConfig{Config: &oauth2.Config{
				GlobalSecret:          []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
				ScopeStrategy:         oauth2.HierarchicScopeStrategy,
				AudienceStrategy:      oauth2.DefaultAudienceStrategy,
				AccessTokenLifespan:   time.Minute,
				AuthorizeCodeLifespan: time.Minute,
			}}

			strategy := NewHMACCoreStrategy(config, "authelia_%s_")

			client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

			handler := AuthorizeExplicitGrantHandler{
				CoreStorage:            store,
				TokenRevocationStorage: store,
				AuthorizeCodeStrategy:  strategy,
				AccessTokenStrategy:    strategy,
				RefreshTokenStrategy:   strategy,
				Config:                 config.Config,
			}

			code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreateAuthorizeCodeSession(t.Context(), signature, &oauth2.AuthorizeRequest{
				Request: oauth2.Request{
					ID:          "req-id",
					Client:      client,
					Form:        url.Values{consts.FormParameterRedirectURI: {"https://client.example.com/cb"}},
					Session:     &oauth2.DefaultSession{},
					RequestedAt: time.Now().UTC(),
				},
			}))

			request := func() *oauth2.AccessRequest {
				return &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request: oauth2.Request{
						Client: client,
						Form: url.Values{
							consts.FormParameterAuthorizationCode: {code},
							consts.FormParameterRedirectURI:       {"https://client.example.com/cb"},
						},
						Session:     &oauth2.DefaultSession{},
						RequestedAt: time.Now().UTC(),
					},
				}
			}

			config.err = errors.New("secret store unreachable")

			err = handler.HandleTokenEndpointRequest(t.Context(), request())

			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrServerError), "%v", err)

			config.err = nil

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request())))
		})
	}
}

func TestGenericCodeTokenEndpointHandlerClassifiesCodeValidationFailures(t *testing.T) {
	testCases := []struct {
		name     string
		replayed bool
		from     int
		have     error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldPassThroughAnExpiredCode", from: 1, have: oauth2.ErrDeviceExpiredToken, expected: oauth2.ErrDeviceExpiredToken},
		{name: "ShouldRejectACodeWhichIsNotValid", from: 1, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectACorruptCode", from: 1, have: base64.CorruptInputError(1), expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAValidationFailure", from: 1, have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAValidationErrorWhichIsNotAnRFC6749Error", from: 1, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldRejectACodeWhichIsNotValidBeforeIssuing", from: 2, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAnExpiredCodeBeforeIssuing", from: 2, have: oauth2.ErrDeviceExpiredToken, expected: oauth2.ErrDeviceExpiredToken},
		{name: "ShouldPassThroughAValidationFailureBeforeIssuing", from: 2, have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAValidationErrorWhichIsNotAnRFC6749ErrorBeforeIssuing", from: 2, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldRevokeForAReplayedCode", replayed: true, from: 2, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldRevokeForAReplayedExpiredCode", replayed: true, from: 1, have: oauth2.ErrDeviceExpiredToken, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldNotRevokeForAReplayedCodeWhichIsNotIntact", replayed: true, from: 1, have: oauth2.ErrTokenSignatureMismatch, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldNotRevokeWhenAReplayedCodeCouldNotBeValidated", replayed: true, from: 1, have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRevokeWhenTheReplayValidationErrorIsNotAnRFC6749Error", replayed: true, from: 1, have: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				code := &faultCodeHandler{
					ar:           &oauth2.Request{ID: "req-id", Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
					from:         3,
					validate:     tc.have,
					validateFrom: tc.from,
				}

				if tc.replayed {
					code.err, code.from = oauth2.ErrInvalidatedDeviceCode, 1
				}

				handler := &GenericCodeTokenEndpointHandler{
					CodeTokenEndpointHandler: code,
					AccessTokenStrategy:      &hmacshaStrategy,
					RefreshTokenStrategy:     &hmacshaStrategy,
					CoreStorage:              store,
					TokenRevocationStorage:   store,
					Config:                   &oauth2.Config{AccessTokenLifespan: time.Minute, AudienceStrategy: oauth2.DefaultAudienceStrategy},
				}

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request:    oauth2.Request{Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
				}

				err := handler.HandleTokenEndpointRequest(t.Context(), request)
				if err == nil {
					err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
				}

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, store.revocations > 0)
			})
		}
	}
}

func TestGenericCodeTokenEndpointHandlerContentionOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		revoked  bool
		reads    int
	}{
		{name: "ShouldRevokeWhenContendedAndTheCodeIsInvalidated", have: oauth2.ErrSerializationFailure, expected: oauth2.ErrInvalidGrant, revoked: true, reads: 3},
		{name: "ShouldNotProbeWhenAFailureWrapsContention", have: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrSerializationFailure), expected: oauth2.ErrTemporarilyUnavailable, reads: 2},
		{name: "ShouldNotProbeForAnotherFailure", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests, reads: 2},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				code := &faultCodeHandler{
					ar:         &oauth2.Request{ID: "req-id", Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
					err:        oauth2.ErrInvalidatedDeviceCode,
					from:       3,
					invalidate: tc.have,
				}

				handler := &GenericCodeTokenEndpointHandler{
					CodeTokenEndpointHandler: code,
					AccessTokenStrategy:      &hmacshaStrategy,
					RefreshTokenStrategy:     &hmacshaStrategy,
					CoreStorage:              store,
					TokenRevocationStorage:   store,
					Config:                   &oauth2.Config{AccessTokenLifespan: time.Minute, AudienceStrategy: oauth2.DefaultAudienceStrategy},
				}

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request:    oauth2.Request{Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
				}

				require.NoError(t, handler.HandleTokenEndpointRequest(t.Context(), request))

				err := handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, store.revocations > 0)
				assert.Equal(t, tc.reads, code.reads)
			})
		}
	}
}

func TestCoreValidatorJWTAccessTokenStoreFailure(t *testing.T) {
	strategy, _, token := newFaultJWTProfileStrategy(t)

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectAJWTWhichIsNotStored", oauth2.ErrNotFound, oauth2.ErrRequestUnauthorized},
		{"ShouldReportAnUnavailableStore", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportARateLimitedStore", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAStoreErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
		{"ShouldRejectARevokedJWT", oauth2.ErrInactiveToken, oauth2.ErrRequestUnauthorized},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, hint := range []oauth2.TokenUse{oauth2.AccessToken, oauth2.RefreshToken} {
			for _, disabled := range []bool{false, true} {
				for _, tc := range testCases {
					t.Run(s.name+"/"+string(hint)+"/"+map[bool]string{false: "RefreshTokenValidation", true: "NoRefreshTokenValidation"}[disabled]+"/"+tc.name, func(t *testing.T) {
						store := &faultStore{serializationStorage: s.new(), access: tc.have}

						validator := &CoreValidator{CoreStrategy: strategy, CoreStorage: store, Config: &oauth2.Config{DisableRefreshTokenValidation: disabled}}

						_, err := validator.IntrospectToken(t.Context(), token, hint, oauth2.NewAccessRequest(&JWTSession{}), nil)

						assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
					})
				}
			}
		}
	}

	t.Run("ShouldDeferAnOpaqueTokenWhichIsNotStored", func(t *testing.T) {
		for _, s := range memoryStoreCases[serializationStorage]() {
			validator := &CoreValidator{CoreStrategy: strategy, CoreStorage: s.new(), Config: &oauth2.Config{}}

			_, err := validator.IntrospectToken(t.Context(), "authelia_at_unknown.signature", oauth2.AccessToken, oauth2.NewAccessRequest(&JWTSession{}), nil)

			assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest), "%v", err)
		}
	})
}

func TestStatelessJWTValidatorDecryptionKeySource(t *testing.T) {
	recipient := gen.MustRSAKey()

	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: &recipient.PublicKey, KeyID: "enc-1"}, (&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	encrypted, err := encrypter.Encrypt([]byte("header.payload.signature"))
	require.NoError(t, err)

	token, err := encrypted.CompactSerialize()
	require.NoError(t, err)

	parts := strings.Split(token, ".")

	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP-256","enc":"A999GCM","kid":"enc-1"}`))

	badHeader := strings.Join(parts, ".")

	testCases := []struct {
		name    string
		token   string
		have    error
		key     *jose.JSONWebKey
		carried *oauth2.RFC6749Error
	}{
		{name: "ShouldDeferCarryingAnUnavailableKeySource", token: token, have: oauth2.ErrTemporarilyUnavailable, carried: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDeferCarryingARateLimitedKeySource", token: token, have: oauth2.ErrTooManyRequests, carried: oauth2.ErrTooManyRequests},
		{name: "ShouldDeferCarryingAKeySourceErrorWhichIsNotAnRFC6749Error", token: token, have: errors.New("key store unreachable"), carried: oauth2.ErrServerError},
		{name: "ShouldDeferWithoutAFailureWhenTheKeyIsNotFound", token: token, have: &jwt.JWKLookupError{Description: "no such key"}},
		{name: "ShouldDeferWithoutAFailureWhenTheKeySourceRejects", token: token, have: oauth2.ErrInvalidRequest},
		{name: "ShouldDeferWithoutAFailureForAMalformedToken", token: "a.b.c.d.e", have: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDeferWithoutAFailureForABadHeader", token: badHeader, have: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDeferWithoutAFailureWhenDecryptionFails", token: token, key: &jose.JSONWebKey{Key: gen.MustRSAKey(), KeyID: "enc-1", Algorithm: string(jose.RSA_OAEP_256), Use: jwt.JSONWebTokenUseEncryption}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy, config, _ := newFaultJWTProfileStrategy(t)

			failing := &JWTProfileCoreStrategy{
				HMACCoreStrategy: strategy.HMACCoreStrategy,
				Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: &faultIssuer{Issuer: strategy.Strategy.(*jwt.DefaultStrategy).Issuer, err: tc.have, key: tc.key}},
				Config:           strategy.Config,
			}

			validator := &StatelessJWTValidator{StatelessJWTStrategy: failing, Config: &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy}}

			_, err := validator.IntrospectToken(t.Context(), tc.token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest), "%v", err)

			fosite := &oauth2.Fosite{Config: &oauth2.Config{TokenIntrospectionHandlers: oauth2.TokenIntrospectionHandlers{validator}}}

			_, _, err = fosite.IntrospectToken(t.Context(), tc.token, oauth2.AccessToken, &oauth2.DefaultSession{})

			if tc.carried == nil {
				assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrRequestUnauthorized), "%v", err)
			} else {
				assert.True(t, oauth2.IsOutermostError(err, tc.carried), "%v", err)
			}
		})
	}
}

func TestGenericCodeTokenEndpointHandlerDoesNotRevokeOnAFailureWrappingASentinel(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		populate bool
		have     error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldRevokeWhenTheCodeIsInvalidated", have: oauth2.ErrInvalidatedDeviceCode, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldRejectWhenNotFound", have: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldNotRevokeWhenAFailureWrapsInvalidated", have: failure(oauth2.ErrInvalidatedDeviceCode), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRejectWhenAFailureWrapsNotFound", have: failure(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughTemporarilyUnavailable", have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), expected: oauth2.ErrServerError},
		{name: "ShouldPassThroughARateLimitBeforeIssuing", populate: true, have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldRevokeWhenTheCodeIsInvalidatedBeforeIssuing", populate: true, have: oauth2.ErrInvalidatedCIBASession, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldRejectWhenNotFoundBeforeIssuing", populate: true, have: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldNotRevokeWhenAFailureWrapsInvalidatedBeforeIssuing", populate: true, have: failure(oauth2.ErrInvalidatedCIBASession), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRejectWhenAFailureWrapsNotFoundBeforeIssuing", populate: true, have: failure(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}

				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}

				code := &faultCodeHandler{
					ar:   &oauth2.Request{ID: "req-id", Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
					err:  tc.have,
					from: 1,
				}

				if tc.populate {
					code.from = 2
				}

				handler := &GenericCodeTokenEndpointHandler{
					CodeTokenEndpointHandler: code,
					AccessTokenStrategy:      &hmacshaStrategy,
					RefreshTokenStrategy:     &hmacshaStrategy,
					CoreStorage:              store,
					TokenRevocationStorage:   store,
					Config:                   &oauth2.Config{AccessTokenLifespan: time.Minute, AudienceStrategy: oauth2.DefaultAudienceStrategy},
				}

				request := &oauth2.AccessRequest{
					GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
					Request:    oauth2.Request{Client: client, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()},
				}

				err := handler.HandleTokenEndpointRequest(t.Context(), request)

				if tc.populate {
					require.NoError(t, err)

					err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
				}

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Equal(t, tc.revoked, store.revocations > 0)
			})
		}
	}
}

func TestTokenRevocationHandlerClassifiesLookupFailures(t *testing.T) {
	testCases := []struct {
		name     string
		refresh  error
		access   error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldRevokeAnActiveToken", revoked: true},
		{name: "ShouldRevokeAnInactiveToken", refresh: oauth2.ErrInactiveToken, revoked: true},
		{name: "ShouldIgnoreATokenWhichIsNotFound", refresh: oauth2.ErrNotFound},
		{name: "ShouldNotRevokeWhenAFailureWrapsInactive", refresh: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInactiveToken), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAFailureWrappingNotFound", refresh: oauth2.ErrServerError.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAnAccessTokenFailureWrappingNotFound", refresh: oauth2.ErrNotFound, access: oauth2.ErrServerError.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportARateLimitAsTemporarilyUnavailable", refresh: oauth2.ErrTooManyRequests, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", refresh: errors.New("connection reset"), expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				f := newFaultRefreshFixture(t, s.new(), false)

				if tc.refresh != nil {
					f.store.refreshFrom(1, tc.refresh)
				}

				f.store.access = tc.access

				handler := &TokenRevocationHandler{
					TokenRevocationStorage: f.store,
					RefreshTokenStrategy:   &hmacshaStrategy,
					AccessTokenStrategy:    &hmacshaStrategy,
					Config:                 &oauth2.Config{},
				}

				err := handler.RevokeToken(t.Context(), f.token, oauth2.RefreshToken, f.client)

				if tc.expected == nil {
					require.NoError(t, err)
				} else {
					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				}

				assert.Equal(t, tc.revoked, f.store.revocations > 0)
			})
		}
	}
}

func TestCoreValidatorClassifiesLookupFailures(t *testing.T) {
	testCases := []struct {
		name     string
		disabled bool
		access   error
		refresh  error
		validate error
		expected *oauth2.RFC6749Error
	}{
		{name: "ShouldDeferWhenNotFound", access: oauth2.ErrNotFound, expected: oauth2.ErrUnknownRequest},
		{name: "ShouldReportAnAccessTokenFailureWrappingNotFound", access: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportARefreshTokenFailureWrappingNotFound", refresh: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPreferARejectionWrappingNotFoundToADeferral", refresh: oauth2.ErrInactiveToken.WithWrap(oauth2.ErrNotFound), expected: oauth2.ErrRequestUnauthorized},
		{name: "ShouldDeferWhenNotFoundWithoutRefreshTokenValidation", disabled: true, access: oauth2.ErrNotFound, expected: oauth2.ErrUnknownRequest},
		{name: "ShouldReportAValidationFailureWrappingADeferralWithoutRefreshTokenValidation", disabled: true, validate: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrUnknownRequest), expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, s := range memoryStoreCases[serializationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := &faultStore{serializationStorage: s.new()}

				request := &oauth2.Request{ID: "req-id", Client: &oauth2.DefaultClient{ID: "foo"}, Session: &oauth2.DefaultSession{}, RequestedAt: time.Now().UTC()}

				token, signature, err := hmacshaStrategy.GenerateAccessToken(t.Context(), request)
				require.NoError(t, err)
				require.NoError(t, store.CreateAccessTokenSession(t.Context(), signature, request))

				store.access = tc.access

				if tc.refresh != nil {
					token, signature, err = hmacshaStrategy.GenerateRefreshToken(t.Context(), request)
					require.NoError(t, err)
					require.NoError(t, store.CreateRefreshTokenSession(t.Context(), signature, "", request))

					store.refreshFrom(1, tc.refresh)
				}

				var strategy CoreStrategy = &hmacshaStrategy

				if tc.validate != nil {
					strategy = &faultCoreStrategy{CoreStrategy: &hmacshaStrategy, err: tc.validate}
				}

				validator := &CoreValidator{CoreStrategy: strategy, CoreStorage: store, Config: &oauth2.Config{DisableRefreshTokenValidation: tc.disabled}}

				_, err = validator.IntrospectToken(t.Context(), token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	}
}

func TestStatelessJWTValidatorClassifiesClientLookupFailures(t *testing.T) {
	strategy, _, token := newFaultJWTProfileStrategy(t)

	testCases := []struct {
		name     string
		have     error
		deferred bool
		carried  *oauth2.RFC6749Error
	}{
		{name: "ShouldValidateWhenNotRegistered", have: oauth2.ErrNotFound},
		{name: "ShouldDeferWithoutAFailureWhenRejected", have: oauth2.ErrInvalidClient, deferred: true},
		{name: "ShouldDeferCarryingAFailureWrappingNotFound", have: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), deferred: true, carried: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDeferCarryingTemporarilyUnavailable", have: oauth2.ErrTemporarilyUnavailable, deferred: true, carried: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDeferCarryingARateLimit", have: oauth2.ErrTooManyRequests, deferred: true, carried: oauth2.ErrTooManyRequests},
		{name: "ShouldDeferCarryingAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), deferred: true, carried: oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validator := &StatelessJWTValidator{
				StatelessJWTStrategy: strategy,
				Config:               &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy},
				Clients:              faultClients{err: tc.have},
			}

			_, err := validator.IntrospectToken(t.Context(), token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

			if !tc.deferred {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			require.ErrorIs(t, err, oauth2.ErrUnknownRequest)
			require.True(t, oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest))

			_, failure := oauth2.IntrospectionServerFailure(err)

			assert.False(t, failure)

			fosite := &oauth2.Fosite{Config: &oauth2.Config{TokenIntrospectionHandlers: oauth2.TokenIntrospectionHandlers{validator}}}

			_, _, err = fosite.IntrospectToken(t.Context(), token, oauth2.AccessToken, &oauth2.DefaultSession{})

			if tc.carried == nil {
				assert.True(t, oauth2.IsOutermostError(err, oauth2.ErrRequestUnauthorized), "%v", err)
			} else {
				assert.True(t, oauth2.IsOutermostError(err, tc.carried), "%v", err)
			}
		})
	}
}

func TestValidateJWTReportsIssuerKeySourceFailures(t *testing.T) {
	strategy, config, token := newFaultJWTProfileStrategy(t)

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectWhenTheKeyIsNotFound", &jwt.JWKLookupError{Description: "no such key"}, oauth2.ErrTokenSignatureMismatch},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("key store unreachable"), oauth2.ErrServerError},
		{"ShouldReportTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldRejectWhenTheKeySourceRejects", oauth2.ErrInvalidRequest, oauth2.ErrTokenSignatureMismatch},
		{"ShouldReportATransientFailureWrappingAKeyWhichIsNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(&jwt.JWKLookupError{Description: "no such key"}), oauth2.ErrTemporarilyUnavailable},
		{"ShouldRejectWhenAnErrorWrapsAKeyWhichIsNotFound", errors.Join(errors.New("lookup"), &jwt.JWKLookupError{Description: "no such key"}), oauth2.ErrTokenSignatureMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			failing := &JWTProfileCoreStrategy{
				HMACCoreStrategy: strategy.HMACCoreStrategy,
				Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: &faultIssuer{Issuer: strategy.Strategy.(*jwt.DefaultStrategy).Issuer, err: tc.have}},
				Config:           strategy.Config,
			}

			request := jwtValidCase(oauth2.AccessToken)

			t.Run("ShouldApplyToValidateAccessToken", func(t *testing.T) {
				err := failing.ValidateAccessToken(t.Context(), request, token)

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})

			t.Run("ShouldApplyToTheStatelessValidator", func(t *testing.T) {
				validator := &StatelessJWTValidator{StatelessJWTStrategy: failing, Config: &oauth2.Config{ScopeStrategy: oauth2.HierarchicScopeStrategy}}

				_, err := validator.IntrospectToken(t.Context(), token, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
			})

			for _, s := range memoryStoreCases[serializationStorage]() {
				t.Run("ShouldApplyToTheCoreValidator/"+s.name, func(t *testing.T) {
					store := s.new()

					require.NoError(t, store.CreateAccessTokenSession(t.Context(), strategy.AccessTokenSignature(t.Context(), token), request))

					validator := &CoreValidator{CoreStrategy: failing, CoreStorage: store, Config: &oauth2.Config{DisableRefreshTokenValidation: true}}

					_, err := validator.IntrospectToken(t.Context(), token, oauth2.AccessToken, oauth2.NewAccessRequest(&JWTSession{}), nil)

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})

				t.Run("ShouldApplyToRevocation/"+s.name, func(t *testing.T) {
					store := &faultStore{serializationStorage: s.new()}

					require.NoError(t, store.CreateAccessTokenSession(t.Context(), strategy.AccessTokenSignature(t.Context(), token), request))

					handler := &TokenRevocationHandler{TokenRevocationStorage: store, RefreshTokenStrategy: failing, AccessTokenStrategy: failing, Config: &oauth2.Config{}}

					err := handler.RevokeToken(t.Context(), token, oauth2.AccessToken, request.GetClient())

					if oauth2.IsOutermostError(tc.expected, oauth2.ErrTokenSignatureMismatch) {
						require.NoError(t, err)
					} else {
						require.True(t, oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable), "%v", err)
					}

					assert.Zero(t, store.revocations)
				})
			}
		})
	}
}

type faultRefreshFixture struct {
	store     *faultStore
	handler   *RefreshTokenGrantHandler
	client    *oauth2.DefaultClient
	original  *oauth2.Request
	token     string
	signature string
}

func newFaultRefreshFixture(t *testing.T, base serializationStorage, disabled bool) *faultRefreshFixture {
	t.Helper()

	f := &faultRefreshFixture{
		store:  &faultStore{serializationStorage: base},
		client: &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{consts.ScopeOffline}},
	}

	f.original = &oauth2.Request{
		ID:           "grant",
		Client:       f.client,
		GrantedScope: oauth2.Arguments{consts.ScopeOffline},
		Session:      &oauth2.DefaultSession{ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Hour)}},
		RequestedAt:  time.Now().UTC(),
	}

	var err error

	f.token, f.signature, err = hmacshaStrategy.GenerateRefreshToken(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, f.store.CreateRefreshTokenSession(t.Context(), f.signature, "", f.original))

	f.handler = &RefreshTokenGrantHandler{
		TokenRevocationStorage: f.store,
		AccessTokenStrategy:    &hmacshaStrategy,
		RefreshTokenStrategy:   &hmacshaStrategy,
		Config: &oauth2.Config{
			AccessTokenLifespan:         time.Hour,
			RefreshTokenLifespan:        time.Hour,
			ScopeStrategy:               oauth2.HierarchicScopeStrategy,
			AudienceStrategy:            oauth2.DefaultAudienceStrategy,
			RefreshTokenScopes:          []string{consts.ScopeOffline},
			DisableRefreshTokenRotation: disabled,
		},
	}

	return f
}

func (f *faultRefreshFixture) request() *oauth2.AccessRequest {
	request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})

	request.Client = f.client
	request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
	request.Form = url.Values{consts.FormParameterRefreshToken: {f.token}}

	return request
}

func newFaultJWTProfileStrategy(t *testing.T) (strategy *JWTProfileCoreStrategy, config *oauth2.Config, token string) {
	t.Helper()

	config = &oauth2.Config{
		EnforceJWTProfileAccessTokens: true,
		GlobalSecret:                  []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	issuer, err := jwt.NewDefaultIssuer(jose.JSONWebKey{Key: gen.MustRSAKey(), KeyID: "fault-1", Algorithm: string(jose.RS256), Use: jwt.JSONWebTokenUseSignature})
	require.NoError(t, err)

	strategy = &JWTProfileCoreStrategy{
		HMACCoreStrategy: NewHMACCoreStrategy(config, "authelia_%s_"),
		Strategy:         &jwt.DefaultStrategy{Config: config, Issuer: issuer},
		Config:           config,
	}

	request := jwtValidCase(oauth2.AccessToken)
	request.Client.(*oauth2.DefaultClient).ID = "fault-client"

	token, _, err = strategy.GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(token, "."))

	return strategy, config, token
}

type faultStore struct {
	serializationStorage

	refresh func(call int, request oauth2.Requester, err error) (oauth2.Requester, error)
	code    func(call int, request oauth2.Requester, err error) (oauth2.Requester, error)

	access        error
	begin         error
	createAccess  error
	rotate        error
	invalidate    error
	revokeAccess  error
	revokeRefresh error

	refreshCalls int
	codeCalls    int
	revocations  int
}

func (s *faultStore) refreshFrom(call int, err error) {
	s.refresh = func(current int, request oauth2.Requester, actual error) (oauth2.Requester, error) {
		if current < call {
			return request, actual
		}

		return request, err
	}
}

func (s *faultStore) codeFrom(call int, err error) {
	s.code = func(current int, request oauth2.Requester, actual error) (oauth2.Requester, error) {
		if current < call {
			return request, actual
		}

		return request, err
	}
}

func (s *faultStore) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	s.refreshCalls++

	request, err := s.serializationStorage.GetRefreshTokenSession(ctx, signature, session)

	if s.refresh != nil {
		return s.refresh(s.refreshCalls, request, err)
	}

	return request, err
}

func (s *faultStore) GetAuthorizeCodeSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	s.codeCalls++

	request, err := s.serializationStorage.GetAuthorizeCodeSession(ctx, signature, session)

	if s.code != nil {
		return s.code(s.codeCalls, request, err)
	}

	return request, err
}

func (s *faultStore) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	if s.access != nil {
		return nil, s.access
	}

	return s.serializationStorage.GetAccessTokenSession(ctx, signature, session)
}

func (s *faultStore) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	if s.createAccess != nil {
		return s.createAccess
	}

	return s.serializationStorage.CreateAccessTokenSession(ctx, signature, request)
}

func (s *faultStore) RotateRefreshToken(ctx context.Context, requestID, signature string) error {
	if s.rotate != nil {
		return s.rotate
	}

	return s.serializationStorage.RotateRefreshToken(ctx, requestID, signature)
}

func (s *faultStore) InvalidateAuthorizeCodeSession(ctx context.Context, signature string) error {
	if s.invalidate != nil {
		return s.invalidate
	}

	return s.serializationStorage.InvalidateAuthorizeCodeSession(ctx, signature)
}

func (s *faultStore) RevokeAccessToken(ctx context.Context, requestID string) error {
	if s.revokeAccess != nil {
		return s.revokeAccess
	}

	s.revocations++

	return s.serializationStorage.RevokeAccessToken(ctx, requestID)
}

func (s *faultStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	if s.revokeRefresh != nil {
		return s.revokeRefresh
	}

	s.revocations++

	return s.serializationStorage.RevokeRefreshToken(ctx, requestID)
}

func (s *faultStore) BeginTX(ctx context.Context) (context.Context, error) {
	return ctx, s.begin
}

func (s *faultStore) Commit(_ context.Context) error {
	return nil
}

func (s *faultStore) Rollback(_ context.Context) error {
	return nil
}

type faultRefreshTokenStrategy struct {
	RefreshTokenStrategy

	err error
}

func (s *faultRefreshTokenStrategy) ValidateRefreshToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return s.err
}

type faultGenerateStrategy struct {
	CoreStrategy

	access  error
	refresh error
}

func (s *faultGenerateStrategy) GenerateAccessToken(ctx context.Context, request oauth2.Requester) (string, string, error) {
	if s.access != nil {
		return "", "", s.access
	}

	return s.CoreStrategy.GenerateAccessToken(ctx, request)
}

func (s *faultGenerateStrategy) GenerateRefreshToken(ctx context.Context, request oauth2.Requester) (string, string, error) {
	if s.refresh != nil {
		return "", "", s.refresh
	}

	return s.CoreStrategy.GenerateRefreshToken(ctx, request)
}

type faultCodeStrategy struct {
	CoreStrategy

	err   error
	from  int
	calls int
}

func (s *faultCodeStrategy) ValidateAuthorizeCode(ctx context.Context, request oauth2.Requester, code string) error {
	s.calls++

	if s.calls >= s.from {
		return s.err
	}

	return s.CoreStrategy.ValidateAuthorizeCode(ctx, request, code)
}

type faultSecretConfig struct {
	*oauth2.Config

	err error
}

func (c *faultSecretConfig) GetGlobalSecretKey(ctx context.Context, algorithm string) (*oauth2.HMACKey, error) {
	if c.err != nil {
		return nil, c.err
	}

	return c.Config.GetGlobalSecretKey(ctx, algorithm)
}

type faultCoreStrategy struct {
	CoreStrategy

	err error
}

func (s *faultCoreStrategy) ValidateAccessToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return s.err
}

type faultCodeHandler struct {
	ar    oauth2.Requester
	err   error
	from  int
	reads int

	validate     error
	validateFrom int
	validations  int

	invalidate error
}

func (h *faultCodeHandler) ValidateGrantTypes(_ context.Context, _ oauth2.AccessRequester) error {
	return nil
}

func (h *faultCodeHandler) ValidateCodeAndSession(_ context.Context, _ oauth2.AccessRequester, _ oauth2.Requester, _ string) error {
	h.validations++

	if h.validateFrom != 0 && h.validations >= h.validateFrom {
		return h.validate
	}

	return nil
}

func (h *faultCodeHandler) GetCodeAndSession(_ context.Context, _ oauth2.AccessRequester) (string, string, oauth2.Requester, error) {
	h.reads++

	if h.reads >= h.from {
		return "code", "signature", h.ar, h.err
	}

	return "code", "signature", h.ar, nil
}

func (h *faultCodeHandler) UpdateLastChecked(_ context.Context, _ oauth2.AccessRequester, _ oauth2.Requester) error {
	return nil
}

func (h *faultCodeHandler) InvalidateSession(_ context.Context, _ string, _ oauth2.Requester) error {
	return h.invalidate
}

func (h *faultCodeHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	return false
}

func (h *faultCodeHandler) CanHandleTokenEndpointRequest(_ context.Context, _ oauth2.AccessRequester) bool {
	return true
}

func (h *faultCodeHandler) DeviceCodeSignature(_ context.Context, code string) (string, error) {
	return code, nil
}

type faultClients struct {
	err error
}

func (c faultClients) GetClient(_ context.Context, _ string) (oauth2.Client, error) {
	return nil, c.err
}

type faultIssuer struct {
	jwt.Issuer

	err error
	key *jose.JSONWebKey
}

func (i *faultIssuer) GetIssuerStrictJWK(_ context.Context, _, _, _ string) (*jose.JSONWebKey, error) {
	if i.key != nil {
		return i.key, nil
	}

	return nil, i.err
}
