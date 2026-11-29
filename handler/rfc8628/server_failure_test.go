// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8628_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8628"
)

func TestDeviceCodeTokenHandlerReturnsTheSessionOnlyForAnInvalidatedCode(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		returned bool
	}{
		{"ShouldReturnTheSessionOfAnInvalidatedCode", oauth2.ErrInvalidatedDeviceCode, true},
		{"ShouldReturnTheSessionOfAJoinedInvalidatedCode", errors.Join(errors.New("lookup"), oauth2.ErrInvalidatedDeviceCode), true},
		{"ShouldNotReturnTheSessionWhenAFailureWrapsInvalidated", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInvalidatedDeviceCode), false},
		{"ShouldNotReturnTheSessionWhenARateLimitWrapsInvalidated", oauth2.ErrTooManyRequests.WithWrap(oauth2.ErrInvalidatedDeviceCode), false},
		{"ShouldNotReturnTheSessionWhenNotFound", oauth2.ErrNotFound, false},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					inner := newStore()

					grant := newCrossDeviceGrant(t, inner, config, time.Now().UTC())

					handler := &DeviceCodeTokenHandler{Storage: &faultDeviceCodeStore{crossDeviceStore: inner, err: tc.have}, Strategy: &o2hmacshaStrategy, Config: config}

					code, signature, requester, err := handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, time.Now().UTC()))

					require.ErrorIs(t, err, tc.have)

					if tc.returned {
						assert.NotNil(t, requester)
						assert.Equal(t, grant.deviceCode, code)
						assert.Equal(t, grant.signature, signature)
					} else {
						assert.Nil(t, requester)
						assert.Empty(t, code)
						assert.Empty(t, signature)
					}
				})
			}
		})
	}
}

func TestDeviceCodeTokenHandlerPassesAStoreFailureThrough(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldPassThroughTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
		{"ShouldReportARejectionAsAServerError", oauth2.ErrInvalidRequest, oauth2.ErrServerError},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					inner := newStore()

					grant := newCrossDeviceGrant(t, inner, config, time.Now().UTC())

					handler := &DeviceCodeTokenHandler{Storage: &faultUpdateDeviceCodeStore{crossDeviceStore: inner, err: tc.have}, Strategy: &o2hmacshaStrategy, Config: config}

					_, _, _, err := handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, time.Now().UTC()))

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestDeviceCodeTokenHandlerSlowDownLimitInvalidationOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAnswerInvalidGrantWhenInvalidated", nil, oauth2.ErrInvalidGrant},
		{"ShouldAnswerInvalidGrantWhenAlreadyInvalidated", oauth2.ErrInvalidatedDeviceCode, oauth2.ErrInvalidGrant},
		{"ShouldPassThroughAFailureWrappingInvalidated", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInvalidatedDeviceCode), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{
						RFC8628UserVerificationURL:  "https://example.com/device",
						RFC8628TokenPollingInterval: 10 * time.Second,
						RFC8628SlowDownLimit:        1,
					}

					inner := newStore()

					at := time.Now().UTC()

					grant := newCrossDeviceGrant(t, inner, config, at)

					handler := &DeviceCodeTokenHandler{Storage: &faultInvalidateDeviceCodeStore{crossDeviceStore: inner, err: tc.have}, Strategy: &o2hmacshaStrategy, Config: config}

					_, _, _, err := handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, at))
					require.ErrorIs(t, err, oauth2.ErrAuthorizationPending)

					_, _, _, err = handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, at.Add(time.Second)))
					require.ErrorIs(t, err, oauth2.ErrSlowDown)

					_, _, _, err = handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, at.Add(2*time.Second)))

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestDeviceAuthorizeHandlersPassAStoreFailureThrough(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldPassThroughTemporarilyUnavailable", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
		{"ShouldReportARejectionAsAServerError", oauth2.ErrInvalidRequest, oauth2.ErrServerError},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					inner := newStore()

					grant := newCrossDeviceGrant(t, inner, config, time.Now().UTC())

					device := DeviceAuthorizeHandler{Storage: &faultCreateDeviceCodeStore{crossDeviceStore: inner, err: tc.have}, Strategy: &o2hmacshaStrategy, Config: config}

					request := oauth2.NewDeviceAuthorizeRequest()
					request.SetID("another-grant")
					request.RequestedAt = time.Now().UTC()
					request.Client = &oauth2.DefaultClient{ID: "device"}
					request.SetSession(&oauth2.DefaultSession{})

					err := device.HandleRFC8628DeviceAuthorizeEndpointRequest(t.Context(), request, oauth2.NewDeviceAuthorizeResponse())

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))

					user := &UserAuthorizeHandler{Storage: &faultUserCodeStore{crossDeviceStore: inner, err: tc.have}, Strategy: &o2hmacshaStrategy, Config: config}

					err = user.HandleRFC8628UserAuthorizeEndpointRequest(t.Context(), newUserCodeRequest(grant.userCode, "alice"))

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestDeviceAuthorizeHandlerUserCodeOutermostDecides(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		store    faultDeviceStore
		expected *oauth2.RFC6749Error
		lookups  int
		creates  int
	}{
		{name: "ShouldCreateWhenTheUserCodeIsNotFound", lookups: 1, creates: 1},
		{name: "ShouldRetryWhenTheUserCodeIsDuplicated", store: faultDeviceStore{create: oauth2.ErrDuplicateUserCode, createOnce: true}, lookups: 2, creates: 2},
		{name: "ShouldRetryWhenAJoinedDuplicateIsReported", store: faultDeviceStore{create: errors.Join(errors.New("insert"), oauth2.ErrDuplicateUserCode), createOnce: true}, lookups: 2, creates: 2},
		{name: "ShouldNotRetryWhenAFailureWrapsADuplicate", store: faultDeviceStore{create: failure(oauth2.ErrDuplicateUserCode)}, expected: oauth2.ErrTemporarilyUnavailable, lookups: 1, creates: 1},
		{name: "ShouldNotCreateWhenALookupFailureWrapsNotFound", store: faultDeviceStore{lookup: failure(oauth2.ErrNotFound)}, expected: oauth2.ErrTemporarilyUnavailable, lookups: 1},
		{name: "ShouldNotRetryWhenALookupFailureWrapsInvalidated", store: faultDeviceStore{lookup: failure(oauth2.ErrInvalidatedDeviceCode)}, expected: oauth2.ErrTemporarilyUnavailable, lookups: 1},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					store := tc.store

					store.crossDeviceStore = newStore()

					handler := DeviceAuthorizeHandler{Storage: &store, Strategy: &o2hmacshaStrategy, Config: config}

					request := oauth2.NewDeviceAuthorizeRequest()
					request.SetID("grant")
					request.RequestedAt = time.Now().UTC()
					request.Client = &oauth2.DefaultClient{ID: "device"}
					request.SetSession(&oauth2.DefaultSession{})

					err := handler.HandleRFC8628DeviceAuthorizeEndpointRequest(t.Context(), request, oauth2.NewDeviceAuthorizeResponse())

					if tc.expected == nil {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
					} else {
						require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
					}

					assert.Equal(t, tc.lookups, store.lookups)
					assert.Equal(t, tc.creates, store.creates)
				})
			}
		})
	}
}

func TestUserAuthorizeHandlerOutermostDecides(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		store    faultDeviceStore
		expected *oauth2.RFC6749Error
		cause    error
	}{
		{name: "ShouldAccept"},
		{name: "ShouldRejectAnUnknownUserCode", store: faultDeviceStore{lookup: oauth2.ErrNotFound}, expected: oauth2.ErrInvalidGrant, cause: oauth2.ErrUserCodeUnknown},
		{name: "ShouldRejectADecidedUserCode", store: faultDeviceStore{lookup: oauth2.ErrInvalidatedDeviceCode}, expected: oauth2.ErrInvalidGrant, cause: oauth2.ErrUserCodeDecided},
		{name: "ShouldPassThroughALookupFailureWrappingNotFound", store: faultDeviceStore{lookup: failure(oauth2.ErrNotFound)}, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughALookupFailureWrappingInvalidated", store: faultDeviceStore{lookup: failure(oauth2.ErrInvalidatedDeviceCode)}, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldRejectAClaimedUserCode", store: faultDeviceStore{claim: oauth2.ErrUserCodeClaimed}, expected: oauth2.ErrInvalidGrant, cause: oauth2.ErrUserCodeClaimed},
		{name: "ShouldPassThroughAClaimFailureWrappingClaimed", store: faultDeviceStore{claim: failure(oauth2.ErrUserCodeClaimed)}, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAClaimFailureWrappingDecided", store: faultDeviceStore{claim: failure(oauth2.ErrDeviceAuthorizeDecided)}, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAClaimFailureWrappingNotFound", store: faultDeviceStore{claim: failure(oauth2.ErrNotFound)}, expected: oauth2.ErrTemporarilyUnavailable},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					store := tc.store

					store.crossDeviceStore = newStore()

					grant := newCrossDeviceGrant(t, store.crossDeviceStore, config, time.Now().UTC())

					handler := &UserAuthorizeHandler{Storage: &store, Strategy: &o2hmacshaStrategy, Config: config}

					err := handler.HandleRFC8628UserAuthorizeEndpointRequest(t.Context(), newUserCodeRequest(grant.userCode, "alice"))

					if tc.expected == nil {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

						return
					}

					require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)

					if tc.cause != nil {
						assert.ErrorIs(t, err, tc.cause)
					}
				})
			}
		})
	}
}

func TestUserAuthorizeHandlerDecisionOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldDecide", nil, nil},
		{"ShouldRejectWhenAlreadyDecided", oauth2.ErrDeviceAuthorizeDecided, oauth2.ErrInvalidGrant},
		{"ShouldRejectWhenNotFound", oauth2.ErrNotFound, oauth2.ErrInvalidGrant},
		{"ShouldPassThroughAFailureWrappingDecided", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrDeviceAuthorizeDecided), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughAFailureWrappingNotFound", oauth2.ErrTooManyRequests.WithWrap(oauth2.ErrNotFound), oauth2.ErrTooManyRequests},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					store := &faultDeviceStore{crossDeviceStore: newStore(), decide: tc.have}

					grant := newCrossDeviceGrant(t, store.crossDeviceStore, config, time.Now().UTC())

					decided := *getCrossDeviceGrant(t, store.crossDeviceStore, grant)
					request := &decided

					request.SetStatus(oauth2.DeviceAuthorizeStatusApproved)

					handler := &UserAuthorizeHandler{Storage: store, Strategy: &o2hmacshaStrategy, Config: config}

					err := handler.PopulateRFC8628UserAuthorizeEndpointResponse(t.Context(), request, oauth2.NewRFC8628UserAuthorizeResponse())

					if tc.expected == nil {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

						return
					}

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

func TestDeviceCodeTokenHandlerClassifiesStrategyFailures(t *testing.T) {
	testCases := []struct {
		name      string
		signature error
		validate  error
		expected  *oauth2.RFC6749Error
	}{
		{name: "ShouldAnswerPending", expected: oauth2.ErrAuthorizationPending},
		{name: "ShouldRejectADeviceCodeOfAnotherFormat", signature: oauth2.ErrInvalidTokenFormat, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughASignatureFailure", signature: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldReportASignatureErrorWhichIsNotAnRFC6749Error", signature: errors.New("secret unavailable"), expected: oauth2.ErrServerError},
		{name: "ShouldAnswerAnExpiredDeviceCode", validate: oauth2.ErrDeviceExpiredToken, expected: oauth2.ErrDeviceExpiredToken},
		{name: "ShouldNotReadAFailureWrappingAnExpiryAsExpired", validate: oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrDeviceExpiredToken), expected: oauth2.ErrAuthorizationPending},
	}

	for name, newStore := range crossDeviceStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := &oauth2.Config{RFC8628UserVerificationURL: "https://example.com/device"}

					store := newStore()

					grant := newCrossDeviceGrant(t, store, config, time.Now().UTC())

					handler := &DeviceCodeTokenHandler{Storage: store, Strategy: &faultCodeStrategy{CodeStrategy: &o2hmacshaStrategy, signature: tc.signature, validate: tc.validate}, Config: config}

					_, _, _, err := handler.GetCodeAndSession(t.Context(), newDevicePoll(grant, time.Now().UTC()))

					assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				})
			}
		})
	}
}

type faultCodeStrategy struct {
	CodeStrategy

	signature error
	validate  error
}

func (s *faultCodeStrategy) RFC8628DeviceCodeSignature(ctx context.Context, code string) (string, error) {
	if s.signature != nil {
		return "", s.signature
	}

	return s.CodeStrategy.RFC8628DeviceCodeSignature(ctx, code)
}

func (s *faultCodeStrategy) ValidateRFC8628DeviceCode(ctx context.Context, request oauth2.Requester, code string) error {
	if s.validate != nil {
		return s.validate
	}

	return s.CodeStrategy.ValidateRFC8628DeviceCode(ctx, request, code)
}

type faultDeviceStore struct {
	crossDeviceStore

	lookup     error
	create     error
	createOnce bool
	claim      error
	decide     error

	lookups int
	creates int
}

func (s *faultDeviceStore) GetDeviceCodeSessionByUserCode(ctx context.Context, signature string, session oauth2.Session) (oauth2.DeviceAuthorizeRequester, error) {
	s.lookups++

	if s.lookup != nil {
		return nil, s.lookup
	}

	return s.crossDeviceStore.GetDeviceCodeSessionByUserCode(ctx, signature, session)
}

func (s *faultDeviceStore) CreateDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	s.creates++

	if s.create != nil && (!s.createOnce || s.creates == 1) {
		return s.create
	}

	return s.crossDeviceStore.CreateDeviceCodeSession(ctx, signature, request)
}

func (s *faultDeviceStore) ClaimDeviceCodeSession(ctx context.Context, signature, subject string) error {
	if s.claim != nil {
		return s.claim
	}

	return s.crossDeviceStore.(ClaimStorage).ClaimDeviceCodeSession(ctx, signature, subject)
}

func (s *faultDeviceStore) DecideDeviceCodeSession(ctx context.Context, signature string, request oauth2.DeviceAuthorizeRequester) error {
	if s.decide != nil {
		return s.decide
	}

	return s.crossDeviceStore.DecideDeviceCodeSession(ctx, signature, request)
}

type faultInvalidateDeviceCodeStore struct {
	crossDeviceStore

	err error
}

func (s *faultInvalidateDeviceCodeStore) InvalidateDeviceCodeSession(ctx context.Context, signature string) error {
	if s.err != nil {
		return s.err
	}

	return s.crossDeviceStore.InvalidateDeviceCodeSession(ctx, signature)
}

type faultCreateDeviceCodeStore struct {
	crossDeviceStore

	err error
}

func (s *faultCreateDeviceCodeStore) CreateDeviceCodeSession(_ context.Context, _ string, _ oauth2.DeviceAuthorizeRequester) error {
	return s.err
}

type faultUserCodeStore struct {
	crossDeviceStore

	err error
}

func (s *faultUserCodeStore) ClaimDeviceCodeSession(ctx context.Context, signature, subject string) error {
	return s.crossDeviceStore.(ClaimStorage).ClaimDeviceCodeSession(ctx, signature, subject)
}

func (s *faultUserCodeStore) GetDeviceCodeSessionByUserCode(_ context.Context, _ string, _ oauth2.Session) (oauth2.DeviceAuthorizeRequester, error) {
	return nil, s.err
}

type faultUpdateDeviceCodeStore struct {
	crossDeviceStore

	err error
}

func (s *faultUpdateDeviceCodeStore) UpdateDeviceCodeSession(_ context.Context, _ string, _ oauth2.DeviceAuthorizeRequester) error {
	return s.err
}

type faultDeviceCodeStore struct {
	crossDeviceStore

	err error
}

func (s *faultDeviceCodeStore) GetDeviceCodeSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.DeviceAuthorizeRequester, error) {
	request, _ := s.crossDeviceStore.GetDeviceCodeSession(ctx, signature, session)

	return request, s.err
}
