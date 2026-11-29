// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ciba_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/ciba"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestCIBATokenEndpointLookupOutermostDecides(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		revoked  bool
	}{
		{name: "ShouldAnswerPending", expected: oauth2.ErrAuthorizationPending},
		{name: "ShouldRejectAnUnknownRequest", have: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldRevokeForAnInvalidatedRequest", have: oauth2.ErrInvalidatedCIBASession, expected: oauth2.ErrInvalidGrant, revoked: true},
		{name: "ShouldPassThroughAFailureWrappingNotFound", have: failure(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldNotRevokeForAFailureWrappingInvalidated", have: failure(oauth2.ErrInvalidatedCIBASession), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughTemporarilyUnavailable", have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), expected: oauth2.ErrServerError},
	}

	for _, sc := range tokenTestStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				store := &faultTokenTestStore{tokenTestStore: sc.new(), get: tc.have}

				f := newTokenFixture(store, nil)

				client := newTokenTestClient("client", consts.CIBAModePoll)

				id, _ := f.create(t, client, consts.CIBAModePoll, time.Minute)

				_, err := f.poll(t.Context(), client, id, time.Now().UTC())

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, tc.revoked, store.revocations > 0)
			})
		}
	}
}

func TestCIBATokenEndpointSlowDownLimitInvalidationOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAnswerInvalidRequestWhenInvalidated", nil, oauth2.ErrInvalidRequest},
		{"ShouldAnswerInvalidRequestWhenAlreadyInvalidated", oauth2.ErrInvalidatedCIBASession, oauth2.ErrInvalidRequest},
		{"ShouldPassThroughAFailureWrappingInvalidated", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrInvalidatedCIBASession), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, sc := range tokenTestStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				store := &faultTokenTestStore{tokenTestStore: sc.new(), invalidate: tc.have}

				f := newTokenFixture(store, func(config *oauth2.Config) { config.CIBASlowDownLimit = 1 })

				client := newTokenTestClient("client", consts.CIBAModePoll)

				id, _ := f.create(t, client, consts.CIBAModePoll, time.Minute)

				at := time.Now().UTC()

				_, err := f.poll(t.Context(), client, id, at)
				require.ErrorIs(t, err, oauth2.ErrAuthorizationPending)

				_, err = f.poll(t.Context(), client, id, at.Add(time.Second))
				require.ErrorIs(t, err, oauth2.ErrSlowDown)

				_, err = f.poll(t.Context(), client, id, at.Add(2*time.Second))

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
			})
		}
	}
}

func TestCIBALongPollingReadOutermostDecides(t *testing.T) {
	failure := func(sentinel error) error {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(sentinel)
	}

	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
		pollable bool
	}{
		{name: "ShouldRejectAnInvalidatedRequest", have: oauth2.ErrInvalidatedCIBASession, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldRejectAnUnknownRequest", have: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAFailureWrappingInvalidated", have: failure(oauth2.ErrInvalidatedCIBASession), expected: oauth2.ErrTemporarilyUnavailable, pollable: true},
		{name: "ShouldPassThroughAFailureWrappingNotFound", have: failure(oauth2.ErrNotFound), expected: oauth2.ErrTemporarilyUnavailable, pollable: true},
		{name: "ShouldPassThroughARateLimit", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests, pollable: true},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), expected: oauth2.ErrServerError, pollable: true},
	}

	for _, sc := range tokenTestStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				store := &faultTokenTestStore{tokenTestStore: sc.new(), get: tc.have, from: 2}

				f := newTokenFixture(store, func(config *oauth2.Config) { config.CIBALongPollingTimeout = time.Second })

				client := newTokenTestClient("client", consts.CIBAModePoll)

				id, signature := f.create(t, client, consts.CIBAModePoll, time.Minute)

				at := time.Now().UTC()

				_, err := f.poll(t.Context(), client, id, at)

				require.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
				assert.GreaterOrEqual(t, store.gets, 2)
				assert.Zero(t, store.revocations)

				if !tc.pollable {
					return
				}

				store.get = nil

				stored, err := f.stored(t, signature)
				require.NoError(t, err)
				assert.Equal(t, oauth2.CIBAStatusPending, stored.GetStatus())

				_, err = f.poll(t.Context(), client, id, at.Add(time.Minute))

				require.True(t, oauth2.IsOutermostError(err, oauth2.ErrAuthorizationPending), "%v", oauth2.ErrorToDebugRFC6749Error(err))
				assert.Zero(t, store.revocations)
			})
		}
	}
}

func TestDecisionHandlerOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectADecidedRequest", oauth2.ErrCIBADecided, oauth2.ErrInvalidRequest},
		{"ShouldReturnNotFound", oauth2.ErrNotFound, oauth2.ErrNotFound},
		{"ShouldPassThroughAFailureWrappingDecided", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrCIBADecided), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &ciba.DecisionHandler{Storage: decideFailingStorage{err: tc.have}}

			err := handler.HandleBackChannelAuthenticationDecision(t.Context(), newDecisionTestRequest(oauth2.CIBAStatusApproved), &oauth2.BackChannelAuthenticationDecisionResult{})

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestCIBATokenEndpointClassifiesSignatureFailures(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectAnAuthRequestIDOfAnotherFormat", oauth2.ErrInvalidTokenFormat, oauth2.ErrInvalidGrant},
		{"ShouldPassThroughASignatureFailure", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughASignatureRateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportASignatureErrorWhichIsNotAnRFC6749Error", errors.New("secret unavailable"), oauth2.ErrServerError},
	}

	for _, sc := range tokenTestStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				f := newTokenFixture(sc.new(), nil)

				f.handler.CodeTokenEndpointHandler.(*ciba.TokenHandler).Strategy = &faultAuthRequestIDStrategy{AuthRequestIDStrategy: f.strategy, signature: tc.have}

				client := newTokenTestClient("client", consts.CIBAModePoll)

				id, _ := f.create(t, client, consts.CIBAModePoll, time.Minute)

				_, err := f.poll(t.Context(), client, id, time.Now().UTC())

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
			})
		}
	}
}

func TestCIBATokenEndpointExpiryOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldAnswerAnExpiredRequest", oauth2.ErrDeviceExpiredToken, oauth2.ErrDeviceExpiredToken},
		{"ShouldNotReadAFailureWrappingAnExpiryAsExpired", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrDeviceExpiredToken), oauth2.ErrAuthorizationPending},
	}

	for _, sc := range tokenTestStores() {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				f := newTokenFixture(sc.new(), nil)

				f.handler.CodeTokenEndpointHandler.(*ciba.TokenHandler).Strategy = &faultAuthRequestIDStrategy{AuthRequestIDStrategy: f.strategy, validate: tc.have}

				client := newTokenTestClient("client", consts.CIBAModePoll)

				id, _ := f.create(t, client, consts.CIBAModePoll, time.Minute)

				_, err := f.poll(t.Context(), client, id, time.Now().UTC())

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
			})
		}
	}
}

type faultAuthRequestIDStrategy struct {
	ciba.AuthRequestIDStrategy

	signature error
	validate  error
}

func (s *faultAuthRequestIDStrategy) CIBAAuthRequestIDSignature(ctx context.Context, token string) (string, error) {
	if s.signature != nil {
		return "", s.signature
	}

	return s.AuthRequestIDStrategy.CIBAAuthRequestIDSignature(ctx, token)
}

func (s *faultAuthRequestIDStrategy) ValidateCIBAAuthRequestID(ctx context.Context, request oauth2.Requester, token string) error {
	if s.validate != nil {
		return s.validate
	}

	return s.AuthRequestIDStrategy.ValidateCIBAAuthRequestID(ctx, request, token)
}

type faultTokenTestStore struct {
	tokenTestStore

	get        error
	from       int
	invalidate error

	mu          sync.Mutex
	gets        int
	revocations int
}

func (s *faultTokenTestStore) GetCIBASession(ctx context.Context, signature string, session oauth2.Session) (oauth2.BackChannelAuthenticationRequester, error) {
	request, err := s.tokenTestStore.GetCIBASession(ctx, signature, session)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.gets++

	if s.get != nil && s.gets >= s.from {
		return request, s.get
	}

	return request, err
}

func (s *faultTokenTestStore) InvalidateCIBASession(ctx context.Context, signature string) error {
	if s.invalidate != nil {
		return s.invalidate
	}

	return s.tokenTestStore.InvalidateCIBASession(ctx, signature)
}

func (s *faultTokenTestStore) RevokeAccessToken(ctx context.Context, requestID string) error {
	s.revocations++

	return s.tokenTestStore.RevokeAccessToken(ctx, requestID)
}

func (s *faultTokenTestStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	s.revocations++

	return s.tokenTestStore.RevokeRefreshToken(ctx, requestID)
}
