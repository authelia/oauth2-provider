// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package idjag_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/idjag"
	"authelia.com/provider/oauth2/storage"
)

func TestRedeemHandlerStorageOutermostDecides(t *testing.T) {
	failure := oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound)

	testCases := []struct {
		name     string
		trust    error
		subject  error
		expected *oauth2.RFC6749Error
	}{
		{name: "ShouldRejectAnUntrustedIssuer", trust: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughAnIssuerFailureWrappingNotFound", trust: failure, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAnIssuerRateLimit", trust: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAnIssuerErrorWhichIsNotAnRFC6749Error", trust: errors.New("connection reset"), expected: oauth2.ErrServerError},
		{name: "ShouldRejectAnUnresolvedSubject", subject: oauth2.ErrNotFound, expected: oauth2.ErrInvalidGrant},
		{name: "ShouldPassThroughASubjectFailureWrappingNotFound", subject: failure, expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRedeemFixture(t, false)

			fixture.handler.Storage = &faultRedeemStorage{RedeemStorage: fixture.store, trust: tc.trust, subject: tc.subject}

			request := newRedeemRequest(fixture.store.Clients[redeemClient], fixture.sign(t, fixture.claims(), "", "", ""), nil)

			err := fixture.handler.HandleTokenEndpointRequest(t.Context(), request)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
		})
	}
}

func TestIssueHandlerStorageOutermostDecides(t *testing.T) {
	failure := oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound)

	testCases := []struct {
		name         string
		relationship error
		subject      error
		expected     *oauth2.RFC6749Error
	}{
		{name: "ShouldRejectAnAudienceWithoutARelationship", relationship: oauth2.ErrNotFound, expected: oauth2.ErrInvalidTarget},
		{name: "ShouldPassThroughARelationshipFailureWrappingNotFound", relationship: failure, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldDenyASubjectWithoutAnIdentifier", subject: oauth2.ErrNotFound, expected: oauth2.ErrAccessDenied},
		{name: "ShouldPassThroughASubjectFailureWrappingNotFound", subject: failure, expected: oauth2.ErrTemporarilyUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler, _, _ := newIssueFixture(t, false)

			handler.Storage = &faultIssueStorage{MemoryStore: handler.Storage.(*storage.MemoryStore), relationship: tc.relationship, subject: tc.subject}

			request := newIssueRequest(t, newIssueSession(time.Now().Add(time.Hour)), nil)
			request.RequestedAudience = oauth2.Arguments{redeemAudience}

			err := handler.HandleTokenEndpointRequest(t.Context(), request)
			if err == nil {
				err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
			}

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
		})
	}
}

type faultRedeemStorage struct {
	idjag.RedeemStorage

	trust   error
	subject error
}

func (s *faultRedeemStorage) GetIDJAGTrustedIssuer(ctx context.Context, issuer string) (*oauth2.IDJAGTrustedIssuer, error) {
	if s.trust != nil {
		return nil, s.trust
	}

	return s.RedeemStorage.GetIDJAGTrustedIssuer(ctx, issuer)
}

func (s *faultRedeemStorage) ResolveIDJAGSubject(ctx context.Context, client oauth2.Client, claims map[string]any) (string, error) {
	if s.subject != nil {
		return "", s.subject
	}

	return s.RedeemStorage.ResolveIDJAGSubject(ctx, client, claims)
}

type faultIssueStorage struct {
	*storage.MemoryStore

	relationship error
	subject      error
}

func (s *faultIssueStorage) GetIDJAGRelationship(ctx context.Context, request oauth2.AccessRequester, audience string) (*oauth2.IDJAGRelationship, error) {
	if s.relationship != nil {
		return nil, s.relationship
	}

	return s.MemoryStore.GetIDJAGRelationship(ctx, request, audience)
}

func (s *faultIssueStorage) GetIDJAGSubject(ctx context.Context, request oauth2.AccessRequester, relationship *oauth2.IDJAGRelationship) (string, error) {
	if s.subject != nil {
		return "", s.subject
	}

	return s.MemoryStore.GetIDJAGSubject(ctx, request, relationship)
}
