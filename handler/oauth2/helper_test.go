// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestGetExpiresIn(t *testing.T) {
	now := time.Now().UTC()
	r := oauth2.NewAccessRequest(&oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{
			oauth2.AccessToken: now.Add(time.Hour),
		},
	})
	assert.Equal(t, time.Hour, getExpiresIn(r, oauth2.AccessToken, time.Millisecond, now))
}

func TestIssueAccessToken(t *testing.T) {
	ctrl := gomock.NewController(t)
	areq := &oauth2.AccessRequest{}
	accessStrat := mock.NewMockAccessTokenStrategy(ctrl)

	accessStore := mock.NewMockAccessTokenStorage(ctrl)
	defer ctrl.Finish()

	helper := HandleHelper{
		AccessTokenStorage:  accessStore,
		AccessTokenStrategy: accessStrat,
		Config: &oauth2.Config{
			AccessTokenLifespan: time.Hour,
		},
	}

	areq.Session = &oauth2.DefaultSession{}
	testCases := []struct {
		name     string
		details  oauth2.AuthorizationDetails
		mock     func()
		expected *oauth2.RFC6749Error
	}{
		{
			name: "ShouldFailWhenTheStrategyCannotGenerateTheToken",
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("", "", errors.New("signer unavailable"))
			},
			expected: oauth2.ErrServerError,
		},
		{
			name: "ShouldFailWhenTheSessionCannotBePersisted",
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("token", "signature", nil)
				accessStore.EXPECT().CreateAccessTokenSession(t.Context(), "signature", gomock.Eq(areq.Sanitize([]string{}))).Return(errors.New("connection reset"))
			},
			expected: oauth2.ErrServerError,
		},
		{
			name: "ShouldFailAsAServerErrorWhenTheSessionIsNotFound",
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("token", "signature", nil)
				accessStore.EXPECT().CreateAccessTokenSession(t.Context(), "signature", gomock.Any()).Return(oauth2.ErrNotFound)
			},
			expected: oauth2.ErrServerError,
		},
		{
			name: "ShouldPassThroughATemporaryFailure",
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("token", "signature", nil)
				accessStore.EXPECT().CreateAccessTokenSession(t.Context(), "signature", gomock.Any()).Return(oauth2.ErrTemporarilyUnavailable)
			},
			expected: oauth2.ErrTemporarilyUnavailable,
		},
		{
			name: "ShouldIssueTheToken",
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("token", "signature", nil)
				accessStore.EXPECT().CreateAccessTokenSession(t.Context(), "signature", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
		},
		{
			name:    "ShouldIssueTheTokenWithAuthorizationDetails",
			details: oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}}},
			mock: func() {
				accessStrat.EXPECT().GenerateAccessToken(t.Context(), areq).Return("token", "signature", nil)
				accessStore.EXPECT().CreateAccessTokenSession(t.Context(), "signature", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			aresp := &oauth2.AccessResponse{Extra: map[string]any{}}

			areq.SetGrantedAuthorizationDetails(tc.details)

			tc.mock()

			signature, err := helper.IssueAccessToken(t.Context(), helper.Config.GetAccessTokenLifespan(t.Context()), areq, aresp)

			if tc.expected != nil {
				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
				assert.Empty(t, signature)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "signature", signature)

			if tc.details == nil {
				assert.NotContains(t, aresp.Extra, consts.AccessResponseAuthorizationDetails)
			} else {
				assert.Equal(t, tc.details, aresp.Extra[consts.AccessResponseAuthorizationDetails])
			}
		})
	}
}

type memoryStoreCase[S any] struct {
	name string
	new  func() S
}

func memoryStoreCases[S any]() []memoryStoreCase[S] {
	return []memoryStoreCase[S]{
		{"MemoryStore", func() S { return any(storage.NewMemoryStore()).(S) }},
		{"HydratingMemoryStore", func() S { return any(storage.NewHydratingMemoryStore()).(S) }},
	}
}

func memoryStoreOf(store any) *storage.MemoryStore {
	switch s := store.(type) {
	case *storage.HydratingMemoryStore:
		return s.MemoryStore
	case *storage.MemoryStore:
		return s
	default:
		return nil
	}
}
