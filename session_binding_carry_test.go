// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

func TestCarrySessionBindingGrantManagementRestored(t *testing.T) {
	type store interface {
		CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) (err error)
		GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error)
	}

	testCases := []struct {
		name  string
		store store
	}{
		{name: "MemoryStore", store: storage.NewMemoryStore()},
		{name: "HydratingMemoryStore", store: storage.NewHydratingMemoryStore()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			identifier := "account-1"

			newPermissions := func() *oauth2.GrantPermissions {
				return &oauth2.GrantPermissions{
					Scopes: []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}}, {Scope: "write", Resource: []string{"https://rs2"}, Audience: []string{"https://rs1", "https://rs2"}}},
					Claims: []string{"email"},
					AuthorizationDetails: oauth2.AuthorizationDetails{{
						Type:       "account_information",
						Locations:  []string{"https://rs1"},
						Actions:    []string{"read"},
						Identifier: &identifier,
						Extra:      map[string]any{"limit": map[string]any{"currency": "EUR"}},
					}},
				}
			}

			request := oauth2.NewRequest()
			request.ID = "request-1"
			request.Client = &oauth2.DefaultClient{ID: "client-1"}
			request.Session = &oauth2.DefaultSession{
				Subject:               "alice",
				GrantID:               "grant-1",
				GrantManagementAction: oauth2.GrantManagementActionMerge,
				GrantPermissions:      newPermissions(),
			}

			require.NoError(t, tc.store.CreateAccessTokenSession(ctx, "signature", request))

			restored, err := tc.store.GetAccessTokenSession(ctx, "signature", &oauth2.DefaultSession{})
			require.NoError(t, err)

			session := &oauth2.DefaultSession{Subject: "alice"}

			oauth2.CarrySessionBindingForTest(restored.GetSession(), session)

			assert.Equal(t, "alice", session.GetSubject())
			assert.Equal(t, "grant-1", session.GetGrantID())
			assert.Equal(t, oauth2.GrantManagementActionMerge, session.GetGrantManagementAction())

			actual := session.GetGrantPermissions()
			require.NotNil(t, actual)

			assert.NotSame(t, restored.GetSession().(*oauth2.DefaultSession).GrantPermissions, actual)
			assert.Equal(t, newPermissions().Scopes, actual.Scopes)
			assert.Equal(t, newPermissions().AudienceValues(), actual.AudienceValues())
			assert.Equal(t, newPermissions().Claims, actual.Claims)
			assert.Equal(t, oauth2.Arguments{"read", "write"}, actual.ScopeValues())
			assert.Equal(t, oauth2.Arguments{"https://rs1", "https://rs2"}, actual.ResourceValues())

			expected, err := json.Marshal(newPermissions())
			require.NoError(t, err)

			data, err := json.Marshal(actual)
			require.NoError(t, err)

			assert.JSONEq(t, string(expected), string(data))
		})
	}
}

func TestCarrySessionBindingGrantManagementAsOneState(t *testing.T) {
	replacement := func() *oauth2.DefaultSession {
		return &oauth2.DefaultSession{
			Subject:               "alice",
			GrantID:               "grant-2",
			GrantManagementAction: oauth2.GrantManagementActionMerge,
			GrantPermissions:      &oauth2.GrantPermissions{Scopes: []oauth2.GrantScope{{Scope: "admin"}}},
			GrantGeneration:       3,
			GrantApprovedAt:       time.Unix(1700000000, 0).UTC(),
		}
	}

	t.Run("ShouldReplaceEveryFieldIncludingEmptyOnes", func(t *testing.T) {
		session := replacement()

		oauth2.CarrySessionBindingForTest(&oauth2.DefaultSession{GrantID: "grant-1", GrantManagementAction: oauth2.GrantManagementActionReplace}, session)

		assert.Equal(t, "grant-1", session.GetGrantID())
		assert.Equal(t, oauth2.GrantManagementActionReplace, session.GetGrantManagementAction())
		assert.Nil(t, session.GetGrantPermissions())
		assert.Zero(t, session.GetGrantGeneration())
		assert.Zero(t, session.GetGrantApprovedAt())
	})

	t.Run("ShouldClearTheSessionWhenTheRequestHasNoGrant", func(t *testing.T) {
		session := replacement()

		oauth2.CarrySessionBindingForTest(&oauth2.DefaultSession{}, session)

		assert.Equal(t, &oauth2.DefaultSession{Subject: "alice"}, session)
	})
}

func TestCarrySessionBindingClientAttestation(t *testing.T) {
	testCases := []struct {
		name  string
		store interface {
			CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) (err error)
			GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.Requester, err error)
		}
	}{
		{name: "MemoryStore", store: storage.NewMemoryStore()},
		{name: "HydratingMemoryStore", store: storage.NewHydratingMemoryStore()},
	}

	for _, store := range testCases {
		t.Run(store.name, func(t *testing.T) {
			request := oauth2.NewRequest()
			request.ID = "request-1"
			request.Client = &oauth2.DefaultClient{ID: "client-1"}
			request.Session = &oauth2.DefaultSession{Subject: "alice", ClientAttestationJWKThumbprint: "jkt-1"}

			require.NoError(t, store.store.CreateAccessTokenSession(t.Context(), "signature", request))

			restored, err := store.store.GetAccessTokenSession(t.Context(), "signature", &oauth2.DefaultSession{})
			require.NoError(t, err)

			session := &oauth2.DefaultSession{Subject: "alice"}

			require.NoError(t, oauth2.ValidateSessionBindingCarryForTest(restored.GetSession(), session))

			oauth2.CarrySessionBindingForTest(restored.GetSession(), session)

			assert.Equal(t, "jkt-1", session.GetClientAttestationJWKThumbprint())

			err = oauth2.ValidateSessionBindingCarryForTest(restored.GetSession(), &carrySessionBindingPlainSession{Session: &oauth2.DefaultSession{}})

			require.Error(t, err)
			assert.Equal(t, "server_error", oauth2.ErrorToRFC6749Error(err).ErrorField)
		})
	}
}

type carrySessionBindingPlainSession struct {
	oauth2.Session
}
