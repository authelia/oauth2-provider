// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestMemoryStoreGrant(t *testing.T) {
	stores := []struct {
		name  string
		store func() oauth2.GrantManagementStorage
	}{
		{name: "MemoryStore", store: func() oauth2.GrantManagementStorage { return NewMemoryStore() }},
		{name: "HydratingMemoryStore", store: func() oauth2.GrantManagementStorage { return NewHydratingMemoryStore() }},
		{name: "ZeroValueMemoryStore", store: func() oauth2.GrantManagementStorage { return &MemoryStore{} }},
	}

	testCases := []struct {
		name  string
		check func(t *testing.T, s oauth2.GrantManagementStorage)
	}{
		{
			name: "ShouldCreateGetUpdateDelete",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				require.NoError(t, s.CreateGrant(ctx, newTestGrant("g1")))

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, newTestGrant("g1"), got)

				updated := newTestGrant("g1")
				updated.Permissions = oauth2.GrantPermissions{Scopes: []oauth2.GrantScope{{Scope: "write"}}}
				updated.Requests = []oauth2.GrantRequest{{ID: "request-2", Refreshable: true}}
				updated.UpdatedBy = "authorization_server"
				updated.ExpiresAt = time.Time{}

				require.NoError(t, s.UpdateGrant(ctx, updated))

				updated.Version++

				got, err = s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, updated, got)

				require.NoError(t, s.DeleteGrant(ctx, "g1"))

				_, err = s.GetGrant(ctx, "g1")
				assert.ErrorIs(t, err, oauth2.ErrNotFound)

				assert.ErrorIs(t, s.UpdateGrant(ctx, updated), oauth2.ErrNotFound)
			},
		},
		{
			name: "ShouldReturnNotFoundForUnknownGrant",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				got, err := s.GetGrant(ctx, "unknown")
				assert.Nil(t, got)
				assert.True(t, errors.Is(err, oauth2.ErrNotFound))

				assert.True(t, errors.Is(s.UpdateGrant(ctx, newTestGrant("unknown")), oauth2.ErrNotFound))

				assert.ErrorIs(t, s.DeleteGrant(ctx, "unknown"), oauth2.ErrNotFound)
			},
		},
		{
			name: "ShouldRejectInvalidOrDuplicateGrant",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				assert.True(t, errors.Is(s.CreateGrant(ctx, nil), oauth2.ErrServerError))
				assert.True(t, errors.Is(s.CreateGrant(ctx, &oauth2.Grant{}), oauth2.ErrServerError))
				assert.True(t, errors.Is(s.UpdateGrant(ctx, nil), oauth2.ErrServerError))

				require.NoError(t, s.CreateGrant(ctx, newTestGrant("g1")))

				duplicate := newTestGrant("g1")
				duplicate.Subject = "mallory"

				assert.True(t, errors.Is(s.CreateGrant(ctx, duplicate), oauth2.ErrServerError))

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, "alice", got.Subject)
			},
		},
		{
			name: "ShouldNotAliasReturnedGrant",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				require.NoError(t, s.CreateGrant(ctx, newTestGrant("g1")))

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)

				mutateTestGrant(got)

				got, err = s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, newTestGrant("g1"), got)
			},
		},
		{
			name: "ShouldNotAliasStoredGrant",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				created := newTestGrant("g1")

				require.NoError(t, s.CreateGrant(ctx, created))

				mutateTestGrant(created)

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, newTestGrant("g1"), got)

				updated := newTestGrant("g1")

				require.NoError(t, s.UpdateGrant(ctx, updated))

				mutateTestGrant(updated)

				expected := newTestGrant("g1")
				expected.Version++

				got, err = s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, expected, got)
			},
		},
		{
			name: "ShouldRefuseAnUpdateOfAnotherVersion",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				require.NoError(t, s.CreateGrant(ctx, newTestGrant("g1")))

				first, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)

				second := first.Clone()

				first.AddRequest(oauth2.GrantRequest{ID: "first", Refreshable: true})
				second.AddRequest(oauth2.GrantRequest{ID: "second", Refreshable: true})

				require.NoError(t, s.UpdateGrant(ctx, first))
				require.ErrorIs(t, s.UpdateGrant(ctx, second), oauth2.ErrSerializationFailure)

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.Equal(t, first.RequestIDs(), got.RequestIDs())
			},
		},
		{
			name: "ShouldRetainEveryConcurrentUpdate",
			check: func(t *testing.T, s oauth2.GrantManagementStorage) {
				ctx := t.Context()

				created := newTestGrant("g1")

				require.NoError(t, s.CreateGrant(ctx, created))

				expected := slices.Clone(created.RequestIDs())

				var wg sync.WaitGroup

				for i := range 16 {
					id := fmt.Sprintf("concurrent-%d", i)
					expected = append(expected, id)

					wg.Go(func() {
						_, err := oauth2.ModifyGrant(ctx, s, "g1", func(grant *oauth2.Grant) (changed bool, err error) {
							grant.AddRequest(oauth2.GrantRequest{ID: id, Refreshable: true})

							return true, nil
						})

						assert.NoError(t, err)
					})
				}

				wg.Wait()

				got, err := s.GetGrant(ctx, "g1")
				require.NoError(t, err)
				assert.ElementsMatch(t, expected, got.RequestIDs())
			},
		},
	}

	for _, store := range stores {
		t.Run(store.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					tc.check(t, store.store())
				})
			}
		})
	}
}

func TestModifyGrantRemovesExpiredRequests(t *testing.T) {
	store := NewMemoryStore()

	grant := newTestGrant("grant-1")
	later := time.Now().UTC().Add(time.Hour)

	grant.Requests = []oauth2.GrantRequest{{ID: "code", Refreshable: true}, {ID: "expired", ExpiresAt: time.Now().UTC().Add(-time.Second)}, {ID: "active", ExpiresAt: later}}

	require.NoError(t, store.CreateGrant(t.Context(), grant))

	modified, err := oauth2.ModifyGrant(t.Context(), store, "grant-1", func(*oauth2.Grant) (bool, error) { return true, nil })
	require.NoError(t, err)

	assert.Equal(t, []string{"code", "active"}, modified.RequestIDs())
}

func TestModifyGrantAppliesEveryConcurrentChange(t *testing.T) {
	const changes = 32

	store := NewMemoryStore()
	grant := newTestGrant("grant-1")

	grant.Requests = nil

	require.NoError(t, store.CreateGrant(t.Context(), grant))

	var wg sync.WaitGroup

	for i := range changes {
		wg.Go(func() {
			_, err := oauth2.ModifyGrant(t.Context(), store, "grant-1", func(grant *oauth2.Grant) (bool, error) {
				grant.AddRequest(oauth2.GrantRequest{ID: strconv.Itoa(i)})

				return true, nil
			})
			assert.NoError(t, err)
		})
	}

	wg.Wait()

	stored, err := store.GetGrant(t.Context(), "grant-1")
	require.NoError(t, err)
	assert.Len(t, stored.Requests, changes)
}

func newTestGrant(id string) *oauth2.Grant {
	return &oauth2.Grant{
		ID:       id,
		ClientID: "client-1",
		Subject:  "alice",
		Permissions: oauth2.GrantPermissions{
			Scopes:               []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}, Audience: []string{"https://rs1"}}},
			Claims:               []string{"email"},
			AuthorizationDetails: oauth2.AuthorizationDetails{{Type: "account_information", Actions: []string{"read"}}},
		},
		CreatedAt: time.Unix(1700000000, 0).UTC(),
		UpdatedAt: time.Unix(1700000100, 0).UTC(),
		ExpiresAt: time.Unix(1700003600, 0).UTC(),
		UpdatedBy: "client",
		Requests:  []oauth2.GrantRequest{{ID: "request-1", Refreshable: true}},
	}
}

func mutateTestGrant(grant *oauth2.Grant) {
	grant.Subject = "mallory"
	grant.Requests[0].ID = "mutated"
	grant.Permissions.Scopes[0].Scope = "mutated"
	grant.Permissions.Scopes[0].Resource[0] = "https://mutated"
	grant.Permissions.Scopes[0].Audience[0] = "https://mutated"
	grant.Permissions.Claims[0] = "mutated"
	grant.Permissions.AuthorizationDetails[0].Actions[0] = "mutated"
}
