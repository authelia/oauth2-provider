// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package grantmgmt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestBindAccessRequestCreate(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			for _, grantType := range []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeOpenIDCIBA} {
				t.Run(grantType, func(t *testing.T) {
					handler, store := newTokenTestHandler(t, sc.new())
					session := newTokenTestSession("created", oauth2.GrantManagementActionCreate)
					request := newTokenTestRequest(session, grantType)

					before := time.Now().UTC()

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

					grant, err := store.GetGrant(t.Context(), "created")
					require.NoError(t, err)

					assert.Equal(t, "created", grant.ID)
					assert.Equal(t, "c", grant.ClientID)
					assert.Equal(t, "alice", grant.Subject)
					assert.Equal(t, *bindTestRequestPermissions(), grant.Permissions)
					assert.Equal(t, []string{"r3"}, grant.RequestIDs())
					assert.Equal(t, oauth2.GrantUpdatedByClient, grant.UpdatedBy)
					assert.Equal(t, "client", grant.UpdatedBy)
					assert.False(t, grant.CreatedAt.Before(before))
					assert.Equal(t, grant.CreatedAt, grant.UpdatedAt)
					assert.True(t, grant.ExpiresAt.IsZero())

					assert.Empty(t, store.refresh)
					assert.Empty(t, store.access)

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

					repeated, err := store.GetGrant(t.Context(), "created")
					require.NoError(t, err)

					assert.Equal(t, grant, repeated)
				})
			}
		})
	}
}

func TestBindAccessRequestMerge(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, sc.new())
			session := newTokenTestSession("stored", oauth2.GrantManagementActionMerge)
			request := newTokenTestRequest(session, consts.GrantTypeAuthorizationCode)

			before := time.Now().UTC()

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			grant, err := store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)

			assert.Equal(t, "c", grant.ClientID)
			assert.Equal(t, "alice", grant.Subject)
			assert.ElementsMatch(t, []string{"read", "write"}, grant.Permissions.ScopeValues())
			assert.Equal(t, oauth2.Arguments{"https://rs1"}, grant.Permissions.ResourceValues())
			assert.ElementsMatch(t, []string{"https://rs1", "https://rs2"}, grant.Permissions.AudienceValues())
			assert.ElementsMatch(t, []string{"address", "email", "name"}, grant.Permissions.Claims)
			assert.ElementsMatch(t, oauth2.AuthorizationDetails{bindTestDetailA, bindTestDetailB}, grant.Permissions.AuthorizationDetails)
			assert.Equal(t, []string{"r1", "r2", "r3"}, grant.RequestIDs())
			assert.Equal(t, "client", grant.UpdatedBy)
			assert.Equal(t, tokenTestCreatedAt, grant.CreatedAt)
			assert.False(t, grant.UpdatedAt.Before(before))

			assert.Equal(t, []string{"r1", "r2"}, store.refresh)
			assert.Empty(t, store.access)

			store.refresh = nil

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			grant, err = store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)

			assert.Equal(t, []string{"r1", "r2", "r3"}, grant.RequestIDs())
			assert.Equal(t, []string{"r1", "r2"}, store.refresh)
		})
	}
}

func TestBindAccessRequestReplace(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, sc.new())
			session := newTokenTestSession("stored", oauth2.GrantManagementActionReplace)
			request := newTokenTestRequest(session, consts.GrantTypeOpenIDCIBA)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			grant, err := store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)

			assert.Equal(t, *bindTestRequestPermissions(), grant.Permissions)
			assert.Equal(t, []string{"r3"}, grant.RequestIDs())
			assert.Equal(t, "client", grant.UpdatedBy)
			assert.Equal(t, tokenTestCreatedAt, grant.CreatedAt)

			assert.Equal(t, []string{"r1", "r2"}, store.refresh)
			assert.Equal(t, []string{"r1", "r2"}, store.access)

			store.refresh, store.access = nil, nil

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			assert.Empty(t, store.refresh)
			assert.Empty(t, store.access)
		})
	}
}

func TestBindAccessRequestRefusal(t *testing.T) {
	failure := errors.New("storage failure")

	testCases := []struct {
		name     string
		action   oauth2.GrantManagementAction
		id       string
		setup    func(t *testing.T, handler *Handler, store *tokenTestStore, session *oauth2.DefaultSession, request *oauth2.AccessRequest)
		err      error
		commit   bool
		written  bool
		appended bool
		replaced bool
		deleted  bool
	}{
		{
			name: "ShouldRefuseAGrantWhichIsGone", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant, deleted: true,
			setup: func(t *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				derr := store.DeleteGrant(t.Context(), "stored")
				require.NoError(t, derr)
			},
		},
		{
			name: "ShouldRefuseAGrantWhichHasExpired", action: oauth2.GrantManagementActionReplace, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(t *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				grant, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				grant.ExpiresAt = time.Now().UTC().Add(-time.Second)

				require.NoError(t, store.UpdateGrant(t.Context(), grant))
			},
		},
		{
			name: "ShouldRefuseAGrantWhichIsRevoked", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(t *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				grant, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				grant.RevokedAt = time.Now().UTC()

				require.NoError(t, store.UpdateGrant(t.Context(), grant))
			},
		},
		{
			name: "ShouldRefuseAMergeAuthorizedBeforeAReplace", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(t *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				grant, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				grant.Generation++

				require.NoError(t, store.UpdateGrant(t.Context(), grant))
			},
		},
		{
			name: "ShouldRefuseAGrantOfAnotherClient", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, _ *oauth2.DefaultSession, request *oauth2.AccessRequest) {
				request.Client = &oauth2.DefaultClient{ID: "other"}
			},
		},
		{
			name: "ShouldRefuseAGrantOfAnotherSubject", action: oauth2.GrantManagementActionReplace, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, session *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				session.Subject = "mallory"
			},
		},
		{
			name: "ShouldRefuseAGrantWithoutASubject", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, session *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				session.Subject = ""
			},
		},
		{
			name: "ShouldFailClosedWithoutAPermissionSnapshot", action: oauth2.GrantManagementActionCreate, id: "created", err: oauth2.ErrServerError,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, session *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				session.GrantPermissions = nil
			},
		},
		{
			name: "ShouldFailClosedWithoutAPermissionSnapshotOnMerge", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrServerError,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, session *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				session.GrantPermissions = nil
			},
		},
		{
			name: "ShouldFailClosedOnACreateWithoutASubject", action: oauth2.GrantManagementActionCreate, id: "created", err: oauth2.ErrServerError,
			setup: func(_ *testing.T, _ *Handler, _ *tokenTestStore, session *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				session.Subject = ""
			},
		},
		{name: "ShouldFailClosedWithoutAGrantID", action: oauth2.GrantManagementActionCreate, id: "", err: oauth2.ErrServerError},
		{name: "ShouldFailClosedOnAnUnknownAction", action: oauth2.GrantManagementActionQuery, id: "stored", err: oauth2.ErrServerError},
		{
			name: "ShouldFailClosedWithoutStorage", action: oauth2.GrantManagementActionCreate, id: "created", err: oauth2.ErrServerError,
			setup: func(_ *testing.T, handler *Handler, _ *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				handler.Storage = nil
			},
		},
		{
			name: "ShouldFailOnACreateError", action: oauth2.GrantManagementActionCreate, id: "created", err: oauth2.ErrServerError, commit: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.createErr = failure
			},
		},
		{
			name: "ShouldFailOnACreateOfAnExistingGrant", action: oauth2.GrantManagementActionCreate, id: "stored", err: oauth2.ErrServerError, commit: true,
		},
		{
			name: "ShouldFailOnAGetError", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrServerError,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.getErr = failure
			},
		},
		{
			name: "ShouldFailOnAnUpdateError", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrServerError, commit: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.updateErr = failure
			},
		},
		{
			name: "ShouldRefuseAGrantDeletedBeforeTheMergeUpdate", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrInvalidGrant, commit: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.updateErr = oauth2.ErrNotFound
			},
		},
		{
			name: "ShouldRefuseAGrantDeletedBeforeTheReplaceUpdate", action: oauth2.GrantManagementActionReplace, id: "stored", err: oauth2.ErrInvalidGrant, commit: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.updateErr = oauth2.ErrNotFound
			},
		},
		{
			name: "ShouldFailOnARefreshTokenRevocationError", action: oauth2.GrantManagementActionMerge, id: "stored", err: oauth2.ErrServerError, commit: true, appended: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.refreshErr = failure
			},
		},
		{
			name: "ShouldFailOnAnAccessTokenRevocationError", action: oauth2.GrantManagementActionReplace, id: "stored", err: oauth2.ErrServerError, commit: true, replaced: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.accessErr = failure
			},
		},
		{
			name: "ShouldTolerateTokensWhichAreAlreadyGone", action: oauth2.GrantManagementActionReplace, id: "stored", written: true,
			setup: func(_ *testing.T, _ *Handler, store *tokenTestStore, _ *oauth2.DefaultSession, _ *oauth2.AccessRequest) {
				store.refreshErr, store.accessErr = oauth2.ErrNotFound, oauth2.ErrNotFound
			},
		},
	}

	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					handler, store := newTokenTestHandler(t, sc.new())
					session := newTokenTestSession(tc.id, tc.action)
					request := newTokenTestRequest(session, consts.GrantTypeAuthorizationCode)

					if tc.setup != nil {
						tc.setup(t, handler, store, session, request)
					}

					err := handler.BindAccessRequest(t.Context(), request)

					assert.Empty(t, store.refresh)
					assert.Empty(t, store.access)

					if tc.err == nil || tc.commit {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

						err = handler.CommitAccessRequest(t.Context(), request)
					}

					store.getErr = nil

					if tc.err == nil {
						require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
					} else {
						require.ErrorIs(t, err, tc.err)
						assert.Equal(t, oauth2.ErrorToRFC6749Error(tc.err).ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)

						_, cerr := store.GetGrant(t.Context(), "created")
						assert.ErrorIs(t, cerr, oauth2.ErrNotFound)
					}

					stored, err := store.GetGrant(t.Context(), "stored")

					if tc.deleted {
						require.ErrorIs(t, err, oauth2.ErrNotFound)

						return
					}

					require.NoError(t, err)

					switch {
					case tc.written:
						assert.Equal(t, []string{"r3"}, stored.RequestIDs())
						assert.Empty(t, stored.PendingRequestIDs)
					case tc.replaced:
						assert.Equal(t, []string{"r3"}, stored.RequestIDs())
						assert.Equal(t, []string{"r1", "r2"}, stored.PendingRequestIDs)
						assert.Equal(t, oauth2.Arguments{"write"}, stored.Permissions.ScopeValues())
					case tc.appended:
						assert.Equal(t, []string{"r1", "r2", "r3"}, stored.RequestIDs())
						assert.ElementsMatch(t, oauth2.Arguments{"read", "write"}, stored.Permissions.ScopeValues())
					default:
						assert.Equal(t, []string{"r1", "r2"}, stored.RequestIDs())
						assert.Equal(t, oauth2.Arguments{"read"}, stored.Permissions.ScopeValues())
					}
				})
			}
		})
	}
}

func TestCommitAccessRequestKeepsOrRevokesConcurrentRequestIDs(t *testing.T) {
	testCases := []struct {
		name    string
		action  oauth2.GrantManagementAction
		inject  func(store *tokenTestStore, hook func())
		ids     []string
		refresh []string
		access  []string
	}{
		{
			name: "ShouldKeepAnIDAppendedBeforeTheMergeUpdate", action: oauth2.GrantManagementActionMerge,
			inject: func(store *tokenTestStore, hook func()) { store.onUpdate = hook },
			ids:    []string{"r1", "r2", "concurrent", "r3"}, refresh: []string{"r1", "r2", "concurrent"},
		},
		{
			name: "ShouldKeepAnIDAppendedWhileTheMergeRevokes", action: oauth2.GrantManagementActionMerge,
			inject: func(store *tokenTestStore, hook func()) { store.onRevokeRefresh = hook },
			ids:    []string{"r1", "r2", "r3", "concurrent"}, refresh: []string{"r1", "r2"},
		},
		{
			name: "ShouldRevokeAnIDAppendedBeforeTheReplaceUpdate", action: oauth2.GrantManagementActionReplace,
			inject: func(store *tokenTestStore, hook func()) { store.onUpdate = hook },
			ids:    []string{"r3"}, refresh: []string{"r1", "r2", "concurrent"}, access: []string{"r1", "r2", "concurrent"},
		},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				handler, store := newTokenTestHandler(t, sc.new())
				request := newTokenTestRequest(newTokenTestSession("stored", tc.action), consts.GrantTypeAuthorizationCode)

				require.Equal(t, "r3", request.GetID())
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.BindAccessRequest(t.Context(), request)))

				injected := false

				tc.inject(store, func() {
					if injected {
						return
					}

					injected = true

					grant, err := store.GrantManagementStorage.GetGrant(t.Context(), "stored")
					require.NoError(t, err)

					grant.AddRequest(oauth2.GrantRequest{ID: "concurrent", Refreshable: true})

					require.NoError(t, store.GrantManagementStorage.UpdateGrant(t.Context(), grant))
				})

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.CommitAccessRequest(t.Context(), request)))
				require.True(t, injected)

				stored, err := store.GrantManagementStorage.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				assert.Equal(t, tc.ids, stored.RequestIDs())
				assert.Equal(t, tc.refresh, store.refresh)
				assert.Equal(t, tc.access, store.access)
				assert.Equal(t, oauth2.GrantUpdatedByClient, stored.UpdatedBy)
			})
		}
	}
}

func TestCommitAccessRequestMergeKeepsOverlappingMerges(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, sc.new())

			detailC := oauth2.AuthorizationDetail{Type: "transfer", Actions: []string{"create"}}

			first := newTokenTestSession("stored", oauth2.GrantManagementActionMerge)
			first.GrantPermissions = &oauth2.GrantPermissions{
				Scopes:               []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}}, {Scope: "write", Audience: []string{"https://rs1", "https://rs2"}}},
				Claims:               []string{"address", "email"},
				AuthorizationDetails: oauth2.AuthorizationDetails{bindTestDetailA, bindTestDetailB},
			}

			second := newTokenTestSession("stored", oauth2.GrantManagementActionMerge)
			second.GrantPermissions = &oauth2.GrantPermissions{
				Scopes:               []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1", "https://rs2"}, Audience: []string{"https://rs1"}}},
				Claims:               []string{"address", "name"},
				AuthorizationDetails: oauth2.AuthorizationDetails{bindTestDetailA, detailC},
			}

			requests := []*oauth2.AccessRequest{
				newTokenTestRequest(first, consts.GrantTypeAuthorizationCode),
				newTokenTestRequest(second, consts.GrantTypeAuthorizationCode),
			}

			requests[1].SetID("r4")

			// Both authorizations were bound to the grant before either was redeemed (Section 5.2).
			for _, request := range requests {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.BindAccessRequest(t.Context(), request)))
			}

			for _, request := range requests {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.CommitAccessRequest(t.Context(), request)))
			}

			grant, err := store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)

			assert.ElementsMatch(t, []string{"read", "write"}, grant.Permissions.ScopeValues())
			assert.ElementsMatch(t, []string{"https://rs1", "https://rs2"}, grant.Permissions.ResourceValues())
			assert.Equal(t, []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1", "https://rs2"}, Audience: []string{"https://rs1"}}, {Scope: "write", Audience: []string{"https://rs1", "https://rs2"}}}, grant.Permissions.Scopes)
			assert.Equal(t, []oauth2.GrantRequest{{ID: "r1"}, {ID: "r2"}, {ID: "r3"}, {ID: "r4", Refreshable: true}}, grant.Requests)
			assert.ElementsMatch(t, []string{"https://rs1", "https://rs2"}, grant.Permissions.AudienceValues())
			assert.ElementsMatch(t, []string{"address", "email", "name"}, grant.Permissions.Claims)
			assert.ElementsMatch(t, oauth2.AuthorizationDetails{bindTestDetailA, bindTestDetailB, detailC}, grant.Permissions.AuthorizationDetails)
			assert.Equal(t, []string{"r1", "r2", "r3", "r4"}, grant.RequestIDs())
		})
	}
}

func TestCommitAccessRequestMergeDropsAStoredScopeNoLongerAllowed(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, sc.new())
			request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), consts.GrantTypeAuthorizationCode)

			request.Client = &oauth2.DefaultClient{ID: "c", Scopes: []string{"write"}, Audience: []string{"https://rs2"}}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			grant, err := store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)

			assert.Equal(t, oauth2.Arguments{"write"}, grant.Permissions.ScopeValues())
			assert.Equal(t, oauth2.Arguments{"https://rs2"}, grant.Permissions.AudienceValues())
		})
	}
}

func TestCommitAccessRequestMergeAdvancesTheGenerationWhenItRemovesAPermission(t *testing.T) {
	handler, store := newTokenTestHandler(t, bindTestStores[0].new())

	request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), consts.GrantTypeAuthorizationCode)

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

	grant, err := store.GetGrant(t.Context(), "stored")
	require.NoError(t, err)
	assert.Zero(t, grant.Generation)

	earlier := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), consts.GrantTypeAuthorizationCode)
	earlier.SetID("r4")

	removing := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), consts.GrantTypeAuthorizationCode)
	removing.SetID("r5")
	removing.Client = &oauth2.DefaultClient{ID: "c", Scopes: []string{"write"}, Audience: []string{"https://rs2"}}

	store.refreshErr = errors.New("storage failure")

	require.ErrorIs(t, tokenTestBindAndCommit(t, handler, removing), oauth2.ErrServerError)

	store.refreshErr = nil

	// The merge is not refused for the generation it advanced itself when it is repeated.
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, removing)))

	grant, err = store.GetGrant(t.Context(), "stored")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), grant.Generation)

	require.ErrorIs(t, tokenTestBindAndCommit(t, handler, earlier), oauth2.ErrInvalidGrant)
}

func TestCommitAccessRequestRepeated(t *testing.T) {
	testCases := []struct {
		name     string
		repeated oauth2.GrantManagementAction
		later    oauth2.GrantManagementAction
		err      error
	}{
		{"ShouldKeepAMergeAfterARepeatedReplace", oauth2.GrantManagementActionReplace, oauth2.GrantManagementActionMerge, nil},
		{"ShouldKeepAMergeAfterARepeatedMerge", oauth2.GrantManagementActionMerge, oauth2.GrantManagementActionMerge, nil},
		{"ShouldRefuseARepeatedReplaceWhichWasReplaced", oauth2.GrantManagementActionReplace, oauth2.GrantManagementActionReplace, oauth2.ErrInvalidGrant},
		{"ShouldRefuseARepeatedMergeWhichWasReplaced", oauth2.GrantManagementActionMerge, oauth2.GrantManagementActionReplace, oauth2.ErrInvalidGrant},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				handler, store := newTokenTestHandler(t, sc.new())

				first := newTokenTestRequest(newTokenTestSession("stored", tc.repeated), consts.GrantTypeAuthorizationCode)

				// The repeat passes every check before the first request is redeemed.
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.BindAccessRequest(t.Context(), first)))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.CommitAccessRequest(t.Context(), first)))

				grant, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				session := newTokenTestSession("stored", tc.later)
				session.GrantGeneration = grant.Generation
				session.GrantApprovedAt = session.GrantApprovedAt.Add(time.Minute)

				later := newTokenTestRequest(session, consts.GrantTypeAuthorizationCode)
				later.SetID("later")

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, later)))

				before, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)
				require.True(t, before.CanRefresh("later"))

				store.refresh, store.access = nil, nil

				err = handler.CommitAccessRequest(t.Context(), first)

				if tc.err == nil {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				} else {
					require.ErrorIs(t, err, tc.err)
				}

				after, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				assert.Equal(t, before, after)
				assert.NotContains(t, store.refresh, "later")
				assert.Empty(t, store.access)
			})
		}
	}
}

func TestCommitAccessRequestReplaceAppliesTheNewestApproval(t *testing.T) {
	approved := tokenTestCreatedAt.Add(time.Hour)

	testCases := []struct {
		name   string
		setup  func(grant *oauth2.Grant)
		action oauth2.GrantManagementAction
		at     time.Time
		err    error
	}{
		{name: "ShouldApplyAReplaceApprovedAfterARedeemedReplace", action: oauth2.GrantManagementActionReplace, at: approved.Add(-time.Minute)},
		{name: "ShouldRefuseAReplaceApprovedBeforeARedeemedReplace", action: oauth2.GrantManagementActionReplace, at: approved.Add(time.Minute), err: oauth2.ErrInvalidGrant},
		{name: "ShouldRefuseAReplaceApprovedBeforeARedeemedMerge", action: oauth2.GrantManagementActionMerge, at: approved.Add(time.Minute), err: oauth2.ErrInvalidGrant},
		{name: "ShouldRefuseAReplaceApprovedBeforeARemoval", setup: func(grant *oauth2.Grant) { grant.RemovePermissions(oauth2.GrantPermissions{}) }, err: oauth2.ErrInvalidGrant},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				handler, store := newTokenTestHandler(t, sc.new())

				if tc.setup != nil {
					tokenTestModify(t, store, tc.setup)
				} else {
					session := newTokenTestSession("stored", tc.action)
					session.GrantApprovedAt = tc.at

					other := newTokenTestRequest(session, consts.GrantTypeAuthorizationCode)
					other.SetID("other")

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, other)))
				}

				before, err := store.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				err = tokenTestBindAndCommit(t, handler, newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionReplace), consts.GrantTypeAuthorizationCode))

				after, gerr := store.GetGrant(t.Context(), "stored")
				require.NoError(t, gerr)

				if tc.err != nil {
					require.ErrorIs(t, err, tc.err)
					assert.Equal(t, before, after)

					return
				}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, []string{"r3"}, after.RequestIDs())
				assert.Equal(t, approved, after.ApprovedAt)
			})
		}
	}
}

func TestCommitAccessRequestRefusesAGrantWhichExpiresMeanwhile(t *testing.T) {
	for _, action := range []oauth2.GrantManagementAction{oauth2.GrantManagementActionMerge, oauth2.GrantManagementActionReplace} {
		t.Run(string(action), func(t *testing.T) {
			handler, store := newTokenTestHandler(t, bindTestStores[0].new())

			// The grant expires between the first attempt to update it and the next.
			store.onUpdate = func() {
				store.onUpdate = nil

				tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.ExpiresAt = time.Now().UTC().Add(-time.Second) })
			}

			request := newTokenTestRequest(newTokenTestSession("stored", action), consts.GrantTypeAuthorizationCode)

			require.ErrorIs(t, tokenTestBindAndCommit(t, handler, request), oauth2.ErrInvalidGrant)

			grant, err := store.GetGrant(t.Context(), "stored")
			require.NoError(t, err)
			assert.Equal(t, []string{"r1", "r2"}, grant.RequestIDs())
			assert.Empty(t, store.refresh)
			assert.Empty(t, store.access)
		})
	}
}

func TestCommitAccessRequestReplaceAfterTheContextIsCancelled(t *testing.T) {
	testCases := []struct {
		name    string
		access  error
		err     error
		pending []string
	}{
		{name: "ShouldKeepThePreviousRequestIDsPendingWhenARevocationFails", access: errors.New("storage failure"), err: oauth2.ErrServerError, pending: []string{"r1", "r2"}},
		{name: "ShouldFinishTheReplace"},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				handler, store := newTokenTestHandler(t, sc.new())
				request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionReplace), consts.GrantTypeAuthorizationCode)

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.BindAccessRequest(ctx, request)))

				store.accessErr = tc.access
				store.onRevokeRefresh = cancel

				err := handler.CommitAccessRequest(ctx, request)

				if tc.err == nil {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				} else {
					require.ErrorIs(t, err, tc.err)
				}

				require.Error(t, ctx.Err())

				stored, err := store.GrantManagementStorage.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				assert.Equal(t, []string{"r3"}, stored.RequestIDs())
				assert.Equal(t, tc.pending, stored.PendingRequestIDs)
				assert.Equal(t, oauth2.Arguments{"write"}, stored.Permissions.ScopeValues())

				store.accessErr, store.onRevokeRefresh, store.refresh, store.access = nil, nil, nil, nil

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.CommitAccessRequest(t.Context(), request)))

				assert.Equal(t, tc.pending, store.refresh)
				assert.Equal(t, tc.pending, store.access)

				stored, err = store.GrantManagementStorage.GetGrant(t.Context(), "stored")
				require.NoError(t, err)

				assert.Equal(t, []string{"r3"}, stored.RequestIDs())
				assert.Empty(t, stored.PendingRequestIDs)
			})
		}
	}
}

func TestBindAccessRequestWritesNothing(t *testing.T) {
	testCases := []struct {
		name   string
		action oauth2.GrantManagementAction
		id     string
	}{
		{name: "ShouldNotCreateAGrant", action: oauth2.GrantManagementActionCreate, id: "created"},
		{name: "ShouldNotMergeAGrant", action: oauth2.GrantManagementActionMerge, id: "stored"},
		{name: "ShouldNotReplaceAGrant", action: oauth2.GrantManagementActionReplace, id: "stored"},
	}

	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					handler, store := newTokenTestHandler(t, sc.new())
					request := newTokenTestRequest(newTokenTestSession(tc.id, tc.action), consts.GrantTypeAuthorizationCode)

					before, err := store.GetGrant(t.Context(), "stored")
					require.NoError(t, err)

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.BindAccessRequest(t.Context(), request)))

					_, err = store.GetGrant(t.Context(), "created")
					assert.ErrorIs(t, err, oauth2.ErrNotFound)

					after, err := store.GetGrant(t.Context(), "stored")
					require.NoError(t, err)

					assert.Equal(t, before, after)
					assert.Empty(t, store.refresh)
					assert.Empty(t, store.access)
				})
			}
		})
	}
}

func TestBindAccessRequestInert(t *testing.T) {
	testCases := []struct {
		name      string
		config    oauth2.Configurator
		session   oauth2.Session
		grantType string
	}{
		{name: "ShouldIgnoreARequestWithoutConfiguration", config: &oauth2.Config{}, session: newTokenTestSession("created", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldIgnoreARequestWithoutAConfigurationProvider", config: tokenTestPlainConfig{}, session: newTokenTestSession("created", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldIgnoreASessionWithoutGrantManagement", session: &bindTestPlainSession{Session: &oauth2.DefaultSession{Subject: "alice"}}, grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldIgnoreASessionWithoutAnAction", session: &oauth2.DefaultSession{Subject: "alice", GrantID: "created"}, grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldIgnoreARefreshWithoutAGrant", session: newTokenTestSession("", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeRefreshToken},
		{name: "ShouldIgnoreATokenExchange", session: newTokenTestSession("created", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeOAuthTokenExchange},
		{name: "ShouldIgnoreADeviceCodeGrant", session: newTokenTestSession("created", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeOAuthDeviceCode},
	}

	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					handler, store := newTokenTestHandler(t, sc.new())

					if tc.config != nil {
						handler.Config = tc.config
					}

					request := newTokenTestRequest(tc.session, tc.grantType)

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

					_, err := store.GetGrant(t.Context(), "created")
					assert.ErrorIs(t, err, oauth2.ErrNotFound)

					assert.Equal(t, 1, store.gets)
					assert.Empty(t, store.refresh)
					assert.Empty(t, store.access)
				})
			}
		})
	}
}

func TestPopulateBoundTokenEndpointResponse(t *testing.T) {
	testCases := []struct {
		name      string
		config    oauth2.Configurator
		session   oauth2.Session
		grantType string
		expected  any
	}{
		{name: "ShouldEchoForTheAuthorizationCodeGrant", session: newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeAuthorizationCode, expected: "stored"},
		{name: "ShouldEchoForTheCIBAGrant", session: newTokenTestSession("stored", oauth2.GrantManagementActionCreate), grantType: consts.GrantTypeOpenIDCIBA, expected: "stored"},
		{name: "ShouldEchoForTheRefreshTokenGrant", session: newTokenTestSession("stored", oauth2.GrantManagementActionReplace), grantType: consts.GrantTypeRefreshToken, expected: "stored"},
		{name: "ShouldNotEchoForATokenExchange", session: newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeOAuthTokenExchange},
		{name: "ShouldNotEchoForADeviceCodeGrant", session: newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeOAuthDeviceCode},
		{name: "ShouldNotEchoWithoutAnAction", session: &oauth2.DefaultSession{Subject: "alice", GrantID: "stored"}, grantType: consts.GrantTypeRefreshToken},
		{name: "ShouldNotEchoWithoutAGrantID", session: newTokenTestSession("", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldNotEchoForASessionWithoutGrantManagement", session: &bindTestPlainSession{Session: &oauth2.DefaultSession{Subject: "alice"}}, grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldNotEchoWithoutConfiguration", config: &oauth2.Config{}, session: newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeAuthorizationCode},
		{name: "ShouldNotEchoWithoutAConfigurationProvider", config: tokenTestPlainConfig{}, session: newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType: consts.GrantTypeAuthorizationCode},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, bindTestStores[0].new())

			if tc.config != nil {
				handler.Config = tc.config
			}

			request := newTokenTestRequest(tc.session, tc.grantType)
			request.SetID("r1")

			response := oauth2.NewAccessResponse()

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateBoundTokenEndpointResponse(t.Context(), request, response)))

			assert.Equal(t, tc.expected, response.GetExtra(consts.AccessResponseGrantID))
			assert.Equal(t, "grant_id", consts.AccessResponseGrantID)
			assert.Empty(t, store.refresh)
			assert.Empty(t, store.access)
		})
	}
}

func TestPopulateBoundTokenEndpointResponseRevokesTheTokensOfAnUnavailableGrant(t *testing.T) {
	testCases := []struct {
		name  string
		setup func(t *testing.T, store *tokenTestStore)
	}{
		{"ShouldRefuseADeletedGrant", func(t *testing.T, store *tokenTestStore) {
			require.NoError(t, store.DeleteGrant(t.Context(), "stored"))
		}},
		{"ShouldRefuseARevokedGrant", func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.RevokedAt = time.Now().UTC() })
		}},
		{"ShouldRefuseAnExpiredGrant", func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.ExpiresAt = time.Now().UTC().Add(-time.Second) })
		}},
		{"ShouldRefuseAReplacedGrant", func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.Requests = []oauth2.GrantRequest{{ID: "r9", Refreshable: true}} })
		}},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			for _, grantType := range []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeOpenIDCIBA, consts.GrantTypeRefreshToken, consts.GrantTypeOAuthTokenExchange} {
				t.Run(sc.name+"/"+tc.name+"/"+grantType, func(t *testing.T) {
					handler, store := newTokenTestHandler(t, sc.new())

					tc.setup(t, store)

					request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), grantType)
					request.SetID("r1")

					response := oauth2.NewAccessResponse()

					expected := oauth2.ErrInvalidGrant

					if grantType == consts.GrantTypeOAuthTokenExchange {
						expected = oauth2.ErrInvalidRequest
					}

					require.ErrorIs(t, handler.PopulateBoundTokenEndpointResponse(t.Context(), request, response), expected)

					assert.Nil(t, response.GetExtra(consts.AccessResponseGrantID))
					assert.Equal(t, []string{"r1"}, store.refresh)
					assert.Equal(t, []string{"r1"}, store.access)
				})
			}
		}
	}
}

func TestPopulateBoundTokenEndpointResponseAfterAMerge(t *testing.T) {
	testCases := []struct {
		name      string
		grantType string
		extra     map[string]any
		err       error
	}{
		{"ShouldAcceptACodeWithoutARefreshToken", consts.GrantTypeAuthorizationCode, nil, nil},
		{"ShouldRefuseACodeWithARefreshToken", consts.GrantTypeAuthorizationCode, map[string]any{consts.AccessResponseRefreshToken: "token"}, oauth2.ErrInvalidGrant},
		{"ShouldRefuseARefresh", consts.GrantTypeRefreshToken, nil, oauth2.ErrInvalidGrant},
		{"ShouldAcceptAnExchangeForAnAccessToken", consts.GrantTypeOAuthTokenExchange, nil, nil},
		{"ShouldRefuseAnExchangeWithARefreshToken", consts.GrantTypeOAuthTokenExchange, map[string]any{consts.AccessResponseRefreshToken: "token"}, oauth2.ErrInvalidRequest},
		{"ShouldRefuseAnExchangeForARefreshToken", consts.GrantTypeOAuthTokenExchange, map[string]any{consts.FormParameterIssuedTokenType: consts.TokenTypeRFC8693RefreshToken}, oauth2.ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, bindTestStores[0].new())

			tokenTestModify(t, store, func(grant *oauth2.Grant) {
				grant.Requests = []oauth2.GrantRequest{{ID: "r1"}, {ID: "r2", Refreshable: true}}
			})

			request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), tc.grantType)
			request.SetID("r1")

			response := oauth2.NewAccessResponse()

			for key, value := range tc.extra {
				response.SetExtra(key, value)
			}

			err := handler.PopulateBoundTokenEndpointResponse(t.Context(), request, response)

			if tc.err == nil {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Empty(t, store.refresh)

				return
			}

			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, []string{"r1"}, store.refresh)
			assert.Equal(t, []string{"r1"}, store.access)
		})
	}
}

func TestGrantIsClaimedOnceItsTokensAreIssued(t *testing.T) {
	for _, sc := range bindTestStores {
		t.Run(sc.name, func(t *testing.T) {
			handler, store := newTokenTestHandler(t, sc.new())
			request := newTokenTestRequest(newTokenTestSession("created", oauth2.GrantManagementActionCreate), consts.GrantTypeAuthorizationCode)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

			grant, err := store.GetGrant(t.Context(), "created")
			require.NoError(t, err)
			assert.Zero(t, grant.ClaimedAt)

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateBoundTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())))

			grant, err = store.GetGrant(t.Context(), "created")
			require.NoError(t, err)
			assert.NotZero(t, grant.ClaimedAt)
		})
	}
}

func TestGrantIsNotClaimedWithARefreshTokenAMergeInvalidates(t *testing.T) {
	handler, store := newTokenTestHandler(t, bindTestStores[0].new())
	request := newTokenTestRequest(newTokenTestSession("created", oauth2.GrantManagementActionCreate), consts.GrantTypeAuthorizationCode)

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

	// The merge commits after the grant was read and before it is claimed.
	store.onUpdate = func() {
		store.onUpdate = nil

		_, err := oauth2.ModifyGrant(t.Context(), store.GrantManagementStorage, "created", func(grant *oauth2.Grant) (bool, error) {
			grant.Requests[0].Refreshable = false

			return true, nil
		})
		require.NoError(t, err)
	}

	response := oauth2.NewAccessResponse()
	response.SetExtra(consts.AccessResponseRefreshToken, "token")

	require.ErrorIs(t, handler.PopulateBoundTokenEndpointResponse(t.Context(), request, response), oauth2.ErrInvalidGrant)
	assert.Nil(t, response.GetExtra(consts.AccessResponseGrantID))
	assert.Equal(t, []string{"r3"}, store.refresh)
	assert.Equal(t, []string{"r3"}, store.access)
}

func TestMergeFinishesTheRevocationOfAReplace(t *testing.T) {
	handler, store := newTokenTestHandler(t, bindTestStores[0].new())

	tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.PendingRequestIDs = []string{"r0"} })

	request := newTokenTestRequest(newTokenTestSession("stored", oauth2.GrantManagementActionMerge), consts.GrantTypeAuthorizationCode)

	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(tokenTestBindAndCommit(t, handler, request)))

	assert.Equal(t, []string{"r1", "r2", "r0"}, store.refresh)
	assert.Equal(t, []string{"r0"}, store.access)

	grant, err := store.GetGrant(t.Context(), "stored")
	require.NoError(t, err)
	assert.Empty(t, grant.PendingRequestIDs)
}

func TestBindAccessRequestRefresh(t *testing.T) {
	testCases := []struct {
		name  string
		setup func(t *testing.T, store *tokenTestStore)
		err   error
	}{
		{name: "ShouldAcceptAnActiveGrant", setup: func(*testing.T, *tokenTestStore) {}},
		{name: "ShouldRefuseAnExpiredGrant", err: oauth2.ErrInvalidGrant, setup: func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.ExpiresAt = time.Now().UTC().Add(-time.Second) })
		}},
		{name: "ShouldRefuseAReplacedGrant", err: oauth2.ErrInvalidGrant, setup: func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.Requests = []oauth2.GrantRequest{{ID: "r9", Refreshable: true}} })
		}},
		{name: "ShouldRefuseAMergedGrant", err: oauth2.ErrInvalidGrant, setup: func(t *testing.T, store *tokenTestStore) {
			tokenTestModify(t, store, func(grant *oauth2.Grant) { grant.Requests[0].Refreshable = false })
		}},
		{name: "ShouldRefuseADeletedGrant", err: oauth2.ErrInvalidGrant, setup: func(t *testing.T, store *tokenTestStore) {
			require.NoError(t, store.DeleteGrant(t.Context(), "stored"))
		}},
		{name: "ShouldFailOnAGetError", err: oauth2.ErrServerError, setup: func(_ *testing.T, store *tokenTestStore) {
			store.getErr = errors.New("storage failure")
		}},
	}

	for _, sc := range bindTestStores {
		for _, tc := range testCases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				handler, store := newTokenTestHandler(t, sc.new())

				tc.setup(t, store)

				// A refresh token of a token exchange records the grant without an action, and its client may be another.
				request := newTokenTestRequest(&oauth2.DefaultSession{Subject: "alice", GrantID: "stored"}, consts.GrantTypeRefreshToken)
				request.Client = &oauth2.DefaultClient{ID: "other"}
				request.SetID("r1")

				err := handler.BindAccessRequest(t.Context(), request)

				if tc.err == nil {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				} else {
					require.ErrorIs(t, err, tc.err)
				}

				assert.Empty(t, store.refresh)
				assert.Empty(t, store.access)
			})
		}
	}
}

func tokenTestModify(t *testing.T, store *tokenTestStore, modify func(grant *oauth2.Grant)) {
	t.Helper()

	_, err := oauth2.ModifyGrant(t.Context(), store.GrantManagementStorage, "stored", func(grant *oauth2.Grant) (bool, error) {
		modify(grant)

		return true, nil
	})
	require.NoError(t, err)
}

func tokenTestBindAndCommit(t *testing.T, handler *Handler, request oauth2.AccessRequester) error {
	t.Helper()

	if err := handler.BindAccessRequest(t.Context(), request); err != nil {
		return err
	}

	return handler.CommitAccessRequest(t.Context(), request)
}

type tokenTestPlainConfig struct {
	oauth2.Configurator
}

type tokenTestStore struct {
	oauth2.GrantManagementStorage

	gets    int
	refresh []string
	access  []string

	onUpdate        func()
	onRevokeRefresh func()

	getErr     error
	createErr  error
	updateErr  error
	refreshErr error
	accessErr  error
}

func (s *tokenTestStore) GetGrant(ctx context.Context, id string) (*oauth2.Grant, error) {
	s.gets++

	if s.getErr != nil {
		return nil, s.getErr
	}

	return s.GrantManagementStorage.GetGrant(ctx, id)
}

func (s *tokenTestStore) CreateGrant(ctx context.Context, grant *oauth2.Grant) error {
	if s.createErr != nil {
		return s.createErr
	}

	return s.GrantManagementStorage.CreateGrant(ctx, grant)
}

func (s *tokenTestStore) UpdateGrant(ctx context.Context, grant *oauth2.Grant) error {
	if s.onUpdate != nil {
		s.onUpdate()
	}

	if s.updateErr != nil {
		return s.updateErr
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return s.GrantManagementStorage.UpdateGrant(ctx, grant)
}

func (s *tokenTestStore) RevokeRefreshToken(ctx context.Context, requestID string) error {
	if s.onRevokeRefresh != nil {
		s.onRevokeRefresh()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	s.refresh = append(s.refresh, requestID)

	return s.refreshErr
}

func (s *tokenTestStore) RevokeAccessToken(ctx context.Context, requestID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.access = append(s.access, requestID)

	return s.accessErr
}

var tokenTestCreatedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func newTokenTestHandler(t *testing.T, storage oauth2.GrantManagementStorage) (*Handler, *tokenTestStore) {
	t.Helper()

	handler := newBindTestHandler(t, storage, "alice")

	grant, err := storage.GetGrant(t.Context(), "stored")
	require.NoError(t, err)

	grant.CreatedAt, grant.UpdatedAt = tokenTestCreatedAt, tokenTestCreatedAt
	grant.UpdatedBy = oauth2.GrantUpdatedByAuthorizationServer
	grant.Requests = []oauth2.GrantRequest{{ID: "r1", Refreshable: true}, {ID: "r2", Refreshable: true}}

	require.NoError(t, storage.UpdateGrant(t.Context(), grant))

	store := &tokenTestStore{GrantManagementStorage: storage}

	handler.Storage = store

	return handler, store
}

func newTokenTestSession(id string, action oauth2.GrantManagementAction) *oauth2.DefaultSession {
	return &oauth2.DefaultSession{
		Subject:               "alice",
		GrantID:               id,
		GrantManagementAction: action,
		GrantPermissions:      bindTestRequestPermissions(),
		GrantApprovedAt:       tokenTestCreatedAt.Add(time.Hour),
	}
}

func newTokenTestRequest(session oauth2.Session, grantType string) *oauth2.AccessRequest {
	request := oauth2.NewAccessRequest(session)
	request.Client = newBindTestClient()
	request.GrantTypes = oauth2.Arguments{grantType}
	request.SetID("r3")

	return request
}
