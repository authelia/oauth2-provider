// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestResourceOwnerPasswordCredentialsGrantHandlerSupported(t *testing.T) {
	h := &ResourceOwnerPasswordCredentialsGrantHandler{}

	assert.Equal(t, []string{consts.GrantTypeResourceOwnerPasswordCredentials}, h.GrantTypesSupported(t.Context()))
}

func TestResourceOwnerFlow_HandleTokenEndpointRequest(t *testing.T) {
	testCases := []struct {
		name  string
		setup func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config)
		err   string
		check func(t *testing.T, areq *oauth2.AccessRequest)
	}{
		{
			name: "ShouldFailNotResponsible",
			err:  "The handler is not responsible for this request.",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{"123"}
			},
		},
		{
			name: "ShouldFailScopeMissing",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{}}
				areq.RequestedScope = []string{"foo-scope"}
			},
			err: "The requested scope is invalid, unknown, or malformed. The OAuth 2.0 Client is not allowed to request scope 'foo-scope'.",
		},
		{
			name: "ShouldFailAudienceMissing",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.RequestedAudience = oauth2.Arguments{"https://www.authelia.com/api"}
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}}
			},
			err: "The requested resource is invalid, missing, unknown, or malformed. Ensure the requested resource is an absolute URI without a fragment component that identifies a resource server known to the authorization server and that it is permitted for this client. Requested audience 'https://www.authelia.com/api' has not been whitelisted by the OAuth 2.0 Client.",
		},
		{
			name: "ShouldFailInvalidGrantTypeSpecified",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}, Scopes: []string{"foo-scope"}}
			},
			err: "The client is not authorized to request a token using this method. The client is not allowed to use authorization grant 'password'.",
		},
		{
			name: "ShouldFailFAPI2SecurityProfileClient",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultRegisteredClient{
					DefaultClient:        &oauth2.DefaultClient{ID: "fapi2", GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}},
					FAPI2SecurityProfile: true,
				}
			},
			err: "The client is not authorized to request a token using this method. The client is not allowed to use authorization grant 'password'. The client with id 'fapi2' is held to the FAPI 2.0 Security Profile, which does not permit the resource owner password credentials grant.",
		},
		{
			name: "ShouldFailInvalidCredentials",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.authelia.com/api"}}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", oauth2.ErrNotFound)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Unable to authenticate the provided username and password credentials. Could not find the requested resource(s).",
		},
		{
			name: "ShouldFailErrorOnLookup",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.authelia.com/api"}}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", errors.New(""))
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request.",
		},
		{
			name: "ShouldPass",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.authelia.com/api"}}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", nil)
			},
			check: func(t *testing.T, areq *oauth2.AccessRequest) {
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), areq.GetSession().GetExpiresAt(oauth2.AccessToken))
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), areq.GetSession().GetExpiresAt(oauth2.RefreshToken))
			},
		},
		{
			name: "ShouldSetSubjectOnSessionFromAuthenticate",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.authelia.com/api"}}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("peter-subject-id", nil)
			},
			check: func(t *testing.T, areq *oauth2.AccessRequest) {
				assert.Equal(t, "peter-subject-id", areq.GetSession().GetSubject(),
					"Authenticate's returned subject must propagate to the session so the issued access token carries it as the 'sub' claim")
			},
		},
		{
			name: "ShouldNotPanicWhenSessionLacksResourceOwnerSession",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Form.Set(consts.FormParameterUsername, "peter")
				areq.Form.Set(consts.FormParameterPassword, "pan")
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, Scopes: []string{"foo-scope"}, Audience: []string{"https://www.authelia.com/api"}}
				areq.Session = &nonResourceOwnerSession{}

				store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("peter-subject-id", nil)
			},
			check: func(t *testing.T, areq *oauth2.AccessRequest) {
				_, ok := areq.GetSession().(ResourceOwnerSession)
				assert.False(t, ok, "test guard: this case requires a session that does NOT implement ResourceOwnerSession")
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)

			areq := oauth2.NewAccessRequest(new(oauth2.DefaultSession))
			areq.Form = url.Values{}

			config := &oauth2.Config{
				AccessTokenLifespan:  time.Hour,
				RefreshTokenLifespan: time.Hour,
				ScopeStrategy:        oauth2.HierarchicScopeStrategy,
				AudienceStrategy:     oauth2.DefaultAudienceStrategy,
			}
			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage: store,
					Config:             config,
				},
				Config: config,
			}
			tc.setup(areq, store, config)
			err := h.HandleTokenEndpointRequest(t.Context(), areq)

			if tc.err != "" {
				require.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				require.NoError(t, err)

				if tc.check != nil {
					tc.check(t, areq)
				}
			}
		})
	}
}

func TestResourceOwnerFlow_AccessTokenDeadline(t *testing.T) {
	testCases := []struct {
		name     string
		maximum  time.Duration
		deadline time.Duration
		expires  time.Duration
	}{
		{"ShouldCapTheAccessTokenAtTheDeadline", time.Minute * 30, 0, time.Minute * 30},
		{"ShouldCapTheAccessTokenAtTheApplicationDeadline", 0, time.Minute * 10, time.Minute * 10},
		{"ShouldNotCapTheAccessTokenBeforeTheDeadline", time.Hour * 24, 0, time.Hour * 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
			chgen := mock.NewMockAccessTokenStrategy(ctrl)
			rtstr := mock.NewMockRefreshTokenStrategy(ctrl)

			store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", nil)
			chgen.EXPECT().GenerateAccessToken(gomock.Any(), gomock.Any()).Return("accesstoken.foo.bar", "at-sig", nil)
			store.EXPECT().CreateAccessTokenSession(gomock.Any(), "at-sig", gomock.Any()).Return(nil)
			rtstr.EXPECT().GenerateRefreshToken(gomock.Any(), gomock.Any()).Return("refreshtoken.bar.foo", "rt-sig", nil)
			store.EXPECT().CreateRefreshTokenSession(gomock.Any(), "rt-sig", "at-sig", gomock.Any()).Return(nil)

			before := time.Now().UTC().Truncate(jwt.TimePrecision)

			session := &oauth2.DefaultSession{}

			if tc.deadline != 0 {
				session.SetExpiryDeadline(time.Now().UTC().Add(tc.deadline).Truncate(jwt.TimePrecision))
			}

			areq := oauth2.NewAccessRequest(session)
			areq.Form = url.Values{consts.FormParameterUsername: {"peter"}, consts.FormParameterPassword: {"pan"}}
			areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
			areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}}

			config := &oauth2.Config{
				AccessTokenLifespan:         time.Hour * 2,
				RefreshTokenLifespan:        time.Hour,
				RefreshTokenMaximumLifespan: tc.maximum,
				ScopeStrategy:               oauth2.HierarchicScopeStrategy,
				AudienceStrategy:            oauth2.DefaultAudienceStrategy,
			}

			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage:  store,
					AccessTokenStrategy: chgen,
					Config:              config,
				},
				RefreshTokenStrategy: rtstr,
				Config:               config,
			}

			require.NoError(t, h.HandleTokenEndpointRequest(t.Context(), areq))

			areq.GrantScope(consts.ScopeOffline)

			require.NoError(t, h.PopulateTokenEndpointResponse(t.Context(), areq, oauth2.NewAccessResponse()))

			after := time.Now().UTC()

			assert.WithinRange(t, areq.GetSession().GetExpiresAt(oauth2.AccessToken), before.Add(tc.expires), after.Add(tc.expires))

			if deadline := areq.GetSession().(oauth2.ExpiryDeadlineSession).GetExpiryDeadline(); !deadline.IsZero() {
				assert.False(t, areq.GetSession().GetExpiresAt(oauth2.AccessToken).After(deadline))
			}
		})
	}
}

func TestResourceOwnerFlow_PopulateTokenEndpointResponse(t *testing.T) {
	mockAT := "accesstoken.foo.bar"
	mockRT := "refreshtoken.bar.foo"

	testCases := []struct {
		name   string
		setup  func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config)
		err    string
		expect func(t *testing.T, aresp *oauth2.AccessResponse)
	}{
		{
			name: "ShouldFailNotResponsible",
			err:  "The handler is not responsible for this request.",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{""}
			},
		},
		{
			name: "ShouldPass",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				chgen.EXPECT().GenerateAccessToken(t.Context(), areq).Return(mockAT, "bar", nil)
				store.EXPECT().CreateAccessTokenSession(t.Context(), "bar", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func(t *testing.T, aresp *oauth2.AccessResponse) {
				assert.Nil(t, aresp.GetExtra(consts.AccessResponseRefreshToken))
			},
		},
		{
			name: "ShouldPassOfflineScope",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.GrantScope(consts.ScopeOffline)
				chgen.EXPECT().GenerateAccessToken(t.Context(), areq).Return(mockAT, "at-sig", nil)
				store.EXPECT().CreateAccessTokenSession(t.Context(), "at-sig", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
				rtstr.EXPECT().GenerateRefreshToken(t.Context(), areq).Return(mockRT, "rt-sig", nil)
				store.EXPECT().CreateRefreshTokenSession(t.Context(), "rt-sig", "at-sig", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func(t *testing.T, aresp *oauth2.AccessResponse) {
				assert.NotNil(t, aresp.GetExtra(consts.AccessResponseRefreshToken))
			},
		},
		{
			name: "ShouldNotIssueRefreshTokenWithoutRefreshTokenGrant",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}}
				areq.GrantScope(consts.ScopeOffline)
				chgen.EXPECT().GenerateAccessToken(t.Context(), areq).Return(mockAT, "at-sig", nil)
				store.EXPECT().CreateAccessTokenSession(t.Context(), "at-sig", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func(t *testing.T, aresp *oauth2.AccessResponse) {
				assert.Nil(t, aresp.GetExtra(consts.AccessResponseRefreshToken))
			},
		},
		{
			name: "ShouldPassRefreshTokenWithoutOfflineScope",
			setup: func(areq *oauth2.AccessRequest, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage, chgen *mock.MockAccessTokenStrategy, rtstr *mock.MockRefreshTokenStrategy, config *oauth2.Config) {
				config.RefreshTokenScopes = []string{}
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
				chgen.EXPECT().GenerateAccessToken(t.Context(), areq).Return(mockAT, "at-sig", nil)
				store.EXPECT().CreateAccessTokenSession(t.Context(), "at-sig", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
				rtstr.EXPECT().GenerateRefreshToken(t.Context(), areq).Return(mockRT, "rt-sig", nil)
				store.EXPECT().CreateRefreshTokenSession(t.Context(), "rt-sig", "at-sig", gomock.Eq(areq.Sanitize([]string{}))).Return(nil)
			},
			expect: func(t *testing.T, aresp *oauth2.AccessResponse) {
				assert.NotNil(t, aresp.GetExtra(consts.AccessResponseRefreshToken))
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
			chgen := mock.NewMockAccessTokenStrategy(ctrl)
			rtstr := mock.NewMockRefreshTokenStrategy(ctrl)

			areq := oauth2.NewAccessRequest(nil)
			aresp := oauth2.NewAccessResponse()
			areq.Session = &oauth2.DefaultSession{}
			areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}}
			config := &oauth2.Config{
				RefreshTokenScopes:  []string{consts.ScopeOffline},
				AccessTokenLifespan: time.Hour,
			}
			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage:  store,
					AccessTokenStrategy: chgen, Config: config,
				},
				RefreshTokenStrategy: rtstr, Config: config,
			}
			tc.setup(areq, store, chgen, rtstr, config)

			err := h.PopulateTokenEndpointResponse(t.Context(), areq, aresp)
			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, err)

				if tc.expect != nil {
					tc.expect(t, aresp)
				}
			}
		})
	}
}

func TestResourceOwnerFlowTransactional_PopulateTokenEndpointResponse(t *testing.T) {
	type transactionalStore struct {
		storage.Transactional
		ResourceOwnerPasswordCredentialsGrantStorage
	}

	errDatabase := errors.New("Whoops, a nasty database error occurred!")

	testCases := []struct {
		name  string
		setup func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage)
		err   string
	}{
		{
			name: "ShouldCommitTransactionWhenNoErrors",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				gomock.InOrder(
					tx.EXPECT().BeginTX(ctx).Return(ctx, nil),
					store.EXPECT().CreateAccessTokenSession(ctx, gomock.Any(), gomock.Any()).Return(nil),
					store.EXPECT().CreateRefreshTokenSession(ctx, gomock.Any(), gomock.Any(), gomock.Any()).Return(nil),
					tx.EXPECT().Commit(ctx).Return(nil),
				)
			},
		},
		{
			name: "ShouldRollbackTransactionWhenCreateAccessTokenSessionReturnsError",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				gomock.InOrder(
					tx.EXPECT().BeginTX(ctx).Return(ctx, nil),
					store.EXPECT().CreateAccessTokenSession(ctx, gomock.Any(), gomock.Any()).Return(errDatabase),
					tx.EXPECT().Rollback(ctx).Return(nil),
				)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
		},
		{
			name: "ShouldRollbackTransactionWhenCreateRefreshTokenSessionReturnsError",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				gomock.InOrder(
					tx.EXPECT().BeginTX(ctx).Return(ctx, nil),
					store.EXPECT().CreateAccessTokenSession(ctx, gomock.Any(), gomock.Any()).Return(nil),
					store.EXPECT().CreateRefreshTokenSession(ctx, gomock.Any(), gomock.Any(), gomock.Any()).Return(errDatabase),
					tx.EXPECT().Rollback(ctx).Return(nil),
				)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
		},
		{
			name: "ShouldReportRollbackErrorWhenRollbackFails",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				gomock.InOrder(
					tx.EXPECT().BeginTX(ctx).Return(ctx, nil),
					store.EXPECT().CreateAccessTokenSession(ctx, gomock.Any(), gomock.Any()).Return(nil),
					store.EXPECT().CreateRefreshTokenSession(ctx, gomock.Any(), gomock.Any(), gomock.Any()).Return(errDatabase),
					tx.EXPECT().Rollback(ctx).Return(errors.New("rollback failed")),
				)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. error: server_error; rollback error: rollback failed",
		},
		{
			name: "ShouldFailWhenTransactionCannotBeCreated",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				tx.EXPECT().BeginTX(ctx).Return(nil, errDatabase)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
		},
		{
			name: "ShouldFailWhenTransactionCannotBeCommitted",
			setup: func(ctx context.Context, tx *mock.MockTransactional, store *mock.MockResourceOwnerPasswordCredentialsGrantStorage) {
				gomock.InOrder(
					tx.EXPECT().BeginTX(ctx).Return(ctx, nil),
					store.EXPECT().CreateAccessTokenSession(ctx, gomock.Any(), gomock.Any()).Return(nil),
					store.EXPECT().CreateRefreshTokenSession(ctx, gomock.Any(), gomock.Any(), gomock.Any()).Return(nil),
					tx.EXPECT().Commit(ctx).Return(errDatabase),
					tx.EXPECT().Rollback(ctx).Return(nil),
				)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			tx := mock.NewMockTransactional(ctrl)
			store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
			chgen := mock.NewMockAccessTokenStrategy(ctrl)
			rtstr := mock.NewMockRefreshTokenStrategy(ctrl)

			ctx := t.Context()

			areq := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
			areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}}
			areq.GrantScope(consts.ScopeOffline)

			chgen.EXPECT().GenerateAccessToken(gomock.Any(), gomock.Any()).Return("accesstoken.foo.bar", "at-sig", nil).AnyTimes()
			rtstr.EXPECT().GenerateRefreshToken(gomock.Any(), gomock.Any()).Return("refreshtoken.bar.foo", "rt-sig", nil).AnyTimes()

			tc.setup(ctx, tx, store)

			txstore := transactionalStore{Transactional: tx, ResourceOwnerPasswordCredentialsGrantStorage: store}

			config := &oauth2.Config{
				RefreshTokenScopes:  []string{consts.ScopeOffline},
				AccessTokenLifespan: time.Hour,
			}

			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: txstore,
				HandleHelper: &HandleHelper{
					AccessTokenStorage:  txstore,
					AccessTokenStrategy: chgen,
					Config:              config,
				},
				RefreshTokenStrategy: rtstr,
				Config:               config,
			}

			err := h.PopulateTokenEndpointResponse(ctx, areq, oauth2.NewAccessResponse())
			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestResourceOwnerFlow_RefreshTokenMaximumLifespanSessionWithoutDeadline(t *testing.T) {
	testCases := []struct {
		name   string
		grants oauth2.Arguments
		scopes oauth2.Arguments
		fail   bool
	}{
		{"ShouldFailWhenARefreshTokenIsIssued", oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}, oauth2.Arguments{consts.ScopeOffline}, true},
		{"ShouldNotFailWithoutARefreshTokenScope", oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}, nil, false},
		{"ShouldNotFailWhenTheClientCannotRefresh", oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}, oauth2.Arguments{consts.ScopeOffline}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			t.Cleanup(ctrl.Finish)

			store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
			chgen := mock.NewMockAccessTokenStrategy(ctrl)
			rtstr := mock.NewMockRefreshTokenStrategy(ctrl)

			store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", nil)

			if !tc.fail {
				chgen.EXPECT().GenerateAccessToken(gomock.Any(), gomock.Any()).Return("accesstoken.foo.bar", "at-sig", nil)
				store.EXPECT().CreateAccessTokenSession(gomock.Any(), "at-sig", gomock.Any()).Return(nil)
			}

			areq := oauth2.NewAccessRequest(&sessionWithoutDeadline{Session: &oauth2.DefaultSession{}})
			areq.Form = url.Values{consts.FormParameterUsername: {"peter"}, consts.FormParameterPassword: {"pan"}}
			areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
			areq.Client = &oauth2.DefaultClient{GrantTypes: tc.grants}

			config := &oauth2.Config{
				AccessTokenLifespan:         time.Hour,
				RefreshTokenLifespan:        time.Hour,
				RefreshTokenMaximumLifespan: time.Hour * 24,
				RefreshTokenScopes:          []string{consts.ScopeOffline},
				ScopeStrategy:               oauth2.HierarchicScopeStrategy,
				AudienceStrategy:            oauth2.DefaultAudienceStrategy,
			}

			h := ResourceOwnerPasswordCredentialsGrantHandler{
				ResourceOwnerPasswordCredentialsGrantStorage: store,
				HandleHelper: &HandleHelper{
					AccessTokenStorage:  store,
					AccessTokenStrategy: chgen,
					Config:              config,
				},
				RefreshTokenStrategy: rtstr,
				Config:               config,
			}

			require.NoError(t, h.HandleTokenEndpointRequest(t.Context(), areq))

			for _, scope := range tc.scopes {
				areq.GrantScope(scope)
			}

			aresp := oauth2.NewAccessResponse()

			err := h.PopulateTokenEndpointResponse(t.Context(), areq, aresp)

			if tc.fail {
				require.ErrorIs(t, err, oauth2.ErrServerError)
			} else {
				require.NoError(t, err)
				assert.Nil(t, aresp.GetExtra(consts.AccessResponseRefreshToken))
			}
		})
	}
}

func TestResourceOwnerFlow_RefreshTokenMaximumLifespanRecorded(t *testing.T) {
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	store := mock.NewMockResourceOwnerPasswordCredentialsGrantStorage(ctrl)
	chgen := mock.NewMockAccessTokenStrategy(ctrl)
	rtstr := mock.NewMockRefreshTokenStrategy(ctrl)

	store.EXPECT().Authenticate(gomock.Any(), "peter", "pan").Return("", nil)
	chgen.EXPECT().GenerateAccessToken(gomock.Any(), gomock.Any()).Return("accesstoken.foo.bar", "at-sig", nil)
	store.EXPECT().CreateAccessTokenSession(gomock.Any(), "at-sig", gomock.Any()).Return(nil)
	rtstr.EXPECT().GenerateRefreshToken(gomock.Any(), gomock.Any()).Return("refreshtoken.bar.foo", "rt-sig", nil)
	store.EXPECT().CreateRefreshTokenSession(gomock.Any(), "rt-sig", "at-sig", gomock.Any()).Return(nil)

	session := &oauth2.DefaultSession{}

	areq := oauth2.NewAccessRequest(session)
	areq.Form = url.Values{consts.FormParameterUsername: {"peter"}, consts.FormParameterPassword: {"pan"}}
	areq.GrantTypes = oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials}
	areq.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeResourceOwnerPasswordCredentials, consts.GrantTypeRefreshToken}}

	config := &oauth2.Config{
		AccessTokenLifespan:         time.Hour,
		RefreshTokenLifespan:        time.Hour * 48,
		RefreshTokenMaximumLifespan: time.Hour * 24,
		RefreshTokenScopes:          []string{consts.ScopeOffline},
		ScopeStrategy:               oauth2.HierarchicScopeStrategy,
		AudienceStrategy:            oauth2.DefaultAudienceStrategy,
	}

	h := ResourceOwnerPasswordCredentialsGrantHandler{
		ResourceOwnerPasswordCredentialsGrantStorage: store,
		HandleHelper: &HandleHelper{
			AccessTokenStorage:  store,
			AccessTokenStrategy: chgen,
			Config:              config,
		},
		RefreshTokenStrategy: rtstr,
		Config:               config,
	}

	require.NoError(t, h.HandleTokenEndpointRequest(t.Context(), areq))

	assert.True(t, session.GetExpiryDeadline().IsZero())

	areq.GrantScope(consts.ScopeOffline)

	before := time.Now().UTC().Truncate(jwt.TimePrecision)

	require.NoError(t, h.PopulateTokenEndpointResponse(t.Context(), areq, oauth2.NewAccessResponse()))

	after := time.Now().UTC()

	assert.WithinRange(t, session.GetExpiryDeadline(), before.Add(time.Hour*24), after.Add(time.Hour*24))
	assert.Equal(t, session.GetExpiryDeadline(), session.GetExpiresAt(oauth2.RefreshToken))
}

type nonResourceOwnerSession struct {
	expiresAt map[oauth2.TokenType]time.Time
}

func (s *nonResourceOwnerSession) SetExpiresAt(key oauth2.TokenType, exp time.Time) {
	if s.expiresAt == nil {
		s.expiresAt = map[oauth2.TokenType]time.Time{}
	}

	s.expiresAt[key] = exp
}

func (s *nonResourceOwnerSession) GetExpiresAt(key oauth2.TokenType) time.Time {
	return s.expiresAt[key]
}

func (s *nonResourceOwnerSession) GetUsername() string { return "" }

func (s *nonResourceOwnerSession) GetSubject() string { return "" }

func (s *nonResourceOwnerSession) Clone() oauth2.Session { return &nonResourceOwnerSession{} }
