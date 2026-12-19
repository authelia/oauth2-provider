// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"strings"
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
	"authelia.com/provider/oauth2/token/hmac"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestRefreshTokenGrantHandlerSupported(t *testing.T) {
	h := &RefreshTokenGrantHandler{}

	assert.Equal(t, []string{consts.GrantTypeRefreshToken}, h.GrantTypesSupported(t.Context()))
}

func TestRefreshFlow_HandleTokenEndpointRequestHMAC(t *testing.T) {
	strategy := &hmacshaStrategy
	session := &oauth2.DefaultSession{Subject: "othersub"}
	expSession := &oauth2.DefaultSession{
		ExpiresAt: map[oauth2.TokenType]time.Time{
			oauth2.RefreshToken: time.Now().UTC().Add(-time.Hour),
		},
	}

	store := storage.NewMemoryStore()

	testCases := []struct {
		name   string
		setup  func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config)
		err    string
		expect func(t *testing.T, requester *oauth2.AccessRequest)
	}{
		{
			name: "ShouldFailNotResponsible",
			err:  "The handler is not responsible for this request.",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{"123"}
			},
		},
		{
			name: "ShouldFailTokenInvalid",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}}

				requester.Form.Add(consts.FormParameterRefreshToken, "some.refreshtokensig")
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The refresh token has not been found: Could not find the requested resource(s).",
		},
		{
			name: "ShouldFailTokenValidButDoesNotExist",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}}

				token, _, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)
				requester.Form.Add(consts.FormParameterRefreshToken, token)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The refresh token has not been found: Could not find the requested resource(s).",
		},
		{
			name: "ShouldRejectMalformedTokenWithInvalidGrant",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}}

				_, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, "authelia_rt_."+sig)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{consts.ScopeOffline},
					Session:        session,
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The token provided is expired, revoked, malformed, or invalid for other reasons. Check that you provided a valid token in the right format.",
		},
		{
			name: "ShouldFailClientMismatches",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)

				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:       &oauth2.DefaultClient{ID: ""},
					GrantedScope: []string{consts.ScopeOffline},
					Session:      session,
				})
				require.NoError(t, err)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The OAuth 2.0 Client ID from this request does not match the ID during the initial token issuance.",
		},
		{
			name: "ShouldFailTokenExpired",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", "bar", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
					Session:        expSession,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			err: fmt.Sprintf("The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Token expired. Refresh Token expired at '%s'.", expSession.ExpiresAt[oauth2.RefreshToken]),
		},
		{
			name: "ShouldFailOfflineScopeNoLongerAllowed",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			err: "The requested scope is invalid, unknown, or malformed. The OAuth 2.0 Client is not allowed to request scope 'foo'.",
		},
		{
			name: "ShouldPass",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", "bar", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			expect: func(t *testing.T, requester *oauth2.AccessRequest) {
				assert.NotEqual(t, session, requester.Session)
				assert.NotEqual(t, time.Now().UTC().Add(-time.Hour).Truncate(time.Hour), requester.RequestedAt)
				assert.Equal(t, oauth2.Arguments{"foo", consts.ScopeOffline}, requester.GrantedScope)
				assert.Equal(t, oauth2.Arguments{"foo", consts.ScopeOffline}, requester.RequestedScope)
				assert.NotEqual(t, url.Values{"foo": []string{"bar"}}, requester.Form)
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), requester.GetSession().GetExpiresAt(oauth2.AccessToken))
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), requester.GetSession().GetExpiresAt(oauth2.RefreshToken))
			},
		},
		{
			name: "ShouldPassWithScopeInForm",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{"refresh_token"}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{"refresh_token"},
					Scopes:     []string{"foo", "bar", "baz", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add("refresh_token", token)
				requester.Form.Add("scope", "foo bar baz offline")
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			expect: func(t *testing.T, requester *oauth2.AccessRequest) {
				assert.Equal(t, oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline}, requester.GrantedScope)
				assert.Equal(t, oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline}, requester.RequestedScope)
			},
		},
		{
			name: "ShouldPassWithScopeInFormAndNarrowScopes",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{"refresh_token"}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{"refresh_token"},
					Scopes:     []string{"foo", "bar", "baz", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add("refresh_token", token)
				requester.Form.Add("scope", "foo bar offline")
				requester.SetRequestedScopes(oauth2.Arguments{"foo", "bar", consts.ScopeOffline})

				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", "baz", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			expect: func(t *testing.T, requester *oauth2.AccessRequest) {
				assert.Equal(t, oauth2.Arguments{"foo", "bar", consts.ScopeOffline}, requester.GrantedScope)
				assert.Equal(t, oauth2.Arguments{"foo", "bar", consts.ScopeOffline}, requester.RequestedScope)
			},
		},
		{
			name: "ShouldFailBroadenedScopes",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{"refresh_token"}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{"refresh_token"},
					Scopes:     []string{"foo", "bar", "baz", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add("refresh_token", token)
				requester.Form.Add("scope", "foo bar offline")
				requester.SetRequestedScopes(oauth2.Arguments{"foo", "bar", consts.ScopeOffline})

				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", "baz", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "baz", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			err: "The requested scope is invalid, unknown, or malformed. The requested scope 'bar' was not originally granted by the resource owner.",
		},
		{
			name: "ShouldPassWithCustomClientLifespans",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClientWithCustomTokenLifespans{
					DefaultClient: &oauth2.DefaultClient{
						ID:         "foo",
						GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
						Scopes:     []string{"foo", "bar", consts.ScopeOffline},
					},
				}

				requester.Client.(*oauth2.DefaultClientWithCustomTokenLifespans).SetTokenLifespans(&internal.TestLifespans)

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			expect: func(t *testing.T, requester *oauth2.AccessRequest) {
				assert.NotEqual(t, session, requester.Session)
				assert.NotEqual(t, time.Now().UTC().Add(-time.Hour).Truncate(time.Hour), requester.RequestedAt)
				assert.Equal(t, oauth2.Arguments{"foo", consts.ScopeOffline}, requester.GrantedScope)
				assert.Equal(t, oauth2.Arguments{"foo", consts.ScopeOffline}, requester.RequestedScope)
				assert.NotEqual(t, url.Values{"foo": []string{"bar"}}, requester.Form)
				internal.RequireEqualTime(t, time.Now().Add(*internal.TestLifespans.RefreshTokenGrantAccessTokenLifespan).UTC(), requester.GetSession().GetExpiresAt(oauth2.AccessToken), time.Minute)
				internal.RequireEqualTime(t, time.Now().Add(*internal.TestLifespans.RefreshTokenGrantRefreshTokenLifespan).UTC(), requester.GetSession().GetExpiresAt(oauth2.RefreshToken), time.Minute)
			},
		},
		{
			name: "ShouldFailWithoutOfflineScope",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", "bar"},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo"},
					RequestedScope: oauth2.Arguments{"foo", "bar"},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The OAuth 2.0 Client was not granted scope offline and may thus not perform the 'refresh_token' authorization grant.",
		},
		{
			name: "ShouldPassWithoutOfflineScopeWhenConfigured",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				config.RefreshTokenScopes = []string{}
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", "bar"},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo"},
					RequestedScope: oauth2.Arguments{"foo", "bar"},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				})
				require.NoError(t, err)
			},
			expect: func(t *testing.T, requester *oauth2.AccessRequest) {
				assert.NotEqual(t, session, requester.Session)
				assert.NotEqual(t, time.Now().UTC().Add(-time.Hour).Truncate(time.Hour), requester.RequestedAt)
				assert.Equal(t, oauth2.Arguments{"foo"}, requester.GrantedScope)
				assert.Equal(t, oauth2.Arguments{"foo"}, requester.RequestedScope)
				assert.NotEqual(t, url.Values{"foo": []string{"bar"}}, requester.Form)
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), requester.GetSession().GetExpiresAt(oauth2.AccessToken))
				assert.Equal(t, time.Now().Add(time.Hour).UTC().Truncate(jwt.TimePrecision), requester.GetSession().GetExpiresAt(oauth2.RefreshToken))
			},
		},
		{
			name: "ShouldDenyAccessOnTokenReuse",
			setup: func(requester *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", "bar", consts.ScopeOffline},
				}

				token, sig, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				requester.Form.Add(consts.FormParameterRefreshToken, token)
				req := &oauth2.Request{
					Client:         requester.Client,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{"foo": []string{"bar"}},
					RequestedAt:    time.Now().UTC().Add(-time.Hour).Truncate(time.Hour),
				}
				err = store.CreateRefreshTokenSession(t.Context(), sig, "", req)
				require.NoError(t, err)

				err = store.RevokeRefreshToken(t.Context(), req.ID)
				require.NoError(t, err)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				AccessTokenLifespan:  time.Hour,
				RefreshTokenLifespan: time.Hour,
				ScopeStrategy:        oauth2.HierarchicScopeStrategy,
				AudienceStrategy:     oauth2.DefaultAudienceStrategy,
				RefreshTokenScopes:   []string{consts.ScopeOffline},
			}
			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				Config:                 config,
			}

			requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			requester.Form = url.Values{}
			tc.setup(requester, store, config)

			err := handler.HandleTokenEndpointRequest(t.Context(), requester)
			if tc.err != "" {
				require.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				require.NoError(t, err)
			}

			if tc.expect != nil {
				tc.expect(t, requester)
			}
		})
	}
}

func TestRefreshFlow_HandleTokenEndpointRequestValidationErrors(t *testing.T) {
	testCases := []struct {
		name     string
		secret   []byte
		token    func(token string) string
		inactive bool
		expected error
	}{
		{
			name:     "ShouldReturnServerErrorForUnusableSecret",
			secret:   []byte("short"),
			expected: oauth2.ErrServerError,
		},
		{
			name:     "ShouldReturnServerErrorForUnusableSecretWithInactiveToken",
			secret:   []byte("short"),
			inactive: true,
			expected: oauth2.ErrServerError,
		},
		{
			name:     "ShouldReturnInvalidGrantForCorruptToken",
			secret:   []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
			token:    func(token string) string { return "authelia_rt_!" + token[len("authelia_rt_"):] },
			expected: oauth2.ErrInvalidGrant,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()
			client := &oauth2.DefaultClient{GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}}

			token, sig, err := hmacshaStrategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)

			if tc.token != nil {
				token = tc.token(token)
			}

			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), sig, "", &oauth2.Request{
				ID:           "request-id",
				Client:       client,
				GrantedScope: oauth2.Arguments{consts.ScopeOffline},
				Session:      &oauth2.DefaultSession{},
			}))

			if tc.inactive {
				require.NoError(t, store.RotateRefreshToken(t.Context(), "request-id", sig))
			}

			strategy := hmacshaStrategy
			strategy.Enigma = &hmac.HMACStrategy{Config: &oauth2.Config{GlobalSecret: tc.secret}}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   &strategy,
				Config:                 &oauth2.Config{},
			}

			requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
			requester.Client = client
			requester.Form = url.Values{consts.FormParameterRefreshToken: {token}}

			err = handler.HandleTokenEndpointRequest(t.Context(), requester)
			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

func TestRefreshFlowTransactional_HandleTokenEndpointRequest(t *testing.T) {
	type transactionalStore struct {
		storage.Transactional
		TokenRevocationStorage
	}

	testCases := []struct {
		name  string
		setup func(ctx context.Context, request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage)
		err   string
	}{
		{
			name: "ShouldRevokeSessionOnTokenReuse",
			setup: func(ctx context.Context, request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				}

				token, _, err := hmacshaStrategy.GenerateRefreshToken(ctx, nil)
				require.NoError(t, err)

				request.Form.Set(consts.FormParameterRefreshToken, token)

				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(ctx, gomock.Any(), gomock.Any()).
					Return(request, oauth2.ErrInactiveToken).
					Times(1)
				mockTransactional.
					EXPECT().
					BeginTX(ctx).
					Return(ctx, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeRefreshToken(ctx, gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeAccessToken(ctx, gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(ctx).
					Return(nil).
					Times(1)
			},
			err: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
		},
		{
			name: "ShouldFailWithServerErrorWhenAnInactiveTokenHasNoRequester",
			setup: func(ctx context.Context, request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				}

				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(ctx, gomock.Any(), gomock.Any()).
					Return(nil, oauth2.ErrInactiveToken).
					Times(1)
			},
			err: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request. GetRefreshTokenSession must return a value for 'oauth2.Requester' when returning 'ErrInactiveToken'.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			ctx := t.Context()
			mockTransactional := mock.NewMockTransactional(ctrl)
			mockRevocationStore := mock.NewMockTokenRevocationStorage(ctrl)
			request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			tc.setup(ctx, request, mockTransactional, mockRevocationStore)

			handler := RefreshTokenGrantHandler{
				TokenRevocationStorage: transactionalStore{
					mockTransactional,
					mockRevocationStore,
				},
				AccessTokenStrategy:  &hmacshaStrategy,
				RefreshTokenStrategy: &hmacshaStrategy,
				Config: &oauth2.Config{
					AccessTokenLifespan: time.Hour,
					ScopeStrategy:       oauth2.HierarchicScopeStrategy,
					AudienceStrategy:    oauth2.DefaultAudienceStrategy,
				},
			}

			err := handler.HandleTokenEndpointRequest(ctx, request)
			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRefreshFlow_PopulateTokenEndpointResponse(t *testing.T) {
	strategy := &hmacshaStrategy
	store := storage.NewMemoryStore()

	testCases := []struct {
		name  string
		setup func(areq *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config)
		check func(t *testing.T, areq *oauth2.AccessRequest, aresp *oauth2.AccessResponse)
		err   string
	}{
		{
			name: "ShouldFailNotResponsible",
			err:  "The handler is not responsible for this request.",
			setup: func(areq *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				areq.GrantTypes = oauth2.Arguments{"313"}
			},
		},
		{
			name: "ShouldPass",
			setup: func(areq *oauth2.AccessRequest, store *storage.MemoryStore, config *oauth2.Config) {
				areq.ID = "req-id"
				areq.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				areq.RequestedScope = oauth2.Arguments{"foo", "bar"}
				areq.GrantedScope = oauth2.Arguments{"foo", "bar"}

				token, signature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), signature, "", areq))
				areq.Form.Add(consts.FormParameterRefreshToken, token)
			},
			check: func(t *testing.T, areq *oauth2.AccessRequest, aresp *oauth2.AccessResponse) {
				signature := strategy.RefreshTokenSignature(t.Context(), areq.Form.Get(consts.FormParameterRefreshToken))

				_, err := store.GetRefreshTokenSession(t.Context(), signature, nil)
				require.Error(t, err)

				assert.Equal(t, "req-id", areq.ID)
				require.NoError(t, strategy.ValidateAccessToken(t.Context(), areq, aresp.GetAccessToken()))
				require.NoError(t, strategy.ValidateRefreshToken(t.Context(), areq, aresp.ToMap()[consts.AccessResponseRefreshToken].(string)))
				assert.Equal(t, oauth2.BearerAccessToken, aresp.GetTokenType())
				assert.NotEmpty(t, aresp.ToMap()[consts.AccessResponseExpiresIn])
				assert.Equal(t, "foo bar", aresp.ToMap()[consts.AccessResponseScope])
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				AccessTokenLifespan: time.Hour,
				ScopeStrategy:       oauth2.HierarchicScopeStrategy,
				AudienceStrategy:    oauth2.DefaultAudienceStrategy,
			}
			h := RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config:                 config,
			}
			areq := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			aresp := oauth2.NewAccessResponse()
			areq.Client = &oauth2.DefaultClient{}
			areq.Form = url.Values{}

			tc.setup(areq, store, config)

			oauth2.GetRefreshTokenGraceDeadlineForRequest(t.Context(), config, areq, time.Now().UTC())

			err := h.PopulateTokenEndpointResponse(t.Context(), areq, aresp)
			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, err)
			}

			if tc.check != nil {
				tc.check(t, areq, aresp)
			}
		})
	}
}

func TestRefreshFlow_WithoutRotation(t *testing.T) {
	strategy := &hmacshaStrategy

	stores := memoryStoreCases[TokenRevocationStorage]()

	clients := []struct {
		name     string
		client   oauth2.Client
		provider bool
	}{
		{"ProviderPolicy", &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}, true},
		{"ClientPolicy", &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}, DisableRefreshTokenRotation: true}, false},
	}

	for _, s := range stores {
		for _, c := range clients {
			t.Run(s.name+c.name, func(t *testing.T) {
				store := s.new()

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						AccessTokenLifespan:         time.Hour,
						RefreshTokenLifespan:        time.Hour,
						ScopeStrategy:               oauth2.HierarchicScopeStrategy,
						AudienceStrategy:            oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:          []string{consts.ScopeOffline},
						DisableRefreshTokenRotation: c.provider,
					},
				}

				expiresAt := time.Now().UTC().Add(time.Minute * 30).Truncate(jwt.TimePrecision)

				original := &oauth2.Request{
					ID:             "req-id",
					Client:         c.client,
					RequestedAt:    time.Now().UTC(),
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
					Session:        &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: expiresAt}},
					Form:           url.Values{},
				}

				refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				_, previousSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAccessTokenSession(t.Context(), previousSignature, original))
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, previousSignature, original))

				for i := range 2 {
					requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
					requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
					requester.Client = c.client
					requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)), "refresh %d", i)
					assert.True(t, expiresAt.Equal(requester.GetSession().GetExpiresAt(oauth2.RefreshToken)), "refresh %d: the refresh token expiry must not be extended", i)

					response := oauth2.NewAccessResponse()

					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), requester, response)), "refresh %d", i)
					assert.NotContains(t, response.ToMap(), consts.AccessResponseRefreshToken)
					require.NoError(t, strategy.ValidateAccessToken(t.Context(), requester, response.GetAccessToken()))

					_, err = store.GetAccessTokenSession(t.Context(), previousSignature, &oauth2.DefaultSession{})
					assert.Error(t, err, "refresh %d: the previous access token must be revoked", i)

					previousSignature = strategy.AccessTokenSignature(t.Context(), response.GetAccessToken())

					_, err = store.GetAccessTokenSession(t.Context(), previousSignature, &oauth2.DefaultSession{})
					require.NoError(t, err)
				}

				_, err = store.GetRefreshTokenSession(t.Context(), refreshSignature, &oauth2.DefaultSession{})
				assert.NoError(t, err)
			})
		}
	}
}

func TestRefreshFlow_WithoutRotationKeepsTheOriginalGrant(t *testing.T) {
	strategy := &hmacshaStrategy

	stores := memoryStoreCases[TokenRevocationStorage]()

	const (
		audienceA, audienceB = "https://a.example.com", "https://b.example.com"
		resourceA, resourceB = audienceA, audienceB
	)

	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			store := s.new()

			client := &oauth2.DefaultClient{
				ID:         "foo",
				GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				Scopes:     []string{"foo", "bar", consts.ScopeOffline},
				Audience:   []string{audienceA, audienceB},
				Resource:   []string{resourceA, resourceB},
			}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config: &oauth2.Config{
					AccessTokenLifespan:         time.Hour,
					RefreshTokenLifespan:        time.Hour,
					ScopeStrategy:               oauth2.HierarchicScopeStrategy,
					AudienceStrategy:            oauth2.DefaultAudienceStrategy,
					RefreshTokenScopes:          []string{consts.ScopeOffline},
					DisableRefreshTokenRotation: true,
				},
			}

			original := &oauth2.Request{
				ID:                "req-id",
				Client:            client,
				RequestedAt:       time.Now().UTC(),
				RequestedScope:    oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
				GrantedScope:      oauth2.Arguments{"foo", "bar", consts.ScopeOffline},
				RequestedAudience: oauth2.Arguments{audienceA, audienceB},
				GrantedAudience:   oauth2.Arguments{audienceA, audienceB},
				RequestedResource: oauth2.Arguments{resourceA, resourceB},
				GrantedResource:   oauth2.Arguments{resourceA, resourceB},
				Session:           &oauth2.DefaultSession{Subject: "peter"},
				Form:              url.Values{},
			}

			refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, "", original))

			refresh := func(form url.Values) *oauth2.AccessRequest {
				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = client
				requester.Form = form
				requester.Form.Set(consts.FormParameterRefreshToken, refreshToken)
				requester.SetRequestedScopes(oauth2.RemoveEmpty(strings.Split(form.Get(consts.FormParameterScope), " ")))
				requester.SetRequestedAudience(form[consts.FormParameterAudience])
				requester.SetRequestedResource(form[consts.FormParameterResource])

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), requester, oauth2.NewAccessResponse())))

				return requester
			}

			narrowed := refresh(url.Values{
				consts.FormParameterScope:    {"foo " + consts.ScopeOffline},
				consts.FormParameterAudience: {audienceA},
				consts.FormParameterResource: {resourceA},
			})

			assert.Equal(t, oauth2.Arguments{"foo", consts.ScopeOffline}, narrowed.GetGrantedScopes())
			assert.Equal(t, oauth2.Arguments{audienceA}, narrowed.GetGrantedAudience())
			assert.Equal(t, oauth2.Arguments{resourceA}, narrowed.GetGrantedResource())

			stored, err := store.GetRefreshTokenSession(t.Context(), refreshSignature, &oauth2.DefaultSession{})
			require.NoError(t, err)

			assert.Equal(t, original.GrantedScope, stored.GetGrantedScopes())
			assert.Equal(t, original.GrantedAudience, stored.GetGrantedAudience())
			assert.Equal(t, original.GrantedResource, stored.GetGrantedResource())

			full := refresh(url.Values{})

			assert.Equal(t, original.GrantedScope, full.GetGrantedScopes())
			assert.Equal(t, original.GrantedAudience, full.GetGrantedAudience())
			assert.Equal(t, original.GrantedResource, full.GetGrantedResource())
		})
	}
}

func TestRefreshFlow_RotatesUnboundPublicClientTokens(t *testing.T) {
	strategy := &hmacshaStrategy

	for _, s := range memoryStoreCases[TokenRevocationStorage]() {
		t.Run(s.name, func(t *testing.T) {
			store := s.new()

			client := &oauth2.DefaultClient{ID: "foo", Public: true, GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config: &oauth2.Config{
					AccessTokenLifespan:         time.Hour,
					RefreshTokenLifespan:        time.Hour,
					ScopeStrategy:               oauth2.HierarchicScopeStrategy,
					AudienceStrategy:            oauth2.DefaultAudienceStrategy,
					RefreshTokenScopes:          []string{consts.ScopeOffline},
					DisableRefreshTokenRotation: true,
				},
			}

			original := &oauth2.Request{
				ID:             "req-id",
				Client:         client,
				RequestedAt:    time.Now().UTC(),
				GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
				RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
				Session:        &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Minute * 30)}},
				Form:           url.Values{},
			}

			refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)

			_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

			requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
			requester.Client = client
			requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)))

			response := oauth2.NewAccessResponse()

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), requester, response)))

			assert.Contains(t, response.ToMap(), consts.AccessResponseRefreshToken)

			_, err = store.GetRefreshTokenSession(t.Context(), refreshSignature, &oauth2.DefaultSession{})
			assert.Error(t, err)
		})
	}
}

func TestRefreshFlow_MaximumLifespan(t *testing.T) {
	strategy := &hmacshaStrategy

	testCases := []struct {
		name     string
		config   time.Duration
		client   time.Duration
		deadline time.Duration
		expected time.Duration
		expires  time.Duration
	}{
		{"ShouldExtendWithoutAMaximumLifespan", 0, 0, 0, 0, time.Hour},
		{"ShouldRecordTheDeadlineOnTheFirstRefresh", time.Hour * 24, 0, 0, time.Hour * 24, time.Hour},
		{"ShouldExtendWithinTheDeadline", time.Hour * 24, 0, time.Hour * 2, time.Hour * 2, time.Hour},
		{"ShouldCapAtTheDeadline", time.Hour * 24, 0, time.Minute * 30, time.Minute * 30, time.Minute * 30},
		{"ShouldUseTheClientMaximumLifespan", 0, time.Hour * 24, 0, time.Hour * 24, time.Hour},
		{"ShouldNotLimitWhenTheClientOptsOut", time.Hour * 24, -1, 0, 0, time.Hour},
	}

	for _, s := range memoryStoreCases[TokenRevocationStorage]() {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := s.new()

				client := &oauth2.DefaultRegisteredClient{
					DefaultClient:               &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}},
					RefreshTokenMaximumLifespan: tc.client,
				}

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						AccessTokenLifespan:         time.Hour,
						RefreshTokenLifespan:        time.Hour,
						RefreshTokenMaximumLifespan: tc.config,
						ScopeStrategy:               oauth2.HierarchicScopeStrategy,
						AudienceStrategy:            oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:          []string{consts.ScopeOffline},
					},
				}

				now := time.Now().UTC().Truncate(jwt.TimePrecision)

				session := &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: now.Add(time.Minute * 10)}}
				if tc.deadline != 0 {
					session.ExpiryDeadline = now.Add(tc.deadline)
				}

				original := &oauth2.Request{
					ID:             "req-id",
					Client:         client,
					RequestedAt:    now,
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
					Session:        session,
					Form:           url.Values{},
				}

				refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = client
				requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)))

				after := time.Now().UTC()

				deadline := requester.GetSession().(oauth2.ExpiryDeadlineSession).GetExpiryDeadline()

				if tc.expected == 0 {
					assert.True(t, deadline.IsZero())
				} else {
					assert.WithinRange(t, deadline, now.Add(tc.expected), after.Add(tc.expected))
				}

				assert.WithinRange(t, requester.GetSession().GetExpiresAt(oauth2.RefreshToken), now.Add(tc.expires), after.Add(tc.expires))
				assert.WithinRange(t, requester.GetSession().GetExpiresAt(oauth2.AccessToken), now.Add(tc.expires), after.Add(tc.expires))

				response := oauth2.NewAccessResponse()

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), requester, response)))

				rotated := strategy.RefreshTokenSignature(t.Context(), response.ToMap()[consts.AccessResponseRefreshToken].(string))

				stored, err := store.GetRefreshTokenSession(t.Context(), rotated, &oauth2.DefaultSession{})
				require.NoError(t, err)

				assert.Equal(t, deadline, stored.GetSession().(oauth2.ExpiryDeadlineSession).GetExpiryDeadline())
				assert.Equal(t, requester.GetSession().GetExpiresAt(oauth2.RefreshToken), stored.GetSession().GetExpiresAt(oauth2.RefreshToken))
			})
		}
	}
}

func TestRefreshFlow_MaximumLifespanReached(t *testing.T) {
	strategy := &hmacshaStrategy

	testCases := []struct {
		name     string
		rotation bool
		deadline time.Duration
		err      bool
	}{
		{"ShouldRejectWithoutRotationAtTheDeadline", false, 0, true},
		{"ShouldRejectWithoutRotationPastTheDeadline", false, -time.Minute, true},
		{"ShouldRejectWithRotationPastTheDeadline", true, -time.Minute, true},
		{"ShouldAllowWithoutRotationBeforeTheDeadline", false, time.Minute, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := storage.NewMemoryStore()

			client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config: &oauth2.Config{
					AccessTokenLifespan:         time.Hour,
					RefreshTokenLifespan:        time.Hour,
					RefreshTokenMaximumLifespan: time.Hour * 24,
					ScopeStrategy:               oauth2.HierarchicScopeStrategy,
					AudienceStrategy:            oauth2.DefaultAudienceStrategy,
					RefreshTokenScopes:          []string{consts.ScopeOffline},
					DisableRefreshTokenRotation: !tc.rotation,
				},
			}

			now := time.Now().UTC().Truncate(jwt.TimePrecision)

			original := &oauth2.Request{
				ID:             "req-id",
				Client:         client,
				RequestedAt:    now,
				GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
				RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
				Session: &oauth2.DefaultSession{
					Subject:        "peter",
					ExpiresAt:      map[oauth2.TokenType]time.Time{oauth2.RefreshToken: now.Add(time.Hour)},
					ExpiryDeadline: now.Add(tc.deadline),
				},
				Form: url.Values{},
			}

			refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)

			_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

			requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
			requester.Client = client
			requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

			err = handler.HandleTokenEndpointRequest(t.Context(), requester)

			if tc.err {
				require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
				assert.ErrorIs(t, err, oauth2.ErrTokenExpired)
			} else {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			}
		})
	}
}

func TestRefreshFlow_MaximumLifespanSessionWithoutDeadline(t *testing.T) {
	strategy := &hmacshaStrategy
	store := storage.NewMemoryStore()

	client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}

	handler := &RefreshTokenGrantHandler{
		TokenRevocationStorage: store,
		RefreshTokenStrategy:   strategy,
		AccessTokenStrategy:    strategy,
		Config: &oauth2.Config{
			AccessTokenLifespan:         time.Hour,
			RefreshTokenLifespan:        time.Hour,
			RefreshTokenMaximumLifespan: time.Hour * 24,
			ScopeStrategy:               oauth2.HierarchicScopeStrategy,
			AudienceStrategy:            oauth2.DefaultAudienceStrategy,
			RefreshTokenScopes:          []string{consts.ScopeOffline},
		},
	}

	now := time.Now().UTC().Truncate(jwt.TimePrecision)

	original := &oauth2.Request{
		ID:             "req-id",
		Client:         client,
		RequestedAt:    now,
		GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
		RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
		Session:        &sessionWithoutDeadline{Session: &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: now.Add(time.Hour)}}},
		Form:           url.Values{},
	}

	refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
	require.NoError(t, err)

	_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
	require.NoError(t, err)

	require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
	require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

	requester := oauth2.NewAccessRequest(&sessionWithoutDeadline{Session: &oauth2.DefaultSession{}})
	requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
	requester.Client = client
	requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

	err = handler.HandleTokenEndpointRequest(t.Context(), requester)

	require.ErrorIs(t, err, oauth2.ErrServerError)
}

func TestRefreshFlow_WithoutRotationRefusesARefreshTokenRevokedDuringTheRequest(t *testing.T) {
	strategy := &hmacshaStrategy

	stores := memoryStoreCases[TokenRevocationStorage]()

	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			store := s.new()

			client := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{consts.ScopeOffline}}, DisableRefreshTokenRotation: true}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config: &oauth2.Config{
					AccessTokenLifespan:  time.Hour,
					RefreshTokenLifespan: time.Hour,
					ScopeStrategy:        oauth2.HierarchicScopeStrategy,
					AudienceStrategy:     oauth2.DefaultAudienceStrategy,
					RefreshTokenScopes:   []string{consts.ScopeOffline},
				},
			}

			original := &oauth2.Request{
				ID:           "req-id",
				Client:       client,
				RequestedAt:  time.Now().UTC(),
				GrantedScope: oauth2.Arguments{consts.ScopeOffline},
				Session:      &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Hour)}},
				Form:         url.Values{},
			}

			refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)
			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, "", original))

			requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
			requester.Client = client
			requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)))

			require.NoError(t, store.RevokeRefreshToken(t.Context(), original.ID))

			response := oauth2.NewAccessResponse()

			err = handler.PopulateTokenEndpointResponse(t.Context(), requester, response)
			require.Error(t, err)
			assert.Equal(t, oauth2.ErrInvalidGrant.ErrorField, oauth2.ErrorToRFC6749Error(err).ErrorField)
			assert.Empty(t, response.GetAccessToken())
		})
	}
}

func TestRefreshFlow_ConcurrentReplayCaughtAtPopulateRevokesTheGrant(t *testing.T) {
	store := storage.NewMemoryStore()
	strategy := &hmacshaStrategy

	client := &oauth2.DefaultClient{
		ID:         "foo",
		GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
		Scopes:     []string{consts.ScopeOffline},
	}

	original := &oauth2.Request{
		ID:           "grant",
		Client:       client,
		GrantedScope: oauth2.Arguments{consts.ScopeOffline},
		Session:      &oauth2.DefaultSession{ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Hour)}},
		RequestedAt:  time.Now().UTC(),
	}

	token, signature, err := strategy.GenerateRefreshToken(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, store.CreateRefreshTokenSession(t.Context(), signature, "", original))

	handler := &RefreshTokenGrantHandler{
		TokenRevocationStorage: store,
		AccessTokenStrategy:    strategy,
		RefreshTokenStrategy:   strategy,
		Config: &oauth2.Config{
			AccessTokenLifespan:  time.Hour,
			RefreshTokenLifespan: time.Hour,
			ScopeStrategy:        oauth2.HierarchicScopeStrategy,
			AudienceStrategy:     oauth2.DefaultAudienceStrategy,
			RefreshTokenScopes:   []string{consts.ScopeOffline},
		},
	}

	request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
	request.Client = client
	request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
	request.Form = url.Values{consts.FormParameterRefreshToken: {token}}

	require.NoError(t, handler.HandleTokenEndpointRequest(t.Context(), request))

	require.NoError(t, store.RotateRefreshToken(t.Context(), original.ID, signature))
	require.NoError(t, store.CreateAccessTokenSession(t.Context(), "winner-at", original))
	require.NoError(t, store.CreateRefreshTokenSession(t.Context(), "winner-rt", "winner-at", original))

	err = handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
	require.ErrorIs(t, err, oauth2.ErrInvalidGrant)

	_, err = store.GetAccessTokenSession(t.Context(), "winner-at", nil)
	assert.ErrorIs(t, err, oauth2.ErrNotFound)

	_, err = store.GetRefreshTokenSession(t.Context(), "winner-rt", nil)
	assert.ErrorIs(t, err, oauth2.ErrInactiveToken)
}

func TestRefreshFlowTransactional_PopulateTokenEndpointResponse(t *testing.T) {
	propagatedContext := t.Context()

	type transactionalStore struct {
		storage.Transactional
		TokenRevocationStorage
	}

	testCases := []struct {
		name  string
		setup func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage)
		err   string
	}{
		{
			name: "ShouldCommitTransactionWithoutRotation",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeAccessToken(propagatedContext, "req-id").
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					UpdateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldCommitTransactionWithoutRotationWhenNoPreviousAccessToken",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeAccessToken(propagatedContext, "req-id").
					Return(oauth2.ErrNotFound).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					UpdateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWithoutRotationWhenCreateAccessTokenSessionReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeAccessToken(propagatedContext, "req-id").
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWithoutRotationWhenUpdateRefreshTokenSessionReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RevokeAccessToken(propagatedContext, "req-id").
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					UpdateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWithoutRotationWhenTheRefreshTokenWasRevoked",
			err:  "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The refresh token has been revoked. Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(nil, oauth2.ErrInactiveToken).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldReportARollbackFailureWithoutRotationWhenTheRefreshTokenWasRevoked",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. error: invalid_request; rollback error: Whoops, the rollback failed!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				request.Client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{}, DisableRefreshTokenRotation: true}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(nil, oauth2.ErrInactiveToken).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(errors.New("Whoops, the rollback failed!")).
					Times(1)
			},
		},
		{
			name: "ShouldCommitTransactionWhenNoErrors",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				var accessSignature string

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, signature string, _ oauth2.Requester) error {
						accessSignature = signature

						return nil
					}).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, signature string, _ oauth2.Requester) error {
						assert.NotEmpty(t, signature)
						assert.Equal(t, accessSignature, signature)

						return nil
					}).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWhenGetRefreshTokenSessionReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(nil, errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWithInvalidGrantWhenGetRefreshTokenSessionReturnsErrNotFound",
			err:  "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The refresh token has been revoked. Could not find the requested resource(s).",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(nil, oauth2.ErrNotFound).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRevokeTheGrantWhenGetRefreshTokenSessionReturnsErrInactiveToken",
			err:  "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				gomock.InOrder(
					mockTransactional.
						EXPECT().
						BeginTX(propagatedContext).
						Return(propagatedContext, nil),
					mockRevocationStore.
						EXPECT().
						GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
						Return(nil, oauth2.ErrInactiveToken),
					mockTransactional.
						EXPECT().
						Rollback(propagatedContext).
						Return(nil),
					mockTransactional.
						EXPECT().
						BeginTX(propagatedContext).
						Return(propagatedContext, nil),
					mockRevocationStore.
						EXPECT().
						RevokeRefreshToken(propagatedContext, "req-id").
						Return(nil),
					mockRevocationStore.
						EXPECT().
						RevokeAccessToken(propagatedContext, "req-id").
						Return(nil),
					mockTransactional.
						EXPECT().
						Commit(propagatedContext).
						Return(nil),
				)
			},
		},
		{
			name: "ShouldNotRevokeTheGrantWhenTheRollbackAfterAReplayFails",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. error: invalid_request; rollback error: Whoops, the rollback failed!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				gomock.InOrder(
					mockTransactional.
						EXPECT().
						BeginTX(propagatedContext).
						Return(propagatedContext, nil),
					mockRevocationStore.
						EXPECT().
						GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
						Return(nil, oauth2.ErrInactiveToken),
					mockTransactional.
						EXPECT().
						Rollback(propagatedContext).
						Return(errors.New("Whoops, the rollback failed!")),
				)
			},
		},
		{
			name: "ShouldRevokeTheGrantWhenRotateRefreshTokenReturnsErrInactiveToken",
			err:  "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.ID = "req-id"
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				gomock.InOrder(
					mockTransactional.
						EXPECT().
						BeginTX(propagatedContext).
						Return(propagatedContext, nil),
					mockRevocationStore.
						EXPECT().
						GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
						Return(request, nil),
					mockRevocationStore.
						EXPECT().
						RotateRefreshToken(propagatedContext, "req-id", gomock.Any()).
						Return(oauth2.ErrInactiveToken),
					mockTransactional.
						EXPECT().
						Rollback(propagatedContext).
						Return(nil),
					mockTransactional.
						EXPECT().
						BeginTX(propagatedContext).
						Return(propagatedContext, nil),
					mockRevocationStore.
						EXPECT().
						RevokeRefreshToken(propagatedContext, "req-id").
						Return(nil),
					mockRevocationStore.
						EXPECT().
						RevokeAccessToken(propagatedContext, "req-id").
						Return(nil),
					mockTransactional.
						EXPECT().
						Commit(propagatedContext).
						Return(nil),
				)
			},
		},
		{
			name: "ShouldRollbackWhenRotateRefreshTokenReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWithInvalidRequestWhenRotateRefreshTokenReturnsErrSerializationFailure",
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Failed to refresh token because of multiple concurrent requests using the same token which is not allowed. The request could not be completed due to concurrent access",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(2)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(oauth2.ErrSerializationFailure).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWithInvalidRequestWhenCreateAccessTokenSessionReturnsErrSerializationFailure",
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Failed to refresh token because of multiple concurrent requests using the same token which is not allowed. The request could not be completed due to concurrent access",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(2)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(oauth2.ErrSerializationFailure).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWhenCreateAccessTokenSessionReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldRollbackWhenCreateRefreshTokenSessionReturnsError",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Whoops, a nasty database error occurred!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(errors.New("Whoops, a nasty database error occurred!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWithInvalidRequestWhenCreateRefreshTokenSessionReturnsErrSerializationFailure",
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Failed to refresh token because of multiple concurrent requests using the same token which is not allowed. The request could not be completed due to concurrent access",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(2)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(oauth2.ErrSerializationFailure).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWhenTransactionCannotBeCreated",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Could not create transaction!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(nil, errors.New("Could not create transaction!")).
					Times(1)
			},
		},
		{
			name: "ShouldFailWhenTransactionCannotBeRolledBack",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. error: invalid_request; rollback error: Could not rollback transaction!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(nil, oauth2.ErrNotFound).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(errors.New("Could not rollback transaction!")).
					Times(1)
			},
		},
		{
			name: "ShouldFailWhenTransactionCannotBeCommitted",
			err:  "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Could not commit transaction!",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(errors.New("Could not commit transaction!")).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
		{
			name: "ShouldFailWithInvalidRequestWhenCommitReturnsErrSerializationFailure",
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Failed to refresh token because of multiple concurrent requests using the same token which is not allowed. The request could not be completed due to concurrent access",
			setup: func(request *oauth2.AccessRequest, mockTransactional *mock.MockTransactional, mockRevocationStore *mock.MockTokenRevocationStorage) {
				request.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}

				mockTransactional.
					EXPECT().
					BeginTX(propagatedContext).
					Return(propagatedContext, nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					GetRefreshTokenSession(propagatedContext, gomock.Any(), nil).
					Return(request, nil).
					Times(2)
				mockRevocationStore.
					EXPECT().
					RotateRefreshToken(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateAccessTokenSession(propagatedContext, gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockRevocationStore.
					EXPECT().
					CreateRefreshTokenSession(propagatedContext, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil).
					Times(1)
				mockTransactional.
					EXPECT().
					Commit(propagatedContext).
					Return(oauth2.ErrSerializationFailure).
					Times(1)
				mockTransactional.
					EXPECT().
					Rollback(propagatedContext).
					Return(nil).
					Times(1)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockTransactional := mock.NewMockTransactional(ctrl)
			mockRevocationStore := mock.NewMockTokenRevocationStorage(ctrl)
			request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
			response := oauth2.NewAccessResponse()

			tc.setup(request, mockTransactional, mockRevocationStore)

			config := &oauth2.Config{
				AccessTokenLifespan: time.Hour,
				ScopeStrategy:       oauth2.HierarchicScopeStrategy,
				AudienceStrategy:    oauth2.DefaultAudienceStrategy,
			}

			handler := RefreshTokenGrantHandler{
				TokenRevocationStorage: transactionalStore{
					mockTransactional,
					mockRevocationStore,
				},
				AccessTokenStrategy:  &hmacshaStrategy,
				RefreshTokenStrategy: &hmacshaStrategy,
				Config:               config,
			}

			oauth2.GetRefreshTokenGraceDeadlineForRequest(propagatedContext, config, request, time.Now().UTC())

			err := handler.PopulateTokenEndpointResponse(propagatedContext, request, response)
			if tc.err != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRefreshFlow_AuthorizationDetails(t *testing.T) {
	strategy := &hmacshaStrategy

	granted := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate, testRARActionStatus}, Identifier: new(testRARIdentifierEnriched)}}
	narrow := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionStatus}}}
	narrowed := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionStatus}, Identifier: new(testRARIdentifierEnriched)}}
	wide := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionCancel}}}

	stores := memoryStoreCases[TokenRevocationStorage]()

	testCases := []struct {
		name             string
		requestedDetails oauth2.AuthorizationDetails
		err              bool
		expectGrant      oauth2.AuthorizationDetails
	}{
		{"ShouldCarryGrantWhenAbsent", nil, false, granted},
		{"ShouldNarrowAccessTokenAndRestoreRefreshToken", narrow, false, narrowed},
		{"ShouldRejectNotContained", wide, true, nil},
		{"ShouldRejectOneGrantedForTwoRequested", oauth2.AuthorizationDetails{granted[0], granted[0]}, true, nil},
	}

	for _, s := range stores {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := s.new()

				client := &oauth2.DefaultClient{
					ID:         "foo",
					GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
					Scopes:     []string{"foo", consts.ScopeOffline},
				}

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						AccessTokenLifespan:              time.Hour,
						RefreshTokenLifespan:             time.Hour,
						ScopeStrategy:                    oauth2.HierarchicScopeStrategy,
						AudienceStrategy:                 oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:               []string{consts.ScopeOffline},
						AuthorizationDetailsTypeHandlers: []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}},
					},
				}

				original := &oauth2.Request{
					ID:             "req-id",
					Client:         client,
					RequestedAt:    time.Now().UTC(),
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
					Session:        &oauth2.DefaultSession{Subject: "peter"},
					Form:           url.Values{},
				}
				original.SetGrantedAuthorizationDetails(granted)

				refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = client
				requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}
				requester.SetRequestedAuthorizationDetails(tc.requestedDetails)

				err = handler.HandleTokenEndpointRequest(t.Context(), requester)

				if tc.err {
					assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
					return
				}

				require.NoError(t, err)

				response := oauth2.NewAccessResponse()
				require.NoError(t, handler.PopulateTokenEndpointResponse(t.Context(), requester, response))

				assert.Equal(t, tc.expectGrant, requester.GetGrantedAuthorizationDetails(),
					"the access token request's granted authorization details must reflect the requested narrowing")
				assert.Equal(t, tc.expectGrant, response.GetExtra(consts.AccessResponseAuthorizationDetails),
					"the token response must return the granted authorization details")

				newRefreshToken, ok := response.ToMap()[consts.AccessResponseRefreshToken].(string)
				require.True(t, ok, "a rotated refresh token must be issued")

				newSignature := strategy.RefreshTokenSignature(t.Context(), newRefreshToken)
				stored, err := store.GetRefreshTokenSession(t.Context(), newSignature, &oauth2.DefaultSession{})
				require.NoError(t, err)

				assert.Equal(t, granted, stored.GetGrantedAuthorizationDetails(),
					"the rotated refresh token session must keep the original grant, not the narrowed access token grant")

				if tc.requestedDetails != nil {
					second := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
					second.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
					second.Client = client
					second.Form = url.Values{consts.FormParameterRefreshToken: {newRefreshToken}}

					require.NoError(t, handler.HandleTokenEndpointRequest(t.Context(), second))

					secondResponse := oauth2.NewAccessResponse()
					require.NoError(t, handler.PopulateTokenEndpointResponse(t.Context(), second, secondResponse))

					assert.Equal(t, granted, second.GetGrantedAuthorizationDetails(),
						"a later refresh without 'authorization_details' must recover the full authorize-time grant")
					assert.Equal(t, granted, secondResponse.GetExtra(consts.AccessResponseAuthorizationDetails))
				}
			})
		}
	}
}

func TestRefreshFlow_AuthorizationDetailsRecheckTypes(t *testing.T) {
	strategy := &hmacshaStrategy

	granted := oauth2.AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}}}

	stores := memoryStoreCases[TokenRevocationStorage]()

	newClient := func(types []string) oauth2.Client {
		return &internal.AuthorizationDetailsClient{
			DefaultClient: &oauth2.DefaultClient{
				ID:         "foo",
				GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken},
				Scopes:     []string{"foo", consts.ScopeOffline},
			},
			AuthorizationDetailsTypes: types,
		}
	}

	testCases := []struct {
		name      string
		handlers  []oauth2.AuthorizationDetailsTypeHandler
		client    oauth2.Client
		requested oauth2.AuthorizationDetails
		hint      string
	}{
		{name: "ShouldAcceptUnchanged", handlers: []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}, client: newClient([]string{internal.AuthorizationDetailsTypePaymentInitiation})},
		{name: "ShouldRejectCarriedWhenAllowListChanged", handlers: []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}, client: newClient([]string{"other"}), hint: testRARHintTypeNotAllowed},
		{name: "ShouldRejectNarrowedWhenAllowListChanged", handlers: []oauth2.AuthorizationDetailsTypeHandler{internal.PaymentInitiationTypeHandler{}}, client: newClient([]string{}), requested: granted, hint: testRARHintTypeNotAllowed},
		{name: "ShouldRejectCarriedWhenHandlerRemoved", client: newClient([]string{internal.AuthorizationDetailsTypePaymentInitiation}), hint: testRARHintTypeNotSupported},
	}

	for _, s := range stores {
		for _, tc := range testCases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				store := s.new()

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						AccessTokenLifespan:              time.Hour,
						RefreshTokenLifespan:             time.Hour,
						ScopeStrategy:                    oauth2.HierarchicScopeStrategy,
						AudienceStrategy:                 oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:               []string{consts.ScopeOffline},
						AuthorizationDetailsTypeHandlers: tc.handlers,
					},
				}

				original := &oauth2.Request{
					ID:             "req-id",
					Client:         newClient([]string{internal.AuthorizationDetailsTypePaymentInitiation}),
					RequestedAt:    time.Now().UTC(),
					GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
					RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
					Session:        &oauth2.DefaultSession{Subject: "peter"},
					Form:           url.Values{},
				}
				original.SetGrantedAuthorizationDetails(granted)

				refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = tc.client
				requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}
				requester.SetRequestedAuthorizationDetails(tc.requested)

				err = handler.HandleTokenEndpointRequest(t.Context(), requester)

				if tc.hint == "" {
					require.NoError(t, err)
					assert.Equal(t, granted, requester.GetGrantedAuthorizationDetails())

					return
				}

				require.Error(t, err)
				assert.ErrorIs(t, err, oauth2.ErrInvalidAuthorizationDetails)
				assert.Equal(t, tc.hint, oauth2.ErrorToRFC6749Error(err).HintField)
			})
		}
	}
}

func TestRefreshFlow_CarriesClaimsRequest(t *testing.T) {
	strategy := &hmacshaStrategy

	claims := &oauth2.ClaimsRequest{UserInfo: map[string]*oauth2.ClaimRequest{"email": {Essential: true}}}

	stores := memoryStoreCases[TokenRevocationStorage]()

	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			store := s.new()
			client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"foo", consts.ScopeOffline}}

			handler := &RefreshTokenGrantHandler{
				TokenRevocationStorage: store,
				RefreshTokenStrategy:   strategy,
				AccessTokenStrategy:    strategy,
				Config: &oauth2.Config{
					AccessTokenLifespan:         time.Hour,
					RefreshTokenLifespan:        time.Hour,
					ScopeStrategy:               oauth2.HierarchicScopeStrategy,
					AudienceStrategy:            oauth2.DefaultAudienceStrategy,
					RefreshTokenScopes:          []string{consts.ScopeOffline},
					DisableRefreshTokenRotation: true,
				},
			}

			original := &oauth2.Request{
				ID:             "req-id",
				Client:         client,
				RequestedAt:    time.Now().UTC(),
				GrantedScope:   oauth2.Arguments{"foo", consts.ScopeOffline},
				RequestedScope: oauth2.Arguments{"foo", consts.ScopeOffline},
				Session:        &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Minute * 30).Truncate(jwt.TimePrecision)}},
				Form:           url.Values{},
			}
			original.SetClaims(claims)

			refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
			require.NoError(t, err)

			_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
			require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

			for i := range 2 {
				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = client
				requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), requester)), "refresh %d", i)
				assert.Equal(t, claims, requester.GetClaims(), "refresh %d", i)

				response := oauth2.NewAccessResponse()
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.PopulateTokenEndpointResponse(t.Context(), requester, response)), "refresh %d", i)

				stored, err := store.GetAccessTokenSession(t.Context(), strategy.AccessTokenSignature(t.Context(), response.GetAccessToken()), &oauth2.DefaultSession{})
				require.NoError(t, err)

				carried, ok := stored.(oauth2.ClaimsRequester)
				require.True(t, ok)
				assert.Equal(t, claims, carried.GetClaims(), "refresh %d", i)
			}
		})
	}
}

func TestRefreshFlow_CredentialIssuerAudience(t *testing.T) {
	strategy := &hmacshaStrategy

	credentialIssuer := &oauth2.CredentialIssuerConfig{Configurations: []*oauth2.CredentialConfiguration{{ID: "pid", Scope: "pid_scope", VCT: "urn:pid"}}}

	testCases := []struct {
		name     string
		issuer   *oauth2.CredentialIssuerConfig
		audience oauth2.Arguments
		err      bool
	}{
		{name: "ShouldRefreshWithTheIssuerAudienceWhenTheCredentialIssuerIsConfigured", issuer: credentialIssuer, audience: oauth2.Arguments{"https://as.example.com", "https://rs.example.com"}},
		{name: "ShouldRefuseTheIssuerAudienceWithoutTheCredentialIssuer", audience: oauth2.Arguments{"https://as.example.com", "https://rs.example.com"}, err: true},
		{name: "ShouldRefuseAnotherAudienceTheClientIsNotPermitted", issuer: credentialIssuer, audience: oauth2.Arguments{"https://as.example.com", "https://other.example.com"}, err: true},
	}

	for _, tc := range testCases {
		for _, s := range memoryStoreCases[TokenRevocationStorage]() {
			t.Run(tc.name+"/"+s.name, func(t *testing.T) {
				store := s.new()
				client := &oauth2.DefaultClient{ID: "foo", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{"pid_scope", consts.ScopeOffline}, Audience: []string{"https://rs.example.com"}}

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						Issuer:               "https://as.example.com",
						CredentialIssuer:     tc.issuer,
						AccessTokenLifespan:  time.Hour,
						RefreshTokenLifespan: time.Hour,
						ScopeStrategy:        oauth2.HierarchicScopeStrategy,
						AudienceStrategy:     oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:   []string{consts.ScopeOffline},
					},
				}

				original := &oauth2.Request{
					ID:              "req-id",
					Client:          client,
					RequestedAt:     time.Now().UTC(),
					GrantedScope:    oauth2.Arguments{"pid_scope", consts.ScopeOffline},
					RequestedScope:  oauth2.Arguments{"pid_scope", consts.ScopeOffline},
					GrantedAudience: tc.audience,
					Session:         &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Minute * 30).Truncate(jwt.TimePrecision)}},
					Form:            url.Values{},
				}

				refreshToken, refreshSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)

				_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)

				require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), refreshSignature, accessSignature, original))

				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = client
				requester.Form = url.Values{consts.FormParameterRefreshToken: {refreshToken}}

				err = handler.HandleTokenEndpointRequest(t.Context(), requester)

				if tc.err {
					assert.ErrorIs(t, err, oauth2.ErrInvalidTarget)
				} else {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
					assert.Equal(t, oauth2.Arguments{"https://as.example.com", "https://rs.example.com"}, requester.GetGrantedAudience())
				}
			})
		}
	}
}

func TestRefreshFlow_ReusedRefreshTokenIsBoundToTheClient(t *testing.T) {
	strategy := &hmacshaStrategy

	stores := memoryStoreCases[TokenRevocationStorage]()

	testCases := []struct {
		name    string
		client  string
		revoked bool
	}{
		{"ShouldNotRevokeTheGrantWhenAnotherClientPresentsARotatedRefreshToken", "attacker", false},
		{"ShouldRevokeTheGrantWhenTheClientPresentsARotatedRefreshToken", "victim", true},
	}

	for _, tc := range testCases {
		for _, s := range stores {
			t.Run(tc.name+"/"+s.name, func(t *testing.T) {
				store := s.new()

				clients := map[string]*oauth2.DefaultClient{
					"victim":   {ID: "victim", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{consts.ScopeOffline}},
					"attacker": {ID: "attacker", GrantTypes: oauth2.Arguments{consts.GrantTypeRefreshToken}, Scopes: []string{consts.ScopeOffline}, Public: true},
				}

				handler := &RefreshTokenGrantHandler{
					TokenRevocationStorage: store,
					RefreshTokenStrategy:   strategy,
					AccessTokenStrategy:    strategy,
					Config: &oauth2.Config{
						AccessTokenLifespan:  time.Hour,
						RefreshTokenLifespan: time.Hour,
						ScopeStrategy:        oauth2.HierarchicScopeStrategy,
						AudienceStrategy:     oauth2.DefaultAudienceStrategy,
						RefreshTokenScopes:   []string{consts.ScopeOffline},
					},
				}

				original := &oauth2.Request{
					ID:           "grant",
					Client:       clients["victim"],
					RequestedAt:  time.Now().UTC(),
					GrantedScope: oauth2.Arguments{consts.ScopeOffline},
					Session:      &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.RefreshToken: time.Now().UTC().Add(time.Hour)}},
					Form:         url.Values{},
				}

				rotated, rotatedSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), rotatedSignature, "", original))
				require.NoError(t, store.RotateRefreshToken(t.Context(), original.ID, rotatedSignature))

				_, accessSignature, err := strategy.GenerateAccessToken(t.Context(), nil)
				require.NoError(t, err)
				require.NoError(t, store.CreateAccessTokenSession(t.Context(), accessSignature, original))

				_, currentSignature, err := strategy.GenerateRefreshToken(t.Context(), nil)
				require.NoError(t, err)
				require.NoError(t, store.CreateRefreshTokenSession(t.Context(), currentSignature, accessSignature, original))

				requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
				requester.GrantTypes = oauth2.Arguments{consts.GrantTypeRefreshToken}
				requester.Client = clients[tc.client]
				requester.Form = url.Values{consts.FormParameterRefreshToken: {rotated}}

				err = handler.HandleTokenEndpointRequest(t.Context(), requester)
				require.ErrorIs(t, err, oauth2.ErrInvalidGrant)

				_, err = store.GetRefreshTokenSession(t.Context(), currentSignature, &oauth2.DefaultSession{})
				_, aerr := store.GetAccessTokenSession(t.Context(), accessSignature, &oauth2.DefaultSession{})

				if tc.revoked {
					assert.ErrorIs(t, err, oauth2.ErrInactiveToken)
					assert.ErrorIs(t, aerr, oauth2.ErrNotFound)
				} else {
					assert.NoError(t, err)
					assert.NoError(t, aerr)
				}
			})
		}
	}
}

type sessionWithoutDeadline struct {
	oauth2.Session
}

func (s *sessionWithoutDeadline) Clone() oauth2.Session {
	return &sessionWithoutDeadline{Session: s.Session.Clone()}
}
