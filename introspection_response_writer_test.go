// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestWriteIntrospectionError(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected string
		code     int
		body     string
		headers  http.Header
	}{
		{
			name: "ShouldNotWriteForNilError",
		},
		{
			name:     "ShouldWriteUnauthorizedForErrRequestUnauthorized",
			err:      errorsx.WithStack(ErrRequestUnauthorized),
			expected: "The request could not be authorized. Check that you provided valid credentials in the right format.",
			code:     http.StatusUnauthorized,
			body:     `{"error":"request_unauthorized","error_description":"The request could not be authorized. Check that you provided valid credentials in the right format."}`,
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
		{
			name:     "ShouldWriteBadRequestForErrInvalidClientWithoutAChallenge",
			err:      errorsx.WithStack(ErrInvalidClient),
			expected: "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method).",
			code:     http.StatusBadRequest,
			body:     `{"error":"invalid_client","error_description":"Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method)."}`,
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
		{
			name:     "ShouldWriteBadRequestForErrInvalidRequest",
			err:      errorsx.WithStack(ErrInvalidRequest),
			expected: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Make sure that the various parameters are correct, be aware of case sensitivity and trim your parameters. Make sure that the client you are using has exactly whitelisted the redirect_uri you specified.",
			code:     http.StatusBadRequest,
			body:     `{"error":"invalid_request","error_description":"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Make sure that the various parameters are correct, be aware of case sensitivity and trim your parameters. Make sure that the client you are using has exactly whitelisted the redirect_uri you specified."}`,
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
		{
			name:     "ShouldChallengeForErrInsufficientUserAuthentication",
			err:      errorsx.WithStack(ErrInsufficientUserAuthentication.WithDescription("x").WithExtra("acr_values", "gold").WithExtra("max_age", 5)),
			expected: "x",
			code:     http.StatusUnauthorized,
			body:     `{"acr_values":"gold","error":"insufficient_user_authentication","error_description":"x","max_age":5}`,
			headers: http.Header{
				consts.HeaderContentType:                              []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl:                             []string{consts.CacheControlNoStore},
				consts.HeaderPragma:                                   []string{consts.PragmaNoCache},
				http.CanonicalHeaderKey(consts.HeaderWWWAuthenticate): []string{`Bearer error="insufficient_user_authentication", error_description="x", acr_values="gold", max_age="5"`},
			},
		},
		{
			name:     "ShouldChallengeForErrInvalidTokenWrappingErrInactiveToken",
			err:      errorsx.WithStack(ErrInvalidToken.WithHint("x").WithWrap(errorsx.WithStack(ErrRequestUnauthorized.WithWrap(ErrInactiveToken)))),
			expected: "The access token provided is expired, revoked, malformed, or invalid for other reasons. x",
			code:     http.StatusUnauthorized,
			body:     `{"error":"invalid_token","error_description":"The access token provided is expired, revoked, malformed, or invalid for other reasons. x"}`,
			headers: http.Header{
				consts.HeaderContentType:                              []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl:                             []string{consts.CacheControlNoStore},
				consts.HeaderPragma:                                   []string{consts.PragmaNoCache},
				http.CanonicalHeaderKey(consts.HeaderWWWAuthenticate): []string{`Bearer error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons."`},
			},
		},
		{
			name:     "ShouldChallengeForErrInvalidTokenWrappingErrRequestUnauthorized",
			err:      errorsx.WithStack(ErrInvalidToken.WithHint("x").WithWrap(errorsx.WithStack(ErrRequestUnauthorized))),
			expected: "The access token provided is expired, revoked, malformed, or invalid for other reasons. x",
			code:     http.StatusUnauthorized,
			body:     `{"error":"invalid_token","error_description":"The access token provided is expired, revoked, malformed, or invalid for other reasons. x"}`,
			headers: http.Header{
				consts.HeaderContentType:                              []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl:                             []string{consts.CacheControlNoStore},
				consts.HeaderPragma:                                   []string{consts.PragmaNoCache},
				http.CanonicalHeaderKey(consts.HeaderWWWAuthenticate): []string{`Bearer error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons."`},
			},
		},
		{
			name:     "ShouldChallengeForErrInvalidTokenWrappingErrInvalidRequest",
			err:      errorsx.WithStack(ErrInvalidToken.WithHint("x").WithWrap(errorsx.WithStack(ErrInvalidRequest))),
			expected: "The access token provided is expired, revoked, malformed, or invalid for other reasons. x",
			code:     http.StatusUnauthorized,
			body:     `{"error":"invalid_token","error_description":"The access token provided is expired, revoked, malformed, or invalid for other reasons. x"}`,
			headers: http.Header{
				consts.HeaderContentType:                              []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl:                             []string{consts.CacheControlNoStore},
				consts.HeaderPragma:                                   []string{consts.PragmaNoCache},
				http.CanonicalHeaderKey(consts.HeaderWWWAuthenticate): []string{`Bearer error="invalid_token", error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons."`},
			},
		},
		{
			name:     "ShouldWriteUnauthorizedForErrRequestUnauthorizedWrappingErrInactiveToken",
			err:      errorsx.WithStack(ErrRequestUnauthorized.WithWrap(ErrInactiveToken)),
			expected: "The request could not be authorized. Check that you provided valid credentials in the right format.",
			code:     http.StatusUnauthorized,
			body:     `{"error":"request_unauthorized","error_description":"The request could not be authorized. Check that you provided valid credentials in the right format."}`,
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
		{
			name:     "ShouldWriteServerErrorForGenericError",
			err:      errors.New("some other error"),
			expected: "some other error",
			code:     http.StatusInternalServerError,
			body:     `{"error":"server_error","error_description":"The authorization server encountered an unexpected condition that prevented it from fulfilling the request."}`,
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
		{
			name:     "ShouldWriteInactiveForErrInactiveToken",
			err:      errorsx.WithStack(ErrInactiveToken.WithWrap(ErrRequestUnauthorized)),
			expected: "Token is inactive because it is malformed, expired or otherwise invalid. Token validation failed.",
			code:     http.StatusOK,
			body:     "{\"active\":false}\n",
			headers: http.Header{
				consts.HeaderContentType:  []string{consts.ContentTypeApplicationJSON},
				consts.HeaderCacheControl: []string{consts.CacheControlNoStore},
				consts.HeaderPragma:       []string{consts.PragmaNoCache},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: new(Config)}
			rw := httptest.NewRecorder()

			provider.WriteIntrospectionError(context.Background(), rw, nil, tc.err)

			if tc.err == nil {
				assert.Equal(t, http.StatusOK, rw.Code)
				assert.Empty(t, rw.Body.String())
				assert.Empty(t, rw.Header())

				return
			}

			actual := ErrorToDebugRFC6749Error(tc.err)
			assert.EqualError(t, actual, tc.expected)

			assert.Equal(t, tc.code, rw.Code)
			assert.Equal(t, tc.body, rw.Body.String())
			assert.Equal(t, tc.headers, rw.Header())
		})
	}
}

func TestWriteIntrospectionResponse(t *testing.T) {
	testCases := []struct {
		name     string
		response *IntrospectionResponse
	}{
		{
			name: "ShouldWriteInactiveResponseWithMock",
			response: &IntrospectionResponse{
				AccessRequester: NewAccessRequest(nil),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: new(Config)}

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			rw := mock.NewMockResponseWriter(ctrl)
			rw.EXPECT().Write(gomock.Any()).AnyTimes()
			rw.EXPECT().Header().AnyTimes().Return(http.Header{})
			rw.EXPECT().WriteHeader(http.StatusOK)

			provider.WriteIntrospectionResponse(context.Background(), rw, tc.response)
		})
	}
}

func TestWriteIntrospectionResponseBody(t *testing.T) {
	testCases := []struct {
		name     string
		setup    func(ires *IntrospectionResponse)
		active   bool
		hasExp   bool
		hasExtra bool
	}{
		{
			name: "ShouldSucceedForNotExpiredAccessToken",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = true
				ires.TokenUse = AccessToken
				session := &DefaultSession{}
				session.SetExpiresAt(ires.TokenUse, time.Now().Add(time.Hour*2))
				ires.AccessRequester = NewAccessRequest(session)
			},
			active: true,
			hasExp: true,
		},
		{
			name: "ShouldSucceedForExpiredAccessToken",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = false
				ires.TokenUse = AccessToken
				session := &DefaultSession{}
				session.SetExpiresAt(ires.TokenUse, time.Now().Add(-time.Hour*2))
				ires.AccessRequester = NewAccessRequest(session)
			},
		},
		{
			name: "ShouldSucceedForExpirationTimeNotSetAccessToken",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = true
				ires.TokenUse = AccessToken
				session := &DefaultSession{}
				session.SetExpiresAt(ires.TokenUse, time.Time{})
				ires.AccessRequester = NewAccessRequest(session)
			},
			active: true,
		},
		{
			name: "ShouldOutputExtraClaims",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = true
				ires.TokenUse = AccessToken
				session := &DefaultSession{}

				session.GetExtraClaims()["extra"] = "foobar"
				for _, field := range []string{consts.ClaimExpirationTime, consts.ClaimClientIdentifier, consts.ClaimScope, consts.ClaimIssuedAt, consts.ClaimSubject, consts.ClaimAudience, consts.ClaimUsername} {
					session.GetExtraClaims()[field] = "invalid"
				}

				session.SetExpiresAt(ires.TokenUse, time.Time{})
				ires.AccessRequester = NewAccessRequest(session)
			},
			active:   true,
			hasExtra: true,
		},
		{
			name: "ShouldSucceedForNotExpiredRefreshToken",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = true
				ires.TokenUse = RefreshToken
				session := &DefaultSession{}
				session.SetExpiresAt(ires.TokenUse, time.Now().Add(time.Hour*2))
				ires.AccessRequester = NewAccessRequest(session)
			},
			active: true,
			hasExp: true,
		},
		{
			name: "ShouldNotLeakAccessTokenExpWhenIntrospectingRefreshToken",
			setup: func(ires *IntrospectionResponse) {
				ires.Active = true
				ires.TokenUse = RefreshToken
				session := &DefaultSession{}
				session.SetExpiresAt(AccessToken, time.Now().Add(time.Hour*2))
				ires.AccessRequester = NewAccessRequest(session)
			},
			active: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: new(Config)}
			ires := &IntrospectionResponse{}
			rw := httptest.NewRecorder()

			tc.setup(ires)
			provider.WriteIntrospectionResponse(context.Background(), rw, ires)

			var params struct {
				Active   bool   `json:"active"`
				Exp      *int64 `json:"exp"`
				Iat      *int64 `json:"iat"`
				Extra    string `json:"extra"`
				ClientId string `json:"client_id"`
				Scope    string `json:"scope"`
				Subject  string `json:"sub"`
				Audience string `json:"aud"`
				Username string `json:"username"`
			}

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, consts.PragmaNoCache, rw.Header().Get(consts.HeaderPragma))

			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))
			assert.Equal(t, tc.active, params.Active)

			if !tc.active {
				return
			}

			assert.NotNil(t, params.Iat)

			if tc.hasExp {
				assert.NotNil(t, params.Exp)
			} else {
				assert.Nil(t, params.Exp)
			}

			if tc.hasExtra {
				assert.Equal(t, "foobar", params.Extra)
			} else {
				assert.Empty(t, params.Extra)
			}

			assert.NotEqual(t, "invalid", params.Exp)
			assert.NotEqual(t, "invalid", params.ClientId)
			assert.NotEqual(t, "invalid", params.Scope)
			assert.NotEqual(t, "invalid", params.Iat)
			assert.NotEqual(t, "invalid", params.Subject)
			assert.NotEqual(t, "invalid", params.Audience)
			assert.NotEqual(t, "invalid", params.Username)
		})
	}
}

func TestWriteIntrospectionResponseOmitsTheRegistrationPolicy(t *testing.T) {
	const claim = "https://auth.example.com:authelia:oauth2:dynamic-client-registration:policy"

	provider := &Fosite{Config: &Config{RFC7591ClientRegistrationPolicyClaim: claim}}

	rw := httptest.NewRecorder()

	provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
		Active:   true,
		TokenUse: AccessToken,
		AccessRequester: NewAccessRequest(&DefaultSession{
			Extra: map[string]any{claim: map[string]any{"max_registrations": 1}, "other": "kept"},
		}),
	})

	params := map[string]any{}

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &params))
	assert.NotContains(t, params, claim)
	assert.Equal(t, "kept", params["other"])
}

func TestWriteIntrospectionResponseActiveIsNotSetByExtraClaims(t *testing.T) {
	testCases := []struct {
		name  string
		value any
	}{
		{name: "ShouldKeepActiveAgainstFalse", value: false},
		{name: "ShouldKeepActiveAgainstAString", value: "no"},
		{name: "ShouldKeepActiveAgainstNull", value: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: &Config{}}

			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(t.Context(), rw, &IntrospectionResponse{
				Active:   true,
				TokenUse: AccessToken,
				AccessRequester: NewAccessRequest(&DefaultSession{
					Extra: map[string]any{jwt.ClaimActive: tc.value, "other": "kept"},
				}),
			})

			params := map[string]any{}

			require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &params))
			assert.Equal(t, true, params[jwt.ClaimActive])
			assert.Equal(t, "kept", params["other"])
		})
	}
}

func TestWriteIntrospectionResponseBodyExpiryMatchesTokenUse(t *testing.T) {
	accessExpiry := time.Now().Add(time.Hour).Truncate(time.Second)
	refreshExpiry := time.Now().Add(time.Hour * 24).Truncate(time.Second)

	testCases := []struct {
		name     string
		tokenUse TokenUse
		expected int64
	}{
		{
			name:     "ShouldReturnAccessTokenExpiryForAccessTokenIntrospection",
			tokenUse: AccessToken,
			expected: accessExpiry.Unix(),
		},
		{
			name:     "ShouldReturnRefreshTokenExpiryForRefreshTokenIntrospection",
			tokenUse: RefreshToken,
			expected: refreshExpiry.Unix(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Fosite{Config: new(Config)}

			session := &DefaultSession{}
			session.SetExpiresAt(AccessToken, accessExpiry)
			session.SetExpiresAt(RefreshToken, refreshExpiry)

			ires := &IntrospectionResponse{
				Active:          true,
				TokenUse:        tc.tokenUse,
				AccessRequester: NewAccessRequest(session),
			}

			rw := httptest.NewRecorder()
			provider.WriteIntrospectionResponse(context.Background(), rw, ires)

			var params struct {
				Exp *int64 `json:"exp"`
			}

			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))
			require.NotNil(t, params.Exp)
			assert.Equal(t, tc.expected, *params.Exp)
		})
	}
}

func TestWriteIntrospectionResponseBodyRefreshTokenExpiryDeadline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	provider := &Fosite{Config: new(Config)}

	session := &DefaultSession{ExpiryDeadline: now.Add(10 * time.Minute)}
	session.SetExpiresAt(RefreshToken, now.Add(time.Hour))

	ires := &IntrospectionResponse{
		Active:          true,
		TokenUse:        RefreshToken,
		AccessRequester: NewAccessRequest(session),
	}

	rw := httptest.NewRecorder()
	provider.WriteIntrospectionResponse(context.Background(), rw, ires)

	var params struct {
		Exp *int64 `json:"exp"`
	}

	require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))
	require.NotNil(t, params.Exp)
	assert.Equal(t, now.Add(10*time.Minute).Unix(), *params.Exp)
}

func TestWriteIntrospectionResponseBodyRefreshTokenExpirationMembers(t *testing.T) {
	testCases := []struct {
		name     string
		tokenUse TokenUse
		disable  bool
		extra    map[string]any
		timeout  bool
		expires  bool
	}{
		{
			name:     "ShouldReturnTheMembersForARefreshToken",
			tokenUse: RefreshToken,
			timeout:  true,
			expires:  true,
		},
		{
			name:     "ShouldNotReturnTheMembersForAnAccessToken",
			tokenUse: AccessToken,
		},
		{
			name:     "ShouldPreferTheComputedValueOverExtraClaims",
			tokenUse: RefreshToken,
			extra:    map[string]any{consts.AccessResponseRefreshTokenTimeout: 1, consts.AccessResponseAuthorizationExpiresIn: 1},
			timeout:  true,
			expires:  true,
		},
		{
			name:     "ShouldNotReturnExtraClaimsForAnAccessToken",
			tokenUse: AccessToken,
			extra:    map[string]any{consts.AccessResponseRefreshTokenTimeout: 1, consts.AccessResponseAuthorizationExpiresIn: 1},
		},
		{
			name:     "ShouldNotReturnTheMembersWhenDisabled",
			tokenUse: RefreshToken,
			disable:  true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()

			provider := &Fosite{Config: &Config{DisableRefreshTokenExpirationParameters: tc.disable}}

			session := &DefaultSession{ExpiryDeadline: now.Add(2 * time.Hour), Extra: tc.extra}
			session.SetExpiresAt(AccessToken, now.Add(time.Minute))
			session.SetExpiresAt(RefreshToken, now.Add(time.Hour))

			ires := &IntrospectionResponse{
				Active:          true,
				TokenUse:        tc.tokenUse,
				AccessRequester: NewAccessRequest(session),
			}

			rw := httptest.NewRecorder()
			provider.WriteIntrospectionResponse(context.Background(), rw, ires)

			var params map[string]any

			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))

			if tc.timeout {
				assert.InDelta(t, 3600, params[consts.AccessResponseRefreshTokenTimeout], 1)
			} else {
				assert.NotContains(t, params, consts.AccessResponseRefreshTokenTimeout)
			}

			if tc.expires {
				assert.InDelta(t, 7200, params[consts.AccessResponseAuthorizationExpiresIn], 1)
			} else {
				assert.NotContains(t, params, consts.AccessResponseAuthorizationExpiresIn)
			}
		})
	}
}

func TestWriteIntrospectionResponseDoesNotResetTheRefreshTokenExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Hour)

	provider := &Fosite{Config: new(Config)}

	session := &DefaultSession{ExpiryDeadline: now.Add(2 * time.Hour)}
	session.SetExpiresAt(RefreshToken, expiry)

	ires := &IntrospectionResponse{
		Active:          true,
		TokenUse:        RefreshToken,
		AccessRequester: NewAccessRequest(session),
	}

	for range 2 {
		provider.WriteIntrospectionResponse(context.Background(), httptest.NewRecorder(), ires)

		assert.Equal(t, expiry, session.GetExpiresAt(RefreshToken))
	}
}

func TestWriteIntrospectionResponseBodyPopulatesClaims(t *testing.T) {
	testCases := []struct {
		name   string
		setup  func() *IntrospectionResponse
		config *Config
		check  func(t *testing.T, params map[string]any)
	}{
		{
			name: "ShouldReturnInactiveOnlyWhenNotActive",
			setup: func() *IntrospectionResponse {
				return &IntrospectionResponse{
					Active:          false,
					AccessRequester: NewAccessRequest(&DefaultSession{Subject: "alice", Username: "alice@example"}),
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, false, params[consts.ClaimActive])
				assert.NotContains(t, params, consts.ClaimSubject)
				assert.NotContains(t, params, consts.ClaimUsername)
				assert.NotContains(t, params, consts.ClaimClientIdentifier)
				assert.NotContains(t, params, consts.ClaimScope)
				assert.NotContains(t, params, consts.ClaimAudience)
			},
		},
		{
			name: "ShouldPopulateAllStandardClaims",
			setup: func() *IntrospectionResponse {
				session := &DefaultSession{
					Subject:  "user-123",
					Username: "alice@example.com",
				}

				ar := NewAccessRequest(session)
				ar.Client = &DefaultClient{ID: "client-id"}
				ar.GrantedScope = Arguments{"openid", "profile"}
				ar.GrantedAudience = Arguments{"aud-1", "aud-2"}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.Equal(t, "client-id", params[consts.ClaimClientIdentifier])
				assert.Equal(t, "openid profile", params[consts.ClaimScope])
				assert.Equal(t, "user-123", params[consts.ClaimSubject])
				assert.Equal(t, "alice@example.com", params[consts.ClaimUsername])
				assert.ElementsMatch(t, []any{"aud-1", "aud-2"}, params[consts.ClaimAudience])
				assert.Contains(t, params, consts.ClaimIssuedAt)
			},
		},
		{
			name: "ShouldNotPopulateOptionalClaimsWhenUnset",
			setup: func() *IntrospectionResponse {
				ar := NewAccessRequest(&DefaultSession{})
				ar.Client = &DefaultClient{}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.NotContains(t, params, consts.ClaimClientIdentifier)
				assert.NotContains(t, params, consts.ClaimScope)
				assert.NotContains(t, params, consts.ClaimSubject)
				assert.NotContains(t, params, consts.ClaimUsername)
				assert.NotContains(t, params, consts.ClaimAudience)
				assert.NotContains(t, params, consts.ClaimExpirationTime)
			},
		},
		{
			name: "ShouldOmitIssuedAtWhenRequestedAtIsZero",
			setup: func() *IntrospectionResponse {
				ar := NewAccessRequest(&DefaultSession{})
				ar.SetRequestedAt(time.Time{})

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.NotContains(t, params, consts.ClaimIssuedAt)
			},
		},
		{
			name: "ShouldPopulateCnfWhenDPoPBound",
			setup: func() *IntrospectionResponse {
				session := &DefaultSession{Subject: "user-123"}
				session.SetDPoPJWKThumbprint("test-jkt")

				ar := NewAccessRequest(session)
				ar.Client = &DefaultClient{ID: "client-id"}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				cnf, ok := params[jwt.ClaimConfirmation].(map[string]any)
				require.True(t, ok, "expected cnf claim to be present and a map, got %#v", params[jwt.ClaimConfirmation])
				assert.Equal(t, "test-jkt", cnf[jwt.ClaimConfirmationJWKThumbprint])
			},
		},
		{
			name: "ShouldNotPopulateCnfWhenNotDPoPBound",
			setup: func() *IntrospectionResponse {
				ar := NewAccessRequest(&DefaultSession{Subject: "user-123"})
				ar.Client = &DefaultClient{ID: "client-id"}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.NotContains(t, params, jwt.ClaimConfirmation)
			},
		},
		{
			name: "ShouldNotPopulateCnfWhenTheBindingMethodIsDisabled",
			setup: func() *IntrospectionResponse {
				session := &DefaultSession{Subject: "user-123"}
				session.SetDPoPJWKThumbprint("test-jkt")

				ar := NewAccessRequest(session)
				ar.Client = &DefaultClient{ID: "client-id"}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			config: &Config{DPoPEnabled: false, MTLSEnabled: true},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.NotContains(t, params, jwt.ClaimConfirmation)
			},
		},
		{
			name: "ShouldNotAllowExtraClaimsToForgeCnf",
			setup: func() *IntrospectionResponse {
				session := &DefaultSession{Subject: "user-123"}
				session.GetExtraClaims()[jwt.ClaimConfirmation] = map[string]any{jwt.ClaimConfirmationJWKThumbprint: "forged-jkt"}

				ar := NewAccessRequest(session)
				ar.Client = &DefaultClient{ID: "client-id"}

				return &IntrospectionResponse{
					Active:          true,
					TokenUse:        AccessToken,
					AccessRequester: ar,
				}
			},
			check: func(t *testing.T, params map[string]any) {
				assert.Equal(t, true, params[consts.ClaimActive])
				assert.NotContains(t, params, jwt.ClaimConfirmation)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := tc.config
			if config == nil {
				config = &Config{DPoPEnabled: true, MTLSEnabled: true}
			}

			provider := &Fosite{Config: config}
			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(context.Background(), rw, tc.setup())

			assert.Equal(t, http.StatusOK, rw.Code)

			params := map[string]any{}
			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))

			tc.check(t, params)
		})
	}
}

func TestWriteIntrospectionResponseAuthorizationDetails(t *testing.T) {
	testCases := []struct {
		name    string
		granted AuthorizationDetails
		extra   any
	}{
		{
			name:    "ShouldIncludeGranted",
			granted: AuthorizationDetails{{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}}},
		},
		{
			name:  "ShouldIgnoreSessionExtraWhenNothingGranted",
			extra: "spoofed",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &DefaultSession{Subject: "user-123"}
			if tc.extra != nil {
				session.GetExtraClaims()[consts.ClaimAuthorizationDetails] = tc.extra
			}

			ar := NewAccessRequest(session)
			ar.Client = &DefaultClient{ID: "client-id"}
			ar.GrantedAuthorizationDetails = tc.granted

			provider := &Fosite{Config: &Config{}}
			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
				Active:          true,
				TokenUse:        AccessToken,
				AccessRequester: ar,
			})

			assert.Equal(t, http.StatusOK, rw.Code)

			params := map[string]any{}
			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))

			if tc.granted == nil {
				assert.NotContains(t, params, consts.ClaimAuthorizationDetails)

				return
			}

			raw, err := json.Marshal(params[consts.ClaimAuthorizationDetails])
			require.NoError(t, err)
			assert.JSONEq(t, testRARDetailsJSON, string(raw))
		})
	}
}

func TestWriteIntrospectionResponseDisclosesAuthorizationDetails(t *testing.T) {
	a := AuthorizationDetail{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}, Locations: []string{testRARLocationA}}
	b := AuthorizationDetail{Type: internal.AuthorizationDetailsTypePaymentInitiation, Actions: []string{testRARActionInitiate}, Locations: []string{testRARLocationB}}

	testCases := []struct {
		name     string
		caller   Client
		handler  AuthorizationDetailsTypeHandler
		expected AuthorizationDetails
		status   int
	}{
		{name: "ShouldDiscloseToTheCaller", caller: &DefaultClient{ID: testRARLocationB}, handler: internal.DisclosingPaymentInitiationTypeHandler{}, expected: AuthorizationDetails{b}, status: http.StatusOK},
		{name: "ShouldDiscloseNoneToAnotherCaller", caller: &DefaultClient{ID: "https://c.example.com"}, handler: internal.DisclosingPaymentInitiationTypeHandler{}, status: http.StatusOK},
		{name: "ShouldReturnEveryDetailWithoutADisclosingHandler", caller: &DefaultClient{ID: testRARLocationB}, handler: internal.PaymentInitiationTypeHandler{}, expected: AuthorizationDetails{a, b}, status: http.StatusOK},
		{name: "ShouldAnswerServerErrorWhenTheHandlerFails", caller: &DefaultClient{ID: testRARLocationB}, handler: internal.DisclosingPaymentInitiationTypeHandler{Err: errors.New("failed")}, status: http.StatusInternalServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ar := NewAccessRequest(&DefaultSession{Subject: "user-123"})
			ar.Client = &DefaultClient{ID: "client-id"}
			ar.GrantedAuthorizationDetails = AuthorizationDetails{a, b}

			provider := &Fosite{Config: &Config{AuthorizationDetailsTypeHandlers: []AuthorizationDetailsTypeHandler{tc.handler}}}
			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
				Client:          tc.caller,
				Active:          true,
				TokenUse:        AccessToken,
				AccessRequester: ar,
			})

			assert.Equal(t, tc.status, rw.Code)

			params := map[string]any{}
			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))

			if tc.status != http.StatusOK {
				assert.Equal(t, "server_error", params["error"])
				assert.NotContains(t, params, consts.ClaimActive)

				return
			}

			if tc.expected == nil {
				assert.NotContains(t, params, consts.ClaimAuthorizationDetails)

				return
			}

			raw, err := json.Marshal(params[consts.ClaimAuthorizationDetails])
			require.NoError(t, err)

			actual, err := ParseAuthorizationDetails(string(raw))
			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestWriteIntrospectionResponseJWT(t *testing.T) {
	testCases := []struct {
		name        string
		alg         string
		kid         string
		strategy    *stubIntrospectionStrategy
		active      bool
		expectCode  int
		contentType string
		body        string
		checkClaims func(t *testing.T, claims jwt.MapClaims)
	}{
		{
			name:        "ShouldWriteSignedIntrospectionJWTWithAlg",
			alg:         "RS256",
			strategy:    &stubIntrospectionStrategy{token: "signed.jwt.token"},
			active:      true,
			expectCode:  http.StatusOK,
			contentType: consts.ContentTypeApplicationTokenIntrospectionJWT,
			body:        "signed.jwt.token",
			checkClaims: func(t *testing.T, claims jwt.MapClaims) {
				assert.Equal(t, "https://issuer.example.com", claims[consts.ClaimIssuer])
				assert.Contains(t, claims, consts.ClaimJWTID)
				assert.Contains(t, claims, consts.ClaimIssuedAt)

				intro, ok := claims[consts.ClaimTokenIntrospection].(map[string]any)
				require.True(t, ok)
				assert.Equal(t, true, intro[consts.ClaimActive])
				assert.Equal(t, "jwt-client", intro[consts.ClaimClientIdentifier])
				assert.Equal(t, []string{"jwt-client"}, claims[consts.ClaimAudience])
			},
		},
		{
			name:        "ShouldWriteSignedIntrospectionJWTWithKidOnly",
			kid:         "key-id-1",
			strategy:    &stubIntrospectionStrategy{token: "signed-with-kid"},
			active:      true,
			expectCode:  http.StatusOK,
			contentType: consts.ContentTypeApplicationTokenIntrospectionJWT,
			body:        "signed-with-kid",
		},
		{
			name:        "ShouldWriteInactiveSignedJWT",
			alg:         "RS256",
			strategy:    &stubIntrospectionStrategy{token: "inactive.jwt"},
			active:      false,
			expectCode:  http.StatusOK,
			contentType: consts.ContentTypeApplicationTokenIntrospectionJWT,
			body:        "inactive.jwt",
			checkClaims: func(t *testing.T, claims jwt.MapClaims) {
				intro, ok := claims[consts.ClaimTokenIntrospection].(map[string]any)
				require.True(t, ok)
				assert.Equal(t, false, intro[consts.ClaimActive])
			},
		},
		{
			name:        "ShouldFallbackToJSONWhenAlgIsNone",
			alg:         jwt.JSONWebTokenAlgNone,
			strategy:    &stubIntrospectionStrategy{token: "should-not-be-used"},
			active:      true,
			expectCode:  http.StatusOK,
			contentType: consts.ContentTypeApplicationJSON,
		},
		{
			name:        "ShouldFallbackToJSONWhenAlgIsNoneWithKid",
			alg:         jwt.JSONWebTokenAlgNone,
			kid:         "key-id-2",
			strategy:    &stubIntrospectionStrategy{token: "should-not-be-used"},
			active:      true,
			expectCode:  http.StatusOK,
			contentType: consts.ContentTypeApplicationJSON,
		},
		{
			name:        "ShouldWriteServerErrorWhenStrategyIsNil",
			alg:         "RS256",
			strategy:    nil,
			active:      true,
			expectCode:  http.StatusInternalServerError,
			contentType: consts.ContentTypeApplicationJSON,
			body:        "{\"error\":\"server_error\",\"error_description\":\"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate the response.\"}",
		},
		{
			name:        "ShouldWriteServerErrorWhenStrategyEncodeErrors",
			alg:         "RS256",
			strategy:    &stubIntrospectionStrategy{err: errors.New("signing failed")},
			active:      true,
			expectCode:  http.StatusInternalServerError,
			contentType: consts.ContentTypeApplicationJSON,
			body:        "{\"error\":\"server_error\",\"error_description\":\"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Failed to generate the response.\"}",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{Issuer: "https://issuer.example.com"}
			if tc.strategy != nil {
				config.IntrospectionJWTResponseStrategy = tc.strategy
			}

			provider := &Fosite{Config: config}

			client := &introspectionJWTTestClient{
				DefaultClient: &DefaultClient{ID: "jwt-client"},
				alg:           tc.alg,
				kid:           tc.kid,
			}

			session := &DefaultSession{Subject: "subject"}
			session.SetExpiresAt(AccessToken, time.Now().Add(time.Hour))

			ar := NewAccessRequest(session)
			ar.Client = client
			ar.GrantedScope = Arguments{"read"}

			ires := &IntrospectionResponse{
				Client:          client,
				Active:          tc.active,
				TokenUse:        AccessToken,
				AccessRequester: ar,
			}

			rw := httptest.NewRecorder()
			provider.WriteIntrospectionResponse(context.Background(), rw, ires)

			assert.Equal(t, tc.expectCode, rw.Code)
			assert.Equal(t, tc.contentType, rw.Header().Get(consts.HeaderContentType))
			assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
			assert.Equal(t, consts.PragmaNoCache, rw.Header().Get(consts.HeaderPragma))

			if tc.body != "" {
				assert.Equal(t, tc.body, rw.Body.String())
			}

			if tc.checkClaims != nil {
				require.NotNil(t, tc.strategy)
				tc.checkClaims(t, tc.strategy.claims)
			}
		})
	}
}

func TestWriteIntrospectionResponseJWTKeysOffTheCaller(t *testing.T) {
	newResponse := func(callerAlg, tokenClientAlg string, strategy *stubIntrospectionStrategy) (*Fosite, *IntrospectionResponse) {
		provider := &Fosite{Config: &Config{
			Issuer:                           "https://issuer.example.com",
			IntrospectionJWTResponseStrategy: strategy,
		}}

		caller := &introspectionJWTTestClient{
			DefaultClient: &DefaultClient{ID: "resource-server"},
			alg:           callerAlg,
		}

		tokenClient := &introspectionJWTTestClient{
			DefaultClient: &DefaultClient{ID: "token-client"},
			alg:           tokenClientAlg,
		}

		session := &DefaultSession{Subject: "subject"}
		session.SetExpiresAt(AccessToken, time.Now().Add(time.Hour))

		ar := NewAccessRequest(session)
		ar.Client = tokenClient
		ar.GrantedScope = Arguments{"read"}

		return provider, &IntrospectionResponse{
			Client:          caller,
			Active:          true,
			TokenUse:        AccessToken,
			AccessRequester: ar,
		}
	}

	t.Run("ShouldSignWhenTheCallerRegisteredAnAlg", func(t *testing.T) {
		strategy := &stubIntrospectionStrategy{token: "signed.jwt.token"}
		provider, ires := newResponse("RS256", "", strategy)

		rw := httptest.NewRecorder()
		provider.WriteIntrospectionResponse(context.Background(), rw, ires)

		assert.Equal(t, "application/token-introspection+jwt", rw.Header().Get(consts.HeaderContentType),
			"the resource server registered 'introspection_signed_response_alg' so it must receive a JWT")
		assert.Equal(t, []string{"resource-server"}, strategy.claims[consts.ClaimAudience])
	})

	t.Run("ShouldNotSignWhenOnlyTheIntrospectedTokensClientRegisteredAnAlg", func(t *testing.T) {
		strategy := &stubIntrospectionStrategy{token: "should-not-be-used"}
		provider, ires := newResponse("", "RS256", strategy)

		rw := httptest.NewRecorder()
		provider.WriteIntrospectionResponse(context.Background(), rw, ires)

		assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType),
			"the introspected token's client does not decide the format of a response sent to a different party")
	})
}

func TestWriteIntrospectionResponseHandlesTheErrorResponder(t *testing.T) {
	provider := &Fosite{Config: &Config{}}

	rw := httptest.NewRecorder()

	require.NotPanics(t, func() {
		provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{Active: false})
	}, "the responder NewIntrospectionRequest returns on error carries no AccessRequester")

	assert.Equal(t, http.StatusOK, rw.Code)
	assert.JSONEq(t, `{"active":false}`, rw.Body.String())
}

func TestWriteIntrospectionResponseTokenType(t *testing.T) {
	testCases := []struct {
		name      string
		config    *Config
		caller    Client
		use       TokenUse
		tokenType string
		extra     map[string]any
		expected  any
	}{
		{
			name:      "ShouldOmitTokenTypeByDefault",
			config:    &Config{},
			use:       AccessToken,
			tokenType: BearerAccessToken,
		},
		{
			name:      "ShouldEmitBearerWhenEnabled",
			config:    &Config{IntrospectionTokenTypeEnabled: true},
			use:       AccessToken,
			tokenType: BearerAccessToken,
			expected:  BearerAccessToken,
		},
		{
			// RFC 9449 Section 6.2: the token_type of a DPoP-bound access token MUST be DPoP.
			name:      "ShouldEmitDPoPWhenEnabled",
			config:    &Config{IntrospectionTokenTypeEnabled: true},
			use:       AccessToken,
			tokenType: DPoPAccessToken,
			expected:  DPoPAccessToken,
		},
		{
			name:     "ShouldOmitTokenTypeForRefreshTokenWhenEnabled",
			config:   &Config{IntrospectionTokenTypeEnabled: true},
			use:      RefreshToken,
			extra:    map[string]any{consts.AccessResponseTokenType: "forged-type"},
			expected: nil,
		},
		{
			name:     "ShouldOmitTokenTypeForRefreshTokenWhenDisabled",
			config:   &Config{},
			use:      RefreshToken,
			extra:    map[string]any{consts.AccessResponseTokenType: BearerAccessToken},
			expected: nil,
		},
		{
			name:      "ShouldNotAllowExtraClaimsToForgeTokenTypeWhenEnabled",
			config:    &Config{IntrospectionTokenTypeEnabled: true},
			use:       AccessToken,
			tokenType: BearerAccessToken,
			extra:     map[string]any{consts.AccessResponseTokenType: DPoPAccessToken},
			expected:  BearerAccessToken,
		},
		{
			name:      "ShouldPassExtraClaimsTokenTypeThroughWhenDisabled",
			config:    &Config{},
			use:       AccessToken,
			tokenType: BearerAccessToken,
			extra:     map[string]any{consts.AccessResponseTokenType: RFC8693NAToken},
			expected:  RFC8693NAToken,
		},
		{
			name:      "ShouldEmitWhenTheCallerEnablesIt",
			config:    &Config{},
			caller:    &introspectionTokenTypeTestClient{DefaultClient: &DefaultClient{ID: "resource-server"}, enabled: true},
			use:       AccessToken,
			tokenType: BearerAccessToken,
			expected:  BearerAccessToken,
		},
		{
			name:      "ShouldOmitWhenTheCallerDisablesIt",
			config:    &Config{IntrospectionTokenTypeEnabled: true},
			caller:    &introspectionTokenTypeTestClient{DefaultClient: &DefaultClient{ID: "resource-server"}, enabled: false},
			use:       AccessToken,
			tokenType: BearerAccessToken,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &DefaultSession{Subject: "user-123", Extra: tc.extra}

			ar := NewAccessRequest(session)
			ar.Client = &DefaultClient{ID: "client-id"}

			provider := &Fosite{Config: tc.config}
			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
				Client:          tc.caller,
				Active:          true,
				TokenUse:        tc.use,
				AccessTokenType: tc.tokenType,
				AccessRequester: ar,
			})

			assert.Equal(t, http.StatusOK, rw.Code)

			params := map[string]any{}
			require.NoError(t, json.NewDecoder(rw.Body).Decode(&params))

			if tc.expected == nil {
				assert.NotContains(t, params, consts.AccessResponseTokenType)
			} else {
				assert.Equal(t, tc.expected, params[consts.AccessResponseTokenType])
			}
		})
	}
}

func TestWriteIntrospectionResponseSignedResponseAlgValues(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keys := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: rsaKey, KeyID: audienceTestRSA, Algorithm: string(jose.RS256), Use: consts.JSONWebTokenUseSignature},
		{Key: ecKey, KeyID: testSignedResponseKeyIDEC, Algorithm: string(jose.ES256), Use: consts.JSONWebTokenUseSignature},
	}}

	testCases := []struct {
		name      string
		permitted []string
		alg       string
		kid       string
		expected  string
		refused   bool
		fapi1     FAPI1SecurityProfile
	}{
		{name: "ShouldDefaultToRS256", expected: string(jose.RS256)},
		{name: "ShouldDefaultToAnAlgorithmFAPI1AdvancedPermits", fapi1: FAPI1SecurityProfileAdvanced, expected: string(jose.ES256)},
		{name: "ShouldDefaultToRS256WhenPermitted", permitted: []string{string(jose.ES256), string(jose.RS256)}, expected: string(jose.RS256)},
		{name: "ShouldDefaultToTheFirstPermittedAlgorithm", permitted: []string{string(jose.ES256)}, expected: string(jose.ES256)},
		{name: "ShouldUseAPermittedRegisteredAlgorithm", permitted: []string{string(jose.ES256)}, alg: string(jose.ES256), expected: string(jose.ES256)},
		{name: "ShouldRefuseARegisteredAlgorithmNotPermitted", permitted: []string{string(jose.ES256)}, alg: string(jose.RS256), refused: true},
		{name: "ShouldUseThePermittedAlgorithmForARegisteredKey", permitted: []string{string(jose.ES256)}, kid: testSignedResponseKeyIDEC, expected: string(jose.ES256)},
		{name: "ShouldRefuseARegisteredKeyOfAnotherAlgorithm", permitted: []string{string(jose.ES256)}, kid: audienceTestRSA, refused: true},
		{name: "ShouldDefaultToTheFirstPermittedAlgorithmTheStrategySupports", permitted: []string{string(jose.PS256), "", string(jose.ES256)}, expected: string(jose.ES256)},
		{name: "ShouldRefuseAnEmptyPermittedAlgorithm", permitted: []string{""}, refused: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{
				Issuer:                               "https://issuer.example.com",
				IntrospectionSignedResponseAlgValues: tc.permitted,
				FAPI1SecurityProfile:                 tc.fapi1,
			}

			config.IntrospectionJWTResponseStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(keys)}

			provider := &Fosite{Config: config}

			ar := NewAccessRequest(&DefaultSession{Subject: "user-123"})
			ar.Client = &DefaultClient{ID: "client-id"}

			rw := httptest.NewRecorder()

			provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
				Client:          &introspectionJWTTestClient{DefaultClient: &DefaultClient{ID: "resource-server"}, alg: tc.alg, kid: tc.kid},
				Active:          true,
				TokenUse:        AccessToken,
				AccessRequester: ar,
				JWTRequested:    true,
			})

			if tc.refused {
				assert.Equal(t, http.StatusInternalServerError, rw.Code)
				assert.Contains(t, rw.Body.String(), "server_error")

				return
			}

			require.Equal(t, http.StatusOK, rw.Code)

			signed, err := jose.ParseSignedCompact(rw.Body.String(), []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
			require.NoError(t, err)
			require.Len(t, signed.Signatures, 1)

			assert.Equal(t, tc.expected, signed.Signatures[0].Header.Algorithm)
		})
	}
}

const testSignedResponseKeyIDEC = "signed-response-ec"

func TestWriteIntrospectionResponseTokenTypeInJWT(t *testing.T) {
	strategy := &stubIntrospectionStrategy{token: "a.b.c"}
	provider := &Fosite{Config: &Config{
		Issuer:                           "https://issuer.example.com",
		IntrospectionJWTResponseStrategy: strategy,
		IntrospectionTokenTypeEnabled:    true,
	}}

	ar := NewAccessRequest(&DefaultSession{Subject: "user-123"})
	ar.Client = &DefaultClient{ID: "client-id"}

	rw := httptest.NewRecorder()

	provider.WriteIntrospectionResponse(context.Background(), rw, &IntrospectionResponse{
		Client:          &introspectionJWTTestClient{DefaultClient: &DefaultClient{ID: "resource-server"}, alg: "RS256"},
		Active:          true,
		TokenUse:        AccessToken,
		AccessTokenType: DPoPAccessToken,
		AccessRequester: ar,
	})

	assert.Equal(t, consts.ContentTypeApplicationTokenIntrospectionJWT, rw.Header().Get(consts.HeaderContentType))

	intro, ok := strategy.claims[consts.ClaimTokenIntrospection].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, DPoPAccessToken, intro[consts.AccessResponseTokenType])
}

type introspectionTokenTypeTestClient struct {
	*DefaultClient

	enabled bool
}

func (c *introspectionTokenTypeTestClient) GetIntrospectionTokenTypeEnabled() bool {
	return c.enabled
}

type introspectionJWTTestClient struct {
	*DefaultClient

	alg, kid       string
	encAlg, encKid string
	encEnc         string
}

func (c *introspectionJWTTestClient) GetIntrospectionSignedResponseKeyID() string {
	return c.kid
}

func (c *introspectionJWTTestClient) GetIntrospectionSignedResponseAlg() string {
	return c.alg
}

func (c *introspectionJWTTestClient) GetIntrospectionEncryptedResponseKeyID() string {
	return c.encKid
}

func (c *introspectionJWTTestClient) GetIntrospectionEncryptedResponseAlg() string {
	return c.encAlg
}

func (c *introspectionJWTTestClient) GetIntrospectionEncryptedResponseEnc() string {
	return c.encEnc
}

func (c *introspectionJWTTestClient) GetJSONWebKeys() *jose.JSONWebKeySet {
	return nil
}

func (c *introspectionJWTTestClient) GetJSONWebKeysURI() string {
	return ""
}

type stubIntrospectionStrategy struct {
	token  string
	err    error
	claims jwt.MapClaims
}

func (s *stubIntrospectionStrategy) Encode(_ context.Context, claims jwt.Claims, _ ...jwt.StrategyOpt) (string, string, error) {
	if mc, ok := claims.(jwt.MapClaims); ok {
		s.claims = mc
	}

	return s.token, "", s.err
}

func (s *stubIntrospectionStrategy) Decrypt(_ context.Context, _ string, _ ...jwt.StrategyOpt) (string, string, *jose.JSONWebEncryption, error) {
	return "", "", nil, nil
}

func (s *stubIntrospectionStrategy) Decode(_ context.Context, _ string, _ ...jwt.StrategyOpt) (*jwt.Token, error) {
	return nil, nil
}

func (s *stubIntrospectionStrategy) Validate(_ context.Context, _ *jwt.Token, _ ...jwt.StrategyOpt) error {
	return nil
}

func (s *stubIntrospectionStrategy) SigningAlgValues(_ context.Context) []string {
	return nil
}

func (s *stubIntrospectionStrategy) DecryptionAlgValues(_ context.Context) []string {
	return nil
}
