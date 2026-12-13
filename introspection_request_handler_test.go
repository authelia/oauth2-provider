// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAllowedIntrospectionAudiencesReturnsTheConfiguredList(t *testing.T) {
	ctx := context.Background()

	assert.Nil(t, (&Config{EndpointURLs: EndpointURLs{Introspection: "https://op/introspect"}}).GetAllowedIntrospectionAudiences(ctx))
	assert.Equal(t, []string{"https://rs"}, (&Config{AllowedIntrospectionAudiences: []string{"https://rs"}, EndpointURLs: EndpointURLs{Introspection: "https://op/introspect"}}).GetAllowedIntrospectionAudiences(ctx))
}

func TestIntrospectionResponseTokenUse(t *testing.T) {
	const requestURL = introspectionCredentialURL

	httpreq := httptest.NewRequest(http.MethodPost, requestURL, strings.NewReader("token=introspect-token"))
	httpreq.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
	httpreq.Header.Set(consts.HeaderAuthorization, "bearer some-token")

	testCases := []struct {
		name        string
		setup       func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher)
		expectedTU  TokenUse
		expectedATT string
	}{
		{
			name: "ShouldIntrospectAccessToken",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(AccessToken, nil)
			},
			expectedATT: BearerAccessToken,
			expectedTU:  AccessToken,
		},
		{
			name: "ShouldIntrospectRefreshToken",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(RefreshToken, nil)
			},
			expectedATT: "",
			expectedTU:  RefreshToken,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			validator := mock.NewMockTokenIntrospector(ctrl)
			ctx := gomock.AssignableToTypeOf(context.WithValue(t.Context(), ContextKey("test"), nil))

			config := &Config{RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}
			provider := compose.ComposeAllEnabled(config, storage.NewExampleStore(), nil).(*Fosite)

			tc.setup(config, validator, ctx)

			res, err := provider.NewIntrospectionRequest(t.Context(), httpreq, &DefaultSession{})
			require.NoError(t, err)
			assert.Equal(t, tc.expectedATT, res.GetAccessTokenType())
			assert.Equal(t, tc.expectedTU, res.GetTokenUse())
		})
	}
}

func TestIntrospectionResponse(t *testing.T) {
	r := &IntrospectionResponse{
		AccessRequester: NewAccessRequest(nil),
		Active:          true,
	}

	assert.Equal(t, r.AccessRequester, r.GetAccessRequester())
	assert.Equal(t, r.Active, r.IsActive())
}

func TestNewIntrospectionRequest(t *testing.T) {
	newErr := errors.New("asdf")
	errMissingToken := "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The 'token' parameter is required."

	testCases := []struct {
		name     string
		setup    func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request
		err      string
		isActive bool
	}{
		{
			name: "ShouldFailEmptyRequest",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{},
					Form:   url.Values{},
					Body:   http.NoBody,
				}
			},
			err: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The POST body can not be empty.",
		},
		{
			name: "ShouldFailMissingTokenWithBearerCredential",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.Header.Set(consts.HeaderAuthorization, "bearer some-token")
				r.PostForm = url.Values{consts.FormParameterTokenTypeHint: []string{string(AccessToken)}}

				return r
			},
			err: errMissingToken,
		},
		{
			// RFC 6749 Section 3.2: a parameter sent without a value is treated as omitted.
			name: "ShouldFailEmptyTokenWithBasicAuth",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.SetBasicAuth("my-client", "foobar")
				r.PostForm = url.Values{consts.FormParameterToken: []string{""}}

				return r
			},
			err: errMissingToken,
		},
		{
			// RFC 7662 Section 2.3: invalid caller credentials are answered with HTTP 401.
			name: "ShouldFailMissingTokenWithInvalidClientAuthAsUnauthorized",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.SetBasicAuth("my-client", "wrong")
				r.PostForm = url.Values{consts.FormParameterTokenTypeHint: []string{string(AccessToken)}}

				return r
			},
			err: "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). crypto/bcrypt: hashedPassword is not the hash of the given password",
		},
		{
			name: "ShouldReportAPlainIntrospectionErrorAsAServerError",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), newErr)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.Header.Set(consts.HeaderAuthorization, "bearer some-token")
				r.PostForm = url.Values{"token": []string{"introspect-token"}}

				return r
			},
			isActive: false,
			err:      "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. The error is unrecognizable asdf",
		},
		{
			name: "ShouldPass",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.Header.Set(consts.HeaderAuthorization, "bearer some-token")
				r.PostForm = url.Values{"token": []string{"introspect-token"}}

				return r
			},
			isActive: true,
		},
		{
			name: "ShouldPassWithBasicAuthIfUsernameAndPasswordEncoded",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{
						consts.HeaderAuthorization: []string{"Basic ZW5jb2RlZCUzQWNsaWVudDplbmNvZGVkJTI2cGFzc3dvcmQ="},
					},
					PostForm: url.Values{
						"token": []string{"introspect-token"},
					},
				}
			},
			isActive: true,
		},
		{
			name: "ShouldPassWithBasicAuthIfUsernameAndPasswordNotEncoded",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{
						consts.HeaderAuthorization: []string{"Basic bXktY2xpZW50OmZvb2Jhcg=="},
					},
					PostForm: url.Values{
						"token": []string{"introspect-token"},
					},
				}
			},
			isActive: true,
		},
		{
			name: "ShouldPassWithBasicAuthIfUsernameAndPasswordNotEncodedDuplicate",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{
						consts.HeaderAuthorization: []string{"Basic bXktY2xpZW50OmZvb2Jhcg=="},
					},
					PostForm: url.Values{
						"token": []string{"introspect-token"},
					},
				}
			},
			isActive: true,
		},
		{
			name: "ShouldFailBasicAuthWhenClientAuthIsDisabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{
						consts.HeaderAuthorization: []string{"Basic bXktY2xpZW50OmZvb2Jhcg=="},
					},
					PostForm: url.Values{
						"token": []string{"introspect-token"},
					},
				}
			},
			err: "The access token provided is expired, revoked, malformed, or invalid for other reasons. The request did not include an Access Token to authorize the call, and client authentication is disabled at this endpoint.",
		},
		{
			name: "ShouldFailPostBodyClientCredentialsWhenClientAuthIsDisabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

				return &http.Request{
					Method: http.MethodPost,
					Header: http.Header{},
					PostForm: url.Values{
						"token":         []string{"introspect-token"},
						"client_id":     []string{"my-client"},
						"client_secret": []string{"foobar"},
					},
				}
			},
			err: "The access token provided is expired, revoked, malformed, or invalid for other reasons. The request did not include an Access Token to authorize the call, and client authentication is disabled at this endpoint.",
		},
		{
			name: "ShouldPassWithABearerCredentialWhenClientAuthIsDisabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.Header.Set(consts.HeaderAuthorization, "bearer some-token")
				r.PostForm = url.Values{"token": []string{"introspect-token"}}

				return r
			},
			isActive: true,
		},
		{
			name: "ShouldFailWithAQueryParameterCredentialWhenClientAuthIsDisabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL+"?access_token=some-token", nil)
				r.PostForm = url.Values{"token": []string{"introspect-token"}}

				return r
			},
			err: "The access token provided is expired, revoked, malformed, or invalid for other reasons. The request did not include an Access Token to authorize the call, and client authentication is disabled at this endpoint.",
		},
		{
			name: "ShouldPassWithAQueryParameterCredentialWhenEnabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.AccessTokenURIQueryParameterEnabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL+"?access_token=some-token", nil)
				r.PostForm = url.Values{"token": []string{"introspect-token"}}

				return r
			},
			isActive: true,
		},
		{
			name: "ShouldPassWithAFormBodyCredentialWhenClientAuthIsDisabled",
			setup: func(config *Config, validator *mock.MockTokenIntrospector, ctx gomock.Matcher) *http.Request {
				config.IntrospectionEndpointClientAuthDisabled = true
				config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}
				validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
				validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(TokenUse(""), nil)

				r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
				r.PostForm = url.Values{"token": []string{"introspect-token"}, consts.FormParameterAccessToken: []string{"some-token"}}

				return r
			},
			isActive: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			validator := mock.NewMockTokenIntrospector(ctrl)
			ctx := gomock.AssignableToTypeOf(context.WithValue(t.Context(), ContextKey("test"), nil))

			config := &Config{RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}
			f := compose.ComposeAllEnabled(config, storage.NewExampleStore(), nil).(*Fosite)

			httpreq := tc.setup(config, validator, ctx)
			res, err := f.NewIntrospectionRequest(t.Context(), httpreq, &DefaultSession{})

			if tc.err != "" {
				assert.EqualError(t, ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.isActive, res.IsActive())
			}
		})
	}
}

func TestNewIntrospectionRequestInvalidClientCredentials(t *testing.T) {
	f := compose.ComposeAllEnabled(&Config{RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}, storage.NewExampleStore(), nil).(*Fosite)

	r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, nil)
	r.SetBasicAuth("my-client", "wrong")
	r.PostForm = url.Values{consts.FormParameterToken: []string{"some-token"}}

	_, err := f.NewIntrospectionRequest(t.Context(), r, &DefaultSession{})
	require.ErrorIs(t, err, ErrInvalidClient)

	rw := httptest.NewRecorder()

	f.WriteIntrospectionError(t.Context(), rw, nil, err)

	// RFC 7662 Section 2.3, RFC 6749 Section 5.2.
	assert.Equal(t, http.StatusUnauthorized, rw.Code)
	assert.Equal(t, `Basic realm="oauth2"`, rw.Header().Get(consts.HeaderWWWAuthenticate))
	assert.JSONEq(t, `{"error":"invalid_client","error_description":"Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method)."}`, rw.Body.String())
}

func TestNewIntrospectionRequestAllowedAudiences(t *testing.T) {
	const requestURL = "https://as.example.com/introspect"

	testCases := []struct {
		name      string
		allowed   []string
		endpoints EndpointURLs
		audience  []string
		resource  []string
		scope     []string
		err       string
		errField  string
		code      int
	}{
		{
			name:     "ShouldFailWithoutConfiguredAudiencesGivenNoTokenAudience",
			allowed:  nil,
			audience: nil,
			resource: nil,
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://as.example.com/introspect' but it does not have an audience.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:     "ShouldFailWithoutConfiguredAudiencesGivenAnUnrelatedTokenAudience",
			allowed:  nil,
			audience: []string{"https://app.example.com"},
			resource: nil,
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://as.example.com/introspect' but the audience had the values 'https://app.example.com'.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:     "ShouldPassWithoutConfiguredAudiencesGivenTheRequestURL",
			allowed:  nil,
			audience: []string{requestURL},
			resource: nil,
		},
		{
			name:     "ShouldPassWithEmptyConfiguredAudiencesGivenTheRequestURL",
			allowed:  []string{},
			audience: []string{requestURL},
			resource: nil,
		},
		{
			name:     "ShouldPassWithMatchingAudience",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{"https://introspection.example.com"},
			resource: nil,
		},
		{
			name:     "ShouldPassWithMatchingResource",
			allowed:  []string{"https://introspection.example.com"},
			audience: nil,
			resource: []string{"https://introspection.example.com"},
		},
		{
			name:     "ShouldPassWithOneMatchingAudienceOfSeveral",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{"https://app.example.com", "https://introspection.example.com"},
			resource: nil,
		},
		{
			name:     "ShouldPassWithOneMatchingConfiguredAudienceOfSeveral",
			allowed:  []string{"https://other.example.com", "https://introspection.example.com"},
			audience: []string{"https://introspection.example.com"},
			resource: nil,
		},
		{
			name:     "ShouldFailWithTheRequestURLWhenAnAudienceIsConfigured",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{requestURL},
			resource: nil,
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://introspection.example.com' but the audience had the values 'https://as.example.com/introspect'.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:      "ShouldPassWithTheEndpointURL",
			endpoints: EndpointURLs{Introspection: "https://auth.example.com/introspect", MutualTLSAliases: RFC8705MutualTLSEndpointAliases{Introspection: "https://mtls.auth.example.com/introspect"}},
			audience:  []string{"https://auth.example.com/introspect"},
		},
		{
			name:      "ShouldPassWithTheMutualTLSAlias",
			endpoints: EndpointURLs{Introspection: "https://auth.example.com/introspect", MutualTLSAliases: RFC8705MutualTLSEndpointAliases{Introspection: "https://mtls.auth.example.com/introspect"}},
			audience:  []string{"https://mtls.auth.example.com/introspect"},
		},
		{
			name:      "ShouldFailWithTheRequestURLWhenAnEndpointIsConfigured",
			endpoints: EndpointURLs{Introspection: "https://auth.example.com/introspect"},
			audience:  []string{requestURL},
			err:       "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://auth.example.com/introspect' but the audience had the values 'https://as.example.com/introspect'.",
			errField:  "invalid_token",
			code:      http.StatusUnauthorized,
		},
		{
			name:      "ShouldFailWithTheEndpointURLWhenAnAudienceIsConfigured",
			allowed:   []string{"https://introspection.example.com"},
			endpoints: EndpointURLs{Introspection: "https://auth.example.com/introspect"},
			audience:  []string{"https://auth.example.com/introspect"},
			err:       "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://introspection.example.com' but the audience had the values 'https://auth.example.com/introspect'.",
			errField:  "invalid_token",
			code:      http.StatusUnauthorized,
		},
		{
			name:     "ShouldFailWithoutTokenAudience",
			allowed:  []string{"https://introspection.example.com"},
			audience: nil,
			resource: nil,
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://introspection.example.com' but it does not have an audience.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:     "ShouldFailWithMismatchedAudience",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{"https://app.example.com"},
			resource: []string{"https://api.example.com"},
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://introspection.example.com' but the audience had the values 'https://app.example.com', 'https://api.example.com'.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:     "ShouldFailWithPartiallyMatchingAudiencePrefix",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{"https://introspection.example.com.evil.com"},
			resource: nil,
			err:      "The access token provided is expired, revoked, malformed, or invalid for other reasons. The credential used to authenticate the request does not have an audience which is permitted at this endpoint. The credential was expected to have an audience matching one of the values 'https://introspection.example.com' but the audience had the values 'https://introspection.example.com.evil.com'.",
			errField: "invalid_token",
			code:     http.StatusUnauthorized,
		},
		{
			name:     "ShouldFailWithInsufficientScopeAt401",
			allowed:  []string{"https://introspection.example.com"},
			audience: []string{"https://introspection.example.com"},
			resource: nil,
			scope:    []string{"read"},
			err:      "The request requires higher privileges than provided by the Access Token. The credential used to authenticate the request is not granted any of the scopes 'authelia:oauth2:token_introspection', at least one of which is required.",
			errField: "insufficient_scope",
			code:     http.StatusUnauthorized,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			validator := mock.NewMockTokenIntrospector(ctrl)
			ctx := gomock.AssignableToTypeOf(context.WithValue(t.Context(), ContextKey("test"), nil))

			config := &Config{AllowedIntrospectionAudiences: tc.allowed, EndpointURLs: tc.endpoints, RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}

			f := compose.ComposeAllEnabled(config, storage.NewExampleStore(), nil).(*Fosite)

			config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

			scope := tc.scope
			if scope == nil {
				scope = []string{consts.ScopeIntrospection}
			}

			validator.EXPECT().
				IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, _ TokenUse, requester AccessRequester, _ []string) (TokenUse, error) {
					for _, aud := range tc.audience {
						requester.GrantAudience(aud)
					}

					for _, resource := range tc.resource {
						requester.GrantResource(resource)
					}

					for _, s := range scope {
						requester.GrantScope(s)
					}

					return AccessToken, nil
				})

			validator.EXPECT().
				IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).
				Return(AccessToken, nil).
				AnyTimes()

			httpreq := httptest.NewRequest(http.MethodPost, requestURL, strings.NewReader("token=introspect-token"))
			httpreq.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
			httpreq.Header.Set(consts.HeaderAuthorization, "bearer some-token")

			res, err := f.NewIntrospectionRequest(t.Context(), httpreq, &DefaultSession{})

			if tc.err == "" {
				require.NoError(t, err)
				assert.True(t, res.IsActive())

				return
			}

			assert.EqualError(t, ErrorToDebugRFC6749Error(err), tc.err)
			assert.False(t, res.IsActive())

			rw := httptest.NewRecorder()

			f.WriteIntrospectionError(t.Context(), rw, nil, err)

			assert.Equal(t, tc.code, rw.Code)
			assert.NotEmpty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
		})
	}
}

func TestIntrospectionResponseToMap(t *testing.T) {
	testCases := []struct {
		name        string
		have        IntrospectionResponder
		expectedaud []string
		expected    map[string]any
	}{
		{
			name:        "ShouldDecodeInactive",
			have:        &IntrospectionResponse{},
			expectedaud: nil,
			expected:    map[string]any{consts.ClaimActive: false},
		},
		{
			name: "ShouldReturnActiveWithoutAccessRequester",
			have: &IntrospectionResponse{
				Active: true,
			},
			expectedaud: nil,
			expected:    map[string]any{consts.ClaimActive: true},
		},
		{
			name: "ShouldReturnActiveWithAccessRequester",
			have: &IntrospectionResponse{
				Active: true,
				AccessRequester: &AccessRequest{
					Request: Request{
						RequestedAt:     time.Unix(100000, 0).UTC(),
						GrantedScope:    Arguments{consts.ScopeOpenID, "profile"},
						GrantedAudience: Arguments{"https://example.com", "aclient"},
						Client:          &DefaultClient{ID: "aclient"},
					},
				},
			},
			expectedaud: nil,
			expected: map[string]any{
				consts.ClaimActive:           true,
				consts.ClaimScope:            "openid profile",
				consts.ClaimAudience:         []string{"https://example.com", "aclient"},
				consts.ClaimIssuedAt:         int64(100000),
				consts.ClaimClientIdentifier: "aclient",
			},
		},
		{
			name: "ShouldReturnActiveWithAccessRequesterAndSession",
			have: &IntrospectionResponse{
				Active: true,
				AccessRequester: &AccessRequest{
					Request: Request{
						RequestedAt:     time.Unix(100000, 0).UTC(),
						GrantedScope:    Arguments{consts.ScopeOpenID, "profile"},
						GrantedAudience: Arguments{"https://example.com", "aclient"},
						Client:          &DefaultClient{ID: "aclient"},
						Session: &openid.DefaultSession{
							ExpiresAt: map[TokenType]time.Time{
								AccessToken: time.Unix(1000000, 0).UTC(),
							},
							Subject: "asubj",
							Claims: &jwt.IDTokenClaims{
								Extra: map[string]any{
									"aclaim":                   1,
									consts.ClaimExpirationTime: 0,
								},
							},
						},
					},
				},
			},
			expectedaud: nil,
			expected: map[string]any{
				consts.ClaimActive:           true,
				consts.ClaimScope:            "openid profile",
				consts.ClaimAudience:         []string{"https://example.com", "aclient"},
				consts.ClaimIssuedAt:         int64(100000),
				consts.ClaimClientIdentifier: "aclient",
			},
		},
		{
			name: "ShouldReturnActiveWithAccessRequesterAndSessionWithIDTokenClaimsAndUsername",
			have: &IntrospectionResponse{
				Client: &DefaultClient{
					ID:       "rclient",
					Audience: []string{"https://rs.example.com"},
				},
				Active: true,
				AccessRequester: &AccessRequest{
					Request: Request{
						RequestedAt:     time.Unix(100000, 0).UTC(),
						GrantedScope:    Arguments{consts.ScopeOpenID, "profile"},
						GrantedAudience: Arguments{"https://example.com", "aclient"},
						Client:          &DefaultClient{ID: "aclient"},
						Session: &openid.DefaultSession{
							ExpiresAt: map[TokenType]time.Time{
								AccessToken: time.Unix(1000000, 0).UTC(),
							},
							Username: "auser",
							Claims: &jwt.IDTokenClaims{
								Subject: "asubj",
								Extra: map[string]any{
									"aclaim":                   1,
									consts.ClaimExpirationTime: 0,
								},
							},
						},
					},
				},
			},
			expectedaud: []string{"rclient"},
			expected: map[string]any{
				consts.ClaimActive:           true,
				consts.ClaimScope:            "openid profile",
				consts.ClaimAudience:         []string{"https://example.com", "aclient"},
				consts.ClaimIssuedAt:         int64(100000),
				consts.ClaimClientIdentifier: "aclient",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			aud, introspection := tc.have.ToMap()

			assert.Equal(t, tc.expectedaud, aud)
			assert.Equal(t, tc.expected, introspection)
		})
	}
}

func TestIntrospectionResponseTokenTypeReflectsTheSubjectBinding(t *testing.T) {
	testCases := []struct {
		name     string
		session  *DefaultSession
		use      TokenUse
		disabled bool
		accept   bool
		inactive bool
		expected string
	}{
		{
			name:     "ShouldReportDPoPForABoundSubjectToken",
			session:  &DefaultSession{JWKThumbprint: "some-thumbprint"},
			use:      AccessToken,
			expected: DPoPAccessToken,
		},
		{
			name:     "ShouldReportBearerForABoundSubjectTokenWhenDPoPIsDisabledAndBoundTokensAccepted",
			session:  &DefaultSession{JWKThumbprint: "some-thumbprint"},
			use:      AccessToken,
			disabled: true,
			accept:   true,
			expected: BearerAccessToken,
		},
		{
			name:     "ShouldReportInactiveForABoundSubjectTokenWhenDPoPIsDisabled",
			session:  &DefaultSession{JWKThumbprint: "some-thumbprint"},
			use:      AccessToken,
			disabled: true,
			inactive: true,
		},
		{
			name:     "ShouldReportInactiveForACertificateBoundSubjectTokenWhenMTLSIsDisabled",
			session:  &DefaultSession{ClientCertificateThumbprint: "some-x5t"},
			use:      AccessToken,
			disabled: true,
			inactive: true,
		},
		{
			name:     "ShouldReportBearerForAnUnboundSubjectToken",
			session:  &DefaultSession{},
			use:      AccessToken,
			expected: BearerAccessToken,
		},
		{
			name:     "ShouldReportBearerForACertificateBoundSubjectToken",
			session:  &DefaultSession{ClientCertificateThumbprint: "some-x5t"},
			use:      AccessToken,
			expected: BearerAccessToken,
		},
		{
			name:     "ShouldReportNothingForARefreshToken",
			session:  &DefaultSession{JWKThumbprint: "some-thumbprint"},
			use:      RefreshToken,
			expected: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			validator := mock.NewMockTokenIntrospector(ctrl)
			ctx := gomock.AssignableToTypeOf(context.WithValue(t.Context(), ContextKey("test"), nil))

			config := &Config{RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"), DPoPEnabled: !tc.disabled, MTLSEnabled: !tc.disabled, AcceptBoundTokensWhenBindingDisabled: tc.accept}

			f := compose.ComposeAllEnabled(config, storage.NewExampleStore(), nil).(*Fosite)

			config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

			validator.EXPECT().IntrospectToken(ctx, "some-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
			validator.EXPECT().IntrospectToken(ctx, "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, _ string, _ TokenUse, requester AccessRequester, _ []string) (TokenUse, error) {
					requester.SetSession(tc.session)

					return tc.use, nil
				})

			r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, strings.NewReader("token=introspect-token"))
			r.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
			r.Header.Set(consts.HeaderAuthorization, "bearer some-token")

			responder, err := f.NewIntrospectionRequest(t.Context(), r, &DefaultSession{})

			if tc.inactive {
				assert.ErrorIs(t, err, ErrInactiveToken)
				assert.False(t, responder.IsActive())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, responder.GetAccessTokenType())
		})
	}
}

func grantCredential(_ context.Context, _ string, _ TokenUse, requester AccessRequester, _ []string) (TokenUse, error) {
	requester.GrantScope(consts.ScopeIntrospection)
	requester.GrantAudience(introspectionCredentialURL)

	return TokenUse(""), nil
}

func TestIntrospectionUsesTheFormCredentialWhenTheDPoPSchemeIsDisabled(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	validator := mock.NewMockTokenIntrospector(ctrl)
	config := &Config{RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}
	f := compose.ComposeAllEnabled(config, storage.NewExampleStore(), nil).(*Fosite)
	config.TokenIntrospectionHandlers = TokenIntrospectionHandlers{validator}

	validator.EXPECT().IntrospectToken(gomock.Any(), "form-token", gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(grantCredential)
	validator.EXPECT().IntrospectToken(gomock.Any(), "introspect-token", gomock.Any(), gomock.Any(), gomock.Any()).Return(AccessToken, nil)

	r := httptest.NewRequest(http.MethodPost, introspectionCredentialURL, strings.NewReader("token=introspect-token&access_token=form-token"))
	r.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
	r.Header.Set(consts.HeaderAuthorization, "DPoP some-token")

	_, err := f.NewIntrospectionRequest(t.Context(), r, &DefaultSession{})

	require.NoError(t, err)
}
