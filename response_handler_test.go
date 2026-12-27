// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestSupportedResponseModesWithoutJARM(t *testing.T) {
	config := &Config{}

	assert.Equal(t, []string{"form_post", "fragment", "query"}, SupportedResponseModes(t.Context(), config))
}

func TestSupportedResponseModesWithJARM(t *testing.T) {
	config := &Config{Issuer: "https://auth.example.com"}
	config.JWTSecuredAuthorizeResponseModeStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	assert.Equal(t, []string{"form_post", "form_post.jwt", "fragment", "fragment.jwt", "jwt", "query", "query.jwt"}, SupportedResponseModes(t.Context(), config))
}

func TestDefaultResponseModeHandlerJWTRedirectURIQuery(t *testing.T) {
	testCases := []struct {
		name string
		mode ResponseModeType
	}{
		{
			name: "ShouldHandleQueryJWT",
			mode: ResponseModeQueryJWT,
		},
		{
			name: "ShouldHandleJWT",
			mode: ResponseModeJWT,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := testNewJARMResponseModeHandler()

			redirectURI, err := url.Parse("https://client.example.com/callback?sub=victim&foo=bar")
			require.NoError(t, err)

			request := NewAuthorizeRequest()
			request.RedirectURI = redirectURI
			request.ResponseMode = tc.mode
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client"}, AuthorizationSignedResponseAlg: "RS256"}

			response := NewAuthorizeResponse()
			response.AddParameter(consts.FormParameterAuthorizationCode, "code-value")
			response.AddParameter(consts.FormParameterState, "state-value")

			rw := httptest.NewRecorder()

			handler.WriteAuthorizeResponse(t.Context(), rw, request, response)

			require.Equal(t, http.StatusSeeOther, rw.Code)

			location, err := url.Parse(rw.Header().Get(consts.HeaderLocation))
			require.NoError(t, err)

			query := location.Query()

			assert.Equal(t, "victim", query.Get("sub"))
			assert.Equal(t, "bar", query.Get("foo"))
			assert.Empty(t, query.Get(consts.FormParameterAuthorizationCode))
			require.NotEmpty(t, query.Get(consts.FormParameterResponse))

			claims := testDecodeJWTPayload(t, query.Get(consts.FormParameterResponse))

			assert.Equal(t, "code-value", claims[consts.FormParameterAuthorizationCode])
			assert.Equal(t, "state-value", claims[consts.FormParameterState])
			assert.Equal(t, "https://auth.example.com", claims[jwt.ClaimIssuer])
			assert.NotContains(t, claims, jwt.ClaimSubject)
			assert.NotContains(t, claims, "foo")
		})
	}
}

func TestDefaultResponseModeHandlerJWTFAPI2SecurityProfileClient(t *testing.T) {
	testCases := []struct {
		name    string
		fapi2   bool
		profile bool
		err     bool
	}{
		{name: "ShouldSignWithRS256ForAnotherClient"},
		{name: "ShouldNotSignWithRS256ForAFAPI2Client", fapi2: true, err: true},
		{name: "ShouldNotSignWithRS256ForAnotherClientOfAFAPI2Server", profile: true, err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := testNewJARMResponseModeHandler()
			handler.Config.(*Config).FAPI2SecurityProfile = tc.profile

			request := NewAuthorizeRequest()
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client"}, AuthorizationSignedResponseAlg: "RS256", FAPI2SecurityProfile: tc.fapi2}

			form, err := handler.EncodeResponseForm(t.Context(), ResponseModeQueryJWT, request, url.Values{consts.FormParameterAuthorizationCode: {"code-value"}})

			if tc.err {
				require.ErrorContains(t, err, "the signing algorithm 'RS256' is not permitted")
				assert.Empty(t, form)

				return
			}

			require.NoError(t, err)
			assert.NotEmpty(t, form.Get(consts.FormParameterResponse))
		})
	}
}

func TestDefaultResponseModeHandlerJWTRedirectURIQueryResponseParameter(t *testing.T) {
	testCases := []struct {
		name     string
		mode     ResponseModeType
		expected int
	}{
		{
			name:     "ShouldRejectQueryJWT",
			mode:     ResponseModeQueryJWT,
			expected: http.StatusBadRequest,
		},
		{
			name:     "ShouldRejectJWT",
			mode:     ResponseModeJWT,
			expected: http.StatusBadRequest,
		},
		{
			name:     "ShouldAllowFragmentJWT",
			mode:     ResponseModeFragmentJWT,
			expected: http.StatusSeeOther,
		},
		{
			name:     "ShouldAllowQuery",
			mode:     ResponseModeQuery,
			expected: http.StatusSeeOther,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := testNewJARMResponseModeHandler()

			redirectURI, err := url.Parse("https://client.example.com/callback?response=forged&foo=bar")
			require.NoError(t, err)

			request := NewAuthorizeRequest()
			request.RedirectURI = redirectURI
			request.ResponseMode = tc.mode
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client"}, AuthorizationSignedResponseAlg: "RS256"}

			response := NewAuthorizeResponse()
			response.AddParameter(consts.FormParameterAuthorizationCode, "code-value")

			rw := httptest.NewRecorder()

			handler.WriteAuthorizeResponse(t.Context(), rw, request, response)

			assert.Equal(t, tc.expected, rw.Code)

			if tc.expected != http.StatusSeeOther {
				assert.Empty(t, rw.Header().Get(consts.HeaderLocation))

				return
			}

			location, err := url.Parse(rw.Header().Get(consts.HeaderLocation))
			require.NoError(t, err)

			assert.Equal(t, []string{"forged"}, location.Query()[consts.FormParameterResponse])
			assert.Equal(t, "bar", location.Query().Get("foo"))
		})
	}
}

func TestDefaultResponseModeHandlerJWTUsesTheDefaultOfTheResponseType(t *testing.T) {
	testCases := []struct {
		name     string
		have     Arguments
		fragment bool
	}{
		{"ShouldUseTheQueryForCode", Arguments{consts.ResponseTypeAuthorizationCodeFlow}, false},
		{"ShouldUseTheQueryForNone", Arguments{consts.ResponseTypeNone}, false},
		{"ShouldUseTheFragmentForToken", Arguments{consts.ResponseTypeImplicitFlowToken}, true},
		{"ShouldUseTheFragmentForHybrid", Arguments{consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			redirectURI, err := url.Parse("https://client.example.com/callback")
			require.NoError(t, err)

			request := NewAuthorizeRequest()
			request.RedirectURI = redirectURI
			request.ResponseMode = ResponseModeJWT
			request.ResponseTypes = tc.have
			request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client"}, AuthorizationSignedResponseAlg: "RS256"}

			rw := httptest.NewRecorder()

			testNewJARMResponseModeHandler().WriteAuthorizeResponse(t.Context(), rw, request, NewAuthorizeResponse())

			require.Equal(t, http.StatusSeeOther, rw.Code)

			location, err := url.Parse(rw.Header().Get(consts.HeaderLocation))
			require.NoError(t, err)

			assert.Equal(t, tc.fragment, location.Fragment != "")
			assert.Equal(t, tc.fragment, location.Query().Get(consts.FormParameterResponse) == "")
		})
	}
}

func TestDefaultResponseModeHandlerJWTErrorWithoutSession(t *testing.T) {
	config := &Config{Issuer: "https://jarm.example.com"}
	config.JWTSecuredAuthorizeResponseModeStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	handler := &DefaultResponseModeHandler{Config: config}

	redirectURI, err := url.Parse("https://client.example.com/callback")
	require.NoError(t, err)

	request := NewAuthorizeRequest()
	request.RedirectURI = redirectURI
	request.ResponseMode = ResponseModeJWT
	request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
	request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client", RedirectURIs: []string{redirectURI.String()}}, AuthorizationSignedResponseAlg: "RS256"}
	request.Session = nil

	rw := httptest.NewRecorder()

	handler.WriteAuthorizeError(t.Context(), rw, request, ErrInvalidScope)

	require.Equal(t, http.StatusSeeOther, rw.Code)

	location, err := url.Parse(rw.Header().Get(consts.HeaderLocation))
	require.NoError(t, err)

	claims := testDecodeJWTPayload(t, location.Query().Get(consts.FormParameterResponse))

	assert.Equal(t, ErrInvalidScope.ErrorField, claims[consts.FormParameterError])
	assert.Equal(t, "https://jarm.example.com", claims[jwt.ClaimIssuer])
}

func TestDefaultResponseModeHandlerShouldNotMutateRedirectURI(t *testing.T) {
	testCases := []struct {
		name string
		mode ResponseModeType
	}{
		{
			name: "ShouldNotMutateQuery",
			mode: ResponseModeQuery,
		},
		{
			name: "ShouldNotMutateFragment",
			mode: ResponseModeFragment,
		},
		{
			name: "ShouldNotMutateQueryJWT",
			mode: ResponseModeQueryJWT,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := testNewJARMResponseModeHandler()

			redirectURI, err := url.Parse("https://client.example.com/callback?foo=bar")
			require.NoError(t, err)

			request := NewAuthorizeRequest()
			request.RedirectURI = redirectURI
			request.ResponseMode = tc.mode
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "client"}, AuthorizationSignedResponseAlg: "RS256"}

			response := NewAuthorizeResponse()
			response.AddParameter(consts.FormParameterAuthorizationCode, "code-value")

			rw := httptest.NewRecorder()

			handler.WriteAuthorizeResponse(t.Context(), rw, request, response)

			require.Equal(t, http.StatusSeeOther, rw.Code)
			assert.Equal(t, "https://client.example.com/callback?foo=bar", request.GetRedirectURI().String())
		})
	}
}

func TestRFC9207ResponseModeParameterHandlerWriteParameters(t *testing.T) {
	testCases := []struct {
		name     string
		config   *Config
		client   Client
		expected []string
	}{
		{
			name:     "ShouldSetTheIssuerWhenEnabled",
			config:   &Config{Issuer: "https://auth.example.com"},
			expected: []string{"https://auth.example.com"},
		},
		{
			name:   "ShouldNotSetTheIssuerWhenDisabled",
			config: &Config{Issuer: "https://auth.example.com", DisableAuthorizationServerIdentification: true},
		},
		{
			name:   "ShouldNotSetAnEmptyIssuer",
			config: &Config{},
		},
		{
			name:     "ShouldSetTheIssuerForAFAPI2ClientWhenDisabled",
			config:   &Config{Issuer: "https://auth.example.com", DisableAuthorizationServerIdentification: true},
			client:   &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "fapi2"}, FAPI2SecurityProfile: true},
			expected: []string{"https://auth.example.com"},
		},
		{
			name:   "ShouldNotSetAnEmptyIssuerForAFAPI2Client",
			config: &Config{DisableAuthorizationServerIdentification: true},
			client: &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "fapi2"}, FAPI2SecurityProfile: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &RFC9207ResponseModeParameterHandler{Config: tc.config}

			request := NewAuthorizeRequest()

			if tc.client != nil {
				request.Client = tc.client
			}

			parameters := url.Values{}

			handler.WriteParameters(t.Context(), request, parameters)

			assert.Equal(t, tc.expected, parameters[consts.FormParameterIssuer])
		})
	}
}

func TestDefaultResponseModeHandlerRedirectFragmentGuard(t *testing.T) {
	testCases := []struct {
		name     string
		enable   bool
		mode     ResponseModeType
		err      bool
		expected string
	}{
		{name: "ShouldNotAppendTheFragmentByDefault", mode: ResponseModeQuery, expected: "https://client.example.com/callback?code=code-value&foo=bar"},
		{name: "ShouldAppendTheFragmentToAQueryResponse", enable: true, mode: ResponseModeQuery, expected: "https://client.example.com/callback?code=code-value&foo=bar#_"},
		{name: "ShouldAppendTheFragmentToAQueryError", enable: true, mode: ResponseModeQuery, err: true, expected: "#_"},
		{name: "ShouldNotChangeAFragmentResponse", enable: true, mode: ResponseModeFragment, expected: "https://client.example.com/callback?foo=bar#code=code-value"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &DefaultResponseModeHandler{Config: &Config{EnableRedirectFragmentGuard: tc.enable}}

			redirectURI, err := url.Parse("https://client.example.com/callback?foo=bar")
			require.NoError(t, err)

			request := NewAuthorizeRequest()
			request.RedirectURI = redirectURI
			request.ResponseMode = tc.mode
			request.ResponseTypes = Arguments{consts.ResponseTypeAuthorizationCodeFlow}
			request.Client = &DefaultClient{ID: "client", RedirectURIs: []string{"https://client.example.com/callback?foo=bar"}}

			rw := httptest.NewRecorder()

			if tc.err {
				handler.WriteAuthorizeError(t.Context(), rw, request, ErrAccessDenied)
			} else {
				response := NewAuthorizeResponse()
				response.AddParameter(consts.FormParameterAuthorizationCode, "code-value")

				handler.WriteAuthorizeResponse(t.Context(), rw, request, response)
			}

			require.Equal(t, http.StatusSeeOther, rw.Code)

			location := rw.Header().Get(consts.HeaderLocation)

			if tc.err {
				assert.Contains(t, location, "?error=access_denied&")
				assert.True(t, strings.HasSuffix(location, tc.expected))

				return
			}

			assert.Equal(t, tc.expected, location)
		})
	}
}

func testNewJARMResponseModeHandler() *DefaultResponseModeHandler {
	config := &Config{Issuer: "https://auth.example.com"}
	config.JWTSecuredAuthorizeResponseModeStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	return &DefaultResponseModeHandler{Config: config}
}

func testDecodeJWTPayload(t *testing.T, token string) map[string]any {
	t.Helper()

	return testDecodeJWTSegment(t, token, 1)
}

func testDecodeJWTHeader(t *testing.T, token string) map[string]any {
	t.Helper()

	return testDecodeJWTSegment(t, token, 0)
}

func testDecodeJWTSegment(t *testing.T, token string, index int) map[string]any {
	t.Helper()

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	raw, err := base64.RawURLEncoding.DecodeString(parts[index])
	require.NoError(t, err)

	values := map[string]any{}

	require.NoError(t, json.Unmarshal(raw, &values))

	return values
}
