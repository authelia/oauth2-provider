// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestNewSessionState(t *testing.T) {
	first := oauth2.NewSessionState("client-1", "https://rp.example.com", "opuas-1")
	second := oauth2.NewSessionState("client-1", "https://rp.example.com", "opuas-1")

	assert.NotEqual(t, first, second)
	assert.NotContains(t, first, " ")
	assert.Regexp(t, `^[0-9a-f]{64}\.[A-Z2-7]+$`, first)
	assert.True(t, oauth2.VerifySessionState("client-1", "https://rp.example.com", "opuas-1", first))
	assert.True(t, oauth2.VerifySessionState("client-1", "https://rp.example.com", "opuas-1", second))
}

func TestVerifySessionState(t *testing.T) {
	testCases := []struct {
		name         string
		clientID     string
		origin       string
		state        string
		sessionState string
		expected     bool
	}{
		{"ShouldVerifyTheReferenceValue", "client-1", "https://rp.example.com", "opuas-1", testSessionStateVector, true},
		{"ShouldNotVerifyAnotherClient", "client-2", "https://rp.example.com", "opuas-1", testSessionStateVector, false},
		{"ShouldNotVerifyAnotherOrigin", "client-1", "https://rp.example.com:8443", "opuas-1", testSessionStateVector, false},
		{"ShouldNotVerifyAnotherUserAgentState", "client-1", "https://rp.example.com", "opuas-2", testSessionStateVector, false},
		{"ShouldNotVerifyAnotherSalt", "client-1", "https://rp.example.com", "opuas-1", strings.TrimSuffix(testSessionStateVector, "4") + "5", false},
		{"ShouldNotVerifyWithoutSalt", "client-1", "https://rp.example.com", "opuas-1", strings.TrimSuffix(testSessionStateVector, "SALT1234"), false},
		{"ShouldNotVerifyWithoutSeparator", "client-1", "https://rp.example.com", "opuas-1", "abc", false},
		{"ShouldNotVerifyWithoutHash", "client-1", "https://rp.example.com", "opuas-1", ".SALT1234", false},
		{"ShouldNotVerifyEmpty", "client-1", "https://rp.example.com", "opuas-1", "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, oauth2.VerifySessionState(tc.clientID, tc.origin, tc.state, tc.sessionState))
		})
	}
}

func TestSessionStateOrigin(t *testing.T) {
	testCases := []struct {
		name     string
		uri      string
		expected string
	}{
		{"ShouldOmitThePathAndQuery", "https://rp.example.com/cb?a=b", "https://rp.example.com"},
		{"ShouldOmitTheDefaultPort", "https://rp.example.com:443/cb", "https://rp.example.com"},
		{"ShouldKeepAnotherPort", "https://rp.example.com:8443/cb", "https://rp.example.com:8443"},
		{"ShouldLowercaseTheSchemeAndHost", "HTTPS://RP.Example.COM/cb", "https://rp.example.com"},
		{"ShouldKeepTheLoopbackHTTPOrigin", "http://127.0.0.1:8080/cb", "http://127.0.0.1:8080"},
		{"ShouldHaveNoOriginForAPrivateUseScheme", "com.example.app:/cb", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			uri, err := url.Parse(tc.uri)
			require.NoError(t, err)

			origin, ok := oauth2.SessionStateOrigin(uri)

			assert.Equal(t, tc.expected != "", ok)
			assert.Equal(t, tc.expected, origin)
		})
	}
}

func TestSessionStateResponseModeParameterHandlerWriteParameters(t *testing.T) {
	testCases := []struct {
		name        string
		strategy    oauth2.SessionStateStrategy
		scopes      []string
		redirectURI string
		expected    bool
	}{
		{"ShouldSetTheSessionState", testSessionStateStrategy{state: "opuas-1", ok: true}, []string{consts.ScopeOpenID}, "https://rp.example.com/cb", true},
		{"ShouldNotSetWithoutAStrategy", nil, []string{consts.ScopeOpenID}, "https://rp.example.com/cb", false},
		{"ShouldNotSetWithoutTheOpenIDScope", testSessionStateStrategy{state: "opuas-1", ok: true}, []string{"profile"}, "https://rp.example.com/cb", false},
		{"ShouldNotSetWithoutAUserAgentState", testSessionStateStrategy{}, []string{consts.ScopeOpenID}, "https://rp.example.com/cb", false},
		{"ShouldNotSetForARedirectURIWithoutAnOrigin", testSessionStateStrategy{state: "opuas-1", ok: true}, []string{consts.ScopeOpenID}, "com.example.app:/cb", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &oauth2.SessionStateResponseModeParameterHandler{Config: &oauth2.Config{SessionStateStrategy: tc.strategy}}

			request := oauth2.NewAuthorizeRequest()
			request.Client = &oauth2.DefaultClient{ID: "client-1"}
			request.RequestedScope = tc.scopes

			var err error

			request.RedirectURI, err = url.Parse(tc.redirectURI)
			require.NoError(t, err)

			parameters := url.Values{}

			handler.WriteParameters(t.Context(), request, parameters)

			if !tc.expected {
				assert.False(t, parameters.Has(consts.FormParameterSessionState))

				return
			}

			assert.True(t, oauth2.VerifySessionState("client-1", "https://rp.example.com", "opuas-1", parameters.Get(consts.FormParameterSessionState)))
		})
	}
}

func TestSessionStateResponseModeParameterHandlerWriteParametersWithoutRequest(t *testing.T) {
	handler := &oauth2.SessionStateResponseModeParameterHandler{Config: &oauth2.Config{SessionStateStrategy: testSessionStateStrategy{state: "opuas-1", ok: true}}}

	parameters := url.Values{}

	handler.WriteParameters(t.Context(), nil, parameters)
	handler.WriteParameters(t.Context(), oauth2.NewAuthorizeRequest(), parameters)

	(&oauth2.SessionStateResponseModeParameterHandler{}).WriteParameters(t.Context(), oauth2.NewAuthorizeRequest(), parameters)

	assert.Empty(t, parameters)
}

func TestSessionStateResponseModeParameterHandlerResponseModes(t *testing.T) {
	modes := (&oauth2.SessionStateResponseModeParameterHandler{}).ResponseModes()

	testCases := []struct {
		name string
		mode oauth2.ResponseModeType
	}{
		{"ShouldSupportDefault", oauth2.ResponseModeDefault},
		{"ShouldSupportQuery", oauth2.ResponseModeQuery},
		{"ShouldSupportFragment", oauth2.ResponseModeFragment},
		{"ShouldSupportFormPost", oauth2.ResponseModeFormPost},
		{"ShouldSupportQueryJWT", oauth2.ResponseModeQueryJWT},
		{"ShouldSupportFragmentJWT", oauth2.ResponseModeFragmentJWT},
		{"ShouldSupportFormPostJWT", oauth2.ResponseModeFormPostJWT},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.True(t, modes.Has(tc.mode))
		})
	}
}

func TestValidateCheckSessionOrigin(t *testing.T) {
	store := storage.NewMemoryStore()
	store.Clients["client-1"] = &oauth2.DefaultClient{ID: "client-1", RedirectURIs: []string{"https://rp.example.com:443/cb", "https://app.example.com:8443/cb", "com.example.app:/cb"}}

	provider := &oauth2.Fosite{Store: store, Config: &oauth2.Config{}}

	testCases := []struct {
		name     string
		clientID string
		origin   string
		err      string
		unknown  bool
	}{
		{name: "ShouldAllowTheOriginOfARedirectURI", clientID: "client-1", origin: "https://rp.example.com"},
		{name: "ShouldAllowTheOriginOfAnotherRedirectURI", clientID: "client-1", origin: "https://app.example.com:8443"},
		{name: "ShouldRejectAnotherHost", clientID: "client-1", origin: "https://attacker.example.com", err: "The origin 'https://attacker.example.com' is not an origin of a redirect URI of the OAuth 2.0 Client."},
		{name: "ShouldRejectAnotherPort", clientID: "client-1", origin: "https://rp.example.com:8443", err: "The origin 'https://rp.example.com:8443' is not an origin of a redirect URI of the OAuth 2.0 Client."},
		{name: "ShouldRejectAnotherScheme", clientID: "client-1", origin: "http://rp.example.com", err: "The origin 'http://rp.example.com' is not an origin of a redirect URI of the OAuth 2.0 Client."},
		{name: "ShouldRejectAnOpaqueOrigin", clientID: "client-1", origin: "null", err: "The origin 'null' is not a serialized origin."},
		{name: "ShouldRejectAPath", clientID: "client-1", origin: "https://rp.example.com/", err: "The origin 'https://rp.example.com/' is not a serialized origin."},
		{name: "ShouldRejectTheDefaultPort", clientID: "client-1", origin: "https://rp.example.com:443", err: "The origin 'https://rp.example.com:443' is not a serialized origin."},
		{name: "ShouldRejectAnUppercaseHost", clientID: "client-1", origin: "https://RP.example.com", err: "The origin 'https://RP.example.com' is not a serialized origin."},
		{name: "ShouldRejectUserInfo", clientID: "client-1", origin: "https://user@rp.example.com", err: "The origin 'https://user@rp.example.com' is not a serialized origin."},
		{name: "ShouldRejectAnUnknownClient", clientID: "client-2", origin: "https://rp.example.com", unknown: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := provider.ValidateCheckSessionOrigin(t.Context(), tc.clientID, tc.origin)

			switch {
			case tc.unknown:
				assert.ErrorIs(t, err, oauth2.ErrInvalidClient)
			case tc.err == "":
				assert.NoError(t, err)
			default:
				require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
				assert.Equal(t, tc.err, oauth2.ErrorToRFC6749Error(err).HintField)
			}
		})
	}
}

func TestValidateCheckSessionOriginClientLookup(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectAClientWhichIsNotFound", oauth2.ErrNotFound, oauth2.ErrInvalidClient},
		{"ShouldRejectAClientTheStoreRejects", oauth2.ErrInvalidClient, oauth2.ErrInvalidClient},
		{"ShouldPassThroughATemporaryFailure", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("connection reset"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := mock.NewMockStorage(gomock.NewController(t))
			store.EXPECT().GetClient(gomock.Any(), "client-1").Return(nil, tc.have)

			err := (&oauth2.Fosite{Store: store, Config: &oauth2.Config{}}).ValidateCheckSessionOrigin(t.Context(), "client-1", "https://rp.example.com")

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", err)
		})
	}
}

func TestWriteCheckSessionIFrame(t *testing.T) {
	t.Run("ShouldRenderTheDefaultTemplate", func(t *testing.T) {
		provider := &oauth2.Fosite{Config: &oauth2.Config{}}

		rw := httptest.NewRecorder()

		provider.WriteCheckSessionIFrame(t.Context(), rw, oauth2.CheckSessionIFrameData{
			UserAgentStateCookieName: `op_state";alert(1);"</script>`,
			OriginValidationURL:      "https://as.example.com/check_session/origin",
			ScriptNonce:              "nonce-1",
		})

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, consts.ContentTypeTextHTML, rw.Header().Get(consts.HeaderContentType))
		assert.Equal(t, consts.CacheControlNoStore, rw.Header().Get(consts.HeaderCacheControl))
		assert.Empty(t, rw.Header().Get("X-Frame-Options"))

		body := rw.Body.String()

		assert.Contains(t, body, `<script nonce="nonce-1">`)
		assert.Contains(t, body, `var cookieName = "op_state\";alert(1);\"\u003c/script\u003e";`)
		assert.Contains(t, body, `var originValidationURL = "https://as.example.com/check_session/origin";`)
		assert.Equal(t, 1, strings.Count(body, "</script>"))
	})

	t.Run("ShouldOmitAnEmptyNonce", func(t *testing.T) {
		provider := &oauth2.Fosite{Config: &oauth2.Config{}}

		rw := httptest.NewRecorder()

		provider.WriteCheckSessionIFrame(t.Context(), rw, oauth2.CheckSessionIFrameData{UserAgentStateCookieName: "op_state"})

		assert.Contains(t, rw.Body.String(), "<script>")
	})

	t.Run("ShouldRenderTheConfiguredTemplate", func(t *testing.T) {
		provider := &oauth2.Fosite{Config: &oauth2.Config{CheckSessionIFrameHTMLTemplate: template.Must(template.New("custom").Parse(`custom {{ .UserAgentStateCookieName }}`))}}

		rw := httptest.NewRecorder()

		provider.WriteCheckSessionIFrame(t.Context(), rw, oauth2.CheckSessionIFrameData{UserAgentStateCookieName: "op_state"})

		assert.Equal(t, "custom op_state", rw.Body.String())
	})

	t.Run("ShouldFailWhenTheTemplateFails", func(t *testing.T) {
		provider := &oauth2.Fosite{Config: &oauth2.Config{CheckSessionIFrameHTMLTemplate: template.Must(template.New("custom").Parse(`{{ .Missing }}`))}}

		rw := httptest.NewRecorder()

		provider.WriteCheckSessionIFrame(t.Context(), rw, oauth2.CheckSessionIFrameData{})

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
	})
}

type testSessionStateStrategy struct {
	state string
	ok    bool
}

func (s testSessionStateStrategy) GetUserAgentState(_ context.Context, _ oauth2.AuthorizeRequester) (state string, ok bool) {
	return s.state, s.ok
}
