// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

// OpenID Connect Session Management 1.0 Section 2.
func TestComposeReturnsTheSessionStateAuthorizationResponseParameter(t *testing.T) {
	const (
		issuer      = "https://as.example.com"
		clientID    = "session-client"
		redirectURI = "https://client.example.com:443/callback"
		origin      = "https://client.example.com"
		state       = "user-agent-state"
	)

	testCases := []struct {
		name     string
		strategy oauth2.SessionStateStrategy
		scope    string
		err      error
		expected bool
	}{
		{"ShouldReturnTheSessionStateInTheAuthenticationResponse", sessionStateStrategy(state), consts.ScopeOpenID, nil, true},
		{"ShouldReturnTheSessionStateInTheAuthenticationErrorResponse", sessionStateStrategy(state), consts.ScopeOpenID, oauth2.ErrAccessDenied, true},
		{"ShouldNotReturnTheSessionStateWithoutAStrategy", nil, consts.ScopeOpenID, nil, false},
		{"ShouldNotReturnTheSessionStateForAnOAuth2Request", sessionStateStrategy(state), "profile", nil, false},
		{"ShouldNotReturnTheSessionStateForAnOAuth2ErrorResponse", sessionStateStrategy(state), "profile", oauth2.ErrAccessDenied, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{
				Issuer:                                issuer,
				GlobalSecret:                          []byte("some-cool-secret-that-is-32bytes"),
				RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b"),
				SessionStateStrategy:                  tc.strategy,
			}

			store := storage.NewMemoryStore()
			store.Clients[clientID] = &oauth2.DefaultClient{
				ID:            clientID,
				Public:        true,
				RedirectURIs:  []string{redirectURI},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
				GrantTypes:    []string{consts.GrantTypeAuthorizationCode},
				Scopes:        []string{consts.ScopeOpenID, "profile"},
			}

			provider := ComposeAllEnabled(config, store, gen.MustRSAKey())

			sum := sha256.Sum256([]byte(rand.Text() + rand.Text()))

			form := url.Values{
				consts.FormParameterClientID:            {clientID},
				consts.FormParameterResponseType:        {consts.ResponseTypeAuthorizationCodeFlow},
				consts.FormParameterRedirectURI:         {redirectURI},
				consts.FormParameterScope:               {tc.scope},
				consts.FormParameterState:               {"abcdefghijklmnop"},
				consts.FormParameterNonce:               {"abcdefghijklmnop"},
				consts.FormParameterCodeChallenge:       {base64.RawURLEncoding.EncodeToString(sum[:])},
				consts.FormParameterCodeChallengeMethod: {consts.PKCEChallengeMethodSHA256},
			}

			requester, err := provider.NewAuthorizeRequest(context.Background(), httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+form.Encode(), nil))
			require.NoError(t, err)

			rw := httptest.NewRecorder()

			if tc.err != nil {
				provider.WriteAuthorizeError(context.Background(), rw, requester, tc.err)
			} else {
				requester.GrantScope(tc.scope)

				responder, err := provider.NewAuthorizeResponse(context.Background(), requester, &openid.DefaultSession{Subject: "peter", Claims: &jwt.IDTokenClaims{Subject: "peter"}, Headers: &jwt.Headers{}})
				require.NoError(t, err)

				provider.WriteAuthorizeResponse(context.Background(), rw, requester, responder)
			}

			location, err := url.Parse(rw.Header().Get(consts.HeaderLocation))
			require.NoError(t, err)

			query := location.Query()

			if tc.err != nil {
				assert.Equal(t, "access_denied", query.Get(consts.FormParameterError))
			} else {
				assert.NotEmpty(t, query.Get(consts.FormParameterAuthorizationCode))
			}

			if !tc.expected {
				assert.False(t, query.Has(consts.FormParameterSessionState))

				return
			}

			assert.True(t, oauth2.VerifySessionState(clientID, origin, state, query.Get(consts.FormParameterSessionState)))
		})
	}
}

func TestComposeRegistersTheSessionStateAuthorizationResponseParameterHandlerOnce(t *testing.T) {
	config := &oauth2.Config{GlobalSecret: []byte("some-cool-secret-that-is-32bytes")}
	config.ResponseModeParameterHandlers.Append(&oauth2.SessionStateResponseModeParameterHandler{Config: config})

	_ = Compose(config, storage.NewMemoryStore(), NewOAuth2HMACStrategy(config), OAuth2AuthorizeExplicitFactory)

	var count int

	for _, handler := range config.ResponseModeParameterHandlers {
		if _, ok := handler.(*oauth2.SessionStateResponseModeParameterHandler); ok {
			count++
		}
	}

	assert.Equal(t, 1, count)
}

type sessionStateStrategy string

func (s sessionStateStrategy) GetUserAgentState(_ context.Context, _ oauth2.AuthorizeRequester) (state string, ok bool) {
	return string(s), true
}
