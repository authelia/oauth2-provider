// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestAuthorizeRequestFromPARRevalidatesFAPI1SecurityProfile(t *testing.T) {
	const requestURI = "urn:ietf:params:oauth:request_uri:fapi1"

	testCases := []struct {
		name  string
		state string
		err   error
	}{
		{name: "ShouldRejectARequestPushedWithoutState", err: ErrInvalidRequest},
		{name: "ShouldPassARequestPushedWithState", state: "strong-enough-state"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			redirect, _ := url.Parse("https://client.example.com/cb")

			pushed := &DefaultClient{
				ID:            "foo",
				RedirectURIs:  []string{"https://client.example.com/cb"},
				Scopes:        []string{"foo"},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
			}

			current := &DefaultRegisteredClient{DefaultClient: pushed, FAPI1SecurityProfile: FAPI1SecurityProfileBaseline}

			par := NewAuthorizeRequest()
			par.Client = pushed
			par.Session = &DefaultSession{ExpiresAt: map[TokenType]time.Time{PushedAuthorizeRequestContext: time.Now().Add(time.Hour)}}
			par.State = tc.state
			par.RedirectURI = redirect
			par.ResponseTypes = []string{consts.ResponseTypeAuthorizationCodeFlow}
			par.RequestedScope = []string{"foo"}
			par.Form = url.Values{
				consts.FormParameterRedirectURI:  {"https://client.example.com/cb"},
				consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
				consts.FormParameterScope:        {"foo"},
			}

			if tc.state != "" {
				par.Form.Set(consts.FormParameterState, tc.state)
			}

			ctrl := gomock.NewController(t)

			store := mock.NewMockStorage(ctrl)
			store.EXPECT().GetClient(gomock.Any(), "foo").Return(current, nil)

			storePAR := mock.NewMockPARStorage(ctrl)
			storePAR.EXPECT().GetPARSession(gomock.Any(), requestURI).Return(par, nil)
			storePAR.EXPECT().DeletePARSession(gomock.Any(), requestURI).Return(nil)

			provider := &Fosite{
				Store:  &parStorage{MockStorage: store, MockPARStorage: storePAR},
				Config: &Config{ScopeStrategy: ExactScopeStrategy, AudienceStrategy: DefaultAudienceStrategy},
			}

			query := url.Values{
				consts.FormParameterRequestURI: {requestURI},
				consts.FormParameterClientID:   {"foo"},
			}

			_, err := provider.NewAuthorizeRequest(context.Background(), &http.Request{Header: http.Header{}, Method: http.MethodGet, URL: &url.URL{RawQuery: query.Encode()}})

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)

				return
			}

			assert.NoError(t, ErrorToDebugRFC6749Error(err))
		})
	}
}
