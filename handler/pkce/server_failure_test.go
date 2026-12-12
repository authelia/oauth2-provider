// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package pkce

import (
	"errors"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestHandlerAuthorizeEndpointChallengeStoreOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectAReusedChallenge", oauth2.ErrPKCEChallengeReused, oauth2.ErrInvalidRequest},
		{"ShouldPassThroughAFailureWrappingAReusedChallenge", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrPKCEChallengeReused), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("bad connection"), oauth2.ErrServerError},
		{"ShouldReportAnotherRejectionAsAServerError", oauth2.ErrInvalidGrant, oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			store := mock.NewMockPKCERequestStorage(ctrl)

			store.EXPECT().SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).Return(tc.have)

			config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"), EnablePKCEPlainChallengeMethod: true}

			handler := &Handler{AuthorizeCodeStrategy: hoauth2.NewCoreStrategy(config, "authelia_%s_", nil), Storage: store, Config: config}

			responder := oauth2.NewAuthorizeResponse()

			responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

			request := &oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			}

			err := handler.HandleAuthorizeEndpointRequest(t.Context(), request, responder)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
		})
	}
}

func TestHandlerTokenEndpointSessionStoreOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldRejectWhenNotFound", oauth2.ErrNotFound, oauth2.ErrInvalidRequest},
		{"ShouldPassThroughAFailureWrappingNotFound", oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound), oauth2.ErrTemporarilyUnavailable},
		{"ShouldPassThroughARateLimit", oauth2.ErrTooManyRequests, oauth2.ErrTooManyRequests},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("bad connection"), oauth2.ErrServerError},
		{"ShouldReportAnotherRejectionAsAServerError", oauth2.ErrInvalidRequest, oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			store := mock.NewMockPKCERequestStorage(ctrl)

			store.EXPECT().GetPKCERequestSession(t.Context(), "sig", gomock.Any()).Return(nil, tc.have)

			config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"), EnforcePKCE: true}

			handler := &Handler{AuthorizeCodeStrategy: hoauth2.NewCoreStrategy(config, "authelia_%s_", nil), Storage: store, Config: config}

			request := &oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abc123"},
					},
				},
			}

			err := handler.HandleTokenEndpointRequest(t.Context(), request)

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
		})
	}
}
