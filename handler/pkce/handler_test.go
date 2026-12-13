// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package pkce

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestHandlerCodeChallengeMethodsSupported(t *testing.T) {
	config := &oauth2.Config{}
	h := &Handler{Config: config}

	assert.Equal(t, []string{consts.PKCEChallengeMethodSHA256}, h.CodeChallengeMethodsSupported(context.Background()))

	config.EnablePKCEPlainChallengeMethod = true

	assert.Equal(t, []string{consts.PKCEChallengeMethodSHA256, consts.PKCEChallengeMethodPlain}, h.CodeChallengeMethodsSupported(context.Background()))
}

func TestHandler_HandleAuthorizeEndpointRequest(t *testing.T) {
	testCases := []struct {
		name      string
		requester oauth2.AuthorizeRequester
		strategy  hoauth2.AuthorizeCodeStrategy
		setup     func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder)
		err       error
		expected  string
	}{
		{
			"ShouldPassNotAuthorizationCodeFlow",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeNone},
				Request: oauth2.Request{
					Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   nil,
				},
			},
			nil,
			nil,
			nil,
			"",
		},
		{
			"ShouldPassNoPKCE",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   nil,
				},
			},
			nil,
			nil,
			nil,
			"",
		},
		{
			"ShouldFailNoPKCEWithoutClient",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: nil,
					Form:   nil,
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
			},
			oauth2.ErrServerError,
			"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. The client for the request wasn't properly loaded.",
		},
		{
			"ShouldFailNoPKCEButRequiredForClient",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: true, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   nil,
				},
			},
			nil,
			nil,
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The client with id 'test' is registered in a way that enforces PKCE.",
		},
		{
			"ShouldFailWithoutChallengeWithMethodButRequired",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   url.Values{consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256}},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnforcePKCE = true
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all clients.",
		},
		{
			"ShouldFailMethodWithoutChallenge",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   url.Values{consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256}},
				},
			},
			nil,
			nil,
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Make sure that the various parameters are correct, be aware of case sensitivity and trim your parameters. Make sure that the client you are using has exactly whitelisted the redirect_uri you specified. The client requested PKCE but no challenge was provided in the authorize request.",
		},
		{
			"ShouldFailNoPKCEButRequiredForPublicClient",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Form:   nil,
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all public client type clients and the 'test' client is using the public client type.",
		},
		{
			"ShouldPassNoPKCEPublicClientWhenAllowed",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Form:   nil,
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.AllowPublicClientsWithoutPKCE = true
			},
			nil,
			"",
		},
		{
			"ShouldPassNoPKCEConfidentialClient",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form:   nil,
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
			},
			nil,
			"",
		},
		{
			"ShouldFailPKCEPlainWhenNotPermitted",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			nil,
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'plain', but the authorization server policy does not allow method 'plain' and requires method 'S256'. The authorization server is configured in a way that enforces the 'S256' PKCE 'code_challenge_method' for all clients.",
		},
		{
			"ShouldFailLoadedAfterAuthorizeCodeHandler",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true
			},
			oauth2.ErrServerError,
			"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. The PKCE handler must be loaded after the authorize code handler.",
		},
		{
			"ShouldPassMethodPlain",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldPassMethodS256",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: true, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: "S256", DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = false
				config.EnforcePKCE = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldPassMethodPlainWithClientEnforce",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: true, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true
				config.EnforcePKCE = false

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldFailUnknownMethod",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{"S252"},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true
				config.EnforcePKCE = false

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with a 'code_challenge_method' value the authorization server doesn't know how to handle, try 'S256' instead. Authorization was requested with 'code_challenge_method' value 'S252'.",
		},
		{
			"ShouldFailMethodS255WhenPlainEnforce",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: true, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true
				config.EnforcePKCE = false

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'S256', but the authorization server policy does not allow method 'S256' and requires method 'plain'. The registered client with id 'test' is configured in a way that enforces the use of 'code_challenge_method' with a value of 'plain' but the authorization request included method 'S256'.",
		},
		{
			"ShouldPassMethodEmptyWhenPlainEnforce",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: true, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallenge: []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true
				config.EnforcePKCE = false

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldFailStoreError",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{testChallengeS256},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123.sig")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(fmt.Errorf("bad connection")),
				)
			},
			oauth2.ErrServerError,
			"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Error occurred attempting create PKCE request session: bad connection.",
		},
		{
			"ShouldFailChallengeTooShort",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{"abc123456"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code challenge must be at least 43 characters.",
		},
		{
			"ShouldFailChallengeTooLong",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{strings.Repeat("a", 129)},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code challenge must be no more than 128 characters.",
		},
		{
			"ShouldFailChallengeInvalidCharacters",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{strings.Repeat("a", 42) + "+"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code challenge must only contain [a-Z], [0-9], '-', '.', '_', '~'.",
		},
		{
			"ShouldFailChallengeS256WrongLength",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
						consts.FormParameterCodeChallenge:       []string{strings.Repeat("a", 44)},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			testErrChallengeS256Syntax,
		},
		{
			"ShouldFailChallengeS256NotBase64URL",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
						consts.FormParameterCodeChallenge:       []string{strings.Repeat("a", 42) + "."},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			testErrChallengeS256Syntax,
		},
		{
			"ShouldFailChallengeS256NonCanonical",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
						consts.FormParameterCodeChallenge:       []string{"X_rhBVULlQ_7LU7Cv25I6ouGvJQLtum1M-Fjw0f24hJ"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")
			},
			oauth2.ErrInvalidRequest,
			testErrChallengeS256Syntax,
		},
		{
			"ShouldPassChallengeMaximumLength",
			&oauth2.AuthorizeRequest{
				ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
				Request: oauth2.Request{
					Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Form: url.Values{
						consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
						consts.FormParameterCodeChallenge:       []string{strings.Repeat("a", 128)},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage, responder oauth2.AuthorizeResponder) {
				config.EnablePKCEPlainChallengeMethod = true

				responder.AddParameter(consts.FormParameterAuthorizationCode, "abc123")

				gomock.InOrder(
					store.
						EXPECT().
						SetPKCEChallengeUsed(t.Context(), gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil),
					store.
						EXPECT().
						CreatePKCERequestSession(t.Context(), gomock.Any(), gomock.Any()).
						Return(nil),
				)
			},
			nil,
			"",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			defer ctrl.Finish()

			store := mock.NewMockPKCERequestStorage(ctrl)

			config := &oauth2.Config{
				GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"),
			}

			responder := oauth2.NewAuthorizeResponse()

			if tc.setup != nil {
				tc.setup(t, config, store, responder)
			}

			var strategy hoauth2.AuthorizeCodeStrategy

			if tc.strategy == nil {
				strategy = hoauth2.NewCoreStrategy(config, "authelia_%s_", nil)
			} else {
				strategy = tc.strategy
			}

			handler := &Handler{
				AuthorizeCodeStrategy: strategy,
				Storage:               store,
				Config:                config,
			}

			err := handler.HandleAuthorizeEndpointRequest(t.Context(), tc.requester, responder)

			if len(tc.expected) == 0 && tc.err == nil {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			} else {
				require.NotNil(t, err)
				assert.EqualError(t, err, tc.err.Error())
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
			}
		})
	}
}

func TestHandler_HandleTokenEndpointRequest(t *testing.T) {
	testCases := []struct {
		name      string
		requester oauth2.AccessRequester
		strategy  hoauth2.AuthorizeCodeStrategy
		setup     func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage)
		err       error
		expected  string
	}{
		{
			"ShouldFailNotResponsible",
			&oauth2.AccessRequest{
				Request: oauth2.Request{
					Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Form:   nil,
				},
			},
			nil,
			nil,
			oauth2.ErrUnknownRequest,
			"The handler is not responsible for this request.",
		},
		{
			"ShouldPassNoPKCE",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(nil, oauth2.ErrNotFound),
				)
			},
			nil,
			"",
		},
		{
			"ShouldFailNoPKCESessionWithPKCEEnforced",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(nil, oauth2.ErrNotFound),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_verifier' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all clients.",
		},
		{
			"ShouldFailNoPKCESessionWithPKCEVerifier",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abc123"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(nil, oauth2.ErrNotFound),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code verifier was provided but the code challenge was absent from the authorization request.",
		},
		{
			"ShouldFailStorageGetError",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abc123"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(nil, errors.New("bad connection")),
				)
			},
			oauth2.ErrServerError,
			"The authorization server encountered an unexpected condition that prevented it from fulfilling the request. Error occurred attempting to get the PKCE request session: bad connection.",
		},
		{
			"ShouldFailMissingOriginalCodeChallenge",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abc123"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all clients.",
		},
		{
			"ShouldPassSessionExistsButNoValues",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.AllowPublicClientsWithoutPKCE = true
				config.EnforcePKCE = false

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{}, nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldFailClientRequiresPKCE",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: true, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = false
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The client with id 'test' is registered in a way that enforces PKCE.",
		},
		{
			"ShouldFailClientRequiresPKCEInPKCESession",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = false
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: true, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The client with id 'test' is registered in a way that enforces PKCE.",
		},
		{
			"ShouldFailServerRequiresPKCEForPublicClient",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all public client type clients and the 'test' client is using the public client type.",
		},
		{
			"ShouldFailServerRequiresPKCEForPublicClientInPKCESession",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test", Public: false}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all public client type clients and the 'test' client is using the public client type.",
		},
		{
			"ShouldFailServerRequiresPKCE",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnforcePKCE = true
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all clients.",
		},
		{
			"ShouldFailServerRequiresPKCEPublicClient",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Clients must include a 'code_challenge' when performing the authorize code flow, but it is missing. The authorization server is configured in a way that enforces PKCE for all public client type clients and the 'test' client is using the public client type.",
		},
		{
			"ShouldFailVerifierTooShort",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"short"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.AllowPublicClientsWithoutPKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidGrant,
			"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The PKCE code verifier must be at least 43 characters.",
		},
		{
			"ShouldFailVerifierTooLong",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.AllowPublicClientsWithoutPKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidGrant,
			"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The PKCE code verifier must be no more than 128 characters.",
		},
		{
			"ShouldFailVerifierBuNoCode",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.AllowPublicClientsWithoutPKCE = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code verifier was provided but the code challenge was absent from the authorization request.",
		},
		{
			"ShouldFailVerifierInvalidValues",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"example"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidGrant,
			"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The PKCE code verifier must only contain [a-Z], [0-9], '-', '.', '_', '~'.",
		},
		{
			"ShouldFailMethodPlainImplicit",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
							Form: url.Values{
								consts.FormParameterCodeChallenge: []string{"example"},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'plain', but the authorization server policy does not allow method 'plain' and requires method 'S256'. The authorization server is configured in a way that enforces the 'S256' PKCE 'code_challenge_method' for all clients.",
		},
		{
			"ShouldFailMethodPlainExplicit",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"example"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'plain', but the authorization server policy does not allow method 'plain' and requires method 'S256'. The authorization server is configured in a way that enforces the 'S256' PKCE 'code_challenge_method' for all clients.",
		},
		{
			"ShouldFailMethodNoneExplicit",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"example"},
								consts.FormParameterCodeChallengeMethod: []string{"nope"},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with a 'code_challenge_method' value the authorization server doesn't know how to handle, try 'S256' instead. Authorization was requested with 'code_challenge_method' value 'nope'.",
		},
		{
			"ShouldFailMethodS256ClientRequiresPlain",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test"}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"example"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'S256', but the authorization server policy does not allow method 'S256' and requires method 'plain'. The registered client with id 'test' is configured in a way that enforces the use of 'code_challenge_method' with a value of 'plain' but the authorization request included method 'S256'.",
		},
		{
			"ShouldFailMethodS256ClientRequiresNone",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: false, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9@@"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"example"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidRequest,
			"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with 'code_challenge_method' value 'S256', but the authorization server policy does not allow method 'S256' and requires method 'plain'. The registered client with id 'test' is configured in a way that enforces the use of 'code_challenge_method' with a value of 'plain' but the authorization request included method 'S256'.",
		},
		{
			"ShouldPassMethodPlainImplicit",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnablePKCEPlainChallengeMethod = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge: []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
							},
						}, nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldPassMethodPlainExplicit",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnablePKCEPlainChallengeMethod = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodPlain},
							},
						}, nil),
				)
			},
			nil,
			"",
		},
		{
			"ShouldFailMethodPlainNoMatch",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc1"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnablePKCEPlainChallengeMethod = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, EnforcePKCEChallengeMethod: true, PKCEChallengeMethod: consts.PKCEChallengeMethodPlain, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge: []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidGrant,
			"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The PKCE code challenge did not match the code verifier.",
		},
		{
			"ShouldFailMethodS256NoMatch",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc1"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnablePKCEPlainChallengeMethod = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc9"},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
							},
						}, nil),
				)
			},
			oauth2.ErrInvalidGrant,
			"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client. The PKCE code challenge did not match the code verifier.",
		},
		{
			"ShouldPassS256Match",
			&oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
					Session: &oauth2.DefaultSession{},
					Form: url.Values{
						consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"},
						consts.FormParameterCodeVerifier:      []string{"abcabcabc9abcabcabc9abcabcabc9abcabcabc9abcabcabc1"},
					},
				},
			},
			nil,
			func(t *testing.T, config *oauth2.Config, store *mock.MockPKCERequestStorage) {
				config.EnablePKCEPlainChallengeMethod = true

				gomock.InOrder(
					store.
						EXPECT().
						GetPKCERequestSession(t.Context(), "sig", gomock.Any()).
						Return(&oauth2.Request{
							Client: &TestPKCEClient{EnforcePKCE: false, DefaultClient: &oauth2.DefaultClient{ID: "test", Public: true}},
							Form: url.Values{
								consts.FormParameterCodeChallenge:       []string{testChallengeS256},
								consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
							},
						}, nil),
				)
			},
			nil,
			"",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			defer ctrl.Finish()

			store := mock.NewMockPKCERequestStorage(ctrl)

			config := &oauth2.Config{
				GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"),
			}

			if tc.setup != nil {
				tc.setup(t, config, store)
			}

			var strategy hoauth2.AuthorizeCodeStrategy

			if tc.strategy == nil {
				strategy = hoauth2.NewCoreStrategy(config, "authelia_%s_", nil)
			} else {
				strategy = tc.strategy
			}

			handler := &Handler{
				AuthorizeCodeStrategy: strategy,
				Storage:               store,
				Config:                config,
			}

			err := handler.HandleTokenEndpointRequest(t.Context(), tc.requester)

			if len(tc.expected) == 0 && tc.err == nil {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			} else {
				require.NotNil(t, err)
				assert.EqualError(t, err, tc.err.Error())
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
			}
		})
	}
}

func TestMiscellaneous(t *testing.T) {
	ctrl := gomock.NewController(t)

	defer ctrl.Finish()

	store := mock.NewMockPKCERequestStorage(ctrl)

	config := &oauth2.Config{
		GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"),
	}

	strategy := hoauth2.NewCoreStrategy(config, "authelia_%s_", nil)

	handler := &Handler{
		AuthorizeCodeStrategy: strategy,
		Storage:               store,
		Config:                config,
	}

	assert.False(t, handler.CanSkipClientAuth(t.Context(), oauth2.NewAccessRequest(&oauth2.DefaultSession{})))
	assert.ErrorIs(t, handler.PopulateTokenEndpointResponse(t.Context(), oauth2.NewAccessRequest(&oauth2.DefaultSession{}), oauth2.NewAccessResponse()), oauth2.ErrUnknownRequest)
}

func TestHandler_PopulateTokenEndpointResponse(t *testing.T) {
	testCases := []struct {
		name     string
		setup    func(t *testing.T, store *mock.MockPKCERequestStorage)
		expected string
	}{
		{
			"ShouldDeletePKCERequestSession",
			func(t *testing.T, store *mock.MockPKCERequestStorage) {
				store.EXPECT().DeletePKCERequestSession(t.Context(), "sig").Return(nil)
			},
			"",
		},
		{
			"ShouldPassPKCERequestSessionNotFound",
			func(t *testing.T, store *mock.MockPKCERequestStorage) {
				store.EXPECT().DeletePKCERequestSession(t.Context(), "sig").Return(oauth2.ErrNotFound)
			},
			"",
		},
		{
			"ShouldPassStorageDeleteError",
			func(t *testing.T, store *mock.MockPKCERequestStorage) {
				store.EXPECT().DeletePKCERequestSession(t.Context(), "sig").Return(errors.New("bad connection"))
			},
			"",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			store := mock.NewMockPKCERequestStorage(ctrl)
			config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo")}

			tc.setup(t, store)

			handler := &Handler{
				AuthorizeCodeStrategy: hoauth2.NewCoreStrategy(config, "authelia_%s_", nil),
				Storage:               store,
				Config:                config,
			}

			requester := &oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Form: url.Values{consts.FormParameterAuthorizationCode: []string{"authelia_ac_abc123.sig"}},
				},
			}

			err := handler.PopulateTokenEndpointResponse(t.Context(), requester, oauth2.NewAccessResponse())

			if tc.expected == "" {
				assert.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			} else {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
			}
		})
	}
}

func TestPKCERequestSessionSurvivesAFailedTokenRequest(t *testing.T) {
	config := &oauth2.Config{
		GlobalSecret:          []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
		AccessTokenLifespan:   time.Hour,
		AuthorizeCodeLifespan: time.Minute,
		ScopeStrategy:         oauth2.HierarchicScopeStrategy,
		AudienceStrategy:      oauth2.DefaultAudienceStrategy,
	}

	store := storage.NewMemoryStore()
	client := &oauth2.DefaultClient{ID: "app", Public: true, GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode}}
	store.Clients[client.ID] = client

	strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	config.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{
		&hoauth2.AuthorizeExplicitGrantHandler{
			CoreStorage:            store,
			TokenRevocationStorage: store,
			AuthorizeCodeStrategy:  strategy,
			AccessTokenStrategy:    strategy,
			RefreshTokenStrategy:   strategy,
			Config:                 config,
		},
		&Handler{AuthorizeCodeStrategy: strategy, Storage: store, Config: config},
	}
	config.TokenEndpointBindingHandlers = oauth2.TokenEndpointBindingHandlers{&failOnceBindingHandler{}}

	provider := oauth2.New(store, config)

	verifier := strings.Repeat("a", 50)
	sum := sha256.Sum256([]byte(verifier))

	code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
	require.NoError(t, err)

	authorizeRequest := &oauth2.AuthorizeRequest{
		Request: oauth2.Request{
			ID:     "req-id",
			Client: client,
			Form: url.Values{
				consts.FormParameterCodeChallenge:       {base64.RawURLEncoding.EncodeToString(sum[:])},
				consts.FormParameterCodeChallengeMethod: {consts.PKCEChallengeMethodSHA256},
			},
			Session:     &oauth2.DefaultSession{},
			RequestedAt: time.Now().UTC(),
		},
	}

	require.NoError(t, store.CreateAuthorizeCodeSession(t.Context(), signature, authorizeRequest))
	require.NoError(t, store.CreatePKCERequestSession(t.Context(), signature, authorizeRequest))

	post := func(verifier string) (oauth2.AccessRequester, error) {
		form := url.Values{
			consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
			consts.FormParameterAuthorizationCode: {code},
			consts.FormParameterClientID:          {client.ID},
		}

		if verifier != "" {
			form.Set(consts.FormParameterCodeVerifier, verifier)
		}

		r := httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(form.Encode()))
		r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

		return provider.NewAccessRequest(t.Context(), r, &oauth2.DefaultSession{})
	}

	// RFC 9449 Section 8: the client retries with a nonce.
	_, err = post(verifier)
	require.ErrorIs(t, err, oauth2.ErrUseDPoPNonce)

	_, err = post("")
	require.ErrorIs(t, err, oauth2.ErrInvalidGrant)

	requester, err := post(verifier)
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

	response, err := provider.NewAccessResponse(t.Context(), requester)
	require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	assert.NotEmpty(t, response.GetAccessToken())

	_, err = store.GetPKCERequestSession(t.Context(), signature, nil)
	assert.ErrorIs(t, err, oauth2.ErrNotFound)
}

func TestHandlerTokenEndpointKeepsTheTokenRequestSession(t *testing.T) {
	stores := map[string]interface {
		Storage
		hoauth2.AuthorizeCodeStorage
	}{
		"MemoryStore":          storage.NewMemoryStore(),
		"HydratingMemoryStore": storage.NewHydratingMemoryStore(),
	}

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			config := &oauth2.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}
			strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")
			client := &oauth2.DefaultClient{ID: "app", Public: true}

			verifier := strings.Repeat("a", 50)
			sum := sha256.Sum256([]byte(verifier))

			code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
			require.NoError(t, err)

			authorized := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			issued := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

			require.NoError(t, store.CreatePKCERequestSession(t.Context(), signature, &oauth2.Request{
				ID:     "req-id",
				Client: client,
				Form: url.Values{
					consts.FormParameterCodeChallenge:       {base64.RawURLEncoding.EncodeToString(sum[:])},
					consts.FormParameterCodeChallengeMethod: {consts.PKCEChallengeMethodSHA256},
				},
				Session: &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: authorized}},
			}))

			session := &oauth2.DefaultSession{Subject: "peter", ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AccessToken: issued}}

			request := &oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  client,
					Session: session,
					Form: url.Values{
						consts.FormParameterAuthorizationCode: {code},
						consts.FormParameterCodeVerifier:      {verifier},
					},
				},
			}

			handler := &Handler{AuthorizeCodeStrategy: strategy, Storage: store, Config: config}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request)))

			assert.Same(t, session, request.GetSession())
			assert.Equal(t, issued, session.GetExpiresAt(oauth2.AccessToken))
		})
	}
}

// RFC 7636 Section 4.6.
func TestHandlerTokenEndpointReportsAMissingVerifier(t *testing.T) {
	testCases := []struct {
		name           string
		invalidRequest bool
		expected       *oauth2.RFC6749Error
	}{
		{name: "ShouldReturnInvalidGrantByDefault", expected: oauth2.ErrInvalidGrant},
		{name: "ShouldReturnInvalidRequestWhenEnabled", invalidRequest: true, expected: oauth2.ErrInvalidRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"), PKCEMissingVerifierInvalidRequest: tc.invalidRequest}
			strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")
			client := &oauth2.DefaultClient{ID: "app", Public: true}
			store := storage.NewMemoryStore()

			code, signature, err := strategy.GenerateAuthorizeCode(t.Context(), nil)
			require.NoError(t, err)

			require.NoError(t, store.CreatePKCERequestSession(t.Context(), signature, &oauth2.Request{
				Client: client,
				Form: url.Values{
					consts.FormParameterCodeChallenge:       {testChallengeS256},
					consts.FormParameterCodeChallengeMethod: {consts.PKCEChallengeMethodSHA256},
				},
				Session: &oauth2.DefaultSession{},
			}))

			request := &oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
				Request: oauth2.Request{
					Client:  client,
					Session: &oauth2.DefaultSession{},
					Form:    url.Values{consts.FormParameterAuthorizationCode: {code}},
				},
			}

			err = (&Handler{AuthorizeCodeStrategy: strategy, Storage: store, Config: config}).HandleTokenEndpointRequest(t.Context(), request)

			require.ErrorIs(t, err, tc.expected)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "The PKCE code verifier is missing, but the authorization request included a code challenge.")
		})
	}
}

func TestHandler_HandleAuthorizeEndpointRequestDetectsReusedChallenges(t *testing.T) {
	const expected = "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code challenge was already used by this client, a new code challenge must be generated for every authorization request. The client with id 'client-a' used a 'code_challenge' value which it used in an earlier authorization request."

	future, past := time.Now().UTC().Add(time.Minute), time.Now().UTC().Add(-time.Minute)

	testCases := []struct {
		name     string
		first    *oauth2.AuthorizeRequest
		firstErr string
		second   *oauth2.AuthorizeRequest
		err      string
	}{
		{
			name:   "ShouldRejectAChallengeTheSameClientUsed",
			first:  newReusedChallengeRequest("client-a", future),
			second: newReusedChallengeRequest("client-a", future),
			err:    expected,
		},
		{
			name:   "ShouldAllowAChallengeAnotherClientUsed",
			first:  newReusedChallengeRequest("client-a", future),
			second: newReusedChallengeRequest("client-b", future),
		},
		{
			name:   "ShouldAllowAChallengeWhoseRecordExpired",
			first:  newReusedChallengeRequest("client-a", past),
			second: newReusedChallengeRequest("client-a", future),
		},
		{
			name: "ShouldNotRecordARejectedRequest",
			first: func() *oauth2.AuthorizeRequest {
				r := newReusedChallengeRequest("client-a", future)
				r.Form.Set(consts.FormParameterCodeChallengeMethod, "unknown")

				return r
			}(),
			firstErr: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Authorization was requested with a 'code_challenge_method' value the authorization server doesn't know how to handle, try 'S256' instead. Authorization was requested with 'code_challenge_method' value 'unknown'.",
			second:   newReusedChallengeRequest("client-a", future),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"), AuthorizeCodeLifespan: time.Minute}
			store := storage.NewMemoryStore()

			handler := &Handler{AuthorizeCodeStrategy: hoauth2.NewCoreStrategy(config, "authelia_%s_", nil), Storage: store, Config: config}

			authorize := func(request *oauth2.AuthorizeRequest) error {
				response := oauth2.NewAuthorizeResponse()
				response.AddParameter(consts.FormParameterAuthorizationCode, "authelia_ac_abc123.sig")

				return oauth2.ErrorToDebugRFC6749Error(handler.HandleAuthorizeEndpointRequest(t.Context(), request, response))
			}

			if tc.firstErr == "" {
				require.NoError(t, authorize(tc.first))
			} else {
				require.EqualError(t, authorize(tc.first), tc.firstErr)
			}

			err := authorize(tc.second)

			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.err)
				assert.NotContains(t, err.Error(), testChallengeS256)
			}
		})
	}
}

func TestHandler_HandleAuthorizeEndpointRequestRecordsChallengeExpiry(t *testing.T) {
	expiresAt := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

	testCases := []struct {
		name     string
		session  *oauth2.DefaultSession
		expected func(t *testing.T, actual time.Time)
	}{
		{
			name:    "ShouldUseTheAuthorizationCodeExpiry",
			session: &oauth2.DefaultSession{ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AuthorizeCode: expiresAt}},
			expected: func(t *testing.T, actual time.Time) {
				assert.Equal(t, expiresAt, actual)
			},
		},
		{
			name:    "ShouldFallBackToTheAuthorizationCodeLifespan",
			session: &oauth2.DefaultSession{},
			expected: func(t *testing.T, actual time.Time) {
				assert.WithinDuration(t, time.Now().UTC().Add(time.Minute*7), actual, time.Second*5)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &oauth2.Config{GlobalSecret: []byte("foofoofoofoofoofoofoofoofoofoofoo"), AuthorizeCodeLifespan: time.Minute * 7}
			store := storage.NewMemoryStore()

			handler := &Handler{AuthorizeCodeStrategy: hoauth2.NewCoreStrategy(config, "authelia_%s_", nil), Storage: store, Config: config}

			request := newReusedChallengeRequest("client-a", time.Time{})
			request.Session = tc.session

			response := oauth2.NewAuthorizeResponse()
			response.AddParameter(consts.FormParameterAuthorizationCode, "authelia_ac_abc123.sig")

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleAuthorizeEndpointRequest(t.Context(), request, response)))

			actual, ok := store.PKCEChallenges[storage.ClientValueMarker{ClientID: "client-a", Value: testChallengeS256}]
			require.True(t, ok)

			tc.expected(t, actual)
		})
	}
}

func TestHandlerFAPI2SecurityProfileClient(t *testing.T) {
	h := &Handler{Config: &oauth2.Config{EnablePKCEPlainChallengeMethod: true, AllowPublicClientsWithoutPKCE: true}}

	fapi2 := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "fapi2"}, FAPI2SecurityProfile: true}
	other := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "other"}}

	t.Run("ShouldRequirePKCE", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), "", "", fapi2), oauth2.ErrInvalidRequest)
		assert.NoError(t, h.validate(t.Context(), "", "", other))
	})

	t.Run("ShouldRequireS256", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodPlain, fapi2), oauth2.ErrInvalidRequest)
		assert.ErrorIs(t, h.validate(t.Context(), testChallengeS256, "", fapi2), oauth2.ErrInvalidRequest)
		assert.NoError(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodSHA256, fapi2))
		assert.NoError(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodPlain, other))
	})
}

func TestHandlerFAPI2SecurityProfileServer(t *testing.T) {
	h := &Handler{Config: &oauth2.Config{EnablePKCEPlainChallengeMethod: true, AllowPublicClientsWithoutPKCE: true, FAPI2SecurityProfile: true}}

	client := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}}

	t.Run("ShouldRequirePKCE", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), "", "", client), oauth2.ErrInvalidRequest)
		assert.ErrorIs(t, h.validateNoPKCE(t.Context(), consts.FormParameterCodeVerifier, client), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRequireS256", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodPlain, client), oauth2.ErrInvalidRequest)
		assert.ErrorIs(t, h.validate(t.Context(), testChallengeS256, "", client), oauth2.ErrInvalidRequest)
		assert.NoError(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodSHA256, client))
	})
}

func TestHandlerFAPI1SecurityProfile(t *testing.T) {
	h := &Handler{Config: &oauth2.Config{EnablePKCEPlainChallengeMethod: true, AllowPublicClientsWithoutPKCE: true}}

	baseline := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "baseline"}, FAPI1SecurityProfile: oauth2.FAPI1SecurityProfileBaseline}
	advanced := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "advanced"}, FAPI1SecurityProfile: oauth2.FAPI1SecurityProfileAdvanced}

	t.Run("ShouldRequirePKCEForBaseline", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), "", "", baseline), oauth2.ErrInvalidRequest)
		assert.ErrorIs(t, h.validateNoPKCE(t.Context(), consts.FormParameterCodeVerifier, baseline), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRequireS256ForBaseline", func(t *testing.T) {
		assert.ErrorIs(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodPlain, baseline), oauth2.ErrInvalidRequest)
		assert.NoError(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodSHA256, baseline))
	})

	t.Run("ShouldNotRequirePKCEForAdvanced", func(t *testing.T) {
		assert.NoError(t, h.validate(t.Context(), "", "", advanced))
	})

	t.Run("ShouldRequirePKCEForAServerHeldToBaseline", func(t *testing.T) {
		server := &Handler{Config: &oauth2.Config{AllowPublicClientsWithoutPKCE: true, FAPI1SecurityProfile: oauth2.FAPI1SecurityProfileBaseline}}

		assert.ErrorIs(t, server.validate(t.Context(), "", "", &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}}), oauth2.ErrInvalidRequest)
	})
}

func TestHandlerNativeClient(t *testing.T) {
	native := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "native"}, ApplicationType: consts.ApplicationTypeNative}
	web := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "web"}, ApplicationType: consts.ApplicationTypeWeb}

	t.Run("ShouldRequirePKCEForAConfidentialNativeClient", func(t *testing.T) {
		h := &Handler{Config: &oauth2.Config{}}

		assert.ErrorIs(t, h.validate(t.Context(), "", "", native), oauth2.ErrInvalidRequest)
		assert.NoError(t, h.validate(t.Context(), testChallengeS256, consts.PKCEChallengeMethodSHA256, native))
		assert.NoError(t, h.validate(t.Context(), "", "", web))
	})

	t.Run("ShouldNotRequirePKCEForANativeClientWhenPublicClientsMayOmitIt", func(t *testing.T) {
		h := &Handler{Config: &oauth2.Config{AllowPublicClientsWithoutPKCE: true}}

		assert.NoError(t, h.validate(t.Context(), "", "", native))
	})
}

type TestPKCEClient struct {
	*oauth2.DefaultClient
	EnforcePKCE                bool
	EnforcePKCEChallengeMethod bool
	PKCEChallengeMethod        string
}

func (c *TestPKCEClient) GetEnforcePKCE() (enforce bool) {
	return c.EnforcePKCE
}

func (c *TestPKCEClient) GetEnforcePKCEChallengeMethod() (enforce bool) {
	return c.EnforcePKCEChallengeMethod
}

func (c *TestPKCEClient) GetPKCEChallengeMethod() (method string) {
	return c.PKCEChallengeMethod
}

type failOnceBindingHandler struct {
	failed bool
}

func (h *failOnceBindingHandler) BindAccessRequest(_ context.Context, _ oauth2.AccessRequester) error {
	if !h.failed {
		h.failed = true

		return oauth2.ErrUseDPoPNonce
	}

	return nil
}

func (h *failOnceBindingHandler) PopulateBoundTokenEndpointResponse(_ context.Context, _ oauth2.AccessRequester, _ oauth2.AccessResponder) error {
	return nil
}

const (
	testChallengeS256          = "X_rhBVULlQ_7LU7Cv25I6ouGvJQLtum1M-Fjw0f24hI"
	testErrChallengeS256Syntax = "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The PKCE code challenge for method 'S256' must be the base64url encoding of a SHA-256 hash without padding."
)

func newReusedChallengeRequest(clientID string, expiresAt time.Time) *oauth2.AuthorizeRequest {
	return &oauth2.AuthorizeRequest{
		ResponseTypes: oauth2.Arguments{consts.ResponseTypeAuthorizationCodeFlow},
		Request: oauth2.Request{
			Client: &oauth2.DefaultClient{ID: clientID},
			Form: url.Values{
				consts.FormParameterCodeChallengeMethod: []string{consts.PKCEChallengeMethodSHA256},
				consts.FormParameterCodeChallenge:       []string{testChallengeS256},
			},
			Session: &oauth2.DefaultSession{ExpiresAt: map[oauth2.TokenType]time.Time{oauth2.AuthorizeCode: expiresAt}},
		},
	}
}
