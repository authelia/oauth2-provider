// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"errors"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/testing/mock"
)

func TestOpenIDConnectSessionLookupOutermostDecides(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		granted  bool
		expected *oauth2.RFC6749Error
	}{
		{name: "ShouldDeferWithoutASessionWhenOpenIDWasNotGranted", have: ErrNoSessionFound, expected: oauth2.ErrUnknownRequest},
		{name: "ShouldFailWithoutASessionWhenOpenIDWasGranted", have: ErrNoSessionFound, granted: true, expected: oauth2.ErrServerError},
		{name: "ShouldPassThroughAFailureWrappingNotFound", have: oauth2.ErrTemporarilyUnavailable.WithWrap(ErrNoSessionFound), expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughAFailureWrappingNotFoundWhenOpenIDWasGranted", have: oauth2.ErrTemporarilyUnavailable.WithWrap(ErrNoSessionFound), granted: true, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughTemporarilyUnavailable", have: oauth2.ErrTemporarilyUnavailable, expected: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldPassThroughARateLimit", have: oauth2.ErrTooManyRequests, expected: oauth2.ErrTooManyRequests},
		{name: "ShouldReportAnErrorWhichIsNotAnRFC6749Error", have: errors.New("connection reset"), expected: oauth2.ErrServerError},
		{name: "ShouldReportAnotherRejectionAsAServerError", have: oauth2.ErrInvalidRequest, expected: oauth2.ErrServerError},
	}

	flows := []struct {
		name     string
		grant    string
		populate func(t *testing.T, store *mock.MockOpenIDConnectRequestStorage, request *oauth2.AccessRequest) error
	}{
		{
			name:  "AuthorizationCode",
			grant: consts.GrantTypeAuthorizationCode,
			populate: func(t *testing.T, store *mock.MockOpenIDConnectRequestStorage, request *oauth2.AccessRequest) error {
				handler := &OpenIDConnectExplicitHandler{OpenIDConnectRequestStorage: store, AuthorizeCodeStrategy: hmacStrategy, Config: &oauth2.Config{}}

				return handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
			},
		},
		{
			name:  "DeviceCode",
			grant: string(oauth2.GrantTypeDeviceCode),
			populate: func(t *testing.T, store *mock.MockOpenIDConnectRequestStorage, request *oauth2.AccessRequest) error {
				code := mock.NewMockCodeTokenEndpointHandler(gomock.NewController(t))

				code.EXPECT().DeviceCodeSignature(gomock.Any(), gomock.Any()).Return("code", nil)

				handler := &OpenIDConnectDeviceAuthorizeHandler{OpenIDConnectRequestStorage: store, CodeTokenEndpointHandler: code, Config: &oauth2.Config{}}

				return handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
			},
		},
		{
			name:  "CIBA",
			grant: consts.GrantTypeOpenIDCIBA,
			populate: func(t *testing.T, store *mock.MockOpenIDConnectRequestStorage, request *oauth2.AccessRequest) error {
				code := mock.NewMockCodeTokenEndpointHandler(gomock.NewController(t))

				code.EXPECT().DeviceCodeSignature(gomock.Any(), gomock.Any()).Return("code", nil)

				handler := &OpenIDConnectCIBAHandler{OpenIDConnectRequestStorage: store, CodeTokenEndpointHandler: code, Config: &oauth2.Config{}}

				return handler.PopulateTokenEndpointResponse(t.Context(), request, oauth2.NewAccessResponse())
			},
		},
	}

	for _, flow := range flows {
		for _, tc := range testCases {
			t.Run(flow.name+"/"+tc.name, func(t *testing.T) {
				store := mock.NewMockOpenIDConnectRequestStorage(gomock.NewController(t))

				store.EXPECT().GetOpenIDConnectSession(gomock.Any(), "code", gomock.Any()).Return(nil, tc.have)

				request := oauth2.NewAccessRequest(NewDefaultSession())

				request.Client = &oauth2.DefaultClient{ID: "client", GrantTypes: oauth2.Arguments{flow.grant}}
				request.GrantTypes = oauth2.Arguments{flow.grant}
				request.Form = url.Values{
					consts.FormParameterAuthorizationCode: {"key.code"},
					consts.FormParameterDeviceCode:        {"code"},
					consts.FormParameterAuthReqID:         {"code"},
				}

				if tc.granted {
					request.GrantScope(consts.ScopeOpenID)
				}

				err := flow.populate(t, store, request)

				assert.True(t, oauth2.IsOutermostError(err, tc.expected), "%v", oauth2.ErrorToDebugRFC6749Error(err))
			})
		}
	}
}
