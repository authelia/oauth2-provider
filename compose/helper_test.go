// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func testTokenHTTPRequest(form url.Values, proof string, cert *x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodPost, testTokenEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	if proof != "" {
		r.Header.Set(consts.HeaderDPoP, proof)
	}

	if cert != nil {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}

	return r
}

func testAccessResponse(ctx context.Context, provider oauth2.Provider, r *http.Request) (response oauth2.AccessResponder, requester oauth2.AccessRequester, err error) {
	if requester, err = provider.NewAccessRequest(ctx, r, &oauth2.DefaultSession{}); err != nil {
		return nil, nil, err
	}

	response, err = provider.NewAccessResponse(ctx, requester)

	return response, requester, err
}

func testAuthorizeForCode(t *testing.T, provider oauth2.Provider, clientID, redirectURI string, extra url.Values) string {
	t.Helper()

	form := url.Values{
		consts.FormParameterClientID:     []string{clientID},
		consts.FormParameterResponseType: []string{consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:  []string{redirectURI},
		consts.FormParameterScope:        []string{consts.ScopeOffline},
		consts.FormParameterState:        []string{"abcdefghijklmnop"},
	}

	for key, values := range extra {
		form[key] = values
	}

	requester, err := provider.NewAuthorizeRequest(t.Context(), httptest.NewRequest(http.MethodGet, "https://as.example.com/authorize?"+form.Encode(), nil))
	require.NoError(t, err)

	requester.GrantScope(consts.ScopeOffline)

	responder, err := provider.NewAuthorizeResponse(t.Context(), requester, &oauth2.DefaultSession{Subject: "peter"})
	require.NoError(t, err)

	code := responder.GetParameters().Get(consts.FormParameterAuthorizationCode)
	require.NotEmpty(t, code)

	return code
}

func newTestCommonStrategy(config *oauth2.Config) *CommonStrategy {
	strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

	return &CommonStrategy{
		CoreStrategy:               NewOAuth2HMACStrategy(config),
		OpenIDConnectTokenStrategy: NewOpenIDConnectStrategy(nil, strategy, config),
		Strategy:                   strategy,
	}
}
