// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"context"
	"crypto"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/integration/clients"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/randx"
	"authelia.com/provider/oauth2/token/jwt"
)

func composeAllEnabledWithImplicit(config *oauth2.Config, s any, key any) oauth2.Provider {
	keyGetter := func(context.Context) (any, error) {
		return key, nil
	}

	strategy := &jwt.DefaultStrategy{
		Config: config,
		Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
	}

	return compose.Compose(
		config,
		s,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, strategy, config),
			Strategy:                   strategy,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2AuthorizeImplicitFactory,
		compose.OAuth2AuthorizeNoneFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.RFC8628DeviceAuthorizeFactory,
		compose.RFC8628DeviceAuthorizeTokenFactory,

		compose.RFC7523AssertionGrantFactory,

		compose.RFC8693TokenExchangeGrantFactory,
		compose.RFC8693AccessTokenTypeFactory,
		compose.RFC8693RefreshTokenTypeFactory,
		compose.RFC8693IDTokenTypeFactory,
		compose.RFC8693CustomJWTTypeFactory,
		compose.IDJAGIssueFactory,
		compose.RFC8693ActorTokenValidationFactory,

		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectImplicitFactory,
		compose.OpenIDConnectHybridFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OpenIDConnectDeviceAuthorizeFactory,
		compose.RFC8628UserAuthorizeFactory,

		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,

		compose.OAuth2PKCEFactory,
		compose.PushedAuthorizeHandlerFactory,

		compose.RFC7591ClientRegistrationFactory,
		compose.RFC7592ClientConfigurationFactory,

		compose.DPoPAuthorizeFactory,
		compose.DPoPTokenFactory,
		compose.IDJAGRedeemFactory,
		compose.RFC8705Factory,
	)
}

func newTestNonce() string {
	return randx.MustString(32, randx.AlphaNum)
}

func newDefaultSession() *defaultSession {
	return &defaultSession{DefaultSession: &openid.DefaultSession{}}
}

func createRFC7523TrustedIssuer(issuer, keyID string, key crypto.PublicKey, scopes, audience []string) oauth2.RFC7523TrustedIssuer {
	return oauth2.RFC7523TrustedIssuer{
		Issuer: issuer,
		JSONWebKeys: &jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{
				{
					Key:       key,
					Algorithm: string(jose.RS256),
					Use:       "sig",
					KeyID:     keyID,
				},
			},
		},
		SigningAlgs: []string{string(jose.RS256)},
		Scopes:      scopes,
		Audience:    audience,
	}
}

func newOAuth2Client(ts *httptest.Server) *xoauth2.Config {
	return &xoauth2.Config{
		ClientID:     "my-client",
		ClientSecret: "foobar",
		RedirectURL:  ts.URL + "/callback",
		Scopes:       []string{"oauth2"},
		Endpoint: xoauth2.Endpoint{
			TokenURL:  ts.URL + tokenRelativePath,
			AuthURL:   ts.URL + "/auth",
			AuthStyle: xoauth2.AuthStyleInHeader,
		},
	}
}

func newOAuth2AppClient(ts *httptest.Server) *clientcredentials.Config {
	return &clientcredentials.Config{
		ClientID:     "my-client",
		ClientSecret: "foobar",
		Scopes:       []string{"oauth2"},
		TokenURL:     ts.URL + tokenRelativePath,
	}
}

func newJWTBearerAppClient(ts *httptest.Server) *clients.JWTBearer {
	return clients.NewJWTBearer(ts.URL + tokenRelativePath)
}

func mockServer(t *testing.T, f oauth2.Provider, session oauth2.Session) *httptest.Server {
	router := http.NewServeMux()
	router.HandleFunc("/auth", authEndpointHandler(t, f, session))
	router.HandleFunc(tokenRelativePath, tokenEndpointHandler(t, f))
	router.HandleFunc("/callback", authCallbackHandler(t))
	router.HandleFunc("/info", tokenInfoHandler(t, f, session))
	router.HandleFunc("/introspect", tokenIntrospectionHandler(t, f, session))
	router.HandleFunc("/revoke", tokenRevocationHandler(t, f, session))
	router.HandleFunc("/par", pushedAuthorizeRequestHandler(t, f, session))

	ts := httptest.NewServer(router)

	return ts
}

type defaultSession struct {
	*openid.DefaultSession
}

func newFormRequest(t *testing.T, endpoint string, form url.Values) *http.Request {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)

	req.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	return req
}

func doRequest(t *testing.T, req *http.Request) (status int, body []byte) {
	t.Helper()

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, body
}

func decodeTokenResponse[T any](t *testing.T, status int, body []byte) (token T, errBody oidckbErrorResponse) {
	t.Helper()

	if status >= http.StatusBadRequest {
		require.NoError(t, json.Unmarshal(body, &errBody), "error response: %s", body)
	} else {
		require.NoError(t, json.Unmarshal(body, &token), "token response: %s", body)
	}

	return token, errBody
}
