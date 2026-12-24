// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestClientCredentialsFlow(t *testing.T) {
	for _, strategy := range []hoauth2.AccessTokenStrategy{
		hmacStrategy,
	} {
		runClientCredentialsGrantTest(t, strategy)
	}
}

func introspect(t *testing.T, ts *httptest.Server, token string, p any, username, password string) {
	req := newFormRequest(t, ts.URL+"/introspect", url.Values{"token": {token}})
	req.SetBasicAuth(username, password)

	status, body := doRequest(t, req)
	assert.Equal(t, http.StatusOK, status, "%s", body)
	require.NoError(t, json.Unmarshal(body, p))
}

func runClientCredentialsGrantTest(t *testing.T, strategy hoauth2.AccessTokenStrategy) {
	f := compose.Compose(new(oauth2.Config), store, strategy, compose.OAuth2ClientCredentialsGrantFactory, compose.OAuth2TokenIntrospectionFactory)

	ts := mockServer(t, f, &oauth2.DefaultSession{})
	defer ts.Close()

	store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"
	store.Clients[testClientIDLifespan].(*oauth2.DefaultClientWithCustomTokenLifespans).RedirectURIs[0] = ts.URL + "/callback"
	testCases := []struct {
		name   string
		setup  func(client *clientcredentials.Config)
		err    bool
		check  func(t *testing.T, client *clientcredentials.Config, token *xoauth2.Token)
		params url.Values
	}{
		{
			name: "should fail because of ungranted scopes",
			setup: func(client *clientcredentials.Config) {
				client.Scopes = []string{"unknown"}
			},
			err: true,
		},
		{
			name:   "should fail because of ungranted audience",
			params: url.Values{"audience": {"https://www.authelia.com/not-api"}},
			err:    true,
		},
		{
			params: url.Values{"audience": {"https://www.authelia.com/api"}},
			name:   "should pass",
			check: func(t *testing.T, client *clientcredentials.Config, token *xoauth2.Token) {
				var j map[string]any
				introspect(t, ts, token.AccessToken, &j, client.ClientID, client.ClientSecret)
				assert.Equal(t, client.ClientID, j[consts.ClaimClientIdentifier])
				assert.Equal(t, "oauth2", j[consts.ClaimScope])
			},
		},
		{
			name: "should pass",
			check: func(t *testing.T, client *clientcredentials.Config, token *xoauth2.Token) {
				var j map[string]any
				introspect(t, ts, token.AccessToken, &j, client.ClientID, client.ClientSecret)
				introspect(t, ts, token.AccessToken, &j, client.ClientID, client.ClientSecret)
				assert.Equal(t, client.ClientID, j[consts.ClaimClientIdentifier])
				assert.Equal(t, "oauth2", j[consts.ClaimScope])

				atReq, ok := store.AccessTokens[strings.Split(token.AccessToken, ".")[1]]
				require.True(t, ok)

				atExp := atReq.GetSession().GetExpiresAt(oauth2.AccessToken)
				internal.RequireEqualTime(t, time.Now().UTC().Add(time.Hour), atExp, time.Minute)

				atExpIn := time.Duration(token.Extra(consts.AccessResponseExpiresIn).(float64)) * time.Second
				internal.RequireEqualDuration(t, time.Hour, atExpIn, time.Minute)
			},
		},
		{
			name: "should pass with custom client token lifespans",
			setup: func(client *clientcredentials.Config) {
				client.ClientID = testClientIDLifespan
			},
			check: func(t *testing.T, client *clientcredentials.Config, token *xoauth2.Token) {
				var j map[string]any
				introspect(t, ts, token.AccessToken, &j, client.ClientID, client.ClientSecret)
				introspect(t, ts, token.AccessToken, &j, client.ClientID, client.ClientSecret)
				assert.Equal(t, client.ClientID, j[consts.ClaimClientIdentifier])
				assert.Equal(t, "oauth2", j[consts.ClaimScope])

				atReq, ok := store.AccessTokens[strings.Split(token.AccessToken, ".")[1]]
				require.True(t, ok)

				atExp := atReq.GetSession().GetExpiresAt(oauth2.AccessToken)
				internal.RequireEqualTime(t, time.Now().UTC().Add(*internal.TestLifespans.ClientCredentialsGrantAccessTokenLifespan), atExp, time.Minute)

				atExpIn := time.Duration(token.Extra(consts.AccessResponseExpiresIn).(float64)) * time.Second
				internal.RequireEqualDuration(t, *internal.TestLifespans.ClientCredentialsGrantAccessTokenLifespan, atExpIn, time.Minute)

				rtExp := atReq.GetSession().GetExpiresAt(oauth2.RefreshToken)
				internal.RequireEqualTime(t, time.Time{}, rtExp, time.Minute)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newOAuth2AppClient(ts)

			if tc.setup != nil {
				tc.setup(client)
			}

			client.EndpointParams = tc.params
			token, err := client.Token(t.Context())
			require.Equal(t, tc.err, err != nil)

			if !tc.err {
				assert.NotEmpty(t, token.AccessToken)
			}

			if tc.check != nil {
				tc.check(t, client, token)
			}
		})
	}
}
