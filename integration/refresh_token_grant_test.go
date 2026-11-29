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

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestRefreshTokenFlow(t *testing.T) {
	session := &defaultSession{
		DefaultSession: &openid.DefaultSession{
			Claims: &jwt.IDTokenClaims{
				Subject: "peter",
			},
			Headers:  &jwt.Headers{},
			Subject:  "peter",
			Username: "peteru",
		},
	}
	fc := &oauth2.Config{RedirectSecureChecker: oauth2.IsRedirectURISecure}
	fc.RefreshTokenLifespan = -1
	fc.GlobalSecret = []byte("some-secret-thats-random-some-secret-thats-random-")
	fc.RFC7591ClientRegistrationGlobalSecret = []byte("a-completely-different-secret-at-least-32b")
	f := compose.ComposeAllEnabled(fc, store, gen.MustRSAKey())
	ts := mockServer(t, f, session)

	defer ts.Close()

	oauthClient := newOAuth2Client(ts)
	state := "1234567890"
	store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"

	refreshCheckClient := &oauth2.DefaultClient{
		ID:            "refresh-client",
		ClientSecret:  oauth2.NewBCryptClientSecret(`$2a$04$6i/O2OM9CcEVTRLq9uFDtOze4AtISH79iYkZeEUsos4WzWtCnJ52y`),
		RedirectURIs:  []string{ts.URL + "/callback"},
		ResponseTypes: []string{"id_token", "code", "token", "token code", "id_token code", "token id_token", "token code id_token"},
		GrantTypes:    []string{"implicit", "refresh_token", "authorization_code", "password", "client_credentials"},
		Scopes:        []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID},
		Audience:      []string{"https://www.authelia.com/api"},
	}

	store.Clients["refresh-client"] = refreshCheckClient
	store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"

	// elapsed is the time from the start of the code exchange to the end of the refresh of the current test case.
	var elapsed time.Duration

	testCases := []struct {
		name          string
		setup         func(t *testing.T)
		pass          bool
		params        []xoauth2.AuthCodeOption
		check         func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse)
		beforeRefresh func(t *testing.T)
		mockServer    func(t *testing.T) *httptest.Server
	}{
		{
			name: "should fail because refresh scope missing",
			setup: func(t *testing.T) {
				oauthClient.Scopes = []string{"oauth2"}
			},
			pass: false,
		},
		{
			name: "should pass but not yield id token",
			setup: func(t *testing.T) {
				oauthClient.Scopes = []string{consts.ScopeOffline}
			},
			pass: true,
			check: func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse) {
				assert.NotEqual(t, original.RefreshToken, refreshed.RefreshToken)
				assert.NotEqual(t, original.AccessToken, refreshed.AccessToken)
				assert.Nil(t, refreshed.Extra("id_token"))
			},
		},
		{
			name:   "should pass and yield id token",
			params: []xoauth2.AuthCodeOption{xoauth2.SetAuthURLParam("audience", "https://www.authelia.com/api")},
			setup: func(t *testing.T) {
				oauthClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
			},
			pass: true,
			check: func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse) {
				assert.NotEqual(t, original.RefreshToken, refreshed.RefreshToken)
				assert.NotEqual(t, original.AccessToken, refreshed.AccessToken)
				assert.NotEqual(t, original.Extra("id_token"), refreshed.Extra("id_token"))
				assert.NotNil(t, refreshed.Extra("id_token"))

				assert.NotEmpty(t, or.Audience)
				assert.NotEmpty(t, or.ClientID)
				assert.NotEmpty(t, or.Scope)
				assert.NotEmpty(t, or.ExpiresAt)
				assert.NotEmpty(t, or.IssuedAt)
				assert.True(t, or.Active)
				assert.EqualValues(t, "peter", or.Subject)
				assert.EqualValues(t, "peteru", or.Username)

				assert.EqualValues(t, or.Audience, rr.Audience)
				assert.EqualValues(t, or.ClientID, rr.ClientID)
				assert.EqualValues(t, or.Scope, rr.Scope)
				assert.NotEqual(t, or.ExpiresAt, rr.ExpiresAt)
				assert.True(t, or.ExpiresAt < rr.ExpiresAt)
				assert.NotEqual(t, or.IssuedAt, rr.IssuedAt)
				assert.True(t, or.IssuedAt < rr.IssuedAt)
				assert.EqualValues(t, or.Active, rr.Active)
				assert.EqualValues(t, or.Subject, rr.Subject)
				assert.EqualValues(t, or.Username, rr.Username)
			},
		},
		{
			name: "should fail because scope is no longer allowed",
			setup: func(t *testing.T) {
				oauthClient.ClientID = refreshCheckClient.ID
				oauthClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
			},
			beforeRefresh: func(t *testing.T) {
				refreshCheckClient.Scopes = []string{consts.ScopeOffline, consts.ScopeOpenID}
			},
			pass: false,
		},
		{
			name:   "should fail because audience is no longer allowed",
			params: []xoauth2.AuthCodeOption{xoauth2.SetAuthURLParam("audience", "https://www.authelia.com/api")},
			setup: func(t *testing.T) {
				oauthClient.ClientID = refreshCheckClient.ID
				oauthClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
				refreshCheckClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
			},
			beforeRefresh: func(t *testing.T) {
				refreshCheckClient.Audience = []string{"https://https://www.not-authelia.com//api"}
			},
			pass: false,
		},
		{
			name: "should fail with expired refresh token",
			setup: func(t *testing.T) {
				fc = &oauth2.Config{RedirectSecureChecker: oauth2.IsRedirectURISecure}
				fc.RefreshTokenLifespan = time.Nanosecond
				fc.GlobalSecret = []byte("some-secret-thats-random-some-secret-thats-random-")
				fc.RFC7591ClientRegistrationGlobalSecret = []byte("a-completely-different-secret-at-least-32b")
				f = compose.ComposeAllEnabled(fc, store, gen.MustRSAKey())
				ts = mockServer(t, f, session)

				oauthClient = newOAuth2Client(ts)
				oauthClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
				store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"
			},
			pass: false,
		},
		{
			name: "should pass with limited but not expired refresh token",
			setup: func(t *testing.T) {
				fc = &oauth2.Config{RedirectSecureChecker: oauth2.IsRedirectURISecure}
				fc.RefreshTokenLifespan = time.Minute
				fc.GlobalSecret = []byte("some-secret-thats-random-some-secret-thats-random-")
				fc.RFC7591ClientRegistrationGlobalSecret = []byte("a-completely-different-secret-at-least-32b")
				f = compose.ComposeAllEnabled(fc, store, gen.MustRSAKey())
				ts = mockServer(t, f, session)

				oauthClient = newOAuth2Client(ts)
				oauthClient.Scopes = []string{"oauth2", consts.ScopeOffline, consts.ScopeOpenID}
				store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"
			},
			beforeRefresh: func(t *testing.T) {
				refreshCheckClient.Audience = []string{}
			},
			pass:  true,
			check: func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse) {},
		},
		{
			name: "should deny access if original token was reused",
			setup: func(t *testing.T) {
				oauthClient.Scopes = []string{consts.ScopeOffline}
			},
			pass: true,
			check: func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse) {
				tokenSource := oauthClient.TokenSource(t.Context(), original)
				_, err := tokenSource.Token()
				require.Error(t, err)
				require.Equal(t, http.StatusBadRequest, err.(*xoauth2.RetrieveError).Response.StatusCode)

				refreshed.Expiry = refreshed.Expiry.Add(-time.Hour * 24)
				tokenSource = oauthClient.TokenSource(t.Context(), refreshed)
				_, err = tokenSource.Token()
				require.Error(t, err)
				require.Equal(t, http.StatusBadRequest, err.(*xoauth2.RetrieveError).Response.StatusCode)
			},
		},
		{
			name: "should keep the refresh token when rotation is disabled",
			setup: func(t *testing.T) {
				fc = &oauth2.Config{RedirectSecureChecker: oauth2.IsRedirectURISecure}
				fc.RefreshTokenLifespan = time.Minute
				fc.DisableRefreshTokenRotation = true
				fc.GlobalSecret = []byte("some-secret-thats-random-some-secret-thats-random-")
				fc.RFC7591ClientRegistrationGlobalSecret = []byte("a-completely-different-secret-at-least-32b")
				f = compose.ComposeAllEnabled(fc, store, gen.MustRSAKey())
				ts = mockServer(t, f, session)

				oauthClient = newOAuth2Client(ts)
				oauthClient.Scopes = []string{consts.ScopeOffline}
				store.Clients["my-client"].(*oauth2.DefaultClient).RedirectURIs[0] = ts.URL + "/callback"
			},
			pass: true,
			check: func(t *testing.T, original, refreshed *xoauth2.Token, or, rr *introspectionResponse) {
				assert.Equal(t, original.RefreshToken, refreshed.RefreshToken)
				assert.NotEqual(t, original.AccessToken, refreshed.AccessToken)

				// Draft refresh token expiration Section 6.1 on the exchange and the refresh response. The kept refresh
				// token's timeout counts down from the one given on the exchange, by at least the two seconds the test
				// waits and by no more than the time which passed.
				assert.InDelta(t, 60, original.Extra(consts.AccessResponseRefreshTokenTimeout), 5)

				timeout, ok := original.Extra(consts.AccessResponseRefreshTokenTimeout).(float64)
				require.True(t, ok)

				assert.LessOrEqual(t, refreshed.Extra(consts.AccessResponseRefreshTokenTimeout), timeout-1)
				assert.GreaterOrEqual(t, refreshed.Extra(consts.AccessResponseRefreshTokenTimeout), timeout-elapsed.Seconds()-1)
				assert.Nil(t, refreshed.Extra(consts.AccessResponseAuthorizationExpiresIn))

				refreshed.Expiry = refreshed.Expiry.Add(-time.Hour * 24)
				again, err := oauthClient.TokenSource(t.Context(), refreshed).Token()
				require.NoError(t, err)
				assert.Equal(t, original.RefreshToken, again.RefreshToken)
				assert.NotEqual(t, refreshed.AccessToken, again.AccessToken)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)

			var intro = func(token string, p any) {
				req, err := http.NewRequest(http.MethodPost, ts.URL+"/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
				require.NoError(t, err)
				req.SetBasicAuth("refresh-client", "foobar")
				req.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
				r, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, r.StatusCode)

				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				require.NoError(t, dec.Decode(p))
			}

			resp, err := http.Get(oauthClient.AuthCodeURL(state, tc.params...))
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			if resp.StatusCode != http.StatusOK {
				return
			}

			exchanged := time.Now()

			token, err := oauthClient.Exchange(t.Context(), resp.Request.URL.Query().Get("code"))
			require.NoError(t, err)
			require.NotEmpty(t, token.AccessToken)

			var ob introspectionResponse
			intro(token.AccessToken, &ob)

			token.Expiry = token.Expiry.Add(-time.Hour * 24)

			if tc.beforeRefresh != nil {
				tc.beforeRefresh(t)
			}

			tokenSource := oauthClient.TokenSource(t.Context(), token)

			time.Sleep(time.Second * 2)

			refreshed, err := tokenSource.Token()

			elapsed = time.Since(exchanged)

			if tc.pass {
				require.NoError(t, err)

				var rb introspectionResponse
				intro(refreshed.AccessToken, &rb)
				tc.check(t, token, refreshed, &ob, &rb)
			} else {
				require.Error(t, err)
			}
		})
	}
}

type introspectionResponse struct {
	Active    bool     `json:"active"`
	ClientID  string   `json:"client_id,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Audience  []string `json:"aud,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Username  string   `json:"username,omitempty"`
}
