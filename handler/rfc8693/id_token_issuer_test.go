// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestIDTokenSubjectTokenIssuer(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   string
		allowed  []string
		unset    bool
		expected string
	}{
		{
			name:     "ShouldRejectAnyIssuerWhenTheIssuerIsNotConfigured",
			issuer:   "https://id.example.com",
			unset:    true,
			expected: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Claim 'iss' from token is not a trusted issuer. The issuer of this server is not configured, so no issuer is trusted.",
		},
		{
			name:   "ShouldAcceptTheIssuer",
			issuer: "https://id.example.com",
		},
		{
			name:     "ShouldRejectAnotherIssuer",
			issuer:   "https://at.example.com",
			expected: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Claim 'iss' from token must match the 'https://id.example.com'.",
		},
		{
			name:     "ShouldRejectAnIssuerOnlyTheClientPermits",
			issuer:   "https://jwt.example.com",
			allowed:  []string{"https://jwt.example.com"},
			expected: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Claim 'iss' from token must match the 'https://id.example.com'.",
		},
		{
			name:    "ShouldAcceptTheIssuerTheClientDoesNotPermit",
			issuer:  "https://id.example.com",
			allowed: []string{"https://jwt.example.com"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newSpecConfig(t)
			config.Issuer = "https://id.example.com"

			if tc.unset {
				config.Issuer = ""
			}

			store := storage.NewExampleStore()
			client := &rfc8693Client{DefaultClient: store.Clients["my-client"].(*oauth2.DefaultClient), subjectTokenIssuers: tc.allowed}
			strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

			token := createJWT(t.Context(), client, strategy, jwt.MapClaims{
				consts.ClaimIssuer:         tc.issuer,
				consts.ClaimSubject:        "peter",
				consts.ClaimAudience:       []string{client.GetID()},
				consts.ClaimExpirationTime: time.Now().Add(10 * time.Minute).Unix(),
				consts.ClaimIssuedAt:       time.Now().Unix(),
			})

			err := newIDTokenSubjectHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), newIDTokenSubjectRequest(t, client, token))

			if tc.expected == "" {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			} else {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)
			}
		})
	}
}

func TestIDTokenSubjectTokenSignedWithClientSecretIsRefused(t *testing.T) {
	config := newSpecConfig(t)
	config.Issuer = "https://id.example.com"

	store := storage.NewExampleStore()
	client := &oauth2.DefaultRegisteredClient{
		DefaultClient:            store.Clients["my-client"].(*oauth2.DefaultClient),
		IDTokenSignedResponseAlg: "HS256",
	}
	client.ClientSecret = oauth2.NewPlainTextClientSecret("0123456789abcdef0123456789abcdef")

	strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

	token, _, err := strategy.Encode(t.Context(), jwt.MapClaims{
		consts.ClaimIssuer:         config.Issuer,
		consts.ClaimSubject:        "victim",
		consts.ClaimAudience:       []string{client.GetID()},
		consts.ClaimExpirationTime: time.Now().Add(10 * time.Minute).Unix(),
		consts.ClaimIssuedAt:       time.Now().Unix(),
	}, jwt.WithIDTokenClient(client))
	require.NoError(t, err)

	err = newIDTokenSubjectHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), newIDTokenSubjectRequest(t, client, token))

	assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
}

func TestCustomJWTIsNotAcceptedAsIDTokenSubjectToken(t *testing.T) {
	testCases := []struct {
		name     string
		issuer   string
		expected string
	}{
		{
			name:     "ShouldRefuseToIssueWithTheIssuer",
			issuer:   "https://as.example.com",
			expected: "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. The JSON Web Token type 'urn:spec:jwt' has the issuer 'https://as.example.com' which is the issuer of this server, so the issued token would be accepted as an ID Token.",
		},
		{
			name:   "ShouldIssueWithADistinctIssuer",
			issuer: "https://jwt.example.com",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newSpecConfig(t)
			config.Issuer = "https://as.example.com"
			config.RFC8693TokenTypes["urn:spec:jwt"].(*JWTType).Issue.Issuer = tc.issuer

			store := storage.NewExampleStore()
			client := store.Clients["my-client"]
			strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

			handler := &CustomJWTTypeHandler{Config: config, Strategy: strategy, Storage: store}

			request := &oauth2.AccessRequest{
				GrantTypes: oauth2.Arguments{consts.GrantTypeOAuthTokenExchange},
				Request: oauth2.Request{
					ID:              uuid.New().String(),
					Client:          client,
					Session:         newValidatedSpecSession("alice"),
					GrantedAudience: oauth2.Arguments{client.GetID()},
					Form: url.Values{
						consts.FormParameterGrantType:          {consts.GrantTypeOAuthTokenExchange},
						consts.FormParameterRequestedTokenType: {"urn:spec:jwt"},
						consts.FormParameterSubjectToken:       {"opaque-subject-token"},
						consts.FormParameterSubjectTokenType:   {consts.TokenTypeRFC8693AccessToken},
					},
				},
			}

			response := oauth2.NewAccessResponse()

			err := handler.PopulateTokenEndpointResponse(t.Context(), request, response)

			if tc.expected != "" {
				assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.expected)

				return
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

			err = newIDTokenSubjectHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), newIDTokenSubjectRequest(t, client, response.AccessToken))

			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. Claim 'iss' from token must match the 'https://as.example.com'.")
		})
	}
}

func TestSpec_2_2_2_KeySourceFailureIsNotInvalidRequest(t *testing.T) {
	testCases := []struct {
		name     string
		have     error
		expected *oauth2.RFC6749Error
	}{
		{"ShouldPassThroughATemporaryFailure", oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		{"ShouldReportAnErrorWhichIsNotAnRFC6749Error", errors.New("key store unreachable"), oauth2.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newSpecConfig(t)
			store := storage.NewExampleStore()
			client := store.Clients["my-client"]
			strategy := &jwt.DefaultStrategy{Config: config, Issuer: &failingIssuer{Issuer: jwt.NewDefaultIssuerRS256Unverified(key), err: tc.have}}
			lifetime := jwt.MapClaims{"iss": "https://as.example.com", "sub": "peter", "subject": "peter", "aud": []string{"my-client"}, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}

			err := newIDTokenSubjectHandler(config, strategy, store).HandleTokenEndpointRequest(t.Context(), newIDTokenSubjectRequest(t, client, signCustomJWTWithKey(t, key, lifetime)))

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "id token: %v", err)

			store.Clients["owner"] = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "owner"}, TokenExchangePermittedClientIDs: []string{"other"}}
			lifetime["client_id"] = "owner"

			err = (&CustomJWTTypeHandler{Config: config, Strategy: strategy, Storage: store}).HandleTokenEndpointRequest(t.Context(), newExchangeRequest(t, client, newSpecSession("peter"), url.Values{
				consts.FormParameterSubjectToken:       {signCustomJWTWithKey(t, key, lifetime)},
				consts.FormParameterSubjectTokenType:   {"urn:spec:jwt"},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
			}))

			assert.True(t, oauth2.IsOutermostError(err, tc.expected), "custom jwt: %v", err)
		})
	}
}

type failingIssuer struct {
	jwt.Issuer

	err error
}

func (i *failingIssuer) GetIssuerStrictJWK(context.Context, string, string, string) (*jose.JSONWebKey, error) {
	return nil, i.err
}

func newIDTokenSubjectHandler(config *oauth2.Config, strategy jwt.Strategy, store Storage) *IDTokenTypeHandler {
	return &IDTokenTypeHandler{
		Config:             config,
		Strategy:           strategy,
		IssueStrategy:      &openid.DefaultStrategy{Strategy: strategy, Config: config},
		ValidationStrategy: &openid.DefaultIDTokenValidationStrategy{Strategy: strategy},
		Storage:            store,
	}
}

func newIDTokenSubjectRequest(t *testing.T, client oauth2.Client, token string) *oauth2.AccessRequest {
	t.Helper()

	return newExchangeRequest(t, client, newSpecSession("peter"), url.Values{
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693IDToken},
		consts.FormParameterSubjectToken:     {token},
	})
}
