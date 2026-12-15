// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/hmac"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAccessTokenExchangeImpersonation(t *testing.T) {
	store := storage.NewExampleStore()
	jwtName := "urn:custom:jwt"

	customJWTType := &JWTType{
		Name: jwtName,
		Validate: &JWTValidationConfig{
			Issuer:      "https://customory.com",
			ValidateJTI: true,
			ValidateFunc: jwt.Keyfunc(func(t *jwt.Token) (any, error) {
				return key.PublicKey, nil
			}),
			JWTLifetimeToleranceWindow: 15 * time.Minute,
		},
		Issue: &JWTIssueConfig{
			Issuer:   "https://customory.com",
			Audience: []string{"https://resource1.com"},
		},
	}

	config := &oauth2.Config{
		ScopeStrategy:    oauth2.HierarchicScopeStrategy,
		AudienceStrategy: oauth2.DefaultAudienceStrategy,
		GlobalSecret:     []byte("some-secret-thats-random-some-secret-thats-random-"),
		RFC8693TokenTypes: map[string]oauth2.RFC8693TokenType{
			consts.TokenTypeRFC8693AccessToken: &DefaultTokenType{
				Name: consts.TokenTypeRFC8693AccessToken,
			},
			consts.TokenTypeRFC8693IDToken: &DefaultTokenType{
				Name: consts.TokenTypeRFC8693IDToken,
			},
			consts.TokenTypeRFC8693RefreshToken: &DefaultTokenType{
				Name: consts.TokenTypeRFC8693RefreshToken,
			},
			customJWTType.GetName(t.Context()): customJWTType,
		},
		DefaultRequestedTokenType: consts.TokenTypeRFC8693AccessToken,
	}

	strategy := &jwt.DefaultStrategy{
		Config: config,
		Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
	}

	coreStrategy := &hoauth2.HMACCoreStrategy{
		Enigma: &hmac.HMACStrategy{Config: config},
		Config: config,
	}

	genericTEHandler := &TokenExchangeGrantHandler{
		Config:           config,
		ScopeStrategy:    config.ScopeStrategy,
		AudienceStrategy: config.AudienceStrategy,
		ResourceStrategy: config.GetResourceStrategy(t.Context()),
	}

	accessTokenHandler := &AccessTokenTypeHandler{
		Config:               config,
		AccessTokenLifespan:  5 * time.Minute,
		RefreshTokenLifespan: 5 * time.Minute,
		RefreshTokenScopes:   []string{"offline"},
		CoreStrategy:         coreStrategy,
		ScopeStrategy:        config.ScopeStrategy,
		Storage:              store,
	}

	customJWTHandler := &CustomJWTTypeHandler{
		Config: config,
		Strategy: &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
		},
		Storage: store,
	}

	testCases := []struct {
		name     string
		handlers []oauth2.TokenEndpointHandler
		areq     *oauth2.AccessRequest
		err      string
		expect   func(t *testing.T, areq *oauth2.AccessRequest, aresp *oauth2.AccessResponse)
	}{
		{
			name:     "ShouldPassExchangeAccessTokenForAnotherAccessToken",
			handlers: []oauth2.TokenEndpointHandler{genericTEHandler, accessTokenHandler},
			areq: &oauth2.AccessRequest{
				Request: oauth2.Request{
					ID:     uuid.New().String(),
					Client: store.Clients["my-client"],
					Form: url.Values{
						"subject_token_type": []string{consts.TokenTypeRFC8693AccessToken},
						"subject_token": []string{createAccessToken(t.Context(), coreStrategy, store,
							store.Clients["custom-lifespan-client"])},
					},
					Session: &DefaultSession{
						DefaultSession: &openid.DefaultSession{},
						Extra:          map[string]any{},
					},
				},
			},
			expect: func(t *testing.T, areq *oauth2.AccessRequest, aresp *oauth2.AccessResponse) {
				assert.NotEmpty(t, aresp.AccessToken, "Access token is empty; %+v", aresp)
				assert.Equal(t, consts.TokenTypeRFC8693AccessToken, aresp.GetExtra(consts.FormParameterIssuedTokenType),
					"RFC 8693 §2.2 requires 'issued_token_type' in the response")
				req, err := introspectAccessToken(t.Context(), aresp.AccessToken, coreStrategy, store)
				require.NoError(t, err)

				assert.EqualValues(t, "peter", req.GetSession().GetSubject())
			},
		},
		{
			name:     "ShouldPassExchangeCustomJWTForAccessToken",
			handlers: []oauth2.TokenEndpointHandler{genericTEHandler, accessTokenHandler, customJWTHandler},
			areq: &oauth2.AccessRequest{
				Request: oauth2.Request{
					ID:     uuid.New().String(),
					Client: store.Clients["my-client"],
					Form: url.Values{
						"subject_token_type": []string{jwtName},
						"subject_token": []string{createJWT(t.Context(), store.Clients["my-client"], strategy, jwt.MapClaims{
							"jti":               uuid.New(),
							"iss":               "https://customory.com",
							consts.ClaimSubject: "peter_for_jwt",
							"exp":               time.Now().Add(15 * time.Minute).Unix(),
						})},
					},
					Session: &DefaultSession{
						DefaultSession: &openid.DefaultSession{},
						Extra:          map[string]any{},
					},
				},
			},
			expect: func(t *testing.T, areq *oauth2.AccessRequest, aresp *oauth2.AccessResponse) {
				assert.NotEmpty(t, aresp.AccessToken, "Access token is empty; %+v", aresp)
				assert.Equal(t, consts.TokenTypeRFC8693AccessToken, aresp.GetExtra(consts.FormParameterIssuedTokenType),
					"RFC 8693 §2.2 requires 'issued_token_type' in the response")
				req, err := introspectAccessToken(t.Context(), aresp.AccessToken, coreStrategy, store)
				require.NoError(t, err)

				assert.EqualValues(t, "peter_for_jwt", req.GetSession().GetSubject())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			aresp := oauth2.NewAccessResponse()
			found := false

			var err error

			tc.areq.Form.Set("grant_type", string(oauth2.GrantTypeTokenExchange))
			tc.areq.GrantTypes = oauth2.Arguments{consts.GrantTypeOAuthTokenExchange}

			tc.areq.Client = store.Clients["my-client"]
			for _, loader := range tc.handlers {
				if !loader.CanHandleTokenEndpointRequest(ctx, tc.areq) {
					continue
				}

				found = true

				if err = loader.HandleTokenEndpointRequest(ctx, tc.areq); err == nil {
					continue
				} else if errors.Is(err, oauth2.ErrUnknownRequest) {
					err = nil
					continue
				} else if err != nil {
					break
				}
			}

			if !found {
				assert.Fail(t, "Unable to find a valid handler")
			}

			if err == nil {
				for _, loader := range tc.handlers {
					if !loader.CanHandleTokenEndpointRequest(ctx, tc.areq) {
						continue
					}

					err = loader.PopulateTokenEndpointResponse(ctx, tc.areq, aresp)

					if errors.Is(err, oauth2.ErrUnknownRequest) {
						err = nil

						continue
					}

					if err != nil {
						break
					}
				}
			}

			if tc.err != "" {
				require.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
			} else {
				require.NoError(t, err)
			}

			if tc.expect != nil {
				tc.expect(t, tc.areq, aresp)
			}
		})
	}
}

func createAccessToken(ctx context.Context, coreStrategy hoauth2.CoreStrategy, storage hoauth2.AccessTokenStorage, client oauth2.Client) string {
	return createSessionAccessToken(ctx, coreStrategy, storage, client, &oauth2.DefaultSession{Username: "peter", Subject: "peter"})
}

func mustStoreAccessToken(ctx context.Context, strategy hoauth2.CoreStrategy, store hoauth2.AccessTokenStorage, request *oauth2.AccessRequest) string {
	token, signature, err := strategy.GenerateAccessToken(ctx, request)
	if err != nil {
		panic(err.Error())
	}

	if err = store.CreateAccessTokenSession(ctx, signature, request.Sanitize(nil)); err != nil {
		panic(err.Error())
	}

	return token
}

func mustStoreRefreshToken(ctx context.Context, strategy hoauth2.CoreStrategy, store hoauth2.TokenRevocationStorage, request *oauth2.AccessRequest) string {
	token, signature, err := strategy.GenerateRefreshToken(ctx, request)
	if err != nil {
		panic(err.Error())
	}

	if err = store.CreateRefreshTokenSession(ctx, signature, "", request.Sanitize(nil)); err != nil {
		panic(err.Error())
	}

	return token
}

func createJWT(ctx context.Context, client any, strategy jwt.Strategy, claims jwt.MapClaims) string {
	if _, ok := claims[consts.ClaimAudience]; !ok {
		claims[consts.ClaimAudience] = []string{"my-client", "requester", "chaining-client", "exchange-client", "exchange-refresh-client"}
	}

	if _, ok := claims[consts.ClaimIssuer]; !ok {
		claims[consts.ClaimIssuer] = specIDTokenIssuer
	}

	token, _, err := strategy.Encode(ctx, claims, jwt.WithIDTokenClient(client))
	if err != nil {
		panic(err.Error())
	}

	return token
}

func introspectAccessToken(ctx context.Context, token string, coreStrategy hoauth2.CoreStrategy, storage hoauth2.CoreStorage) (
	oauth2.Requester, error) {
	sig := coreStrategy.AccessTokenSignature(ctx, token)
	or, err := storage.GetAccessTokenSession(ctx, sig, &oauth2.DefaultSession{})

	return or, err
}
