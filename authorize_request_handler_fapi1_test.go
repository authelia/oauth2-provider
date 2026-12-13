// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAuthorizeRequestParametersFromJARFAPI1Advanced(t *testing.T) {
	keyRSA := gen.MustRSAKey()

	sign := func(t *testing.T, alg jose.SignatureAlgorithm, mutate func(claims jwt.MapClaims)) string {
		now := time.Now()

		claims := jwt.MapClaims{
			consts.FormParameterScope:        consts.ScopeOpenID,
			consts.FormParameterState:        "state-from-the-request-object",
			consts.FormParameterNonce:        "nonce-from-the-request-object",
			consts.FormParameterClientID:     "fapi1-client",
			consts.FormParameterRedirectURI:  testFAPI1RedirectURI,
			consts.FormParameterResponseType: consts.ResponseTypeHybridFlowIDToken,
			consts.ClaimIssuer:               "fapi1-client",
			consts.ClaimAudience:             []string{"https://auth.example.com"},
			consts.ClaimNotBefore:            now.Add(-time.Minute).Unix(),
			consts.ClaimExpirationTime:       now.Add(30 * time.Minute).Unix(),
		}

		if mutate != nil {
			mutate(claims)
		}

		return mustGenerateRequestObjectJWS(t, claims, nil, &jose.JSONWebKey{Key: keyRSA, KeyID: "sig", Algorithm: string(alg), Use: consts.JSONWebTokenUseSignature})
	}

	testCases := []struct {
		name    string
		request func(t *testing.T) string
		err     string
	}{
		{
			name:    "ShouldPassAPS256RequestObject",
			request: func(t *testing.T) string { return sign(t, jose.PS256, nil) },
		},
		{
			name:    "ShouldRejectAnRS256RequestObject",
			request: func(t *testing.T) string { return sign(t, jose.RS256, nil) },
			err:     "RS256",
		},
		{
			name: "ShouldRejectARequestObjectWithoutNotBefore",
			request: func(t *testing.T) string {
				return sign(t, jose.PS256, func(claims jwt.MapClaims) { delete(claims, consts.ClaimNotBefore) })
			},
			err: "nbf",
		},
		{
			name: "ShouldRejectARequestObjectWithoutAnAudience",
			request: func(t *testing.T) string {
				return sign(t, jose.PS256, func(claims jwt.MapClaims) { delete(claims, consts.ClaimAudience) })
			},
			err: "aud",
		},
		{
			name: "ShouldRejectARequestObjectWithoutAScope",
			request: func(t *testing.T) string {
				return sign(t, jose.PS256, func(claims jwt.MapClaims) { delete(claims, consts.FormParameterScope) })
			},
			err: "has no 'scope' claim",
		},
		{
			name: "ShouldRejectARequestObjectValidForOverAnHour",
			request: func(t *testing.T) string {
				return sign(t, jose.PS256, func(claims jwt.MapClaims) {
					claims[consts.ClaimExpirationTime] = time.Now().Add(90 * time.Minute).Unix()
				})
			},
			err: "lifetime",
		},
		{
			name: "ShouldRejectARequestObjectWithANotBeforeOverAnHourAgo",
			request: func(t *testing.T) string {
				return sign(t, jose.PS256, func(claims jwt.MapClaims) {
					claims[consts.ClaimNotBefore] = time.Now().Add(-61 * time.Minute).Unix()
				})
			},
			err: "lifetime",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newFAPI1Client(FAPI1SecurityProfileAdvanced)
			client.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keyRSA.Public(), KeyID: "sig", Use: consts.JSONWebTokenUseSignature}}}

			request := &AuthorizeRequest{
				Request: Request{
					Client: client,
					Form: url.Values{
						consts.FormParameterClientID:     {"fapi1-client"},
						consts.FormParameterScope:        {consts.ScopeOpenID},
						consts.FormParameterResponseType: {consts.ResponseTypeHybridFlowIDToken},
						consts.FormParameterState:        {"state-outside-the-request-object"},
						consts.FormParameterRequest:      {tc.request(t)},
					},
				},
			}

			config := &Config{JWKSFetcherStrategy: NewDefaultJWKSFetcherStrategy(), Issuer: "https://auth.example.com"}
			config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(gen.MustRSAKey())}

			err := (&Fosite{Config: config}).authorizeRequestParametersFromJAR(context.Background(), request, false)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.err)

				return
			}

			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Equal(t, "state-from-the-request-object", request.State)
			assert.Equal(t, "state-from-the-request-object", request.Form.Get(consts.FormParameterState))
		})
	}
}
