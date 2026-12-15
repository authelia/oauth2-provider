// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/integration/clients"
)

func TestAuthorizeJWTBearerRequiredClaims(t *testing.T) {
	testCases := []struct {
		name        string
		idOptional  bool
		iatOptional bool
		omit        func(claims *jwt.Claims)
	}{
		{
			name:        "ShouldRequireIssuedAt",
			idOptional:  true,
			iatOptional: false,
			omit:        func(claims *jwt.Claims) { claims.IssuedAt = nil },
		},
		{
			name:        "ShouldRequireJTI",
			idOptional:  false,
			iatOptional: true,
			omit:        func(claims *jwt.Claims) { claims.ID = "" },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := compose.Compose(
				&oauth2.Config{
					GrantTypeJWTBearerCanSkipClientAuth:  true,
					GrantTypeJWTBearerIDOptional:         tc.idOptional,
					GrantTypeJWTBearerIssuedDateOptional: tc.iatOptional,
					AllowedJWTAssertionAudiences:         []string{tokenURL},
				},
				store,
				jwtStrategy,
				compose.OAuth2ClientCredentialsGrantFactory,
				compose.RFC7523AssertionGrantFactory,
			)

			testServer := mockServer(t, provider, &oauth2.DefaultSession{})
			defer testServer.Close()

			client := newJWTBearerAppClient(testServer)
			require.NoError(t, client.SetPrivateKey(firstKeyID, firstPrivateKey))

			t.Run("ShouldFailWithoutTheClaim", func(t *testing.T) {
				claims := newRequiredJWTBearerClaims()
				tc.omit(claims)

				c := *client

				token, err := c.GetToken(t.Context(), &clients.JWTBearerPayload{Claims: claims}, []string{"oauth2"})

				assertJWTBearerBadResponse(t, token, err)
			})

			t.Run("ShouldSucceedWithTheClaim", func(t *testing.T) {
				c := *client

				token, err := c.GetToken(t.Context(), &clients.JWTBearerPayload{Claims: newRequiredJWTBearerClaims()}, []string{"oauth2"})

				assertJWTBearerSuccessResponse(t, token, err)
			})
		})
	}
}

func newRequiredJWTBearerClaims() *jwt.Claims {
	return &jwt.Claims{
		Issuer:   firstJWTBearerIssuer,
		Subject:  firstJWTBearerSubject,
		Audience: []string{tokenURL},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
		ID:       uuid.New().String(),
	}
}
