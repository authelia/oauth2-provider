// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package internal

import (
	"time"

	"authelia.com/provider/oauth2"
)

// AuthorizationDetailsTypePaymentInitiation is the RFC 9396 authorization details type of the payment initiation example.
const AuthorizationDetailsTypePaymentInitiation = "payment_initiation"

// TestLifespans is a client lifespan configuration with a distinct value for each lifespan.
var TestLifespans = oauth2.ClientLifespanConfig{
	AuthorizationCodeGrantAccessTokenLifespan:  new(31 * time.Hour),
	AuthorizationCodeGrantIDTokenLifespan:      new(32 * time.Hour),
	AuthorizationCodeGrantRefreshTokenLifespan: new(33 * time.Hour),
	ClientCredentialsGrantAccessTokenLifespan:  new(34 * time.Hour),
	ImplicitGrantAccessTokenLifespan:           new(35 * time.Hour),
	ImplicitGrantIDTokenLifespan:               new(36 * time.Hour),
	JwtBearerGrantAccessTokenLifespan:          new(37 * time.Hour),
	PasswordGrantAccessTokenLifespan:           new(38 * time.Hour),
	PasswordGrantRefreshTokenLifespan:          new(39 * time.Hour),
	RefreshTokenGrantIDTokenLifespan:           new(40 * time.Hour),
	RefreshTokenGrantAccessTokenLifespan:       new(41 * time.Hour),
	RefreshTokenGrantRefreshTokenLifespan:      new(42 * time.Hour),
	TokenExchangeGrantAccessTokenLifespan:      new(43 * time.Hour),
	TokenExchangeGrantRefreshTokenLifespan:     new(44 * time.Hour),
}
