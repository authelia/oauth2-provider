// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt_test

import (
	"errors"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	. "authelia.com/provider/oauth2/token/jwt"
)

const scopeEmailOffline = "email offline"

const riscEventType = "https://schemas.openid.net/secevent/risc/event-type/"

var jarmClaims = &JARMClaims{
	Issuer:         "authelia",
	Audience:       []string{"tests"},
	JTI:            "abcdef",
	IssuedAt:       Now(),
	ExpirationTime: NewNumericDate(time.Now().Add(time.Hour)),
	Extra: map[string]any{
		"foo": "bar",
		"baz": "bar",
	},
}

var jarmClaimsMap = map[string]any{
	ClaimIssuer:         jwtClaims.Issuer,
	ClaimAudience:       jwtClaims.Audience,
	ClaimJWTID:          jwtClaims.JTI,
	ClaimIssuedAt:       jwtClaims.IssuedAt.Unix(),
	ClaimExpirationTime: jwtClaims.ExpiresAt.Unix(),
	"foo":               jwtClaims.Extra["foo"],
	"baz":               jwtClaims.Extra["baz"],
}

var jwtClaims = &JWTClaims{
	Subject:   "peter",
	IssuedAt:  time.Now().UTC().Truncate(TimePrecision),
	Issuer:    "authelia",
	NotBefore: time.Now().UTC().Truncate(TimePrecision),
	Audience:  []string{"tests"},
	ExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(TimePrecision),
	JTI:       "abcdef",
	Scope:     []string{consts.ScopeEmail, consts.ScopeOffline},
	Extra: map[string]any{
		"foo": "bar",
		"baz": "bar",
	},
	ScopeField: JWTScopeFieldList,
}

var jwtClaimsMap = map[string]any{
	ClaimSubject:          jwtClaims.Subject,
	ClaimIssuedAt:         jwtClaims.IssuedAt.Unix(),
	ClaimIssuer:           jwtClaims.Issuer,
	ClaimNotBefore:        jwtClaims.NotBefore.Unix(),
	ClaimAudience:         jwtClaims.Audience,
	ClaimExpirationTime:   jwtClaims.ExpiresAt.Unix(),
	ClaimJWTID:            jwtClaims.JTI,
	ClaimScopeNonStandard: []string{consts.ScopeEmail, consts.ScopeOffline},
	"foo":                 jwtClaims.Extra["foo"],
	"baz":                 jwtClaims.Extra["baz"],
}

var errEmailOnly = errors.New("the subject must be an email")
