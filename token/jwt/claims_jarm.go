// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"time"

	"github.com/google/uuid"
)

// NewJARMClaims returns JARMClaims with the given issuer and audience, a random 'jti', an 'iat' of the current time,
// and an 'exp' of the current time plus lifespan.
func NewJARMClaims(issuer string, aud ClaimStrings, lifespan time.Duration) *JARMClaims {
	now := time.Now()

	return &JARMClaims{
		Issuer:         issuer,
		Audience:       aud,
		JTI:            uuid.NewString(),
		IssuedAt:       NewNumericDate(now),
		ExpirationTime: NewNumericDate(now.Add(lifespan)),
		Extra:          map[string]any{},
	}
}

// JARMClaims represent a token's claims.
type JARMClaims struct {
	Issuer         string         `json:"iss"`
	Audience       ClaimStrings   `json:"aud"`
	JTI            string         `json:"jti"`
	IssuedAt       *NumericDate   `json:"iat,omitempty"`
	ExpirationTime *NumericDate   `json:"exp,omitempty"`
	Extra          map[string]any `json:"-"`
}

// GetExpirationTime returns the 'exp' claim.
func (c *JARMClaims) GetExpirationTime() (exp *NumericDate, err error) {
	return c.ExpirationTime, nil
}

// GetIssuedAt returns the 'iat' claim.
func (c *JARMClaims) GetIssuedAt() (iat *NumericDate, err error) {
	return c.IssuedAt, nil
}

// GetNotBefore returns the 'nbf' claim, which is read from the Extra claims.
func (c *JARMClaims) GetNotBefore() (nbf *NumericDate, err error) {
	return mapNumericDate(c.Extra, ClaimNotBefore)
}

// GetIssuer returns the 'iss' claim.
func (c *JARMClaims) GetIssuer() (iss string, err error) {
	return c.Issuer, nil
}

// GetSubject returns the 'sub' claim, which is read from the Extra claims. It returns an error if the claim is not a
// string.
func (c *JARMClaims) GetSubject() (sub string, err error) {
	return mapString(c.Extra, ClaimSubject)
}

// GetAudience returns the 'aud' claim.
func (c *JARMClaims) GetAudience() (aud ClaimStrings, err error) {
	return c.Audience, nil
}

// Valid performs no validation and always returns nil.
func (c *JARMClaims) Valid(opts ...ClaimValidationOption) (err error) {
	// MISS ASVS v5.0.0-9.2.1: A token must only be accepted within its validity period. These claims check nothing, not
	// even 'exp'. The library only issues JARM responses, and a client which verifies one must check the claims itself.
	return nil
}

// ToMap will transform the headers to a map structure.
func (c *JARMClaims) ToMap() map[string]any {
	var ret = Copy(c.Extra)

	setClaim(ret, ClaimIssuer, c.Issuer)
	setClaimJTI(ret, c.JTI)

	if len(c.Audience) > 0 {
		ret[ClaimAudience] = []string(c.Audience)
	} else {
		ret[ClaimAudience] = []string{}
	}

	setClaimNumericDate(ret, ClaimIssuedAt, c.IssuedAt)
	setClaimNumericDate(ret, ClaimExpirationTime, c.ExpirationTime)

	return ret
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (c JARMClaims) ToMapClaims() MapClaims {
	return c.ToMap()
}

// FromMap will set the claims based on a mapping.
func (c *JARMClaims) FromMap(m map[string]any) {
	c.Extra = make(map[string]any)

	for k, v := range m {
		switch k {
		case ClaimIssuer:
			fromClaim(&c.Issuer, v)
		case ClaimJWTID:
			fromClaim(&c.JTI, v)
		case ClaimAudience:
			fromClaimStrings(&c.Audience, v)
		case ClaimIssuedAt:
			c.IssuedAt, _ = toNumericDate(v)
		case ClaimExpirationTime:
			c.ExpirationTime, _ = toNumericDate(v)
		default:
			c.Extra[k] = v
		}
	}
}

// FromMapClaims will populate claims from a jwt-go MapClaims representation.
func (c *JARMClaims) FromMapClaims(mc MapClaims) {
	c.FromMap(mc)
}

// Add will add a key-value pair to the extra field.
func (c *JARMClaims) Add(key string, value any) {
	addExtra(&c.Extra, key, value)
}

// Get will get a value from the extra field based on a given key.
func (c JARMClaims) Get(key string) any {
	return c.ToMap()[key]
}

var (
	_ Claims = (*JARMClaims)(nil)
)
