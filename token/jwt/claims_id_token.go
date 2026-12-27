// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/clone"
)

// IDTokenClaims represent the claims used in open id connect requests.
type IDTokenClaims struct {
	JTI                                 string         `json:"jti"`
	Issuer                              string         `json:"iss"`
	Subject                             string         `json:"sub"`
	Audience                            []string       `json:"aud"`
	ExpirationTime                      *NumericDate   `json:"exp"`
	IssuedAt                            *NumericDate   `json:"iat"`
	AuthTime                            *NumericDate   `json:"auth_time,omitempty"`
	Nonce                               string         `json:"nonce,omitempty"`
	SessionID                           string         `json:"sid,omitempty"`
	AuthenticationContextClassReference string         `json:"acr,omitempty"`
	AuthenticationMethodsReferences     []string       `json:"amr,omitempty"`
	AuthorizedParty                     string         `json:"azp,omitempty"`
	AccessTokenHash                     string         `json:"at_hash,omitempty"`
	CodeHash                            string         `json:"c_hash,omitempty"`
	StateHash                           string         `json:"s_hash,omitempty"`
	Confirmation                        map[string]any `json:"cnf,omitempty"`
	Extra                               map[string]any `json:"ext,omitempty"`
}

// Clone returns a deep copy of the claims, or nil if c is nil.
func (c *IDTokenClaims) Clone() *IDTokenClaims {
	if c == nil {
		return nil
	}

	cloned := *c

	cloned.Audience = slices.Clone(c.Audience)
	cloned.ExpirationTime = c.ExpirationTime.clone()
	cloned.IssuedAt = c.IssuedAt.clone()
	cloned.AuthTime = c.AuthTime.clone()
	cloned.AuthenticationMethodsReferences = slices.Clone(c.AuthenticationMethodsReferences)
	cloned.Confirmation = clone.Map(c.Confirmation)
	cloned.Extra = clone.Map(c.Extra)

	return &cloned
}

// GetExpirationTime returns the 'exp' claim.
func (c *IDTokenClaims) GetExpirationTime() (exp *NumericDate, err error) {
	return c.ExpirationTime, nil
}

// GetIssuedAt returns the 'iat' claim.
func (c *IDTokenClaims) GetIssuedAt() (iat *NumericDate, err error) {
	return c.IssuedAt, nil
}

// GetNotBefore returns the 'nbf' claim, which is read from the Extra claims.
func (c *IDTokenClaims) GetNotBefore() (nbf *NumericDate, err error) {
	return toNumericDate(c.Extra[ClaimNotBefore])
}

// GetIssuer returns the 'iss' claim.
func (c *IDTokenClaims) GetIssuer() (iss string, err error) {
	return c.Issuer, nil
}

// GetSubject returns the 'sub' claim.
func (c *IDTokenClaims) GetSubject() (sub string, err error) {
	return c.Subject, nil
}

// GetAudience returns the 'aud' claim.
func (c *IDTokenClaims) GetAudience() (aud ClaimStrings, err error) {
	return c.Audience, nil
}

// Valid validates the 'exp', 'iat', and 'nbf' claims, and the 'iss', 'sub', 'azp', and 'aud' claims when the respective
// option is provided.
func (c IDTokenClaims) Valid(opts ...ClaimValidationOption) (err error) {
	vopts, now := newClaimValidationOptions(opts)

	vErr := new(ValidationError)

	vopts.validateExpirationTime(vErr, now, c.ExpirationTime, nil)
	vopts.validateIssuedAt(vErr, now, vopts.iatRequired, c.IssuedAt, nil)

	nbf, err := c.GetNotBefore()

	vopts.validateNotBefore(vErr, now, nbf, err)
	vopts.validateLifetime(vErr, now, nbf, c.ExpirationTime)
	vopts.validateIssuer(vErr, c.Issuer)
	vopts.validateSubject(vErr, c.Subject)

	if len(vopts.azp) != 0 && !validString(c.AuthorizedParty, vopts.azp, false) {
		vErr.add("Token has invalid azp claim", ValidationErrorAuthorizedParty)
	}

	vopts.validateAudience(vErr, c.Audience)

	return vErr.result()
}

// GetExpirationTimeSafe returns the 'exp' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *IDTokenClaims) GetExpirationTimeSafe() time.Time {
	return timeOrEpoch(c.ExpirationTime)
}

// GetIssuedAtSafe returns the 'iat' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *IDTokenClaims) GetIssuedAtSafe() time.Time {
	return timeOrEpoch(c.IssuedAt)
}

// GetAuthTimeSafe returns the 'auth_time' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *IDTokenClaims) GetAuthTimeSafe() time.Time {
	return timeOrEpoch(c.AuthTime)
}

// UnmarshalJSON handles the JSON unmarshalling for the IDTokenClaims.
//
//nolint:gocyclo
func (c *IDTokenClaims) UnmarshalJSON(data []byte) error {
	claims, err := decodeMapClaims(data)
	if err != nil {
		return err
	}

	var ok bool

	for claim, value := range claims {
		switch claim {
		case ClaimJWTID:
			c.JTI, ok = value.(string)
		case ClaimIssuer:
			c.Issuer, ok = value.(string)
		case ClaimSubject:
			c.Subject, ok = value.(string)
		case ClaimAudience:
			c.Audience, ok = claimvalue.Slice[string](value)
		case ClaimExpirationTime:
			c.ExpirationTime, ok = decodeClaimNumericDate(value)
		case ClaimIssuedAt:
			c.IssuedAt, ok = decodeClaimNumericDate(value)
		case ClaimAuthenticationTime:
			c.AuthTime, ok = decodeClaimNumericDate(value)
		case ClaimNonce:
			c.Nonce, ok = value.(string)
		case ClaimSessionID:
			c.SessionID, ok = value.(string)
		case ClaimAuthenticationContextClassReference:
			c.AuthenticationContextClassReference, ok = value.(string)
		case ClaimAuthenticationMethodsReference:
			c.AuthenticationMethodsReferences, ok = claimvalue.Slice[string](value)
		case ClaimAuthorizedParty:
			c.AuthorizedParty, ok = value.(string)
		case ClaimAccessTokenHash:
			c.AccessTokenHash, ok = value.(string)
		case ClaimCodeHash:
			c.CodeHash, ok = value.(string)
		case ClaimStateHash:
			c.StateHash, ok = value.(string)
		case ClaimConfirmation:
			c.Confirmation, ok = value.(map[string]any)
		case ClaimExtra:
			c.Extra, ok = value.(map[string]any)
		default:
			addExtra(&c.Extra, claim, value)

			continue
		}

		if !ok {
			return fmt.Errorf("claim %s with value %v could not be decoded", claim, value)
		}
	}

	return nil
}

// ToMap will transform the headers to a map structure.
func (c *IDTokenClaims) ToMap() map[string]any {
	var ret = Copy(c.Extra)

	setClaimJTI(ret, c.JTI)
	setClaim(ret, ClaimIssuer, c.Issuer)
	setClaim(ret, ClaimSubject, c.Subject)
	setClaim(ret, ClaimAudience, c.Audience)
	setClaimNumericDate(ret, ClaimExpirationTime, c.ExpirationTime)
	setClaimNumericDate(ret, ClaimIssuedAt, c.IssuedAt)
	setClaimNumericDate(ret, ClaimAuthenticationTime, c.AuthTime)
	setClaim(ret, ClaimNonce, c.Nonce)
	setClaim(ret, ClaimSessionID, c.SessionID)
	setClaim(ret, ClaimAuthenticationContextClassReference, c.AuthenticationContextClassReference)
	setClaim(ret, ClaimAuthenticationMethodsReference, c.AuthenticationMethodsReferences)
	setClaim(ret, ClaimAuthorizedParty, c.AuthorizedParty)
	setClaim(ret, ClaimAccessTokenHash, c.AccessTokenHash)
	setClaim(ret, ClaimCodeHash, c.CodeHash)
	setClaim(ret, ClaimStateHash, c.StateHash)
	setClaim(ret, ClaimConfirmation, c.Confirmation)

	return ret
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (c IDTokenClaims) ToMapClaims() MapClaims {
	return c.ToMap()
}

// FromMap will set the claims based on a mapping.
//
//nolint:gocyclo
func (c *IDTokenClaims) FromMap(m map[string]any) {
	c.Extra = make(map[string]any)

	for k, v := range m {
		switch k {
		case ClaimJWTID:
			fromClaim(&c.JTI, v)
		case ClaimIssuer:
			fromClaim(&c.Issuer, v)
		case ClaimSubject:
			fromClaim(&c.Subject, v)
		case ClaimAudience:
			fromClaimStrings(&c.Audience, v)
		case ClaimExpirationTime:
			c.ExpirationTime, _ = toNumericDate(v)
		case ClaimIssuedAt:
			c.IssuedAt, _ = toNumericDate(v)
		case ClaimAuthenticationTime:
			c.AuthTime, _ = toNumericDate(v)
		case ClaimNonce:
			fromClaim(&c.Nonce, v)
		case ClaimSessionID:
			fromClaim(&c.SessionID, v)
		case ClaimAuthenticationContextClassReference:
			fromClaim(&c.AuthenticationContextClassReference, v)
		case ClaimAuthenticationMethodsReference:
			fromClaimStrings(&c.AuthenticationMethodsReferences, v)
		case ClaimAuthorizedParty:
			fromClaim(&c.AuthorizedParty, v)
		case ClaimAccessTokenHash:
			fromClaim(&c.AccessTokenHash, v)
		case ClaimCodeHash:
			fromClaim(&c.CodeHash, v)
		case ClaimStateHash:
			fromClaim(&c.StateHash, v)
		case ClaimConfirmation:
			fromClaim(&c.Confirmation, v)
		case ClaimExtra:
			fromClaim(&c.Extra, v)
		default:
			c.Extra[k] = v
		}
	}
}

// FromMapClaims will populate claims from a jwt-go MapClaims representation.
func (c *IDTokenClaims) FromMapClaims(mc MapClaims) {
	c.FromMap(mc)
}

// Add will add a key-value pair to the extra field.
func (c *IDTokenClaims) Add(key string, value any) {
	addExtra(&c.Extra, key, value)
}

// Get will get a value from the extra field based on a given key.
func (c *IDTokenClaims) Get(key string) any {
	return c.ToMap()[key]
}

var (
	_ Claims = (*IDTokenClaims)(nil)
)
