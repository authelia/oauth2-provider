// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"fmt"
	"time"

	"authelia.com/provider/oauth2/internal/claimvalue"
)

// NewLogoutTokenClaims returns LogoutTokenClaims with the given subject, audience, session ID, and extra claims, an
// 'iat' of the current time, and an empty back-channel logout event.
func NewLogoutTokenClaims(subject string, audience []string, sid string, extra map[string]any) (claims *LogoutTokenClaims) {
	claims = &LogoutTokenClaims{
		Subject:   subject,
		Audience:  audience,
		SessionID: sid,
		Extra:     extra,
		IssuedAt:  Now(),
	}

	claims.Events.BackChannelLogout = make(map[string]any)

	return claims
}

// LogoutTokenClaims represent the claims used in open id connect requests.
type LogoutTokenClaims struct {
	JTI            string       `json:"jti"`
	Issuer         string       `json:"iss"`
	Subject        string       `json:"sub,omitempty"`
	Audience       []string     `json:"aud"`
	IssuedAt       *NumericDate `json:"iat"`
	ExpirationTime *NumericDate `json:"exp"`
	Events         struct {
		BackChannelLogout map[string]any `json:"http://schemas.openid.net/event/backchannel-logout"`
	} `json:"events"`
	SessionID string         `json:"sid,omitempty"`
	Extra     map[string]any `json:"ext,omitempty"`
}

// GetExpirationTime returns the 'exp' claim.
func (c *LogoutTokenClaims) GetExpirationTime() (exp *NumericDate, err error) {
	return c.ExpirationTime, nil
}

// GetIssuedAt returns the 'iat' claim.
func (c *LogoutTokenClaims) GetIssuedAt() (iat *NumericDate, err error) {
	return c.IssuedAt, nil
}

// GetNotBefore returns nil, nil as a logout token never contains an nbf claim.
func (c *LogoutTokenClaims) GetNotBefore() (*NumericDate, error) {
	return nil, nil
}

// GetIssuer returns the 'iss' claim.
func (c *LogoutTokenClaims) GetIssuer() (iss string, err error) {
	return c.Issuer, nil
}

// GetSubject returns the 'sub' claim.
func (c *LogoutTokenClaims) GetSubject() (sub string, err error) {
	return c.Subject, nil
}

// GetAudience returns the 'aud' claim.
func (c *LogoutTokenClaims) GetAudience() (aud ClaimStrings, err error) {
	return c.Audience, nil
}

// Valid validates the 'exp' and 'iat' claims, and the 'iss', 'sub', and 'aud' claims when the respective option is
// provided.
func (c LogoutTokenClaims) Valid(opts ...ClaimValidationOption) (err error) {
	vopts, now := newClaimValidationOptions(opts)

	vErr := new(ValidationError)

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An expired one is refused.
	vopts.validateExpirationTime(vErr, now, c.ExpirationTime, nil)
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'iat' in the future is refused.
	vopts.validateIssuedAt(vErr, now, vopts.iatRequired, c.IssuedAt, nil)
	vopts.validateIssuer(vErr, c.Issuer)
	vopts.validateSubject(vErr, c.Subject)
	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, with ValidateAudienceAny or ValidateAudienceAll.
	vopts.validateAudience(vErr, c.Audience)

	// MISS ASVS v5.0.0-10.5.5: A relying party must verify the 'events' claim of a logout token. These claims do not
	// check it, nor is it required when they are decoded. The library only issues logout tokens, and a relying party
	// which uses these claims must check it.
	return vErr.result()
}

// GetExpirationTimeSafe returns the 'exp' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *LogoutTokenClaims) GetExpirationTimeSafe() time.Time {
	return timeOrEpoch(c.ExpirationTime)
}

// GetIssuedAtSafe returns the 'iat' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *LogoutTokenClaims) GetIssuedAtSafe() time.Time {
	return timeOrEpoch(c.IssuedAt)
}

// UnmarshalJSON handles the JSON unmarshalling for the LogoutTokenClaims.
func (c *LogoutTokenClaims) UnmarshalJSON(data []byte) error {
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
		case ClaimSessionID:
			c.SessionID, ok = value.(string)
		case ClaimAudience:
			c.Audience, ok = claimvalue.Slice[string](value)
		case ClaimExpirationTime:
			c.ExpirationTime, ok = decodeClaimNumericDate(value)
		case ClaimIssuedAt:
			c.IssuedAt, ok = decodeClaimNumericDate(value)
		// ASVS v5.0.0-9.2.2, v5.0.0-10.5.5: Token types are not confused. A logout token with a 'nonce' is refused, as
		// it could be an ID Token.
		case ClaimNonce:
			return fmt.Errorf("nonce is not a valid logout token claim")
		case ClaimExtra:
			c.Extra, ok = value.(map[string]any)
		default:
			addExtra(&c.Extra, claim, value)

			continue
		}

		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A claim of the wrong type is an error.
		if !ok {
			return fmt.Errorf("claim %s with value %v could not be decoded", claim, value)
		}
	}

	return nil
}

// ToMap will transform the headers to a map structure.
func (c *LogoutTokenClaims) ToMap() map[string]any {
	var ret = Copy(c.Extra)

	// ASVS v5.0.0-9.2.2: Token types are not confused. A logout token never has a 'nonce', so it cannot be used as an
	// ID Token.
	delete(ret, ClaimNonce)

	setClaimJTI(ret, c.JTI)
	setClaim(ret, ClaimIssuer, c.Issuer)
	setClaim(ret, ClaimSubject, c.Subject)
	setClaim(ret, ClaimSessionID, c.SessionID)
	setClaim(ret, ClaimAudience, c.Audience)
	setClaimNumericDate(ret, ClaimExpirationTime, c.ExpirationTime)
	setClaimNumericDate(ret, ClaimIssuedAt, c.IssuedAt)

	// ASVS v5.0.0-9.2.2: Token types are not confused. The 'events' claim names the token a back-channel logout token.
	ret[ClaimEvents] = map[string]any{
		ClaimEventBackChannelLogout: map[string]any{},
	}

	return ret
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (c LogoutTokenClaims) ToMapClaims() MapClaims {
	return c.ToMap()
}

// Add will add a key-value pair to the extra field.
func (c *LogoutTokenClaims) Add(key string, value any) {
	addExtra(&c.Extra, key, value)
}

// Get will get a value from the extra field based on a given key.
func (c *LogoutTokenClaims) Get(key string) any {
	return c.ToMap()[key]
}

var (
	_ Claims = (*LogoutTokenClaims)(nil)
)
