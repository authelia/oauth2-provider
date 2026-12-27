// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/clone"
	"authelia.com/provider/oauth2/internal/consts"
)

// JWTScopeFieldEnum is the enum for different types of scope encoding.
type JWTScopeFieldEnum int

const (
	// JWTScopeFieldUnset indicates the scope encoding is not set.
	JWTScopeFieldUnset JWTScopeFieldEnum = iota
	// JWTScopeFieldList encodes the scope as a list of strings.
	JWTScopeFieldList
	// JWTScopeFieldString encodes the scope as a single space delimited string.
	JWTScopeFieldString
	// JWTScopeFieldBoth encodes the scope as both a list and a string.
	JWTScopeFieldBoth
)

// JWTClaimsDefaults holds default values applied to JWT claims when they are unset.
type JWTClaimsDefaults struct {
	ExpiresAt time.Time
	IssuedAt  time.Time
	// Issuer is the 'iss' claim value.
	Issuer string
	Scope  []string
}

// JWTClaimsContainer is a container of JWT claims that can be sanitized and populated with defaults.
type JWTClaimsContainer interface {
	// Sanitize should clear the IssuedAt and NotBefore values.
	Sanitize() JWTClaimsContainer

	// With returns a copy of itself with expiresAt, scope, audience set to the given values.
	With(expiry time.Time, scope, audience []string) JWTClaimsContainer

	// WithDefaults returns a copy of itself with issuedAt and issuer set to the given default values. If those
	// values are already set in the claims, they will not be updated.
	WithDefaults(iat, nbf time.Time, issuer string) JWTClaimsContainer

	// WithScopeField configures how a scope field should be represented in JWT.
	WithScopeField(scopeField JWTScopeFieldEnum) JWTClaimsContainer

	// ToMapClaims returns the claims as a MapClaims type.
	ToMapClaims() MapClaims
}

// JWTClaims represent a token's claims.
type JWTClaims struct {
	Subject string
	// Issuer is the 'iss' claim value.
	Issuer     string
	Audience   []string
	JTI        string
	IssuedAt   time.Time
	NotBefore  time.Time
	ExpiresAt  time.Time
	Scope      []string
	Extra      map[string]any
	ScopeField JWTScopeFieldEnum
}

// Clone returns a deep copy of the claims, or nil if c is nil.
func (c *JWTClaims) Clone() *JWTClaims {
	if c == nil {
		return nil
	}

	cloned := *c

	cloned.Audience = slices.Clone(c.Audience)
	cloned.Scope = slices.Clone(c.Scope)
	cloned.Extra = clone.Map(c.Extra)

	return &cloned
}

// With sets the expiry, scope, and audience to the given values and returns the claims.
func (c *JWTClaims) With(expiry time.Time, scope, audience []string) JWTClaimsContainer {
	c.ExpiresAt = expiry
	c.Scope = scope
	c.Audience = audience

	return c
}

// Sanitize clears the IssuedAt and NotBefore values and returns the claims.
func (c *JWTClaims) Sanitize() JWTClaimsContainer {
	c.IssuedAt = time.Time{}
	c.NotBefore = time.Time{}

	return c
}

// WithDefaults sets each of the IssuedAt, NotBefore, and Issuer values which is not already set to the given value and
// returns the claims.
func (c *JWTClaims) WithDefaults(iat, nbf time.Time, issuer string) JWTClaimsContainer {
	if c.IssuedAt.IsZero() {
		c.IssuedAt = iat
	}

	if c.NotBefore.IsZero() {
		c.NotBefore = nbf
	}

	if c.Issuer == "" {
		c.Issuer = issuer
	}

	return c
}

// WithScopeField sets how the scope is represented in the JWT and returns the claims.
func (c *JWTClaims) WithScopeField(scopeField JWTScopeFieldEnum) JWTClaimsContainer {
	c.ScopeField = scopeField
	return c
}

// ToMap will transform the headers to a map structure.
func (c *JWTClaims) ToMap() map[string]any {
	var ret = Copy(c.Extra)

	setClaim(ret, ClaimSubject, c.Subject)
	setClaim(ret, ClaimIssuer, c.Issuer)
	setClaimJTI(ret, c.JTI)

	// An empty 'aud' is omitted rather than emitted as an empty array. See RFC 7519 Section 4.1.3.
	setClaim(ret, ClaimAudience, c.Audience)
	setClaimTime(ret, ClaimIssuedAt, c.IssuedAt)
	setClaimTime(ret, ClaimNotBefore, c.NotBefore)
	setClaimTime(ret, ClaimExpirationTime, c.ExpiresAt)

	if c.Scope != nil {
		// ScopeField default (when value is JWTScopeFieldUnset) is the list for backwards compatibility with old versions of oauth2.
		if c.ScopeField == JWTScopeFieldUnset || c.ScopeField == JWTScopeFieldList || c.ScopeField == JWTScopeFieldBoth {
			ret[ClaimScopeNonStandard] = c.Scope
		}

		if c.ScopeField == JWTScopeFieldString || c.ScopeField == JWTScopeFieldBoth {
			ret[ClaimScope] = strings.Join(c.Scope, " ")
		}
	} else {
		delete(ret, ClaimScopeNonStandard)
		delete(ret, ClaimScope)
	}

	return ret
}

// FromMap will set the claims based on a mapping. The 'scope' claim takes precedence over the 'scp' claim.
func (c *JWTClaims) FromMap(m map[string]any) {
	c.Extra = make(map[string]any)

	for k, v := range m {
		switch k {
		case consts.ClaimJWTID:
			fromClaim(&c.JTI, v)
		case consts.ClaimSubject:
			fromClaim(&c.Subject, v)
		case consts.ClaimIssuer:
			fromClaim(&c.Issuer, v)
		case consts.ClaimAudience:
			fromClaimStrings(&c.Audience, v)
		case consts.ClaimIssuedAt:
			fromClaimTime(&c.IssuedAt, v)
		case consts.ClaimNotBefore:
			fromClaimTime(&c.NotBefore, v)
		case consts.ClaimExpirationTime:
			fromClaimTime(&c.ExpiresAt, v)
		case consts.ClaimScopeNonStandard, consts.ClaimScope:
		default:
			c.Extra[k] = v
		}
	}

	c.fromScopeList(m[consts.ClaimScopeNonStandard])

	if scope, ok := m[consts.ClaimScope].(string); ok {
		c.Scope = strings.Fields(scope)
		c.ScopeField = c.ScopeField.with(JWTScopeFieldString)
	}
}

func (c *JWTClaims) fromScopeList(v any) {
	switch s := v.(type) {
	case []string:
		c.Scope = s
	case []any:
		c.Scope = make([]string, len(s))

		for i, vi := range s {
			if s, ok := vi.(string); ok {
				c.Scope[i] = s
			}
		}
	default:
		return
	}

	c.ScopeField = c.ScopeField.with(JWTScopeFieldList)
}

func (field JWTScopeFieldEnum) with(other JWTScopeFieldEnum) JWTScopeFieldEnum {
	switch field {
	case JWTScopeFieldUnset:
		return other
	case JWTScopeFieldList, JWTScopeFieldString:
		if field != other {
			return JWTScopeFieldBoth
		}
	}

	return field
}

func fromClaimTime(dst *time.Time, value any) {
	if t, ok := claimvalue.Time(value); ok {
		*dst = t
	}
}

func toNumericDate(v any) (date *NumericDate, err error) {
	switch value := v.(type) {
	case nil:
		return nil, nil
	case *NumericDate:
		return value, nil
	case json.Number:
		vv, _ := value.Float64()

		return newNumericDateFromSeconds(vv), nil
	}

	seconds, ok := claimvalue.Number[float64](v)
	if !ok {
		return nil, newError("value has invalid type", ErrInvalidType)
	}

	// MISS ASVS v5.0.0-9.2.1: A validity period which is present must be enforced. A date of zero is treated as absent,
	// so a token with an 'exp' of 0 is only refused when the validation requires the claim. Only the signer of the
	// token can cause this.
	if seconds == 0 {
		return nil, nil
	}

	return newNumericDateFromSeconds(seconds), nil
}

func mapNumericDate(m map[string]any, key string) (date *NumericDate, err error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}

	return toNumericDate(v)
}

func mapString(m map[string]any, key string) (value string, err error) {
	raw, ok := m[key]
	if !ok {
		return "", nil
	}

	if value, ok = raw.(string); !ok {
		return "", newError(fmt.Sprintf("%s is invalid", key), ErrInvalidType)
	}

	return value, nil
}

// Add will add a key-value pair to the extra field.
func (c *JWTClaims) Add(key string, value any) {
	addExtra(&c.Extra, key, value)
}

// Get will get a value from the extra field based on a given key.
func (c JWTClaims) Get(key string) any {
	return c.ToMap()[key]
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (c JWTClaims) ToMapClaims() MapClaims {
	return c.ToMap()
}

// FromMapClaims will populate claims from a jwt-go MapClaims representation.
func (c *JWTClaims) FromMapClaims(mc MapClaims) {
	c.FromMap(mc)
}
