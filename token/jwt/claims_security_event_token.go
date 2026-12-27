// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewSecurityEventTokenClaims returns SecurityEventTokenClaims for exactly one event about the subject, with a
// generated 'jti' and an 'iat' of the current time (RFC 8417 Section 2.2, SSF 1.0 Section 4). The 'iss', 'aud' and
// event type are required and the txn is optional. The event type is a URI (RFC 8417 Section 2.2), and the 'iss' and
// each 'aud' value is a StringOrURI (RFC 7519 Section 2). The event is validated when it has a Validate method, against
// the subject when it is a SecurityEventSubjectValidator, and as the typed event when its event type is one this
// package defines. A caller reusing a 'jti' sets JTI on the result.
func NewSecurityEventTokenClaims(issuer string, audience []string, subject *SubjectIdentifier, event SecurityEvent, txn string) (claims *SecurityEventTokenClaims, err error) {
	if issuer == "" {
		return nil, fmt.Errorf("%w: the 'iss' claim is required", ErrInvalidSecurityEvent)
	}

	// RFC 7519 Section 2: a StringOrURI value with a ':' is a URI.
	if !isStringOrURI(issuer) {
		return nil, fmt.Errorf("%w: the 'iss' claim value '%s' has a ':' and is not a URI", ErrInvalidSecurityEvent, issuer)
	}

	// ASVS v5.0.0-9.2.4: A token is restricted to its audience. A security event token is not issued without an 'aud'.
	if len(audience) == 0 || slices.Contains(audience, "") {
		return nil, fmt.Errorf("%w: the 'aud' claim is required", ErrInvalidSecurityEvent)
	}

	for _, aud := range audience {
		if !isStringOrURI(aud) {
			return nil, fmt.Errorf("%w: the 'aud' claim value '%s' has a ':' and is not a URI", ErrInvalidSecurityEvent, aud)
		}
	}

	if securityEventIsNil(event) {
		return nil, fmt.Errorf("%w: the event is nil", ErrInvalidSecurityEvent)
	}

	if event.SecurityEventType() == "" {
		return nil, fmt.Errorf("%w: the event type is required", ErrInvalidSecurityEvent)
	}

	// RFC 8417 Section 2.2: the event identifier is a URI.
	if !isURI(event.SecurityEventType()) {
		return nil, fmt.Errorf("%w: the event type '%s' is not a URI", ErrInvalidSecurityEvent, event.SecurityEventType())
	}

	if err = subject.Validate(); err != nil {
		return nil, err
	}

	if err = validateSecurityEvent(event, subject); err != nil {
		return nil, err
	}

	var payload map[string]any

	if payload, err = securityEventPayload(event); err != nil {
		return nil, err
	}

	if err = validateSecurityEventPayload(event.SecurityEventType(), payload, subject); err != nil {
		return nil, err
	}

	return &SecurityEventTokenClaims{
		JTI:               uuid.New().String(),
		Issuer:            issuer,
		Audience:          slices.Clone(audience),
		IssuedAt:          Now(),
		SubjectIdentifier: subject,
		Transaction:       txn,
		Events:            map[string]any{event.SecurityEventType(): payload},
	}, nil
}

func securityEventPayload(event SecurityEvent) (payload map[string]any, err error) {
	var data []byte

	if data, err = json.Marshal(event); err != nil {
		return nil, errorsx.WithStack(err)
	}

	if err = strictjson.UnmarshalUseNumber(data, &payload); err != nil {
		return nil, errorsx.WithStack(err)
	}

	if payload == nil {
		return map[string]any{}, nil
	}

	if _, err = securityEventNumbers(payload); err != nil {
		return nil, err
	}

	return payload, nil
}

func securityEventNumbers(value any) (converted any, err error) {
	switch v := value.(type) {
	case map[string]any:
		for key := range v {
			if v[key], err = securityEventNumbers(v[key]); err != nil {
				return nil, err
			}
		}
	case []any:
		for i := range v {
			if v[i], err = securityEventNumbers(v[i]); err != nil {
				return nil, err
			}
		}
	case json.Number:
		return securityEventNumber(string(v))
	}

	return value, nil
}

func securityEventNumber(literal string) (number any, err error) {
	if i, err := strconv.ParseInt(literal, 10, 64); err == nil {
		return i, nil
	}

	if u, err := strconv.ParseUint(literal, 10, 64); err == nil {
		return u, nil
	}

	if !strings.ContainsAny(literal, ".eE") {
		if b, ok := new(big.Int).SetString(literal, 10); ok {
			return b, nil
		}
	}

	// An integer written with a fraction or an exponent keeps its value when it fits an int64 or a uint64.
	if r, ok := securityEventRat(literal); ok && r.IsInt() {
		switch n := r.Num(); {
		case n.IsInt64():
			return n.Int64(), nil
		case n.IsUint64():
			return n.Uint64(), nil
		}
	}

	var f float64

	if f, err = strconv.ParseFloat(literal, 64); err != nil {
		return nil, fmt.Errorf("%w: the number '%s' is out of range", ErrInvalidSecurityEvent, literal)
	}

	if whole, frac := math.Modf(f); frac == 0 && whole > math.MinInt64 && whole < math.MaxInt64 {
		return int64(whole), nil
	}

	return f, nil
}

// securityEventRat returns the exact value of a JSON number, or false when its exponent is beyond
// securityEventMaxExponent.
func securityEventRat(literal string) (r *big.Rat, ok bool) {
	mantissa, exponent := literal, 0

	if i := strings.IndexAny(literal, "eE"); i >= 0 {
		var err error

		// ASVS v5.0.0-15.2.2: Expensive work is bounded. The size of the exact value grows with the exponent, so a
		// large one is refused.
		if exponent, err = strconv.Atoi(literal[i+1:]); err != nil || exponent > securityEventMaxExponent || exponent < -securityEventMaxExponent {
			return nil, false
		}

		mantissa = literal[:i]
	}

	if r, ok = new(big.Rat).SetString(mantissa); !ok {
		return nil, false
	}

	if exponent != 0 {
		scale := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(max(exponent, -exponent))), nil))

		if exponent > 0 {
			r.Mul(r, scale)
		} else {
			r.Quo(r, scale)
		}
	}

	return r, true
}

func securityEventIsNil(event SecurityEvent) bool {
	if event == nil {
		return true
	}

	switch v := reflect.ValueOf(event); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// SecurityEventTokenClaims represent the claims of a Security Event Token (RFC 8417 Section 2.2). The 'sub' and 'exp'
// claims are prohibited (SSF 1.0 Section 4.1.2, Section 4.1.7). Events holds the event payload keyed by event type URI,
// which is also the decoded form of a parsed token.
type SecurityEventTokenClaims struct {
	JTI               string             `json:"jti"`
	Issuer            string             `json:"iss"`
	Audience          []string           `json:"aud,omitempty"`
	IssuedAt          *NumericDate       `json:"iat"`
	SubjectIdentifier *SubjectIdentifier `json:"sub_id,omitempty"`
	Transaction       string             `json:"txn,omitempty"`
	Events            map[string]any     `json:"events"`

	hasSubject    bool
	hasExpiration bool
}

// GetExpirationTime returns nil as a SET has no 'exp' claim.
func (c *SecurityEventTokenClaims) GetExpirationTime() (exp *NumericDate, err error) {
	return nil, nil
}

// GetIssuedAt returns the 'iat' claim.
func (c *SecurityEventTokenClaims) GetIssuedAt() (iat *NumericDate, err error) {
	return c.IssuedAt, nil
}

// GetNotBefore returns nil as a SET has no 'nbf' claim.
func (c *SecurityEventTokenClaims) GetNotBefore() (nbf *NumericDate, err error) {
	return nil, nil
}

// GetIssuer returns the 'iss' claim.
func (c *SecurityEventTokenClaims) GetIssuer() (iss string, err error) {
	return c.Issuer, nil
}

// GetSubject returns an empty string as a SET has no 'sub' claim.
func (c *SecurityEventTokenClaims) GetSubject() (sub string, err error) {
	return "", nil
}

// GetAudience returns the 'aud' claim.
func (c *SecurityEventTokenClaims) GetAudience() (aud ClaimStrings, err error) {
	return c.Audience, nil
}

// Valid validates the 'iat' claim, and the 'iss' and 'aud' claims when the respective option is provided. It rejects
// a token with a 'sub' or 'exp' claim (SSF 1.0 Section 4.1.2, Section 4.1.7), without exactly one event (SSF 1.0
// Section 4.2.1), with an event type that is not a URI or an event payload that is not an object (RFC 8417 Section
// 2.2), without an 'iss', 'aud', 'jti' or 'iat' claim, with an 'iss' or 'aud' value that is not a StringOrURI (RFC 7519
// Section 2), or with an invalid 'sub_id' claim. The payload of an event type this package defines is validated as that
// type. ValidateSecurityEventReceiver relaxes the 'sub_id' format and the deprecated RISC sessions-revoked event type
// for a received SET.
//
//nolint:gocyclo
func (c SecurityEventTokenClaims) Valid(opts ...ClaimValidationOption) (err error) {
	vopts, now := newClaimValidationOptions(opts)

	vErr := new(ValidationError)

	// ASVS v5.0.0-9.2.2: Token types are not confused. A security event token has no 'sub', so an access token or ID
	// Token is refused.
	if c.hasSubject {
		vErr.add("Token has a prohibited sub claim", ValidationErrorSubject)
	}

	// ASVS v5.0.0-9.2.2: Token types are not confused. A security event token has no 'exp', so an access token or ID
	// Token is refused.
	if c.hasExpiration {
		vErr.add("Token has a prohibited exp claim", ValidationErrorExpired)
	}

	// ASVS v5.0.0-9.2.2: Token types are not confused. A security event token has exactly one event.
	if len(c.Events) != 1 {
		vErr.add("Token must have exactly one event", ValidationErrorClaimsInvalid)
	}

	for uri, payload := range c.Events {
		if !isURI(uri) {
			vErr.add("Token has an event type that is not a URI", ValidationErrorClaimsInvalid)
		}

		object, ok := payload.(map[string]any)
		if !ok || object == nil {
			vErr.add("Token has an event payload that is not an object", ValidationErrorClaimsInvalid)

			continue
		}

		// RISC 1.0 Section 2.11: sessions-revoked is deprecated for new implementations, and is still received.
		if vopts.securityEventReceiver && uri == SecurityEventTypeRISCSessionsRevoked {
			continue
		}

		if err = validateSecurityEventPayload(uri, object, c.SubjectIdentifier); err != nil {
			vErr.Inner = err
			vErr.Errors |= ValidationErrorClaimsInvalid
		}
	}

	if err = c.SubjectIdentifier.validate(vopts.securityEventReceiver); err != nil {
		vErr.Inner = err
		vErr.Errors |= ValidationErrorClaimsInvalid
	}

	if c.Issuer == "" || !isStringOrURI(c.Issuer) {
		vErr.add("Token has invalid issuer", ValidationErrorIssuer)
	}

	// ASVS v5.0.0-9.2.3: A token names its audience. An empty or invalid 'aud' is refused.
	if len(c.Audience) == 0 || slices.ContainsFunc(c.Audience, func(aud string) bool { return aud == "" || !isStringOrURI(aud) }) {
		vErr.add("Token has invalid audience", ValidationErrorAudience)
	}

	if c.JTI == "" {
		vErr.add("Token has invalid jti", ValidationErrorId)
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'iat' is required, and one in the future
	// is refused.
	vopts.validateIssuedAt(vErr, now, true, c.IssuedAt, nil)
	vopts.validateIssuer(vErr, c.Issuer)
	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, with ValidateAudienceAny or ValidateAudienceAll.
	vopts.validateAudience(vErr, c.Audience)

	return vErr.result()
}

// GetIssuedAtSafe returns the 'iat' claim as a UTC time, or the Unix epoch if the claim is unset.
func (c *SecurityEventTokenClaims) GetIssuedAtSafe() time.Time {
	return timeOrEpoch(c.IssuedAt)
}

// ParseSecurityEventTokenClaims decodes the JSON claims object of a received SET, which is the decoded payload of the
// JWS and not the compact token. Unlike UnmarshalJSON it keeps the exact value of an integer of an event payload
// written without a fraction or an exponent, whatever its size, and of one written with them which fits an int64 or a
// uint64. Any other number is a float64, and one beyond its range is refused, as RFC 8259 Section 6 permits: only
// integers within ±(2^53-1) are interoperable. It keeps a 'sub_id' member the format does not define in
// SubjectIdentifier.Additional in place of refusing it (SSF 1.0 Section 3.3, Section 4.2.3). The result is validated
// with Valid and ValidateSecurityEventReceiver.
func ParseSecurityEventTokenClaims(payload []byte) (claims *SecurityEventTokenClaims, err error) {
	claims = &SecurityEventTokenClaims{}

	if err = claims.decode(payload, true); err != nil {
		return nil, err
	}

	return claims, nil
}

// UnmarshalJSON handles the JSON unmarshalling for the SecurityEventTokenClaims. Claims other than those of a SET are
// discarded.
func (c *SecurityEventTokenClaims) UnmarshalJSON(data []byte) (err error) {
	return c.decode(data, false)
}

//nolint:gocyclo
func (c *SecurityEventTokenClaims) decode(data []byte, receiver bool) (err error) {
	claims := map[string]any{}

	unmarshal := strictjson.UnmarshalIntOrFloat

	if receiver {
		unmarshal = strictjson.UnmarshalUseNumber
	}

	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. Claims with repeated names or invalid UTF-8 are refused.
	if err = unmarshal(data, &claims); err != nil {
		return errorsx.WithStack(err)
	}

	if receiver {
		if _, err = securityEventNumbers(claims); err != nil {
			return err
		}
	}

	*c = SecurityEventTokenClaims{}

	var ok bool

	for claim, value := range claims {
		ok = true

		switch claim {
		case ClaimJWTID:
			c.JTI, ok = value.(string)
		case ClaimIssuer:
			c.Issuer, ok = value.(string)
		case ClaimAudience:
			c.Audience, ok = claimvalue.Slice[string](value)
		case ClaimIssuedAt:
			c.IssuedAt, ok = decodeClaimNumericDate(value)
		case ClaimTransaction:
			c.Transaction, ok = value.(string)
		case ClaimEvents:
			c.Events, ok = value.(map[string]any)
		case ClaimSubjectIdentifier:
			var raw []byte

			if raw, err = json.Marshal(value); err != nil {
				return errorsx.WithStack(err)
			}

			c.SubjectIdentifier = &SubjectIdentifier{}

			if err = c.SubjectIdentifier.decode(raw, receiver); err != nil {
				ok = false
			}
		case ClaimSubject:
			c.hasSubject = true
		case ClaimExpirationTime:
			c.hasExpiration = true
		}

		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A claim of the wrong type is an error.
		if !ok {
			return fmt.Errorf("claim %s with value %v could not be decoded", claim, value)
		}
	}

	return nil
}

// ToMap will transform the claims to a map structure. The 'sub' and 'exp' claims are never present.
func (c *SecurityEventTokenClaims) ToMap() map[string]any {
	ret := map[string]any{}

	setClaim(ret, ClaimJWTID, c.JTI)
	setClaim(ret, ClaimIssuer, c.Issuer)
	setClaim(ret, ClaimAudience, c.Audience)
	setClaimNumericDate(ret, ClaimIssuedAt, c.IssuedAt)

	if c.SubjectIdentifier != nil {
		ret[ClaimSubjectIdentifier] = c.SubjectIdentifier
	}

	setClaim(ret, ClaimTransaction, c.Transaction)

	ret[ClaimEvents] = Copy(c.Events)

	return ret
}

// ToMapClaims will return a jwt-go MapClaims representation.
func (c SecurityEventTokenClaims) ToMapClaims() MapClaims {
	return c.ToMap()
}

// Add is a no-op as a SET has no extra claims.
func (c *SecurityEventTokenClaims) Add(key string, value any) {}

// Get will get a value from the claims map based on a given key.
func (c *SecurityEventTokenClaims) Get(key string) any {
	return c.ToMap()[key]
}

var (
	_ Claims = (*SecurityEventTokenClaims)(nil)
)
