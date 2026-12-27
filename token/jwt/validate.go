// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/subtle"
	"time"
)

// ClaimValidationOption configures ClaimValidationOptions.
type ClaimValidationOption func(opts *ClaimValidationOptions)

// ClaimValidationOptions holds the options used when validating claims.
type ClaimValidationOptions struct {
	timef          func() time.Time
	clockSkew      time.Duration
	maxLifetime    time.Duration
	iss            string
	aud            []string
	audAll         []string
	sub            string
	azp            string
	expRequired    bool
	expIgnored     bool
	iatRequired    bool
	nbfRequired    bool
	issNotRequired bool
	audNotRequired bool

	securityEventReceiver bool
}

// ValidateSecurityEventReceiver validates SecurityEventTokenClaims as the Receiver of the SET. A 'sub_id' format this
// package does not define is accepted at any depth (SSF 1.0 Figure 13), an additional Complex Subject member whose
// value is an object with a format counts as a member (SSF 1.0 Section 3.3), duplicate identifiers of an Aliases
// subject are accepted (RFC 9493 Section 3.2.8), and the deprecated RISC sessions-revoked event type is accepted (RISC
// 1.0 Section 2.11). Nothing else changes, and other claim types ignore the option.
func ValidateSecurityEventReceiver() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.securityEventReceiver = true
	}
}

// ValidateTimeFunc sets the function used to obtain the current time, in place of TimeFunc.
func ValidateTimeFunc(timef func() time.Time) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.timef = timef
	}
}

// ValidateClockSkew accepts an 'iat' or 'nbf' claim up to skew in the future. It does not apply to 'exp'. A negative
// skew is treated as zero.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func ValidateClockSkew(skew time.Duration) ClaimValidationOption {
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. A negative clock skew is zero, and 'exp'
	// never has any.
	return func(opts *ClaimValidationOptions) {
		opts.clockSkew = max(skew, 0)
	}
}

// ValidateMaximumLifetime rejects an 'nbf' claim more than lifetime in the past, and an 'exp' claim more than lifetime
// after the 'nbf' claim. It does not require either claim, so it has no effect on LogoutTokenClaims and
// SecurityEventTokenClaims, which have no 'nbf' claim. A zero or negative lifetime disables the check.
//
// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3.1
func ValidateMaximumLifetime(lifetime time.Duration) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.maxLifetime = lifetime
	}
}

// ValidateIssuer requires the 'iss' claim to equal iss.
func ValidateIssuer(iss string) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.iss = iss
	}
}

// ValidateAuthorizedParty requires the 'azp' claim to equal azp when the claim is present.
func ValidateAuthorizedParty(azp string) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.azp = azp
	}
}

// ValidateDoNotRequireIssuer makes the 'iss' claim optional for ValidateIssuer.
func ValidateDoNotRequireIssuer() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.issNotRequired = true
	}
}

// ValidateAudienceAny requires the 'aud' claim to contain at least one of the given values.
func ValidateAudienceAny(aud ...string) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.aud = aud
	}
}

// ValidateAudienceAll requires the 'aud' claim to contain all of the given values.
func ValidateAudienceAll(aud ...string) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.audAll = aud
	}
}

// ValidateDoNotRequireAudience makes the 'aud' claim optional for ValidateAudienceAny and ValidateAudienceAll.
func ValidateDoNotRequireAudience() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.audNotRequired = true
	}
}

// ValidateSubject requires the 'sub' claim to equal sub.
func ValidateSubject(sub string) ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.sub = sub
	}
}

// ValidateRequireExpiresAt requires the 'exp' claim to be present.
func ValidateRequireExpiresAt() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.expRequired = true
	}
}

// ValidateIgnoreExpiration skips the 'exp' claim check, permitting an expired token to validate, such as the
// 'id_token_hint' of an OpenID Connect RP-Initiated Logout request. 'iat' and 'nbf' are still enforced when present.
// This option takes precedence over ValidateRequireExpiresAt.
func ValidateIgnoreExpiration() ClaimValidationOption {
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period, unless this option is given, which is not
	// the default. It is for an ID Token hint, which may have expired.
	return func(opts *ClaimValidationOptions) {
		opts.expIgnored = true
	}
}

// ValidateRequireIssuedAt requires the 'iat' claim to be present.
func ValidateRequireIssuedAt() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.iatRequired = true
	}
}

// ValidateRequireNotBefore requires the 'nbf' claim to be present.
func ValidateRequireNotBefore() ClaimValidationOption {
	return func(opts *ClaimValidationOptions) {
		opts.nbfRequired = true
	}
}

func validInt64Future(value, now int64, required bool) bool {
	if value == 0 {
		return !required
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. It is refused from the second of its 'exp'.
	return now < value
}

func validInt64Past(value, now int64, required bool) bool {
	if value == 0 {
		return !required
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. It is refused before its 'nbf' or 'iat'.
	return now >= value
}

// validLifetime ensures nbf is no more than lifetime before now, and exp is no more than lifetime after nbf.
func validLifetime(nbf, exp *NumericDate, now int64, lifetime time.Duration) bool {
	if lifetime <= 0 || nbf == nil {
		return true
	}

	seconds, n := uint64(lifetime/time.Second), nbf.Int64()

	// ASVS v5.0.0-1.4.2, v5.0.0-9.2.1: The validity period of a token is limited, and the difference is unsigned so
	// that it cannot overflow.
	if now > n && uint64(now)-uint64(n) > seconds { //nolint:gosec // G115: now > n, so the unsigned difference is exact.
		return false
	}

	if exp == nil {
		return true
	}

	e := exp.Int64()

	return e <= n || uint64(e)-uint64(n) <= seconds //nolint:gosec // G115: e > n, so the unsigned difference is exact.
}

func validString(value, cmp string, required bool) bool {
	if value == "" {
		return !required
	}

	// ASVS v5.0.0-11.2.4: Values are compared in constant time.
	return subtle.ConstantTimeCompare([]byte(value), []byte(cmp)) == 1
}

type validDateFunc func(value, now int64, required bool) bool

func validDate(valid validDateFunc, now int64, required bool, date *NumericDate, err error) bool {
	// ASVS v5.0.0-9.2.1, v5.0.0-16.5.3: Fail closed. A date which is not valid is not treated as absent.
	if err != nil || valid == nil {
		return false
	}

	if date == nil {
		return !required
	}

	if valid(date.Int64(), now, required) {
		return true
	}

	return false
}

func newClaimValidationOptions(opts []ClaimValidationOption) (vopts *ClaimValidationOptions, now int64) {
	vopts = &ClaimValidationOptions{}

	for _, opt := range opts {
		opt(vopts)
	}

	if vopts.timef != nil {
		now = vopts.timef().UTC().Unix()
	} else {
		now = TimeFunc().UTC().Unix()
	}

	return vopts, now
}

func (opts *ClaimValidationOptions) skewed(now int64) int64 {
	return now + int64(opts.clockSkew/time.Second)
}

func (opts *ClaimValidationOptions) validateIssuer(vErr *ValidationError, iss string) {
	// ASVS v5.0.0-9.1.3: A token is only accepted from the issuer whose keys verify it, when an issuer is given.
	if len(opts.iss) != 0 && !validString(iss, opts.iss, !opts.issNotRequired) {
		vErr.add("Token has invalid issuer", ValidationErrorIssuer)
	}
}

func (opts *ClaimValidationOptions) validateSubject(vErr *ValidationError, sub string) {
	if len(opts.sub) != 0 && !validString(sub, opts.sub, true) {
		vErr.add("Token has invalid subject", ValidationErrorSubject)
	}
}

func (opts *ClaimValidationOptions) validateAudience(vErr *ValidationError, aud ClaimStrings) {
	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, when any is given. A missing 'aud' is refused by
	// default.
	if len(opts.aud) != 0 && !aud.ValidAny(opts.aud, !opts.audNotRequired) {
		vErr.add("Token has invalid audience", ValidationErrorAudience)
	}

	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, when all are given. A missing 'aud' is refused by
	// default.
	if len(opts.audAll) != 0 && !aud.ValidAll(opts.audAll, !opts.audNotRequired) {
		vErr.add("Token has invalid audience", ValidationErrorAudience)
	}
}

func (opts *ClaimValidationOptions) validateExpirationTime(vErr *ValidationError, now int64, exp *NumericDate, err error) {
	if !opts.expIgnored && !validDate(validInt64Future, now, opts.expRequired, exp, err) {
		vErr.add("Token is expired", ValidationErrorExpired)
	}
}

func (opts *ClaimValidationOptions) validateLifetime(vErr *ValidationError, now int64, nbf, exp *NumericDate) {
	if !validLifetime(nbf, exp, now, opts.maxLifetime) {
		vErr.add("Token exceeds the maximum lifetime", ValidationErrorLifetime)
	}
}

func (opts *ClaimValidationOptions) validateIssuedAt(vErr *ValidationError, now int64, required bool, iat *NumericDate, err error) {
	if !validDate(validInt64Past, opts.skewed(now), required, iat, err) {
		vErr.add("Token used before issued", ValidationErrorIssuedAt)
	}
}

func (opts *ClaimValidationOptions) validateNotBefore(vErr *ValidationError, now int64, nbf *NumericDate, err error) {
	if !validDate(validInt64Past, opts.skewed(now), opts.nbfRequired, nbf, err) {
		vErr.add("Token is not valid yet", ValidationErrorNotValidYet)
	}
}
