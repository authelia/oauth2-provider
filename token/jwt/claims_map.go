// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"fmt"

	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewMapClaims returns a set of MapClaims from an object that has the appropriate JSON tags.
func NewMapClaims(obj any) (claims MapClaims) {
	return toMap(obj)
}

// MapClaims is a simple map based claims structure.
type MapClaims map[string]any

// GetIssuer returns the 'iss' claim.
func (m MapClaims) GetIssuer() (iss string, err error) {
	return mapString(m, ClaimIssuer)
}

// VerifyIssuer compares the iss claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyIssuer(cmp string, required bool) (ok bool) {
	v, err := m.GetIssuer()

	return err == nil && validString(v, cmp, required)
}

// GetAuthorizedParty returns the 'azp' claim.
func (m MapClaims) GetAuthorizedParty() (azp string, err error) {
	return mapString(m, ClaimAuthorizedParty)
}

// VerifyAuthorizedParty compares the 'azp' claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyAuthorizedParty(cmp string, required bool) (ok bool) {
	v, err := m.GetAuthorizedParty()

	return err == nil && validString(v, cmp, required)
}

// GetSubject returns the 'sub' claim.
func (m MapClaims) GetSubject() (sub string, err error) {
	return mapString(m, ClaimSubject)
}

// VerifySubject compares the syv claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifySubject(cmp string, required bool) (ok bool) {
	v, err := m.GetSubject()

	return err == nil && validString(v, cmp, required)
}

// GetAudience returns the 'aud' claim.
func (m MapClaims) GetAudience() (aud ClaimStrings, err error) {
	return m.toClaimsString(ClaimAudience)
}

// VerifyAudience compares the aud claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyAudience(cmp string, required bool) (ok bool) {
	aud, err := m.GetAudience()

	return err == nil && aud.Valid(cmp, required)
}

// VerifyAudienceAll compares the aud claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
// This variant requires all of the audience values in the cmp.
func (m MapClaims) VerifyAudienceAll(cmp []string, required bool) (ok bool) {
	aud, err := m.GetAudience()

	return err == nil && aud.ValidAll(cmp, required)
}

// VerifyAudienceAny compares the aud claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
// This variant requires any of the audience values in the cmp.
func (m MapClaims) VerifyAudienceAny(cmp []string, required bool) (ok bool) {
	aud, err := m.GetAudience()

	return err == nil && aud.ValidAny(cmp, required)
}

// GetExpirationTime returns the 'exp' claim.
func (m MapClaims) GetExpirationTime() (exp *NumericDate, err error) {
	return mapNumericDate(m, ClaimExpirationTime)
}

// VerifyExpirationTime compares the exp claim against cmp, which RFC 7519 Section 4.1.4 requires be before exp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyExpirationTime(cmp int64, required bool) (ok bool) {
	date, err := m.GetExpirationTime()

	return validDate(validInt64Future, cmp, required, date, err)
}

// GetIssuedAt returns the 'iat' claim.
func (m MapClaims) GetIssuedAt() (iat *NumericDate, err error) {
	return mapNumericDate(m, ClaimIssuedAt)
}

// VerifyIssuedAt compares the iat claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyIssuedAt(cmp int64, required bool) (ok bool) {
	date, err := m.GetIssuedAt()

	return validDate(validInt64Past, cmp, required, date, err)
}

// GetNotBefore returns the 'nbf' claim.
func (m MapClaims) GetNotBefore() (nbf *NumericDate, err error) {
	return mapNumericDate(m, ClaimNotBefore)
}

// VerifyNotBefore compares the nbf claim against cmp.
// If required is false, this method will return true if the value matches or is unset.
func (m MapClaims) VerifyNotBefore(cmp int64, required bool) (ok bool) {
	date, err := m.GetNotBefore()

	return validDate(validInt64Past, cmp, required, date, err)
}

// ToMapClaims returns the claims unchanged.
func (m MapClaims) ToMapClaims() MapClaims {
	if m == nil {
		return nil
	}

	return m
}

// ToMap returns the claims as a map.
func (m MapClaims) ToMap() map[string]any {
	return m
}

// Valid validates the given claims. By default it only validates time based claims "exp, iat, nbf"; there is no
// accounting for clock skew, and if any of the above claims are not in the token, the claims will still be considered
// valid. However all of these options can be tuned by the opts.
func (m MapClaims) Valid(opts ...ClaimValidationOption) (err error) {
	vopts, now := newClaimValidationOptions(opts)

	skewed := vopts.skewed(now)

	vErr := new(ValidationError)

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An expired one is refused, and a missing
	// 'exp' with ValidateRequireExpiresAt.
	if !vopts.expIgnored && !m.VerifyExpirationTime(now, vopts.expRequired) {
		vErr.add("Token is expired", ValidationErrorExpired)
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'iat' in the future is refused.
	if !m.VerifyIssuedAt(skewed, vopts.iatRequired) {
		vErr.add("Token used before issued", ValidationErrorIssuedAt)
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'nbf' in the future is refused.
	if !m.VerifyNotBefore(skewed, vopts.nbfRequired) {
		vErr.add("Token is not valid yet", ValidationErrorNotValidYet)
	}

	nbf, _ := m.GetNotBefore()
	exp, _ := m.GetExpirationTime()

	// ASVS v5.0.0-9.2.1: The validity period of a token is limited, with ValidateMaximumLifetime.
	vopts.validateLifetime(vErr, now, nbf, exp)

	// ASVS v5.0.0-9.1.3: A token is only accepted from the issuer whose keys verify it, with ValidateIssuer.
	if len(vopts.iss) != 0 && !m.VerifyIssuer(vopts.iss, !vopts.issNotRequired) {
		vErr.add("Token has invalid issuer", ValidationErrorIssuer)
	}

	if len(vopts.sub) != 0 && !m.VerifySubject(vopts.sub, true) {
		vErr.add("Token has invalid subject", ValidationErrorSubject)
	}

	// ASVS v5.0.0-9.2.3: A token is only accepted by the party it is for. An 'azp' which is another party is refused
	// with ValidateAuthorizedParty.
	if len(vopts.azp) != 0 && !m.VerifyAuthorizedParty(vopts.azp, false) {
		vErr.add("Token has invalid azp claim", ValidationErrorAuthorizedParty)
	}

	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, with ValidateAudienceAny.
	if len(vopts.aud) != 0 && !m.VerifyAudienceAny(vopts.aud, !vopts.audNotRequired) {
		vErr.add("Token has invalid audience", ValidationErrorAudience)
	}

	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience, with ValidateAudienceAll.
	if len(vopts.audAll) != 0 && !m.VerifyAudienceAll(vopts.audAll, !vopts.audNotRequired) {
		vErr.add("Token has invalid audience", ValidationErrorAudience)
	}

	return vErr.result()
}

// UnmarshalJSON decodes the JSON data into the map, with each number decoded as either an integer or a float.
func (m *MapClaims) UnmarshalJSON(data []byte) error {
	if *m == nil {
		*m = MapClaims{}
	}

	mp := map[string]any(*m)

	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. Claims with repeated names or invalid UTF-8 are refused.
	if err := strictjson.UnmarshalIntOrFloat(data, &mp); err != nil {
		return errorsx.WithStack(err)
	}

	return nil
}

func (m MapClaims) toClaimsString(key string) (ClaimStrings, error) {
	cs, ok := claimvalue.Slice[string](m[key])
	if !ok {
		return nil, newError(fmt.Sprintf("%s is invalid", key), ErrInvalidType)
	}

	return cs, nil
}
