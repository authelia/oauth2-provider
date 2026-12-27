// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package statuslist

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/x5c"
)

// Policy configures Status List Token verification. The zero value applies the HAIP 1.0 defaults.
type Policy struct {
	// SignatureAlgorithms are the permitted algorithms. Empty permits ES256. HAIP 1.0 Section 7.
	SignatureAlgorithms []jose.SignatureAlgorithm

	// KeyUsages are the extended key usages the signing certificate must permit. Empty permits any usage. Section
	// 10.
	KeyUsages []x509.ExtKeyUsage

	// MaxAge is the local freshness policy on iat. Zero disables it. Section 8.3.
	MaxAge time.Duration

	// ClockSkew is the tolerance applied to exp, nbf and MaxAge. Zero applies none.
	ClockSkew time.Duration

	// MaxListBytes is the limit of the inflated Status List. Zero or less uses DefaultMaxListBytes. Section 11.1.
	MaxListBytes int

	// AllowAnchorInChain permits the x5c value to include a trust anchor, outside HAIP 1.0 Section 6.1.
	AllowAnchorInChain bool

	// AllowSelfSignedLeaf permits a self-signed signing certificate, outside HAIP 1.0 Section 6.1.
	AllowSelfSignedLeaf bool
}

// Verifier verifies Status List Tokens in JWT format carrying an x5c chain. Section 5.1 and HAIP 1.0 Section 6.1.
type Verifier struct {
	// Anchors supplies the trust anchors for x5c.PurposeStatusList, with the status list URI as the Subject. It is
	// required.
	Anchors x5c.TrustAnchorProvider

	// Revocation checks the validated chain after the signature verifies. Nil skips revocation checking.
	Revocation x5c.RevocationChecker

	// Policy configures verification.
	Policy Policy

	// Clock supplies the time. Nil uses the system time.
	Clock clock.Clock
}

// Verify verifies the Status List Token compact for the uri of a Referenced Token: the typ, the algorithm, the x5c
// chain, the signature, then the claims, with sub equal to uri. Section 8.3 steps 3 to 5.
func (v *Verifier) Verify(ctx context.Context, compact, uri string) (token *Token, err error) {
	if v == nil {
		return nil, fmt.Errorf("%w: no verifier", ErrTokenInvalid)
	}

	if !isAbsoluteURI(uri) {
		return nil, fmt.Errorf("%w: uri is not a URI", ErrInvalidReference)
	}

	algs := v.Policy.SignatureAlgorithms
	if len(algs) == 0 {
		algs = defaultSignatureAlgorithms
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.2, v5.0.0-9.1.3, v5.0.0-9.2.2: The signature, algorithm, key and type of the token
	// are verified before its contents are accepted. The certificate must have a chain to a trust anchor for status
	// lists.
	verified, err := x5c.VerifyCompactJWS(ctx, compact, &x5c.JWSPolicy{
		Anchors:             v.Anchors,
		Purpose:             x5c.PurposeStatusList,
		Subject:             uri,
		KeyUsages:           v.Policy.KeyUsages,
		Clock:               v.Clock,
		AllowAnchorInChain:  v.Policy.AllowAnchorInChain,
		AllowSelfSignedLeaf: v.Policy.AllowSelfSignedLeaf,
		Revocation:          v.Revocation,
		Type:                TokenType,
		SignatureAlgorithms: algs,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenInvalid, err)
	}

	claims, err := decodeClaims(verified.Payload)
	if err != nil {
		return nil, err
	}

	if token, err = parseClaims(claims, v.Policy.MaxListBytes); err != nil {
		return nil, err
	}

	// Section 8.3 step 4.a.
	// ASVS v5.0.0-9.2.2: A token is used for its purpose. One for another list is refused, so that lists cannot be
	// exchanged.
	if token.URI != uri {
		return nil, ErrSubjectMismatch
	}

	if err = v.checkTimes(token, claims); err != nil {
		return nil, err
	}

	return token, nil
}

// checkTimes applies exp and nbf (RFC 7519 Section 4.1.4 and 4.1.5) and the freshness policy. Section 8.3 step 4.
func (v *Verifier) checkTimes(token *Token, claims map[string]any) (err error) {
	now := now(v.Clock)
	skew := max(v.Policy.ClockSkew, 0)

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An expired one is refused.
	if !token.ExpiresAt.IsZero() && !now.Before(token.ExpiresAt.Add(skew)) {
		return ErrExpired
	}

	if raw, ok := claims[claimNotBefore]; ok {
		nbf, ok := numericDate(raw)
		if !ok {
			return fmt.Errorf("%w: nbf is not a number", ErrTokenInvalid)
		}

		// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. One with an 'nbf' in the future is
		// refused.
		if now.Add(skew).Before(nbf) {
			return fmt.Errorf("%w: not yet valid", ErrTokenInvalid)
		}
	}

	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. One older than MaxAge is refused when it is
	// set, which is not the default.
	if v.Policy.MaxAge > 0 && now.After(token.IssuedAt.Add(v.Policy.MaxAge+skew)) {
		return ErrStale
	}

	return nil
}

func decodeClaims(payload []byte) (claims map[string]any, err error) {
	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. Claims with repeated names or invalid UTF-8 are refused.
	if err = strictjson.UnmarshalUseNumber(payload, &claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: claims are not a JSON object without repeated members", ErrTokenInvalid)
	}

	return claims, nil
}

// parseClaims checks the required and present claims. Section 5.1 and Section 4.2.
func parseClaims(claims map[string]any, maxListBytes int) (token *Token, err error) {
	token = &Token{}

	var ok bool

	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The subject is a string.
	if token.URI, ok = claims[claimSubject].(string); !ok {
		return nil, fmt.Errorf("%w: sub is not a string", ErrTokenInvalid)
	}

	if token.IssuedAt, ok = numericDate(claims[claimIssuedAt]); !ok {
		return nil, fmt.Errorf("%w: iat is missing or not a number", ErrTokenInvalid)
	}

	if raw, present := claims[claimExpires]; present {
		// ASVS v5.0.0-9.2.1, v5.0.0-15.3.5: Fail closed. An 'exp' which is not a number is an error and not treated as
		// absent.
		if token.ExpiresAt, ok = numericDate(raw); !ok {
			return nil, fmt.Errorf("%w: exp is not a number", ErrTokenInvalid)
		}
	}

	if raw, present := claims[claimTTL]; present {
		if token.TTL, ok = positiveSeconds(raw); !ok {
			return nil, fmt.Errorf("%w: ttl is not a positive number", ErrTokenInvalid)
		}
	}

	statusList, ok := claims[claimStatusList].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: status_list is missing or not an object", ErrTokenInvalid)
	}

	bits, ok := claimBitsValue(statusList[claimBits])
	if !ok {
		return nil, fmt.Errorf("%w: %w", ErrTokenInvalid, ErrInvalidBits)
	}

	lst, ok := statusList[claimList].(string)
	if !ok {
		return nil, fmt.Errorf("%w: %w: lst is missing or not a string", ErrTokenInvalid, ErrInvalidList)
	}

	if raw, present := statusList[claimAggregationURI]; present {
		if token.AggregationURI, ok = raw.(string); !ok || !isAbsoluteURI(token.AggregationURI) {
			return nil, fmt.Errorf("%w: aggregation_uri is not a URI", ErrTokenInvalid)
		}
	}

	// ASVS v5.0.0-15.2.2: Decompression cannot exhaust memory. The list is inflated up to MaxListBytes.
	if token.List, err = Decode(bits, lst, maxListBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTokenInvalid, err)
	}

	return token, nil
}

// claimBitsValue parses the bits member, a JSON integer of 1, 2, 4 or 8. Section 4.2.
func claimBitsValue(raw any) (bits int, ok bool) {
	value, ok := nonNegativeInteger(raw)
	if !ok {
		return 0, false
	}

	switch value {
	case 1:
		return 1, true
	case 2:
		return 2, true
	case 4:
		return 4, true
	case 8:
		return 8, true
	default:
		return 0, false
	}
}

// numericDate parses a NumericDate. RFC 7519 Section 2.
func numericDate(raw any) (date time.Time, ok bool) {
	seconds, ok := number(raw)
	// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A date is range checked before it is converted to an int64.
	if !ok || math.Abs(seconds) > float64(math.MaxInt64/int64(time.Second)) {
		return time.Time{}, false
	}

	whole, fraction := math.Modf(seconds)

	return time.Unix(int64(whole), int64(fraction*float64(time.Second))).UTC(), true
}

// positiveSeconds parses the ttl claim, a positive number of seconds. Section 5.1.
func positiveSeconds(raw any) (ttl time.Duration, ok bool) {
	seconds, ok := number(raw)
	if !ok || seconds <= 0 {
		return 0, false
	}

	// ASVS v5.0.0-1.4.2: Integer overflow is prevented. A duration which is too long is the longest one.
	if seconds >= float64(math.MaxInt64)/float64(time.Second) {
		return time.Duration(math.MaxInt64), true
	}

	return max(time.Duration(seconds*float64(time.Second)), 1), true
}

func number(raw any) (value float64, ok bool) {
	n, ok := raw.(json.Number)
	if !ok {
		return 0, false
	}

	value, err := n.Float64()
	if err != nil || math.IsInf(value, 0) || math.IsNaN(value) {
		return 0, false
	}

	return value, true
}

func now(c clock.Clock) time.Time {
	if c == nil {
		c = clock.Real{}
	}

	return c.NowUTC()
}
