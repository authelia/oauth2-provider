// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"errors"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
)

// Options are the choices of a deployment for the validation of the JWTs of a federation. A nil Options is valid and
// has the default of every field.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
type Options struct {
	// Algorithms are the accepted values of the 'alg' header parameter. An empty value accepts RS256, PS256, ES256,
	// ES384, ES512 and EdDSA. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are only accepted when listed. The value 'none' and
	// every algorithm which is not a digital signature are never accepted, and a value without an algorithm which is
	// accepted is an ErrServerError of every function which takes the Options.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Algorithms []jose.SignatureAlgorithm

	// ClockSkew is the leeway of the comparisons of 'iat' and 'exp' with the current time. The value 0 is
	// DefaultClockSkew for a time in the future, such as 'iat', and none for a time in the past, such as 'exp', so
	// that nothing which expired is accepted. A negative value is none for both. It never makes a Trust Chain expire
	// later.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	ClockSkew time.Duration

	// Clock returns the current time. A nil Clock is clock.Real, the system time.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Clock clock.Clock

	// CriticalClaims are the Entity Statement Claims which are not defined by the specification and are understood,
	// which the 'crit' Claim is permitted to name.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-13.4
	CriticalClaims []string

	// PolicyOperators are the metadata policy operators which are understood in addition to the standard operators,
	// which the 'metadata_policy_crit' Claim is permitted to name.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.2
	PolicyOperators []PolicyOperator

	// TrustMarkTypes are the values of the 'typ' header parameter which are accepted for a Trust Mark type identifier
	// in addition to 'trust-mark+jwt'. Each is a media type name which ends in '+jwt', with or without a top-level
	// type, each name of at most 127 of the characters of a restricted name of RFC 6838, and is not the 'typ' of
	// another JWT of this package: another value is an ErrServerError of every function which parses a Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7
	TrustMarkTypes map[string][]string

	// MaxStatementBytes is the size of the largest Entity Statement in the JWS Compact Serialization which is parsed,
	// whether it was fetched or supplied. A value which is not positive is DefaultMaxBodyBytes, the size of the
	// largest statement which an HTTPFetcher accepts by default. An Explicit Registration request or response is
	// permitted that size and the size of 13 such Entity Statements, base64url encoded, for each of its 'trust_chain'
	// and 'peer_trust_chain' header parameters.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxStatementBytes int64
}

func (o *Options) check() (err error) {
	// ASVS v5.0.0-9.1.2, v5.0.0-16.5.3: Only algorithms on an allowlist verify tokens, and the check fails closed. A
	// configured allowlist without a supported algorithm is an error, and does not fall back to the default.
	if o != nil && len(o.Algorithms) != 0 && len(o.algorithms()) == 0 {
		return ErrServerError.WithCause(errors.New("federation: the option Algorithms has no algorithm which is a digital signature that is supported"))
	}

	return nil
}

func (o *Options) clone() (opts *Options) {
	if o == nil {
		return nil
	}

	c := *o

	c.Algorithms, c.CriticalClaims, c.PolicyOperators = slices.Clone(o.Algorithms), slices.Clone(o.CriticalClaims), slices.Clone(o.PolicyOperators)

	if o.TrustMarkTypes != nil {
		c.TrustMarkTypes = make(map[string][]string, len(o.TrustMarkTypes))

		for id, types := range o.TrustMarkTypes {
			c.TrustMarkTypes[id] = slices.Clone(types)
		}
	}

	return &c
}

func (o *Options) statementLimit(kind StatementKind) (limit int64) {
	limit = DefaultMaxBodyBytes

	if o != nil && o.MaxStatementBytes > 0 {
		// ASVS v5.0.0-1.4.2: Range validation prevents integer overflows. The limit is capped before it is multiplied
		// below.
		limit = min(o.MaxStatementBytes, maxStatementBytesLimit)
	}

	if kind != KindEntityStatement {
		limit += (2*maxChainStatements*limit*4 + 2) / 3
	}

	return limit
}

// SignatureAlgorithms returns the values of the 'alg' header parameter which a function that takes the Options
// accepts: those of Algorithms which are a digital signature, each once and in their order, and the default values
// for Options which are nil or have none. It returns none for Options which every such function refuses.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8.1
func (o *Options) SignatureAlgorithms() (algorithms []jose.SignatureAlgorithm) {
	return o.algorithms()
}

func (o *Options) algorithms() (algorithms []jose.SignatureAlgorithm) {
	if o == nil || len(o.Algorithms) == 0 {
		return slices.Clone(defaultAlgorithms)
	}

	for _, alg := range o.Algorithms {
		// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify self-contained tokens. 'none' and HMAC algorithms
		// are dropped, also when they are configured.
		if slices.Contains(signatureAlgorithms, alg) && !slices.Contains(algorithms, alg) {
			algorithms = append(algorithms, alg)
		}
	}

	return algorithms
}

func (o *Options) now() (now time.Time) {
	if o == nil || o.Clock == nil {
		return clock.Real{}.Now()
	}

	return o.Clock.Now()
}

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() (now time.Time) {
	return c.now
}

func (c fixedClock) NowUTC() (now time.Time) {
	return c.now.UTC()
}

// skew returns the leeway for a time in the future.
func (o *Options) skew() (skew time.Duration) {
	switch {
	case o == nil || o.ClockSkew == 0:
		return DefaultClockSkew
	case o.ClockSkew < 0:
		return 0
	default:
		return o.ClockSkew
	}
}

// overdue returns the leeway for a time in the past, which has no default.
func (o *Options) overdue() (skew time.Duration) {
	if o == nil || o.ClockSkew < 0 {
		return 0
	}

	return o.ClockSkew
}

func (o *Options) understands(claim string) (understands bool) {
	return o != nil && slices.Contains(o.CriticalClaims, claim)
}

func (o *Options) issuedInFuture(issued numericDate) (future bool) {
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. An 'iat' or 'nbf' in the future is
	// refused, with a leeway of ten seconds by default.
	return issued.after(o.now().Add(o.skew()))
}

func (o *Options) expired(expires numericDate) (expired bool) {
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. An 'exp' which has passed is refused,
	// without a leeway by default.
	return !expires.after(o.now().Add(-o.overdue()))
}

func (o *Options) signing() (opts *Options) {
	opts = atOneTime(o)

	opts.Algorithms, opts.ClockSkew, opts.TrustMarkTypes = slices.Clone(signatureAlgorithms), -1, nil

	return opts
}
