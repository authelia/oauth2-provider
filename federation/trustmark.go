// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
)

// TrustMark is the Claims of a Trust Mark. The contents of a Trust Mark which ParseTrustMark returns are not verified
// and MUST NOT be trusted: only a Trust Mark which TrustMarkValidator.Validate returns is.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
type TrustMark struct {
	// Issuer is the value of 'iss', the Entity Identifier of the issuer of the Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Issuer string

	// Subject is the value of 'sub', the Entity Identifier of the Entity which the Trust Mark applies to.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Subject string

	// Type is the value of 'trust_mark_type', the identifier of the type of the Trust Mark, which is compared as an
	// exact string.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Type string

	// IssuedAt is the value of 'iat' in seconds since the epoch. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	IssuedAt int64

	// ExpiresAt is the value of 'exp' in seconds since the epoch, which is 0 for a Trust Mark which does not expire.
	// A value with a fraction is rounded down. In a Trust Mark which TrustMarkValidator.Validate returns it is no
	// later than the 'exp' of the delegation.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	ExpiresAt int64

	// LogoURI is the value of 'logo_uri', a URL which uses the https or http scheme and references a logo. The logo
	// is not fetched.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-13.7
	LogoURI string

	// Ref is the value of 'ref', a URL which uses the https or http scheme and refers to information about the
	// issuance of the Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-13.5
	Ref string

	// Delegation is the value of 'delegation', a Trust Mark delegation in the JWS Compact Serialization.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-13.6
	Delegation string

	// Extra are the Claims which are not defined by the specification, by their names.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
	Extra map[string]json.RawMessage

	// ValidUntil is the time until which the decision of TrustMarkValidator.Validate holds, after which the Trust
	// Mark is validated again: the earliest of the 'exp' of the Trust Mark, the 'exp' of its delegation, the 'exp' of
	// the key of the owner which verified the delegation, the ExpiresAt of the Trust Chain of its issuer and the time
	// at which the Entity Configuration of the Trust Anchor which was given expires, with its keys. It is the zero time
	// in a Trust Mark which Validate did not return, and is not signed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	ValidUntil time.Time
}

// TrustMarkStatusClient obtains the status of a Trust Mark from the Trust Mark Issuer.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
type TrustMarkStatusClient interface {
	// TrustMarkStatus returns the 'status' Claim of the Trust Mark status response of the issuer, whose Trust Chain
	// is given, for the Trust Mark in the JWS Compact Serialization. The response is one whose signature validates
	// with the Federation Entity Keys of the issuer, and which is validated with the options: they are the Options of
	// the validation which asks, and the response is accepted by no other algorithm, time or leeway. An ErrNotFound
	// is the answer of an issuer which does not know the Trust Mark, and every other error is a status which was not
	// obtained.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
	TrustMarkStatus(ctx context.Context, issuer *TrustChain, mark string, opts *Options) (status string, err error)
}

// TrustMarkValidator validates Trust Marks. It is safe for concurrent use when its fields are not changed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
type TrustMarkValidator struct {
	// Chains resolves the Trust Chain of the issuer of a Trust Mark, and is required. Its Trust Anchors are the only
	// Trust Anchors whose Entity Configuration Validate accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	Chains *ChainResolver

	// Status obtains the status of a Trust Mark which does not expire, and of every Trust Mark with
	// AlwaysCheckStatus, and is optional.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	Status TrustMarkStatusClient

	// Options are the options of the validation of the Trust Mark, the delegation and the Entity Configuration of the
	// Trust Anchor. A nil value is the Options of Chains.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
	Options *Options

	// AcceptUnlistedTypes accepts a Trust Mark of a type which the Trust Anchor lists neither in 'trust_mark_issuers'
	// nor in 'trust_mark_owners', which is refused without it. With it every Entity which has a Trust Chain to the
	// Trust Anchor issues a Trust Mark of such a type which is accepted, for itself and for any other Entity: a
	// decision which depends on a type which the Trust Anchor does not list is then one which any Entity of the
	// federation makes.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-17.5
	AcceptUnlistedTypes bool

	// AlwaysCheckStatus asks Status for the status of a Trust Mark which has an 'exp' Claim as well, which is
	// otherwise accepted until it expires: a Trust Mark is then accepted only while its issuer answers that it is
	// 'active'. It has no effect without Status.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4
	AlwaysCheckStatus bool
}

// ParseTrustMark returns the Trust Mark of the JWS Compact Serialization, which is no larger than 65536 bytes. The
// 'typ' header parameter is exactly 'trust-mark+jwt', or a value which Options.TrustMarkTypes lists for the
// 'trust_mark_type' of the Trust Mark. The 'alg' header parameter is in Options.Algorithms, and the 'kid' header
// parameter has a value. The Claims 'iss' and 'sub' are Entity Identifiers, 'trust_mark_type' is a string with a
// value, 'iat' is a number, 'exp' is absent or a number after the epoch, 'logo_uri' and 'ref' are absent or a URL
// which uses the https or http scheme, and 'delegation' is absent or a string with a value. The signature is not
// verified, the times are not compared with the current time, and the delegation is not validated: the contents are
// not verified and MUST NOT be trusted. A Trust Mark which is refused is an ErrInvalidTrustChain, and an
// Options.TrustMarkTypes which accepts the 'typ' of another JWT of this package, or a value which is not a media type
// name that ends in '+jwt', is an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
func ParseTrustMark(compact string, opts *Options) (mark *TrustMark, err error) {
	var parsed *parsedTrustMark

	if parsed, err = parseTrustMark(compact, opts); err != nil {
		return nil, err
	}

	return parsed.mark, nil
}

// VerifyTrustMark returns the Trust Mark of the JWS Compact Serialization when ParseTrustMark accepts it, its
// signature validates with the one key of the keys which has its 'kid', and its times are current within
// Options.ClockSkew of the current time, which is taken once. The keys are the Federation Entity Keys of the Entity
// which issued the Trust Mark, as the Trust Mark Issuer has them for its own Trust Mark status endpoint: the 'iss'
// Claim is not compared, the delegation is not validated, no Trust Anchor is asked and no request is made.
//
// This does not establish trust in the issuer of the Trust Mark, which only TrustMarkValidator.Validate does: a Trust
// Mark which this accepts MUST NOT be trusted by an Entity which is not its issuer.
//
// A Trust Mark which is refused is an ErrInvalidTrustChain, for which the status is 'invalid', except that the error
// of a Trust Mark which is refused only as its 'exp' Claim is in the past is also an ErrTrustMarkExpired, for which
// the status is 'expired'. Keys which are nil or empty are an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
func VerifyTrustMark(compact string, keys *jose.JSONWebKeySet, opts *Options) (mark *TrustMark, err error) {
	if keys == nil || len(keys.Keys) == 0 {
		return nil, ErrServerError.WithCause(errors.New("federation: the keys which the Trust Mark is verified with are nil or empty"))
	}

	var parsed *parsedTrustMark

	opts = atOneTime(opts)

	if parsed, err = parseTrustMark(compact, opts); err != nil {
		return nil, err
	}

	if err = parsed.signed(keys); err != nil {
		return nil, err
	}

	if err = checkTimes(parsed.issued, nil, opts, nameTrustMark); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A Trust Mark which has expired is
	// refused with an error of its own.
	if parsed.expires != nil && opts.expired(*parsed.expires) {
		return nil, ErrInvalidTrustChain.WithDescription("The Claim 'exp' of the %s is in the past.", nameTrustMark).WithCause(ErrTrustMarkExpired)
	}

	return parsed.mark, nil
}

// TrustMarkOption is an option of one call of TrustMarkValidator.Validate.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
type TrustMarkOption func(c *trustMarkCheck)

// WithTrustMarkClock is the TrustMarkOption for a call whose current time is that of the clock and not of the Clock of
// the Options of the TrustMarkValidator or of its Chains: the Trust Mark, its delegation, the Entity Configuration of
// the Trust Anchor, the Trust Chain of the issuer, which Chains resolves with WithClock, and the status response are
// validated at that time. A nil clock changes nothing.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
func WithTrustMarkClock(c clock.Clock) (option TrustMarkOption) {
	return func(check *trustMarkCheck) {
		if c != nil {
			check.clock = c
		}
	}
}

// Validate returns the Trust Mark of the JWS Compact Serialization which the subject presented, after every step of
// Section 7.3. The current time is taken once, from the clock of WithTrustMarkClock when it is given.
//
// The anchor is the Entity Configuration of the Trust Anchor which was used to establish trust in the subject. Only
// its JWS Compact Serialization is used: it is parsed again, is the Entity Configuration of a Trust Anchor of Chains,
// and its signature validates with the keys which are configured for that Trust Anchor. Its 'trust_mark_issuers' and
// 'trust_mark_owners' Claims are the only ones which are used, and those of no other Entity are. An anchor which is
// refused is an ErrInvalidTrustAnchor, and a nil anchor or one which was not parsed is an ErrServerError.
//
// The 'sub' Claim is the subject and the times are current within Options.ClockSkew. The Trust Anchor lists the type
// in 'trust_mark_issuers' or in 'trust_mark_owners', unless AcceptUnlistedTypes is set, and an array of
// 'trust_mark_issuers' which is not empty names the issuer: a type which is only in 'trust_mark_owners' has every
// issuer which its owner delegates to. An issuer which is the subject follows the same rule as any other. A type
// which is in 'trust_mark_owners' requires the 'delegation' Claim, also of an issuer which is the owner. A delegation
// is validated by every step of Section 7.2.2: its 'typ' is 'trust-mark-delegation+jwt', its 'sub' is the issuer of
// the Trust Mark, its 'iss' is the 'sub' of the owner, its 'trust_mark_type' is that of the Trust Mark, its times are
// current, and its signature validates with a key of the 'jwks' of the owner in 'trust_mark_owners'. A delegation of
// a type which has no owner cannot be validated and is refused. A 'delegation' Claim of a delegation is not followed.
// Every identifier is compared as an exact string.
//
// The Trust Chain of the issuer is then resolved by Chains to the same Trust Anchor, which is the only request this
// makes, and the signature validates with a key of the 'jwks' Claim of the Entity Configuration of the issuer in that
// Trust Chain, or with the keys which are configured when the issuer is the Trust Anchor. When that Trust Chain has
// another Entity Configuration of the Trust Anchor which is not older than the anchor, the Trust Mark fulfills the
// rules of the 'trust_mark_issuers' and 'trust_mark_owners' Claims of both. That Entity Configuration is as old as
// the StatementCache of Chains lets it be, which is until it expires: an issuer or the keys of an owner which the
// Trust Anchor has removed are accepted until the Entity Configurations which name them have expired. When Status is
// set and the Trust Mark has no 'exp' Claim, or AlwaysCheckStatus is set as well, the status which the issuer returns
// is 'active'.
//
// The type of the Trust Mark is not compared with a type which the caller expects: the caller MUST decide by the Type
// of the result, and never by the 'trust_mark_type' of the element of the 'trust_marks' Claim which held it.
//
// A Trust Mark which is refused is an ErrInvalidTrustChain. An ErrTemporarilyUnavailable is a Trust Chain of the
// issuer which was not resolved for a transient reason, as ChainResolver.ResolveAll defines it, or a status which was
// not obtained: the Trust Mark is neither accepted nor refused, and the Entity which presents the Trust Mark chooses
// the issuer which causes it. A context which ends is returned as its own error, without an error code. One call
// costs at most one resolution of Chains and one call of Status, and the caller limits the number of Trust Marks of
// one Entity which it validates. The result shares no memory with the anchor or the options.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.2
func (v *TrustMarkValidator) Validate(ctx context.Context, compact, subject string, anchor *EntityStatement, options ...TrustMarkOption) (mark *TrustMark, err error) {
	if v == nil || v.Chains == nil || v.Chains.fetcher == nil {
		return nil, ErrServerError.WithCause(errors.New("federation: the Trust Mark validator has no chain resolver which was made by NewChainResolver"))
	}

	c := v.check(subject, options)

	if err = c.trust(anchor); err != nil {
		return nil, err
	}

	if c.parsed, err = parseTrustMark(compact, c.opts); err != nil {
		return nil, err
	}

	if err = c.claims(); err != nil {
		return nil, err
	}

	if err = c.admit(); err != nil {
		return nil, err
	}

	if err = c.issuer(ctx); err != nil {
		return nil, err
	}

	if err = c.status(ctx, compact); err != nil {
		return nil, err
	}

	return c.result(), nil
}

func (v *TrustMarkValidator) check(subject string, options []TrustMarkOption) (c *trustMarkCheck) {
	opts := v.Options

	if opts == nil {
		opts = v.Chains.opts
	}

	c = &trustMarkCheck{v: v, live: &Options{}, subject: subject}

	if opts != nil {
		*c.live = *opts
	}

	for _, option := range options {
		if option != nil {
			option(c)
		}
	}

	if c.clock != nil {
		c.live.Clock = c.clock
	}

	if c.opts = atOneTime(c.live); c.clock != nil {
		c.clock = c.opts.Clock
	}

	return c
}

// SignTrustMarkDelegation returns a Trust Mark delegation in the JWS Compact Serialization, with the 'typ'
// 'trust-mark-delegation+jwt', in which the owner of the type of Trust Mark delegates its issuance to the issuer. The
// 'iat' Claim is the current time, and the 'exp' Claim is absent for a lifespan of 0 and is otherwise the whole
// seconds of the lifespan after it. A lifespan which is not 0 and is less than a second is refused. The identifiers
// are Entity Identifiers, the type has a value, and the key which signs is one of the public keys of the owner. Every
// error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
func SignTrustMarkDelegation(ctx context.Context, owner Signer, ownerID, issuerID, markType string, lifespan time.Duration, opts *Options) (compact string, err error) {
	for _, id := range []string{ownerID, issuerID} {
		if err = ValidateEntityIdentifier(id); err != nil {
			return "", ErrServerError.WithCause(fmt.Errorf("federation: the Trust Mark delegation names %s, which is not an Entity Identifier: %w", quoteName(id), withoutCode(err)))
		}
	}

	if markType == "" {
		return "", ErrServerError.WithCause(errors.New("federation: the Trust Mark delegation has no type of Trust Mark"))
	}

	opts = opts.signing()

	now := opts.now()

	claims := map[string]any{claimIssuer: ownerID, claimSubject: issuerID, claimTrustMarkType: markType, claimIssuedAt: now.Unix()}

	if lifespan != 0 {
		if lifespan < time.Second {
			return "", ErrServerError.WithCause(errors.New("federation: the Trust Mark delegation has a lifespan which is negative or is less than a second"))
		}

		claims[claimExpiresAt] = now.Unix() + int64(lifespan/time.Second)
	}

	if compact, err = Sign(ctx, owner, TypeTrustMarkDelegation, claims, nil); err != nil {
		return "", err
	}

	var delegation *trustMarkDelegation

	if delegation, err = parseTrustMarkDelegation(compact, opts); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the Trust Mark delegation is not valid: %w", withoutCode(err)))
	}

	if err = checkSigner(ctx, owner, delegation.jws); err != nil {
		return "", err
	}

	return compact, nil
}

// SignTrustMark returns the Trust Mark in the JWS Compact Serialization, with the given 'typ', which is
// 'trust-mark+jwt' when it is empty. Another 'typ' is a media type name which ends in '+jwt', with or without a
// top-level type, each name of at most 127 of the characters of a restricted name of RFC 6838, and is never the 'typ'
// of another JWT of this package or of a JWT of OAuth 2.0 or OpenID Connect which this module issues or accepts, such
// as 'at+jwt', 'logout+jwt' and 'dpop+jwt', with or without 'application/' and in any case. The Trust Mark is one which
// ParseTrustMark accepts with that 'typ': it is refused otherwise, before it is signed, as is one without a time of
// issue, one which expires no later than it is issued, one with an Extra Claim which the specification defines, one
// with a delegation which is not a Trust Mark delegation for its issuer and its type or which expires no later than
// the Trust Mark is issued, and one which is signed with a key which is not one of the public keys of the signer. The
// signature of the delegation is not verified. Every error is an ErrServerError.
//
// No time of the Trust Mark or of its delegation is compared with the current time, and Options.Algorithms and
// Options.TrustMarkTypes are not used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
func SignTrustMark(ctx context.Context, signer Signer, mark *TrustMark, typ string, opts *Options) (compact string, err error) {
	var claims map[string]any

	if claims, typ, opts, err = mark.checked(typ, opts); err != nil {
		return "", err
	}

	if compact, err = Sign(ctx, signer, typ, claims, nil); err != nil {
		return "", err
	}

	var parsed *parsedTrustMark

	if parsed, err = parseTrustMark(compact, opts); err != nil {
		return "", ErrServerError.WithCause(fmt.Errorf("federation: the Trust Mark is not valid: %w", withoutCode(err)))
	}

	if err = checkSigner(ctx, signer, parsed.jws); err != nil {
		return "", err
	}

	return compact, nil
}

// CheckTrustMark returns an error unless SignTrustMark signs the Trust Mark with the given 'typ', by every check which
// SignTrustMark makes before it signs: nothing is signed and no key is used. Every error is an ErrServerError.
//
// It is for an Entity which issues a Trust Mark, before it does. It does not validate a Trust Mark which was
// received: it verifies no signature, compares no time and no Trust Anchor, and a Trust Mark which it accepts MUST NOT
// be trusted for it. Only TrustMarkValidator.Validate validates one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.1
func CheckTrustMark(mark *TrustMark, typ string, opts *Options) (err error) {
	_, _, _, err = mark.checked(typ, opts)

	return err
}

// TrustMarkDelegation is the Claims of a Trust Mark delegation. The contents of a Trust Mark delegation which
// ParseTrustMarkDelegation returns are not verified and MUST NOT be trusted.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
type TrustMarkDelegation struct {
	// Issuer is the value of 'iss', the Entity Identifier of the owner of the type of Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	Issuer string

	// Subject is the value of 'sub', the Entity Identifier of the issuer which the issuance is delegated to.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	Subject string

	// Type is the value of 'trust_mark_type', the identifier of the type of Trust Mark, which is compared as an exact
	// string.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	Type string

	// IssuedAt is the value of 'iat' in seconds since the epoch. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	IssuedAt int64

	// ExpiresAt is the value of 'exp' in seconds since the epoch, which is 0 for a delegation which does not expire.
	// A value with a fraction is rounded down.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
	ExpiresAt int64
}

// ParseTrustMarkDelegation returns the Trust Mark delegation of the JWS Compact Serialization, which is no larger
// than 65536 bytes. The 'typ' header parameter is exactly 'trust-mark-delegation+jwt', the 'alg' header parameter is
// in Options.Algorithms, and the 'kid' header parameter has a value. The Claims 'iss' and 'sub' are Entity
// Identifiers, 'trust_mark_type' is a string with a value, 'iat' is a number, and 'exp' is absent or a number after
// the epoch. The signature is not verified, which only TrustMarkValidator.Validate does with the keys of the owner in
// the Entity Configuration of the Trust Anchor, and the times are not compared with the current time: the contents
// are not verified and MUST NOT be trusted. A delegation which is refused is an ErrInvalidTrustChain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.2
func ParseTrustMarkDelegation(compact string, opts *Options) (delegation *TrustMarkDelegation, err error) {
	var parsed *trustMarkDelegation

	if err = opts.check(); err != nil {
		return nil, err
	}

	if parsed, err = parseTrustMarkDelegation(compact, opts); err != nil {
		return nil, err
	}

	delegation = &TrustMarkDelegation{Issuer: parsed.issuer, Subject: parsed.subject, Type: parsed.markType, IssuedAt: parsed.issued.ceil()}

	if parsed.expires != nil {
		delegation.ExpiresAt = parsed.expires.floor()
	}

	return delegation, nil
}

// UnverifiedTrustMarkIssuer returns the 'iss' Claim of a JWT of at most 65536 bytes, which is a string with a value.
// Nothing of the JWT is verified, and it is not known to be a Trust Mark: the result is the Entity which the JWT
// claims to be from, MUST NOT be trusted, and is only for a Trust Mark status endpoint to tell a JWT which it did not
// issue, which it answers with the status code 404, before VerifyTrustMark. A JWT which is refused is an
// ErrInvalidRequest.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
func UnverifiedTrustMarkIssuer(compact string) (issuer string, err error) {
	var claims map[string]json.RawMessage

	if len(compact) > maxTrustMarkLength {
		return "", ErrInvalidRequest.WithDescription("The Trust Mark is larger than %d bytes.", maxTrustMarkLength)
	}

	if claims, err = unverifiedTrustMarkClaims(compact); err != nil {
		return "", ErrInvalidRequest.WithDescription("The Trust Mark is not a JWT in the JWS Compact Serialization whose payload is a JSON object.").WithCause(withoutCode(err))
	}

	if issuer, err = decodeString(claims[claimIssuer]); err != nil || issuer == "" {
		return "", ErrInvalidRequest.WithDescription("The Trust Mark has no Claim '%s' which is a string with a value.", claimIssuer).WithCause(withoutCode(err))
	}

	return issuer, nil
}

type parsedTrustMark struct {
	mark    *TrustMark
	jws     *parsedJWS
	issued  numericDate
	expires *numericDate
}

type trustMarkDelegation struct {
	issuer   string
	subject  string
	markType string
	issued   numericDate
	expires  *numericDate
	jws      *parsedJWS
}

type trustMarkCheck struct {
	v       *TrustMarkValidator
	clock   clock.Clock
	opts    *Options
	live    *Options
	subject string

	anchor     *EntityStatement
	configured *TrustAnchor
	parsed     *parsedTrustMark
	delegation *trustMarkDelegation
	chain      *TrustChain

	ownerKeyExpires *int64
	anchorExpires   time.Time
}

func (m *TrustMark) claims() (claims map[string]any, err error) {
	claims = make(map[string]any, len(m.Extra))

	for name, value := range m.Extra {
		if slices.Contains(trustMarkClaimNames, name) {
			return nil, fmt.Errorf("federation: the Trust Mark has the Claim '%s' among the Claims which the specification does not define", name)
		}

		claims[name] = value
	}

	if m.IssuedAt <= 0 {
		return nil, errors.New("federation: the Trust Mark has no time at which it is issued")
	}

	claims[claimIssuer], claims[claimSubject], claims[claimTrustMarkType], claims[claimIssuedAt] = m.Issuer, m.Subject, m.Type, m.IssuedAt

	if m.ExpiresAt != 0 {
		if m.ExpiresAt <= m.IssuedAt {
			return nil, errors.New("federation: the Trust Mark expires no later than it is issued")
		}

		claims[claimExpiresAt] = m.ExpiresAt
	}

	for name, value := range map[string]string{claimLogoURI: m.LogoURI, claimReference: m.Ref, claimDelegation: m.Delegation} {
		if value != "" {
			claims[name] = value
		}
	}

	return claims, nil
}

func (m *TrustMark) checked(typ string, opts *Options) (claims map[string]any, headerType string, signing *Options, err error) {
	if m == nil {
		return nil, "", nil, ErrServerError.WithCause(errors.New("federation: the Trust Mark is nil"))
	}

	if typ == "" {
		typ = TypeTrustMark
	}

	if claims, err = m.claims(); err != nil {
		return nil, "", nil, ErrServerError.WithCause(err)
	}

	signing = opts.signing()

	signing.TrustMarkTypes = map[string][]string{m.Type: {typ}}

	if err = checkTrustMarkTypes(signing); err != nil {
		return nil, "", nil, err
	}

	// ASVS v5.0.0-9.2.2: A token is of one type, which its recipients check. A Trust Mark is not signed with the 'typ'
	// of a token of OAuth 2.0 or OpenID Connect, as which it could be used.
	if isTypeOf(typ, moduleTypes) {
		return nil, "", nil, ErrServerError.WithCause(fmt.Errorf("federation: the 'typ' value %s of the Trust Mark is the 'typ' of a JWT of OAuth 2.0 or OpenID Connect", quoteName(typ)))
	}

	if err = checkTrustMarkClaims(claims); err != nil {
		return nil, "", nil, ErrServerError.WithCause(err)
	}

	if err = m.delegated(signing); err != nil {
		return nil, "", nil, ErrServerError.WithCause(err)
	}

	return claims, typ, signing, nil
}

func (m *TrustMark) delegated(opts *Options) (err error) {
	if m.Delegation == "" {
		return nil
	}

	var delegation *trustMarkDelegation

	if delegation, err = parseTrustMarkDelegation(m.Delegation, opts); err != nil {
		return fmt.Errorf("federation: the delegation of the Trust Mark is not valid: %w", withoutCode(err))
	}

	switch {
	case delegation.subject != m.Issuer:
		return errors.New("federation: the delegation of the Trust Mark is not for its issuer")
	case delegation.markType != m.Type:
		return errors.New("federation: the delegation of the Trust Mark is not for its type")
	case delegation.expires != nil && delegation.expires.floor() <= m.IssuedAt:
		return errors.New("federation: the delegation of the Trust Mark expires no later than the Trust Mark is issued")
	}

	return nil
}

func checkTrustMarkClaims(claims map[string]any) (err error) {
	var payload []byte

	if payload, err = encodeValue(claims); err != nil {
		return fmt.Errorf("federation: the Claims of the Trust Mark could not be marshaled: %w", err)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A Trust Mark which its
	// recipients refuse for its size is not signed.
	if base64.RawURLEncoding.EncodedLen(len(payload)) > maxTrustMarkLength {
		return errors.New("federation: the Trust Mark is larger than is permitted")
	}

	if err = (&parsedTrustMark{mark: &TrustMark{}}).decode(payload); err != nil {
		return fmt.Errorf("federation: the Trust Mark is not valid: %w", withoutCode(err))
	}

	return nil
}

func checkSigner(ctx context.Context, signer Signer, jws *parsedJWS) (err error) {
	var keys *jose.JSONWebKeySet

	if keys, err = signer.PublicKeys(ctx); err != nil {
		return ErrServerError.WithCause(fmt.Errorf("federation: the public keys of the signer could not be obtained: %w", err))
	}

	// ASVS v5.0.0-9.1.3: Tokens are verified with key material which the issuer publishes. What was signed with a key
	// that the signer does not publish is not returned.
	if err = jws.verify(keys); err != nil {
		return ErrServerError.WithCause(fmt.Errorf("federation: the key which signs is not one of the public keys of the signer: %w", withoutCode(err)))
	}

	return nil
}

func isOtherType(typ string) (other bool) {
	return isTypeOf(typ, otherTypes)
}

func isTypeOf(typ string, types []string) (is bool) {
	if len(typ) >= len(mediaTypeApplication) && strings.EqualFold(typ[:len(mediaTypeApplication)], mediaTypeApplication) {
		typ = typ[len(mediaTypeApplication):]
	}

	return slices.ContainsFunc(types, func(other string) bool {
		return strings.EqualFold(typ, other)
	})
}

func isTrustMarkHeaderType(typ string) (is bool) {
	if len(typ) <= len(suffixJWT) || !strings.EqualFold(typ[len(typ)-len(suffixJWT):], suffixJWT) {
		return false
	}

	top, sub, both := strings.Cut(typ, "/")

	if !both {
		return isRestrictedName(top)
	}

	return isRestrictedName(top) && isRestrictedName(sub) && len(sub) > len(suffixJWT)
}

func isRestrictedName(name string) (is bool) {
	if name == "" || len(name) > maxRestrictedNameLength {
		return false
	}

	for i := range len(name) {
		c := name[i]

		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i != 0 && strings.IndexByte(restrictedNameSymbols, c) >= 0:
		default:
			return false
		}
	}

	return true
}

func checkTrustMarkTypes(opts *Options) (err error) {
	if opts == nil {
		return nil
	}

	for markType, types := range opts.TrustMarkTypes {
		for _, typ := range types {
			// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type. A configuration which accepts the
			// 'typ' of another token for a Trust Mark is refused.
			if !isTrustMarkHeaderType(typ) || isOtherType(typ) {
				return ErrServerError.WithCause(fmt.Errorf("federation: the option TrustMarkTypes accepts the 'typ' value %s for the Trust Mark type %s, which is not a media type name which ends in '%s' or is the 'typ' of another JWT", quoteName(typ), quoteName(markType), suffixJWT))
			}
		}
	}

	return nil
}

func trustMarkHeaderType(compact string, opts *Options) (typ string, err error) {
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A Trust Mark which is too
	// large is refused before it is parsed.
	if len(compact) > maxTrustMarkLength {
		return "", statementError(nil, "The Trust Mark is larger than is permitted.")
	}

	segments := strings.Split(compact, ".")

	if len(segments) != 3 {
		return "", statementError(nil, "The Trust Mark is not a JWS in the JWS Compact Serialization.")
	}

	var (
		raw    []byte
		header map[string]json.RawMessage
	)

	if raw, err = base64.RawURLEncoding.Strict().DecodeString(segments[0]); err != nil {
		return "", statementError(err, "The JWT header is not base64url encoded.")
	}

	if header, err = decodeObject(raw); err != nil {
		return "", statementError(err, "The JWT header is not a JSON object without duplicate member names.")
	}

	if typ, err = headerString(header, headerType); err != nil {
		return "", statementJWSError(err)
	}

	if typ == TypeTrustMark {
		return typ, nil
	}

	var markType string

	// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type. Another 'typ' than 'trust-mark+jwt' is
	// accepted only when Options.TrustMarkTypes lists it for the type of the Trust Mark, which is not the default.
	if markType, err = trustMarkType(compact); err != nil || opts == nil || !slices.Contains(opts.TrustMarkTypes[markType], typ) {
		return "", statementError(err, "The JWT header parameter 'typ' is not '%s' or a value which is accepted for the type of the Trust Mark.", TypeTrustMark)
	}

	return typ, nil
}

func parseTrustMark(compact string, opts *Options) (p *parsedTrustMark, err error) {
	if err = opts.check(); err != nil {
		return nil, err
	}

	if err = checkTrustMarkTypes(opts); err != nil {
		return nil, err
	}

	var typ string

	if typ, err = trustMarkHeaderType(compact, opts); err != nil {
		return nil, err
	}

	p = &parsedTrustMark{mark: &TrustMark{}}

	if p.jws, err = parseJWS(compact, typ, opts); err != nil {
		return nil, statementJWSError(err)
	}

	if err = p.decode(p.jws.payload); err != nil {
		return nil, err
	}

	return p, nil
}

func (p *parsedTrustMark) decode(payload []byte) (err error) {
	var claims map[string]json.RawMessage

	if claims, err = decodeObject(payload); err != nil {
		return statementError(err, "The JWT payload is not a JSON object without duplicate member names.")
	}

	for _, claim := range trustMarkClaims {
		raw, ok := claims[claim.name]

		switch {
		case ok:
			err = claim.decode(p, raw)
		case claim.required:
			return statementError(nil, "The Claim '%s' of the Trust Mark is absent.", claim.name)
		}

		if err != nil {
			return trustMarkClaimError(err, nameTrustMark, claim.name)
		}
	}

	for name, raw := range claims {
		if slices.Contains(trustMarkClaimNames, name) {
			continue
		}

		if p.mark.Extra == nil {
			p.mark.Extra = map[string]json.RawMessage{}
		}

		p.mark.Extra[name] = raw
	}

	return nil
}

func parseTrustMarkDelegation(compact string, opts *Options) (d *trustMarkDelegation, err error) {
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A delegation which is too
	// large is refused before it is parsed.
	if len(compact) > maxTrustMarkLength {
		return nil, statementError(nil, "The Trust Mark delegation is larger than is permitted.")
	}

	var claims map[string]json.RawMessage

	d = &trustMarkDelegation{}

	// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type. A delegation has its own 'typ', so that a
	// Trust Mark is not accepted as one.
	if d.jws, err = parseJWS(compact, TypeTrustMarkDelegation, opts); err != nil {
		if e, ok := errors.AsType[*Error](err); ok {
			return nil, statementError(e.cause, "The Claim 'delegation' is not a Trust Mark delegation: %s", e.Description)
		}

		return nil, statementError(err, "The Claim 'delegation' is not a Trust Mark delegation.")
	}

	if claims, err = decodeObject(d.jws.payload); err != nil {
		return nil, statementError(err, "The JWT payload of the Trust Mark delegation is not a JSON object without duplicate member names.")
	}

	for _, claim := range trustMarkDelegationClaims {
		raw, ok := claims[claim.name]

		switch {
		case ok:
			err = claim.decode(d, raw)
		case claim.required:
			return nil, statementError(nil, "The Claim '%s' of the Trust Mark delegation is absent.", claim.name)
		}

		if err != nil {
			return nil, trustMarkClaimError(err, "Trust Mark delegation", claim.name)
		}
	}

	return d, nil
}

func trustMarkClaimError(err error, token, name string) (converted error) {
	reason := reasonNotValid

	if fault, ok := errors.AsType[*claimError](err); ok {
		reason = fault.reason
	}

	return statementError(err, "The Claim '%s' of the %s %s.", name, token, reason)
}

func decodeValue(raw json.RawMessage) (value string, err error) {
	if value, err = decodeString(raw); err != nil || value == "" {
		return "", &claimError{"is not a string with a value", err}
	}

	return value, nil
}

func decodeWebURL(raw json.RawMessage) (value string, err error) {
	if value, err = decodeString(raw); err != nil {
		return "", &claimError{reasonNotString, err}
	}

	// ASVS v5.0.0-1.2.2: Only safe URL schemes are permitted. A 'logo_uri' or 'ref' uses https or http, which refuses
	// javascript: and data:.
	if u, err := url.Parse(value); err != nil || (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) || u.Hostname() == "" {
		return "", &claimError{"is not a URL which uses the https or http scheme and has a host component", err}
	}

	return value, nil
}

func decodeExpiration(raw json.RawMessage) (expires *numericDate, err error) {
	var date numericDate

	if date, err = decodeNumericDate(raw); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-1.4.2: Range validation is used on numbers. An 'exp' which is not after the epoch is refused.
	if date.floor() <= 0 {
		return nil, &claimError{reasonNotAfterEpoch, nil}
	}

	return &date, nil
}

func checkTimes(issued numericDate, expires *numericDate, opts *Options, token string) (err error) {
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A Trust Mark or a delegation which is
	// issued in the future is refused.
	if opts.issuedInFuture(issued) {
		return statementError(nil, "The Claim 'iat' of the %s is in the future.", token)
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A Trust Mark or a delegation which has
	// expired is refused.
	if expires != nil && opts.expired(*expires) {
		return statementError(nil, "The Claim 'exp' of the %s is in the past.", token)
	}

	return nil
}

func (c *trustMarkCheck) trust(anchor *EntityStatement) (err error) {
	if anchor == nil || anchor.compact == "" {
		return ErrServerError.WithCause(errors.New("federation: the Entity Configuration of the Trust Anchor is not an Entity Statement which was parsed"))
	}

	var chain *TrustChain

	// ASVS v5.0.0-9.1.3: Trust comes from preconfigured sources. The Entity Configuration which decides about Trust
	// Marks is verified again with the configured keys of its Trust Anchor.
	if chain, err = ValidateTrustChain([]string{anchor.compact}, c.v.Chains.anchors, c.opts); err != nil {
		if errors.Is(err, ErrServerError) {
			return err
		}

		return ErrInvalidTrustAnchor.WithDescription("The Entity Statement is not the Entity Configuration of a Trust Anchor which is trusted, with a signature which validates with its keys.").WithCause(withoutCode(err))
	}

	c.anchor, c.anchorExpires = chain.Statements[0], chain.ExpiresAt

	for i := range c.v.Chains.anchors {
		if c.v.Chains.anchors[i].EntityID == chain.TrustAnchor {
			c.configured = &c.v.Chains.anchors[i]
		}
	}

	// ASVS v5.0.0-16.5.3: Validation fails closed. A Trust Anchor whose Entity Configuration was not verified is an
	// error.
	if c.configured == nil || !c.anchor.verified() || c.anchor.Issuer != c.configured.EntityID {
		return ErrServerError.WithCause(errors.New("federation: the Entity Configuration of the Trust Anchor was not verified"))
	}

	return nil
}

func (c *trustMarkCheck) claims() (err error) {
	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. A Trust Mark about another Entity than the
	// one which presents it is refused.
	if c.parsed.mark.Subject != c.subject {
		return statementError(nil, "The Claim 'sub' of the Trust Mark is not the Entity which presented the Trust Mark.")
	}

	return checkTimes(c.parsed.issued, c.parsed.expires, c.opts, nameTrustMark)
}

func (c *trustMarkCheck) admit() (err error) {
	mark := c.parsed.mark

	issuers, listed := c.anchor.TrustMarkIssuers[mark.Type]
	owner, owned := c.anchor.TrustMarkOwners[mark.Type]

	switch {
	// ASVS v5.0.0-9.1.3: Tokens are accepted from trusted sources only. The Trust Anchor lists the type, unless
	// AcceptUnlistedTypes is set, which is not the default.
	case !listed && !owned && !c.v.AcceptUnlistedTypes:
		return statementError(nil, "The Trust Anchor does not list the type of the Trust Mark in its 'trust_mark_issuers' or 'trust_mark_owners' Claim.")
	// ASVS v5.0.0-9.1.3: Tokens are accepted from trusted sources for their issuer only. The issuer is one which the
	// Trust Anchor trusts for the type.
	case len(issuers) != 0 && !slices.Contains(issuers, mark.Issuer):
		return statementError(nil, "The issuer of the Trust Mark is not an issuer which the Trust Anchor trusts for its type.")
	}

	switch {
	case mark.Delegation == "" && !owned:
		return nil
	// ASVS v5.0.0-16.5.3: Validation fails closed. A missing delegation of a type with an owner is refused, as is one
	// which cannot be validated.
	case mark.Delegation == "":
		return statementError(nil, "The Trust Mark has no 'delegation' Claim, which its type requires as the Trust Anchor names an owner of it.")
	case !owned:
		return statementError(nil, "The Claim 'delegation' of the Trust Mark cannot be validated, as the Trust Anchor names no owner of its type.")
	}

	return c.delegated(owner)
}

func (c *trustMarkCheck) delegated(owner TrustMarkOwner) (err error) {
	if c.delegation == nil {
		if c.delegation, err = parseTrustMarkDelegation(c.parsed.mark.Delegation, c.opts); err != nil {
			return err
		}
	}

	d, mark := c.delegation, c.parsed.mark

	switch {
	// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. The delegation is for this issuer and this type,
	// by the owner which the Trust Anchor names.
	case d.subject != mark.Issuer:
		return statementError(nil, "The Claim 'sub' of the Trust Mark delegation is not the issuer of the Trust Mark.")
	case d.issuer != owner.Subject:
		return statementError(nil, "The Claim 'iss' of the Trust Mark delegation is not the owner which the Trust Anchor names for the type of the Trust Mark.")
	case d.markType != mark.Type:
		return statementError(nil, "The Claim 'trust_mark_type' of the Trust Mark delegation is not the type of the Trust Mark.")
	}

	if err = checkTimes(d.issued, d.expires, c.opts, "Trust Mark delegation"); err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature with keys of a
	// trusted source. The Trust Anchor states the keys of the owner.
	if err = d.jws.verify(owner.JWKS); err != nil {
		if e, ok := errors.AsType[*Error](err); ok {
			return statementError(e.cause, "The Trust Mark delegation is not signed by the owner which the Trust Anchor names: %s", e.Description)
		}

		return statementError(err, "The Trust Mark delegation is not signed by the owner which the Trust Anchor names.")
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.4
	if expires, ok := owner.keyExpiries[d.jws.kid]; ok && (c.ownerKeyExpires == nil || expires < *c.ownerKeyExpires) {
		c.ownerKeyExpires = &expires
	}

	return nil
}

func (c *trustMarkCheck) issuer(ctx context.Context) (err error) {
	if err = c.resolve(ctx); err != nil {
		return err
	}

	if last := c.chain.Statements[len(c.chain.Statements)-1]; c.newer(last) {
		c.anchor = last

		// ASVS v5.0.0-9.1.3: Tokens are accepted from trusted sources only. A newer Entity Configuration of the Trust
		// Anchor is applied as well, so that an older one does not keep an issuer which was removed.
		if err = c.admit(); err != nil {
			return err
		}
	}

	keys := c.chain.Statements[0].JWKS

	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of a trusted source. The keys are those of the validated
	// Trust Chain of the issuer, or the configured ones for a Trust Anchor.
	if c.parsed.mark.Issuer == c.configured.EntityID {
		keys = c.configured.Keys
	}

	return c.parsed.signed(keys)
}

func (p *parsedTrustMark) signed(keys *jose.JSONWebKeySet) (err error) {
	// ASVS v5.0.0-9.1.1: Self-contained tokens are validated by their digital signature. A Trust Mark is accepted only
	// when a key of its issuer verifies it.
	if err = p.jws.verify(keys); err != nil {
		if e, ok := errors.AsType[*Error](err); ok {
			return statementError(e.cause, "The Trust Mark is not signed by its issuer: %s", e.Description)
		}

		return statementError(err, "The Trust Mark is not signed by its issuer.")
	}

	return nil
}

func (c *trustMarkCheck) resolve(ctx context.Context) (err error) {
	issuer, anchor := c.parsed.mark.Issuer, c.configured.EntityID

	if c.chain, err = c.v.Chains.Resolve(ctx, issuer, WithTrustAnchors(anchor), WithClock(c.clock)); err != nil {
		_, ok := errors.AsType[*Error](err)

		switch {
		case !ok, errors.Is(err, ErrServerError):
			return err
		case errors.Is(err, ErrTemporarilyUnavailable):
			return ErrTemporarilyUnavailable.WithDescription("The Trust Chain of the issuer of the Trust Mark could not be resolved at this time.").WithCause(withoutCode(err))
		default:
			return statementError(err, "The issuer of the Trust Mark has no valid Trust Chain to the Trust Anchor.")
		}
	}

	// ASVS v5.0.0-16.5.3: Validation fails closed. A Trust Chain which is not the one of this issuer to this Trust
	// Anchor is an error.
	if c.chain == nil || len(c.chain.Statements) == 0 || c.chain.Subject != issuer || c.chain.TrustAnchor != anchor || !c.chain.Statements[0].verified() {
		return ErrServerError.WithCause(errors.New("federation: the chain resolver returned a Trust Chain which is not that of the issuer of the Trust Mark"))
	}

	return nil
}

func (c *trustMarkCheck) newer(statement *EntityStatement) (newer bool) {
	if !statement.IsEntityConfiguration() || statement.Issuer != c.configured.EntityID || !statement.verified() {
		return false
	}

	return statement.compact != c.anchor.compact && statement.IssuedAt >= c.anchor.IssuedAt
}

func (c *trustMarkCheck) status(ctx context.Context, compact string) (err error) {
	if c.v.Status == nil || (c.parsed.expires != nil && !c.v.AlwaysCheckStatus) {
		return nil
	}

	var status string

	status, err = c.v.Status.TrustMarkStatus(ctx, c.chain, compact, c.live)

	// ASVS v5.0.0-16.5.3: Validation fails closed. A status which is required and could not be obtained, or which is
	// not 'active', does not accept the Trust Mark.
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("federation: the context ended before the status of the Trust Mark was obtained: %w", ctx.Err())
	case errors.Is(err, ErrNotFound):
		return statementError(err, "The status of the Trust Mark is required and its issuer does not know the Trust Mark.")
	case err != nil:
		return ErrTemporarilyUnavailable.WithDescription("The status of the Trust Mark, which is required, could not be obtained from its issuer at this time.").WithCause(withoutCode(err))
	case status != StatusActive:
		return statementError(fmt.Errorf("federation: the status of the Trust Mark is %q", status), "The status of the Trust Mark is required and its status at its issuer is not '%s'.", StatusActive)
	}

	return nil
}

func (c *trustMarkCheck) result() (mark *TrustMark) {
	mark = &TrustMark{}

	*mark = *c.parsed.mark

	if c.delegation != nil && c.delegation.expires != nil {
		if bound := c.delegation.expires.floor(); mark.ExpiresAt == 0 || bound < mark.ExpiresAt {
			mark.ExpiresAt = bound
		}
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The decision ends with the first of
	// the Trust Mark, its delegation, the key of the owner, the chain of the issuer and the Trust Anchor.
	mark.ValidUntil = c.chain.ExpiresAt

	if expires := time.Unix(mark.ExpiresAt, 0); mark.ExpiresAt != 0 && expires.Before(mark.ValidUntil) {
		mark.ValidUntil = expires
	}

	if c.ownerKeyExpires != nil {
		if expires := time.Unix(*c.ownerKeyExpires, 0); expires.Before(mark.ValidUntil) {
			mark.ValidUntil = expires
		}
	}

	if c.anchorExpires.Before(mark.ValidUntil) {
		mark.ValidUntil = c.anchorExpires
	}

	return mark
}
