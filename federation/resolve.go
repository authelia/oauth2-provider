// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/jose"
)

// ResolveResponse is the Claims of a resolve response, which is the statement of a resolver about a subject. The
// resolver validates the Trust Chain and the Trust Marks and applies the metadata policies: a ResolveResponse which
// VerifyResolveResponse returns is signed by the resolver, and no signature within it is verified.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.3
type ResolveResponse struct {
	// Issuer is the value of 'iss', the Entity Identifier of the resolver which issued the response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	Issuer string

	// Subject is the value of 'sub', the Entity Identifier of the subject of the response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	Subject string

	// IssuedAt is the value of 'iat' in seconds since the epoch. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	IssuedAt int64

	// ExpiresAt is the value of 'exp' in seconds since the epoch, which is no later than the 'exp' of every Entity
	// Statement of TrustChain and of every Trust Mark of TrustMarks. A value with a fraction is rounded down.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	ExpiresAt int64

	// Metadata is the value of 'metadata', the Resolved Metadata of the subject as the resolver states it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	Metadata Metadata

	// TrustChain is the value of 'trust_chain', the Entity Statements of the Trust Chain from the subject to the Trust
	// Anchor which the resolver selected. No signature of them is verified.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	TrustChain []string

	// TrustMarks is the value of 'trust_marks', the Trust Marks of the subject which the resolver states are valid.
	// No signature of them is verified.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	TrustMarks []TrustMarkEntry

	// Audience is the value of 'aud', which is absent or the one Entity Identifier of the party which made a request
	// which was authenticated.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
	Audience []string
}

// VerifyResolveResponse returns the resolve response of the resolver about the subject. The keys are the Federation
// Entity Keys of the resolver, from a Trust Chain which ValidateTrustChain accepted or from a TrustAnchor. The
// signature is verified with the one of them which has the 'kid' of the JWT before any Claim is read, and never with
// a key of the JWT or of the Trust Chain within it. The 'trust_chain' header parameter is not read.
//
// The JWT is no larger than 1048576 bytes. Its 'typ' header parameter is exactly 'resolve-response+jwt', its 'alg'
// is in Options.Algorithms and its 'kid' has a value. The Claim 'iss' is the resolver and the Claim 'sub' is the
// subject, each as an exact string. The Claim 'aud' is absent or the one value self, which is the Entity Identifier
// of the caller, as a string or an array of one: a self which is empty is a request which was not authenticated, for
// which a response with an 'aud' is refused. The Claim 'iat' is present, after the epoch and not in the future,
// 'nbf' is absent or not in the future and 'exp' is present and not in the past, within Options.ClockSkew of the
// current time, which is taken once.
//
// The Claim 'metadata' is an object of objects without a parameter which is null. The Claim 'trust_chain' has from 1
// to 13 Entity Statements which each pass ParseEntityStatement, of which the first is the Entity Configuration of
// the subject and each is issued by the subject of the next. The Claim 'trust_marks' is absent or an array as it is
// in an Entity Configuration, in which the type of every element is the type of its Trust Mark and the 'sub' of
// every Trust Mark is the subject. The Claim 'exp' is no later than the 'exp' of every Entity Statement of the Trust
// Chain and of every Trust Mark. The 'exp' of a key of the Trust Chain and the 'exp' of the delegation of a Trust
// Mark are not compared: Section 8.3.2 names the 'exp' of the Trust Chain and of the Trust Marks only.
//
// The response is the statement of the resolver. No signature of the Trust Chain or of a Trust Mark is verified, the
// Trust Chain is not checked to end at a Trust Anchor of the caller, and the metadata is not compared with it. A
// caller which does not trust the resolver for these passes TrustChain to ValidateTrustChain with its own Trust
// Anchors and uses the Metadata of the result.
//
// A response which is refused is an ErrInvalidTrustChain. A resolver, a subject or a self with a value which is not
// an Entity Identifier, and keys which are nil or empty, are an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-17.2.3
func VerifyResolveResponse(compact, resolver, subject, self string, keys *jose.JSONWebKeySet, opts *Options) (response *ResolveResponse, err error) {
	var t *tokenClaims

	for _, entity := range []string{resolver, subject} {
		if err = checkExpectedEntity(entity, nameResolveResponse); err != nil {
			return nil, err
		}
	}

	if self != "" {
		if err = checkExpectedEntity(self, nameResolveResponse); err != nil {
			return nil, err
		}
	}

	if t, err = kindResolveResponse.open(compact, keys, opts); err != nil {
		return nil, err
	}

	return t.resolveResponse(resolver, subject, &self)
}

// SignResolveResponse returns the resolve response, signed with the Federation Entity Key of the Signer, which is
// the resolver. The Claims are 'iss', 'sub', 'iat', 'exp', 'metadata' and 'trust_chain', 'trust_marks' when the
// response has a Trust Mark, and 'aud' as a string when the response has an Audience.
//
// The Issuer and the Subject are Entity Identifiers, the Metadata is not nil and the Audience is absent or one Entity
// Identifier. The IssuedAt is after the epoch and is not after the current time, and the ExpiresAt is after the
// IssuedAt and after the current time. The TrustChain and the TrustMarks are those which VerifyResolveResponse
// accepts for the Subject at the current time. The ExpiresAt is no later than the ExpiresAt which ValidateTrustChain
// gives the TrustChain, which counts the 'exp' of its Entity Statements, of the keys which verified them and of the
// keys of the subject, nor later than the 'exp' of every Trust Mark and of the delegation of every Trust Mark, each
// of which is read from the JWT itself. A response which is larger than 1048576 bytes when it is signed is refused
// before it is signed.
//
// No signature of the Trust Chain, of a Trust Mark or of a delegation is verified, but the 'kid' of every Entity
// Statement of the Trust Chain names a key of the Entity Statement which verifies it that is usable at the current
// time. The response is not changed.
// Every error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.3.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-7.2.1
func SignResolveResponse(ctx context.Context, signer Signer, response *ResolveResponse, opts *Options) (compact string, err error) {
	var (
		claims map[string]any
		t      *tokenClaims
	)

	opts = opts.signing()

	now := opts.now()

	if claims, err = response.claims(now); err != nil {
		return "", kindResolveResponse.unsigned(err)
	}

	if t, err = kindResolveResponse.check(claims, opts); err != nil {
		return "", err
	}

	if _, err = t.resolveResponse(response.Issuer, response.Subject, nil); err != nil {
		return "", kindResolveResponse.unsigned(err)
	}

	return kindResolveResponse.sign(ctx, signer, claims, opts)
}

func (r *ResolveResponse) claims(now time.Time) (claims map[string]any, err error) {
	if r == nil {
		return nil, errors.New("it is nil")
	}

	for _, entity := range []string{r.Issuer, r.Subject} {
		if err = ValidateEntityIdentifier(entity); err != nil {
			return nil, fmt.Errorf("it names %s, which is not an Entity Identifier: %w", quoteName(entity), withoutCode(err))
		}
	}

	switch {
	case r.IssuedAt <= 0:
		return nil, errors.New("it has no time after the epoch at which it is issued")
	case r.IssuedAt > now.Unix():
		return nil, errors.New("it is issued in the future")
	case r.ExpiresAt <= r.IssuedAt:
		return nil, errors.New("it expires no later than it is issued")
	case r.ExpiresAt <= now.Unix():
		return nil, errors.New("it is expired")
	case r.Metadata == nil:
		return nil, errors.New("it has no metadata")
	case len(r.Audience) > 1:
		return nil, errors.New("it has more than one audience")
	}

	claims = map[string]any{
		claimIssuer:     r.Issuer,
		claimSubject:    r.Subject,
		claimIssuedAt:   r.IssuedAt,
		claimExpiresAt:  r.ExpiresAt,
		claimMetadata:   r.Metadata,
		claimTrustChain: r.TrustChain,
	}

	if len(r.TrustMarks) != 0 {
		claims[claimTrustMarks] = r.TrustMarks
	}

	if len(r.Audience) == 1 {
		claims[claimAudience] = r.Audience[0]
	}

	return claims, nil
}

func (t *tokenClaims) resolveResponse(resolver, subject string, self *string) (response *ResolveResponse, err error) {
	var issued, expires *numericDate

	response = &ResolveResponse{Issuer: resolver, Subject: subject}

	if err = t.expected(claimIssuer, resolver, "the Entity Identifier of the resolver which the response is expected from"); err != nil {
		return nil, err
	}

	if err = t.expected(claimSubject, subject, "the Entity Identifier of the Entity which the response is expected to be about"); err != nil {
		return nil, err
	}

	if issued, expires, err = t.times(true, true); err != nil {
		return nil, err
	}

	response.IssuedAt, response.ExpiresAt = issued.ceil(), expires.floor()

	bound := int64(numericDateMaximum)

	for _, step := range []func(response *ResolveResponse, bound *int64) error{t.resolvedMetadata, t.resolvedChain, t.resolvedMarks} {
		if err = step(response, &bound); err != nil {
			return nil, err
		}
	}

	if err = t.resolvedAudience(response, self); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A resolve response does not outlive a
	// statement or a Trust Mark within it.
	if expires.after(time.Unix(bound, 0)) {
		return nil, t.kind.refuse(nil, "The Claim '%s' of the %s is later than the expiry of an Entity Statement of its Trust Chain or of one of its Trust Marks.", claimExpiresAt, t.kind.name)
	}

	return response, nil
}

func (t *tokenClaims) resolvedMetadata(response *ResolveResponse, _ *int64) (err error) {
	var raw json.RawMessage

	if raw, err = t.required(claimMetadata); err != nil {
		return err
	}

	if response.Metadata, err = decodeMetadata(raw); err != nil {
		return t.fault(err, claimMetadata)
	}

	return nil
}

func (t *tokenClaims) resolvedChain(response *ResolveResponse, bound *int64) (err error) {
	var raw json.RawMessage

	if raw, err = t.required(claimTrustChain); err != nil {
		return err
	}

	if response.TrustChain, err = decodeStrings(raw); err != nil {
		return t.fault(&claimError{reasonNotStrings, err}, claimTrustChain)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The length of the chain is
	// checked before a statement of it is parsed.
	if err = validateChainLength(response.TrustChain, maxChainIntermediates); err != nil {
		return t.chainFault(err)
	}

	v := &chainValidator{statements: make([]*EntityStatement, len(response.TrustChain)), opts: t.opts}

	for j, compact := range response.TrustChain {
		if v.statements[j], err = ParseEntityStatement(compact, KindEntityStatement, t.opts); err != nil {
			return t.fault(&claimError{fmt.Sprintf("has at index %d a value which is not an Entity Statement which is valid", j), err}, claimTrustChain)
		}
	}

	for _, step := range []func() error{v.shape, v.links} {
		if err = step(); err != nil {
			return t.chainFault(err)
		}
	}

	// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. The chain in the response is the one of its
	// subject.
	if v.statements[0].Subject != response.Subject {
		return t.kind.refuse(nil, "The Claim '%s' of the %s is not the Trust Chain of the Entity of its Claim '%s'.", claimTrustChain, t.kind.name, claimSubject)
	}

	if t.signing {
		if err = v.keyed(); err != nil {
			return t.chainFault(err)
		}

		*bound = min(*bound, v.expires().Unix())
	} else {
		*bound = min(*bound, v.statementsExpire())
	}

	return nil
}

func (t *tokenClaims) chainFault(err error) (converted error) {
	if e, ok := errors.AsType[*Error](err); ok {
		return t.kind.refuse(e.cause, "The Claim '%s' of the %s is not a Trust Chain: %s", claimTrustChain, t.kind.name, e.Description)
	}

	return t.fault(err, claimTrustChain)
}

func (t *tokenClaims) resolvedMarks(response *ResolveResponse, bound *int64) (err error) {
	raw, ok := t.claims[claimTrustMarks]
	if !ok {
		return nil
	}

	if response.TrustMarks, err = decodeTrustMarks(raw); err != nil {
		return t.fault(err, claimTrustMarks)
	}

	for _, mark := range response.TrustMarks {
		var (
			claims  map[string]json.RawMessage
			expires *numericDate
		)

		if claims, err = unverifiedTrustMarkClaims(mark.TrustMark); err != nil {
			return t.fault(err, claimTrustMarks)
		}

		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. Every Trust Mark in the response is about its
		// subject.
		if subject, err := decodeString(claims[claimSubject]); err != nil || subject != response.Subject {
			return t.fault(&claimError{fmt.Sprintf("has a Trust Mark whose '%s' is not the '%s' of the %s", claimSubject, claimSubject, t.kind.name), err}, claimTrustMarks)
		}

		if value, ok := claims[claimExpiresAt]; ok {
			if expires, err = decodeExpiration(value); err != nil {
				return t.fault(&claimError{fmt.Sprintf("has a Trust Mark whose '%s' is not a number after the epoch", claimExpiresAt), err}, claimTrustMarks)
			}

			*bound = min(*bound, expires.floor())
		}

		if value, ok := claims[claimDelegation]; ok && t.signing {
			if expires, err = delegationExpiry(value); err != nil {
				return t.fault(&claimError{fmt.Sprintf("has a Trust Mark whose '%s' is not a Trust Mark delegation with an '%s' which is absent or a number after the epoch", claimDelegation, claimExpiresAt), err}, claimTrustMarks)
			}

			if expires != nil {
				*bound = min(*bound, expires.floor())
			}
		}
	}

	return nil
}

func delegationExpiry(raw json.RawMessage) (expires *numericDate, err error) {
	var (
		delegation string
		claims     map[string]json.RawMessage
	)

	if delegation, err = decodeString(raw); err != nil {
		return nil, err
	}

	if claims, err = unverifiedTrustMarkClaims(delegation); err != nil {
		return nil, err
	}

	value, ok := claims[claimExpiresAt]
	if !ok {
		return nil, nil
	}

	return decodeExpiration(value)
}

func (t *tokenClaims) resolvedAudience(response *ResolveResponse, self *string) (err error) {
	raw, ok := t.claims[claimAudience]
	if !ok {
		return nil
	}

	// ASVS v5.0.0-9.2.3: A token is accepted only by the service which it is intended for. A response with an audience
	// is refused by a party which did not authenticate.
	if self != nil && *self == "" {
		return t.kind.refuse(nil, "The Claim '%s' of the %s is present in the response to a request which was not authenticated.", claimAudience, t.kind.name)
	}

	if response.Audience, err = decodeAudience(raw); err != nil {
		return t.fault(err, claimAudience)
	}

	if len(response.Audience) == 1 {
		err = ValidateEntityIdentifier(response.Audience[0])
	}

	if len(response.Audience) != 1 || err != nil {
		return t.fault(&claimError{"is not one Entity Identifier", err}, claimAudience)
	}

	// ASVS v5.0.0-9.2.3: A token is accepted only by the service which it is intended for. The audience, when it is
	// present, is exactly the Entity which made the request.
	if self != nil && response.Audience[0] != *self {
		return t.kind.refuse(nil, "The Claim '%s' of the %s is not the Entity Identifier of the party which made the request.", claimAudience, t.kind.name)
	}

	return nil
}
