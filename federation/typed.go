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

type tokenKind struct {
	name  string
	typ   string
	limit int
	code  *Error
}

type tokenClaims struct {
	kind    tokenKind
	payload []byte
	claims  map[string]json.RawMessage
	opts    *Options
	signing bool
}

func checkExpectedEntity(entity, token string) (err error) {
	if err = ValidateEntityIdentifier(entity); err != nil {
		return ErrServerError.WithCause(fmt.Errorf("federation: an Entity which the %s is expected to name is not an Entity Identifier: %w", token, withoutCode(err)))
	}

	return nil
}

func lifespanSeconds(lifespan time.Duration) (seconds int64, err error) {
	if lifespan < time.Second {
		return 0, errors.New("it has a lifespan which is negative or is less than a second")
	}

	return int64(lifespan / time.Second), nil
}

func (k tokenKind) refuse(cause error, format string, args ...any) (err error) {
	return k.code.WithDescription(format, args...).WithCause(withoutCode(cause))
}

func (k tokenKind) unsigned(cause error) (err error) {
	return ErrServerError.WithCause(fmt.Errorf("federation: the %s is not valid: %w", k.name, withoutCode(cause)))
}

func (k tokenKind) issuer(issuer string) (err error) {
	if err = ValidateEntityIdentifier(issuer); err != nil {
		return k.unsigned(fmt.Errorf("the issuer is not an Entity Identifier: %w", withoutCode(err)))
	}

	return nil
}

func (k tokenKind) open(compact string, keys *jose.JSONWebKeySet, opts *Options) (t *tokenClaims, err error) {
	return k.openTyped(compact, exactType(k.typ), keys, opts)
}

func (k tokenKind) openTyped(compact string, checkType func(header map[string]json.RawMessage) (err error), keys *jose.JSONWebKeySet, opts *Options) (t *tokenClaims, err error) {
	// ASVS v5.0.0-16.5.3: Validation fails closed. A token without keys to verify it is an error and is not accepted.
	if keys == nil || len(keys.Keys) == 0 {
		return nil, ErrServerError.WithCause(fmt.Errorf("federation: the %s has no keys which its signature is verified with", k.name))
	}

	if err = opts.check(); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A token which is too large
	// is refused before it is parsed.
	if len(compact) > k.limit {
		return nil, k.refuse(nil, "The %s is larger than is permitted.", k.name)
	}

	opts = atOneTime(opts)

	var jws *parsedJWS

	// ASVS v5.0.0-9.1.1, v5.0.0-9.2.2: Self-contained tokens are validated by their signature and their type before
	// their contents are accepted. No Claim is read until the 'typ', the 'alg' and the signature were checked.
	if jws, err = parseTypedJWS(compact, checkType, opts); err == nil {
		err = jws.verify(keys)
	}

	if err != nil {
		e, ok := errors.AsType[*Error](err)
		if !ok {
			return nil, k.code.WithCause(err)
		}

		return nil, k.refuse(e.cause, "%s", e.Description)
	}

	return k.read(jws.payload, opts)
}

func (k tokenKind) read(payload []byte, opts *Options) (t *tokenClaims, err error) {
	t = &tokenClaims{kind: k, payload: payload, opts: opts}

	if t.claims, err = decodeObject(payload); err != nil {
		return nil, k.refuse(err, "The JWT payload is not a JSON object without duplicate member names.")
	}

	return t, nil
}

func (k tokenKind) check(claims map[string]any, opts *Options) (t *tokenClaims, err error) {
	var payload []byte

	if payload, err = json.Marshal(claims); err != nil {
		return nil, k.unsigned(fmt.Errorf("the Claims could not be marshaled: %w", err))
	}

	if t, err = k.read(payload, opts); err != nil {
		return nil, k.unsigned(err)
	}

	t.signing = true

	return t, nil
}

func (k tokenKind) sign(ctx context.Context, signer Signer, claims map[string]any, opts *Options) (compact string, err error) {
	if compact, err = signBounded(ctx, signer, k.typ, claims, nil, k.limit); err != nil {
		return "", err
	}

	var jws *parsedJWS

	if jws, err = parseJWS(compact, k.typ, opts); err != nil {
		return "", k.unsigned(err)
	}

	if err = checkSigner(ctx, signer, jws); err != nil {
		return "", err
	}

	return compact, nil
}

func (t *tokenClaims) fault(err error, name string) (converted error) {
	reason := reasonNotValid

	if fault, ok := errors.AsType[*claimError](err); ok {
		reason = fault.reason
	}

	return t.kind.refuse(err, "The Claim '%s' of the %s %s.", name, t.kind.name, reason)
}

func (t *tokenClaims) required(name string) (raw json.RawMessage, err error) {
	raw, ok := t.claims[name]
	if !ok {
		return nil, t.kind.refuse(nil, "The Claim '%s' of the %s is absent.", name, t.kind.name)
	}

	return raw, nil
}

func (t *tokenClaims) value(name string) (value string, err error) {
	var raw json.RawMessage

	if raw, err = t.required(name); err != nil {
		return "", err
	}

	if value, err = decodeValue(raw); err != nil {
		return "", t.fault(err, name)
	}

	return value, nil
}

func (t *tokenClaims) expected(name, expected, what string) (err error) {
	var value string

	if value, err = t.value(name); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.2: A token is validated to be meant for its purpose. The issuer, the subject and the other
	// expected Claims are compared as exact strings.
	if value != expected {
		return t.kind.refuse(nil, "The Claim '%s' of the %s is not %s.", name, t.kind.name, what)
	}

	return nil
}

func (t *tokenClaims) date(name string, required bool, decode func(raw json.RawMessage) (*numericDate, error)) (date *numericDate, err error) {
	raw, ok := t.claims[name]

	switch {
	case ok:
		if date, err = decode(raw); err != nil {
			return nil, t.fault(err, name)
		}
	case required:
		_, err = t.required(name)
	}

	return date, err
}

func (t *tokenClaims) times(issuedRequired, expiresRequired bool) (issued, expires *numericDate, err error) {
	var before *numericDate

	if issued, err = t.date(claimIssuedAt, issuedRequired, decodeIssued); err != nil {
		return nil, nil, err
	}

	if before, err = t.date(claimNotBefore, false, decodeDate); err != nil {
		return nil, nil, err
	}

	if expires, err = t.date(claimExpiresAt, expiresRequired, decodeExpiration); err != nil {
		return nil, nil, err
	}

	switch {
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The 'iat', 'nbf' and 'exp' are each
	// compared with the current time when they are present.
	case issued != nil && t.opts.issuedInFuture(*issued):
		return nil, nil, t.kind.refuse(nil, "The Claim '%s' of the %s is in the future.", claimIssuedAt, t.kind.name)
	case before != nil && t.opts.issuedInFuture(*before):
		return nil, nil, t.kind.refuse(nil, "The Claim '%s' of the %s is in the future.", claimNotBefore, t.kind.name)
	case expires != nil && t.opts.expired(*expires):
		return nil, nil, t.kind.refuse(nil, "The Claim '%s' of the %s is in the past.", claimExpiresAt, t.kind.name)
	}

	return issued, expires, nil
}

func decodeIssued(raw json.RawMessage) (date *numericDate, err error) {
	var issued numericDate

	if issued, err = decodeIssuedAt(raw); err != nil {
		return nil, err
	}

	return &issued, nil
}

func decodeDate(raw json.RawMessage) (date *numericDate, err error) {
	var decoded numericDate

	if decoded, err = decodeNumericDate(raw); err != nil {
		return nil, err
	}

	return &decoded, nil
}

func nestedError(prefix string, err error) (nested error) {
	if fault, ok := errors.AsType[*claimError](err); ok {
		return &claimError{prefix + " " + fault.reason, fault.cause}
	}

	return &claimError{prefix + " " + reasonNotValid, err}
}

func absentMember(name string) (err error) {
	return &claimError{fmt.Sprintf("has no member '%s'", name), nil}
}
