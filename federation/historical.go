// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"authelia.com/provider/jose"
)

// HistoricalKey is a Federation Entity Key which an Entity used in the past, with the times which bound its use. The
// key MUST NOT be considered valid after ExpiresAt, and is not valid before NotBefore or once it is revoked.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
type HistoricalKey struct {
	// Key is the public key, with the 'kid' which matches the key. A key which VerifyHistoricalKeys returns has no
	// key material when its type is not understood, when it does not parse and when it is an RSA key of fewer than
	// 2048 bits.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	Key jose.JSONWebKey

	// IssuedAt is the value of 'iat' in seconds since the epoch, the time when the key was issued, which is 0 when
	// it is absent. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	IssuedAt int64

	// ExpiresAt is the value of 'exp' in seconds since the epoch, after which the key MUST NOT be considered valid.
	// A value with a fraction is rounded down.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	ExpiresAt int64

	// NotBefore is the value of 'nbf' in seconds since the epoch, before which the key is not valid, which is 0 when
	// it is absent. A value with a fraction is rounded up.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	NotBefore int64

	// Revoked is the value of 'revoked', which is nil for a key which is not revoked.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	Revoked *KeyRevocation
}

// KeyRevocation is the properties of the revocation of a HistoricalKey.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
type KeyRevocation struct {
	// RevokedAt is the value of 'revoked_at' in seconds since the epoch, the time when the key was revoked or must be
	// considered revoked. A value with a fraction is rounded down.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	RevokedAt int64

	// Reason is the value of 'reason', which is empty when it is absent. A value other than ReasonUnspecified,
	// ReasonCompromised and ReasonSuperseded is one which a federation defines and is returned as it is.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.3
	Reason string
}

// VerifyHistoricalKeys returns the historical keys of the Entity from the response of its federation historical keys
// endpoint. The keys are the Federation Entity Keys which the Entity uses now, from a Trust Chain which
// ValidateTrustChain accepted or from a TrustAnchor. The signature is verified with the one of them which has the
// 'kid' of the JWT before any Claim is read, and never with a key of the JWT or of the set.
//
// The JWT is no larger than 262144 bytes. Its 'typ' header parameter is exactly 'jwk-set+jwt', its 'alg' is in
// Options.Algorithms and its 'kid' has a value. The Claim 'iss' is the Entity Identifier of the Entity, as an exact
// string. The Claim 'iat' is present, after the epoch and not in the future, 'nbf' is absent or not in the future and
// 'exp' is absent or not in the past, within Options.ClockSkew of the current time, which is taken once. The Claim
// 'sub' is absent. The Claim 'keys' is an array of JWKs, which is permitted to be empty.
//
// Every key has a 'kid' which no other has and an 'exp' which is a number after the epoch. Its 'iat' and 'nbf' are
// absent or a number. Its 'revoked' is absent or an object whose 'revoked_at' is a number after the epoch and whose
// 'reason' is absent or a string, which is returned as it is. A key with private or symmetric key material refuses
// the response. A key whose type is not understood, which does not parse or which is an RSA key of fewer than 2048
// bits is returned without key material, with its times and its revocation. No key is left out for its times.
//
// A response which is refused is an ErrInvalidTrustChain. An Entity Identifier which is not valid, and keys which are
// nil or empty, are an ErrServerError. The response has no expiry.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
func VerifyHistoricalKeys(compact, entity string, keys *jose.JSONWebKeySet, opts *Options) (historical []HistoricalKey, err error) {
	var t *tokenClaims

	if err = checkExpectedEntity(entity, nameHistoricalKeys); err != nil {
		return nil, err
	}

	if t, err = kindHistoricalKeys.open(compact, keys, opts); err != nil {
		return nil, err
	}

	return t.historicalKeys(entity)
}

// SignHistoricalKeys returns the response of the federation historical keys endpoint of the issuer, signed with the
// Federation Entity Key of the Signer. The Claims are 'iss', which is the issuer, 'iat', which is the current time,
// and 'keys', in which every key has its 'kid' and 'exp', its 'iat' and 'nbf' when they are not 0, and its 'revoked'
// when it is not nil, with a 'reason' when it is not empty. Every key is a valid public key with key material which
// VerifyHistoricalKeys returns, a 'kid' which no other has and an ExpiresAt after the epoch, and every revocation has
// a RevokedAt after the epoch: a key with private or symmetric key material and an RSA key of fewer than 2048 bits
// are refused. A response which VerifyHistoricalKeys refuses, and one which is larger than 262144 bytes when it is
// signed, are refused before they are signed. The keys are not changed. Every error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
func SignHistoricalKeys(ctx context.Context, signer Signer, issuer string, keys []HistoricalKey, opts *Options) (compact string, err error) {
	if err = kindHistoricalKeys.issuer(issuer); err != nil {
		return "", err
	}

	members := make([]map[string]any, len(keys))

	for i := range keys {
		if members[i], err = keys[i].member(); err != nil {
			return "", kindHistoricalKeys.unsigned(fmt.Errorf("the key at index %d %w", i, err))
		}
	}

	opts = opts.signing()

	now := opts.now()

	claims := map[string]any{claimIssuer: issuer, claimIssuedAt: now.Unix(), jwkSetKeys: members}

	var (
		t      *tokenClaims
		parsed []HistoricalKey
	)

	if t, err = kindHistoricalKeys.check(claims, opts); err != nil {
		return "", err
	}

	if parsed, err = t.historicalKeys(issuer); err != nil {
		return "", kindHistoricalKeys.unsigned(err)
	}

	for i := range parsed {
		if !parsed[i].Key.Valid() {
			return "", kindHistoricalKeys.unsigned(fmt.Errorf("the key at index %d is not usable", i))
		}
	}

	return kindHistoricalKeys.sign(ctx, signer, claims, opts)
}

func (t *tokenClaims) historicalKeys(entity string) (historical []HistoricalKey, err error) {
	if _, ok := t.claims[claimSubject]; ok {
		return nil, t.kind.refuse(nil, "The Claim '%s' of the %s is present, which makes it the signed JWK Set of the keys of an Entity Type.", claimSubject, t.kind.name)
	}

	if err = t.expected(claimIssuer, entity, "the Entity Identifier of the Entity which the keys are expected from"); err != nil {
		return nil, err
	}

	if _, _, err = t.times(true, false); err != nil {
		return nil, err
	}

	var entries []json.RawMessage

	if _, err = t.required(jwkSetKeys); err != nil {
		return nil, err
	}

	if entries, err = jwkSetEntries(t.payload); err != nil {
		return nil, t.fault(err, jwkSetKeys)
	}

	historical = make([]HistoricalKey, len(entries))

	rules := &jwkRules{kids: make(map[string]struct{}, len(entries))}

	for i, entry := range entries {
		if historical[i], err = decodeHistoricalKey(entry, rules); err != nil {
			return nil, t.fault(nestedError(fmt.Sprintf("has the key at index %d, which", i), err), jwkSetKeys)
		}
	}

	return historical, nil
}

func decodeHistoricalKey(raw json.RawMessage, rules *jwkRules) (historical HistoricalKey, err error) {
	var (
		members map[string]json.RawMessage
		key     *jose.JSONWebKey
	)

	if members, err = decodeObject(raw); err != nil {
		return historical, &claimError{reasonNotObject, err}
	}

	if key, err = decodeJWK(raw, rules); err != nil {
		return historical, err
	}

	if key == nil {
		key = &jose.JSONWebKey{}

		key.KeyID, _ = decodeString(members[jwkKeyID])
	}

	historical.Key = *key

	for _, member := range historicalKeyMembers {
		value, ok := members[member.name]

		switch {
		case ok:
			err = member.decode(&historical, value)
		case member.required:
			return historical, absentMember(member.name)
		}

		if err != nil {
			return historical, nestedError(fmt.Sprintf("has the member '%s' which", member.name), err)
		}
	}

	return historical, nil
}

func decodeKeyRevocation(raw json.RawMessage) (revoked *KeyRevocation, err error) {
	var (
		members map[string]json.RawMessage
		date    *numericDate
	)

	if members, err = decodeObject(raw); err != nil {
		return nil, &claimError{reasonNotObject, err}
	}

	value, ok := members[claimRevokedAt]
	if !ok {
		return nil, absentMember(claimRevokedAt)
	}

	if date, err = decodeExpiration(value); err != nil {
		return nil, nestedError(fmt.Sprintf("has the member '%s' which", claimRevokedAt), err)
	}

	revoked = &KeyRevocation{RevokedAt: date.floor()}

	if value, ok = members[claimReason]; ok {
		if revoked.Reason, err = decodeString(value); err != nil {
			return nil, &claimError{fmt.Sprintf("has the member '%s' which %s", claimReason, reasonNotString), err}
		}
	}

	return revoked, nil
}

func (h *HistoricalKey) member() (member map[string]any, err error) {
	switch {
	case !h.Key.IsPublic() || !h.Key.Valid():
		return nil, errors.New("is not a valid public key")
	case h.Key.KeyID == "":
		return nil, errors.New("has no 'kid'")
	case h.ExpiresAt <= 0:
		return nil, errors.New("has no time after the epoch at which it expires")
	case h.Revoked != nil && h.Revoked.RevokedAt <= 0:
		return nil, errors.New("has a revocation without a time after the epoch at which it is revoked")
	}

	var (
		data []byte
		jwk  map[string]json.RawMessage
	)

	if data, err = h.Key.MarshalJSON(); err != nil {
		return nil, fmt.Errorf("could not be marshaled: %w", err)
	}

	if jwk, err = decodeObject(data); err != nil {
		return nil, fmt.Errorf("could not be marshaled: %w", err)
	}

	member = make(map[string]any, len(jwk))

	for name, value := range jwk {
		member[name] = value
	}

	member[claimExpiresAt] = h.ExpiresAt

	if h.IssuedAt != 0 {
		member[claimIssuedAt] = h.IssuedAt
	}

	if h.NotBefore != 0 {
		member[claimNotBefore] = h.NotBefore
	}

	if h.Revoked != nil {
		revoked := map[string]any{claimRevokedAt: h.Revoked.RevokedAt}

		if h.Revoked.Reason != "" {
			revoked[claimReason] = h.Revoked.Reason
		}

		member[claimRevoked] = revoked
	}

	return member, nil
}

var (
	kindHistoricalKeys = tokenKind{nameHistoricalKeys, TypeJWKSet, maxKeysJWTLength, ErrInvalidTrustChain}

	historicalKeyMembers = []struct {
		name     string
		required bool
		decode   func(h *HistoricalKey, raw json.RawMessage) (err error)
	}{
		{claimExpiresAt, true, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date *numericDate

			if date, err = decodeExpiration(raw); err == nil {
				h.ExpiresAt = date.floor()
			}

			return err
		}},
		{claimIssuedAt, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date numericDate

			if date, err = decodeNumericDate(raw); err == nil {
				h.IssuedAt = date.ceil()
			}

			return err
		}},
		{claimNotBefore, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			var date numericDate

			if date, err = decodeNumericDate(raw); err == nil {
				h.NotBefore = date.ceil()
			}

			return err
		}},
		{claimRevoked, false, func(h *HistoricalKey, raw json.RawMessage) (err error) {
			h.Revoked, err = decodeKeyRevocation(raw)

			return err
		}},
	}
)
