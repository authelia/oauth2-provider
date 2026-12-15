// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"
)

// VerifySignedJWKS returns the usable keys of the signed JWK Set of the Entity, which the 'signed_jwks_uri' metadata
// parameter of an Entity Type of the Entity references, and the time after which they MUST NOT be used, which is the
// earliest of the 'exp' Claim of the JWT and the 'exp' member of every key which is returned, and is the zero time only
// when none of them is present. A value with a fraction is rounded down. The keys are the Federation Entity Keys of the
// Entity, from a Trust Chain which ValidateTrustChain accepted or from a TrustAnchor. The signature is verified with
// the one of them which has the 'kid' of the JWT before any Claim is read, and never with a key of the JWT or of the
// set.
//
// The JWT is no larger than 262144 bytes. Its 'typ' header parameter is exactly 'jwk-set+jwt', its 'alg' is in
// Options.Algorithms and its 'kid' has a value. The Claims 'iss' and 'sub' are both the Entity Identifier of the
// Entity, as an exact string. The Claim 'iat' is absent or after the epoch and not in the future, 'nbf' is absent or
// not in the future and 'exp' is absent or not in the past, within Options.ClockSkew of the current time, which is
// taken once. The Claim 'keys' is an array of JWKs, of which a 'kid' is not required and is not required to be
// unique.
//
// A key with private or symmetric key material refuses the set. A key is left out when its type is not understood,
// when it does not parse, when it is an RSA key of fewer than 2048 bits, when it has a 'revoked' member, when its
// 'exp' member is not a number after the current time, and when its 'nbf' member is not a number at or before the
// current time, within Options.ClockSkew. A set without a key which remains is refused.
//
// A key is an encryption key when its 'use' is 'enc', and, without a 'use', when its 'key_ops' has an operation of
// encryption or its 'alg' is an algorithm of encryption. A key is a signing key in the same way. A 'use' which is
// neither 'sig' nor 'enc' is a 'use' and makes the key neither, and a 'use' which is not a string with a value is no
// 'use'. A set is refused when it has an encryption key and another key without a 'use', and when it has a signing
// key and an encryption key without a 'use', which is permitted to be the one key.
//
// A set which is refused is an ErrInvalidMetadata. An Entity Identifier which is not valid, and keys which are nil
// or empty, are an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-20.7
func VerifySignedJWKS(compact, entity string, keys *jose.JSONWebKeySet, opts *Options) (jwks *jose.JSONWebKeySet, expires time.Time, err error) {
	var (
		t     *tokenClaims
		bound *int64
	)

	if err = checkExpectedEntity(entity, nameSignedJWKS); err != nil {
		return nil, time.Time{}, err
	}

	if t, err = kindSignedJWKS.open(compact, keys, opts); err != nil {
		return nil, time.Time{}, err
	}

	if jwks, bound, err = t.signedJWKS(entity); err != nil {
		return nil, time.Time{}, err
	}

	if bound != nil {
		expires = time.Unix(*bound, 0)
	}

	return jwks, expires, nil
}

// SignJWKS returns a signed JWK Set of the keys of an Entity Type of the issuer, signed with the Federation Entity
// Key of the Signer. The Claims are 'keys', 'iss' and 'sub', which are both the issuer, 'iat', which is the time of
// the Options, and 'exp', which is the whole seconds of the lifespan after it and is absent when the lifespan is 0. A
// lifespan which is not 0 and is less than a second is refused. Every key is a valid public key which
// VerifySignedJWKS returns: a key with private or symmetric key material and an RSA key of fewer than 2048 bits are
// refused. A set which VerifySignedJWKS refuses, and one which is larger than 262144 bytes when it is signed, are
// refused before they are signed. The keys are not changed. Every error is an ErrServerError.
//
// The current time is that of Options.Clock, which is taken once, and Options.ClockSkew and Options.Algorithms are not
// used.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func SignJWKS(ctx context.Context, signer Signer, issuer string, keys *jose.JSONWebKeySet, lifespan time.Duration, opts *Options) (compact string, err error) {
	if err = kindSignedJWKS.issuer(issuer); err != nil {
		return "", err
	}

	if keys == nil {
		return "", kindSignedJWKS.unsigned(errors.New("it has no keys"))
	}

	for i := range keys.Keys {
		if !keys.Keys[i].IsPublic() || !keys.Keys[i].Valid() {
			return "", kindSignedJWKS.unsigned(fmt.Errorf("the key at index %d is not a valid public key", i))
		}
	}

	opts = opts.signing()

	now := opts.now()

	claims := map[string]any{jwkSetKeys: keys.Keys, claimIssuer: issuer, claimSubject: issuer, claimIssuedAt: now.Unix()}

	if lifespan != 0 {
		var seconds int64

		if seconds, err = lifespanSeconds(lifespan); err != nil {
			return "", kindSignedJWKS.unsigned(err)
		}

		claims[claimExpiresAt] = now.Unix() + seconds
	}

	var (
		t      *tokenClaims
		parsed *jose.JSONWebKeySet
	)

	if t, err = kindSignedJWKS.check(claims, opts); err != nil {
		return "", err
	}

	if parsed, _, err = t.signedJWKS(issuer); err != nil {
		return "", kindSignedJWKS.unsigned(err)
	}

	if len(parsed.Keys) != len(keys.Keys) {
		return "", kindSignedJWKS.unsigned(errors.New("it has a key which is not usable"))
	}

	return kindSignedJWKS.sign(ctx, signer, claims, opts)
}

type jwkRules struct {
	kids     map[string]struct{}
	timed    bool
	opts     *Options
	expiries map[string]int64
	earliest *int64
}

func (t *tokenClaims) signedJWKS(entity string) (jwks *jose.JSONWebKeySet, expires *int64, err error) {
	var date *numericDate

	for _, name := range []string{claimIssuer, claimSubject} {
		if err = t.expected(name, entity, "the Entity Identifier of the Entity which the keys are expected from"); err != nil {
			return nil, nil, err
		}
	}

	if _, date, err = t.times(false, false); err != nil {
		return nil, nil, err
	}

	if _, err = t.required(jwkSetKeys); err != nil {
		return nil, nil, err
	}

	if jwks, expires, err = decodeApplicationJWKS(t.payload, t.opts); err != nil {
		return nil, nil, t.fault(err, jwkSetKeys)
	}

	if date != nil {
		bound := date.floor()

		if expires != nil {
			bound = min(bound, *expires)
		}

		expires = &bound
	}

	return jwks, expires, nil
}

func decodeJWKS(raw json.RawMessage, opts *Options) (keys *jose.JSONWebKeySet, expiries map[string]int64, err error) {
	var entries []json.RawMessage

	if entries, err = jwkSetEntries(raw); err != nil {
		return nil, nil, err
	}

	rules := &jwkRules{kids: map[string]struct{}{}, timed: true, opts: opts, expiries: map[string]int64{}}

	if keys, err = decodeJWKEntries(entries, rules); err != nil {
		return nil, nil, err
	}

	return keys, rules.expiries, nil
}

func decodeApplicationJWKS(raw json.RawMessage, opts *Options) (keys *jose.JSONWebKeySet, expires *int64, err error) {
	var entries []json.RawMessage

	if entries, err = jwkSetEntries(raw); err != nil {
		return nil, nil, err
	}

	if err = checkKeyUses(entries); err != nil {
		return nil, nil, err
	}

	rules := &jwkRules{timed: true, opts: opts}

	if keys, err = decodeJWKEntries(entries, rules); err != nil {
		return nil, nil, err
	}

	return keys, rules.earliest, nil
}

func jwkSetEntries(raw json.RawMessage) (entries []json.RawMessage, err error) {
	var set map[string]json.RawMessage

	if set, err = decodeObject(raw); err != nil {
		return nil, fmt.Errorf("federation: the JWK Set is not a JSON object: %w", err)
	}

	member, ok := set[jwkSetKeys]
	if !ok {
		return nil, errors.New("federation: the JWK Set has no 'keys' member")
	}

	if entries, err = decodeArray(member); err != nil {
		return nil, fmt.Errorf("federation: the 'keys' member of the JWK Set is not an array: %w", err)
	}

	return entries, nil
}

func decodeJWKEntries(entries []json.RawMessage, rules *jwkRules) (keys *jose.JSONWebKeySet, err error) {
	keys = &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(entries))}

	for i, entry := range entries {
		var key *jose.JSONWebKey

		if key, err = decodeJWK(entry, rules); err != nil {
			return nil, fmt.Errorf("federation: the key at index %d of the JWK Set is not valid: %w", i, err)
		}

		if key != nil {
			keys.Keys = append(keys.Keys, *key)
		}
	}

	if len(keys.Keys) == 0 {
		return nil, errNoUsableKey
	}

	return keys, nil
}

func checkKeyUses(entries []json.RawMessage) (err error) {
	var (
		signing                     bool
		encryption, unlabeled, both int
	)

	for i, entry := range entries {
		var members map[string]json.RawMessage

		if members, err = decodeObject(entry); err != nil {
			return fmt.Errorf("federation: the key at index %d of the JWK Set is not a JSON object: %w", i, err)
		}

		use, _ := decodeString(members[jwkUse])

		s, e := keyPurposes(members, use)

		signing = signing || s

		if e {
			encryption++
		}

		if use == "" {
			unlabeled++
		}

		if e && use == "" {
			both++

			if s {
				return &claimError{"has a key without a 'use' which is a signing key and an encryption key", nil}
			}
		}
	}

	switch {
	case encryption == 0 || unlabeled == 0:
		return nil
	case encryption == 1 && unlabeled == 1 && both == 1 && !signing:
		return nil
	default:
		return &claimError{"has an encryption key and a key without a 'use'", nil}
	}
}

func keyPurposes(members map[string]json.RawMessage, use string) (signing, encryption bool) {
	switch use {
	case "":
		break
	case jwkUseSignature:
		return true, false
	case jwkUseEncryption:
		return false, true
	default:
		return false, false
	}

	operations, _ := decodeStrings(members[jwkKeyOperations])

	for _, operation := range operations {
		signing = signing || slices.Contains(signingKeyOperations, operation)
		encryption = encryption || slices.Contains(encryptionKeyOperations, operation)
	}

	if signing || encryption {
		return signing, encryption
	}

	alg, _ := decodeString(members[jwkAlgorithm])

	if alg == "" {
		return false, false
	}

	encryption = slices.ContainsFunc(encryptionAlgorithmPrefixes, func(prefix string) bool {
		return strings.HasPrefix(alg, prefix)
	})

	return !encryption, encryption
}

func (r *jwkRules) kid(members map[string]json.RawMessage) (kid string, err error) {
	if kid, err = decodeString(members[jwkKeyID]); r.kids == nil {
		return kid, nil
	}

	if err != nil || kid == "" {
		return "", errors.New("federation: the 'kid' of the key is not a string with a value")
	}

	if _, ok := r.kids[kid]; ok {
		return "", errors.New("federation: the 'kid' of the key is not unique")
	}

	r.kids[kid] = struct{}{}

	return kid, nil
}

func (r *jwkRules) current(members map[string]json.RawMessage) (current bool, expires *int64) {
	if !r.timed {
		return true, nil
	}

	if _, ok := members[claimRevoked]; ok {
		return false, nil
	}

	now := r.opts.now()

	if raw, ok := members[claimExpiresAt]; ok {
		date, err := decodeNumericDate(raw)
		if err != nil || !date.after(now.Add(-r.opts.overdue())) {
			return false, nil
		}

		floor := date.floor()

		expires = &floor
	}

	if raw, ok := members[claimNotBefore]; ok {
		if before, err := decodeNumericDate(raw); err != nil || before.after(now.Add(r.opts.skew())) {
			return false, nil
		}
	}

	return true, expires
}

func (r *jwkRules) kept(kid string, expires *int64) {
	if expires == nil {
		return
	}

	if r.expiries != nil {
		r.expiries[kid] = *expires
	}

	if r.earliest == nil || *expires < *r.earliest {
		r.earliest = expires
	}
}

func decodeJWK(raw json.RawMessage, rules *jwkRules) (key *jose.JSONWebKey, err error) {
	var (
		members  map[string]json.RawMessage
		kid, kty string
	)

	if members, err = decodeObject(raw); err != nil {
		return nil, fmt.Errorf("federation: the key is not a JSON object: %w", err)
	}

	if kid, err = rules.kid(members); err != nil {
		return nil, err
	}

	kty, _ = decodeString(members[jwkKeyType])

	switch {
	case kty == keyTypeOctets:
		return nil, errors.New("federation: the key is a symmetric key")
	case kty != "" && !slices.Contains(asymmetricKeyTypes, kty):
		return nil, nil
	}

	known := make(map[string]json.RawMessage, len(members))

	for name, value := range members {
		switch {
		case slices.Contains(jwkPrivateMembers, name):
			return nil, errors.New("federation: the key has private key material")
		case slices.Contains(jwkPublicMembers, name):
			known[name] = value
		}
	}

	current, expires := rules.current(members)

	if kty == "" || !current {
		return nil, nil
	}

	if key, err = decodePublicJWK(known, kid); key != nil {
		rules.kept(kid, expires)
	}

	return key, err
}

func decodePublicJWK(members map[string]json.RawMessage, kid string) (key *jose.JSONWebKey, err error) {
	var data []byte

	if data, err = json.Marshal(members); err != nil {
		return nil, fmt.Errorf("federation: the key could not be marshaled: %w", err)
	}

	key = &jose.JSONWebKey{}

	if key.UnmarshalJSON(data) != nil || !key.IsPublic() || !key.Valid() || validateRSAKeySize(key) != nil {
		return nil, nil
	}

	key.KeyID = kid

	return key, nil
}

var errNoUsableKey = errors.New("federation: the JWK Set has no key which is usable")

var (
	kindSignedJWKS = tokenKind{nameSignedJWKS, TypeJWKSet, maxKeysJWTLength, ErrInvalidMetadata}

	asymmetricKeyTypes = []string{keyTypeRSA, keyTypeEC, keyTypeOKP, keyTypeAKP}

	jwkPublicMembers = []string{jwkKeyType, jwkKeyID, jwkUse, jwkKeyOperations, jwkAlgorithm, "crv", "x", "y", "n", "e", "pub", "x5c", "x5u", "x5t", "x5t#S256"}

	jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

	signingKeyOperations = []string{"sign", jwkOperationVerify}

	encryptionKeyOperations = []string{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"}

	encryptionAlgorithmPrefixes = []string{"RSA1_5", "RSA-OAEP", "ECDH-", "PBES2-", "HPKE-", "A128", "A192", "A256", "dir"}
)
