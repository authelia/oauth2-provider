// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/jwt"
)

// KeyBindingOptions configures Key Binding JWT creation. RFC 9901 Section 4.3.
type KeyBindingOptions struct {
	// Key is the Holder private key.
	Key any

	// Algorithm is the digital signature algorithm.
	Algorithm jose.SignatureAlgorithm

	// Audience is the aud value identifying the Verifier.
	Audience string

	// Nonce is the nonce value binding the Key Binding JWT to the transaction.
	Nonce string

	// IssuedAt is the iat value. Zero uses the system time.
	IssuedAt time.Time
}

// CreateKeyBinding creates a Key Binding JWT for sdjwt, the SD-JWT with the selected Disclosures and the final '~'.
// The sd_hash uses the hash algorithm of the Issuer-signed JWT _sd_alg claim, or sha-256 when it is absent. RFC 9901
// Section 4.3 and Section 4.3.1.
func CreateKeyBinding(sdjwt string, opts *KeyBindingOptions) (token string, err error) {
	// ASVS v5.0.0-9.2.4: A token is restricted to its audience. A key binding JWT is not created without an 'aud' and a
	// 'nonce'.
	if opts == nil || opts.Audience == "" || opts.Nonce == "" {
		return "", fmt.Errorf("%w: aud and nonce are required", ErrKeyBindingInvalid)
	}

	if !strings.HasSuffix(sdjwt, separator) {
		return "", fmt.Errorf("%w: the SD-JWT must end with '~'", ErrMalformed)
	}

	issuerSignedJWT, _, _ := strings.Cut(sdjwt, separator)

	_, hashAlgorithm, err := decodeIssuerPayload(issuerSignedJWT)
	if err != nil {
		return "", err
	}

	digest, err := Digest(hashAlgorithm, sdjwt)
	if err != nil {
		return "", err
	}

	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}

	claims := map[string]any{
		claimIssuedAt: issuedAt.Unix(),
		claimAudience: opts.Audience,
		claimNonce:    opts.Nonce,
		ClaimSDHash:   digest,
	}

	return sign(opts.Key, opts.Algorithm, map[string]any{headerType: TypeKeyBinding}, claims)
}

// HolderKeyFromConfirmation returns the public JWK in the cnf.jwk member of the payload. RFC 7800 Section 3.2 and
// RFC 9901 Section 4.1.2.
func HolderKeyFromConfirmation(_ context.Context, payload map[string]any) (key *jose.JSONWebKey, err error) {
	cnf, ok := payload[claimCNF].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: cnf is not an object", ErrHolderKey)
	}

	raw, ok := cnf[claimJWK].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: cnf.jwk is not an object", ErrHolderKey)
	}

	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHolderKey, err)
	}

	key = &jose.JSONWebKey{}

	if err = json.Unmarshal(encoded, key); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHolderKey, err)
	}

	// ASVS v5.0.0-11.6.1: Only valid keys verify a signature. The key of the holder must be a valid public key.
	if !key.Valid() || !key.IsPublic() {
		return nil, fmt.Errorf("%w: cnf.jwk is not a valid public key", ErrHolderKey)
	}

	return key, nil
}

// verifyKeyBinding validates the Key Binding JWT of an SD-JWT+KB. RFC 9901 Section 7.3 step 5.
func verifyKeyBinding(ctx context.Context, sdjwt *SDJWT, payload map[string]any, hashAlgorithm string, policy *KeyBindingPolicy, t time.Time, skew time.Duration) (key *jose.JSONWebKey, claims map[string]any, err error) {
	if len(policy.audiences()) == 0 || policy.Nonce == "" {
		return nil, nil, fmt.Errorf("%w: the policy requires an audience and a nonce", ErrKeyBindingInvalid)
	}

	algorithms, err := signatureAlgorithms(policy.SignatureAlgorithms)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	holderKey := policy.HolderKey
	if holderKey == nil {
		holderKey = HolderKeyFromConfirmation
	}

	// RFC 9901 Section 7.3 step 5.a.
	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The key of the holder is the one the issuer signed in 'cnf',
	// and not one from the header of the key binding JWT.
	if key, err = holderKey(ctx, payload); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHolderKey, err)
	}

	// RFC 9901 Section 7.3 steps 5.b and 5.c.
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The default is ES256 alone.
	jws, header, claims, err := parseSigned(sdjwt.KeyBindingJWT, algorithms)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	// ASVS v5.0.0-9.1.1: The signature is verified before the contents of the token are accepted.
	if _, err = jws.Verify(key); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	// RFC 9901 Section 7.3 step 5.d.
	// ASVS v5.0.0-9.2.2: The type of a token is checked. Only 'kb+jwt' is a key binding JWT.
	if !jwt.IsTokenType(header[headerType], TypeKeyBinding) {
		return nil, nil, fmt.Errorf("%w: typ is not %s", ErrKeyBindingInvalid, TypeKeyBinding)
	}

	if err = validateKeyBindingClaims(sdjwt, claims, hashAlgorithm, policy, t, skew); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	return key, claims, nil
}

// validateKeyBindingClaims checks nonce, iat, aud and sd_hash, then the remaining time claims. The nonce comes first so
// that a replayed Key Binding JWT, whose iat is usually stale as well, is always reported as ErrKeyBindingNonce. RFC
// 9901 Section 4.3 and Section 7.3 steps 5.e to 5.h.
func validateKeyBindingClaims(sdjwt *SDJWT, claims map[string]any, hashAlgorithm string, policy *KeyBindingPolicy, t time.Time, skew time.Duration) error {
	// ASVS v5.0.0-2.2.1: The token must be for this transaction. One with another 'nonce' is a replay and is refused.
	if nonce, ok := claims[claimNonce].(string); !ok || nonce != policy.Nonce {
		return ErrKeyBindingNonce
	}

	issuedAt, ok := numericDate(claims[claimIssuedAt])
	if !ok {
		return fmt.Errorf("iat is missing or not a NumericDate")
	}

	maxAge := policy.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultKeyBindingMaxAge
	}

	switch {
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. An 'iat' in the future is refused.
	case issuedAt.After(t.Add(skew)):
		return fmt.Errorf("iat is in the future")
	// ASVS v5.0.0-9.2.1: A token is only valid within its validity period. One older than the maximum age is refused.
	case t.Sub(issuedAt)-skew > maxAge:
		return fmt.Errorf("iat is older than %s", maxAge)
	}

	// ASVS v5.0.0-9.2.3: A token is only accepted by its audience. The 'aud' is one string which the verifier accepts.
	if audience, ok := claims[claimAudience].(string); !ok || !slices.Contains(policy.audiences(), audience) {
		return fmt.Errorf("aud is not a single accepted string")
	}

	expected, err := Digest(hashAlgorithm, sdjwt.Compact())
	if err != nil {
		return err
	}

	// ASVS v5.0.0-11.4.3: Data is bound by a collision resistant hash. The JWT is only valid for exactly the
	// disclosures presented.
	if digest, ok := claims[ClaimSDHash].(string); !ok || digest != expected {
		return fmt.Errorf("sd_hash does not match the presented SD-JWT")
	}

	return validateTimes(claims, t, skew)
}

// audiences is the accepted aud set: Audience when not empty, and the non-empty values of Audiences.
func (p *KeyBindingPolicy) audiences() (values []string) {
	for _, value := range append([]string{p.Audience}, p.Audiences...) {
		if value != "" {
			values = append(values, value)
		}
	}

	return values
}
