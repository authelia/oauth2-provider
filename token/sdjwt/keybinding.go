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
	if key, err = holderKey(ctx, payload); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHolderKey, err)
	}

	// RFC 9901 Section 7.3 steps 5.b and 5.c.
	jws, header, claims, err := parseSigned(sdjwt.KeyBindingJWT, algorithms)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	if _, err = jws.Verify(key); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKeyBindingInvalid, err)
	}

	// RFC 9901 Section 7.3 step 5.d.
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
	case issuedAt.After(t.Add(skew)):
		return fmt.Errorf("iat is in the future")
	case t.Sub(issuedAt)-skew > maxAge:
		return fmt.Errorf("iat is older than %s", maxAge)
	}

	if audience, ok := claims[claimAudience].(string); !ok || !slices.Contains(policy.audiences(), audience) {
		return fmt.Errorf("aud is not a single accepted string")
	}

	expected, err := Digest(hashAlgorithm, sdjwt.Compact())
	if err != nil {
		return err
	}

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
