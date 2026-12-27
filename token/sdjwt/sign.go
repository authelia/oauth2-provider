// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
)

// isSymmetricOrNone reports whether alg is none, empty or a MAC algorithm. The Issuer-signed JWT and the Key Binding
// JWT require a digital signature. RFC 9901 Section 4.1 and Section 4.3.
func isSymmetricOrNone(alg jose.SignatureAlgorithm) bool {
	// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted, and neither is a symmetric one, which prevents key
	// confusion.
	return alg == "" || strings.EqualFold(string(alg), "none") || strings.HasPrefix(string(alg), "HS")
}

func signatureAlgorithms(algorithms []jose.SignatureAlgorithm) ([]jose.SignatureAlgorithm, error) {
	if len(algorithms) == 0 {
		return defaultSignatureAlgorithms, nil
	}

	for _, alg := range algorithms {
		// ASVS v5.0.0-9.1.2: The allowlist cannot have 'none' or a symmetric algorithm, also when the caller configures
		// it.
		if isSymmetricOrNone(alg) {
			return nil, fmt.Errorf("algorithm %q is not a digital signature algorithm", alg)
		}
	}

	return algorithms, nil
}

func sign(key any, alg jose.SignatureAlgorithm, header map[string]any, payload any) (token string, err error) {
	if isSymmetricOrNone(alg) {
		return "", fmt.Errorf("%w: algorithm %q is not a digital signature algorithm", ErrSignature, alg)
	}

	raw, err := marshalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	opts := &jose.SignerOptions{ExtraHeaders: make(map[jose.HeaderKey]any, len(header))}

	for k, v := range header {
		opts.ExtraHeaders[jose.HeaderKey(k)] = v
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}

	signed, err := signer.Sign(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}

	if token, err = signed.CompactSerialize(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignature, err)
	}

	return token, nil
}

// parseSigned parses a compact JWS with the permitted algorithms and returns it with its decoded protected header
// and unverified payload object. Parse failures wrap ErrSignature and decoding failures wrap ErrMalformed.
func parseSigned(token string, algorithms []jose.SignatureAlgorithm) (jws *jose.JSONWebSignature, header, payload map[string]any, err error) {
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The token is not parsed when its 'alg' is not
	// one of them.
	if jws, err = jose.ParseSignedCompact(token, algorithms); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	// ASVS v5.0.0-9.1.1: A token is accepted by its signature. Exactly one is required.
	if len(jws.Signatures) != 1 {
		return nil, nil, nil, fmt.Errorf("%w: expected one signature", ErrSignature)
	}

	if header, err = decodeSegment(strings.SplitN(token, ".", 2)[0]); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: protected header: %w", ErrMalformed, err)
	}

	value, err := unmarshalJSON(jws.UnsafePayloadWithoutVerification())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}

	if payload, err = asObject(value); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}

	return jws, header, payload, nil
}

func decodeSegment(segment string) (object map[string]any, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, err
	}

	value, err := unmarshalJSON(raw)
	if err != nil {
		return nil, err
	}

	return asObject(value)
}

func asObject(value any) (object map[string]any, err error) {
	// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. A header or payload is a JSON object.
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("not a JSON object")
	}

	return object, nil
}

func now(c clock.Clock) time.Time {
	if c == nil {
		c = clock.Real{}
	}

	return c.Now()
}

func skewOrDefault(skew time.Duration) time.Duration {
	switch {
	case skew == 0:
		return DefaultClockSkew
	case skew < 0:
		return 0
	default:
		return skew
	}
}
