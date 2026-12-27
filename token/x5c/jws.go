// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package x5c

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
)

// JWSPolicy configures VerifyCompactJWS.
type JWSPolicy struct {
	// Policy validates the x5c chain. Its Revocation checker runs only after the signature verifies.
	Policy

	// Type is the required 'typ' header parameter value.
	Type string

	// SignatureAlgorithms are the permitted 'alg' values. Symmetric algorithms and 'none' are never permitted.
	SignatureAlgorithms []jose.SignatureAlgorithm

	// Resolver returns the verification key of a JWS whose header has no x5c parameter. Nil refuses such a JWS. The
	// payload is not yet verified when it is called.
	Resolver func(ctx context.Context, header map[string]any, payload []byte) (key any, err error)
}

// VerifiedJWS is a JWS whose signature verified.
type VerifiedJWS struct {
	// Header is the decoded protected header, with numbers as json.Number.
	Header map[string]any

	// Payload is the signed payload.
	Payload []byte

	// Chain is the validated x5c chain, or nil when the Resolver supplied the key.
	Chain *Result

	// Key is the verification key.
	Key any
}

// VerifyCompactJWS verifies a JWS in the compact serialization: the 'alg' against the permitted asymmetric algorithms,
// the 'typ', the x5c chain against the policy (or the key from the Resolver when the header has no x5c), the signature
// under the signing certificate key, and then the revocation checker. The claims are not validated.
//
// See: https://www.rfc-editor.org/rfc/rfc7515#section-5.2
// See: https://www.rfc-editor.org/rfc/rfc7515#section-4.1.6
func VerifyCompactJWS(ctx context.Context, token string, policy *JWSPolicy) (verified *VerifiedJWS, err error) {
	// ASVS v5.0.0-16.5.3: Fail closed. Without a policy no token is accepted.
	if policy == nil {
		return nil, ErrNoAnchors
	}

	segments := strings.Split(token, ".")
	if len(segments) != compactSegments || slices.Contains(segments, "") {
		return nil, fmt.Errorf("%w: not a compact serialization", ErrMalformedChain)
	}

	algs := asymmetricAlgorithms(policy.SignatureAlgorithms)
	// ASVS v5.0.0-9.1.2, v5.0.0-16.5.3: Fail closed. Without a permitted algorithm no token is accepted.
	if len(algs) == 0 {
		return nil, fmt.Errorf("%w: no asymmetric algorithm is permitted", ErrAlgorithm)
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a token. The token is not parsed when its 'alg' is not
	// one of them.
	jws, err := jose.ParseSignedCompact(token, algs)
	if err != nil {
		if _, ok := errors.AsType[*jose.ErrUnexpectedSignatureAlgorithm](err); ok {
			return nil, fmt.Errorf("%w: %w", ErrAlgorithm, err)
		}

		return nil, fmt.Errorf("%w: %w", ErrMalformedChain, err)
	}

	verified = &VerifiedJWS{Payload: jws.UnsafePayloadWithoutVerification()}

	if verified.Header, err = decodeProtectedHeader(segments[0]); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.2.2: The type of a token is checked. The 'typ' must be the one the caller expects.
	if !jwt.IsTokenType(verified.Header[headerTyp], policy.Type) {
		return nil, ErrType
	}

	if err = verifyJWSKey(ctx, verified, policy); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.1: The signature is verified before the contents of the token are returned.
	if _, err = jws.Verify(verified.Key); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. A revoked certificate is refused when Revocation is set,
	// which is not the default.
	if verified.Chain != nil && policy.Revocation != nil {
		if err = policy.Revocation.CheckRevocation(ctx, verified.Chain.Chain); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRevoked, err)
		}
	}

	return verified, nil
}

func verifyJWSKey(ctx context.Context, verified *VerifiedJWS, policy *JWSPolicy) (err error) {
	// ASVS v5.0.0-9.1.3: Keys come from a source the verifier configured. A token without 'x5c' is only accepted with a
	// Resolver, and a key or URL in the header is never used.
	if _, ok := verified.Header[headerX5C]; !ok && policy.Resolver != nil {
		if verified.Key, err = policy.Resolver(ctx, verified.Header, verified.Payload); err != nil {
			return fmt.Errorf("jws key could not be resolved: %w", err)
		}

		return nil
	}

	chain, err := ChainFromHeader(verified.Header)
	if err != nil {
		return err
	}

	path := policy.Policy
	path.Revocation = nil

	// ASVS v5.0.0-9.1.3: Keys come from a trusted source. The key in the 'x5c' header is only used when its chain ends
	// at a trust anchor.
	if verified.Chain, err = Verify(ctx, chain, &path); err != nil {
		return err
	}

	verified.Key = verified.Chain.Leaf.PublicKey

	return nil
}

func decodeProtectedHeader(encoded string) (header map[string]any, err error) {
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: protected header: %w", ErrMalformedChain, err)
	}

	// ASVS v5.0.0-1.5.3: JSON is parsed consistently. A header with repeated names or invalid UTF-8 is refused.
	if err = strictjson.UnmarshalUseNumber(decoded, &header); err != nil {
		return nil, fmt.Errorf("%w: protected header: %w", ErrMalformedChain, err)
	}

	return header, nil
}

// asymmetricAlgorithms returns algs without the MAC algorithms and 'none'. RFC 7518 Section 3.1.
func asymmetricAlgorithms(algs []jose.SignatureAlgorithm) (permitted []jose.SignatureAlgorithm) {
	for _, alg := range algs {
		switch alg {
		// ASVS v5.0.0-9.1.2: The allowlist never has 'none' or a symmetric algorithm, also when the caller lists one.
		case jose.HS256, jose.HS384, jose.HS512, "none", "":
			continue
		default:
			permitted = append(permitted, alg)
		}
	}

	return permitted
}
