// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"crypto/rsa"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ParseProof parses a compact DPoP proof JWT, validates its structural requirements (typ, alg, embedded public jwk,
// signature, and required claims), and returns the validated proof. Request-contextual checks (htm/htu/iat/nonce and
// replay) are performed by the strategy.
//
//nolint:gocyclo
func ParseProof(proof string, algorithms []jose.SignatureAlgorithm) (parsed *oauth2.DPoPProof, err error) {
	if proof == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing."))
	}

	var jws *jose.JSONWebSignature

	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, so a proof with any other is refused when
	// parsed.
	if jws, err = jose.ParseSignedCompact(proof, algorithms); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof could not be parsed: %s.", err).WithWrap(err))
	}

	if len(jws.Signatures) != 1 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof must contain exactly one signature."))
	}

	header := jws.Signatures[0].Header

	// RFC 9449 Section 4.3 and RFC 7515 Section 4.1.9: 'application/dpop+jwt' is the same media type as 'dpop+jwt'.
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so only one with the 'dpop+jwt' type is accepted.
	if !jwt.IsTokenType(typ, jwt.JSONWebTokenTypeDPoP) {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof has an invalid 'typ' header value of '%s'.", typ))
	}

	jwk := header.JSONWebKey
	// ASVS v5.0.0-9.1.3: a key in the token header must not be trusted by itself, so it must be a public key and only
	// proves possession. The caller compares its thumbprint with the bound key.
	if jwk == nil || !jwk.Valid() || !jwk.IsPublic() {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof must contain a valid public 'jwk' header."))
	}

	// Checked before the signature is verified, as there is no reason to do the work for a key that will be rejected.
	if err = validateProofKeyStrength(jwk); err != nil {
		return nil, err
	}

	var payload []byte

	// ASVS v5.0.0-9.1.1: a token must be verified before its contents are accepted, so the signature is checked before
	// the claims are read.
	if payload, err = jws.Verify(jwk); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof signature is invalid.").WithWrap(err))
	}

	claims := map[string]any{}

	// ASVS v5.0.0-1.5.3: JSON must be parsed consistently, so duplicate member names in the claims are refused.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof claims could not be parsed.").WithWrap(err))
	}

	parsed = &oauth2.DPoPProof{}

	if parsed.ID, _ = claims[consts.ClaimJWTID].(string); parsed.ID == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing the required 'jti' claim."))
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a long 'jti' cannot fill the replay store.
	if len(parsed.ID) > JTIMaxLength {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof 'jti' claim must not be longer than %d characters.", JTIMaxLength))
	}

	if parsed.Method, _ = claims[consts.ClaimHTTPMethod].(string); parsed.Method == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing the required 'htm' claim."))
	}

	if parsed.URL, _ = claims[consts.ClaimHTTPURI].(string); parsed.URL == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing the required 'htu' claim."))
	}

	iat, ok := claimvalue.Number[float64](claims[consts.ClaimIssuedAt])
	if !ok {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing or has an invalid 'iat' claim."))
	}

	parsed.IssuedAt = time.Unix(int64(iat), 0).UTC()

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a long 'nonce' is refused.
	if parsed.Nonce, _ = claims[consts.ClaimNonce].(string); len(parsed.Nonce) > NonceMaxLength {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof 'nonce' claim must not be longer than %d characters.", NonceMaxLength))
	}

	parsed.AccessTokenHash, _ = claims[consts.ClaimDPoPAccessTokenHash].(string)

	parsed.CodeHash, _ = claims[consts.ClaimDPoPCodeHash].(string)

	parsed.JWK = jwk

	if parsed.Thumbprint, err = jwt.ThumbprintJWK(jwk); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof key thumbprint could not be computed.").WithWrap(err))
	}

	return parsed, nil
}

// validateProofKeyStrength rejects a proof key too weak for the proof-of-possession binding to be meaningful, or too
// large to verify at a bounded cost. Only RSA is checked: the elliptic curve and Ed25519 key types the JOSE layer
// accepts all carry a fixed, adequate strength.
func validateProofKeyStrength(jwk *jose.JSONWebKey) (err error) {
	if key, ok := jwk.Key.(*rsa.PublicKey); ok {
		switch bits := key.N.BitLen(); {
		case bits < RSAMinimumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof 'jwk' header contains a %d bit RSA key but keys of at least %d bits are required.", bits, RSAMinimumKeySize))
		case bits > RSAMaximumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHintf("The DPoP proof 'jwk' header contains a %d bit RSA key but keys of at most %d bits are accepted.", bits, RSAMaximumKeySize))
		}
	}

	return nil
}
