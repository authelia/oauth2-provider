// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ValidateCredentialProofs implements oauth2.CredentialIssuerStrategy. Each proof must carry its key in the 'jwk'
// header, and no two proofs may carry the same key.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.4
func (s *DefaultStrategy) ValidateCredentialProofs(ctx context.Context, client oauth2.Client, configuration *oauth2.CredentialConfiguration, proofs []string) (keys []*jose.JSONWebKey, err error) {
	config := s.Config.GetCredentialIssuerConfig(ctx)
	if config == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer is not configured."))
	}

	if configuration == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The credential configuration is missing."))
	}

	algs := make([]string, len(configuration.ProofSigningAlgValuesSupported))

	for i, alg := range configuration.ProofSigningAlgValuesSupported {
		algs[i] = string(alg)
	}

	// OpenID4VCI 1.0 Appendix F.1.
	algorithms := jwt.ToAsymmetricSignatureAlgorithms(oauth2.FilterSecurityProfileSigningAlgValues(ctx, s.Config, client, algs))
	if len(algorithms) == 0 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The credential configuration '%s' permits no key proof signing algorithm for the client.", configuration.ID))
	}

	keys = make([]*jose.JSONWebKey, 0, len(proofs))
	thumbprints := make(map[string]struct{}, len(proofs))

	for _, proof := range proofs {
		var (
			key        *jose.JSONWebKey
			thumbprint string
		)

		if key, thumbprint, err = s.validateCredentialProof(ctx, config, client, algorithms, proof); err != nil {
			return nil, err
		}

		// OpenID4VCI 1.0 Section 8.3.
		if _, ok := thumbprints[thumbprint]; ok {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("Each key proof must be signed by a distinct key."))
		}

		thumbprints[thumbprint] = struct{}{}

		keys = append(keys, key)
	}

	return keys, nil
}

//nolint:gocyclo
func (s *DefaultStrategy) validateCredentialProof(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, algorithms []jose.SignatureAlgorithm, proof string) (key *jose.JSONWebKey, thumbprint string, err error) {
	var jws *jose.JSONWebSignature

	if jws, err = jose.ParseSignedCompact(proof, algorithms); err != nil {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof could not be parsed.").WithWrap(err).WithDebugf("Error occurred parsing the key proof: %s.", err))
	}

	if len(jws.Signatures) != 1 {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must contain exactly one signature."))
	}

	header := jws.Signatures[0].Header

	// OpenID4VCI 1.0 Appendix F.1 and RFC 7515 Section 4.1.9.
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	if !jwt.IsTokenType(typ, jwt.JSONWebTokenTypeOpenID4VCIProof) {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof has an invalid 'typ' header value.").WithDebugf("The key proof 'typ' header value is '%s'.", typ))
	}

	if err = validateCredentialProofHeaders(proof); err != nil {
		return nil, "", err
	}

	if key = header.JSONWebKey; key == nil || !key.Valid() || !key.IsPublic() {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must contain a valid public 'jwk' header."))
	}

	if err = validateCredentialProofKeyStrength(key); err != nil {
		return nil, "", err
	}

	var payload []byte

	if payload, err = jws.Verify(key); err != nil {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof signature is invalid.").WithWrap(err))
	}

	claims := map[string]any{}

	if err = json.Unmarshal(payload, &claims); err != nil {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof claims could not be parsed.").WithWrap(err))
	}

	// OpenID4VCI 1.0 Appendix F.1: 'aud' is a string.
	if aud, ok := claims[consts.ClaimAudience].(string); !ok || aud != s.Config.GetIssuer(ctx) {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'aud' claim must be the Credential Issuer Identifier."))
	}

	if err = s.validateCredentialProofIssuedAt(ctx, config, client, claims[consts.ClaimIssuedAt]); err != nil {
		return nil, "", err
	}

	if err = validateCredentialProofIssuer(client, claims); err != nil {
		return nil, "", err
	}

	// OpenID4VCI 1.0 Appendix F.1: the issuer has a Nonce Endpoint.
	nonce, ok := claims[consts.ClaimNonce].(string)
	if !ok {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof is missing or has an invalid 'nonce' claim."))
	}

	if err = s.ValidateCredentialNonce(ctx, nonce); err != nil {
		return nil, "", err
	}

	if thumbprint, err = jwt.ThumbprintJWK(key); err != nil {
		return nil, "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof key thumbprint could not be computed.").WithWrap(err))
	}

	return key, thumbprint, nil
}

// validateCredentialProofIssuedAt checks 'iat' is no more than the clock skew in the future and no older than the
// nonce lifespan plus the clock skew.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.8
func (s *DefaultStrategy) validateCredentialProofIssuedAt(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, value any) (err error) {
	iat, ok := claimvalue.Number[float64](value)
	if !ok || math.IsNaN(iat) || math.IsInf(iat, 0) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof is missing or has an invalid 'iat' claim."))
	}

	lifespan := config.NonceLifespan
	if lifespan <= 0 {
		lifespan = defaultNonceLifespan
	}

	now := oauth2.GetClock(ctx, s.Config).NowUTC()
	skew := oauth2.GetDPoPClockSkew(ctx, s.Config, client)

	if iat > numericDate(now.Add(skew)) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'iat' claim is in the future."))
	}

	if iat < numericDate(now.Add(-(lifespan + skew))) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'iat' claim is too old."))
	}

	return nil
}

// numericDate returns the time as an RFC 7519 NumericDate, keeping the fraction of a second.
//
// See: https://datatracker.ietf.org/doc/html/rfc7519#section-2
func numericDate(t time.Time) float64 {
	return float64(t.UnixNano()) / float64(time.Second)
}

// validateCredentialProofIssuer checks the optional 'iss' claim names the authenticated client, and is absent when no
// client authenticated.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
func validateCredentialProofIssuer(client oauth2.Client, claims map[string]any) (err error) {
	raw, present := claims[consts.ClaimIssuer]
	if !present {
		return nil
	}

	if client == nil || client.GetID() == "" {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must not contain the 'iss' claim when no client is authenticated."))
	}

	if iss, ok := raw.(string); !ok || iss != client.GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'iss' claim must be the client identifier."))
	}

	return nil
}

// validateCredentialProofHeaders refuses the key identification headers other than 'jwk', read from the raw
// protected header so that empty values are caught.
func validateCredentialProofHeaders(proof string) (err error) {
	encoded, _, _ := strings.Cut(proof, ".")

	var raw []byte

	if raw, err = base64.RawURLEncoding.DecodeString(encoded); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof header could not be decoded.").WithWrap(err))
	}

	header := map[string]json.RawMessage{}

	if err = json.Unmarshal(raw, &header); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof header could not be parsed.").WithWrap(err))
	}

	for _, name := range credentialProofRefusedHeaders {
		if _, ok := header[name]; ok {
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof must not contain the '%s' header; the key must be in the 'jwk' header.", name))
		}
	}

	return nil
}

// validateCredentialProofKeyStrength rejects an RSA key too weak to bind a credential, or too large to verify at a
// bounded cost.
func validateCredentialProofKeyStrength(key *jose.JSONWebKey) (err error) {
	if public, ok := key.Key.(*rsa.PublicKey); ok {
		switch bits := public.N.BitLen(); {
		case bits < credentialProofRSAMinimumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof 'jwk' header contains a %d bit RSA key but keys of at least %d bits are required.", bits, credentialProofRSAMinimumKeySize))
		case bits > jwt.RSAMaximumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof 'jwk' header contains a %d bit RSA key but keys of at most %d bits are accepted.", bits, jwt.RSAMaximumKeySize))
		}
	}

	return nil
}
