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
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ValidateCredentialProofs implements oauth2.CredentialIssuerStrategy. A 'jwt' key proof must carry its key in the
// 'jwk' header, and no two proofs may carry the same key. With CredentialIssuerConfig.KeyAttestations a 'jwt' proof may
// carry a key attestation in its 'key_attestation' header, which must attest the proof key, and the 'attestation' proof
// type is accepted. The holder keys are the proof keys in proof order, then the other attested keys in attestation
// order, each once.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.4
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D
func (s *DefaultStrategy) ValidateCredentialProofs(ctx context.Context, client oauth2.Client, configuration *oauth2.CredentialConfiguration, proofs *oauth2.CredentialProofs) (result *oauth2.CredentialProofResult, err error) {
	config := s.Config.GetCredentialIssuerConfig(ctx)
	if config == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer is not configured."))
	}

	if configuration == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The credential configuration is missing."))
	}

	if proofs == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The key proofs are missing."))
	}

	switch proofs.Type {
	case oauth2.CredentialProofTypeJWT:
		return s.validateJWTProofs(ctx, config, client, configuration, proofs.Values)
	case oauth2.CredentialProofTypeAttestation:
		return s.validateAttestationProof(ctx, config, client, configuration, proofs.Values)
	default:
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The proof type is not supported."))
	}
}

// validateJWTProofs validates the 'jwt' key proofs and the key attestations they carry.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
//
//nolint:gocyclo
func (s *DefaultStrategy) validateJWTProofs(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, configuration *oauth2.CredentialConfiguration, proofs []string) (result *oauth2.CredentialProofResult, err error) {
	// OpenID4VCI 1.0 Appendix F.1.
	algorithms := credentialProofAlgorithms(ctx, s.Config, client, configuration.ProofSigningAlgValuesSupported)
	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may be used, so nothing is accepted without one.
	if len(algorithms) == 0 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The credential configuration '%s' permits no key proof signing algorithm for the client.", configuration.ID))
	}

	result = &oauth2.CredentialProofResult{
		Keys:         make([]*jose.JSONWebKey, 0, len(proofs)),
		Attestations: make([]*oauth2.KeyAttestation, 0, len(proofs)),
	}

	thumbprints := make(map[string]struct{}, len(proofs))
	validated := map[string]*validatedKeyAttestation{}
	attested := map[string]*oauth2.KeyAttestation{}
	order := []*validatedKeyAttestation{}

	for _, proof := range proofs {
		var (
			key         *jose.JSONWebKey
			thumbprint  string
			token       string
			attestation *oauth2.KeyAttestation
		)

		if key, thumbprint, token, err = s.validateCredentialProof(ctx, config, client, algorithms, proof); err != nil {
			return nil, err
		}

		// OpenID4VCI 1.0 Section 8.3.
		// ASVS v5.0.0-2.2.3: related data must be consistent, so each proof must have a key of its own.
		if _, ok := thumbprints[thumbprint]; ok {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("Each key proof must be signed by a distinct key."))
		}

		thumbprints[thumbprint] = struct{}{}

		switch {
		case token != "":
			current := validated[token]

			if current == nil {
				if current, err = s.validateJWTProofKeyAttestation(ctx, config, client, configuration, token, algorithms); err != nil {
					return nil, err
				}

				validated[token] = current
				order = append(order, current)

				for _, value := range current.thumbprints {
					if _, ok := attested[value]; !ok {
						attested[value] = current.attestation
					}
				}
			}

			// OpenID4VCI 1.0 Appendix D.1: the proof key is in the attestation of its own header.
			// ASVS v5.0.0-2.2.3: related data must be consistent, so the key attestation must attest the key of its
			// proof.
			if !slices.Contains(current.thumbprints, thumbprint) {
				return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must be signed by a key its key attestation attests."))
			}

			attestation = current.attestation
		// ASVS v5.0.0-16.5.3: a failed check must not fail open, so a proof without a required key attestation is
		// refused.
		case configuration.KeyAttestationsRequired != nil:
			// OpenID4VCI 1.0 Section 12.2.4.
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The credential configuration '%s' requires a key attestation with each key proof.", configuration.ID))
		}

		result.Keys = append(result.Keys, key)
		result.Attestations = append(result.Attestations, attestation)
	}

	for i, key := range result.Keys {
		if result.Attestations[i] == nil {
			thumbprint, _ := jwt.ThumbprintJWK(key)

			result.Attestations[i] = attested[thumbprint]
		}
	}

	// OpenID4VCI 1.0 Appendix F.1: a credential for each attested key.
	for _, current := range order {
		for i, thumbprint := range current.thumbprints {
			if _, ok := thumbprints[thumbprint]; ok {
				continue
			}

			thumbprints[thumbprint] = struct{}{}

			result.Keys = append(result.Keys, current.attestation.AttestedKeys[i])
			result.Attestations = append(result.Attestations, current.attestation)
		}
	}

	return result, nil
}

// validatedKeyAttestation is a key attestation of a 'jwt' key proof with the thumbprint of each attested key.
type validatedKeyAttestation struct {
	attestation *oauth2.KeyAttestation
	thumbprints []string
}

// validateJWTProofKeyAttestation validates the key attestation of a 'jwt' key proof, which requires 'exp'.
func (s *DefaultStrategy) validateJWTProofKeyAttestation(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, configuration *oauth2.CredentialConfiguration, token string, algorithms []jose.SignatureAlgorithm) (validated *validatedKeyAttestation, err error) {
	validated = &validatedKeyAttestation{}

	if validated.attestation, err = s.validateKeyAttestation(ctx, config, client, configuration, token, algorithms, true); err != nil {
		return nil, err
	}

	if validated.thumbprints, err = keyAttestationThumbprints(validated.attestation); err != nil {
		return nil, err
	}

	return validated, nil
}

// credentialProofAlgorithms returns the asymmetric algorithms of a proof type the security profile permits for the
// client.
func credentialProofAlgorithms(ctx context.Context, config any, client oauth2.Client, values []jose.SignatureAlgorithm) (algorithms []jose.SignatureAlgorithm) {
	algs := make([]string, len(values))

	for i, alg := range values {
		algs[i] = string(alg)
	}

	// ASVS v5.0.0-9.1.2: only asymmetric algorithms of the allowlist which the security profile permits may be used,
	// and never none.
	return jwt.ToAsymmetricSignatureAlgorithms(oauth2.FilterSecurityProfileSigningAlgValues(ctx, config, client, algs))
}

//nolint:gocyclo
func (s *DefaultStrategy) validateCredentialProof(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, algorithms []jose.SignatureAlgorithm, proof string) (key *jose.JSONWebKey, thumbprint, attestation string, err error) {
	var jws *jose.JSONWebSignature

	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may verify a token.
	if jws, err = jose.ParseSignedCompact(proof, algorithms); err != nil {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof could not be parsed.").WithWrap(err).WithDebugf("Error occurred parsing the key proof: %s.", err))
	}

	if len(jws.Signatures) != 1 {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must contain exactly one signature."))
	}

	header := jws.Signatures[0].Header

	// OpenID4VCI 1.0 Appendix F.1 and RFC 7515 Section 4.1.9.
	typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
	// ASVS v5.0.0-9.2.2: a token must be of the expected type, so an access or ID Token is not accepted as a key proof.
	if !jwt.IsTokenType(typ, jwt.JSONWebTokenTypeOpenID4VCIProof) {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof has an invalid 'typ' header value.").WithDebugf("The key proof 'typ' header value is '%s'.", typ))
	}

	if attestation, err = validateCredentialProofHeaders(proof, config.KeyAttestations != nil); err != nil {
		return nil, "", "", err
	}

	// ASVS v5.0.0-9.1.3: a key in a header is only acceptable where the protocol defines it. It proves possession of a
	// public key and gives no trust.
	if key = header.JSONWebKey; key == nil || !key.Valid() || !key.IsPublic() {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must contain a valid public 'jwk' header."))
	}

	if err = validateCredentialProofKeyStrength(key); err != nil {
		return nil, "", "", err
	}

	var payload []byte

	// ASVS v5.0.0-9.1.1: the signature must be verified before the content of a token is trusted.
	if payload, err = jws.Verify(key); err != nil {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof signature is invalid.").WithWrap(err))
	}

	claims := map[string]any{}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof claims could not be parsed.").WithWrap(err))
	}

	// OpenID4VCI 1.0 Appendix F.1: 'aud' is a string.
	// ASVS v5.0.0-9.2.3: a service must only accept tokens for its own audience, which is the Credential Issuer.
	if aud, ok := claims[consts.ClaimAudience].(string); !ok || aud != s.Config.GetIssuer(ctx) {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'aud' claim must be the Credential Issuer Identifier."))
	}

	if err = s.validateCredentialProofIssuedAt(ctx, config, client, claims[consts.ClaimIssuedAt]); err != nil {
		return nil, "", "", err
	}

	if err = validateCredentialProofIssuer(client, claims); err != nil {
		return nil, "", "", err
	}

	// OpenID4VCI 1.0 Appendix F.1: the issuer has a Nonce Endpoint.
	nonce, ok := claims[consts.ClaimNonce].(string)
	if !ok {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof is missing or has an invalid 'nonce' claim."))
	}

	// ASVS v5.0.0-9.2.1: a replayed token must be refused, so the nonce must be one which this server issued recently.
	if err = s.ValidateCredentialNonce(ctx, nonce); err != nil {
		return nil, "", "", err
	}

	if thumbprint, err = jwt.ThumbprintJWK(key); err != nil {
		return nil, "", "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof key thumbprint could not be computed.").WithWrap(err))
	}

	return key, thumbprint, attestation, nil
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

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period, so one issued in the future is refused.
	if iat > numericDate(now.Add(skew)) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'iat' claim is in the future."))
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within a limited time, so an old one is refused.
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

	// ASVS v5.0.0-2.2.3: related data must be consistent, so a proof can not name a client when none was authenticated.
	if client == nil || client.GetID() == "" {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof must not contain the 'iss' claim when no client is authenticated."))
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so the issuer must be the authenticated client.
	if iss, ok := raw.(string); !ok || iss != client.GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof 'iss' claim must be the client identifier."))
	}

	return nil
}

// validateCredentialProofHeaders refuses the key identification headers other than 'jwk', and the 'key_attestation'
// header unless keyAttestation is true, read from the raw protected header so that empty values are caught. It returns
// the key attestation, if any.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
func validateCredentialProofHeaders(proof string, keyAttestation bool) (attestation string, err error) {
	encoded, _, _ := strings.Cut(proof, ".")

	var raw []byte

	if raw, err = base64.RawURLEncoding.DecodeString(encoded); err != nil {
		return "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof header could not be decoded.").WithWrap(err))
	}

	header := map[string]json.RawMessage{}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal(raw, &header); err != nil {
		return "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key proof header could not be parsed.").WithWrap(err))
	}

	// ASVS v5.0.0-9.1.3: headers which name a key must be restricted, so every one other than jwk is refused.
	for _, name := range credentialProofRefusedHeaders {
		if _, ok := header[name]; ok {
			return "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof must not contain the '%s' header; the key must be in the 'jwk' header.", name))
		}
	}

	raw, ok := header[credentialProofHeaderKeyAttestation]
	if !ok {
		return "", nil
	}

	if !keyAttestation {
		return "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof must not contain the '%s' header; key attestations are not supported.", credentialProofHeaderKeyAttestation))
	}

	if strictjson.Unmarshal(raw, &attestation) != nil || attestation == "" {
		return "", errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key proof '%s' header must be a key attestation JWT.", credentialProofHeaderKeyAttestation))
	}

	return attestation, nil
}

// validateCredentialProofKeyStrength rejects an RSA key too weak to bind a credential, or too large to verify at a
// bounded cost.
func validateCredentialProofKeyStrength(key *jose.JSONWebKey) (err error) {
	return validateKeyStrength(key, "The key proof 'jwk' header")
}

// validateKeyStrength applies the rule of validateCredentialProofKeyStrength to a key named by subject in the hint.
func validateKeyStrength(key *jose.JSONWebKey, subject string) (err error) {
	if public, ok := key.Key.(*rsa.PublicKey); ok {
		switch bits := public.N.BitLen(); {
		case bits < credentialProofRSAMinimumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("%s contains a %d bit RSA key but keys of at least %d bits are required.", subject, bits, credentialProofRSAMinimumKeySize))
		case bits > jwt.RSAMaximumKeySize:
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("%s contains a %d bit RSA key but keys of at most %d bits are accepted.", subject, bits, jwt.RSAMaximumKeySize))
		}
	}

	return nil
}
