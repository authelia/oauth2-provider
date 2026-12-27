// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/claimvalue"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
	"authelia.com/provider/oauth2/x/errorsx"
)

// validateAttestationProof validates the one key attestation of the 'attestation' proof type, and returns its
// attested keys in claim order, each attested by it. No key proves possession.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.3
func (s *DefaultStrategy) validateAttestationProof(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, configuration *oauth2.CredentialConfiguration, proofs []string) (result *oauth2.CredentialProofResult, err error) {
	if config.KeyAttestations == nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The '%s' proof type is not supported.", oauth2.CredentialProofTypeAttestation))
	}

	// OpenID4VCI 1.0 Appendix F.
	if len(proofs) != 1 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The '%s' proof type must contain exactly one key attestation.", oauth2.CredentialProofTypeAttestation))
	}

	// OpenID4VCI 1.0 Appendix F.3.
	algorithms := credentialProofAlgorithms(ctx, s.Config, client, configuration.AttestationProofSigningAlgValuesSupported)
	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may be used, so nothing is accepted without one.
	if len(algorithms) == 0 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The credential configuration '%s' does not support the '%s' proof type for the client.", configuration.ID, oauth2.CredentialProofTypeAttestation))
	}

	var attestation *oauth2.KeyAttestation

	if attestation, err = s.validateKeyAttestation(ctx, config, client, configuration, proofs[0], algorithms, false); err != nil {
		return nil, err
	}

	result = &oauth2.CredentialProofResult{
		Keys:         slices.Clone(attestation.AttestedKeys),
		Attestations: make([]*oauth2.KeyAttestation, len(attestation.AttestedKeys)),
	}

	for i := range result.Attestations {
		result.Attestations[i] = attestation
	}

	return result, nil
}

// validateKeyAttestation validates a key attestation conveyed with a proof type whose permitted algorithms are
// algorithms: the JWT, its signer, its claims, the requirement of the configuration, the status, then the policy. The
// 'exp' claim is required when requireExp is true.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.5.1
func (s *DefaultStrategy) validateKeyAttestation(ctx context.Context, config *oauth2.CredentialIssuerConfig, client oauth2.Client, configuration *oauth2.CredentialConfiguration, token string, algorithms []jose.SignatureAlgorithm, requireExp bool) (attestation *oauth2.KeyAttestation, err error) {
	settings := config.KeyAttestations
	if settings == nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("Key attestations are not supported."))
	}

	// ASVS v5.0.0-9.1.2, v5.0.0-9.1.3, v5.0.0-9.2.2: a token must have an algorithm of the allowlist, a key from the
	// configured Trust Anchors and the type of a key attestation.
	policy := &x5c.JWSPolicy{
		Anchors:             settings.Anchors,
		Purpose:             x5c.PurposeKeyAttestation,
		CredentialType:      configuration.VCT,
		Clock:               oauth2.GetClock(ctx, s.Config),
		AllowAnchorInChain:  settings.AllowAnchorInChain,
		AllowSelfSignedLeaf: settings.AllowSelfSignedLeaf,
		Revocation:          settings.Revocation,
		Type:                jwt.JSONWebTokenTypeKeyAttestation,
		SignatureAlgorithms: algorithms,
	}

	if !reflection.IsNil(settings.Resolver) {
		policy.Resolver = func(ctx context.Context, header map[string]any, payload []byte) (key any, err error) {
			var claims map[string]any

			if claims, err = decodeKeyAttestationClaims(payload); err != nil {
				return nil, err
			}

			return settings.Resolver.ResolveKeyAttestationKey(ctx, client, header, claims)
		}
	}

	var verified *x5c.VerifiedJWS

	// OpenID4VCI 1.0 Appendix D.1 and HAIP 1.0 Section 4.5.1.
	// ASVS v5.0.0-9.1.1: the signature must be verified before the content of a token is trusted.
	if verified, err = x5c.VerifyCompactJWS(ctx, token, policy); errors.Is(err, x5c.ErrAnchorProvider) {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("The trust anchors for the key attestation could not be retrieved: %s.", err))
	} else if err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation could not be verified.").WithWrap(err).WithDebugf("Error occurred verifying the key attestation: %s.", err))
	}

	attestation = &oauth2.KeyAttestation{}

	if verified.Chain != nil {
		attestation.Chain = verified.Chain.Chain
	}

	if attestation.Claims, err = decodeKeyAttestationClaims(verified.Payload); err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation claims could not be parsed.").WithWrap(err))
	}

	if err = s.validateKeyAttestationClaims(ctx, client, attestation, requireExp); err != nil {
		return nil, err
	}

	if err = validateKeyAttestationRequirement(configuration.KeyAttestationsRequired, attestation); err != nil {
		return nil, err
	}

	// Token Status List Section 8.3.
	// ASVS v5.0.0-16.5.3: a failed check must not fail open, so a status which is not accepted or can not be fetched
	// refuses the attestation unless configured otherwise.
	if err = oauth2.CheckAttestationStatus(ctx, settings.Status, attestation.Status, settings.AllowUncheckedStatus, settings.AllowUnresolvedStatus); errors.Is(err, statuslist.ErrFetch) {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("The key attestation status could not be fetched: %s.", err))
	} else if err != nil {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation status was not accepted.").WithWrap(err).WithDebugf("The key attestation status was not accepted: %s.", err))
	}

	if !reflection.IsNil(settings.Policy) {
		if err = settings.Policy.CheckKeyAttestation(ctx, client, configuration, attestation); err != nil {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation was refused by policy.").WithWrap(err).WithDebugf("The key attestation was refused by policy: %s.", err))
		}
	}

	return attestation, nil
}

// validateKeyAttestationClaims applies the claim rules of OpenID4VCI 1.0 Appendix D.1 in its order.
func (s *DefaultStrategy) validateKeyAttestationClaims(ctx context.Context, client oauth2.Client, attestation *oauth2.KeyAttestation, requireExp bool) (err error) {
	claims := attestation.Claims

	var ok bool

	if attestation.IssuedAt, ok = keyAttestationNumericDate(claims[consts.ClaimIssuedAt]); !ok {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation is missing or has an invalid 'iat' claim."))
	}

	if raw, present := claims[consts.ClaimExpirationTime]; present {
		if attestation.ExpiresAt, ok = keyAttestationNumericDate(raw); !ok {
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation has an invalid 'exp' claim."))
		}

		// RFC 7519 Section 4.1.4.
		// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period.
		if !oauth2.GetClock(ctx, s.Config).NowUTC().Before(attestation.ExpiresAt.Add(oauth2.GetJWTClockSkew(ctx, s.Config, client))) {
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation has expired."))
		}
	} else if requireExp {
		// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period, so one used with a jwt proof must
		// have an expiry.
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key attestation must have the 'exp' claim when used with the '%s' proof type.", oauth2.CredentialProofTypeJWT))
	}

	if attestation.AttestedKeys, err = keyAttestationKeys(claims[keyAttestationClaimAttestedKeys]); err != nil {
		return err
	}

	if attestation.KeyStorage, err = keyAttestationStrings(claims, keyAttestationClaimKeyStorage); err != nil {
		return err
	}

	if attestation.UserAuthentication, err = keyAttestationStrings(claims, keyAttestationClaimUserAuthentication); err != nil {
		return err
	}

	if raw, present := claims[keyAttestationClaimCertification]; present {
		if attestation.Certification, ok = raw.(string); !ok {
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation has an invalid 'certification' claim."))
		}
	}

	// OpenID4VCI 1.0 Appendix F.1 and F.3: the issuer has a Nonce Endpoint.
	nonce, ok := claims[consts.ClaimNonce].(string)
	if !ok {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation is missing or has an invalid 'nonce' claim."))
	}

	// ASVS v5.0.0-9.2.1: a replayed token must be refused, so the nonce must be one which this server issued recently.
	if err = s.ValidateCredentialNonce(ctx, nonce); err != nil {
		return err
	}

	if raw, present := claims[keyAttestationClaimStatus]; present {
		if attestation.Status, ok = raw.(map[string]any); !ok {
			return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation has an invalid 'status' claim."))
		}
	}

	return nil
}

// validateKeyAttestationRequirement requires a value of each non-empty list of the requirement in the matching claim.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func validateKeyAttestationRequirement(requirement *oauth2.KeyAttestationRequirement, attestation *oauth2.KeyAttestation) (err error) {
	if requirement == nil {
		return nil
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so the attestation must meet the key storage which the
	// credential requires.
	if len(requirement.KeyStorage) != 0 && !slices.ContainsFunc(attestation.KeyStorage, func(value string) bool { return slices.Contains(requirement.KeyStorage, value) }) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation does not have an accepted 'key_storage' value."))
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so the attestation must meet the user authentication which
	// the credential requires.
	if len(requirement.UserAuthentication) != 0 && !slices.ContainsFunc(attestation.UserAuthentication, func(value string) bool { return slices.Contains(requirement.UserAuthentication, value) }) {
		return errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation does not have an accepted 'user_authentication' value."))
	}

	return nil
}

// keyAttestationKeys returns the public keys of a non-empty 'attested_keys' array, without repeats.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
func keyAttestationKeys(raw any) (keys []*jose.JSONWebKey, err error) {
	values, ok := raw.([]any)
	if !ok || len(values) == 0 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation 'attested_keys' claim must be a non-empty array of keys."))
	}

	keys = make([]*jose.JSONWebKey, 0, len(values))
	thumbprints := make(map[string]struct{}, len(values))

	for _, value := range values {
		if _, ok = value.(map[string]any); !ok {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation 'attested_keys' claim must be a non-empty array of keys."))
		}

		var data []byte

		if data, err = json.Marshal(value); err != nil {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation 'attested_keys' claim has an invalid key.").WithWrap(err))
		}

		key := &jose.JSONWebKey{}

		// ASVS v5.0.0-2.2.1: input must be validated against the expected structure, so only valid public keys are
		// accepted.
		if err = json.Unmarshal(data, key); err != nil || !key.Valid() || !key.IsPublic() {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation 'attested_keys' claim must contain only valid public keys."))
		}

		if err = validateKeyStrength(key, "The key attestation 'attested_keys' claim"); err != nil {
			return nil, err
		}

		var thumbprint string

		if thumbprint, err = jwt.ThumbprintJWK(key); err != nil {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation attested key thumbprint could not be computed.").WithWrap(err))
		}

		if _, ok = thumbprints[thumbprint]; ok {
			continue
		}

		thumbprints[thumbprint] = struct{}{}

		keys = append(keys, key)
	}

	return keys, nil
}

// keyAttestationStrings returns an optional claim which must be a non-empty array of strings when present.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-D.1
func keyAttestationStrings(claims map[string]any, name string) (values []string, err error) {
	raw, present := claims[name]
	if !present {
		return nil, nil
	}

	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key attestation '%s' claim must be a non-empty array of strings.", name))
	}

	values = make([]string, len(items))

	for i, item := range items {
		if values[i], ok = item.(string); !ok {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHintf("The key attestation '%s' claim must be a non-empty array of strings.", name))
		}
	}

	return values, nil
}

// keyAttestationThumbprints returns the thumbprint of each attested key.
func keyAttestationThumbprints(attestation *oauth2.KeyAttestation) (thumbprints []string, err error) {
	thumbprints = make([]string, len(attestation.AttestedKeys))

	for i, key := range attestation.AttestedKeys {
		if thumbprints[i], err = jwt.ThumbprintJWK(key); err != nil {
			return nil, errorsx.WithStack(oauth2.ErrInvalidProof.WithHint("The key attestation attested key thumbprint could not be computed.").WithWrap(err))
		}
	}

	return thumbprints, nil
}

// keyAttestationNumericDate returns a NumericDate claim decoded as a [json.Number].
func keyAttestationNumericDate(raw any) (t time.Time, ok bool) {
	// ASVS v5.0.0-15.3.5: an untrusted value must have the expected type, so a date must be a number.
	if _, ok = raw.(json.Number); !ok {
		return t, false
	}

	return claimvalue.Time(raw)
}

func decodeKeyAttestationClaims(payload []byte) (claims map[string]any, err error) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.UnmarshalUseNumber(payload, &claims); err != nil {
		return nil, err
	}

	if claims == nil {
		return nil, errors.New("the payload is not a JSON object")
	}

	return claims, nil
}
