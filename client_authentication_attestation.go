// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
	"authelia.com/provider/oauth2/x/errorsx"
)

// clientAttestationRequest is the Client Attestation and PoP header fields of a request.
type clientAttestationRequest struct {
	attestations, proofs []string

	// dpop reports whether the request carries a DPoP proof.
	dpop bool

	// clientID is the 'client_id' parameter.
	clientID string

	// identified reports whether the unverified 'sub' of the Client Attestation identified the client.
	identified bool
}

// newClientAttestationRequest returns the attestation header fields of r, or nil when the method is disabled or r
// carries neither field.
func (s *DefaultClientAuthenticationStrategy) newClientAttestationRequest(ctx context.Context, r *http.Request, form url.Values) (request *clientAttestationRequest) {
	if r == nil || getClientAttestationConfig(ctx, s.Config) == nil {
		return nil
	}

	request = &clientAttestationRequest{
		attestations: r.Header.Values(consts.HeaderOAuthClientAttestation),
		proofs:       r.Header.Values(consts.HeaderOAuthClientAttestationPoP),
		dpop:         len(r.Header.Values(consts.HeaderDPoP)) != 0,
		clientID:     form.Get(consts.FormParameterClientID),
	}

	if len(request.attestations) == 0 && len(request.proofs) == 0 {
		return nil
	}

	return request
}

// identify returns the unverified 'sub' of the Client Attestation as the client identifier when the request carries no
// other, and reports whether it did. Draft 12 Section 7.5.
func (r *clientAttestationRequest) identify(id, idBasic string, assertion *ClientAssertion) (identifier string, identified bool) {
	if r == nil || len(id) != 0 || len(idBasic) != 0 || assertion != nil {
		return id, false
	}

	r.identified = true

	return r.subject(), true
}

// subject returns the unverified 'sub' claim of the Client Attestation, or an empty string when there is not exactly
// one well-formed Client Attestation.
func (r *clientAttestationRequest) subject() (sub string) {
	if len(r.attestations) != 1 || !isClientAttestationHeaderValue(r.attestations[0]) {
		return ""
	}

	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(r.attestations[0], ".")[1])
	if err != nil {
		return ""
	}

	var claims struct {
		Subject string `json:"sub"`
	}

	// ASVS v5.0.0-1.5.3: Duplicate members are refused so that every parser reads the same value.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return ""
	}

	return claims.Subject
}

// validate checks the header fields. Draft 12 Section 7, Section 7.1 (1) and Section 7.2 (1); draft 07 Section 6.1
// and Section 6.2.
func (r *clientAttestationRequest) validate() (err error) {
	switch {
	case len(r.attestations) == 0:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request did not include the '%s' header.", consts.HeaderOAuthClientAttestation))
	// ASVS v5.0.0-15.3.7: A repeated attestation header is refused.
	case len(r.attestations) > 1:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request included more than one '%s' header.", consts.HeaderOAuthClientAttestation))
	case len(r.proofs) == 0 && r.dpop:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request included the '%s' header and a DPoP proof without the '%s' header, which is the DPoP combined mode the authorization server does not support.", consts.HeaderOAuthClientAttestation, consts.HeaderOAuthClientAttestationPoP))
	case len(r.proofs) == 0:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request did not include the '%s' header.", consts.HeaderOAuthClientAttestationPoP))
	// ASVS v5.0.0-15.3.7: A repeated proof header is refused.
	case len(r.proofs) > 1:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request included more than one '%s' header.", consts.HeaderOAuthClientAttestationPoP))
	case !isClientAttestationHeaderValue(r.attestations[0]):
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The '%s' header is not a single compact JWS of at most %d bytes.", consts.HeaderOAuthClientAttestation, clientAttestationHeaderMaxLength))
	case !isClientAttestationHeaderValue(r.proofs[0]):
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The '%s' header is not a single compact JWS of at most %d bytes.", consts.HeaderOAuthClientAttestationPoP, clientAttestationHeaderMaxLength))
	default:
		return nil
	}
}

// isClientAttestationHeaderValue reports whether value is one compact JWS of three non-empty base64url segments, which
// is both a Structured Field Token without parameters (draft 12 Section 4) and a token68 (draft 07 Section 6.1).
func isClientAttestationHeaderValue(value string) bool {
	// ASVS v5.0.0-15.2.2, v5.0.0-2.2.1: The size and the structure of the header are limited before it is parsed.
	if len(value) == 0 || len(value) > clientAttestationHeaderMaxLength {
		return false
	}

	segments := strings.Split(value, ".")
	if len(segments) != 3 {
		return false
	}

	for _, segment := range segments {
		if segment == "" {
			return false
		}

		for i := 0; i < len(segment); i++ {
			switch c := segment[i]; {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
				continue
			default:
				return false
			}
		}
	}

	return true
}

func isAttestationAuthMethod(client Client, strategy EndpointClientAuthStrategy) bool {
	c, ok := client.(AuthenticationMethodClient)

	return ok && strategy.GetAuthMethod(c) == consts.ClientAuthMethodAttestJWTClientAuth
}

// doAuthenticateAttestation authenticates a client with a Client Attestation and its PoP. It is reached only when
// isAttestationAuthMethod reported that the client is registered to use 'attest_jwt_client_auth' and the request
// carried an attestation header field.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07#section-9
func (s *DefaultClientAuthenticationStrategy) doAuthenticateAttestation(ctx context.Context, client Client, request *clientAttestationRequest) (method string, err error) {
	config := getClientAttestationConfig(ctx, s.Config)
	if config == nil {
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The authorization server does not support the 'attest_jwt_client_auth' client authentication method."))
	}

	if err = request.validate(); err != nil {
		return "", err
	}

	now := GetClock(ctx, s.Config).NowUTC()
	skew := GetJWTClockSkew(ctx, s.Config, client)

	var (
		attestation *ClientAttestation
		pop         *clientAttestationPoP
	)

	if attestation, err = s.verifyClientAttestation(ctx, config, client, request, now, skew); err != nil {
		return "", err
	}

	if pop, err = s.verifyClientAttestationPoP(ctx, config, client, request, attestation, now, skew); err != nil {
		return "", err
	}

	if err = s.recordClientAttestationPoP(ctx, config, client, attestation, pop, skew); err != nil {
		return "", err
	}

	if err = checkClientAttestationHooks(ctx, config, client, attestation); err != nil {
		return "", err
	}

	PublishClientAttestation(ctx, attestation)

	return consts.ClientAuthMethodAttestJWTClientAuth, nil
}

// verifyClientAttestation verifies the Client Attestation JWT. Draft 12 Section 4 and Section 7.1; draft 07 Section 5.1
// and Section 9.
func (s *DefaultClientAuthenticationStrategy) verifyClientAttestation(ctx context.Context, config *ClientAttestationConfig, client Client, request *clientAttestationRequest, now time.Time, skew time.Duration) (attestation *ClientAttestation, err error) {
	policy := &x5c.JWSPolicy{
		Anchors:             config.Anchors,
		Purpose:             x5c.PurposeWalletAttestation,
		Subject:             client.GetID(),
		Clock:               GetClock(ctx, s.Config),
		AllowAnchorInChain:  config.AllowAnchorInChain,
		AllowSelfSignedLeaf: config.AllowSelfSignedLeaf,
		Type:                consts.JSONWebTokenTypeClientAttestation,
		SignatureAlgorithms: s.clientAttestationSigningAlgs(ctx, client, config.getSigningAlgs()),
	}

	if config.Resolver != nil {
		policy.Resolver = func(ctx context.Context, header map[string]any, payload []byte) (key any, err error) {
			var claims map[string]any

			if claims, err = decodeClientAttestationClaims(payload); err != nil {
				return nil, err
			}

			return config.Resolver.ResolveClientAttestationKey(ctx, client, header, claims)
		}
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3, v5.0.0-9.1.2: The signature of the attestation is verified with a permitted
	// algorithm and a key which chains to the configured trust anchors or comes from the configured resolver.
	verified, err := x5c.VerifyCompactJWS(ctx, request.attestations[0], policy)
	if errors.Is(err, x5c.ErrAnchorProvider) {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The trust anchors for the client attestation could not be retrieved: %s.", err.Error()))
	} else if err != nil {
		return nil, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client attestation could not be verified: %s.", err.Error()))
	}

	attestation = &ClientAttestation{}

	if verified.Chain != nil {
		attestation.Chain = verified.Chain.Chain
	}

	if attestation.Claims, err = decodeClientAttestationClaims(verified.Payload); err != nil {
		return nil, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client attestation claims could not be decoded: %s.", err.Error()))
	}

	if err = checkClientAttestationClaims(config, client, request, attestation, now, skew); err != nil {
		return nil, err
	}

	return attestation, nil
}

//nolint:gocyclo
func checkClientAttestationClaims(config *ClientAttestationConfig, client Client, request *clientAttestationRequest, attestation *ClientAttestation, now time.Time, skew time.Duration) (err error) {
	claims := attestation.Claims

	invalid := func(format string, args ...any) error {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client attestation "+format, args...))
	}

	var ok, present bool

	// Draft 12 Section 7.1 (7) and Section 7.5; draft 07 Section 6.3, Section 6.4 and Section 9 (13).
	if attestation.Subject, ok = claims[consts.ClaimSubject].(string); !ok || attestation.Subject == "" {
		return invalid("does not have a 'sub' claim.")
	}

	// ASVS v5.0.0-10.4.10, v5.0.0-11.2.4: The attestation must be for the client which is authenticating.
	if subtle.ConstantTimeCompare([]byte(attestation.Subject), []byte(client.GetID())) != 1 || (request.clientID != "" && subtle.ConstantTimeCompare([]byte(attestation.Subject), []byte(request.clientID)) != 1) {
		return invalid("has a 'sub' claim which is not the 'client_id' of the client.")
	}

	// Draft 07 Section 5.1.
	if raw, has := claims[consts.ClaimIssuer]; has {
		attestation.Issuer, _ = raw.(string)
	}

	if config.Profile == ClientAttestationDraft07 && attestation.Issuer == "" {
		return invalid("does not have the 'iss' claim which draft 07 requires.")
	}

	// Draft 12 Section 4; draft 07 Section 5.1.
	// ASVS v5.0.0-9.2.1: The attestation must have an expiry.
	if attestation.ExpiresAt, present, err = clientAttestationNumericDate(claims, consts.ClaimExpirationTime); err != nil || !present {
		return invalid("does not have a valid 'exp' claim.")
	}

	// Draft 12 Section 7.1 (6) and Section 7.4; draft 07 Section 6.2 and Section 9 (11).
	// ASVS v5.0.0-9.2.1: An expired attestation is refused.
	if !now.Before(attestation.ExpiresAt.Add(skew)) {
		return errorsx.WithStack(ErrUseFreshAttestation.WithDebug("The client attestation has expired according to its 'exp' claim."))
	}

	// RFC 7519 Section 4.1.5; draft 07 Section 5.1.
	if attestation.NotBefore, _, err = clientAttestationNumericDate(claims, consts.ClaimNotBefore); err != nil {
		return invalid("has an invalid 'nbf' claim.")
	}

	// ASVS v5.0.0-9.2.1: An attestation which is not valid yet is refused.
	if attestation.NotBefore.After(now.Add(skew)) {
		return invalid("is not yet valid according to its 'nbf' claim.")
	}

	// Draft 12 Section 4 requires 'iat'; draft 07 Section 5.1 makes it optional.
	if attestation.IssuedAt, present, err = clientAttestationNumericDate(claims, consts.ClaimIssuedAt); err != nil || (!present && config.Profile != ClientAttestationDraft07) {
		return invalid("does not have a valid 'iat' claim.")
	}

	// Draft 12 Section 4 and Section 7.1 (5); draft 07 Section 5.1 and Section 9 (6).
	if attestation.Key, attestation.Thumbprint, err = clientAttestationConfirmationKey(claims); err != nil {
		return invalid("does not have a valid 'cnf' claim: %s.", err.Error())
	}

	attestation.WalletName, _ = claims[claimClientAttestationWalletName].(string)
	attestation.WalletLink, _ = claims[claimClientAttestationWalletLink].(string)
	// Token Status List Section 6.2.
	if raw, has := claims[claimClientAttestationStatus]; has {
		if attestation.Status, ok = raw.(map[string]any); !ok {
			return invalid("has a 'status' claim which is not a JSON object.")
		}
	}

	// Draft 12 Section 7.1 (6) and Section 7.4; draft 07 Section 6.2 and Section 9 (11).
	// ASVS v5.0.0-9.2.1: The age of the attestation is limited when MaxAge is set, which is not the default. The expiry
	// always applies.
	if config.MaxAge > 0 && !attestation.IssuedAt.IsZero() && now.Sub(attestation.IssuedAt) > config.MaxAge {
		return errorsx.WithStack(ErrUseFreshAttestation.WithDebugf("The client attestation was issued more than %s ago.", config.MaxAge))
	}

	return nil
}

func clientAttestationConfirmationKey(claims map[string]any) (key *jose.JSONWebKey, thumbprint string, err error) {
	cnf, ok := claims[consts.ClaimConfirmation].(map[string]any)
	if !ok {
		return nil, "", errors.New("the claim is missing or is not an object")
	}

	raw, ok := cnf[consts.ClaimConfirmationJWK].(map[string]any)
	if !ok {
		return nil, "", errors.New("the 'jwk' member is missing or is not an object")
	}

	// ASVS v5.0.0-16.5.3: An attestation which discloses the private key of the instance is refused.
	if _, private := raw["d"]; private {
		return nil, "", errors.New("the key is a private key")
	}

	var data []byte

	if data, err = json.Marshal(raw); err != nil {
		return nil, "", err
	}

	key = &jose.JSONWebKey{}

	if err = key.UnmarshalJSON(data); err != nil {
		return nil, "", err
	}

	// ASVS v5.0.0-2.2.1: The key of the instance must be a valid public key.
	if !key.Valid() || !key.IsPublic() {
		return nil, "", errors.New("the key is not a valid public key")
	}

	if thumbprint, err = jwt.ThumbprintJWK(key); err != nil {
		return nil, "", err
	}

	return key, thumbprint, nil
}

// clientAttestationPoP is the verified claims of a Client Attestation PoP JWT.
type clientAttestationPoP struct {
	jti      string
	issuedAt time.Time
}

// verifyClientAttestationPoP verifies the Client Attestation PoP JWT under the Client Instance Key. Draft 12 Section
// 5.1 and Section 7.2; draft 07 Section 5.2 and Section 9.
//
//nolint:gocyclo
func (s *DefaultClientAuthenticationStrategy) verifyClientAttestationPoP(ctx context.Context, config *ClientAttestationConfig, client Client, request *clientAttestationRequest, attestation *ClientAttestation, now time.Time, skew time.Duration) (pop *clientAttestationPoP, err error) {
	invalid := func(format string, args ...any) error {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client attestation proof of possession "+format, args...))
	}

	token := request.proofs[0]

	// Draft 12 Section 5.1 rule 2 and Section 7.2 (3).
	// ASVS v5.0.0-9.1.2: Only the permitted algorithms are accepted for the proof.
	jws, err := jose.ParseSignedCompact(token, s.clientAttestationSigningAlgs(ctx, client, config.getPoPSigningAlgs()))
	if err != nil {
		return nil, invalid("is malformed or uses an algorithm which is not permitted: %s.", err.Error())
	}

	header, err := decodeClientAttestationClaims(mustDecodeSegment(strings.Split(token, ".")[0]))
	if err != nil {
		return nil, invalid("has a protected header which could not be decoded.")
	}

	// ASVS v5.0.0-9.2.2: The proof must have its own type so that another JWT of the instance is not accepted.
	if !jwt.IsTokenType(header[consts.JSONWebTokenHeaderType], consts.JSONWebTokenTypeClientAttestationPoP) {
		return nil, invalid("does not have the 'typ' header value '%s'.", consts.JSONWebTokenTypeClientAttestationPoP)
	}

	// Draft 12 Section 5.1 rule 3 and Section 7.2 (4).
	// ASVS v5.0.0-9.1.1, v5.0.0-10.4.16: The proof is verified with the key which the attestation names, which shows
	// possession of that key.
	payload, err := jws.Verify(attestation.Key)
	if err != nil {
		return nil, invalid("has a signature which does not verify under the 'cnf' key of the client attestation.")
	}

	claims, err := decodeClientAttestationClaims(payload)
	if err != nil {
		return nil, invalid("claims could not be decoded.")
	}

	// Draft 12 Section 7.2 (7); draft 07 Section 5.2 and Section 9 (10).
	// ASVS v5.0.0-9.2.3: The proof must be intended for this issuer.
	if !isClientAttestationPoPAudience(claims[consts.ClaimAudience], s.Config.GetIssuer(ctx), config.Profile == ClientAttestationDraft07) {
		return nil, invalid("does not have an 'aud' claim which identifies the issuer identifier as the profile requires.")
	}

	pop = &clientAttestationPoP{}

	var (
		ok, present bool
		limit       time.Time
	)

	if pop.jti, ok = claims[consts.ClaimJWTID].(string); !ok || pop.jti == "" {
		return nil, invalid("does not have a 'jti' claim.")
	}

	// Draft 12 Section 7.2 (6); draft 07 Section 9 (9).
	if pop.issuedAt, present, err = clientAttestationNumericDate(claims, consts.ClaimIssuedAt); err != nil || !present {
		return nil, invalid("does not have a valid 'iat' claim.")
	}

	// Draft 12 Section 10.7.
	// ASVS v5.0.0-9.2.1: The age of the proof is limited.
	if !pop.issuedAt.After(now.Add(-(config.getPoPMaxAge() + skew))) || pop.issuedAt.After(now.Add(skew)) {
		return nil, invalid("has an 'iat' claim outside the acceptance window.")
	}

	// Draft 12 Section 5.1 rule 4; draft 07 Section 5.2.
	// ASVS v5.0.0-9.2.1: A proof which is not valid yet is refused.
	if limit, _, err = clientAttestationNumericDate(claims, consts.ClaimNotBefore); err != nil || limit.After(now.Add(skew)) {
		return nil, invalid("is not yet valid according to its 'nbf' claim.")
	}

	// ASVS v5.0.0-9.2.1: An expired proof is refused.
	if limit, present, err = clientAttestationNumericDate(claims, consts.ClaimExpirationTime); err != nil || (present && !now.Before(limit.Add(skew))) {
		return nil, invalid("has expired according to its 'exp' claim.")
	}

	// Draft 07 Section 5.2 rule 4 and Section 9 (13).
	if config.Profile == ClientAttestationDraft07 {
		// ASVS v5.0.0-10.4.10, v5.0.0-11.2.4: The issuer of the proof must be the client.
		if iss, _ := claims[consts.ClaimIssuer].(string); iss == "" || subtle.ConstantTimeCompare([]byte(iss), []byte(attestation.Subject)) != 1 {
			return nil, invalid("does not have the 'iss' claim equal to the 'sub' claim of the client attestation which draft 07 requires.")
		}
	}

	// ASVS v5.0.0-6.7.2: The proof must have a live challenge of this server when challenges are configured, which is
	// not the default.
	if err = s.checkClientAttestationChallenge(ctx, config, claims, now, skew); err != nil {
		return nil, err
	}

	return pop, nil
}

// checkClientAttestationChallenge validates the 'challenge' claim when the server provides challenges. Draft 12
// Section 6.1 and Section 7.2 (5); draft 07 Section 9 (8).
func (s *DefaultClientAuthenticationStrategy) checkClientAttestationChallenge(ctx context.Context, config *ClientAttestationConfig, claims map[string]any, now time.Time, skew time.Duration) (err error) {
	if !config.providesChallenges() {
		return nil
	}

	raw, present := claims[claimClientAttestationChallenge]
	if !present {
		return errUseAttestationChallenge(ctx, s.Config, now, "The client attestation proof of possession does not have the 'challenge' claim which the authorization server requires.")
	}

	var valid bool

	if challenge, ok := raw.(string); ok {
		if valid, err = validClientAttestationChallenge(ctx, s.Config, challenge, now, config.getChallengeLifespan(), skew); err != nil {
			return err
		}
	}

	if !valid {
		return errUseAttestationChallenge(ctx, s.Config, now, "The client attestation proof of possession has a 'challenge' claim which is not a valid challenge provided by the authorization server.")
	}

	return nil
}

// recordClientAttestationPoP marks the PoP 'jti' as used. The marker is scoped to the Client Instance Key, as every
// instance of a wallet shares its 'client_id'. Draft 12 Section 12.1; OpenID4VCI 1.0 Section 15.4.4.
func (s *DefaultClientAuthenticationStrategy) recordClientAttestationPoP(ctx context.Context, config *ClientAttestationConfig, client Client, attestation *ClientAttestation, pop *clientAttestationPoP, skew time.Duration) (err error) {
	deadline := pop.issuedAt.Add(config.getPoPMaxAge() + skew)

	// The window closes at the deadline on the current clock, and the marker outlives it by the maximum age so a
	// request verified before the deadline still finds it. Draft 12 Section 10.7 and Section 12.1.
	// ASVS v5.0.0-15.4.2: The deadline is checked before the proof is recorded.
	if err = s.validClientAttestationPoPDeadline(ctx, deadline); err != nil {
		return err
	}

	sum := sha256.Sum256([]byte(attestation.Thumbprint + "." + pop.jti))
	marker := base64.RawURLEncoding.EncodeToString(sum[:])

	// ASVS v5.0.0-10.4.16: A proof can only be used once.
	if err = s.Store.ClientAssertionJWTValid(ctx, client.GetID(), marker); err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The 'jti' claim of the client attestation proof of possession MUST only be used once.").WithWrap(err))
	}

	// ASVS v5.0.0-10.4.16, v5.0.0-15.4.2: Recording the proof fails when a concurrent request already used it.
	if err = s.Store.SetClientAssertionJWT(ctx, client.GetID(), marker, deadline.Add(config.getPoPMaxAge())); IsOutermostError(err, ErrJTIKnown) {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The 'jti' claim of the client attestation proof of possession MUST only be used once.").WithWrap(err))
	} else if err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// A reservation which completes after the deadline does not authenticate, whatever delayed it.
	// ASVS v5.0.0-15.4.2: The deadline is checked again after the proof is recorded, so a delay can not extend it.
	return s.validClientAttestationPoPDeadline(ctx, deadline)
}

// validClientAttestationPoPDeadline refuses the PoP once the current time reaches the end of its acceptance window.
// Draft 12 Section 10.7.
func (s *DefaultClientAuthenticationStrategy) validClientAttestationPoPDeadline(ctx context.Context, deadline time.Time) (err error) {
	if !GetClock(ctx, s.Config).NowUTC().Before(deadline) {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client attestation proof of possession has an 'iat' claim outside the acceptance window."))
	}

	return nil
}

// checkClientAttestationHooks runs the revocation checker, checks the status, and runs the policy.
func checkClientAttestationHooks(ctx context.Context, config *ClientAttestationConfig, client Client, attestation *ClientAttestation) (err error) {
	if config.Revocation != nil && attestation.Chain != nil {
		// ASVS v5.0.0-12.1.4: The revocation of the certificates is checked when a revocation checker is configured,
		// which is not the default.
		if err = config.Revocation.CheckRevocation(ctx, attestation.Chain); err != nil {
			return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client attestation failed the revocation check: %s.", err.Error()))
		}
	}

	// Token Status List Section 8.3.
	// ASVS v5.0.0-9.2.1, v5.0.0-16.5.3: A revoked attestation is refused. One whose status can not be determined is
	// refused too unless AllowUncheckedStatus or AllowUnresolvedStatus is set, which is not the default.
	if err = CheckAttestationStatus(ctx, config.Status, attestation.Status, config.AllowUncheckedStatus, config.AllowUnresolvedStatus); errors.Is(err, statuslist.ErrFetch) {
		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The client attestation status could not be fetched: %s.", err.Error()))
	} else if err != nil {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client attestation status was not accepted: %s.", err.Error()))
	}

	if config.Policy != nil {
		if err = config.Policy.CheckClientAttestation(ctx, client, attestation); err != nil {
			return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client attestation was refused by policy: %s.", err.Error()))
		}
	}

	return nil
}

// clientAttestationSigningAlgs returns the asymmetric algorithms of algs the security profile permits for the client.
func (s *DefaultClientAuthenticationStrategy) clientAttestationSigningAlgs(ctx context.Context, client Client, algs []jose.SignatureAlgorithm) (permitted []jose.SignatureAlgorithm) {
	permitted = jwt.ToSignatureAlgorithms(s.clientAttestationSigningAlgValues(ctx, client, algs))

	// jose.ParseSignedCompact refuses every algorithm for an empty list only when it is non-nil.
	if permitted == nil {
		permitted = []jose.SignatureAlgorithm{}
	}

	return permitted
}

// clientAttestationSigningAlgValues returns the asymmetric algorithms of algs the security profile permits for the
// client, or for the authorization server when client is nil.
func (s *DefaultClientAuthenticationStrategy) clientAttestationSigningAlgValues(ctx context.Context, client Client, algs []jose.SignatureAlgorithm) (values []string) {
	values = make([]string, 0, len(algs))

	for _, alg := range algs {
		switch alg {
		// ASVS v5.0.0-9.1.2: The 'none' and symmetric algorithms are never permitted, even when they are configured.
		case jose.HS256, jose.HS384, jose.HS512, consts.JSONWebTokenAlgNone:
			continue
		default:
			values = append(values, string(alg))
		}
	}

	return FilterSecurityProfileSigningAlgValues(ctx, s.Config, client, values)
}

// isClientAttestationPoPAudience reports whether aud is the issuer identifier, as a string or as an array of that one
// value (draft 12 Section 5.1), or with multiple an array of strings which contains it (draft 07 Section 5.2).
func isClientAttestationPoPAudience(aud any, issuer string, multiple bool) bool {
	// ASVS v5.0.0-9.2.3, v5.0.0-16.5.3: No audience matches when the issuer is not known.
	if issuer == "" {
		return false
	}

	switch value := aud.(type) {
	case string:
		return value == issuer
	case []any:
		if len(value) == 0 || (len(value) != 1 && !multiple) {
			return false
		}

		found := false

		for _, item := range value {
			single, ok := item.(string)
			// ASVS v5.0.0-15.3.5: The type of each audience value is checked.
			if !ok {
				return false
			}

			found = found || single == issuer
		}

		return found
	default:
		return false
	}
}

func clientAttestationNumericDate(claims map[string]any, name string) (t time.Time, present bool, err error) {
	raw, ok := claims[name]
	if !ok {
		return time.Time{}, false, nil
	}

	number, ok := raw.(json.Number)
	if !ok {
		return time.Time{}, true, fmt.Errorf("the '%s' claim is not a number", name)
	}

	if seconds, err := number.Int64(); err == nil {
		return time.Unix(seconds, 0).UTC(), true, nil
	}

	value, err := number.Float64()
	if err != nil {
		return time.Time{}, true, fmt.Errorf("the '%s' claim is not a number: %w", name, err)
	}

	// RFC 7519 Section 2: a NumericDate may be a non-integer value.
	// ASVS v5.0.0-1.4.2: The value is range checked before it is converted to an integer.
	if value < math.MinInt64 || value >= math.MaxInt64 {
		return time.Time{}, true, fmt.Errorf("the '%s' claim is out of range", name)
	}

	seconds, fraction := math.Modf(value)

	return time.Unix(int64(seconds), int64(fraction*1e9)).UTC(), true, nil
}

func decodeClientAttestationClaims(payload []byte) (claims map[string]any, err error) {
	// ASVS v5.0.0-1.5.3: Duplicate members are refused so that every parser reads the same value.
	if err = strictjson.UnmarshalUseNumber(payload, &claims); err != nil {
		return nil, err
	}

	if claims == nil {
		return nil, errors.New("the payload is not a JSON object")
	}

	return claims, nil
}

func mustDecodeSegment(segment string) []byte {
	decoded, _ := base64.RawURLEncoding.DecodeString(segment)

	return decoded
}
