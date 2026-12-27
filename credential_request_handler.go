// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewCredentialRequest authorizes and validates a Credential Request. The access token is read from the Authorization
// header only, must carry the Credential Issuer Identifier as an audience, and must be sender-constrained unless
// CredentialIssuerConfig.AllowBearerAccessTokens is set, in which case a token which is not sender-constrained must
// have a lifetime of 5 minutes or less. A token granted 'openid_credential' authorization details requires
// 'credential_identifier' naming one of their 'credential_identifiers'; any other token requires
// 'credential_configuration_id' naming a configuration whose scope is granted. When the configuration requires binding
// the key proofs are validated with CredentialIssuerConfig.Strategy.
//
// The session passed in must implement DPoPBoundSession and MTLSBoundSession, otherwise a bound token looks unbound.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.10
func (f *Fosite) NewCredentialRequest(ctx context.Context, r *http.Request, session Session) (requester CredentialRequester, err error) {
	// OpenID4VCI 1.0 Section 8.2.
	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: Only the supported HTTP method may be used, and a safe method must not reach
	// sensitive functionality.
	if r.Method != http.MethodPost {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("HTTP method must be 'POST'.").WithDebugf("HTTP method is '%s'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodPost))
	}

	var config *CredentialIssuerConfig

	if config, err = f.credentialIssuer(ctx); err != nil {
		return nil, err
	}

	var (
		body      []byte
		encrypted bool
		ar        AccessRequester
		client    Client
	)

	if body, encrypted, ar, client, err = f.authorizeCredentialIssuerRequest(ctx, r, session, config, config.CredentialEndpoint, config.Encryption); err != nil {
		return nil, err
	}

	var members map[string]json.RawMessage

	if members, err = credentialRequestMembers(config.Encryption, body, encrypted, "Credential Request"); err != nil {
		return nil, err
	}

	request := &CredentialRequest{AccessRequester: ar, Client: client}

	if request.Configuration, request.CredentialIdentifier, request.RequestedClaims, err = credentialRequestConfiguration(config, ar, members); err != nil {
		return nil, err
	}

	// OpenID4VCI 1.0 Section 8.2.
	if request.ResponseEncryption, err = credentialResponseEncryption(config.Encryption, members, encrypted); err != nil {
		return nil, err
	}

	if request.HolderKeys, request.KeyAttestations, err = credentialRequestHolderKeys(ctx, config, client, request.Configuration, members); err != nil {
		return nil, err
	}

	return request, nil
}

// authorizeCredentialIssuerRequest reads the body of a request to the Credential Issuer endpoint, and validates its
// access token from storage, which keeps the request ID and grant type of the grant. The body is JSON, or a JWE when
// encryption is not nil, which encrypted reports. It returns the client, or nil for an anonymous pre-authorized code
// grant.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.10
func (f *Fosite) authorizeCredentialIssuerRequest(ctx context.Context, r *http.Request, session Session, config *CredentialIssuerConfig, endpoint string, encryption *CredentialEncryptionConfig) (body []byte, encrypted bool, ar AccessRequester, client Client, err error) {
	if body, encrypted, err = readCredentialRequestBody(r, encryption != nil); err != nil {
		return nil, false, nil, nil, err
	}

	// ASVS v5.0.0-7.4.1: A terminated session must not be usable. The access token is looked up in the storage, so a
	// revoked JWT is refused.
	ctx = context.WithValue(ctx, SkipStatelessIntrospectionContextKey, true)

	var token string

	if token, ar, err = f.introspectBearerCredential(ctx, r, session); err != nil {
		return nil, false, nil, nil, err
	}

	// OpenID4VCI 1.0 Section 13.10.
	// ASVS v5.0.0-10.3.1, v5.0.0-10.3.5: An access token must be intended for this service and be sender-constrained. A
	// bearer token is refused unless AllowBearerAccessTokens is set, which is not the default.
	if client, err = ValidateBearerAuthorization(ctx, f.Config, f.Store, r, ar, token, BearerAuthorization{
		Audiences:                []string{f.Config.GetIssuer(ctx)},
		Endpoints:                []string{endpoint},
		RequireSenderConstrained: !config.AllowBearerAccessTokens,
	}); err != nil {
		return nil, false, nil, nil, err
	}

	// OpenID4VCI 1.0 Section 13.10.
	if !isSenderConstrained(ctx, f.Config, ar.GetSession()) {
		// ASVS v5.0.0-10.3.5: A stolen access token must not be usable. A bearer token, when AllowBearerAccessTokens is
		// set, must have a short lifetime, which limits the misuse and does not prevent it.
		if expiry := ar.GetSession().GetExpiresAt(AccessToken); expiry.IsZero() || expiry.Sub(ar.GetRequestedAt()) > credentialBearerAccessTokenMaxLifespan {
			return nil, false, nil, nil, errorsx.WithStack(ErrInvalidToken.WithHint("The Access Token is not sender-constrained and is long-lived.").WithDebugf("An Access Token which is not sender-constrained must have a lifetime of %s or less.", credentialBearerAccessTokenMaxLifespan))
		}
	}

	// OpenID4VCI 1.0 Section 6.1: only an anonymous pre-authorized code grant has an access token without a client.
	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. A token without a client is refused unless
	// anonymous access is configured.
	if reflection.IsNil(client) || client.GetID() == "" {
		if !isAnonymousPreAuthorizedCodeAccess(config, ar) {
			return nil, false, nil, nil, errorsx.WithStack(ErrInvalidToken.WithHint("The Access Token is missing, malformed, or invalid.").WithDebug("The credential does not identify a client."))
		}

		client = nil
	}

	return body, encrypted, ar, client, nil
}

// isAnonymousPreAuthorizedCodeAccess reports whether the access token of the request was issued by the pre-authorized
// code grant while anonymous access is permitted. The grant type of a stored access token is kept in its form.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func isAnonymousPreAuthorizedCodeAccess(config *CredentialIssuerConfig, ar AccessRequester) bool {
	// ASVS v5.0.0-8.2.1: Functions must be restricted to those permitted. Anonymous access needs
	// PreAuthorizedAnonymousAccess, which is not the default.
	if !config.PreAuthorizedCode || !config.PreAuthorizedAnonymousAccess {
		return false
	}

	return ar.GetRequestForm().Get(consts.FormParameterGrantType) == consts.GrantTypeOAuthPreAuthorizedCode
}

// credentialIssuer returns the validated Credential Issuer configuration with the providers the Credential Endpoint
// requires.
func (f *Fosite) credentialIssuer(ctx context.Context) (config *CredentialIssuerConfig, err error) {
	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	if err = ValidateCredentialIssuerConfig(f.Config.GetIssuer(ctx), config); err != nil {
		return nil, err
	}

	switch {
	case reflection.IsNil(config.Keys):
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no issuer key provider."))
	case reflection.IsNil(config.Datasets):
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no credential dataset provider."))
	default:
		return config, nil
	}
}

// readCredentialRequestBody reads a request body of the media type 'application/json', or 'application/jwt' when
// encryption is permitted, which encrypted reports.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func readCredentialRequestBody(r *http.Request, permitEncrypted bool) (body []byte, encrypted bool, err error) {
	mediaType, _, perr := mime.ParseMediaType(r.Header.Get(consts.HeaderContentType))

	// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only JSON, or a JWT when encryption is available,
	// is accepted.
	switch {
	case perr == nil && mediaType == consts.MediaTypeApplicationJSON:
	case perr == nil && permitEncrypted && mediaType == consts.ContentTypeApplicationJWT:
		encrypted = true
	case permitEncrypted:
		return nil, false, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The Credential Request must have the media type '%s' or '%s'.", consts.MediaTypeApplicationJSON, consts.ContentTypeApplicationJWT))
	default:
		return nil, false, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The Credential Request must have the media type '%s'.", consts.MediaTypeApplicationJSON))
	}

	if r.Body == nil {
		return nil, encrypted, nil
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. No more than 1 MiB of the body is read.
	if body, err = io.ReadAll(io.LimitReader(r.Body, credentialRequestMaxBodySize+1)); err != nil {
		return nil, false, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The Credential Request could not be read.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. A body over the limit is refused, not truncated.
	if len(body) > credentialRequestMaxBodySize {
		return nil, false, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The Credential Request exceeds %d bytes.", credentialRequestMaxBodySize))
	}

	return body, encrypted, nil
}

// credentialRequestConfiguration resolves the requested configuration from the identifier form the access token
// permits.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
func credentialRequestConfiguration(config *CredentialIssuerConfig, ar AccessRequester, members map[string]json.RawMessage) (configuration *CredentialConfiguration, identifier string, claims []any, err error) {
	var (
		id                     string
		hasIdentifier, hasID   bool
		details                AuthorizationDetails
		identifierErr, idError error
	)

	identifier, hasIdentifier, identifierErr = credentialRequestString(members, vciParameterCredentialIdentifier)
	id, hasID, idError = credentialRequestString(members, CredentialMemberConfigurationID)

	if err = errors.Join(identifierErr, idError); err != nil {
		return nil, "", nil, err
	}

	for _, detail := range ar.GetGrantedAuthorizationDetails() {
		if detail.Type == AuthorizationDetailsTypeOpenIDCredential {
			details = append(details, detail)
		}
	}

	if len(details) != 0 {
		// ASVS v5.0.0-2.2.3: Combined parameters must be consistent. The identifier parameter must be the one the grant
		// requires.
		switch {
		case hasID:
			return nil, "", nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The 'credential_configuration_id' parameter must not be used when 'credential_identifiers' were returned in the Token Response."))
		case !hasIdentifier:
			return nil, "", nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The 'credential_identifier' parameter is required when 'credential_identifiers' were returned in the Token Response."))
		}

		return credentialRequestIdentifierConfiguration(config, ar.GetGrantedScopes(), details, identifier)
	}

	switch {
	case hasIdentifier:
		return nil, "", nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The 'credential_identifier' parameter must not be used when no 'credential_identifiers' were returned in the Token Response."))
	case !hasID:
		return nil, "", nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The 'credential_configuration_id' parameter is required."))
	}

	// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only a configured credential configuration can be
	// requested.
	if configuration = config.Configuration(id); configuration == nil {
		return nil, "", nil, errorsx.WithStack(ErrUnknownCredentialConfiguration.WithHint("The credential configuration is not supported.").WithDebugf("The credential configuration '%s' is not supported.", id))
	}

	if err = credentialConfigurationScopeGranted(ar, configuration); err != nil {
		return nil, "", nil, err
	}

	return configuration, "", nil, nil
}

// credentialRequestIdentifierConfiguration resolves the configuration of the granted 'openid_credential' detail which
// carries the credential identifier.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
func credentialRequestIdentifierConfiguration(config *CredentialIssuerConfig, scopes Arguments, details AuthorizationDetails, identifier string) (configuration *CredentialConfiguration, _ string, claims []any, err error) {
	for _, detail := range details {
		// ASVS v5.0.0-8.2.2, v5.0.0-10.3.2: Authorization must follow the access token. The credential identifier must
		// be in its authorization details.
		if !slices.Contains(credentialIdentifiers(detail), identifier) {
			continue
		}

		value, _ := detail.Extra[CredentialMemberConfigurationID].(string)

		if configuration = config.Configuration(value); configuration == nil {
			break
		}

		// RFC 6749 Section 7 and OpenID4VCI 1.0 Section 5.1.2: a detail derived from a scope requires the scope.
		// ASVS v5.0.0-8.2.2, v5.0.0-10.3.2: Authorization must follow the access token. A detail derived from a scope
		// is only used while the scope is granted.
		if scope, ok := detail.Extra[CredentialMemberDerivedFromScope].(string); ok && !scopes.Has(scope) {
			return nil, "", nil, errorsx.WithStack(errCredentialDerivedScopeNotGranted(scope, identifier))
		}

		claims, _ = detail.Extra[CredentialMemberClaims].([]any)

		return configuration, identifier, claims, nil
	}

	return nil, "", nil, errorsx.WithStack(ErrUnknownCredentialIdentifier.WithHint("The credential identifier was not granted.").WithDebugf("The credential identifier '%s' was not granted.", identifier))
}

// errCredentialDerivedScopeNotGranted returns the RFC 6750 'insufficient_scope' error for a credential identifier of a
// detail derived from a scope the access token is not granted.
//
// See: https://www.rfc-editor.org/rfc/rfc6750#section-3.1
func errCredentialDerivedScopeNotGranted(scope, identifier string) *RFC6749Error {
	rfc := ErrInsufficientScope.WithHint("The credential used to authenticate the request is not granted the scope of the credential identifier.").WithDebugf("The credential identifier '%s' requires the scope '%s'.", identifier, scope)

	rfc.ScopeField = scope

	return rfc
}

// credentialConfigurationScopeGranted requires the access token to be granted the scope of the configuration.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.1
func credentialConfigurationScopeGranted(ar AccessRequester, configuration *CredentialConfiguration) (err error) {
	// ASVS v5.0.0-8.2.1, v5.0.0-10.3.2: Authorization must follow the access token. The scope of the credential
	// configuration must be granted.
	if ar.GetGrantedScopes().Has(configuration.Scope) {
		return nil
	}

	rfc := ErrInsufficientScope.WithHintf("The credential used to authenticate the request is not granted the scope '%s' of the credential configuration '%s'.", configuration.Scope, configuration.ID)

	rfc.ScopeField = configuration.Scope

	return errorsx.WithStack(rfc)
}

// credentialRequestHolderKeys validates the key proofs of the request, and returns their bare public keys with their
// key attestations, cut to the batch size.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-14.6
func credentialRequestHolderKeys(ctx context.Context, config *CredentialIssuerConfig, client Client, configuration *CredentialConfiguration, members map[string]json.RawMessage) (keys []*jose.JSONWebKey, attestations []*KeyAttestation, err error) {
	raw, ok := members[vciParameterProofs]

	if !configuration.RequiresBinding() {
		// ASVS v5.0.0-2.2.3: Combined parameters must be consistent. Proofs are refused for a credential which is not
		// bound to a key.
		if ok {
			return nil, nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The credential configuration '%s' does not accept key proofs.", configuration.ID))
		}

		return nil, nil, nil
	}

	// OpenID4VCI 1.0 Section 8.3.1.2.
	// ASVS v5.0.0-2.2.3: Combined parameters must be consistent. Proofs are required for a credential which is bound to
	// a key.
	if !ok {
		return nil, nil, errorsx.WithStack(ErrInvalidProof.WithHint("The 'proofs' parameter is required."))
	}

	limit := max(config.BatchSize, 1)

	var proofs *CredentialProofs

	// OpenID4VCI 1.0 Section 3.3.2.
	if proofs, err = credentialRequestProofs(raw, limit); err != nil {
		return nil, nil, err
	}

	// OpenID4VCI 1.0 Section 8.2 and Section 12.2.4.
	if proofs.Type == CredentialProofTypeAttestation && (config.KeyAttestations == nil || len(configuration.AttestationProofSigningAlgValuesSupported) == 0) {
		return nil, nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The credential configuration '%s' does not support the '%s' proof type.", configuration.ID, CredentialProofTypeAttestation))
	}

	if reflection.IsNil(config.Strategy) {
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var result *CredentialProofResult

	if result, err = config.Strategy.ValidateCredentialProofs(ctx, client, configuration, proofs); err != nil {
		return nil, nil, err
	}

	return credentialProofResultKeys(result, limit, configuration.KeyAttestationsRequired != nil)
}

// credentialProofResultKeys returns the bare public holder keys of a strategy result with their key attestations, cut
// to limit. With required, every key kept must have a key attestation.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-14.6
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func credentialProofResultKeys(result *CredentialProofResult, limit int, required bool) (keys []*jose.JSONWebKey, attestations []*KeyAttestation, err error) {
	switch {
	case result == nil || len(result.Keys) == 0:
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebug("The strategy returned no holder keys."))
	case len(result.Attestations) != len(result.Keys):
		return nil, nil, errorsx.WithStack(ErrServerError.WithDebugf("The strategy returned %d key attestation entries for %d holder keys.", len(result.Attestations), len(result.Keys)))
	}

	// OpenID4VCI 1.0 Section 14.6: the Credential Issuer determines the number of credentials.
	// ASVS v5.0.0-15.2.2: Costly work must be bounded. The number of credentials issued never exceeds the batch size.
	n := min(len(result.Keys), limit)

	keys = make([]*jose.JSONWebKey, n)

	for i, key := range result.Keys[:n] {
		if key == nil {
			return nil, nil, errorsx.WithStack(ErrServerError.WithDebugf("The strategy returned no holder key at index %d.", i))
		}

		// ASVS v5.0.0-16.5.3: Errors must fail closed. No credential is issued when a required key attestation is
		// missing.
		if required && result.Attestations[i] == nil {
			return nil, nil, errorsx.WithStack(ErrServerError.WithDebugf("The strategy returned no key attestation for the holder key at index %d, which the credential configuration requires.", i))
		}

		// RFC 7800 Section 3.2: only the key material is conveyed in 'cnf.jwk'.
		// ASVS v5.0.0-15.3.1: Only the required data may be returned. The credential gets the bare public key without
		// its other members.
		public := &jose.JSONWebKey{Key: key.Public().Key}

		if !public.Valid() {
			return nil, nil, errorsx.WithStack(ErrServerError.WithDebugf("The strategy returned an invalid holder key at index %d.", i))
		}

		keys[i] = public
	}

	return keys, slices.Clone(result.Attestations[:n]), nil
}

// credentialRequestProofs returns the one proof type of the 'proofs' parameter and its proofs: up to limit 'jwt' key
// proofs, or exactly one 'attestation'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F
func credentialRequestProofs(raw json.RawMessage, limit int) (proofs *CredentialProofs, err error) {
	var members map[string]json.RawMessage

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON must be parsed safely and consistently. Repeated members are
	// refused.
	if members, err = decodeCredentialRequestObject(raw); err != nil {
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHint("The 'proofs' parameter must be a JSON object without repeated parameters.").WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-2.2.1: Input must have the expected structure. The proofs must be of exactly one type.
	if len(members) != 1 {
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The 'proofs' parameter must contain exactly one parameter, '%s' or '%s'.", CredentialProofTypeJWT, CredentialProofTypeAttestation))
	}

	proofs = &CredentialProofs{}

	var value json.RawMessage

	for name, member := range members {
		proofs.Type, value = name, member
	}

	// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only the supported proof types are accepted.
	if proofs.Type != CredentialProofTypeJWT && proofs.Type != CredentialProofTypeAttestation {
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The 'proofs' parameter must contain exactly one parameter, '%s' or '%s'.", CredentialProofTypeJWT, CredentialProofTypeAttestation))
	}

	var elements []json.RawMessage

	// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. The proofs must be an array.
	if !isJSONKind(value, '[') || json.Unmarshal(value, &elements) != nil {
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' key proofs must be an array of strings.", proofs.Type))
	}

	switch {
	case proofs.Type == CredentialProofTypeAttestation && len(elements) != 1:
		// OpenID4VCI 1.0 Appendix F.
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' key proofs must contain exactly one key attestation.", proofs.Type))
	case len(elements) == 0:
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' key proofs must not be empty.", proofs.Type))
	// ASVS v5.0.0-15.2.2, v5.0.0-2.4.1: Costly work must be bounded. The number of proofs, each a signature to verify,
	// is limited to the batch size.
	case len(elements) > limit:
		return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' key proofs must not number more than %d.", proofs.Type, limit))
	}

	proofs.Values = make([]string, len(elements))

	for i, element := range elements {
		// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. Each proof must be a string.
		if !isJSONKind(element, '"') || json.Unmarshal(element, &proofs.Values[i]) != nil {
			return nil, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' key proofs must be an array of strings.", proofs.Type))
		}
	}

	return proofs, nil
}

func credentialRequestString(members map[string]json.RawMessage, name string) (value string, ok bool, err error) {
	var raw json.RawMessage

	if raw, ok = members[name]; !ok {
		return "", false, nil
	}

	// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. The member must be a string.
	if !isJSONKind(raw, '"') || json.Unmarshal(raw, &value) != nil {
		return "", true, errorsx.WithStack(ErrInvalidCredentialRequest.WithHintf("The '%s' parameter must be a string.", name))
	}

	return value, true, nil
}

func credentialIdentifiers(detail AuthorizationDetail) (identifiers []string) {
	switch values := detail.Extra[CredentialMemberIdentifiers].(type) {
	case []string:
		return values
	case []any:
		for _, value := range values {
			if identifier, ok := value.(string); ok {
				identifiers = append(identifiers, identifier)
			}
		}
	}

	return identifiers
}

// decodeCredentialRequestObject decodes a JSON object, rejecting a repeated member at any depth or trailing data.
func decodeCredentialRequestObject(data []byte) (members map[string]json.RawMessage, err error) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted JSON must be parsed safely and consistently. Repeated names and
	// invalid UTF-8 are refused, and names are case-sensitive.
	if err = strictjson.Unmarshal(data, &members); err != nil {
		return nil, err
	}

	if members == nil {
		return nil, errors.New("the value is not a JSON object")
	}

	return members, nil
}

func isJSONKind(raw json.RawMessage, kind byte) bool {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")

	return len(trimmed) != 0 && trimmed[0] == kind
}
