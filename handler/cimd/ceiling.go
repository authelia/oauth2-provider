// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package cimd

import (
	"context"
	"slices"
	"strings"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func (r *Resolver) applyCeiling(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if err = r.applyBounds(ctx, metadata); err != nil {
		return err
	}

	if err = r.selectAuthMethod(ctx, metadata); err != nil {
		return err
	}

	if err = validateAuthKeys(metadata); err != nil {
		return err
	}

	// These are privileges at this authorization server which a document can not assert, and the sector identifier
	// is not verified for a document.
	// ASVS v5.0.0-10.4.7, v5.0.0-15.3.3: A client may only set the metadata intended for it. The members which would
	// grant a privilege at this server are discarded from the self-asserted document.
	metadata.Audience = nil
	metadata.Resource = nil
	metadata.AuthorizationDetailsTypes = nil
	metadata.TokenExchangePermittedClientIDs = nil
	metadata.SectorIdentifierURI = ""

	return nil
}

//nolint:gocyclo
func (r *Resolver) applyBounds(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	var scopes []string

	for _, scope := range metadata.GetScopes() {
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. The scopes of the document are reduced
		// to those of Config.Scopes, which is empty by default.
		if !slices.Contains(r.config.Scopes, scope) || slices.Contains(scopes, scope) {
			continue
		}

		// A client registration scope is never given to a document client, even when Scopes lists it.
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. A scope which permits client
		// registration is never given to a document client.
		if r.isRegistrationScope(ctx, scope) {
			continue
		}

		scopes = append(scopes, scope)
	}

	metadata.Scope = strings.Join(scopes, " ")

	var grantTypes []string

	permittedGrantTypes := r.permitted(r.config.GrantTypes, func() []string {
		return oauth2.SupportedGrantTypes(ctx, r.config.ValidatorConfig)
	}, slices.Contains)

	for _, grantType := range metadata.GrantTypes {
		// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. The document is reduced to Config.GrantTypes,
		// which by default is authorization_code and refresh_token, so neither the implicit nor the password grant.
		if slices.Contains(permittedGrantTypes, grantType) && !slices.Contains(grantTypes, grantType) {
			grantTypes = append(grantTypes, grantType)
		}
	}

	if len(grantTypes) == 0 {
		return errDocument("The Client ID Metadata Document 'grant_types' member has no value this authorization server permits such a client to use.")
	}

	metadata.GrantTypes = grantTypes

	// The poll and ping token delivery modes use the CIBA grant type, and the push token delivery mode uses none, so the
	// permitted grant types decide it.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
	if !slices.Contains(r.config.GrantTypes, consts.GrantTypeOpenIDCIBA) || (metadata.BackChannelTokenDeliveryMode != consts.CIBAModePush && !slices.Contains(grantTypes, consts.GrantTypeOpenIDCIBA)) {
		metadata.BackChannelTokenDeliveryMode = ""
		metadata.BackChannelClientNotificationEndpoint = ""
		metadata.BackChannelAuthenticationRequestSigningAlg = ""
		metadata.BackChannelUserCodeParameter = false
		metadata.BackChannelEndpointLoginHintTokenTypes = nil
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-8
	if !hasIDJAGGrantTypes(grantTypes) {
		metadata.AuthorizationGrantProfilesSupported = slices.DeleteFunc(slices.Clone(metadata.AuthorizationGrantProfilesSupported), func(profile string) bool {
			return profile == consts.GrantProfileIDJAG
		})
	}

	var responseTypes []string

	permittedResponseTypes := r.permitted(r.config.ResponseTypes, func() []string {
		return oauth2.SupportedResponseTypes(ctx, r.config.ValidatorConfig)
	}, containsResponseType)

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-6
	// See: https://www.rfc-editor.org/rfc/rfc7591#section-2.1
	for _, responseType := range metadata.ResponseTypes {
		// ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: Only the response types a client needs are permitted. The document is
		// reduced to Config.ResponseTypes, which by default is only 'code'.
		if containsResponseType(permittedResponseTypes, responseType) && isUsableResponseType(responseType, grantTypes) && !slices.ContainsFunc(responseTypes, func(rt string) bool { return isSameResponseType(rt, responseType) }) {
			responseTypes = append(responseTypes, responseType)
		}
	}

	// A grant type which does not use the authorization endpoint needs no response type.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.2
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-6
	if len(responseTypes) == 0 && (slices.Contains(grantTypes, consts.GrantTypeAuthorizationCode) || slices.Contains(grantTypes, consts.GrantTypeImplicit)) {
		return errDocument("The Client ID Metadata Document 'response_types' member has no value this authorization server permits such a client to use.")
	}

	metadata.ResponseTypes = responseTypes

	return r.applyResponseModeBounds(ctx, metadata)
}

func (r *Resolver) applyResponseModeBounds(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if len(metadata.ResponseModes) == 0 || r.config.ValidatorConfig == nil {
		return nil
	}

	supported := oauth2.SupportedResponseModes(ctx, r.config.ValidatorConfig)

	var responseModes []string

	for _, responseMode := range metadata.ResponseModes {
		// ASVS v5.0.0-10.4.12: A client may only use the response modes it needs. Those the document names are reduced
		// to the supported ones.
		if slices.Contains(supported, responseMode) && !slices.Contains(responseModes, responseMode) {
			responseModes = append(responseModes, responseMode)
		}
	}

	// A client with no response mode may use every response mode, so a document left with none is not served.
	// ASVS v5.0.0-10.4.12, v5.0.0-16.5.3: A client with no registered response mode may use every one, so a document
	// left with none is refused rather than widened.
	if len(responseModes) == 0 {
		return errDocument("The Client ID Metadata Document %q member has no value this authorization server supports.", consts.ClientMetadataResponseModes)
	}

	metadata.ResponseModes = responseModes

	return nil
}

func (r *Resolver) permitted(configured []string, supported func() []string, contains func(supported []string, value string) bool) (permitted []string) {
	if r.config.ValidatorConfig == nil {
		return configured
	}

	values := supported()

	for _, value := range configured {
		if contains(values, value) {
			permitted = append(permitted, value)
		}
	}

	return permitted
}

// selectAuthMethod sets the token endpoint authentication method from the document's
// 'token_endpoint_auth_methods_supported'. The methods it may select are those of TokenEndpointAuthMethods the token
// endpoint supports. It selects 'private_key_jwt' when the document declares it and it is one of them, and otherwise the
// first of them the document declares and has the members for: a certificate subject for 'tls_client_auth', and 'jwks'
// or 'jwks_uri' for 'self_signed_tls_client_auth'. The other values the document declares are not an error. Without
// that member, the 'token_endpoint_auth_method' of the document, which is 'none' when omitted, must be one of them.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-5
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.1.2
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.2.2
func (r *Resolver) selectAuthMethod(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	permitted := r.permitted(r.config.TokenEndpointAuthMethods, func() []string {
		return oauth2.SupportedTokenEndpointAuthMethods(ctx, r.config.ValidatorConfig)
	}, slices.Contains)

	declared, ok := authMethodsSupported(metadata)

	if !ok {
		if metadata.TokenEndpointAuthMethod == "" {
			metadata.TokenEndpointAuthMethod = consts.ClientAuthMethodNone
		}

		// ASVS v5.0.0-10.4.10: Client authentication is restricted to the permitted methods, so a document which
		// declares another one is refused.
		if !slices.Contains(permitted, metadata.TokenEndpointAuthMethod) {
			return errDocument("The Client ID Metadata Document %q member has the value %q which this authorization server does not support for such a client.", consts.ClientMetadataTokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod)
		}

		clearUnusedTLSClientAuthSubject(metadata)

		return nil
	}

	// ASVS v5.0.0-10.4.16: Strong client authentication is preferred. 'private_key_jwt' is selected whenever the
	// document declares it and it is permitted.
	if slices.Contains(declared, consts.ClientAuthMethodPrivateKeyJWT) && slices.Contains(permitted, consts.ClientAuthMethodPrivateKeyJWT) {
		metadata.TokenEndpointAuthMethod = consts.ClientAuthMethodPrivateKeyJWT

		clearUnusedTLSClientAuthSubject(metadata)

		return nil
	}

	for _, method := range permitted {
		if slices.Contains(declared, method) && hasAuthMethodMembers(metadata, method) {
			metadata.TokenEndpointAuthMethod = method

			clearUnusedTLSClientAuthSubject(metadata)

			return nil
		}
	}

	return errDocument("The Client ID Metadata Document %q member has no value this authorization server supports for such a client.", memberAuthMethodsSupported)
}

func hasAuthMethodMembers(metadata *oauth2.ClientRegistrationMetadata, method string) (has bool) {
	switch method {
	case consts.ClientAuthMethodTLSClientAuth:
		return len(tlsClientAuthSubjects(metadata)) == 1
	case consts.ClientAuthMethodSelfSignedTLSClientAuth:
		return metadata.JSONWebKeys != nil || metadata.JSONWebKeysURI != ""
	default:
		return true
	}
}

func tlsClientAuthSubjects(metadata *oauth2.ClientRegistrationMetadata) (subjects []string) {
	for _, subject := range []string{metadata.TLSClientAuthSubjectDN, metadata.TLSClientAuthSANDNS, metadata.TLSClientAuthSANURI, metadata.TLSClientAuthSANIP, metadata.TLSClientAuthSANEmail} {
		if subject != "" {
			subjects = append(subjects, subject)
		}
	}

	return subjects
}

func clearUnusedTLSClientAuthSubject(metadata *oauth2.ClientRegistrationMetadata) {
	if slices.Contains([]string{metadata.TokenEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod, metadata.RevocationEndpointAuthMethod}, consts.ClientAuthMethodTLSClientAuth) {
		return
	}

	metadata.TLSClientAuthSubjectDN = ""
	metadata.TLSClientAuthSANDNS = ""
	metadata.TLSClientAuthSANURI = ""
	metadata.TLSClientAuthSANIP = ""
	metadata.TLSClientAuthSANEmail = ""
}

func (r *Resolver) isRegistrationScope(ctx context.Context, scope string) (is bool) {
	registration := []string{consts.ScopeClientRegistration}

	if r.config.ValidatorConfig != nil {
		registration = append(registration, r.config.ValidatorConfig.GetRFC7591ClientRegistrationScopes(ctx)...)
	}

	if slices.Contains(registration, scope) {
		return true
	}

	strategies := fallbackScopeStrategies

	if r.config.ValidatorConfig != nil {
		strategies = []oauth2.ScopeStrategy{oauth2.GetScopeStrategy(ctx, r.config.ValidatorConfig, nil)}
	}

	for _, strategy := range strategies {
		for _, value := range registration {
			if strategy([]string{scope}, value) {
				return true
			}
		}
	}

	return false
}

func containsResponseType(responseTypes []string, responseType string) (contains bool) {
	return slices.ContainsFunc(responseTypes, func(rt string) bool { return isSameResponseType(rt, responseType) })
}

func isSameResponseType(a, b string) (same bool) {
	x, y := strings.Fields(a), strings.Fields(b)

	slices.Sort(x)
	slices.Sort(y)

	return len(x) != 0 && slices.Equal(slices.Compact(x), slices.Compact(y))
}

func isUsableResponseType(responseType string, grantTypes []string) (usable bool) {
	parts := strings.Fields(responseType)

	if len(parts) == 0 {
		return false
	}

	for _, part := range parts {
		switch part {
		case consts.ResponseTypeAuthorizationCodeFlow:
			if !slices.Contains(grantTypes, consts.GrantTypeAuthorizationCode) {
				return false
			}
		case consts.ResponseTypeNone:
			// The 'none' response type issues nothing, but is only served by the authorization endpoint.
			//
			// See: https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#none
			if !slices.Contains(grantTypes, consts.GrantTypeAuthorizationCode) && !slices.Contains(grantTypes, consts.GrantTypeImplicit) {
				return false
			}
		default:
			if !slices.Contains(grantTypes, consts.GrantTypeImplicit) {
				return false
			}
		}
	}

	return true
}
