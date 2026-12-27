// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func (r *Resolver) applyCeiling(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata, methods []string) (err error) {
	if err = r.applyBounds(ctx, metadata); err != nil {
		return err
	}

	if err = selectAuthMethod(metadata, methods); err != nil {
		return err
	}

	// These are privileges at this authorization server which an entity can not assert.
	// ASVS v5.0.0-15.3.3: only permitted fields may be set, so privileges which an entity asserts for itself are
	// removed.
	metadata.Audience = nil
	metadata.Resource = nil
	metadata.AuthorizationDetailsTypes = nil
	metadata.TokenExchangePermittedClientIDs = nil

	if metadata.TokenEndpointAuthMethod != consts.ClientAuthMethodTLSClientAuth {
		metadata.TLSClientAuthSubjectDN = ""
		metadata.TLSClientAuthSANDNS = ""
		metadata.TLSClientAuthSANURI = ""
		metadata.TLSClientAuthSANIP = ""
		metadata.TLSClientAuthSANEmail = ""
	}

	return nil
}

//nolint:gocyclo
func (r *Resolver) applyBounds(ctx context.Context, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	var scopes []string

	for _, scope := range metadata.GetScopes() {
		// ASVS v5.0.0-10.4.11: a client must only be assigned the scopes it needs, so scopes which are not configured
		// for it are removed.
		if !slices.Contains(r.config.Scopes, scope) || slices.Contains(scopes, scope) {
			continue
		}

		// ASVS v5.0.0-8.2.1, v5.0.0-10.4.11: functions must be restricted to those with explicit permission, so a scope
		// which permits client registration is never granted.
		if r.isRegistrationScope(ctx, scope) {
			continue
		}

		scopes = append(scopes, scope)
	}

	metadata.Scope = strings.Join(scopes, " ")

	var grantTypes []string

	permittedGrantTypes := r.permittedGrantTypes(ctx)

	for _, grantType := range metadata.GrantTypes {
		// ASVS v5.0.0-10.4.4: a client must only have the grants it needs, so grants which are not configured are
		// removed.
		if slices.Contains(permittedGrantTypes, grantType) && !slices.Contains(grantTypes, grantType) {
			grantTypes = append(grantTypes, grantType)
		}
	}

	if len(grantTypes) == 0 {
		return errMetadata(nil, "The %q metadata parameter has no value this authorization server permits.", consts.ClientMetadataGrantTypes)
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

	permittedResponseTypes := r.permittedResponseTypes(ctx)

	// See: https://www.rfc-editor.org/rfc/rfc7591#section-2.1
	for _, responseType := range metadata.ResponseTypes {
		// ASVS v5.0.0-10.6.1: an OpenID Provider must only permit safe response types, so those which are not
		// configured are removed.
		if containsResponseType(permittedResponseTypes, responseType) && isUsableResponseType(responseType, grantTypes) && !slices.ContainsFunc(responseTypes, func(rt string) bool { return isSameResponseType(rt, responseType) }) {
			responseTypes = append(responseTypes, responseType)
		}
	}

	// A grant type which does not use the authorization endpoint needs no response type.
	if len(responseTypes) == 0 && slices.Contains(grantTypes, consts.GrantTypeAuthorizationCode) {
		return errMetadata(nil, "The %q metadata parameter has no value this authorization server permits.", consts.ClientMetadataResponseTypes)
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
		// ASVS v5.0.0-10.4.12: a client must only use the response modes it needs, so those it registers which are not
		// supported are removed.
		if slices.Contains(supported, responseMode) && !slices.Contains(responseModes, responseMode) {
			responseModes = append(responseModes, responseMode)
		}
	}

	// A client with no response mode may use every response mode, so metadata left with none is refused.
	if len(responseModes) == 0 {
		return errMetadata(nil, "The %q metadata parameter has no value this authorization server supports.", consts.ClientMetadataResponseModes)
	}

	metadata.ResponseModes = responseModes

	return nil
}

func (r *Resolver) permittedGrantTypes(ctx context.Context) (grantTypes []string) {
	if r.config.ValidatorConfig == nil {
		return r.config.GrantTypes
	}

	supported := oauth2.SupportedGrantTypes(ctx, r.config.ValidatorConfig)

	for _, grantType := range r.config.GrantTypes {
		if slices.Contains(supported, grantType) {
			grantTypes = append(grantTypes, grantType)
		}
	}

	return grantTypes
}

func (r *Resolver) permittedResponseTypes(ctx context.Context) (responseTypes []string) {
	if r.config.ValidatorConfig == nil {
		return r.config.ResponseTypes
	}

	supported := oauth2.SupportedResponseTypes(ctx, r.config.ValidatorConfig)

	for _, responseType := range r.config.ResponseTypes {
		if containsResponseType(supported, responseType) {
			responseTypes = append(responseTypes, responseType)
		}
	}

	return responseTypes
}

func (r *Resolver) permittedAuthMethods(ctx context.Context, secret bool) (methods []string) {
	methods = slices.Clone(r.config.TokenEndpointAuthMethods)

	if secret {
		methods = append(methods, secretAuthMethods...)
	}

	if r.config.ValidatorConfig == nil {
		return methods
	}

	supported := oauth2.SupportedTokenEndpointAuthMethods(ctx, r.config.ValidatorConfig)

	return slices.DeleteFunc(methods, func(method string) bool { return !slices.Contains(supported, method) })
}

func hasSecretMethod(metadata *oauth2.ClientRegistrationMetadata) (has bool) {
	return slices.ContainsFunc([]string{metadata.TokenEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod, metadata.RevocationEndpointAuthMethod}, func(method string) bool {
		return slices.Contains(secretAuthMethods, method)
	})
}

func selectAuthMethod(metadata *oauth2.ClientRegistrationMetadata, methods []string) (err error) {
	declared, ok := metadata.Extra[consts.DiscoveryTokenEndpointAuthMethodsSupported]
	if !ok {
		// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
		if metadata.TokenEndpointAuthMethod == "" {
			metadata.TokenEndpointAuthMethod = consts.ClientAuthMethodClientSecretBasic
		}

		return checkAuthMethods(metadata, methods)
	}

	values, ok := stringsOf(declared)
	if !ok {
		return errMetadata(nil, "The %q metadata parameter is not an array of strings.", consts.DiscoveryTokenEndpointAuthMethodsSupported)
	}

	candidates := append([]string{metadata.TokenEndpointAuthMethod, consts.ClientAuthMethodPrivateKeyJWT}, methods...)

	for _, method := range candidates {
		if method != "" && slices.Contains(values, method) && slices.Contains(methods, method) && hasAuthMethodKeys(metadata, method) {
			metadata.TokenEndpointAuthMethod = method

			return checkAuthMethods(metadata, methods)
		}
	}

	return errMetadata(nil, "The %q metadata parameter has no value this authorization server permits.", consts.DiscoveryTokenEndpointAuthMethodsSupported)
}

func checkAuthMethods(metadata *oauth2.ClientRegistrationMetadata, methods []string) (err error) {
	for _, endpoint := range []struct {
		name, method string
	}{
		{consts.ClientMetadataTokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod},
		{consts.ClientMetadataIntrospectionEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod},
		{consts.ClientMetadataRevocationEndpointAuthMethod, metadata.RevocationEndpointAuthMethod},
	} {
		if endpoint.method == "" && endpoint.name != consts.ClientMetadataTokenEndpointAuthMethod {
			continue
		}

		// ASVS v5.0.0-10.4.10: a confidential client must be authenticated, so a method which this server does not
		// permit is refused.
		if !slices.Contains(methods, endpoint.method) {
			return errMetadata(nil, "The %q metadata parameter has the value %q which this authorization server does not permit.", endpoint.name, endpoint.method)
		}

		if !hasAuthMethodKeys(metadata, endpoint.method) {
			return errMetadata(nil, "The %q metadata parameter has the value %q which the keys of the client can not be used with.", endpoint.name, endpoint.method)
		}
	}

	return nil
}

// The keys of a 'jwks_uri' are not known, and are required to have a certificate when the client authenticates. A key
// of a 'jwks' verifies a signature unless its 'use' is another one.
//
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.2.2
// See: https://www.rfc-editor.org/rfc/rfc7517#section-4.2
func hasAuthMethodKeys(metadata *oauth2.ClientRegistrationMetadata, method string) (has bool) {
	switch method {
	case consts.ClientAuthMethodPrivateKeyJWT:
		return metadata.JSONWebKeysURI != "" || (metadata.JSONWebKeys != nil && slices.ContainsFunc(metadata.JSONWebKeys.Keys, func(key jose.JSONWebKey) bool {
			return key.Use == "" || key.Use == consts.JSONWebTokenUseSignature
		}))
	case consts.ClientAuthMethodSelfSignedTLSClientAuth:
		return metadata.JSONWebKeysURI != "" || (metadata.JSONWebKeys != nil && slices.ContainsFunc(metadata.JSONWebKeys.Keys, func(key jose.JSONWebKey) bool {
			return len(key.Certificates) != 0
		}))
	default:
		return true
	}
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

	// The 'none' response type issues nothing, but is only served by the authorization endpoint, and is not combined
	// with another response type.
	//
	// See: https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#none
	// ASVS v5.0.0-10.6.1: an OpenID Provider must only permit safe response types, so only code and none are.
	return len(parts) == 1 && slices.Contains(grantTypes, consts.GrantTypeAuthorizationCode) &&
		(parts[0] == consts.ResponseTypeAuthorizationCodeFlow || parts[0] == consts.ResponseTypeNone)
}

func hasIDJAGGrantTypes(grantTypes []string) (has bool) {
	return slices.Contains(grantTypes, consts.GrantTypeOAuthTokenExchange) && slices.Contains(grantTypes, consts.GrantTypeOAuthJWTBearer)
}
