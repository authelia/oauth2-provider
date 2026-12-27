// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package cimd

import (
	"encoding/json"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/slicesx"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/internal/urls"
	"authelia.com/provider/oauth2/x/errorsx"
)

//nolint:gocyclo
func parseDocument(id string, body []byte) (metadata *oauth2.ClientRegistrationMetadata, err error) {
	var raw map[string]json.RawMessage

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted data is deserialized safely and parsed consistently. Repeated members
	// and trailing data are refused.
	if err = strictjson.Unmarshal(body, &raw); err != nil {
		return nil, errDocument("The Client ID Metadata Document is not a single JSON object without repeated members: %v.", err)
	}

	if raw == nil {
		return nil, errDocument("The Client ID Metadata Document is not a JSON object.")
	}

	if err = validateRawDocument(id, raw); err != nil {
		return nil, err
	}

	metadata = &oauth2.ClientRegistrationMetadata{}

	if err = json.Unmarshal(body, metadata); err != nil {
		return nil, errDocument("The Client ID Metadata Document has a member of the wrong type: %v.", err)
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1
	if metadata.JSONWebKeys != nil && metadata.JSONWebKeysURI != "" {
		return nil, errDocument("The Client ID Metadata Document contains both the %q and %q members.", memberJSONWebKeys, consts.ClientMetadataJSONWebKeysURI)
	}

	if metadata.JSONWebKeys != nil {
		for i := range metadata.JSONWebKeys.Keys {
			// ASVS v5.0.0-10.4.7: The metadata of an unauthenticated client is validated. A published key which is not
			// a public key is refused.
			if !metadata.JSONWebKeys.Keys[i].IsPublic() {
				return nil, errDocument("The Client ID Metadata Document 'jwks' member contains a key which is not public at index %d.", i)
			}
		}
	}

	// ASVS v5.0.0-10.4.16: Client authentication must be based on public key cryptography. A method which uses a shared
	// secret is refused.
	if err = validateAuthMethods(metadata); err != nil {
		return nil, err
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-8
	if slices.Contains(metadata.AuthorizationGrantProfilesSupported, consts.GrantProfileIDJAG) && !hasIDJAGGrantTypes(metadata.GrantTypes) {
		return nil, errDocument("The Client ID Metadata Document %q member has the value %q which requires the %q and %q values in the %q member.", consts.ClientMetadataAuthorizationGrantProfilesSupported, consts.GrantProfileIDJAG, consts.GrantTypeOAuthTokenExchange, consts.GrantTypeOAuthJWTBearer, consts.ClientMetadataGrantTypes)
	}

	if err = validateURIs(metadata); err != nil {
		return nil, err
	}

	if err = validatePostLogoutRedirectURIs(metadata); err != nil {
		return nil, err
	}

	if err = validateFrontChannelLogoutURI(metadata); err != nil {
		return nil, err
	}

	applyDefaults(metadata)

	return metadata, nil
}

func buildKnownMembers() (members []string) {
	members = []string{memberClientID, memberClientSecret, memberClientSecretExpiresAt, memberAuthMethodsSupported}

	t := reflect.TypeFor[oauth2.ClientRegistrationMetadata]()

	for field := range t.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")

		if name == "" || name == "-" {
			continue
		}

		members = append(members, name)
	}

	return members
}

//nolint:gocyclo
func validateRawDocument(id string, raw map[string]json.RawMessage) (err error) {
	var clientID string

	// A case variant of a known name is rejected rather than ignored.
	for member := range raw {
		for _, known := range knownMembers {
			// ASVS v5.0.0-1.5.3: Parsers must agree on a document. encoding/json matches names without regard to case,
			// so a case variant of a known member is refused.
			if member != known && strings.EqualFold(member, known) {
				return errDocument("The Client ID Metadata Document member %q is a case variant of the member %q.", member, known)
			}
		}
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4
	// ASVS v5.0.0-10.4.7: The metadata of an unauthenticated client is validated. The 'client_id' must be exactly the
	// URL it was fetched from, so one site can not describe the client of another.
	if err = json.Unmarshal(raw[memberClientID], &clientID); err != nil || clientID != id {
		return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint("The Client ID Metadata Document could not be used.").WithWrap(errClientIDMismatch).WithDebugf("The Client ID Metadata Document 'client_id' does not match the URL %q it was fetched from.", id))
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1
	for _, member := range []string{memberClientSecret, memberClientSecretExpiresAt} {
		// ASVS v5.0.0-10.4.16: Client authentication must not depend on a shared secret, so a document which publishes
		// one is refused.
		if _, ok := raw[member]; ok {
			return errDocument("The Client ID Metadata Document contains the %q member which is not permitted.", member)
		}
	}

	for member, value := range raw {
		if len(member) < len(memberSuffixAlgorithm) || !strings.EqualFold(member[len(member)-len(memberSuffixAlgorithm):], memberSuffixAlgorithm) {
			continue
		}

		var alg string

		if err = json.Unmarshal(value, &alg); err != nil {
			continue
		}

		// ASVS v5.0.0-10.4.16: Client authentication must not depend on a shared secret, so an algorithm which needs a
		// client secret is refused.
		if isSecretAlgorithm(alg) {
			return errDocument("The Client ID Metadata Document member %q has the value %q which requires a client secret.", member, alg)
		}
	}

	if value, ok := raw[memberJSONWebKeys]; ok {
		if err = validateRawJSONWebKeys(value); err != nil {
			return err
		}
	}

	if value, ok := raw[memberAuthMethodsSupported]; ok {
		if err = validateRawAuthMethodsSupported(value, raw[consts.ClientMetadataTokenEndpointAuthMethod]); err != nil {
			return err
		}
	}

	return nil
}

// validateRawAuthMethodsSupported requires 'token_endpoint_auth_methods_supported' to be an array of strings with no
// method based on a shared symmetric secret, which includes 'token_endpoint_auth_method' when both are present.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-5
func validateRawAuthMethodsSupported(value, single json.RawMessage) (err error) {
	var methods []string

	if err = json.Unmarshal(value, &methods); err != nil || methods == nil {
		return errDocument("The Client ID Metadata Document %q member is not an array of strings.", memberAuthMethodsSupported)
	}

	for _, method := range methods {
		// ASVS v5.0.0-10.4.16: Client authentication must be based on public key cryptography, so a method which uses a
		// shared secret is refused.
		if slicesx.ContainsFold(secretAuthMethods, method) {
			return errDocument("The Client ID Metadata Document member %q has the value %q which requires a client secret.", memberAuthMethodsSupported, method)
		}
	}

	if single == nil {
		return nil
	}

	var method string

	if err = json.Unmarshal(single, &method); err == nil && !slices.Contains(methods, method) {
		return errDocument("The Client ID Metadata Document member %q has the value %q which is not included in the %q member.", consts.ClientMetadataTokenEndpointAuthMethod, method, memberAuthMethodsSupported)
	}

	return nil
}

func authMethodsSupported(metadata *oauth2.ClientRegistrationMetadata) (methods []string, ok bool) {
	var value any

	if value, ok = metadata.Extra[memberAuthMethodsSupported]; !ok {
		return nil, false
	}

	switch values := value.(type) {
	case []string:
		return values, true
	case []any:
		for _, v := range values {
			if method, isString := v.(string); isString {
				methods = append(methods, method)
			}
		}

		return methods, true
	default:
		return nil, true
	}
}

func validateRawJSONWebKeys(value json.RawMessage) (err error) {
	var set struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}

	if err = json.Unmarshal(value, &set); err != nil {
		return errDocument("The Client ID Metadata Document 'jwks' member is not a JSON Web Key Set: %v.", err)
	}

	for i, key := range set.Keys {
		for name, value := range key {
			if strings.EqualFold(name, "kty") {
				var kty string

				_ = json.Unmarshal(value, &kty)

				// ASVS v5.0.0-9.1.2, v5.0.0-10.4.7: A symmetric key in a public document is known to everyone and
				// allows key confusion, so it is refused.
				if strings.EqualFold(kty, "oct") {
					return errDocument("The Client ID Metadata Document 'jwks' member contains a symmetric key at index %d.", i)
				}
			}

			for _, parameter := range privateJWKParameters {
				// ASVS v5.0.0-10.4.7: The metadata of an unauthenticated client is validated. A key whose private part
				// is published is compromised, so it is refused.
				if strings.EqualFold(name, parameter) {
					return errDocument("The Client ID Metadata Document 'jwks' member contains private key material at index %d.", i)
				}
			}
		}
	}

	return nil
}

func isSecretAlgorithm(alg string) (secret bool) {
	upper := strings.ToUpper(alg)

	return strings.HasPrefix(upper, "HS") || strings.HasPrefix(upper, "PBES2-") || slicesx.ContainsFold(secretKeyWrapAlgorithms, alg)
}

func validateAuthMethods(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	methods := []struct {
		name  string
		value string
	}{
		{consts.ClientMetadataTokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod},
		{consts.ClientMetadataIntrospectionEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod},
		{consts.ClientMetadataRevocationEndpointAuthMethod, metadata.RevocationEndpointAuthMethod},
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-4.1
	for _, method := range methods {
		// ASVS v5.0.0-10.4.16: Client authentication must be based on public key cryptography, so a method which uses a
		// shared secret is refused.
		if slicesx.ContainsFold(secretAuthMethods, method.value) {
			return errDocument("The Client ID Metadata Document member %q has the value %q which requires a client secret.", method.name, method.value)
		}
	}

	return nil
}

// validateAuthKeys requires the 'jwks' or 'jwks_uri' member when the token endpoint authentication method is
// 'private_key_jwt'.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-5
func validateAuthKeys(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	// ASVS v5.0.0-10.4.10: A confidential client must be able to authenticate, so 'private_key_jwt' without a key to
	// verify it with is refused.
	if metadata.TokenEndpointAuthMethod == consts.ClientAuthMethodPrivateKeyJWT && metadata.JSONWebKeys == nil && metadata.JSONWebKeysURI == "" {
		return errDocument("The Client ID Metadata Document %q member has the value %q which requires the %q or %q member.", consts.ClientMetadataTokenEndpointAuthMethod, consts.ClientAuthMethodPrivateKeyJWT, memberJSONWebKeys, consts.ClientMetadataJSONWebKeysURI)
	}

	return nil
}

func validateURIs(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	uris := []struct {
		name   string
		values []string
	}{
		{"client_uri", []string{metadata.ClientURI}},
		{"logo_uri", []string{metadata.LogoURI}},
		{"tos_uri", []string{metadata.TOSURI}},
		{"policy_uri", []string{metadata.PolicyURI}},
		{"jwks_uri", []string{metadata.JSONWebKeysURI}},
		{"sector_identifier_uri", []string{metadata.SectorIdentifierURI}},
		{"initiate_login_uri", []string{metadata.InitiateLoginURI}},
		{"backchannel_logout_uri", []string{metadata.BackChannelLogoutURI}},
		{"backchannel_client_notification_endpoint", []string{metadata.BackChannelClientNotificationEndpoint}},
		{"request_uris", metadata.RequestURIs},
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
	for _, uri := range uris {
		for _, value := range uri.values {
			if value == "" {
				continue
			}

			parsed, perr := url.Parse(value)

			// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7, v5.0.0-12.2.1: The registered URIs of an unauthenticated client are
			// validated and only a safe protocol is permitted. Each of these must be an 'https' URL.
			if perr != nil || parsed.Scheme != consts.SchemeHTTPS || parsed.Hostname() == "" {
				return errDocument("The Client ID Metadata Document member %q has the value %q which is not an 'https' URL.", uri.name, value)
			}
		}
	}

	return nil
}

// validatePostLogoutRedirectURIs requires each 'post_logout_redirect_uris' value to be an absolute URI without a
// fragment that uses the 'https' scheme with a host, the 'http' scheme with a loopback IP literal, or a private-use URI
// scheme in reverse domain name form.
//
// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata
// See: https://datatracker.ietf.org/doc/html/rfc8252#section-7
func validatePostLogoutRedirectURIs(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, value := range metadata.PostLogoutRedirectURIs {
		parsed, perr := url.Parse(value)

		// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7: The registered URIs of an unauthenticated client are validated and only
		// safe protocols are permitted, so 'javascript:' and 'data:' are refused.
		if perr != nil || !parsed.IsAbs() || parsed.Fragment != "" || !isPermittedPostLogoutRedirectURI(parsed) {
			return errDocument("The Client ID Metadata Document member %q has the value %q which is not a permitted redirect URI.", consts.ClientMetadataPostLogoutRedirectURIs, value)
		}
	}

	return nil
}

// validateFrontChannelLogoutURI requires the 'frontchannel_logout_uri' value to be an 'https' URL without a fragment
// or an 'iss' or 'sid' query parameter, whose scheme, host, and port match one of the 'redirect_uris' values.
//
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout
func validateFrontChannelLogoutURI(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.FrontChannelLogoutURI == "" {
		return nil
	}

	uri, perr := url.Parse(metadata.FrontChannelLogoutURI)

	// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7: The registered URIs of an unauthenticated client are validated. The URI, which
	// is loaded in an iframe, must be an 'https' URL.
	if perr != nil || uri.Scheme != consts.SchemeHTTPS || uri.Hostname() == "" || strings.Contains(metadata.FrontChannelLogoutURI, "#") {
		return errDocument("The Client ID Metadata Document member %q has the value %q which is not an 'https' URL without a fragment.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI)
	}

	query, qerr := url.ParseQuery(uri.RawQuery)
	if qerr != nil {
		return errDocument("The Client ID Metadata Document member %q has the value %q which has a query component that is not application/x-www-form-urlencoded.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI)
	}

	// ASVS v5.0.0-10.4.7, v5.0.0-15.3.7: Parameter pollution is prevented. The URI may not already have the 'iss' or
	// 'sid' parameter the server adds to it.
	if query.Has(consts.FormParameterIssuer) || query.Has(consts.ClaimSessionID) {
		return errDocument("The Client ID Metadata Document member %q has the value %q which includes the %q or %q query parameter.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI, consts.FormParameterIssuer, consts.ClaimSessionID)
	}

	for _, raw := range metadata.RedirectURIs {
		// ASVS v5.0.0-10.4.7: The registered URIs of an unauthenticated client are validated. The URI must have the
		// same origin as a redirect URI.
		if redirect, rerr := url.Parse(raw); rerr == nil && isSameOrigin(uri, redirect) {
			return nil
		}
	}

	return errDocument("The Client ID Metadata Document member %q has the value %q which does not have the same scheme, host, and port as one of the %q values.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI, consts.ClientMetadataRedirectURIs)
}

func isSameOrigin(a, b *url.URL) bool {
	origin, ok := urls.Origin(a)
	if !ok {
		return false
	}

	other, ok := urls.Origin(b)

	return ok && other == origin
}

func isPermittedPostLogoutRedirectURI(uri *url.URL) bool {
	switch uri.Scheme {
	case consts.SchemeHTTPS:
		return uri.Hostname() != ""
	case consts.SchemeHTTP:
		ip := net.ParseIP(uri.Hostname())

		return ip != nil && ip.IsLoopback()
	default:
		return isPrivateUseURIScheme(uri.Scheme)
	}
}

func isPrivateUseURIScheme(scheme string) bool {
	if !strings.Contains(scheme, ".") {
		return false
	}

	for label := range strings.SplitSeq(scheme, ".") {
		if len(label) == 0 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}

	return true
}

func applyDefaults(metadata *oauth2.ClientRegistrationMetadata) {
	if metadata.TokenEndpointAuthMethod == "" {
		metadata.TokenEndpointAuthMethod = consts.ClientAuthMethodNone
	}

	// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
	if len(metadata.GrantTypes) == 0 {
		metadata.GrantTypes = []string{consts.GrantTypeAuthorizationCode}
	}

	if len(metadata.ResponseTypes) == 0 && slices.Contains(metadata.GrantTypes, consts.GrantTypeAuthorizationCode) {
		metadata.ResponseTypes = []string{consts.ResponseTypeAuthorizationCodeFlow}
	}
}

func hasIDJAGGrantTypes(grantTypes []string) (has bool) {
	return slices.Contains(grantTypes, consts.GrantTypeOAuthTokenExchange) && slices.Contains(grantTypes, consts.GrantTypeOAuthJWTBearer)
}

func errDocument(debug string, args ...any) (err error) {
	return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint("The Client ID Metadata Document could not be used.").WithDebugf(debug, args...))
}
