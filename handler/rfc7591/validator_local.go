// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"net"
	"net/url"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/urls"
	"authelia.com/provider/oauth2/token/jarm"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// LocalValidatorConfig is the configuration oauth2.ClientRegistrationValidator LocalValidator depends on. It is the full
// oauth2.Configurator so the client metadata is checked against the same derived capabilities the discovery metadata
// advertises.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
type LocalValidatorConfig interface {
	oauth2.Configurator
}

// LocalValidator is an oauth2.ClientRegistrationValidator that performs purely local checks against submitted
// client registration metadata: no network access is performed, so checks that require dereferencing a client
// supplied URI (such as the OpenID Connect 'sector_identifier_uri') are out of scope here.
type LocalValidator struct {
	config       LocalValidatorConfig
	unregistered bool
}

// NewLocalValidator returns a new *LocalValidator.
func NewLocalValidator(config LocalValidatorConfig) (validator *LocalValidator) {
	return &LocalValidator{config: config}
}

// NewLocalMetadataDocumentValidator returns a new *LocalValidator for the metadata of a client which is not
// registered, such as the client a Client ID Metadata Document describes. It performs every check of NewLocalValidator
// except the grant types permitted for registration, which only decide what a client may register for.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-6
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.7
func NewLocalMetadataDocumentValidator(config LocalValidatorConfig) (validator *LocalValidator) {
	return &LocalValidator{config: config, unregistered: true}
}

// validators returns the configured oauth2.ClientRegistrationValidator values, falling back to LocalValidator when
// none are configured. An empty but non-nil slice is honored and disables local validation.
//
// Network-dereferencing validators such as SectorIdentifierValidator are not included by default, as they perform
// egress on a client supplied URI. OpenID Connect Dynamic Client Registration 1.0 Section 5 requires registration to
// fail unless the 'sector_identifier_uri' is validated, so the default rejects that value outright.
func validators(ctx context.Context, config Configurator) (validators []oauth2.ClientRegistrationValidator) {
	if validators = config.GetRFC7591ClientRegistrationValidators(ctx); validators != nil {
		return validators
	}

	return []oauth2.ClientRegistrationValidator{NewLocalValidator(config), unsupportedSectorIdentifierValidator{}}
}

type unsupportedSectorIdentifierValidator struct{}

func (unsupportedSectorIdentifierValidator) ValidateClientRegistrationMetadata(ctx context.Context, client oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.SectorIdentifierURI == "" {
		return nil
	}

	// ASVS v5.0.0-10.4.7: Registered URIs are validated. A 'sector_identifier_uri' is refused when no validator can
	// check it.
	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not supported as it cannot be validated by this authorization server.", consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI))
}

// ValidateClientRegistrationMetadata validates the given metadata using purely local, network-free checks. client
// is nil on a client registration request, and the existing client on a client configuration request; neither is
// consulted by these checks, which validate the incoming metadata in isolation.
func (v *LocalValidator) ValidateClientRegistrationMetadata(ctx context.Context, client oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if err = validateRedirectURIs(metadata); err != nil {
		return err
	}

	if err = validateURIs(metadata); err != nil {
		return err
	}

	if err = validateApplicationType(metadata); err != nil {
		return err
	}

	if err = validateSubjectType(metadata); err != nil {
		return err
	}

	if err = validateDefaultMaxAge(metadata); err != nil {
		return err
	}

	if err = validateJSONWebKeys(metadata); err != nil {
		return err
	}

	if err = validateGrantResponseTypeCoherence(metadata); err != nil {
		return err
	}

	if err = validateNativeImplicitGrant(ctx, v.config, metadata); err != nil {
		return err
	}

	if err = validateAuthorizationGrantProfiles(metadata); err != nil {
		return err
	}

	if err = validateAlgorithms(metadata); err != nil {
		return err
	}

	if err = validateScopes(metadata); err != nil {
		return err
	}

	if err = validateClientAuth(metadata); err != nil {
		return err
	}

	if err = validateCIBA(ctx, v.config, metadata, !v.unregistered); err != nil {
		return err
	}

	if err = validateGrantTypesSupported(ctx, v.config, metadata, !v.unregistered); err != nil {
		return err
	}

	return validateCapabilities(ctx, v.config, metadata)
}

func validateCapabilities(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, validate := range []func(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) error{
		validateResponseTypesSupported,
		validateResponseModesSupported,
		validateAuthMethodsSupported,
		validateSubjectTypeSupported,
		validateAlgorithmsSupported,
		validateSigningKeyIDsSupported,
	} {
		if err = validate(ctx, config, metadata); err != nil {
			return err
		}
	}

	return nil
}

func validateClientAuth(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if err = validateTLSClientAuth(metadata); err != nil {
		return err
	}

	return validateAuthMethodCredentials(metadata)
}

type metadataValue struct {
	name  string
	value string
}

// validateTLSClientAuth implements RFC 8705 Section 2.1.2: a client registering the 'tls_client_auth' method for any
// endpoint MUST register exactly one of the five certificate subject values, and Section 2.2.2: a client registering
// the 'self_signed_tls_client_auth' method MUST register its certificates through a 'jwks' of at least one key or a
// 'jwks_uri'. Rejecting this at registration is what stops a client being created that can never authenticate; the same "exactly one"
// requirement is enforced again when the certificate is matched at the endpoint.
//
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.1.2
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.2.2
func validateTLSClientAuth(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	methods := []metadataValue{
		{consts.ClientMetadataTokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod},
		{consts.ClientMetadataIntrospectionEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod},
		{consts.ClientMetadataRevocationEndpointAuthMethod, metadata.RevocationEndpointAuthMethod},
	}

	subjects := []metadataValue{
		{consts.ClientMetadataTLSClientAuthSubjectDN, metadata.TLSClientAuthSubjectDN},
		{consts.ClientMetadataTLSClientAuthSANDNS, metadata.TLSClientAuthSANDNS},
		{consts.ClientMetadataTLSClientAuthSANURI, metadata.TLSClientAuthSANURI},
		{consts.ClientMetadataTLSClientAuthSANIP, metadata.TLSClientAuthSANIP},
		{consts.ClientMetadataTLSClientAuthSANEmail, metadata.TLSClientAuthSANEmail},
	}

	var registered []string

	for _, subject := range subjects {
		if subject.value != "" {
			registered = append(registered, subject.name)
		}
	}

	var pki, selfSigned bool

	for _, method := range methods {
		switch method.value {
		case consts.ClientAuthMethodTLSClientAuth:
			pki = true
		case consts.ClientAuthMethodSelfSignedTLSClientAuth:
			selfSigned = true
		}
	}

	if pki && len(registered) != 1 {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' authentication method requires exactly one of the '%s', '%s', '%s', '%s', or '%s' values but %d were registered.", consts.ClientAuthMethodTLSClientAuth, consts.ClientMetadataTLSClientAuthSubjectDN, consts.ClientMetadataTLSClientAuthSANDNS, consts.ClientMetadataTLSClientAuthSANURI, consts.ClientMetadataTLSClientAuthSANIP, consts.ClientMetadataTLSClientAuthSANEmail, len(registered)))
	}

	// A subject value is only ever consulted for the 'tls_client_auth' method. Registering one without that method
	// is metadata that can have no effect, which is exactly what 'invalid_client_metadata' exists to report.
	if !pki && len(registered) != 0 {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value is only permitted when an endpoint authentication method is '%s'.", registered[0], consts.ClientAuthMethodTLSClientAuth))
	}

	if metadata.TLSClientAuthSANIP != "" && net.ParseIP(metadata.TLSClientAuthSANIP) == nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must be a valid IP address.", consts.ClientMetadataTLSClientAuthSANIP, metadata.TLSClientAuthSANIP))
	}

	// ASVS v5.0.0-10.4.10: Confidential clients are authenticated. A self-signed certificate must be verifiable using
	// registered keys.
	if selfSigned && !hasJSONWebKeys(metadata) {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' authentication method requires either the '%s' or '%s' value to be registered.", consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientMetadataJSONWebKeys, consts.ClientMetadataJSONWebKeysURI))
	}

	return nil
}

type endpointAuthMethod struct {
	methodName string
	method     string
	algName    string
	alg        string
}

// validateAuthMethodCredentials implements RFC 7591 Section 2.1, which has the authorization server ensure a client
// cannot register itself into an inconsistent state, for the JWT client authentication methods of OpenID Connect Core
// 1.0 Section 9. A client registering 'private_key_jwt' for any endpoint must register its public keys through a 'jwks'
// of at least one key or a 'jwks_uri' and must not register an HMAC algorithm to sign the assertion with, and a client
// registering 'client_secret_jwt' must not register an algorithm which is not an HMAC algorithm. The method and
// algorithm of each endpoint are resolved as the endpoint resolves them: the revocation and introspection endpoints use
// the token endpoint method when they have none of their own, and the token endpoint algorithm when they have neither a
// method nor an algorithm of their own.
//
// A 'jwks' registered for 'private_key_jwt' must have a key which can verify the assertion: one of a key type the
// algorithm of the endpoint signs with, or of any asymmetric signature algorithm when the endpoint has none, whose
// 'use' is absent or 'sig', whose 'alg' is absent or that algorithm, and whose 'key_ops' is absent or has 'verify',
// per RFC 7517 Sections 4.2 to 4.4. The keys of a 'jwks_uri' are not fetched.
//
// A client whose 'token_endpoint_auth_method' is 'none' is issued no client secret, so it must not register
// 'client_secret_basic', 'client_secret_post' or 'client_secret_jwt' for another endpoint.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2.1
// See: https://www.rfc-editor.org/rfc/rfc7517#section-4.2
// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateAuthMethodCredentials(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	token := endpointAuthMethod{consts.ClientMetadataTokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod, consts.ClientMetadataTokenEndpointAuthAlg, metadata.TokenEndpointAuthSigningAlg}

	endpoints := []endpointAuthMethod{token}

	for _, endpoint := range []endpointAuthMethod{
		{consts.ClientMetadataIntrospectionEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod, consts.ClientMetadataIntrospectionEndpointAuthAlg, metadata.IntrospectionEndpointAuthSigningAlg},
		{consts.ClientMetadataRevocationEndpointAuthMethod, metadata.RevocationEndpointAuthMethod, consts.ClientMetadataRevocationEndpointAuthAlg, metadata.RevocationEndpointAuthSigningAlg},
	} {
		if endpoint.method == "" {
			if endpoint.alg == "" {
				continue
			}

			endpoint.methodName, endpoint.method = token.methodName, token.method
		}

		endpoints = append(endpoints, endpoint)
	}

	for _, endpoint := range endpoints {
		if err = validateEndpointAuthMethodCredentials(metadata, token, endpoint); err != nil {
			return err
		}
	}

	return nil
}

func validateEndpointAuthMethodCredentials(metadata *oauth2.ClientRegistrationMetadata, token, endpoint endpointAuthMethod) (err error) {
	switch endpoint.method {
	case consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretPost, consts.ClientAuthMethodClientSecretJWT:
		if token.method == consts.ClientAuthMethodNone {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires a client secret which is not issued when the '%s' value is '%s'.", endpoint.methodName, endpoint.method, token.methodName, token.method))
		}
	}

	switch endpoint.method {
	case consts.ClientAuthMethodPrivateKeyJWT:
		// ASVS v5.0.0-10.4.10: Confidential clients are authenticated. A client which uses 'private_key_jwt' must
		// register the keys which verify it.
		if !hasJSONWebKeys(metadata) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires either the '%s' or '%s' value to be registered.", endpoint.methodName, endpoint.method, consts.ClientMetadataJSONWebKeys, consts.ClientMetadataJSONWebKeysURI))
		}

		// ASVS v5.0.0-9.1.2: Key confusion is prevented. A client which uses 'private_key_jwt' can not register a
		// symmetric algorithm.
		if jwt.IsSignedJWTClientSecretAlgStr(endpoint.alg) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is a symmetric algorithm which the '%s' value '%s' can not use.", endpoint.algName, endpoint.alg, endpoint.methodName, endpoint.method))
		}

		if metadata.JSONWebKeys == nil || slices.ContainsFunc(metadata.JSONWebKeys.Keys, func(key jose.JSONWebKey) bool {
			return isSignatureVerificationKey(key, endpoint.alg)
		}) {
			return nil
		}

		if endpoint.alg == "" {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires the '%s' value to have a key which can verify a signature.", endpoint.methodName, endpoint.method, consts.ClientMetadataJSONWebKeys))
		}

		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires the '%s' value to have a key which can verify a signature of the '%s' value '%s'.", endpoint.methodName, endpoint.method, consts.ClientMetadataJSONWebKeys, endpoint.algName, endpoint.alg))
	case consts.ClientAuthMethodClientSecretJWT:
		if endpoint.alg != "" && !jwt.IsSignedJWTClientSecretAlgStr(endpoint.alg) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not a symmetric algorithm which the '%s' value '%s' requires.", endpoint.algName, endpoint.alg, endpoint.methodName, endpoint.method))
		}
	}

	return nil
}

func hasJSONWebKeys(metadata *oauth2.ClientRegistrationMetadata) (has bool) {
	return (metadata.JSONWebKeys != nil && len(metadata.JSONWebKeys.Keys) != 0) || metadata.JSONWebKeysURI != ""
}

func isSignatureVerificationKey(key jose.JSONWebKey, alg string) (usable bool) {
	if key.Use != "" && key.Use != consts.JSONWebTokenUseSignature {
		return false
	}

	if key.KeyOps != nil && !slices.Contains(key.KeyOps, "verify") {
		return false
	}

	switch {
	case alg == "":
		alg = key.Algorithm
	case key.Algorithm != "" && key.Algorithm != alg:
		return false
	}

	return isSignatureAlgorithmKey(key, jose.SignatureAlgorithm(alg))
}

func isSignatureAlgorithmKey(key jose.JSONWebKey, alg jose.SignatureAlgorithm) (usable bool) {
	switch public := key.Public().Key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "", jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
			return true
		}
	case *ecdsa.PublicKey:
		switch alg {
		case "":
			return public.Curve == elliptic.P256() || public.Curve == elliptic.P384() || public.Curve == elliptic.P521()
		case jose.ES256:
			return public.Curve == elliptic.P256()
		case jose.ES384:
			return public.Curve == elliptic.P384()
		case jose.ES512:
			return public.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		switch alg {
		case "", jose.EdDSA, jose.Ed25519:
			return true
		}
	case *mldsa.PublicKey:
		return public.Parameters().String() == string(alg)
	}

	return false
}

// validateRedirectURIs implements RFC 6749 Section 3.1.2: every redirect URI must parse, be absolute, and carry no
// fragment. It additionally enforces the OAuth 2.0 Security Best Current Practice scheme rules for the declared
// 'application_type': a 'web' client (the default when 'application_type' is absent) must use 'https' and must not
// target the loopback interface, while a 'native' client may use a non-'https' scheme only for a loopback redirect
// (127.0.0.1 or [::1]) or a private-use URI scheme of the reverse-DNS shape RFC 8252 Section 7.1 requires. For a
// 'web' client the loopback interface covers 'localhost' and the IP loopback literals alike.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2
// See: https://datatracker.ietf.org/doc/html/rfc8252#section-7.3
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateRedirectURIs(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, raw := range metadata.RedirectURIs {
		if err = validateRedirectURI(oauth2.ErrInvalidRedirectURI, consts.ClientMetadataRedirectURIs, raw, metadata.ApplicationType); err != nil {
			return err
		}

		parsed, _ := url.Parse(raw)

		// ASVS v5.0.0-10.4.7, v5.0.0-15.3.7: Registered URIs are validated. A redirect URI can not have a parameter
		// which the authorization response adds.
		if name, found := oauth2.GetRedirectURIAuthorizationResponseParameter(parsed); found {
			return errorsx.WithStack(oauth2.ErrInvalidRedirectURI.WithHintf("The '%s' value '%s' must not include the '%s' query parameter as it is defined for use in the authorization response.", consts.ClientMetadataRedirectURIs, raw, name))
		}
	}

	return nil
}

func validateRedirectURI(rfc *oauth2.RFC6749Error, name, raw, applicationType string) (err error) {
	var parsed *url.URL

	if parsed, err = url.Parse(raw); err != nil || !parsed.IsAbs() {
		return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must be an absolute URI.", name, raw))
	}

	if parsed.Fragment != "" {
		return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must not contain a fragment component.", name, raw))
	}

	if applicationType == consts.ApplicationTypeNative {
		switch {
		case parsed.Scheme == consts.SchemeHTTPS:
			return nil
		case parsed.Scheme != consts.SchemeHTTP:
			// A private-use URI scheme is permitted for native clients, but only in the reverse-DNS form RFC 8252
			// Section 7.1 requires.
			// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7: Registered URIs are validated. A private-use scheme must be a reversed
			// domain name, which excludes 'javascript' and 'data'.
			if !isPrivateUseURIScheme(parsed.Scheme) {
				return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must use a private-use URI scheme based on a domain name under the client's control, expressed in reverse order.", name, raw))
			}

			return nil
		case !isLoopbackHost(parsed.Hostname()):
			// ASVS v5.0.0-10.4.7: Registered URIs are validated. A native client may only use 'http' for a loopback
			// address.
			return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must use the 'https' scheme, a loopback address (127.0.0.1 or [::1]), or a non-HTTP custom scheme for the 'native' '%s'.", name, raw, consts.ClientMetadataApplicationType))
		default:
			return nil
		}
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7: Registered URIs are validated. A web client may only use 'https'.
	if parsed.Scheme != consts.SchemeHTTPS {
		return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must use the 'https' scheme.", name, raw))
	}

	// ASVS v5.0.0-10.4.7: Registered URIs are validated. A web client can not use a loopback address.
	if oauth2.IsLocalhost(parsed) {
		return errorsx.WithStack(rfc.WithHintf("The '%s' value '%s' must not target the loopback interface for the 'web' '%s'.", name, raw, consts.ClientMetadataApplicationType))
	}

	return nil
}

// validateURIs checks the client metadata URIs naming a location this authorization server requests itself:
// 'jwks_uri' and 'request_uris' are fetched, and 'backchannel_logout_uri' is issued a POST whose result reaches the
// caller. OpenID Connect Dynamic Client Registration 1.0 Section 2 and OpenID Connect Back-Channel Logout Section 2.2
// define each as an https URL. The scheme is what keeps a registrant from naming an internal service and reading the
// outcome through an error message or a delivery status.
//
// 'sector_identifier_uri' and 'initiate_login_uri' are defined as https URLs by OpenID Connect Dynamic Client
// Registration 1.0 Section 2. The former is fetched when SectorIdentifierValidator is configured, and OpenID Connect
// Core 1.0 Section 8.1 takes its host as the Sector Identifier for pairwise subject identifiers.
//
// 'post_logout_redirect_uris' is a browser redirect target rather than something this server fetches, so it takes the
// 'redirect_uris' scheme rules for the declared 'application_type' instead. OpenID Connect RP-Initiated Logout 1.0
// Sections 3 and 3.1 state these URLs SHOULD use the https scheme, permit http only for a confidential client where
// the OP allows it, and permit an alternate scheme to call back into a native application, so a native client's
// private-use scheme stays registrable and a scheme a user agent would execute, such as 'javascript', never is.
//
// 'frontchannel_logout_uri' is rendered in an iframe by the user agent on a page of this authorization server. OpenID
// Connect Front-Channel Logout 1.0 Section 2 requires an absolute URI without a fragment whose scheme, host, and port
// match a registered redirect URI. Only the https scheme is accepted, which also keeps a scheme a user agent would
// execute from being registered. The 'iss' and 'sid' query parameters are added by this authorization server, so a
// value which already carries either is rejected.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata
// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRegistration
// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout
func validateURIs(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if err = validateURI(consts.ClientMetadataJSONWebKeysURI, metadata.JSONWebKeysURI); err != nil {
		return err
	}

	if err = validateURI(consts.ClientMetadataBackChannelLogoutURI, metadata.BackChannelLogoutURI); err != nil {
		return err
	}

	if err = validateFrontChannelLogoutURI(metadata); err != nil {
		return err
	}

	if err = validateURI(consts.ClientMetadataSectorIdentifierURI, metadata.SectorIdentifierURI); err != nil {
		return err
	}

	if err = validateURI(consts.ClientMetadataInitiateLoginURI, metadata.InitiateLoginURI); err != nil {
		return err
	}

	if err = validateURIList(consts.ClientMetadataRequestURIs, metadata.RequestURIs, func(value string) error {
		return validateURI(consts.ClientMetadataRequestURIs, value)
	}); err != nil {
		return err
	}

	return validateURIList(consts.ClientMetadataPostLogoutRedirectURIs, metadata.PostLogoutRedirectURIs, func(value string) error {
		return validateRedirectURI(oauth2.ErrInvalidClientMetadata, consts.ClientMetadataPostLogoutRedirectURIs, value, metadata.ApplicationType)
	})
}

func validateFrontChannelLogoutURI(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.FrontChannelLogoutURI == "" {
		return nil
	}

	if err = validateURI(consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI); err != nil {
		return err
	}

	// url.Parse discards an empty fragment, which is still a fragment component.
	if strings.Contains(metadata.FrontChannelLogoutURI, "#") {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must not contain a fragment component.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI))
	}

	uri, _ := url.Parse(metadata.FrontChannelLogoutURI)

	query, qerr := url.ParseQuery(uri.RawQuery)
	if qerr != nil {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must have an application/x-www-form-urlencoded query component.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI))
	}

	// ASVS v5.0.0-10.4.7, v5.0.0-15.3.7: Registered URIs are validated. A logout URI can not have a parameter which
	// this server adds.
	if query.Has(consts.FormParameterIssuer) || query.Has(consts.ClaimSessionID) {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must not include the '%s' or '%s' query parameter as they are added by the authorization server.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI, consts.FormParameterIssuer, consts.ClaimSessionID))
	}

	for _, raw := range metadata.RedirectURIs {
		// ASVS v5.0.0-10.4.7: Registered URIs are validated. A front-channel logout URI must have the origin of a
		// redirect URI.
		if redirect, perr := url.Parse(raw); perr == nil && isSameOrigin(uri, redirect) {
			return nil
		}
	}

	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must have the same scheme, host, and port as one of the '%s' values.", consts.ClientMetadataFrontChannelLogoutURI, metadata.FrontChannelLogoutURI, consts.ClientMetadataRedirectURIs))
}

func isSameOrigin(a, b *url.URL) bool {
	origin, ok := urls.Origin(a)
	if !ok {
		return false
	}

	other, ok := urls.Origin(b)

	return ok && other == origin
}

// validateURIList applies validate to each member of a client metadata URI array. An empty member is rejected
// rather than skipped: omitting the parameter is how a client registers no value, so an empty string among the
// members is a malformed entry rather than an absent one.
func validateURIList(name string, values []string, validate func(value string) error) (err error) {
	for _, value := range values {
		if value == "" {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' values must not contain an empty value.", name))
		}

		if err = validate(value); err != nil {
			return err
		}
	}

	return nil
}

func validateURI(name, value string) (err error) {
	if value == "" {
		return nil
	}

	var parsed *url.URL

	if parsed, err = url.Parse(value); err != nil || !parsed.IsAbs() {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must be an absolute URI.", name, value))
	}

	// A 'request_uris' value may carry the base64url-encoded SHA-256 hash of the Request Object as its fragment.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	if parsed.Fragment != "" && name != consts.ClientMetadataRequestURIs {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must not contain a fragment component.", name, value))
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7, v5.0.0-12.2.1: Registered URIs are validated. Only 'https' is permitted, so the
	// connection uses TLS.
	if parsed.Scheme != consts.SchemeHTTPS {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must use the 'https' scheme.", name, value))
	}

	// url.Parse reports 'https:', 'https:foo' and 'https:/path' as absolute, since a scheme alone satisfies that.
	// None names a host, so none is fetchable, and the scheme check above passes them.
	if parsed.Hostname() == "" {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must include a host component.", name, value))
	}

	return nil
}

// isPrivateUseURIScheme reports whether scheme is a private-use URI scheme of the reverse-DNS form RFC 8252 Section
// 7.1 requires of a native application, such as 'com.example.app'. The scheme must already be parsed by [url.Parse];
// only the domain shape is checked: at least one dot, and every label non-empty, composed of unreserved DNS
// characters, and neither starting nor ending with a hyphen.
//
// See: https://datatracker.ietf.org/doc/html/rfc8252#section-7.1
// See: https://datatracker.ietf.org/doc/html/rfc7595#section-3.8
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

// isLoopbackHost reports whether host is the literal loopback address 127.0.0.1 or ::1, as used by native
// application loopback redirect URIs.
//
// See: https://datatracker.ietf.org/doc/html/rfc8252#section-7.3
func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	return ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback)
}

// validateApplicationType implements the OpenID Connect Dynamic Client Registration 1.0 'application_type'
// metadata: the value must be absent, 'web', or 'native'.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateApplicationType(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	switch metadata.ApplicationType {
	case "", consts.ApplicationTypeWeb, consts.ApplicationTypeNative:
		return nil
	default:
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not a recognized application type.", consts.ClientMetadataApplicationType, metadata.ApplicationType))
	}
}

// validateDefaultMaxAge implements the OpenID Connect Dynamic Client Registration 1.0 'default_max_age' metadata: the
// value must be absent or a non-negative number of seconds.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateDefaultMaxAge(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.DefaultMaxAge != nil && *metadata.DefaultMaxAge < 0 {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The 'default_max_age' value '%d' must be a non-negative integer.", *metadata.DefaultMaxAge))
	}

	return nil
}

// validateSubjectType implements the OpenID Connect Dynamic Client Registration 1.0 'subject_type' metadata: the
// value must be absent, 'public', or 'pairwise'. A 'pairwise' client whose 'redirect_uris' name more than one host
// must register a 'sector_identifier_uri', per OpenID Connect Core 1.0 Section 8.1.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
// See: https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg
func validateSubjectType(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	switch metadata.SubjectType {
	case "", consts.SubjectTypePublic:
		return nil
	case consts.SubjectTypePairwise:
		if metadata.SectorIdentifierURI != "" {
			return nil
		}

		hosts, hostless := redirectURIHosts(metadata.RedirectURIs)

		if hostless {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires a '%s' when a '%s' value has no host.", consts.ClientMetadataSubjectType, metadata.SubjectType, consts.ClientMetadataSectorIdentifierURI, consts.ClientMetadataRedirectURIs))
		}

		if len(hosts) > 1 {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires a '%s' when the '%s' values name more than one host.", consts.ClientMetadataSubjectType, metadata.SubjectType, consts.ClientMetadataSectorIdentifierURI, consts.ClientMetadataRedirectURIs))
		}

		return nil
	default:
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not a recognized subject type.", consts.ClientMetadataSubjectType, metadata.SubjectType))
	}
}

func redirectURIHosts(redirectURIs []string) (hosts map[string]struct{}, hostless bool) {
	hosts = map[string]struct{}{}

	for _, raw := range redirectURIs {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}

		if host := strings.ToLower(parsed.Hostname()); host != "" {
			hosts[host] = struct{}{}
		} else {
			hostless = true
		}
	}

	return hosts, hostless
}

// validateJSONWebKeys implements OpenID Connect Dynamic Client Registration 1.0 Section 2: 'jwks' and 'jwks_uri'
// are mutually exclusive and the JWK Set MUST NOT contain private or symmetric key values. An RSA key in 'jwks' larger
// than jwt.RSAMaximumKeySize is rejected.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateJSONWebKeys(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.JSONWebKeys != nil && metadata.JSONWebKeysURI != "" {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' and '%s' parameters are mutually exclusive.", consts.ClientMetadataJSONWebKeys, consts.ClientMetadataJSONWebKeysURI))
	}

	if metadata.JSONWebKeys == nil {
		return nil
	}

	for i := range metadata.JSONWebKeys.Keys {
		// ASVS v5.0.0-10.4.7: Client metadata is validated. A private or symmetric key is refused, so it is never
		// stored or published.
		if !metadata.JSONWebKeys.Keys[i].IsPublic() {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' parameter must not contain private or symmetric key values.", consts.ClientMetadataJSONWebKeys))
		}

		if err = jwt.ValidateRSAKeyMaximumSize(&metadata.JSONWebKeys.Keys[i]); err != nil {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' parameter is invalid: %s.", consts.ClientMetadataJSONWebKeys, err.Error()))
		}
	}

	return nil
}

// validateNativeImplicitGrant rejects the 'implicit' grant type for a client with the 'native' 'application_type'
// unless oauth2.RFC7591AllowNativeImplicitGrantProvider permits it. The implicit flow cannot be protected by PKCE, so
// RFC 8252 Section 8.2 does not recommend it for native applications. Every response type other than 'code' and
// 'none' requires the 'implicit' grant, so the hybrid flows are rejected with it.
//
// See: https://www.rfc-editor.org/rfc/rfc8252#section-8.2
func validateNativeImplicitGrant(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.ApplicationType != consts.ApplicationTypeNative || !slices.Contains(metadata.GrantTypes, consts.GrantTypeImplicit) {
		return nil
	}

	// ASVS v5.0.0-10.4.4: The implicit grant must no longer be used. It is refused for a native client unless
	// RFC7591AllowNativeImplicitGrant is set, which is not the default.
	if config.GetRFC7591AllowNativeImplicitGrant(ctx) {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' grant type is not permitted for a client with the '%s' '%s'.", consts.GrantTypeImplicit, consts.ApplicationTypeNative, consts.ClientMetadataApplicationType))
}

// validateGrantResponseTypeCoherence checks that the declared 'grant_types' and 'response_types' are mutually
// coherent: a 'code' response type requires the 'authorization_code' grant, a 'token' or 'id_token' response type
// requires the 'implicit' grant, and the 'authorization_code' and 'implicit' grants each require at least one
// registered redirect URI.
//
// The RFC 7591 Section 2 defaults ('authorization_code' for an absent 'grant_types', 'code' for an absent
// 'response_types') are evaluated but never written back. The 'response_types' default is applied only when
// 'grant_types' is absent as well.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
func validateGrantResponseTypeCoherence(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	grantTypes, responseTypes := metadata.GrantTypes, metadata.ResponseTypes

	if len(grantTypes) == 0 {
		grantTypes = []string{consts.GrantTypeAuthorizationCode}

		if len(responseTypes) == 0 {
			responseTypes = []string{consts.ResponseTypeAuthorizationCodeFlow}
		}
	}

	responseTypeTokens := make([]string, 0, len(responseTypes))

	for _, responseType := range responseTypes {
		responseTypeTokens = append(responseTypeTokens, strings.Fields(responseType)...)
	}

	hasGrantType := func(grantType string) bool {
		return slices.Contains(grantTypes, grantType)
	}

	// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. The 'code' response type requires the grant to be
	// registered.
	if slices.Contains(responseTypeTokens, consts.ResponseTypeAuthorizationCodeFlow) && !hasGrantType(consts.GrantTypeAuthorizationCode) {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' response type requires the '%s' grant type to be present in '%s'.", consts.ResponseTypeAuthorizationCodeFlow, consts.GrantTypeAuthorizationCode, consts.ClientMetadataGrantTypes))
	}

	// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. The implicit response types require the grant to
	// be registered.
	if (slices.Contains(responseTypeTokens, consts.ResponseTypeImplicitFlowToken) || slices.Contains(responseTypeTokens, consts.ResponseTypeImplicitFlowIDToken)) && !hasGrantType(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("A '%s' or '%s' response type requires the '%s' grant type to be present in '%s'.", consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken, consts.GrantTypeImplicit, consts.ClientMetadataGrantTypes))
	}

	if hasGrantType(consts.GrantTypeAuthorizationCode) && len(metadata.RedirectURIs) == 0 {
		// Naming the default explicitly: a client that never sent 'grant_types' has no way to connect the rejection
		// to a grant type it did not ask for.
		if len(metadata.GrantTypes) == 0 {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' grant type, which applies by default when '%s' is omitted, requires at least one '%s' value.", consts.GrantTypeAuthorizationCode, consts.ClientMetadataGrantTypes, consts.ClientMetadataRedirectURIs))
		}

		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' grant type requires at least one '%s' value.", consts.GrantTypeAuthorizationCode, consts.ClientMetadataRedirectURIs))
	}

	if hasGrantType(consts.GrantTypeImplicit) && len(metadata.RedirectURIs) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' grant type requires at least one '%s' value.", consts.GrantTypeImplicit, consts.ClientMetadataRedirectURIs))
	}

	return nil
}

func validateAlgorithms(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, algorithm := range []metadataValue{
		{consts.ClientMetadataIDTokenSignedResponseAlg, metadata.IDTokenSignedResponseAlg},
		{consts.ClientMetadataTokenEndpointAuthAlg, metadata.TokenEndpointAuthSigningAlg},
		{consts.ClientMetadataIntrospectionEndpointAuthAlg, metadata.IntrospectionEndpointAuthSigningAlg},
		{consts.ClientMetadataRevocationEndpointAuthAlg, metadata.RevocationEndpointAuthSigningAlg},
		{consts.ClientMetadataAuthorizationSignedResponseAlg, metadata.AuthorizationSignedResponseAlg},
		{consts.ClientMetadataAccessTokenSignedResponseAlg, metadata.AccessTokenSignedResponseAlg},
		{consts.ClientMetadataIntrospectionSignedResponseAlg, metadata.IntrospectionSignedResponseAlg},
	} {
		// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify a JWT. The algorithm 'none' is refused.
		if algorithm.value == consts.JSONWebTokenAlgNone {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value must not be '%s'.", algorithm.name, consts.JSONWebTokenAlgNone))
		}
	}

	if err = validatePublicClientAlgorithms(metadata); err != nil {
		return err
	}

	if err = validateIntegratedEncryptionAlgorithms(metadata); err != nil {
		return err
	}

	algorithms := []metadataValue{
		{consts.ClientMetadataIDTokenSignedResponseAlg, metadata.IDTokenSignedResponseAlg},
		{consts.ClientMetadataIDTokenEncryptedResponseAlg, metadata.IDTokenEncryptedResponseAlg},
		{consts.ClientMetadataIDTokenEncryptedResponseEnc, metadata.IDTokenEncryptedResponseEnc},
		{consts.ClientMetadataUserinfoSignedResponseAlg, metadata.UserinfoSignedResponseAlg},
		{consts.ClientMetadataUserinfoEncryptedResponseAlg, metadata.UserinfoEncryptedResponseAlg},
		{consts.ClientMetadataUserinfoEncryptedResponseEnc, metadata.UserinfoEncryptedResponseEnc},
		{consts.ClientMetadataRequestObjectSigningAlg, metadata.RequestObjectSigningAlg},
		{consts.ClientMetadataRequestObjectEncryptionAlg, metadata.RequestObjectEncryptionAlg},
		{consts.ClientMetadataRequestObjectEncryptionEnc, metadata.RequestObjectEncryptionEnc},
		{consts.ClientMetadataTokenEndpointAuthAlg, metadata.TokenEndpointAuthSigningAlg},
		{consts.ClientMetadataIntrospectionEndpointAuthAlg, metadata.IntrospectionEndpointAuthSigningAlg},
		{consts.ClientMetadataRevocationEndpointAuthAlg, metadata.RevocationEndpointAuthSigningAlg},
		{consts.ClientMetadataAuthorizationSignedResponseAlg, metadata.AuthorizationSignedResponseAlg},
		{consts.ClientMetadataAuthorizationEncryptedResponseAlg, metadata.AuthorizationEncryptedResponseAlg},
		{consts.ClientMetadataAuthorizationEncryptedResponseEnc, metadata.AuthorizationEncryptedResponseEnc},
		{consts.ClientMetadataIntrospectionSignedResponseAlg, metadata.IntrospectionSignedResponseAlg},
		{consts.ClientMetadataIntrospectionEncryptedResponseAlg, metadata.IntrospectionEncryptedResponseAlg},
		{consts.ClientMetadataIntrospectionEncryptedResponseEnc, metadata.IntrospectionEncryptedResponseEnc},
		{consts.ClientMetadataAccessTokenSignedResponseAlg, metadata.AccessTokenSignedResponseAlg},
		{consts.ClientMetadataAccessTokenEncryptedResponseAlg, metadata.AccessTokenEncryptedResponseAlg},
		{consts.ClientMetadataAccessTokenEncryptedResponseEnc, metadata.AccessTokenEncryptedResponseEnc},
	}

	for _, algorithm := range algorithms {
		if algorithm.value == "" {
			continue
		}

		if !isToken(algorithm.value) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' must be a non-empty token.", algorithm.name, algorithm.value))
		}
	}

	return nil
}

// validatePublicClientAlgorithms implements OpenID Connect Core 1.0 Sections 10.1 and 10.2: symmetric signatures and
// symmetric encryption MUST NOT be used by public clients.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#Signing
// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
func validatePublicClientAlgorithms(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.TokenEndpointAuthMethod != consts.ClientAuthMethodNone {
		return nil
	}

	for _, algorithm := range []metadataValue{
		{consts.ClientMetadataIDTokenSignedResponseAlg, metadata.IDTokenSignedResponseAlg},
		{consts.ClientMetadataUserinfoSignedResponseAlg, metadata.UserinfoSignedResponseAlg},
		{consts.ClientMetadataRequestObjectSigningAlg, metadata.RequestObjectSigningAlg},
		{consts.ClientMetadataAuthorizationSignedResponseAlg, metadata.AuthorizationSignedResponseAlg},
		{consts.ClientMetadataIntrospectionSignedResponseAlg, metadata.IntrospectionSignedResponseAlg},
		{consts.ClientMetadataAccessTokenSignedResponseAlg, metadata.AccessTokenSignedResponseAlg},
	} {
		// ASVS v5.0.0-9.1.2: Key confusion is prevented. A client without a secret can not register a symmetric
		// algorithm.
		if jwt.IsSignedJWTClientSecretAlgStr(algorithm.value) {
			return errPublicClientAlgorithm(algorithm)
		}
	}

	for _, algorithm := range []metadataValue{
		{consts.ClientMetadataIDTokenEncryptedResponseAlg, metadata.IDTokenEncryptedResponseAlg},
		{consts.ClientMetadataUserinfoEncryptedResponseAlg, metadata.UserinfoEncryptedResponseAlg},
		{consts.ClientMetadataRequestObjectEncryptionAlg, metadata.RequestObjectEncryptionAlg},
		{consts.ClientMetadataAuthorizationEncryptedResponseAlg, metadata.AuthorizationEncryptedResponseAlg},
		{consts.ClientMetadataIntrospectionEncryptedResponseAlg, metadata.IntrospectionEncryptedResponseAlg},
		{consts.ClientMetadataAccessTokenEncryptedResponseAlg, metadata.AccessTokenEncryptedResponseAlg},
	} {
		// ASVS v5.0.0-9.1.2: Key confusion is prevented. A client without a secret can not register a symmetric
		// encryption algorithm.
		if jwt.IsEncryptedJWTClientSecretAlgStr(algorithm.value) {
			return errPublicClientAlgorithm(algorithm)
		}
	}

	return nil
}

// validateIntegratedEncryptionAlgorithms refuses an 'enc' value beside an integrated encryption algorithm, as a JWE which
// uses one must not have an 'enc' header.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
func validateIntegratedEncryptionAlgorithms(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, pair := range []struct{ alg, enc metadataValue }{
		{metadataValue{consts.ClientMetadataIDTokenEncryptedResponseAlg, metadata.IDTokenEncryptedResponseAlg}, metadataValue{consts.ClientMetadataIDTokenEncryptedResponseEnc, metadata.IDTokenEncryptedResponseEnc}},
		{metadataValue{consts.ClientMetadataUserinfoEncryptedResponseAlg, metadata.UserinfoEncryptedResponseAlg}, metadataValue{consts.ClientMetadataUserinfoEncryptedResponseEnc, metadata.UserinfoEncryptedResponseEnc}},
		{metadataValue{consts.ClientMetadataRequestObjectEncryptionAlg, metadata.RequestObjectEncryptionAlg}, metadataValue{consts.ClientMetadataRequestObjectEncryptionEnc, metadata.RequestObjectEncryptionEnc}},
		{metadataValue{consts.ClientMetadataAuthorizationEncryptedResponseAlg, metadata.AuthorizationEncryptedResponseAlg}, metadataValue{consts.ClientMetadataAuthorizationEncryptedResponseEnc, metadata.AuthorizationEncryptedResponseEnc}},
		{metadataValue{consts.ClientMetadataIntrospectionEncryptedResponseAlg, metadata.IntrospectionEncryptedResponseAlg}, metadataValue{consts.ClientMetadataIntrospectionEncryptedResponseEnc, metadata.IntrospectionEncryptedResponseEnc}},
		{metadataValue{consts.ClientMetadataAccessTokenEncryptedResponseAlg, metadata.AccessTokenEncryptedResponseAlg}, metadataValue{consts.ClientMetadataAccessTokenEncryptedResponseEnc, metadata.AccessTokenEncryptedResponseEnc}},
	} {
		if pair.enc.value != "" && jwt.IsIntegratedEncryptionAlgStr(pair.alg.value) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value must be omitted when the '%s' value is '%s' as the algorithm does not use content encryption.", pair.enc.name, pair.alg.name, pair.alg.value))
		}
	}

	return nil
}

func errPublicClientAlgorithm(algorithm metadataValue) (err error) {
	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is a symmetric algorithm which a client with the '%s' value '%s' must not use.", algorithm.name, algorithm.value, consts.ClientMetadataTokenEndpointAuthMethod, consts.ClientAuthMethodNone))
}

func isToken(s string) bool {
	if s == "" {
		return false
	}

	return !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r >= 0x7F
	})
}

// validateScopes implements a syntactic check of the 'scope' metadata against the RFC 6749 Section 3.3 scope token
// production. The declared scopes are not matched against config.GetScopeStrategy(ctx).
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.3
func validateScopes(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, scope := range metadata.GetScopes() {
		// ASVS v5.0.0-2.2.1: Input is validated against the characters which are permitted. A scope must be a valid RFC
		// 6749 scope token.
		if !isValidScopeToken(scope) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' contains characters that are not permitted in a scope token.", consts.ClientMetadataScope, scope))
		}
	}

	return nil
}

// isValidScopeToken reports whether s is a syntactically valid RFC 6749 Section 3.3 scope-token: one or more
// characters in %x21 / %x23-5B / %x5D-7E.
func isValidScopeToken(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		c := s[i]

		switch {
		case c == 0x21:
		case c >= 0x23 && c <= 0x5B:
		case c >= 0x5D && c <= 0x7E:
		default:
			return false
		}
	}

	return true
}

func validateAuthorizationGrantProfiles(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if !slices.Contains(metadata.AuthorizationGrantProfilesSupported, consts.GrantProfileIDJAG) {
		return nil
	}

	if slices.Contains(metadata.GrantTypes, consts.GrantTypeOAuthTokenExchange) && slices.Contains(metadata.GrantTypes, consts.GrantTypeOAuthJWTBearer) {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' authorization grant profile requires the '%s' and '%s' grant types to be present in '%s'.", consts.GrantProfileIDJAG, consts.GrantTypeOAuthTokenExchange, consts.GrantTypeOAuthJWTBearer, consts.ClientMetadataGrantTypes))
}

// validateGrantTypesSupported checks the effective 'grant_types' against the grant types this authorization server
// supports and, when registration is true, permits for registration. An omitted value is checked as
// 'authorization_code', the RFC 7591 Section 2 default. The cross-device grant types,
// 'urn:ietf:params:oauth:grant-type:device_code' and 'urn:openid:params:grant-type:ciba', are only permitted for
// registration when the permitted grant types name them.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.7
func validateGrantTypesSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata, registration bool) (err error) {
	supported := oauth2.SupportedGrantTypes(ctx, config)

	var permitted []string

	if registration {
		permitted = config.GetRFC7591ClientRegistrationGrantTypes(ctx)
	}

	grantTypes, defaulted := metadata.GrantTypes, len(metadata.GrantTypes) == 0
	if defaulted {
		grantTypes = []string{consts.GrantTypeAuthorizationCode}
	}

	for _, grantType := range grantTypes {
		// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. One which this server does not support is
		// refused.
		if !slices.Contains(supported, grantType) {
			return errUnsupportedEffectiveValue(consts.ClientMetadataGrantTypes, grantType, defaulted)
		}

		// DEFAULT MISS ASVS v5.0.0-10.4.4: A client may only use the grants it needs, and the implicit and password
		// grants must no longer be used. A client may register for either when the server supports it, unless
		// RFC7591ClientRegistrationGrantTypes lists the grants permitted. Only the cross-device grants must be listed
		// by default.
		if registration && (len(permitted) != 0 || isCrossDeviceGrantType(grantType)) && !slices.Contains(permitted, grantType) {
			if defaulted {
				return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s', which applies by default when '%s' is omitted, is not permitted for registration.", consts.ClientMetadataGrantTypes, grantType, consts.ClientMetadataGrantTypes))
			}

			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not permitted for registration.", consts.ClientMetadataGrantTypes, grantType))
		}
	}

	return nil
}

func isCrossDeviceGrantType(grantType string) (ok bool) {
	return grantType == consts.GrantTypeOAuthDeviceCode || grantType == consts.GrantTypeOpenIDCIBA
}

// validateResponseTypesSupported checks the effective 'response_types' against the response types this authorization
// server supports. An omitted value is checked as 'code', the RFC 7591 Section 2 default, whenever the effective
// 'grant_types' include 'authorization_code', as the registered client then uses that default at the authorization
// endpoint. A client registering only grant types that do not use the authorization endpoint has no use for a
// response type, so the default is not checked for it.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
func validateResponseTypesSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	responseTypes, defaulted := metadata.ResponseTypes, false

	if len(responseTypes) == 0 {
		if len(metadata.GrantTypes) != 0 && !slices.Contains(metadata.GrantTypes, consts.GrantTypeAuthorizationCode) {
			return nil
		}

		responseTypes, defaulted = []string{consts.ResponseTypeAuthorizationCodeFlow}, true
	}

	supported := map[string]struct{}{}

	for _, responseType := range oauth2.SupportedResponseTypes(ctx, config) {
		supported[normalizeResponseType(responseType)] = struct{}{}
	}

	for _, responseType := range responseTypes {
		if _, ok := supported[normalizeResponseType(responseType)]; !ok {
			return errUnsupportedEffectiveValue(consts.ClientMetadataResponseTypes, responseType, defaulted)
		}
	}

	return nil
}

func normalizeResponseType(responseType string) string {
	fields := strings.Fields(responseType)

	slices.Sort(fields)

	return strings.Join(fields, " ")
}

func validateResponseModesSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if len(metadata.ResponseModes) == 0 {
		return nil
	}

	supported := oauth2.SupportedResponseModes(ctx, config)

	for _, mode := range metadata.ResponseModes {
		if !slices.Contains(supported, mode) {
			return errUnsupportedValue(consts.ClientMetadataResponseModes, mode)
		}
	}

	return nil
}

// validateAuthMethodsSupported checks the effective authentication method of each endpoint against the methods that
// endpoint accepts, as the endpoint itself resolves both. An omitted 'token_endpoint_auth_method' is checked as
// 'client_secret_basic', the RFC 7591 Section 2 default, and an omitted revocation or introspection method as the
// effective token endpoint method, which the endpoint authenticates the client with. The revocation and introspection
// endpoints accept their configured methods, or every method of the client authentication strategy when none are
// configured; the token endpoint's configured methods do not restrict them. The access token types an introspection
// list may hold are not client authentication methods, so a list holding only those offers no client authentication
// and an omitted introspection method is not checked against it.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func validateAuthMethodsSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	token, tokenDefaulted := metadata.TokenEndpointAuthMethod, metadata.TokenEndpointAuthMethod == ""
	if tokenDefaulted {
		token = consts.ClientAuthMethodClientSecretBasic
	}

	if err = validateEffectiveValueSupported(consts.ClientMetadataTokenEndpointAuthMethod, token, tokenDefaulted, oauth2.SupportedTokenEndpointAuthMethods(ctx, config)); err != nil {
		return err
	}

	for _, endpoint := range []struct {
		name     string
		value    string
		endpoint oauth2.ClientAuthEndpoint
	}{
		{consts.ClientMetadataRevocationEndpointAuthMethod, metadata.RevocationEndpointAuthMethod, oauth2.ClientAuthEndpointRevocation},
		{consts.ClientMetadataIntrospectionEndpointAuthMethod, metadata.IntrospectionEndpointAuthMethod, oauth2.ClientAuthEndpointIntrospection},
	} {
		method, defaulted := endpoint.value, endpoint.value == ""
		if defaulted {
			method = token
		}

		supported := slices.DeleteFunc(slices.Clone(oauth2.SupportedEndpointAuthMethods(ctx, config, endpoint.endpoint)), oauth2.IsAccessTokenTypeAuthMethod)

		if defaulted && len(supported) == 0 {
			continue
		}

		if err = validateEffectiveValueSupported(endpoint.name, method, defaulted, supported); err != nil {
			return err
		}
	}

	return nil
}

func validateSubjectTypeSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	return validateValueSupported(consts.ClientMetadataSubjectType, metadata.SubjectType, config.GetSubjectTypesSupported(ctx))
}

func validateAlgorithmsSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, algorithm := range []struct {
		name      string
		value     string
		supported func() []string
	}{
		{consts.ClientMetadataTokenEndpointAuthAlg, metadata.TokenEndpointAuthSigningAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedEndpointAuthSigningAlgValues(ctx, config, oauth2.ClientAuthEndpointToken))
		}},
		{consts.ClientMetadataRevocationEndpointAuthAlg, metadata.RevocationEndpointAuthSigningAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedEndpointAuthSigningAlgValues(ctx, config, oauth2.ClientAuthEndpointRevocation))
		}},
		{consts.ClientMetadataIntrospectionEndpointAuthAlg, metadata.IntrospectionEndpointAuthSigningAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedEndpointAuthSigningAlgValues(ctx, config, oauth2.ClientAuthEndpointIntrospection))
		}},
		{consts.ClientMetadataRequestObjectSigningAlg, metadata.RequestObjectSigningAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedRequestObjectSigningAlgValues(ctx, config))
		}},
		{consts.ClientMetadataRequestObjectEncryptionAlg, metadata.RequestObjectEncryptionAlg, func() []string { return config.GetRequestObjectEncryptionAlgValues(ctx) }},
		{consts.ClientMetadataRequestObjectEncryptionEnc, metadata.RequestObjectEncryptionEnc, func() []string { return config.GetRequestObjectEncryptionEncValues(ctx) }},
		{consts.ClientMetadataIDTokenSignedResponseAlg, metadata.IDTokenSignedResponseAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedIDTokenSignedResponseAlgValues(ctx, config))
		}},
		{consts.ClientMetadataIDTokenEncryptedResponseAlg, metadata.IDTokenEncryptedResponseAlg, responseEncryptionAlgValues(ctx, config, oauth2.ResponseEncryptionTargetIDToken)},
		{consts.ClientMetadataIDTokenEncryptedResponseEnc, metadata.IDTokenEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetIDToken)},
		{consts.ClientMetadataUserinfoSignedResponseAlg, metadata.UserinfoSignedResponseAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedUserinfoSignedResponseAlgValues(ctx, config))
		}},
		{consts.ClientMetadataUserinfoEncryptedResponseAlg, metadata.UserinfoEncryptedResponseAlg, responseEncryptionAlgValues(ctx, config, oauth2.ResponseEncryptionTargetUserInfo)},
		{consts.ClientMetadataUserinfoEncryptedResponseEnc, metadata.UserinfoEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetUserInfo)},
		{consts.ClientMetadataAuthorizationSignedResponseAlg, metadata.AuthorizationSignedResponseAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedAuthorizationSignedResponseAlgValues(ctx, config))
		}},
		{consts.ClientMetadataAuthorizationEncryptedResponseAlg, metadata.AuthorizationEncryptedResponseAlg, responseEncryptionAlgValues(ctx, config, oauth2.ResponseEncryptionTargetAuthorization)},
		{consts.ClientMetadataAuthorizationEncryptedResponseEnc, metadata.AuthorizationEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetAuthorization)},
		{consts.ClientMetadataIntrospectionSignedResponseAlg, metadata.IntrospectionSignedResponseAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedIntrospectionSignedResponseAlgValues(ctx, config))
		}},
		{consts.ClientMetadataIntrospectionEncryptedResponseAlg, metadata.IntrospectionEncryptedResponseAlg, responseEncryptionAlgValues(ctx, config, oauth2.ResponseEncryptionTargetIntrospection)},
		{consts.ClientMetadataIntrospectionEncryptedResponseEnc, metadata.IntrospectionEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetIntrospection)},
		{consts.ClientMetadataAccessTokenSignedResponseAlg, metadata.AccessTokenSignedResponseAlg, func() []string {
			return permittedSigningAlgValues(ctx, config, oauth2.SupportedAccessTokenSignedResponseAlgValues(ctx, config))
		}},
		{consts.ClientMetadataAccessTokenEncryptedResponseAlg, metadata.AccessTokenEncryptedResponseAlg, responseEncryptionAlgValues(ctx, config, oauth2.ResponseEncryptionTargetAccessToken)},
		{consts.ClientMetadataAccessTokenEncryptedResponseEnc, metadata.AccessTokenEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetAccessToken)},
	} {
		if algorithm.value == "" {
			continue
		}

		// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist are used. A client can not register one which this server
		// does not support.
		if err = validateValueSupported(algorithm.name, algorithm.value, algorithm.supported()); err != nil {
			return err
		}
	}

	return validateOmittedAlgorithmsSupported(ctx, config, metadata)
}

// validateOmittedAlgorithmsSupported requires the algorithm which applies when one is omitted to be supported, as the
// client would otherwise be registered for a response which can not be issued: 'RS256' for an ID Token, for a client which
// can request the 'openid' scope from a server which signs ID Tokens, and 'A128CBC-HS256' beside a key management algorithm which is not integrated encryption.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
func validateOmittedAlgorithmsSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	if metadata.IDTokenSignedResponseAlg == "" && (metadata.Scope == "" || slices.Contains(strings.Fields(metadata.Scope), consts.ScopeOpenID)) && oauth2.IsOpenIDConnectRegistered(ctx, config) {
		if algs := oauth2.SupportedIDTokenSignedResponseAlgValues(ctx, config); len(algs) != 0 && !slices.Contains(permittedSigningAlgValues(ctx, config, algs), policyDefaultSigningAlg) {
			return errUnsupportedEffectiveValue(consts.ClientMetadataIDTokenSignedResponseAlg, policyDefaultSigningAlg, true)
		}
	}

	for _, encryption := range []struct {
		name      string
		alg       string
		enc       string
		supported func() []string
	}{
		{consts.ClientMetadataRequestObjectEncryptionEnc, metadata.RequestObjectEncryptionAlg, metadata.RequestObjectEncryptionEnc, func() []string { return config.GetRequestObjectEncryptionEncValues(ctx) }},
		{consts.ClientMetadataIDTokenEncryptedResponseEnc, metadata.IDTokenEncryptedResponseAlg, metadata.IDTokenEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetIDToken)},
		{consts.ClientMetadataUserinfoEncryptedResponseEnc, metadata.UserinfoEncryptedResponseAlg, metadata.UserinfoEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetUserInfo)},
		{consts.ClientMetadataAuthorizationEncryptedResponseEnc, metadata.AuthorizationEncryptedResponseAlg, metadata.AuthorizationEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetAuthorization)},
		{consts.ClientMetadataIntrospectionEncryptedResponseEnc, metadata.IntrospectionEncryptedResponseAlg, metadata.IntrospectionEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetIntrospection)},
		{consts.ClientMetadataAccessTokenEncryptedResponseEnc, metadata.AccessTokenEncryptedResponseAlg, metadata.AccessTokenEncryptedResponseEnc, responseEncryptionEncValues(ctx, config, oauth2.ResponseEncryptionTargetAccessToken)},
	} {
		if encryption.enc != "" || jwt.IsNoneAlg(encryption.alg) || jwt.IsIntegratedEncryptionAlgStr(encryption.alg) {
			continue
		}

		if enc := string(jwt.DefaultContentEncryption(encryption.alg)); !slices.Contains(encryption.supported(), enc) {
			return errUnsupportedEffectiveValue(encryption.name, enc, true)
		}
	}

	return nil
}

// validateSigningKeyIDsSupported requires each registered identifier of the key which signs a response to resolve to a
// signing key of the authorization server for the algorithm that response is signed with: the registered algorithm, or
// the one which applies when it is omitted. An identifier registered for a response which is not signed is rejected.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
// See: https://openid.net/specs/oauth-v2-jarm.html#section-3
// See: https://www.rfc-editor.org/rfc/rfc9701#section-6
func validateSigningKeyIDsSupported(ctx context.Context, config LocalValidatorConfig, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	var authorization, introspection []string

	if provider, ok := config.(oauth2.SignedResponseAlgValuesProvider); ok {
		authorization, introspection = provider.GetAuthorizationSignedResponseAlgValues(ctx), provider.GetIntrospectionSignedResponseAlgValues(ctx)
	}

	for _, key := range []struct {
		name     string
		value    string
		algName  string
		alg      string
		strategy func() jwt.Strategy
		omitted  func(strategy jwt.Strategy) string
	}{
		{
			consts.ClientMetadataIDTokenSignedResponseKeyID, metadata.IDTokenSignedResponseKeyID,
			consts.ClientMetadataIDTokenSignedResponseAlg, metadata.IDTokenSignedResponseAlg,
			func() jwt.Strategy { return config.GetJWTStrategy(ctx) },
			func(_ jwt.Strategy) string { return policyDefaultSigningAlg },
		},
		{
			consts.ClientMetadataUserinfoSignedResponseKeyID, metadata.UserinfoSignedResponseKeyID,
			consts.ClientMetadataUserinfoSignedResponseAlg, metadata.UserinfoSignedResponseAlg,
			func() jwt.Strategy { return config.GetJWTStrategy(ctx) },
			func(_ jwt.Strategy) string { return "" },
		},
		{
			consts.ClientMetadataAuthorizationSignedResponseKeyID, metadata.AuthorizationSignedResponseKeyID,
			consts.ClientMetadataAuthorizationSignedResponseAlg, metadata.AuthorizationSignedResponseAlg,
			func() jwt.Strategy { return config.GetJWTSecuredAuthorizeResponseModeStrategy(ctx) },
			func(strategy jwt.Strategy) string {
				if len(authorization) == 0 {
					return policyDefaultSigningAlg
				}

				return jarm.SignedResponseAlgDefault(ctx, strategy, authorization)
			},
		},
		{
			consts.ClientMetadataIntrospectionSignedResponseKeyID, metadata.IntrospectionSignedResponseKeyID,
			consts.ClientMetadataIntrospectionSignedResponseAlg, metadata.IntrospectionSignedResponseAlg,
			func() jwt.Strategy { return config.GetIntrospectionJWTResponseStrategy(ctx) },
			func(strategy jwt.Strategy) string {
				return oauth2.IntrospectionSignedResponseAlgDefault(ctx, strategy, introspection)
			},
		},
		{
			consts.ClientMetadataAccessTokenSignedResponseKeyID, metadata.AccessTokenSignedResponseKeyID,
			consts.ClientMetadataAccessTokenSignedResponseAlg, metadata.AccessTokenSignedResponseAlg,
			func() jwt.Strategy { return config.GetJWTStrategy(ctx) },
			func(_ jwt.Strategy) string { return policyDefaultSigningAlg },
		},
	} {
		if key.value == "" {
			continue
		}

		provider, ok := key.strategy().(jwt.IssuerSigningJWKProvider)
		if !ok {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not supported as it cannot be validated by this authorization server.", key.name, key.value))
		}

		alg, defaulted := key.alg, false

		if alg == "" {
			alg, defaulted = key.omitted(key.strategy()), true
		}

		if jwt.IsNoneAlg(alg) {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' requires a signed response, but the '%s' value is omitted or '%s'.", key.name, key.value, key.algName, consts.JSONWebTokenAlgNone))
		}

		if _, err = provider.IssuerSigningJWK(ctx, key.value, alg); err == nil {
			continue
		}

		if defaulted {
			return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' does not identify a signing key of this authorization server for the '%s' value '%s', which applies by default when '%s' is omitted.", key.name, key.value, key.algName, alg, key.algName).WithWrap(err).WithDebugError(err))
		}

		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' does not identify a signing key of this authorization server for the '%s' value '%s'.", key.name, key.value, key.algName, alg).WithWrap(err).WithDebugError(err))
	}

	return nil
}

// permittedSigningAlgValues returns the algs the security profile of the whole authorization server permits, which are
// those the discovery metadata lists.
func permittedSigningAlgValues(ctx context.Context, config LocalValidatorConfig, algs []string) []string {
	return oauth2.FilterSecurityProfileSigningAlgValues(ctx, config, nil, algs)
}

func responseEncryptionAlgValues(ctx context.Context, config LocalValidatorConfig, target oauth2.ResponseEncryptionTarget) func() []string {
	return func() []string {
		return append(slices.Clone(config.GetResponseEncryptionAlgValues(ctx, target)), consts.JSONWebTokenAlgNone)
	}
}

func responseEncryptionEncValues(ctx context.Context, config LocalValidatorConfig, target oauth2.ResponseEncryptionTarget) func() []string {
	return func() []string { return config.GetResponseEncryptionEncValues(ctx, target) }
}

func validateValueSupported(name, value string, supported []string) (err error) {
	if value == "" || slices.Contains(supported, value) {
		return nil
	}

	return errUnsupportedValue(name, value)
}

// validateEffectiveValueSupported is validateValueSupported for a value which may be a default applied in place of an
// omitted one, so the error can say so.
func validateEffectiveValueSupported(name, value string, defaulted bool, supported []string) (err error) {
	if slices.Contains(supported, value) {
		return nil
	}

	return errUnsupportedEffectiveValue(name, value, defaulted)
}

func errUnsupportedEffectiveValue(name, value string, defaulted bool) (err error) {
	if defaulted {
		return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s', which applies by default when '%s' is omitted, is not supported by this authorization server.", name, value, name))
	}

	return errUnsupportedValue(name, value)
}

func errUnsupportedValue(name, value string) (err error) {
	return errorsx.WithStack(oauth2.ErrInvalidClientMetadata.WithHintf("The '%s' value '%s' is not supported by this authorization server.", name, value))
}

var (
	_ oauth2.ClientRegistrationValidator = (*LocalValidator)(nil)
	_ oauth2.ClientRegistrationValidator = unsupportedSectorIdentifierValidator{}
)
