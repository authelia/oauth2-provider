// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/par"
	"authelia.com/provider/oauth2/handler/rfc7523"
	"authelia.com/provider/oauth2/handler/rfc8705"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// ApplyFAPI1SecurityProfile sets the options of config which the FAPI 1.0 profile requires of an authorization server,
// and sets FAPI1SecurityProfile to it unless config is already held to a stricter one.
//
// For FAPI 1.0 Baseline these are PKCE with S256, only the permitted client authentication methods, which include
// 'none' for a public client, no access token in the URI query and no insecure redirect URI for a public client. For
// FAPI 1.0 Advanced, which does not require PKCE unless the authorization request is pushed, these are a signed request
// object for every authorization request with 'aud', 'nbf' and 'exp' claims and a lifetime of at most 60 minutes,
// sender-constrained access tokens, only the permitted client authentication methods, only PS256 and ES256 for the JWTs
// received and signed responses, and no RSA1_5 JWE algorithm. A value already within the profile is kept.
//
// It does not set Issuer, enable mTLS, register handlers, configure a JARM strategy or choose the keys which sign the
// JWTs the server issues, so ValidateFAPI1SecurityProfile must still be called once the provider is composed.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func ApplyFAPI1SecurityProfile(config *oauth2.Config, profile oauth2.FAPI1SecurityProfile) {
	if profile == oauth2.FAPI1SecurityProfileNone {
		return
	}

	config.FAPI1SecurityProfile = max(config.FAPI1SecurityProfile, profile)
	// ASVS v5.0.0-14.2.1: the URL must not contain tokens, so an access token in the query is ignored.
	config.AccessTokenURIQueryParameterEnabled = false
	// ASVS v5.0.0-12.2.1: external connections must use TLS, so public clients are held to the redirect URI check.
	config.AllowInsecureRedirectURIForPublicClients = false
	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted.
	config.EnablePKCEPlainChallengeMethod = false

	methods := fapi1AuthMethods(config.FAPI1SecurityProfile)

	// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: Level 3 requires client authentication with public key cryptography, which
	// are the only methods FAPI 1.0 Advanced permits; Baseline also permits 'client_secret_jwt' and public clients.
	config.TokenEndpointAuthMethods = fapi2Permitted(config.TokenEndpointAuthMethods, methods)
	config.RevocationEndpointAuthMethods = fapi2Permitted(config.RevocationEndpointAuthMethods, methods)
	config.IntrospectionEndpointAuthMethods = fapi1PermittedIntrospectionAuthMethods(config.IntrospectionEndpointAuthMethods, methods)

	if config.FAPI1SecurityProfile == oauth2.FAPI1SecurityProfileBaseline {
		// ASVS v5.0.0-10.4.6: PKCE must be required for every use of the code grant, which FAPI 1.0 Baseline sets.
		config.EnforcePKCE = true

		return
	}

	// ASVS v5.0.0-4.1.5, v5.0.0-10.4.15: sensitive requests need message signatures so that the user can not alter
	// them, so a signed Request Object is required.
	config.RequireSignedRequestObject = true
	// ASVS v5.0.0-4.1.5: sensitive requests need message signatures, so pushed requests are not exempted.
	config.RequireSignedRequestObjectSkipPushedAuthorizationRequests = false
	// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: a token must be meant for this service and within its validity time span, so
	// both are required of a Request Object.
	config.RequireRequestObjectAudienceAndLifetime = true
	// ASVS v5.0.0-10.4.14: Level 3 requires only sender-constrained access tokens, which FAPI 1.0 Advanced sets.
	config.EnforceSenderConstrainedAccessTokens = true
	// ASVS v5.0.0-11.3.1: PKCS#1 v1.5 encryption padding must not be used.
	config.EnableRSA15KeyManagement = false

	if config.RequestObjectMaximumLifetime < 0 || config.RequestObjectMaximumLifetime > oauth2.FAPI1AdvancedMaximumRequestObjectLifetime {
		// ASVS v5.0.0-9.2.1: the validity time span of a token must be verified, so a limit over that of the profile is
		// replaced by the default.
		config.RequestObjectMaximumLifetime = 0
	}

	applyFAPI1AdvancedAlgorithms(config)
}

func applyFAPI1AdvancedAlgorithms(config *oauth2.Config) {
	algs := oauth2.FAPI1AdvancedSigningAlgValues

	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, being those of the profile
	// for every token received and response signed.
	config.ClientAssertionSigningAlgValues = fapi2Permitted(config.ClientAssertionSigningAlgValues, algs)
	config.RequestObjectSigningAlgValues = fapi2Permitted(config.RequestObjectSigningAlgValues, algs)
	config.RFC7523AssertionSigningAlgValues = fapi2Permitted(config.RFC7523AssertionSigningAlgValues, algs)

	fapi2PermittedIfSet(algs,
		&config.RevocationEndpointAuthSigningAlgValues,
		&config.IntrospectionEndpointAuthSigningAlgValues,
		&config.AuthorizationSignedResponseAlgValues,
		&config.IntrospectionSignedResponseAlgValues,
		&config.CIBARequestSigningAlgValues,
	)

	// ASVS v5.0.0-11.3.1: PKCS#1 v1.5 encryption padding must not be used, so it is removed from each list.
	applyFAPIWithoutRSA15(config)
}

// ValidateFAPI1SecurityProfile returns an error joining every way the configuration and the handlers registered with it
// fail the authorization server requirements of the FAPI 1.0 profile which the configuration determines, or nil when
// they meet them. Call it once the provider is composed. The signing algorithms of the JWTs the server issues are
// checked for FAPI 1.0 Advanced as ValidateFAPI2SecurityProfile checks them, so pass the strategy given to Compose as
// one of strategies. It does not check the clients, which ValidateFAPI1SecurityProfileClient checks.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func ValidateFAPI1SecurityProfile(ctx context.Context, config oauth2.Configurator, profile oauth2.FAPI1SecurityProfile, strategies ...any) (err error) {
	if profile == oauth2.FAPI1SecurityProfileNone {
		return nil
	}

	v := newFAPI1Violations(profile)

	if held := config.GetFAPI1SecurityProfile(ctx); held < profile {
		v.fail(fapi1SectionAuthorizationServer, "the authorization server must be held to %s, but FAPI1SecurityProfile is '%s'", profile, held)
	}

	v.fapi1ProhibitedResponseTypes(ctx, config)
	v.fapi1Authorization(ctx, config, profile)
	v.fapi1ClientAuthentication(ctx, config, profile, true)
	v.fapi1ResourceServer(ctx, config)

	// ASVS v5.0.0-10.4.6: PKCE must be required, so not enforcing it is reported.
	if profile == oauth2.FAPI1SecurityProfileBaseline && !config.GetEnforcePKCE(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "PKCE is required, but EnforcePKCE is not set")
	}

	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted, so permitting it is reported.
	if config.GetEnablePKCEPlainChallengeMethod(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "PKCE must use S256, but EnablePKCEPlainChallengeMethod is set")
	}

	// ASVS v5.0.0-12.2.1: external connections must use TLS, so permitting insecure redirect URIs is reported.
	if config.GetAllowInsecureRedirectURIForPublicClients(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "redirect URIs must use the 'https' scheme, but AllowInsecureRedirectURIForPublicClients is set")
	}

	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		v.fapi1AdvancedRequestObject(ctx, config)
		v.fapi1AdvancedSenderConstrained(ctx, config, true)
		v.fapi1AdvancedAlgorithms(ctx, config, strategies)
	}

	return errors.Join(v.errs...)
}

// ValidateFAPI1SecurityProfileClientSupport returns an error joining every way the configuration and the handlers
// registered with it cannot hold a client implementing oauth2.FAPI1SecurityProfileClient to the FAPI 1.0 profile, or nil
// when they can. Call it once the provider is composed when such clients are registered and the authorization server as
// a whole is not held to the profile, which ValidateFAPI1SecurityProfile checks instead.
//
// A FAPI 1.0 client relies on the configuration for the handlers each request needs, a permitted client authentication
// method at the token endpoint, and for FAPI 1.0 Advanced an issuer for the request object audience, mTLS with its
// certificate-bound access token handler, and an issuer signing key of a permitted algorithm for each signing strategy
// which reports any. Each JWT issued to such a client is still refused unless signed with a permitted algorithm.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func ValidateFAPI1SecurityProfileClientSupport(ctx context.Context, config oauth2.Configurator, profile oauth2.FAPI1SecurityProfile, strategies ...any) (err error) {
	if profile == oauth2.FAPI1SecurityProfileNone {
		return nil
	}

	v := newFAPI1Violations(profile)

	v.fapi1Authorization(ctx, config, profile)
	v.fapi1ClientAuthentication(ctx, config, profile, false)

	// ASVS v5.0.0-7.4.1: a revoked token must not be usable, so introspection which never looks at storage is reported.
	if stateless, stateful := fapi2Introspection(ctx, config); stateless != nil && (stateless.Clients == nil || !stateful) {
		v.fail(fapi1SectionProtectedResources, "the revocation status of access tokens must be verified, but the stateless JWT introspection handler is registered without Clients or a storage-backed one")
	}

	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		if config.GetIssuer(ctx) == "" {
			v.fail(fapi1SectionAuthorizationServer, "the request object 'aud' claim must be the issuer, but Issuer is not set")
		}

		v.fapi1AdvancedSenderConstrained(ctx, config, false)

		v.signers(ctx, config, strategies, fapi1SectionAlgorithms, oauth2.FAPI1AdvancedSigningAlgValues, false)
	}

	return errors.Join(v.errs...)
}

// ValidateFAPI1SecurityProfileClient returns an error joining every way the registration of the client cannot meet the
// FAPI 1.0 profile, or nil when it can. Call it for each statically configured client held to the profile, as a request
// of such a client would otherwise be refused at each request. Under FAPI 1.0 Baseline the client must register the
// 'code' or 'code id_token' response type and HTTPS redirect URIs, and not require a PKCE 'code_challenge_method' other
// than S256. Under FAPI 1.0 Advanced it must also be confidential and register the 'code id_token' response type, or
// the 'code' response type with the 'jwt' response mode.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func ValidateFAPI1SecurityProfileClient(client oauth2.Client, profile oauth2.FAPI1SecurityProfile) (err error) {
	if profile == oauth2.FAPI1SecurityProfileNone {
		return nil
	}

	v := newFAPI1Violations(profile)

	for _, uri := range client.GetRedirectURIs() {
		// ASVS v5.0.0-12.2.1: external connections must use TLS, so a redirect URI without 'https' is reported.
		if parsed, err := url.Parse(uri); err != nil || !strings.EqualFold(parsed.Scheme, consts.SchemeHTTPS) || parsed.Host == "" {
			v.fail(fapi1SectionAuthorizationServer, "the client '%s' must register redirect URIs using the 'https' scheme, but it registers '%s'", client.GetID(), uri)
		}
	}

	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted, so a client which requires it is
	// reported.
	if pkce, ok := client.(oauth2.ProofKeyCodeExchangeClient); ok && pkce.GetEnforcePKCEChallengeMethod() && pkce.GetPKCEChallengeMethod() != consts.PKCEChallengeMethodSHA256 {
		v.fail(fapi1SectionAuthorizationServer, "the client '%s' requires the PKCE code challenge method '%s', but only 'S256' is permitted", client.GetID(), pkce.GetPKCEChallengeMethod())
	}

	// ASVS v5.0.0-10.4.16: Level 3 requires confidential clients, so a public one is reported.
	if profile == oauth2.FAPI1SecurityProfileAdvanced && client.IsPublic() {
		v.fail(fapi1SectionAuthorizationServer, "the client '%s' must be confidential, but it is public", client.GetID())
	}

	// ASVS v5.0.0-10.4.12, v5.0.0-10.6.1: a client may only use the response types and modes it needs, so one without
	// any the profile permits is reported.
	if !slices.ContainsFunc(client.GetResponseTypes(), func(responseType string) bool { return fapi1ClientResponseType(client, profile, responseType) }) {
		v.fail(fapi1SectionAuthorizationServer, "the client '%s' must register a response type %s permits, but it registers '%s'", client.GetID(), profile, strings.Join(client.GetResponseTypes(), "', '"))
	}

	return errors.Join(v.errs...)
}

func fapi1ClientResponseType(client oauth2.Client, profile oauth2.FAPI1SecurityProfile, responseType string) bool {
	types := oauth2.Arguments(oauth2.RemoveEmpty(strings.Split(responseType, " ")))

	switch {
	case types.Matches(consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken):
		return true
	case !types.ExactOne(consts.ResponseTypeAuthorizationCodeFlow):
		return false
	case profile == oauth2.FAPI1SecurityProfileBaseline:
		return true
	}

	c, ok := client.(oauth2.ResponseModeClient)

	return ok && (len(c.GetResponseModes()) == 0 || slices.Contains(c.GetResponseModes(), oauth2.ResponseModeJWT))
}

func newFAPI1Violations(profile oauth2.FAPI1SecurityProfile) *fapi2Violations {
	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		return &fapi2Violations{document: fapi1AdvancedDocument}
	}

	return &fapi2Violations{document: fapi1BaselineDocument}
}

func (v *fapi2Violations) fapi1ProhibitedResponseTypes(ctx context.Context, config oauth2.Configurator) {
	for _, h := range config.GetAuthorizeEndpointHandlers(ctx) {
		switch h.(type) {
		// ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the implicit flow must no longer be used, so having a handler of it is
		// reported.
		case *hoauth2.AuthorizeImplicitGrantTypeHandler, *openid.OpenIDConnectImplicitHandler, *hoauth2.NoneResponseTypeHandler:
			v.fail(fapi1SectionAuthorizationServer, "the response type must be 'code' or 'code id_token', but the '%T' authorize endpoint handler is registered", h)
		}
	}
}

func (v *fapi2Violations) fapi1Authorization(ctx context.Context, config oauth2.Configurator, profile oauth2.FAPI1SecurityProfile) {
	handlers := config.GetAuthorizeEndpointHandlers(ctx)

	if !registered[*hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		v.fail(fapi1SectionAuthorizationServer, "the authorization code grant handler is not registered")
	}

	pushed := registered[*par.PushedAuthorizeHandler](config.GetPushedAuthorizeEndpointHandlers(ctx))

	switch {
	case profile == oauth2.FAPI1SecurityProfileBaseline:
		v.pkce(ctx, config, fapi1SectionAuthorizationServer, "PKCE is required")
	case pushed:
		v.pkce(ctx, config, fapi1SectionAuthorizationServer, "PKCE is required for pushed authorization requests")
	}

	if profile != oauth2.FAPI1SecurityProfileAdvanced {
		return
	}

	jarm := slices.Contains(oauth2.SupportedResponseModes(ctx, config), string(oauth2.ResponseModeJWT))

	if !jarm && !registered[*openid.OpenIDConnectHybridHandler](handlers) {
		v.fail(fapi1SectionAuthorizationServer, "the 'code id_token' response type or the 'jwt' response mode must be supported, but neither the OpenID Connect hybrid handler nor a response mode handler supporting 'jwt' is configured")
	}
}

func (v *fapi2Violations) fapi1ClientAuthentication(ctx context.Context, config oauth2.Configurator, profile oauth2.FAPI1SecurityProfile, all bool) {
	methods := fapi1AuthMethods(profile)

	endpoints := []oauth2.ClientAuthEndpoint{oauth2.ClientAuthEndpointToken}

	if all {
		endpoints = append(endpoints, oauth2.ClientAuthEndpointRevocation)

		if len(config.GetTokenIntrospectionHandlers(ctx)) != 0 {
			endpoints = append(endpoints, oauth2.ClientAuthEndpointIntrospection)
		}
	}

	for _, e := range endpoints {
		supported := oauth2.SupportedEndpointAuthMethods(ctx, config, e)

		if e == oauth2.ClientAuthEndpointIntrospection {
			supported = slices.DeleteFunc(supported, oauth2.IsAccessTokenTypeAuthMethod)
		}

		if !all {
			if !slices.ContainsFunc(supported, func(method string) bool { return slices.Contains(methods, method) }) {
				v.fail(fapi1SectionAuthorizationServer, "the %s endpoint accepts the client authentication methods '%s', none of which is permitted", e, strings.Join(supported, "', '"))
			}

			continue
		}

		// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: clients must be authenticated, for Level 3 with public key cryptography,
		// so accepting a method the profile does not permit is reported.
		if slices.ContainsFunc(supported, func(method string) bool { return !slices.Contains(methods, method) }) {
			v.fail(fapi1SectionAuthorizationServer, "the %s endpoint accepts the client authentication methods '%s', but only '%s' are permitted", e, strings.Join(supported, "', '"), strings.Join(methods, "', '"))
		}

		if e == oauth2.ClientAuthEndpointToken && !slices.ContainsFunc(supported, func(method string) bool {
			return method != consts.ClientAuthMethodNone && slices.Contains(methods, method)
		}) {
			v.fail(fapi1SectionAuthorizationServer, "confidential clients must be supported, but the token endpoint accepts the client authentication methods '%s', none of which is a permitted confidential client method", strings.Join(supported, "', '"))
		}
	}
}

func (v *fapi2Violations) fapi1ResourceServer(ctx context.Context, config oauth2.Configurator) {
	// ASVS v5.0.0-14.2.1: the URL must not contain tokens, so accepting one in the query is reported.
	if config.GetAccessTokenURIQueryParameterEnabled(ctx) {
		v.fail(fapi1SectionProtectedResources, "access tokens in the URI query must not be accepted, but AccessTokenURIQueryParameterEnabled is set")
	}

	// ASVS v5.0.0-7.4.1: a revoked token must not be usable, so introspection which never looks at storage is reported.
	if stateless, stateful := fapi2Introspection(ctx, config); stateless != nil && !stateful {
		v.fail(fapi1SectionProtectedResources, "the revocation status of access tokens must be verified, but the stateless JWT introspection handler is registered without a storage-backed one")
	}
}

func (v *fapi2Violations) fapi1AdvancedRequestObject(ctx context.Context, config oauth2.Configurator) {
	if config.GetIssuer(ctx) == "" {
		v.fail(fapi1SectionAuthorizationServer, "the request object 'aud' claim must be the issuer, but Issuer is not set")
	}

	// ASVS v5.0.0-4.1.5, v5.0.0-10.4.15: sensitive requests need message signatures, so not requiring them is reported.
	if !config.GetRequireSignedRequestObject(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "a signed request object is required, but RequireSignedRequestObject is not set")
	}

	// ASVS v5.0.0-4.1.5: sensitive requests need message signatures, so exempting pushed requests is reported.
	if config.GetRequireSignedRequestObjectSkipPushedAuthorizationRequests(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "a signed request object is required, but RequireSignedRequestObjectSkipPushedAuthorizationRequests is set")
	}

	// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: a token must be meant for this service and within its validity time span, so not
	// requiring either is reported.
	if !config.GetRequireRequestObjectAudienceAndLifetime(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "the request object must contain the 'aud', 'nbf' and 'exp' claims, but RequireRequestObjectAudienceAndLifetime is not set")
	}

	// ASVS v5.0.0-9.2.1: the validity time span of a token must be verified, so a limit over that of the profile is
	// reported.
	if lifetime := config.GetRequestObjectMaximumLifetime(ctx); lifetime <= 0 || lifetime > oauth2.FAPI1AdvancedMaximumRequestObjectLifetime {
		v.fail(fapi1SectionAuthorizationServer, "the request object lifetime must be at most %s, but is %s", oauth2.FAPI1AdvancedMaximumRequestObjectLifetime, lifetime)
	}
}

func (v *fapi2Violations) fapi1AdvancedSenderConstrained(ctx context.Context, config oauth2.Configurator, all bool) {
	// ASVS v5.0.0-10.4.14: Level 3 requires only sender-constrained access tokens, so not enforcing it is reported.
	if all && !config.GetEnforceSenderConstrainedAccessTokens(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "only sender-constrained access tokens may be issued, but EnforceSenderConstrainedAccessTokens is not set")
	}

	// ASVS v5.0.0-10.4.14: Level 3 requires only sender-constrained access tokens, so not having mutual TLS or its
	// handler is reported.
	if !config.GetMTLSEnabled(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "RFC 8705 must be supported for sender-constrained access tokens, but mTLS is not enabled")
	} else if !registered[*rfc8705.Handler](config.GetTokenEndpointBindingHandlers(ctx)) {
		v.fail(fapi1SectionAuthorizationServer, "RFC 8705 must be supported for sender-constrained access tokens, but the mTLS certificate-bound access token handler is not registered")
	}
}

func (v *fapi2Violations) fapi1AdvancedAlgorithms(ctx context.Context, config oauth2.Configurator, strategies []any) {
	permitted := oauth2.FAPI1AdvancedSigningAlgValues

	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, being those of the profile,
	// so each list with any other is reported.
	check := func(name string, algs []string, optional bool) {
		if !optional || len(algs) != 0 {
			v.permittedAlgs(fapi1SectionAlgorithms, name, algs, permitted)
		}
	}

	check("client assertion", config.GetClientAssertionSigningAlgValues(ctx), false)
	check("revocation endpoint client assertion", oauth2.SupportedEndpointAuthSigningAlgValues(ctx, config, oauth2.ClientAuthEndpointRevocation), false)
	check("request object", config.GetRequestObjectSigningAlgValues(ctx), false)
	check("authorization response", config.GetAuthorizationSignedResponseAlgValues(ctx), true)
	check("introspection response", config.GetIntrospectionSignedResponseAlgValues(ctx), true)

	if len(config.GetTokenIntrospectionHandlers(ctx)) != 0 {
		check("introspection endpoint client assertion", oauth2.SupportedEndpointAuthSigningAlgValues(ctx, config, oauth2.ClientAuthEndpointIntrospection), false)
	}

	if p, ok := config.(oauth2.GrantAssertionAlgorithmsProvider); ok && registered[*rfc7523.Handler](config.GetTokenEndpointHandlers(ctx)) {
		check("JWT bearer grant assertion", p.GetRFC7523AssertionSigningAlgValues(ctx), false)
	}

	v.signers(ctx, config, strategies, fapi1SectionAlgorithms, permitted, true)

	// ASVS v5.0.0-11.3.1: PKCS#1 v1.5 encryption padding must not be used, so permitting it is reported.
	if jwt.IsKeyAlgorithmPermitted(ctx, config, string(jose.RSA1_5)) {
		v.fail(fapi1SectionEncryption, "the RSA1_5 algorithm must not be used, but EnableRSA15KeyManagement is set")
	}

	v.withoutRSA15(ctx, config, fapi1SectionEncryption)
}

func fapi1AuthMethods(profile oauth2.FAPI1SecurityProfile) []string {
	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		// ASVS v5.0.0-10.4.16: Level 3 requires client authentication with public key cryptography.
		return oauth2.FAPI1AdvancedClientAuthMethods
	}

	return append(slices.Clone(oauth2.FAPI1BaselineClientAuthMethods), consts.ClientAuthMethodNone)
}

func fapi1PermittedIntrospectionAuthMethods(methods, permitted []string) []string {
	if len(methods) == 0 {
		return append(slices.Clone(permitted), consts.AuthSchemeBearer, consts.AuthSchemeDPoP)
	}

	return fapi2PermittedIntrospectionAuthMethods(methods, permitted)
}
