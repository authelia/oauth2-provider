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

const (
	fapi1BaselineDocument = "FAPI 1.0 Baseline"
	fapi1AdvancedDocument = "FAPI 1.0 Advanced"

	fapi1SectionAuthorizationServer = "5.2.2"
	fapi1SectionProtectedResources  = "6.2.1"
	fapi1SectionAlgorithms          = "8.6"
	fapi1SectionEncryption          = "8.6.1"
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
	config.AccessTokenURIQueryParameterEnabled = false
	config.AllowInsecureRedirectURIForPublicClients = false
	config.EnablePKCEPlainChallengeMethod = false

	methods := fapi1AuthMethods(config.FAPI1SecurityProfile)

	config.TokenEndpointAuthMethods = fapi2Permitted(config.TokenEndpointAuthMethods, methods)
	config.RevocationEndpointAuthMethods = fapi2Permitted(config.RevocationEndpointAuthMethods, methods)
	config.IntrospectionEndpointAuthMethods = fapi1PermittedIntrospectionAuthMethods(config.IntrospectionEndpointAuthMethods, methods)

	if config.FAPI1SecurityProfile == oauth2.FAPI1SecurityProfileBaseline {
		config.EnforcePKCE = true

		return
	}

	config.RequireSignedRequestObject = true
	config.RequireSignedRequestObjectSkipPushedAuthorizationRequests = false
	config.RequireRequestObjectAudienceAndLifetime = true
	config.EnforceSenderConstrainedAccessTokens = true
	config.EnableRSA15KeyManagement = false

	if config.RequestObjectMaximumLifetime < 0 || config.RequestObjectMaximumLifetime > oauth2.FAPI1AdvancedMaximumRequestObjectLifetime {
		config.RequestObjectMaximumLifetime = 0
	}

	applyFAPI1AdvancedAlgorithms(config)
}

func applyFAPI1AdvancedAlgorithms(config *oauth2.Config) {
	algs := oauth2.FAPI1AdvancedSigningAlgValues

	config.ClientAssertionSigningAlgValues = fapi2Permitted(config.ClientAssertionSigningAlgValues, algs)
	config.RequestObjectSigningAlgValues = fapi2Permitted(config.RequestObjectSigningAlgValues, algs)
	config.RFC7523AssertionSigningAlgValues = fapi2Permitted(config.RFC7523AssertionSigningAlgValues, algs)

	for _, values := range []*[]string{
		&config.RevocationEndpointAuthSigningAlgValues,
		&config.IntrospectionEndpointAuthSigningAlgValues,
		&config.AuthorizationSignedResponseAlgValues,
		&config.IntrospectionSignedResponseAlgValues,
		&config.CIBARequestSigningAlgValues,
	} {
		if len(*values) != 0 {
			*values = fapi2Permitted(*values, algs)
		}
	}

	config.ClientAssertionEncryptionAlgValues = fapiCIBAWithoutRSA15(config.ClientAssertionEncryptionAlgValues)
	config.RequestObjectEncryptionAlgValues = fapiCIBAWithoutRSA15(config.RequestObjectEncryptionAlgValues)

	for target, values := range config.ResponseEncryptionAlgValues {
		config.ResponseEncryptionAlgValues[target] = fapiCIBAWithoutRSA15(values)
	}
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

	if profile == oauth2.FAPI1SecurityProfileBaseline && !config.GetEnforcePKCE(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "PKCE is required, but EnforcePKCE is not set")
	}

	if config.GetEnablePKCEPlainChallengeMethod(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "PKCE must use S256, but EnablePKCEPlainChallengeMethod is set")
	}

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

	if stateless, stateful := fapi2Introspection(ctx, config); stateless != nil && (stateless.Clients == nil || !stateful) {
		v.fail(fapi1SectionProtectedResources, "the revocation status of access tokens must be verified, but the stateless JWT introspection handler is registered without Clients or a storage-backed one")
	}

	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		if config.GetIssuer(ctx) == "" {
			v.fail(fapi1SectionAuthorizationServer, "the request object 'aud' claim must be the issuer, but Issuer is not set")
		}

		v.fapi1AdvancedSenderConstrained(ctx, config, false)

		for _, signer := range fapi2Signers(ctx, config, strategies) {
			if algs := signer.algs(ctx); len(algs) != 0 && !slices.ContainsFunc(algs, func(alg string) bool {
				return slices.Contains(oauth2.FAPI1AdvancedSigningAlgValues, alg)
			}) {
				v.fail(fapi1SectionAlgorithms, "the %s signing algorithms '%s' include none permitted", signer.name, strings.Join(algs, "', '"))
			}
		}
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
		if parsed, err := url.Parse(uri); err != nil || !strings.EqualFold(parsed.Scheme, consts.SchemeHTTPS) || parsed.Host == "" {
			v.fail(fapi1SectionAuthorizationServer, "the client '%s' must register redirect URIs using the 'https' scheme, but it registers '%s'", client.GetID(), uri)
		}
	}

	if pkce, ok := client.(oauth2.ProofKeyCodeExchangeClient); ok && pkce.GetEnforcePKCEChallengeMethod() && pkce.GetPKCEChallengeMethod() != consts.PKCEChallengeMethodSHA256 {
		v.fail(fapi1SectionAuthorizationServer, "the client '%s' requires the PKCE code challenge method '%s', but only 'S256' is permitted", client.GetID(), pkce.GetPKCEChallengeMethod())
	}

	if profile == oauth2.FAPI1SecurityProfileAdvanced && client.IsPublic() {
		v.fail(fapi1SectionAuthorizationServer, "the client '%s' must be confidential, but it is public", client.GetID())
	}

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
		case *hoauth2.AuthorizeImplicitGrantTypeHandler, *openid.OpenIDConnectImplicitHandler, *hoauth2.NoneResponseTypeHandler:
			v.fail(fapi1SectionAuthorizationServer, "the response type must be 'code' or 'code id_token', but the '%T' authorize endpoint handler is registered", h)
		}
	}
}

func (v *fapi2Violations) fapi1Authorization(ctx context.Context, config oauth2.Configurator, profile oauth2.FAPI1SecurityProfile) {
	handlers := config.GetAuthorizeEndpointHandlers(ctx)

	if !fapi2Registered[*hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		v.fail(fapi1SectionAuthorizationServer, "the authorization code grant handler is not registered")
	}

	pushed := fapi2Registered[*par.PushedAuthorizeHandler](config.GetPushedAuthorizeEndpointHandlers(ctx))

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

	if !jarm && !fapi2Registered[*openid.OpenIDConnectHybridHandler](handlers) {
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
	if config.GetAccessTokenURIQueryParameterEnabled(ctx) {
		v.fail(fapi1SectionProtectedResources, "access tokens in the URI query must not be accepted, but AccessTokenURIQueryParameterEnabled is set")
	}

	if stateless, stateful := fapi2Introspection(ctx, config); stateless != nil && !stateful {
		v.fail(fapi1SectionProtectedResources, "the revocation status of access tokens must be verified, but the stateless JWT introspection handler is registered without a storage-backed one")
	}
}

func (v *fapi2Violations) fapi1AdvancedRequestObject(ctx context.Context, config oauth2.Configurator) {
	if config.GetIssuer(ctx) == "" {
		v.fail(fapi1SectionAuthorizationServer, "the request object 'aud' claim must be the issuer, but Issuer is not set")
	}

	if !config.GetRequireSignedRequestObject(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "a signed request object is required, but RequireSignedRequestObject is not set")
	}

	if config.GetRequireSignedRequestObjectSkipPushedAuthorizationRequests(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "a signed request object is required, but RequireSignedRequestObjectSkipPushedAuthorizationRequests is set")
	}

	if !config.GetRequireRequestObjectAudienceAndLifetime(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "the request object must contain the 'aud', 'nbf' and 'exp' claims, but RequireRequestObjectAudienceAndLifetime is not set")
	}

	if lifetime := config.GetRequestObjectMaximumLifetime(ctx); lifetime <= 0 || lifetime > oauth2.FAPI1AdvancedMaximumRequestObjectLifetime {
		v.fail(fapi1SectionAuthorizationServer, "the request object lifetime must be at most %s, but is %s", oauth2.FAPI1AdvancedMaximumRequestObjectLifetime, lifetime)
	}
}

func (v *fapi2Violations) fapi1AdvancedSenderConstrained(ctx context.Context, config oauth2.Configurator, all bool) {
	if all && !config.GetEnforceSenderConstrainedAccessTokens(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "only sender-constrained access tokens may be issued, but EnforceSenderConstrainedAccessTokens is not set")
	}

	if !config.GetMTLSEnabled(ctx) {
		v.fail(fapi1SectionAuthorizationServer, "RFC 8705 must be supported for sender-constrained access tokens, but mTLS is not enabled")
	} else if !fapi2Registered[*rfc8705.Handler](config.GetTokenEndpointBindingHandlers(ctx)) {
		v.fail(fapi1SectionAuthorizationServer, "RFC 8705 must be supported for sender-constrained access tokens, but the mTLS certificate-bound access token handler is not registered")
	}
}

func (v *fapi2Violations) fapi1AdvancedAlgorithms(ctx context.Context, config oauth2.Configurator, strategies []any) {
	permitted := oauth2.FAPI1AdvancedSigningAlgValues

	check := func(name string, algs []string, optional bool) {
		if optional && len(algs) == 0 {
			return
		}

		if !fapi2Subset(algs, permitted) {
			v.fail(fapi1SectionAlgorithms, "the %s algorithms '%s' include one not permitted", name, strings.Join(algs, "', '"))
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

	if p, ok := config.(oauth2.GrantAssertionAlgorithmsProvider); ok && fapi2Registered[*rfc7523.Handler](config.GetTokenEndpointHandlers(ctx)) {
		check("JWT bearer grant assertion", p.GetRFC7523AssertionSigningAlgValues(ctx), false)
	}

	for _, signer := range fapi2Signers(ctx, config, strategies) {
		if algs := signer.algs(ctx); len(algs) != 0 && !fapi2Subset(algs, permitted) {
			v.fail(fapi1SectionAlgorithms, "the %s signing algorithms '%s' include one not permitted", signer.name, strings.Join(algs, "', '"))
		}
	}

	if jwt.IsKeyAlgorithmPermitted(ctx, config, string(jose.RSA1_5)) {
		v.fail(fapi1SectionEncryption, "the RSA1_5 algorithm must not be used, but EnableRSA15KeyManagement is set")
	}

	if algs := config.GetClientAssertionEncryptionAlgValues(ctx); slices.Contains(algs, string(jose.RSA1_5)) {
		v.fail(fapi1SectionEncryption, "the RSA1_5 algorithm must not be used, but the client assertion encryption algorithms are '%s'", strings.Join(algs, "', '"))
	}

	if algs := config.GetRequestObjectEncryptionAlgValues(ctx); slices.Contains(algs, string(jose.RSA1_5)) {
		v.fail(fapi1SectionEncryption, "the RSA1_5 algorithm must not be used, but the request object encryption algorithms are '%s'", strings.Join(algs, "', '"))
	}

	for _, target := range fapiCIBAResponseEncryptionTargets {
		if algs := config.GetResponseEncryptionAlgValues(ctx, target); slices.Contains(algs, string(jose.RSA1_5)) {
			v.fail(fapi1SectionEncryption, "the RSA1_5 algorithm must not be used, but the %s response encryption algorithms are '%s'", target, strings.Join(algs, "', '"))
		}
	}
}

func fapi1AuthMethods(profile oauth2.FAPI1SecurityProfile) []string {
	if profile == oauth2.FAPI1SecurityProfileAdvanced {
		return oauth2.FAPI1AdvancedClientAuthMethods
	}

	return append(slices.Clone(oauth2.FAPI1BaselineClientAuthMethods), consts.ClientAuthMethodNone)
}

func fapi1PermittedIntrospectionAuthMethods(methods, permitted []string) []string {
	if len(methods) == 0 {
		return append(slices.Clone(permitted), consts.AuthSchemeBearer, consts.AuthSchemeDPoP)
	}

	clients := slices.DeleteFunc(slices.Clone(methods), oauth2.IsAccessTokenTypeAuthMethod)
	if len(clients) == 0 {
		return methods
	}

	tokens := slices.DeleteFunc(slices.Clone(methods), func(method string) bool { return !oauth2.IsAccessTokenTypeAuthMethod(method) })

	return append(fapi2Permitted(clients, permitted), tokens...)
}
