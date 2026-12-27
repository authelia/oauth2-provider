// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"errors"
	"slices"
	"strings"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
)

// ApplyOAuth21Profile sets the options of config which The OAuth 2.1 Authorization Framework requires of an
// authorization server: PKCE enforced for every client with S256 only, the redirect URI security check applied to
// public clients, the RFC 9207 'iss' parameter, the issuer as the sole client assertion audience, 'client_secret_post'
// wherever another client secret method is accepted at the token endpoint, an authorization code lifetime of at most 10
// minutes, a TokenEntropy of at least 22 alphanumeric characters for generated client secrets, PKCE protected
// authorization code token requests which omit 'redirect_uri', and access tokens in the URI query ignored. A value
// already within the profile is kept.
//
// It also caps RefreshTokenMaximumLifespan, setting it when it is unset or negative, so a rotated refresh token never
// outlives the first refresh token of its grant, as Section 9.3.2 requires for browser-based applications, which the
// authorization server cannot tell apart from other public clients. The cap is RefreshTokenLifespan, the lifetime of
// that first refresh token, or its 30 day default when RefreshTokenLifespan is unset or never expires. The sessions must
// then implement oauth2.ExpiryDeadlineSetterSession, as the default sessions do.
//
// It does not set Issuer or register or remove handlers, so ValidateOAuth21Profile must still be called once the
// provider is composed.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18
func ApplyOAuth21Profile(config *oauth2.Config) {
	// ASVS v5.0.0-10.4.6: PKCE must be required for every use of the code grant, which this profile sets.
	config.EnforcePKCE = true
	// ASVS v5.0.0-10.4.6: PKCE must be required for every use of the code grant, so public clients are not exempted.
	config.AllowPublicClientsWithoutPKCE = false
	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted.
	config.EnablePKCEPlainChallengeMethod = false
	// ASVS v5.0.0-12.2.1: external connections must use TLS, so public clients are held to the redirect URI check.
	config.AllowInsecureRedirectURIForPublicClients = false
	// ASVS v5.0.0-10.2.2: clients need a defence against mix-up attacks, so the 'iss' authorization response parameter
	// is returned.
	config.DisableAuthorizationServerIdentification = false
	// ASVS v5.0.0-9.2.3: a token must be meant for this service, so a client assertion must have the issuer as its sole
	// audience.
	config.DisableClientAssertionIssuerAudience = false
	config.TokenRequestRedirectURIOptional = true
	// ASVS v5.0.0-14.2.1: the URL must not contain tokens, so an access token in the query is ignored.
	config.AccessTokenURIQueryParameterEnabled = false

	if config.AuthorizeCodeLifespan > oauth21MaximumAuthorizeCodeLifespan {
		// ASVS v5.0.0-10.4.3: an authorization code may last at most 10 minutes for Levels 1 and 2.
		config.AuthorizeCodeLifespan = oauth21MaximumAuthorizeCodeLifespan
	}

	if config.TokenEntropy < oauth21MinimumTokenEntropy {
		// ASVS v5.0.0-11.5.1: non-guessable values need at least 128 bits of entropy, so a smaller value is replaced by
		// the default.
		config.TokenEntropy = 0
	}

	maximum := oauth21DefaultRefreshTokenMaxLifespan

	if config.RefreshTokenLifespan > 0 {
		maximum = config.RefreshTokenLifespan
	}

	if config.RefreshTokenMaximumLifespan <= 0 || config.RefreshTokenMaximumLifespan > maximum {
		// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration also when they slide, which this profile sets.
		config.RefreshTokenMaximumLifespan = maximum
	}

	if oauth21AcceptsClientSecretWithoutPost(config.TokenEndpointAuthMethods) {
		config.TokenEndpointAuthMethods = append(config.TokenEndpointAuthMethods, consts.ClientAuthMethodClientSecretPost)
	}
}

// ValidateOAuth21Profile returns an error joining every way the configuration and the handlers registered with it fail
// the authorization server requirements of The OAuth 2.1 Authorization Framework which the configuration determines,
// or nil when it meets them. Call it once the provider is composed. Of the authorize endpoint handlers it recognizes
// only those of this library which can issue an access token in the authorization response, being the implicit grant
// and the OpenID Connect implicit and hybrid flows, not a custom handler doing so. PKCE support is required when the
// authorization code grant handler is registered, the refresh token maximum lifespan when the refresh token grant
// handler is, not exceeding the refresh token lifespan, and the TokenEntropy of generated client secrets when the client
// registration handler is.
//
// It does not check the clients, including their redirect URI comparison strategy, which must be exact string
// matching, their own lifespans, which ValidateOAuth21ProfileClient checks, PKCE, refresh token and 'redirect_uri'
// token request parameter policies, and whether they are browser-based applications. Nor does it check a custom
// RedirectSecureChecker.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18
func ValidateOAuth21Profile(ctx context.Context, config oauth2.Configurator) (err error) {
	v := &fapi2Violations{document: oauth21Document}

	v.oauth21Grants(ctx, config)
	v.oauth21ClientAuthentication(ctx, config)
	v.oauth21AuthorizationCode(ctx, config)
	v.oauth21RefreshTokens(ctx, config)

	return errors.Join(v.errs...)
}

func (v *fapi2Violations) oauth21Grants(ctx context.Context, config oauth2.Configurator) {
	// ASVS v5.0.0-14.2.1: the URL must not contain tokens, so accepting one in the query is reported.
	if p, ok := config.(oauth2.AccessTokenURIQueryParameterEnabledProvider); ok && p.GetAccessTokenURIQueryParameterEnabled(ctx) {
		v.fail(oauth21SectionBearerTokenRequests, "access tokens in the URI query must be ignored, but AccessTokenURIQueryParameterEnabled is set")
	}

	for _, h := range config.GetTokenEndpointHandlers(ctx) {
		// ASVS v5.0.0-10.4.4: the 'password' grant must no longer be used, so having its handler is reported.
		if _, ok := h.(*hoauth2.ResourceOwnerPasswordCredentialsGrantHandler); ok { //nolint:staticcheck
			v.fail(oauth21SectionDifferences, "the resource owner password credentials grant handler must not be registered, as RFC 9700 Section 2.4 forbids the grant")
		}
	}

	for _, h := range config.GetAuthorizeEndpointHandlers(ctx) {
		switch h.(type) {
		// ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the implicit flow must no longer be used, so having a handler of it is
		// reported.
		case *hoauth2.AuthorizeImplicitGrantTypeHandler, *openid.OpenIDConnectImplicitHandler, *openid.OpenIDConnectHybridHandler:
			v.fail(oauth21SectionImplicitGrant, "access tokens must not be issued in the authorization response, but the '%T' authorize endpoint handler is registered", h)
		}
	}
}

func (v *fapi2Violations) oauth21ClientAuthentication(ctx context.Context, config oauth2.Configurator) {
	if methods := oauth2.SupportedEndpointAuthMethods(ctx, config, oauth2.ClientAuthEndpointToken); oauth21AcceptsClientSecretWithoutPost(methods) {
		v.fail(oauth21SectionClientSecret, "the token endpoint accepts the client authentication methods '%s', but not '%s'", strings.Join(methods, "', '"), consts.ClientAuthMethodClientSecretPost)
	}

	// ASVS v5.0.0-9.2.3: a token must be meant for this service, so accepting other client assertion audiences is
	// reported.
	if config.GetDisableClientAssertionIssuerAudience(ctx) {
		v.fail(oauth21SectionClientAuthentication, "the issuer must be the sole client assertion audience, but DisableClientAssertionIssuerAudience is set")
	}

	if !registered[*rfc7591.ClientRegistrationHandler](config.GetRFC7591ClientRegistrationEndpointHandlers(ctx)) {
		return
	}

	// ASVS v5.0.0-11.5.1: a generated client secret needs at least 128 bits of entropy, so a smaller TokenEntropy is
	// reported.
	if entropy := config.GetTokenEntropy(ctx); entropy < oauth21MinimumTokenEntropy {
		v.fail(oauth21SectionCredentialsGuessing, "the client secrets the client registration handler generates must have a guessing probability of at most 2^-128, which needs a TokenEntropy of at least %d, but it is %d", oauth21MinimumTokenEntropy, entropy)
	}
}

func (v *fapi2Violations) oauth21AuthorizationCode(ctx context.Context, config oauth2.Configurator) {
	if registered[*hoauth2.AuthorizeExplicitGrantHandler](config.GetAuthorizeEndpointHandlers(ctx)) {
		v.pkce(ctx, config, oauth21SectionAuthorizationRequest, "PKCE must be supported")

		if p, ok := config.(oauth2.TokenRequestRedirectURIOptionalProvider); !ok || !p.GetTokenRequestRedirectURIOptional(ctx) {
			v.fail(oauth21SectionRedirectURIParameter, "token requests from OAuth 2.1 clients must be permitted to omit 'redirect_uri', but TokenRequestRedirectURIOptional is not set")
		}
	}

	// ASVS v5.0.0-10.4.6: PKCE must be required, so not enforcing it is reported.
	if !config.GetEnforcePKCE(ctx) {
		v.fail(oauth21SectionAuthorizationRequest, "PKCE must be enforced, but EnforcePKCE is not set")
	}

	// ASVS v5.0.0-10.4.6: PKCE must be required, so exempting public clients is reported.
	if config.GetAllowPublicClientsWithoutPKCE(ctx) {
		v.fail(oauth21SectionAuthorizationError, "requests from public clients without 'code_challenge' must be rejected, but AllowPublicClientsWithoutPKCE is set")
	}

	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted, so permitting it is reported.
	if config.GetEnablePKCEPlainChallengeMethod(ctx) {
		v.fail(oauth21SectionPKCEPlain, "the 'plain' code challenge method is forbidden, but EnablePKCEPlainChallengeMethod is set")
	}

	// ASVS v5.0.0-12.2.1: external connections must use TLS, so permitting insecure redirect URIs is reported.
	if config.GetAllowInsecureRedirectURIForPublicClients(ctx) {
		v.fail(oauth21SectionCommunicationSecurity, "redirect URIs other than loopback interface ones must use 'https', but AllowInsecureRedirectURIForPublicClients is set")
	}

	// ASVS v5.0.0-10.4.3: an authorization code may last at most 10 minutes for Levels 1 and 2, so a longer lifespan is
	// reported.
	if lifespan := config.GetAuthorizeCodeLifespan(ctx); lifespan > oauth21MaximumAuthorizeCodeLifespan {
		v.fail(oauth21SectionAuthorizationResponse, "the authorization code lifetime must be at most %s, but is %s", oauth21MaximumAuthorizeCodeLifespan, lifespan)
	}

	v.issParameter(ctx, config, oauth21SectionAuthorizationResponse, true)
}

func (v *fapi2Violations) oauth21RefreshTokens(ctx context.Context, config oauth2.Configurator) {
	if !registered[*hoauth2.RefreshTokenGrantHandler](config.GetTokenEndpointHandlers(ctx)) {
		return
	}

	maximum, lifespan := config.GetRefreshTokenMaximumLifespan(ctx), config.GetRefreshTokenLifespan(ctx)

	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration also when they slide, so not having one is
	// reported.
	switch {
	case maximum <= 0:
		v.fail(oauth21SectionBrowserRefreshTokens, "rotated refresh tokens must not outlive the first refresh token of the grant, but RefreshTokenMaximumLifespan is not set")
	case lifespan >= 0 && maximum > lifespan:
		v.fail(oauth21SectionBrowserRefreshTokens, "rotated refresh tokens must not outlive the first refresh token of the grant, but RefreshTokenMaximumLifespan %s exceeds the RefreshTokenLifespan %s", maximum, lifespan)
	}
}

// ValidateOAuth21ProfileClient returns an error joining every way the token lifespans of the client let a rotated
// refresh token outlive the first refresh token of its grant, or nil when they do not. Call it for each statically
// configured client of an authorization server held to The OAuth 2.1 Authorization Framework which is registered for
// the refresh token grant, once ValidateOAuth21Profile passes for the configuration. A rotated refresh token expires at
// the latest when the maximum lifespan the client or the configuration gives has passed since the grant, so that
// maximum must be set and must not exceed the lifespan of the first refresh token issued by any grant of the client.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-9.3.2
func ValidateOAuth21ProfileClient(ctx context.Context, config oauth2.Configurator, client oauth2.Client) (err error) {
	v := &fapi2Violations{document: oauth21Document}

	grants := client.GetGrantTypes()

	if !grants.Has(consts.GrantTypeRefreshToken) {
		return nil
	}

	maximum := oauth2.GetRefreshTokenMaximumLifespan(ctx, config, client)

	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, so a client without one is reported.
	if maximum <= 0 {
		v.fail(oauth21SectionBrowserRefreshTokens, "rotated refresh tokens of the client '%s' must not outlive the first refresh token of the grant, but its refresh token maximum lifespan is not set", client.GetID())

		return errors.Join(v.errs...)
	}

	for _, grant := range oauth21RefreshTokenIssuingGrants {
		if !grants.Has(string(grant)) {
			continue
		}

		// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, so a client whose rotated ones outlive the
		// first is reported.
		if lifespan := oauth2.GetEffectiveLifespan(client, grant, oauth2.RefreshToken, config.GetRefreshTokenLifespan(ctx)); lifespan >= 0 && maximum > lifespan {
			v.fail(oauth21SectionBrowserRefreshTokens, "rotated refresh tokens of the client '%s' must not outlive the first refresh token of the grant, but its refresh token maximum lifespan %s exceeds the lifespan %s of the refresh token its '%s' grant issues", client.GetID(), maximum, lifespan, grant)
		}
	}

	return errors.Join(v.errs...)
}

func oauth21AcceptsClientSecretWithoutPost(methods []string) bool {
	return !slices.Contains(methods, consts.ClientAuthMethodClientSecretPost) && slices.ContainsFunc(methods, func(method string) bool {
		return method == consts.ClientAuthMethodClientSecretBasic || method == consts.ClientAuthMethodClientSecretJWT
	})
}
