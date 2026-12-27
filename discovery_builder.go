// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/jwkset"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
)

// IDJAGIssuingHandler is optionally implemented by the handler which issues an Identity Assertion JWT Authorization
// Grant to report the JWS algorithms it can sign one with.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-7.1
type IDJAGIssuingHandler interface {
	// SigningAlgValuesSupported returns the JWS algorithms the handler can sign an ID-JAG with.
	SigningAlgValuesSupported(ctx context.Context) (algs []string)
}

// IdentityChainingHandler is optionally implemented by a token endpoint handler which issues a JWT authorization grant
// for an authorization server in another trust domain to report the 'requested_token_type' values which request one.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-3
type IdentityChainingHandler interface {
	// IdentityChainingRequestedTokenTypesSupported returns the token type identifiers which request a JWT authorization
	// grant.
	IdentityChainingRequestedTokenTypesSupported(ctx context.Context) (types []string)
}

type registrationTokenIntrospectorMarker interface {
	IsRegistrationTokenIntrospector()
}

type mutualTLSMarker interface {
	IsRFC8705MutualTLSHandler()
}

type dpopMarker interface {
	IsRFC9449DPoPHandler()
}

type idjagRedeemMarker interface {
	IsIDJAGRedeemHandler()
}

type cibaEndpointMarker interface {
	IsCIBAEndpointHandler()
}

// NewOAuth2AuthorizationServerMetadata builds the OAuth 2.0 Authorization Server Metadata document from the registered
// handlers and the Configurator. An extension whose feature is disabled is omitted. It returns an error when the
// 'issuer' member is missing or is not an https URL without a query or fragment, when the 'response_types_supported'
// member is missing, when the 'authorization_endpoint' or 'token_endpoint' member is missing but a supported grant type
// requires it, or when a JWT client authentication method is listed without its signing algorithms. The same required
// members are checked again after the DiscoveryMetadataHooks run, and a hook must not change the 'issuer'.
//
// The OpenID Federation members are published when the OpenIDFederationConfigProvider returns a client registration
// type, and an error is returned when its other values, or the FederationRegistration of the EndpointURLs, do not
// meet the requirements described there.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.4
func (f *Fosite) NewOAuth2AuthorizationServerMetadata(ctx context.Context) (metadata *OAuth2AuthorizationServerMetadata, err error) {
	if metadata, err = f.newOAuth2AuthorizationServerMetadata(ctx, newDiscoveryCapabilities(ctx, f.Config)); err != nil {
		return nil, err
	}

	wrapper := &OpenIDConnectProviderMetadata{OAuth2AuthorizationServerMetadata: *metadata}

	if err = f.finalizeDiscoveryMetadata(ctx, wrapper, &wrapper.OAuth2AuthorizationServerMetadata, &wrapper.SignedMetadata, false); err != nil {
		return nil, err
	}

	return &wrapper.OAuth2AuthorizationServerMetadata, nil
}

// newOAuth2AuthorizationServerMetadata builds the OAuth 2.0 Authorization Server Metadata document before the
// DiscoveryMetadataHooks run and before it is signed.
//
//nolint:gocyclo
func (f *Fosite) newOAuth2AuthorizationServerMetadata(ctx context.Context, capabilities *discoveryCapabilities) (metadata *OAuth2AuthorizationServerMetadata, err error) {
	config := f.Config

	issuer := config.GetIssuer(ctx)
	if err = validateDiscoveryIssuer(issuer); err != nil {
		return nil, err
	}

	urls := config.GetEndpointURLs(ctx)

	metadata = &OAuth2AuthorizationServerMetadata{
		Issuer:                            issuer,
		JWKSURI:                           urls.JWKS,
		ScopesSupported:                   supportedScopes(ctx, config, capabilities),
		ResponseTypesSupported:            capabilities.responseTypes,
		ResponseModesSupported:            SupportedResponseModes(ctx, config),
		GrantTypesSupported:               capabilities.grantTypes,
		TokenEndpointAuthMethodsSupported: SupportedTokenEndpointAuthMethods(ctx, config),
		ServiceDocumentation:              config.GetServiceDocumentation(ctx),
		UILocalesSupported:                slices.Clone(config.GetUILocalesSupported(ctx)),
		OPPolicyURI:                       config.GetOPPolicyURI(ctx),
		OPTOSURI:                          config.GetOPTOSURI(ctx),
		CodeChallengeMethodsSupported:     SupportedCodeChallengeMethods(ctx, config),
	}

	if isRFC9470StepUpAuthenticationEnabled(ctx, config) {
		metadata.ACRValuesSupported = slices.Clone(config.GetACRValuesSupported(ctx))
	}

	if len(config.GetAuthorizeEndpointHandlers(ctx)) != 0 {
		metadata.AuthorizationEndpoint = urls.Authorization
	}

	if len(config.GetTokenEndpointHandlers(ctx)) != 0 {
		metadata.TokenEndpoint = urls.Token
	}

	if len(config.GetRevocationHandlers(ctx)) != 0 {
		metadata.RevocationEndpoint = urls.Revocation
	}

	if err = validateOAuth2AuthorizationServerMetadataRequired(metadata); err != nil {
		return nil, err
	}

	if f.hasPublicTokenIntrospector(ctx) {
		metadata.IntrospectionEndpoint = urls.Introspection
	}

	if len(config.GetRFC7591ClientRegistrationEndpointHandlers(ctx)) != 0 {
		metadata.RegistrationEndpoint = config.GetRFC7591ClientRegistrationEndpointURL(ctx)
	}

	if err = validateConfiguredEndpointAuthMethods(ctx, config, metadata); err != nil {
		return nil, err
	}

	if slices.ContainsFunc(metadata.TokenEndpointAuthMethodsSupported, isJWTClientAuthMethod) {
		metadata.TokenEndpointAuthSigningAlgValuesSupported = withoutNone(permittedSigningAlgValues(ctx, config, config.GetClientAssertionSigningAlgValues(ctx)))

		if len(metadata.TokenEndpointAuthSigningAlgValuesSupported) == 0 {
			return nil, errors.New("the authorization server metadata lists a JWT client authentication method in 'token_endpoint_auth_methods_supported' but no 'token_endpoint_auth_signing_alg_values_supported'")
		}
	}

	if metadata.RevocationEndpoint != "" {
		// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
		metadata.RevocationEndpointAuthMethodsSupported = SupportedEndpointAuthMethods(ctx, config, ClientAuthEndpointRevocation)

		if metadata.RevocationEndpointAuthSigningAlgValuesSupported, err = endpointAuthSigningAlgValues(ctx, config, ClientAuthEndpointRevocation, consts.DiscoveryRevocationEndpointAuthMethodsSupported, consts.DiscoveryRevocationEndpointAuthSigningAlgValuesSupported); err != nil {
			return nil, err
		}
	}

	if metadata.IntrospectionEndpoint != "" {
		metadata.IntrospectionEndpointAuthMethodsSupported = slices.Clone(config.GetIntrospectionEndpointAuthMethods(ctx))

		if metadata.IntrospectionEndpointAuthSigningAlgValuesSupported, err = endpointAuthSigningAlgValues(ctx, config, ClientAuthEndpointIntrospection, consts.DiscoveryIntrospectionEndpointAuthMethodsSupported, consts.DiscoveryIntrospectionEndpointAuthSigningAlgValuesSupported); err != nil {
			return nil, err
		}
	}

	metadata.RFC8628DeviceAuthorizationMetadata = f.rfc8628Metadata(ctx, urls)
	metadata.RFC9101JWTSecuredAuthorizationRequestMetadata = f.rfc9101Metadata(ctx)
	metadata.RFC9126PushedAuthorizationRequestMetadata = f.rfc9126Metadata(ctx, urls)
	metadata.RFC8705MutualTLSMetadata = f.rfc8705Metadata(ctx, urls, oauth2AdvertisedEndpoints(metadata))
	metadata.RFC9207AuthorizationServerIssuerIdentificationMetadata = f.rfc9207Metadata(ctx)
	metadata.RFC9396RichAuthorizationRequestsMetadata = f.rfc9396Metadata(ctx)
	metadata.RFC9449DPoPMetadata = f.rfc9449Metadata(ctx)
	metadata.DraftAttestationBasedClientAuthMetadata = f.attestationBasedClientAuthMetadata(ctx)
	metadata.RFC9701JWTIntrospectionResponseMetadata = f.rfc9701Metadata(ctx)
	metadata.RFC9728ProtectedResourceMetadata = f.rfc9728Metadata(ctx)
	metadata.OpenIDConnectJARMMetadata = f.jarmMetadata(ctx)
	metadata.OpenID4VCIMetadata = f.openID4VCIMetadata(ctx, capabilities.grantTypes)
	metadata.OpenIDGrantManagementMetadata = f.grantManagementMetadata(ctx)
	metadata.DraftClientIDMetadataDocumentMetadata = f.cimdMetadata(ctx)
	metadata.DraftIdentityChainingMetadata = f.identityChainingMetadata(ctx, capabilities.grantTypes)
	metadata.DraftIDJAGMetadata = f.idjagMetadata(ctx)
	metadata.DraftRefreshTokenExpirationMetadata = f.refreshTokenExpirationMetadata(ctx, capabilities.grantTypes)
	metadata.DraftStatusListMetadata = f.statusListMetadata(ctx)

	if metadata.OpenIDFederationMetadata, err = f.openIDFederationMetadata(ctx, urls); err != nil {
		return nil, err
	}

	return metadata, nil
}

// NewOpenIDConnectProviderMetadata builds the OpenID Provider Metadata document from the OAuth 2.0 Authorization Server
// Metadata, the registered handlers and the Configurator. An extension whose feature is disabled is omitted. In
// addition to the errors of NewOAuth2AuthorizationServerMetadata, it returns an error when no OpenID Connect handler is
// registered, when the 'jwks_uri' or 'subject_types_supported' member is missing, or when the
// 'id_token_signing_alg_values_supported' member is missing or does not include 'RS256', unless a security profile holds the
// whole server to other algorithms.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (f *Fosite) NewOpenIDConnectProviderMetadata(ctx context.Context) (metadata *OpenIDConnectProviderMetadata, err error) {
	if metadata, err = f.newOpenIDConnectProviderMetadata(ctx); err != nil {
		return nil, err
	}

	if err = f.finalizeDiscoveryMetadata(ctx, metadata, metadata, &metadata.SignedMetadata, true); err != nil {
		return nil, err
	}

	return metadata, nil
}

// newOpenIDConnectProviderMetadata builds the OpenID Provider Metadata document before the DiscoveryMetadataHooks run
// and before it is signed. It always carries 'acr_values_supported', unlike the OAuth 2.0 document.
func (f *Fosite) newOpenIDConnectProviderMetadata(ctx context.Context) (metadata *OpenIDConnectProviderMetadata, err error) {
	config := f.Config

	capabilities := newDiscoveryCapabilities(ctx, config)

	if !capabilities.openIDConnect {
		return nil, ErrDiscoveryOpenIDConnectNotRegistered
	}

	var base *OAuth2AuthorizationServerMetadata

	if base, err = f.newOAuth2AuthorizationServerMetadata(ctx, capabilities); err != nil {
		return nil, err
	}

	if base.JWKSURI == "" {
		return nil, errors.New("the openid provider metadata requires a 'jwks_uri'")
	}

	algs := SupportedIDTokenSignedResponseAlgValues(ctx, config)
	if len(algs) == 0 {
		return nil, errors.New("the openid provider metadata requires 'id_token_signing_alg_values_supported' but the id token issuer has no signing keys")
	}

	// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may be used. Those the security profile does not permit are not
	// advertised.
	if algs = permittedSigningAlgValues(ctx, config, algs); len(algs) == 0 {
		return nil, errors.New("the openid provider metadata requires 'id_token_signing_alg_values_supported' but the id token issuer has no signing key with an algorithm the security profile permits")
	}

	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms may be used, which excludes
	// RSASSA-PKCS1-v1_5. OpenID Connect Discovery requires RS256, so a key for it is required unless a security profile
	// restricts the algorithms.
	if !slices.Contains(algs, string(jose.RS256)) && !IsSecurityProfileRestrictingSigningAlgValues(ctx, config) {
		return nil, errors.New("the openid provider metadata requires 'id_token_signing_alg_values_supported' to include 'RS256' but the id token issuer has no 'RS256' signing key")
	}

	subjectTypes := config.GetSubjectTypesSupported(ctx)
	if len(subjectTypes) == 0 {
		return nil, errors.New("the openid provider metadata requires 'subject_types_supported' but none are configured")
	}

	urls := config.GetEndpointURLs(ctx)

	metadata = &OpenIDConnectProviderMetadata{
		OAuth2AuthorizationServerMetadata:    *base,
		UserinfoEndpoint:                     urls.UserInfo,
		SubjectTypesSupported:                slices.Clone(subjectTypes),
		IDTokenSigningAlgValuesSupported:     algs,
		IDTokenEncryptionAlgValuesSupported:  slices.Clone(config.GetResponseEncryptionAlgValues(ctx, ResponseEncryptionTargetIDToken)),
		IDTokenEncryptionEncValuesSupported:  slices.Clone(config.GetResponseEncryptionEncValues(ctx, ResponseEncryptionTargetIDToken)),
		UserinfoSigningAlgValuesSupported:    permittedSigningAlgValues(ctx, config, SupportedUserinfoSignedResponseAlgValues(ctx, config)),
		UserinfoEncryptionAlgValuesSupported: slices.Clone(config.GetResponseEncryptionAlgValues(ctx, ResponseEncryptionTargetUserInfo)),
		UserinfoEncryptionEncValuesSupported: slices.Clone(config.GetResponseEncryptionEncValues(ctx, ResponseEncryptionTargetUserInfo)),
		DisplayValuesSupported:               slices.Clone(config.GetDisplayValuesSupported(ctx)),
		ClaimTypesSupported:                  slices.Clone(config.GetClaimTypesSupported(ctx)),
		ClaimsSupported:                      supportedClaims(ctx, config, capabilities.openIDConnect),
		ClaimsLocalesSupported:               slices.Clone(config.GetClaimsLocalesSupported(ctx)),
		ClaimsParameterSupported:             isClaimsParameterEnforced(ctx, config),
		RequestParameterSupported:            true,
		RequestURIParameterSupported:         new(true),
		RequireRequestURIRegistration:        true,
	}

	metadata.ACRValuesSupported = slices.Clone(config.GetACRValuesSupported(ctx))
	metadata.OpenIDConnectRPInitiatedLogoutMetadata = rpInitiatedLogoutMetadata(urls)
	metadata.OpenIDConnectBackChannelLogoutMetadata = f.backChannelLogoutMetadata(ctx)
	metadata.OpenIDConnectFrontChannelLogoutMetadata = f.frontChannelLogoutMetadata(ctx)

	if metadata.OpenIDConnectSessionManagementMetadata, err = sessionManagementMetadata(urls); err != nil {
		return nil, err
	}

	metadata.OpenIDConnectPromptCreateMetadata = f.promptCreateMetadata(ctx)
	metadata.OpenIDConnectCIBAMetadata = f.cibaMetadata(ctx, urls)
	metadata.RFC8705MutualTLSMetadata = f.rfc8705Metadata(ctx, urls, openIDConnectAdvertisedEndpoints(metadata))

	return metadata, nil
}

func (f *Fosite) finalizeDiscoveryMetadata(ctx context.Context, metadata *OpenIDConnectProviderMetadata, document any, signed *string, openid bool) (err error) {
	hooks := f.Config.GetDiscoveryMetadataHooks(ctx)

	for _, hook := range hooks {
		if err = hook.HandleDiscoveryMetadata(ctx, metadata); err != nil {
			return fmt.Errorf("the discovery metadata hook failed: %w", err)
		}
	}

	if len(hooks) != 0 {
		// ASVS v5.0.0-2.2.3: Combined values must be consistent. The metadata is validated again after the hooks have
		// changed it.
		if err = validateDiscoveryMetadataRequired(f.Config.GetIssuer(ctx), metadata, openid, IsSecurityProfileRestrictingSigningAlgValues(ctx, f.Config)); err != nil {
			return fmt.Errorf("the discovery metadata hooks produced invalid metadata: %w", err)
		}
	}

	strategy := f.Config.GetDiscoveryMetadataSigningStrategy(ctx)
	if strategy == nil {
		return nil
	}

	*signed = ""

	*signed, err = signMetadataDocument(ctx, strategy, document, "discovery metadata", metadata.Issuer, SecurityProfileSigningAlgValues(ctx, f.Config, nil))

	return err
}

func signMetadataDocument(ctx context.Context, strategy jwt.Strategy, document any, name, issuer string, permitted []string) (signed string, err error) {
	var raw []byte

	if raw, err = json.Marshal(document); err != nil {
		return "", fmt.Errorf("unable to marshal the %s for signing: %w", name, err)
	}

	claims := jwt.MapClaims{}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(&claims); err != nil {
		return "", fmt.Errorf("unable to prepare the %s for signing: %w", name, err)
	}

	delete(claims, consts.DiscoverySignedMetadata)

	claims[consts.ClaimIssuer] = issuer

	algs := strategy.SigningAlgValues(ctx)

	// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may sign. Those the security profile does not permit are removed.
	if permitted != nil {
		algs = slices.DeleteFunc(slices.Clone(algs), func(alg string) bool { return !slices.Contains(permitted, alg) })
	}

	var alg string

	switch {
	case len(algs) == 0 && permitted != nil:
		return "", fmt.Errorf("unable to sign the %s: the signing strategy has no signing algorithm the security profile permits", name)
	case len(algs) == 0:
		return "", fmt.Errorf("unable to sign the %s: the signing strategy has no signing algorithms", name)
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms may be used, which excludes
	// RSASSA-PKCS1-v1_5. RS256 is preferred for compatibility when there is a key for it. A security profile which does
	// not permit it prevents this.
	case slices.Contains(algs, string(jose.RS256)):
		alg = string(jose.RS256)
	default:
		alg = slices.Sorted(slices.Values(algs))[0]
	}

	if signed, _, err = strategy.Encode(ctx, claims, jwt.WithIssuerSigningAlg(alg)); err != nil {
		return "", fmt.Errorf("unable to sign the %s: %w", name, err)
	}

	return signed, nil
}

func rpInitiatedLogoutMetadata(urls EndpointURLs) *OpenIDConnectRPInitiatedLogoutMetadata {
	if urls.EndSession == "" {
		return nil
	}

	return &OpenIDConnectRPInitiatedLogoutMetadata{
		EndSessionEndpoint: urls.EndSession,
	}
}

// See: https://openid.net/specs/openid-connect-session-1_0.html#OPMetadata
func sessionManagementMetadata(urls EndpointURLs) (metadata *OpenIDConnectSessionManagementMetadata, err error) {
	if urls.CheckSessionIFrame == "" {
		return nil, nil
	}

	// ASVS v5.0.0-12.2.1: External services must use TLS. The endpoint must be an https URL.
	if uri, perr := url.Parse(urls.CheckSessionIFrame); perr != nil || uri.Scheme != consts.SchemeHTTPS || uri.Hostname() == "" {
		return nil, fmt.Errorf("the openid provider metadata requires the 'check_session_iframe' value '%s' to be an absolute 'https' URL", urls.CheckSessionIFrame)
	}

	return &OpenIDConnectSessionManagementMetadata{
		CheckSessionIFrame: urls.CheckSessionIFrame,
	}, nil
}

func (f *Fosite) backChannelLogoutMetadata(ctx context.Context) *OpenIDConnectBackChannelLogoutMetadata {
	if f.Config.GetBackChannelLogoutTokenStrategy(ctx) == nil {
		return nil
	}

	return &OpenIDConnectBackChannelLogoutMetadata{
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
	}
}

func (f *Fosite) frontChannelLogoutMetadata(ctx context.Context) *OpenIDConnectFrontChannelLogoutMetadata {
	provider, ok := f.Config.(FrontChannelLogoutProvider)
	if !ok || !provider.GetFrontChannelLogoutEnabled(ctx) {
		return nil
	}

	return &OpenIDConnectFrontChannelLogoutMetadata{
		FrontChannelLogoutSupported:        true,
		FrontChannelLogoutSessionSupported: true,
	}
}

func (f *Fosite) promptCreateMetadata(ctx context.Context) *OpenIDConnectPromptCreateMetadata {
	prompts := sortedUnique(SupportedPromptValues(ctx, f.Config))
	if len(prompts) == 0 {
		return nil
	}

	return &OpenIDConnectPromptCreateMetadata{
		PromptValuesSupported: prompts,
	}
}

// cibaMetadata advertises the OpenID Connect CIBA backchannel authentication endpoint when the ciba.EndpointHandler is
// registered. An empty 'backchannel_authentication_request_signing_alg_values_supported' is omitted, which means
// signed authentication requests are not supported.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.3
func (f *Fosite) cibaMetadata(ctx context.Context, urls EndpointURLs) *OpenIDConnectCIBAMetadata {
	if urls.BackChannelAuthentication == "" {
		return nil
	}

	if !slices.ContainsFunc(f.Config.GetBackChannelAuthenticationEndpointHandlers(ctx), func(h BackChannelAuthenticationEndpointHandler) bool {
		_, ok := h.(cibaEndpointMarker)

		return ok
	}) {
		return nil
	}

	return &OpenIDConnectCIBAMetadata{
		BackChannelTokenDeliveryModesSupported:                    slices.Clone(f.Config.GetCIBATokenDeliveryModes(ctx)),
		BackChannelAuthenticationEndpoint:                         urls.BackChannelAuthentication,
		BackChannelAuthenticationRequestSigningAlgValuesSupported: permittedSigningAlgValues(ctx, f.Config, f.Config.GetCIBARequestSigningAlgValues(ctx)),
		BackChannelUserCodeParameterSupported:                     f.Config.GetCIBAUserCodeSupported(ctx),
		BackChannelEndpointLoginHintTokenTypesSupported:           slices.Clone(f.Config.GetCIBALoginHintTokenTypes(ctx)),
	}
}

// openID4VCIMetadata advertises anonymous access to the pre-authorized code grant when the grant is served and the
// Credential Issuer permits it.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.3
func (f *Fosite) openID4VCIMetadata(ctx context.Context, grantTypes []string) *OpenID4VCIMetadata {
	provider, ok := f.Config.(CredentialIssuerConfigProvider)
	if !ok || !slices.Contains(grantTypes, consts.GrantTypeOAuthPreAuthorizedCode) {
		return nil
	}

	config := provider.GetCredentialIssuerConfig(ctx)
	if config == nil || !config.PreAuthorizedCode || !config.PreAuthorizedAnonymousAccess {
		return nil
	}

	return &OpenID4VCIMetadata{PreAuthorizedGrantAnonymousAccessSupported: true}
}

func (f *Fosite) grantManagementMetadata(ctx context.Context) *OpenIDGrantManagementMetadata {
	provider, ok := f.Config.(GrantManagementConfigProvider)
	if !ok {
		return nil
	}

	config := provider.GetGrantManagementConfig(ctx)
	if config == nil || !IsGrantManagementEnabled(ctx, f.Config) {
		return nil
	}

	metadata := &OpenIDGrantManagementMetadata{
		GrantManagementEndpoint:       config.Endpoint,
		GrantManagementActionRequired: config.ActionRequired,
	}

	for _, action := range config.Actions {
		metadata.GrantManagementActionsSupported = append(metadata.GrantManagementActionsSupported, string(action))
	}

	return metadata
}

func (f *Fosite) hasPublicTokenIntrospector(ctx context.Context) bool {
	for _, h := range f.Config.GetTokenIntrospectionHandlers(ctx) {
		if _, ok := h.(registrationTokenIntrospectorMarker); !ok {
			return true
		}
	}

	return false
}

func (f *Fosite) rfc8628Metadata(ctx context.Context, urls EndpointURLs) *RFC8628DeviceAuthorizationMetadata {
	if urls.DeviceAuthorization == "" || len(f.Config.GetRFC8628DeviceAuthorizeEndpointHandlers(ctx)) == 0 {
		return nil
	}

	return &RFC8628DeviceAuthorizationMetadata{
		DeviceAuthorizationEndpoint: urls.DeviceAuthorization,
	}
}

// rfc8705Metadata advertises certificate-bound access tokens when the RFC 8705 handler is registered, and the mutual
// TLS endpoint aliases whenever mutual TLS is enabled, as they apply to mutual TLS client authentication as well as to
// certificate-bound tokens. An alias is advertised only for an endpoint the document advertises.
//
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-5
func (f *Fosite) rfc8705Metadata(ctx context.Context, urls EndpointURLs, advertised RFC8705MutualTLSEndpointAliases) *RFC8705MutualTLSMetadata {
	if !f.Config.GetMTLSEnabled(ctx) {
		return nil
	}

	metadata := &RFC8705MutualTLSMetadata{
		TLSClientCertificateBoundAccessTokens: hasMarker[mutualTLSMarker](ctx, f.Config),
	}

	if aliases := advertisedMutualTLSAliases(urls.MutualTLSAliases, advertised); aliases != (RFC8705MutualTLSEndpointAliases{}) {
		metadata.MutualTLSEndpointAliases = &aliases
	}

	if !metadata.TLSClientCertificateBoundAccessTokens && metadata.MutualTLSEndpointAliases == nil {
		return nil
	}

	return metadata
}

func oauth2AdvertisedEndpoints(metadata *OAuth2AuthorizationServerMetadata) (endpoints RFC8705MutualTLSEndpointAliases) {
	endpoints = RFC8705MutualTLSEndpointAliases{
		Token:         metadata.TokenEndpoint,
		Revocation:    metadata.RevocationEndpoint,
		Introspection: metadata.IntrospectionEndpoint,
		Registration:  metadata.RegistrationEndpoint,
	}

	if metadata.RFC8628DeviceAuthorizationMetadata != nil {
		endpoints.DeviceAuthorization = metadata.DeviceAuthorizationEndpoint
	}

	if metadata.RFC9126PushedAuthorizationRequestMetadata != nil {
		endpoints.PushedAuthorizationRequest = metadata.PushedAuthorizationRequestEndpoint
	}

	return endpoints
}

func openIDConnectAdvertisedEndpoints(metadata *OpenIDConnectProviderMetadata) (endpoints RFC8705MutualTLSEndpointAliases) {
	endpoints = oauth2AdvertisedEndpoints(&metadata.OAuth2AuthorizationServerMetadata)
	endpoints.UserInfo = metadata.UserinfoEndpoint

	if metadata.OpenIDConnectRPInitiatedLogoutMetadata != nil {
		endpoints.EndSession = metadata.EndSessionEndpoint
	}

	if metadata.OpenIDConnectCIBAMetadata != nil {
		endpoints.BackChannelAuthentication = metadata.BackChannelAuthenticationEndpoint
	}

	return endpoints
}

func advertisedMutualTLSAliases(aliases, advertised RFC8705MutualTLSEndpointAliases) RFC8705MutualTLSEndpointAliases {
	keep := func(alias, endpoint string) string {
		if endpoint == "" {
			return ""
		}

		return alias
	}

	return RFC8705MutualTLSEndpointAliases{
		Token:                      keep(aliases.Token, advertised.Token),
		Revocation:                 keep(aliases.Revocation, advertised.Revocation),
		Introspection:              keep(aliases.Introspection, advertised.Introspection),
		DeviceAuthorization:        keep(aliases.DeviceAuthorization, advertised.DeviceAuthorization),
		PushedAuthorizationRequest: keep(aliases.PushedAuthorizationRequest, advertised.PushedAuthorizationRequest),
		UserInfo:                   keep(aliases.UserInfo, advertised.UserInfo),
		Registration:               keep(aliases.Registration, advertised.Registration),
		EndSession:                 keep(aliases.EndSession, advertised.EndSession),
		BackChannelAuthentication:  keep(aliases.BackChannelAuthentication, advertised.BackChannelAuthentication),
	}
}

func (f *Fosite) rfc9101Metadata(ctx context.Context) *RFC9101JWTSecuredAuthorizationRequestMetadata {
	return &RFC9101JWTSecuredAuthorizationRequestMetadata{
		RequestObjectSigningAlgValuesSupported:    permittedSigningAlgValues(ctx, f.Config, SupportedRequestObjectSigningAlgValues(ctx, f.Config)),
		RequestObjectEncryptionAlgValuesSupported: slices.Clone(f.Config.GetRequestObjectEncryptionAlgValues(ctx)),
		RequestObjectEncryptionEncValuesSupported: slices.Clone(f.Config.GetRequestObjectEncryptionEncValues(ctx)),
		RequireSignedRequestObject:                f.Config.GetRequireSignedRequestObject(ctx),
	}
}

func (f *Fosite) rfc9126Metadata(ctx context.Context, urls EndpointURLs) *RFC9126PushedAuthorizationRequestMetadata {
	if urls.PushedAuthorizationRequest == "" || len(f.Config.GetPushedAuthorizeEndpointHandlers(ctx)) == 0 {
		return nil
	}

	return &RFC9126PushedAuthorizationRequestMetadata{
		PushedAuthorizationRequestEndpoint: urls.PushedAuthorizationRequest,
		RequirePushedAuthorizationRequests: f.Config.GetRequirePushedAuthorizationRequests(ctx),
	}
}

func (f *Fosite) rfc9207Metadata(ctx context.Context) *RFC9207AuthorizationServerIssuerIdentificationMetadata {
	provider, ok := f.Config.(ResponseModeParameterHandlerProvider)
	// See: https://datatracker.ietf.org/doc/html/rfc9207#section-3
	if !ok || !f.Config.GetAuthorizationServerIdentificationEnabled(ctx) || f.Config.GetIssuer(ctx) == "" {
		return nil
	}

	for _, h := range provider.GetResponseModeParameterHandlers(ctx) {
		if _, ok := h.(*RFC9207ResponseModeParameterHandler); ok {
			return &RFC9207AuthorizationServerIssuerIdentificationMetadata{
				AuthorizationResponseISSParameterSupported: true,
			}
		}
	}

	return nil
}

func (f *Fosite) rfc9396Metadata(ctx context.Context) *RFC9396RichAuthorizationRequestsMetadata {
	handlers := f.Config.GetAuthorizationDetailsTypeHandlers(ctx)
	if len(handlers) == 0 {
		return nil
	}

	if !slices.ContainsFunc(f.Config.GetTokenEndpointHandlers(ctx), func(h TokenEndpointHandler) bool {
		_, ok := h.(AuthorizationDetailsTokenEndpointHandler)

		return ok
	}) {
		return nil
	}

	types := make([]string, 0, len(handlers))

	for t := range handlers {
		types = append(types, t)
	}

	return &RFC9396RichAuthorizationRequestsMetadata{
		AuthorizationDetailsTypesSupported: sortedUnique(types),
	}
}

func (f *Fosite) rfc9449Metadata(ctx context.Context) *RFC9449DPoPMetadata {
	if !f.Config.GetDPoPEnabled(ctx) || !hasMarker[dpopMarker](ctx, f.Config) {
		return nil
	}

	return &RFC9449DPoPMetadata{
		DPoPSigningAlgValuesSupported: permittedSigningAlgValues(ctx, f.Config, f.Config.GetDPoPAllowedJWSAlgorithms(ctx)),
	}
}

// statusListMetadata advertises the Status List Aggregation endpoint when it is configured and the status
// configuration is valid. Token Status List Section 9.1.
func (f *Fosite) statusListMetadata(ctx context.Context) *DraftStatusListMetadata {
	provider, ok := f.Config.(CredentialIssuerConfigProvider)
	if !ok {
		return nil
	}

	config := provider.GetCredentialIssuerConfig(ctx)
	if config == nil || config.Status == nil || config.Status.AggregationEndpoint == "" || validateCredentialIssuerStatus(config) != nil {
		return nil
	}

	return &DraftStatusListMetadata{StatusListAggregationEndpoint: config.Status.AggregationEndpoint}
}

// attestationBasedClientAuthMetadata advertises the algorithms a security profile permits and the challenge endpoint.
// The DPoP combined mode is never supported, so 'client_attestation_pop_methods_supported' is omitted. Draft 12
// Section 10.1.
func (f *Fosite) attestationBasedClientAuthMetadata(ctx context.Context) *DraftAttestationBasedClientAuthMetadata {
	config := getClientAttestationConfig(ctx, f.Config)
	if config == nil {
		return nil
	}

	return &DraftAttestationBasedClientAuthMetadata{
		ChallengeEndpoint:                             config.ChallengeEndpoint,
		ClientAttestationSigningAlgValuesSupported:    f.attestationSigningAlgValues(ctx, config.getSigningAlgs()),
		ClientAttestationPoPSigningAlgValuesSupported: f.attestationSigningAlgValues(ctx, config.getPoPSigningAlgs()),
	}
}

func (f *Fosite) attestationSigningAlgValues(ctx context.Context, algs []jose.SignatureAlgorithm) []string {
	return (&DefaultClientAuthenticationStrategy{Config: f.Config}).clientAttestationSigningAlgValues(ctx, nil, algs)
}

func (f *Fosite) rfc9701Metadata(ctx context.Context) *RFC9701JWTIntrospectionResponseMetadata {
	strategy := f.Config.GetIntrospectionJWTResponseStrategy(ctx)
	if strategy == nil {
		return nil
	}

	return &RFC9701JWTIntrospectionResponseMetadata{
		IntrospectionSigningAlgValuesSupported:    permittedSigningAlgValues(ctx, f.Config, SupportedIntrospectionSignedResponseAlgValues(ctx, f.Config)),
		IntrospectionEncryptionAlgValuesSupported: slices.Clone(f.Config.GetResponseEncryptionAlgValues(ctx, ResponseEncryptionTargetIntrospection)),
		IntrospectionEncryptionEncValuesSupported: slices.Clone(f.Config.GetResponseEncryptionEncValues(ctx, ResponseEncryptionTargetIntrospection)),
	}
}

func (f *Fosite) rfc9728Metadata(ctx context.Context) *RFC9728ProtectedResourceMetadata {
	provider, ok := f.Config.(ProtectedResourcesProvider)
	if !ok {
		return nil
	}

	resources := sortedUnique(provider.GetProtectedResources(ctx))
	if len(resources) == 0 {
		return nil
	}

	return &RFC9728ProtectedResourceMetadata{
		ProtectedResources: resources,
	}
}

func (f *Fosite) jarmMetadata(ctx context.Context) *OpenIDConnectJARMMetadata {
	strategy := f.Config.GetJWTSecuredAuthorizeResponseModeStrategy(ctx)
	if strategy == nil {
		return nil
	}

	return &OpenIDConnectJARMMetadata{
		AuthorizationSigningAlgValuesSupported:    permittedSigningAlgValues(ctx, f.Config, SupportedAuthorizationSignedResponseAlgValues(ctx, f.Config)),
		AuthorizationEncryptionAlgValuesSupported: slices.Clone(f.Config.GetResponseEncryptionAlgValues(ctx, ResponseEncryptionTargetAuthorization)),
		AuthorizationEncryptionEncValuesSupported: slices.Clone(f.Config.GetResponseEncryptionEncValues(ctx, ResponseEncryptionTargetAuthorization)),
	}
}

// cimdMetadata advertises Client ID Metadata Document support only when GetClient resolves one: a resolver is
// configured and the RFC 9207 'iss' parameter the authorization response must include is sent.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-7
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-8
func (f *Fosite) cimdMetadata(ctx context.Context) *DraftClientIDMetadataDocumentMetadata {
	provider, ok := f.Config.(ClientIDMetadataDocumentConfigProvider)
	if !ok || provider.GetClientIDMetadataDocumentResolver(ctx) == nil || getAuthorizationServerIdentificationIssuer(ctx, f.Config) == "" {
		return nil
	}

	return &DraftClientIDMetadataDocumentMetadata{
		ClientIDMetadataDocumentSupported: true,
	}
}

func (f *Fosite) identityChainingMetadata(ctx context.Context, grantTypes []string) *DraftIdentityChainingMetadata {
	if !slices.Contains(grantTypes, consts.GrantTypeOAuthTokenExchange) {
		return nil
	}

	var types []string

	for _, h := range f.Config.GetTokenEndpointHandlers(ctx) {
		if handler, ok := h.(IdentityChainingHandler); ok {
			types = append(types, handler.IdentityChainingRequestedTokenTypesSupported(ctx)...)
		}
	}

	if types = sortedUnique(types); len(types) == 0 {
		return nil
	}

	return &DraftIdentityChainingMetadata{
		IdentityChainingRequestedTokenTypesSupported: types,
	}
}

func (f *Fosite) idjagMetadata(ctx context.Context) *DraftIDJAGMetadata {
	metadata := &DraftIDJAGMetadata{}

	if hasMarker[idjagRedeemMarker](ctx, f.Config) {
		metadata.AuthorizationGrantProfilesSupported = []string{consts.GrantProfileIDJAG}
	}

	issuing := false

	for _, h := range f.Config.GetTokenEndpointHandlers(ctx) {
		if issuer, ok := h.(IDJAGIssuingHandler); ok {
			issuing = true

			metadata.IDJAGSigningAlgValuesSupported = append(metadata.IDJAGSigningAlgValuesSupported, issuer.SigningAlgValuesSupported(ctx)...)
		}
	}

	if !issuing && metadata.AuthorizationGrantProfilesSupported == nil {
		return nil
	}

	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-7.1
	if metadata.IDJAGSigningAlgValuesSupported = sortedUnique(metadata.IDJAGSigningAlgValuesSupported); !slices.Contains(metadata.IDJAGSigningAlgValuesSupported, string(jose.RS256)) {
		metadata.IDJAGSigningAlgValuesSupported = nil
	}

	return metadata
}

func (f *Fosite) refreshTokenExpirationMetadata(ctx context.Context, grantTypes []string) *DraftRefreshTokenExpirationMetadata {
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03#section-8
	if f.Config.GetDisableRefreshTokenExpirationParameters(ctx) || !slices.Contains(grantTypes, consts.GrantTypeRefreshToken) {
		return nil
	}

	return &DraftRefreshTokenExpirationMetadata{
		RefreshTokenExpirationTypesSupported: []string{consts.RefreshTokenExpirationTypeAuthorization, consts.RefreshTokenExpirationTypeTokenTimeout},
	}
}

func (f *Fosite) openIDFederationMetadata(ctx context.Context, urls EndpointURLs) (metadata *OpenIDFederationMetadata, err error) {
	provider, ok := f.Config.(OpenIDFederationConfigProvider)
	if !ok {
		return nil, nil
	}

	types := sortedUnique(provider.GetOpenIDFederationClientRegistrationTypes(ctx))
	if len(types) == 0 {
		return nil, nil
	}

	if err = validateOpenIDFederationConfig(ctx, f.Config, provider, types, urls.JWKS); err != nil {
		return nil, err
	}

	endpoint := urls.FederationRegistration

	if err = validateOpenIDFederationRegistrationEndpoint(types, endpoint); err != nil {
		return nil, err
	}

	metadata = &OpenIDFederationMetadata{}

	if configured := provider.GetOpenIDFederationMetadata(ctx); configured != nil {
		*metadata = *configured
	}

	switch {
	case len(metadata.ClientRegistrationTypesSupported) != 0 && !slices.Equal(sortedUnique(metadata.ClientRegistrationTypesSupported), types):
		return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata must be empty or the OpenIDFederationClientRegistrationTypes '%s'", consts.DiscoveryClientRegistrationTypesSupported, strings.Join(types, "', '"))
	case metadata.FederationRegistrationEndpoint != "" && metadata.FederationRegistrationEndpoint != endpoint:
		return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata must be empty or the FederationRegistration of the EndpointURLs '%s'", consts.DiscoveryFederationRegistrationEndpoint, endpoint)
	case metadata.SignedJWKSURI != "" && !isOpenIDFederationEndpoint(metadata.SignedJWKSURI):
		return nil, errOpenIDFederationEndpoint(consts.DiscoverySignedJWKSURI, metadata.SignedJWKSURI)
	}

	metadata.ClientRegistrationTypesSupported = types
	metadata.FederationRegistrationEndpoint = endpoint
	metadata.Keywords = slices.Clone(metadata.Keywords)
	metadata.Contacts = slices.Clone(metadata.Contacts)

	if metadata.JWKS, err = cloneOpenIDFederationJWKS(metadata.JWKS); err != nil {
		return nil, err
	}

	return metadata, nil
}

func validateOpenIDFederationConfig(ctx context.Context, config Configurator, provider OpenIDFederationConfigProvider, types []string, jwksURI string) (err error) {
	for _, registration := range types {
		if registration != OpenIDFederationRegistrationTypeAutomatic && registration != OpenIDFederationRegistrationTypeExplicit {
			return fmt.Errorf("the client registration type '%s' of OpenIDFederationClientRegistrationTypes is not '%s' or '%s'", registration, OpenIDFederationRegistrationTypeAutomatic, OpenIDFederationRegistrationTypeExplicit)
		}
	}

	if reflection.IsNil(provider.GetOpenIDFederationClientResolver(ctx)) {
		return errOpenIDFederationMissing("OpenIDFederationClientResolver")
	}

	// The resilient.Client uses one which is not guarded when it has no http.Client.
	hc := provider.GetOpenIDFederationHTTPClient(ctx)
	if hc == nil || hc.HTTPClient == nil {
		return errOpenIDFederationMissing("OpenIDFederationHTTPClient")
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound requests must be protected against SSRF. A client which evidently
	// connects to every address is refused.
	if err = httpguard.Validate(hc); err != nil {
		return fmt.Errorf("the authorization server metadata lists an OpenID Federation client registration type, but the OpenIDFederationHTTPClient is refused: %w", err)
	}

	if reflection.IsNil(provider.GetOpenIDFederationJWKSFetcherStrategy(ctx)) {
		return errOpenIDFederationMissing("OpenIDFederationJWKSFetcherStrategy")
	}

	if slices.Contains(types, OpenIDFederationRegistrationTypeAutomatic) && !isOpenIDFederationAutomaticAuthenticationSupported(ctx, config) {
		return fmt.Errorf("the authorization server metadata lists the client registration type '%s', which requires TokenEndpointAuthMethods with '%s' and MTLSEnabled, or with '%s' and an asymmetric algorithm in ClientAssertionSigningAlgValues", OpenIDFederationRegistrationTypeAutomatic, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodPrivateKeyJWT)
	}

	if !isOpenIDFederationJWKSURI(jwksURI) {
		return fmt.Errorf("the authorization server metadata lists an OpenID Federation client registration type, which requires the '%s' value '%s' to be an 'https' URL", consts.DiscoveryJWKSURI, jwksURI)
	}

	return nil
}

func isOpenIDFederationAutomaticAuthenticationSupported(ctx context.Context, config Configurator) (supported bool) {
	methods := SupportedTokenEndpointAuthMethods(ctx, config)

	if slices.Contains(methods, consts.ClientAuthMethodSelfSignedTLSClientAuth) {
		return true
	}

	algs := FilterSecurityProfileSigningAlgValues(ctx, config, nil, SupportedEndpointAuthSigningAlgValues(ctx, config, ClientAuthEndpointToken))

	return slices.Contains(methods, consts.ClientAuthMethodPrivateKeyJWT) && slices.ContainsFunc(algs, func(alg string) bool {
		return slices.Contains(slices.Concat(jwt.SignatureAlgorithms, jwt.MLDSASignatureAlgorithms), jose.SignatureAlgorithm(alg)) && !jwt.IsSignedJWTClientSecretAlgStr(alg)
	})
}

func isOpenIDFederationJWKSURI(uri string) (valid bool) {
	if uri == "" {
		return true
	}

	u, err := url.Parse(uri)

	// ASVS v5.0.0-12.2.1: External services must use TLS. The URL must use https.
	return err == nil && u.Scheme == consts.SchemeHTTPS && u.Hostname() != ""
}

func errOpenIDFederationMissing(field string) (err error) {
	return fmt.Errorf("the authorization server metadata lists an OpenID Federation client registration type, which requires the %s, but it is not configured", field)
}

func validateOpenIDFederationRegistrationEndpoint(types []string, endpoint string) (err error) {
	explicit := slices.Contains(types, OpenIDFederationRegistrationTypeExplicit)

	switch {
	case explicit && endpoint == "":
		return fmt.Errorf("the authorization server metadata lists the client registration type '%s', which requires the '%s', but the FederationRegistration of the EndpointURLs is empty", OpenIDFederationRegistrationTypeExplicit, consts.DiscoveryFederationRegistrationEndpoint)
	case !explicit && endpoint != "":
		return fmt.Errorf("the authorization server metadata has a '%s' but does not list the client registration type '%s'", consts.DiscoveryFederationRegistrationEndpoint, OpenIDFederationRegistrationTypeExplicit)
	case explicit && !isOpenIDFederationEndpoint(endpoint):
		return errOpenIDFederationEndpoint(consts.DiscoveryFederationRegistrationEndpoint, endpoint)
	}

	return nil
}

func isOpenIDFederationEndpoint(endpoint string) (valid bool) {
	u, err := url.Parse(endpoint)

	// ASVS v5.0.0-12.2.1, v5.0.0-1.2.2: External services must use TLS and only safe URL schemes. The URL must use
	// https, without user information.
	return err == nil && u.Scheme == consts.SchemeHTTPS && u.Hostname() != "" && u.User == nil &&
		isOpenIDFederationPlainHost(u.Host) && isOpenIDFederationPort(u) && !strings.Contains(endpoint, "#") && u.String() == endpoint &&
		!strings.ContainsFunc(u.RawQuery, func(c rune) bool { return c <= ' ' || c >= utf8.RuneSelf-1 })
}

func errOpenIDFederationEndpoint(member, endpoint string) (err error) {
	return fmt.Errorf("the authorization server metadata requires the '%s' value '%s' to be an absolute and encoded 'https' URL without a userinfo or fragment component", member, endpoint)
}

func cloneOpenIDFederationJWKS(jwks *jose.JSONWebKeySet) (cloned *jose.JSONWebKeySet, err error) {
	if jwks == nil {
		return nil, nil
	}

	if len(jwks.Keys) == 0 {
		return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata has no key", consts.DiscoveryJWKS)
	}

	var (
		uses   jwkset.Uses
		usable bool
	)

	cloned = &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(jwks.Keys))}

	for i := range jwks.Keys {
		// ASVS v5.0.0-15.3.1: Only the required data may be returned. A private or invalid key is never published.
		if !jwks.Keys[i].IsPublic() || !jwks.Keys[i].Valid() {
			return nil, fmt.Errorf("the key at index %d of the '%s' of the OpenIDFederationMetadata is not a valid public key", i, consts.DiscoveryJWKS)
		}

		var raw []byte

		if raw, err = json.Marshal(jwks.Keys[i]); err == nil {
			err = json.Unmarshal(raw, &cloned.Keys[i])
		}

		if err != nil {
			return nil, fmt.Errorf("the key at index %d of the '%s' of the OpenIDFederationMetadata could not be copied: %w", i, consts.DiscoveryJWKS, err)
		}

		key := &cloned.Keys[i]

		if err = uses.Add(key.Use, key.KeyOps, key.Algorithm); err != nil {
			return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata %w", consts.DiscoveryJWKS, err)
		}

		usable = usable || jwkset.IsUsable(key)
	}

	if err = uses.Check(); err != nil {
		return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata %w", consts.DiscoveryJWKS, err)
	}

	if !usable {
		return nil, fmt.Errorf("the '%s' of the OpenIDFederationMetadata has no key which is usable", consts.DiscoveryJWKS)
	}

	return cloned, nil
}

func validateDiscoveryIssuer(issuer string) (err error) {
	if issuer == "" {
		return errors.New("the authorization server metadata requires an issuer")
	}

	var u *url.URL

	if u, err = parseWellKnownIssuer(issuer); err != nil {
		return fmt.Errorf("the authorization server metadata requires a valid issuer: %w", err)
	}

	// ASVS v5.0.0-12.2.1: External services must use TLS. The issuer must be an https URL.
	if u.Scheme != consts.SchemeHTTPS {
		return fmt.Errorf("the authorization server metadata requires an issuer using the 'https' scheme but the issuer '%s' uses the '%s' scheme", issuer, u.Scheme)
	}

	return nil
}

func validateDiscoveryMetadataRequired(issuer string, metadata *OpenIDConnectProviderMetadata, openid, restricted bool) (err error) {
	// ASVS v5.0.0-2.2.3: Combined values must be consistent. The metadata must name the configured issuer, which
	// prevents mix-up attacks.
	if metadata.Issuer != issuer {
		return fmt.Errorf("the 'issuer' must be '%s' but it is '%s'", issuer, metadata.Issuer)
	}

	if err = validateOAuth2AuthorizationServerMetadataRequired(&metadata.OAuth2AuthorizationServerMetadata); err != nil {
		return err
	}

	if !openid {
		return nil
	}

	switch {
	case metadata.JWKSURI == "":
		return errors.New("the openid provider metadata requires a 'jwks_uri'")
	case len(metadata.IDTokenSigningAlgValuesSupported) == 0:
		return errors.New("the openid provider metadata requires 'id_token_signing_alg_values_supported'")
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms may be used, which excludes
	// RSASSA-PKCS1-v1_5. OpenID Connect Discovery requires that RS256 is advertised unless a security profile restricts
	// the algorithms.
	case !restricted && !slices.Contains(metadata.IDTokenSigningAlgValuesSupported, string(jose.RS256)):
		return errors.New("the openid provider metadata requires 'id_token_signing_alg_values_supported' to include 'RS256'")
	case len(metadata.SubjectTypesSupported) == 0:
		return errors.New("the openid provider metadata requires 'subject_types_supported'")
	}

	return nil
}

// validateOAuth2AuthorizationServerMetadataRequired rejects metadata missing a member RFC 8414 Section 2 requires:
// 'response_types_supported' always, 'authorization_endpoint' unless no supported grant type uses the authorization
// endpoint, and 'token_endpoint' unless only the implicit grant type is supported.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func validateOAuth2AuthorizationServerMetadataRequired(metadata *OAuth2AuthorizationServerMetadata) (err error) {
	if len(metadata.ResponseTypesSupported) == 0 {
		return errors.New("the authorization server metadata requires 'response_types_supported' but no handler supports a response type")
	}

	if metadata.AuthorizationEndpoint == "" && slices.ContainsFunc(metadata.GrantTypesSupported, func(grantType string) bool {
		return grantType == consts.GrantTypeAuthorizationCode || grantType == consts.GrantTypeImplicit
	}) {
		return errors.New("the authorization server metadata requires an 'authorization_endpoint' as a supported grant type uses the authorization endpoint")
	}

	if metadata.TokenEndpoint == "" && slices.ContainsFunc(metadata.GrantTypesSupported, func(grantType string) bool {
		return grantType != consts.GrantTypeImplicit
	}) {
		return errors.New("the authorization server metadata requires a 'token_endpoint' as a grant type other than 'implicit' is supported")
	}

	return nil
}

// isClaimsParameterEnforced reports whether the authorization server meets the requirements OpenID Connect Core 1.0
// places on an OP which supports the 'claims' parameter: a requested 'sub' value, an Essential 'acr' value and an
// Essential 'auth_time' are enforced. Only then is 'claims_parameter_supported' advertised.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequestValidation
// See: https://openid.net/specs/openid-connect-core-1_0.html#acrSemantics
// See: https://openid.net/specs/openid-connect-core-1_0.html#IDToken
func isClaimsParameterEnforced(ctx context.Context, config Configurator) bool {
	provider, ok := config.(ClaimsParameterEnforcementProvider)

	return ok && provider.GetEnforceClaimsParameter(ctx)
}

// isRFC9470StepUpAuthenticationEnabled reports whether 'acr_values_supported' is advertised in the OAuth 2.0
// Authorization Server Metadata, which signals that 'acr_values' and 'max_age' are honored without the 'openid' scope.
//
// See: https://datatracker.ietf.org/doc/html/rfc9470#section-7
func isRFC9470StepUpAuthenticationEnabled(ctx context.Context, config Configurator) bool {
	provider, ok := config.(RFC9470StepUpAuthenticationProvider)

	return ok && provider.GetRFC9470StepUpAuthenticationEnabled(ctx)
}

func hasMarker[T any](ctx context.Context, config Configurator) bool {
	return anyHandler(ctx, config, func(h any) bool {
		_, ok := h.(T)

		return ok
	})
}

// endpointAuthSigningAlgValues returns the signing algorithms advertised for the revocation or introspection endpoint:
// the configured algorithms, and when the endpoint accepts a JWT client authentication method the algorithms it
// accepts, which must not be empty.
func endpointAuthSigningAlgValues(ctx context.Context, config Configurator, endpoint ClientAuthEndpoint, methodsName, algsName string) (algs []string, err error) {
	if !slices.ContainsFunc(SupportedEndpointAuthMethods(ctx, config, endpoint), isJWTClientAuthMethod) {
		return withoutNone(permittedSigningAlgValues(ctx, config, configuredEndpointAuthSigningAlgValues(ctx, config, endpoint))), nil
	}

	if algs = withoutNone(permittedSigningAlgValues(ctx, config, SupportedEndpointAuthSigningAlgValues(ctx, config, endpoint))); len(algs) == 0 {
		return nil, fmt.Errorf("the authorization server metadata lists a JWT client authentication method in '%s' but no '%s'", methodsName, algsName)
	}

	return algs, nil
}

// validateConfiguredEndpointAuthMethods rejects a configured client authentication method of an advertised endpoint
// which the ClientAuthenticationStrategy cannot authenticate a client with, as advertising it would invite clients to
// register a method no request can succeed with.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func validateConfiguredEndpointAuthMethods(ctx context.Context, config Configurator, metadata *OAuth2AuthorizationServerMetadata) (err error) {
	for _, endpoint := range []struct {
		endpoint   ClientAuthEndpoint
		member     string
		advertised bool
	}{
		{ClientAuthEndpointToken, consts.DiscoveryTokenEndpointAuthMethodsSupported, true},
		{ClientAuthEndpointRevocation, consts.DiscoveryRevocationEndpointAuthMethodsSupported, metadata.RevocationEndpoint != ""},
		{ClientAuthEndpointIntrospection, consts.DiscoveryIntrospectionEndpointAuthMethodsSupported, metadata.IntrospectionEndpoint != ""},
	} {
		if !endpoint.advertised {
			continue
		}

		if methods := unsupportedEndpointAuthMethods(ctx, config, endpoint.endpoint); len(methods) != 0 {
			return fmt.Errorf("the authorization server metadata lists the client authentication methods '%s' in '%s' but the client authentication strategy does not support them", strings.Join(methods, "', '"), endpoint.member)
		}
	}

	return nil
}

func isJWTClientAuthMethod(method string) bool {
	return method == consts.ClientAuthMethodPrivateKeyJWT || method == consts.ClientAuthMethodClientSecretJWT
}

// permittedSigningAlgValues returns a copy of the algs the security profile of the whole authorization server permits, as
// the others are refused by every request and response.
func permittedSigningAlgValues(ctx context.Context, config any, algs []string) []string {
	return slices.Clone(FilterSecurityProfileSigningAlgValues(ctx, config, nil, algs))
}

func withoutNone(algs []string) (out []string) {
	for _, alg := range algs {
		// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may be used, and never none. It is removed from the list.
		if alg != consts.JSONWebTokenAlgNone {
			out = append(out, alg)
		}
	}

	return out
}

func clientSecretSigningAlgValues(ctx context.Context, config any, algs []string) []string {
	if IsSecurityProfileRestrictingSigningAlgValues(ctx, config) {
		return slices.Clone(algs)
	}

	return append(slices.Clone(algs), consts.JSONWebTokenAlgHMACSHA256, consts.JSONWebTokenAlgHMACSHA384, consts.JSONWebTokenAlgHMACSHA512)
}
