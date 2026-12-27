// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"reflect"
	"time"
)

// ResponseModeHandlers is a list of ResponseModeHandler.
type ResponseModeHandlers []ResponseModeHandler

// Append adds an ResponseModeHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *ResponseModeHandlers) Append(h ResponseModeHandler) {
	appendUniqueType(a, h)
}

// ResponseModeParameterHandlers is a list of ResponseModeParameterHandler.
type ResponseModeParameterHandlers []ResponseModeParameterHandler

// Append adds an ResponseModeParameterHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *ResponseModeParameterHandlers) Append(h ResponseModeParameterHandler) {
	appendUniqueType(a, h)
}

// AuthorizeEndpointHandlers is a list of AuthorizeEndpointHandler.
type AuthorizeEndpointHandlers []AuthorizeEndpointHandler

// Append adds an AuthorizeEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *AuthorizeEndpointHandlers) Append(h AuthorizeEndpointHandler) {
	appendUniqueType(a, h)
}

// TokenEndpointHandlers is a list of TokenEndpointHandler.
type TokenEndpointHandlers []TokenEndpointHandler

// Append adds an TokenEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (t *TokenEndpointHandlers) Append(h TokenEndpointHandler) {
	appendUniqueType(t, h)
}

// AuthorizeEndpointBindingHandlers is a list of AuthorizeEndpointBindingHandler.
type AuthorizeEndpointBindingHandlers []AuthorizeEndpointBindingHandler

// Append adds an AuthorizeEndpointBindingHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *AuthorizeEndpointBindingHandlers) Append(h AuthorizeEndpointBindingHandler) {
	appendUniqueType(a, h)
}

// TokenEndpointBindingHandlers is a list of TokenEndpointBindingHandler.
type TokenEndpointBindingHandlers []TokenEndpointBindingHandler

// Append adds a TokenEndpointBindingHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (t *TokenEndpointBindingHandlers) Append(h TokenEndpointBindingHandler) {
	appendUniqueType(t, h)
}

// RFC8628DeviceAuthorizeEndpointBindingHandlers is a list of RFC8628DeviceAuthorizeEndpointBindingHandler.
type RFC8628DeviceAuthorizeEndpointBindingHandlers []RFC8628DeviceAuthorizeEndpointBindingHandler

// Append adds an RFC8628DeviceAuthorizeEndpointBindingHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *RFC8628DeviceAuthorizeEndpointBindingHandlers) Append(h RFC8628DeviceAuthorizeEndpointBindingHandler) {
	appendUniqueType(a, h)
}

// BackChannelAuthenticationDecisionHandlers is a list of BackChannelAuthenticationDecisionHandler.
type BackChannelAuthenticationDecisionHandlers []BackChannelAuthenticationDecisionHandler

// Append adds a BackChannelAuthenticationDecisionHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *BackChannelAuthenticationDecisionHandlers) Append(h BackChannelAuthenticationDecisionHandler) {
	appendUniqueType(a, h)
}

// BackChannelAuthenticationEndpointHandlers is a list of BackChannelAuthenticationEndpointHandler.
type BackChannelAuthenticationEndpointHandlers []BackChannelAuthenticationEndpointHandler

// Append adds a BackChannelAuthenticationEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *BackChannelAuthenticationEndpointHandlers) Append(h BackChannelAuthenticationEndpointHandler) {
	appendUniqueType(a, h)
}

// BackChannelAuthenticationEndpointBindingHandlers is a list of BackChannelAuthenticationEndpointBindingHandler.
type BackChannelAuthenticationEndpointBindingHandlers []BackChannelAuthenticationEndpointBindingHandler

// Append adds a BackChannelAuthenticationEndpointBindingHandler to this list. Ignores duplicates based on
// [reflect.TypeOf].
func (a *BackChannelAuthenticationEndpointBindingHandlers) Append(h BackChannelAuthenticationEndpointBindingHandler) {
	appendUniqueType(a, h)
}

// TokenIntrospectionHandlers is a list of TokenValidator.
type TokenIntrospectionHandlers []TokenIntrospector

// Append adds an AccessTokenValidator to this list. Ignores duplicates based on [reflect.TypeOf].
func (t *TokenIntrospectionHandlers) Append(h TokenIntrospector) {
	appendUniqueType(t, h)
}

// RevocationHandlers is a list of RevocationHandler.
type RevocationHandlers []RevocationHandler

// Append adds an RevocationHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (t *RevocationHandlers) Append(h RevocationHandler) {
	appendUniqueType(t, h)
}

// PushedAuthorizeEndpointHandlers is a list of PushedAuthorizeEndpointHandler.
type PushedAuthorizeEndpointHandlers []PushedAuthorizeEndpointHandler

// Append adds an AuthorizeEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *PushedAuthorizeEndpointHandlers) Append(h PushedAuthorizeEndpointHandler) {
	appendUniqueType(a, h)
}

// RFC8628DeviceAuthorizeEndpointHandlers is a list of RFC8628DeviceAuthorizeEndpointHandler.
type RFC8628DeviceAuthorizeEndpointHandlers []RFC8628DeviceAuthorizeEndpointHandler

// Append adds an RFC8628DeviceAuthorizeEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *RFC8628DeviceAuthorizeEndpointHandlers) Append(h RFC8628DeviceAuthorizeEndpointHandler) {
	appendUniqueType(a, h)
}

// RFC8628UserAuthorizeEndpointHandlers is a list of RFC8628UserAuthorizeEndpointHandler.
type RFC8628UserAuthorizeEndpointHandlers []RFC8628UserAuthorizeEndpointHandler

// Append adds an RFC8628UserAuthorizeEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *RFC8628UserAuthorizeEndpointHandlers) Append(h RFC8628UserAuthorizeEndpointHandler) {
	appendUniqueType(a, h)
}

// RFC7591ClientRegistrationEndpointHandlers is a list of RFC7591ClientRegistrationEndpointHandler.
type RFC7591ClientRegistrationEndpointHandlers []RFC7591ClientRegistrationEndpointHandler

// Append adds an RFC7591ClientRegistrationEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *RFC7591ClientRegistrationEndpointHandlers) Append(h RFC7591ClientRegistrationEndpointHandler) {
	appendUniqueType(a, h)
}

// RFC7592ClientConfigurationEndpointHandlers is a list of RFC7592ClientConfigurationEndpointHandler.
type RFC7592ClientConfigurationEndpointHandlers []RFC7592ClientConfigurationEndpointHandler

// Append adds an RFC7592ClientConfigurationEndpointHandler to this list. Ignores duplicates based on [reflect.TypeOf].
func (a *RFC7592ClientConfigurationEndpointHandlers) Append(h RFC7592ClientConfigurationEndpointHandler) {
	appendUniqueType(a, h)
}

func appendUniqueType[S ~[]E, E any](s *S, h E) {
	for _, this := range *s {
		if reflect.TypeOf(this) == reflect.TypeOf(h) {
			return
		}
	}

	*s = append(*s, h)
}

// Configurator is the full configuration surface a Provider requires.
type Configurator interface {
	IssuerProvider
	EndpointURLsProvider
	IDTokenValidationStrategyProvider
	BackChannelLogoutTokenStrategyProvider
	BackChannelLogoutLifespanProvider
	BackChannelLogoutConcurrencyProvider
	IDTokenLifespanProvider
	IDTokenNullClaimsProvider
	UserinfoNullClaimsProvider
	AuthorizationServerIdentificationProvider
	AllowedPromptsProvider
	EnforcePKCEProvider
	AllowPublicClientsWithoutPKCEProvider
	EnablePKCEPlainChallengeMethodProvider
	PKCEMissingVerifierInvalidRequestProvider
	GrantTypeJWTBearerCanSkipClientAuthProvider
	GrantTypeJWTBearerIDOptionalProvider
	GrantTypeJWTBearerIssuedDateOptionalProvider
	GetJWTMaxDurationProvider
	JWTClockSkewProvider
	ClockProvider
	ScopeStrategyProvider
	AudienceStrategyProvider
	ClientCredentialsImplicitProvider
	RedirectSecureCheckerProvider
	AllowInsecureRedirectURIForPublicClientsProvider
	IncludeRedirectScopeParamProvider
	SanitationAllowedProvider
	JWTScopeFieldProvider
	JWTSecuredAuthorizeResponseModeStrategyProvider
	JWTSecuredAuthorizeResponseModeLifespanProvider
	JWTProfileAccessTokensProvider
	DisableRefreshTokenValidationProvider
	DisableRefreshTokenRotationProvider
	RefreshTokenGracePeriodProvider
	RefreshTokenScopesProvider
	RefreshTokenOnlineScopesProvider
	AccessTokenLifespanProvider
	RefreshTokenLifespanProvider
	DisableRefreshTokenExpirationParametersProvider
	RefreshTokenMaximumLifespanProvider
	AuthorizeCodeLifespanProvider
	TokenEntropyProvider
	GlobalSecretKeyProvider
	JWKSFetcherStrategyProvider
	ClientJWKSFetcherStrategyProvider
	HTTPClientProvider
	SpecialUseAddressGuardProvider
	ScopeStrategyProvider
	AudienceStrategyProvider
	MinParameterEntropyProvider
	HMACAlgorithmProvider
	HMACHashingProvider
	ClientAuthenticationStrategyProvider
	ResponseModeHandlerProvider
	SendDebugMessagesToClientsProvider
	ClientAuthenticationRealmProvider
	RevokeRefreshTokensExplicitlyProvider
	JWKSFetcherStrategyProvider
	ClientAuthenticationStrategyProvider
	MessageCatalogProvider
	FormPostHTMLTemplateProvider
	FormPostResponseProvider
	AllowedJWTAssertionAudiencesProvider
	AllowedIntrospectionAudiencesProvider
	AllowedIntrospectionScopesProvider
	AuthorizeEndpointHandlersProvider
	TokenEndpointHandlersProvider
	AuthorizeEndpointBindingHandlersProvider
	TokenEndpointBindingHandlersProvider
	RFC8628DeviceAuthorizeEndpointBindingHandlersProvider
	TokenIntrospectionHandlersProvider
	RevocationHandlersProvider
	PushedAuthorizeRequestHandlersProvider
	PushedAuthorizeRequestConfigProvider
	JWTSecuredAuthorizationRequestConfigProvider
	RFC8693ConfigProvider
	RFC8628DeviceAuthorizeEndpointHandlersProvider
	RFC8628UserAuthorizeEndpointHandlersProvider
	RFC8628DeviceAuthorizeConfigProvider
	CIBAConfigProvider
	BackChannelNotifierProvider
	BackChannelAuthenticationEndpointHandlersProvider
	BackChannelAuthenticationEndpointBindingHandlersProvider
	BackChannelAuthenticationDecisionHandlersProvider
	IntrospectionJWTResponseStrategyProvider
	JWTStrategyProvider
	AuthorizeErrorFieldResponseStrategyProvider
	UseLegacyErrorFormatProvider
	ResourceStrategyProvider
	AuthorizationDetailsTypeHandlersProvider
	TokenEndpointClientAuthStrategyProvider
	RevocationEndpointClientAuthStrategyProvider
	IntrospectionEndpointClientAuthStrategyProvider
	IntrospectionEndpointClientAuthDisabledProvider
	IntrospectionTokenTypeEnabledProvider
	AccessTokenURIQueryParameterEnabledProvider
	ClientAssertionClientSecretEncryptionDisabledProvider
	DPoPConfigProvider
	SSFConfigProvider
	ClientAssertionAlgorithmsProvider
	ClientAuthMethodsProvider
	DiscoveryInformationProvider
	DiscoveryMetadataHooksProvider
	DiscoveryMetadataSigningStrategyProvider
	RequestObjectAlgorithmsProvider
	GrantAssertionAlgorithmsProvider
	ResponseEncryptionAlgorithmsProvider
	DPoPStrictRefreshTokenBindingProvider
	MTLSConfigProvider
	MTLSStrictRefreshTokenBindingProvider
	AcceptBoundTokensWhenBindingDisabledProvider
	EnforceSenderConstrainedAccessTokensProvider
	CrossDeviceSenderConstrainedAccessTokensProvider
	IntrospectionPermissionProvider
	RequireStringClientAssertionAudienceProvider
	FAPI1SecurityProfileProvider
	FAPI2SecurityProfileProvider
	SignedResponseAlgValuesProvider
	AuthenticationRequirementsEnforcementProvider
	RFC8628UserCodeRateLimiterProvider
	OIDCKeyBindingConfigProvider
	RFC7591ClientRegistrationConfigProvider
	RFC7591ClientRegistrationPolicyProvider
	RFC7591ClientRegistrationEndpointHandlersProvider
	RFC7592ClientConfigurationEndpointHandlersProvider
}

// New returns a Fosite Provider backed by the given Storage and Configurator. For most consumers the compose package
// offers higher-level constructors that wire up the appropriate handlers and strategies.
func New(store Storage, config Configurator) *Fosite {
	return &Fosite{
		Store:  store,
		Config: config,
	}
}

// Fosite implements Provider.
type Fosite struct {
	Store  Storage
	Config Configurator
}

// GetMinParameterEntropy returns MinParameterEntropy if set. Defaults to oauth2.MinParameterEntropy.
func (f *Fosite) GetMinParameterEntropy(ctx context.Context) int {
	switch value := f.Config.GetMinParameterEntropy(ctx); {
	case value == -1, value > 0:
		return value
	default:
		return MinParameterEntropy
	}
}

// DisableRefreshTokenRotation determines if the refresh token grant keeps the presented refresh token. Rotation is
// disabled when either the provider-wide option or the client's own policy is set.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func (f *Fosite) DisableRefreshTokenRotation(ctx context.Context, client Client) (disable bool) {
	return IsRefreshTokenRotationDisabled(ctx, f.Config, client)
}

// IsRefreshTokenRotationDisabled determines if the refresh token grant keeps the presented refresh token. Rotation is
// disabled when either the provider-wide option or the client's own policy is set.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func IsRefreshTokenRotationDisabled(ctx context.Context, config DisableRefreshTokenRotationProvider, client Client) (disable bool) {
	if (config != nil && config.GetDisableRefreshTokenRotation(ctx)) || IsFAPI2SecurityProfileClient(client) {
		return true
	}

	rc, ok := client.(RefreshTokenRotationClient)

	return ok && rc.GetDisableRefreshTokenRotation()
}

// IsRefreshTokenRotationDisabledForRequest determines if the refresh token grant keeps the refresh token presented with
// the request. Rotation is disabled as IsRefreshTokenRotationDisabled determines, except for a public client whose
// refresh token is not sender-constrained by an enabled DPoP or mTLS binding: RFC 9700 Section 4.14.2 requires the
// refresh tokens of public clients to be sender-constrained or rotated so that a replay can be detected.
//
// The binding is that of the presented refresh token, not one a token endpoint binding handler records on the session
// for this request, so an AccessRequester records the result of the first call and returns it on every later call. The
// refresh token grant makes that call from HandleTokenEndpointRequest, before any binding handler runs.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func IsRefreshTokenRotationDisabledForRequest(ctx context.Context, config DisableRefreshTokenRotationProvider, request Requester) (disable bool) {
	recorder, ok := request.(AccessRequester)
	if ok {
		if disable, ok = recorder.GetRefreshTokenRotationDisabled(); ok {
			return disable
		}
	}

	disable = isRefreshTokenRotationDisabledForRequest(ctx, config, request)

	if recorder != nil {
		recorder.SetRefreshTokenRotationDisabled(disable)
	}

	return disable
}

func isRefreshTokenRotationDisabledForRequest(ctx context.Context, config DisableRefreshTokenRotationProvider, request Requester) (disable bool) {
	client := request.GetClient()

	if !IsRefreshTokenRotationDisabled(ctx, config, client) {
		return false
	}

	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients; only a confidential client may go
	// without rotation unconditionally.
	if client == nil || !client.IsPublic() {
		return true
	}

	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients; one may only go without rotation
	// when its tokens are sender-constrained.
	return isSenderConstrained(ctx, config, request.GetSession())
}

// GetRefreshTokenGracePeriod returns the time a rotated refresh token of the client remains redeemable after it is first
// redeemed. The client's own policy, when it implements RefreshTokenGracePeriodClient, takes precedence over the
// provider-wide option, and a negative value is none.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func GetRefreshTokenGracePeriod(ctx context.Context, config RefreshTokenGracePeriodProvider, client Client) (grace time.Duration) {
	if config != nil {
		grace = config.GetRefreshTokenGracePeriod(ctx)
	}

	if c, ok := client.(RefreshTokenGracePeriodClient); ok {
		grace = c.GetRefreshTokenGracePeriod(grace)
	}

	return max(grace, 0)
}

// GetRefreshTokenGraceDeadlineForRequest returns the time until which the refresh token presented with the request
// remains redeemable once it is rotated, or the zero time when it must be deactivated immediately. The deadline is the
// given time plus the grace period GetRefreshTokenGracePeriod determines, and is never after the expiry of the
// presented refresh token. There is no grace period when IsRefreshTokenRotationDisabledForRequest disables rotation,
// nor for a public client whose refresh token is not sender-constrained by an enabled DPoP or mTLS binding: RFC 9700
// Section 4.14.2 requires rotation to detect the replay of such a refresh token.
//
// The binding and the expiry are those of the presented refresh token, not those recorded on the session for this
// request, so an *AccessRequest keeps the result of the first call and returns it on every later call. The refresh
// token grant makes that call from HandleTokenEndpointRequest, before any binding handler runs and before the expiry
// of the rotated refresh token is recorded.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func GetRefreshTokenGraceDeadlineForRequest(ctx context.Context, config RefreshTokenGracePeriodConfigProvider, request Requester, now time.Time) (deadline time.Time) {
	recorder, ok := request.(refreshTokenGraceDeadlineRecorder)
	if ok {
		if deadline, ok = recorder.getRefreshTokenGraceDeadline(); ok {
			return deadline
		}
	}

	deadline = getRefreshTokenGraceDeadlineForRequest(ctx, config, request, now)

	if recorder != nil {
		recorder.setRefreshTokenGraceDeadline(deadline)
	}

	return deadline
}

// RefreshTokenGracePeriodConfigProvider is the configuration GetRefreshTokenGraceDeadlineForRequest requires.
type RefreshTokenGracePeriodConfigProvider interface {
	DisableRefreshTokenRotationProvider
	RefreshTokenGracePeriodProvider
}

// GetRecordedRefreshTokenGraceDeadlineForRequest returns the deadline GetRefreshTokenGraceDeadlineForRequest recorded on
// the request. There is none when it has not been called with the request or the request cannot record one.
func GetRecordedRefreshTokenGraceDeadlineForRequest(request Requester) (deadline time.Time, ok bool) {
	if recorder, ok := request.(refreshTokenGraceDeadlineRecorder); ok {
		return recorder.getRefreshTokenGraceDeadline()
	}

	return time.Time{}, false
}

type refreshTokenGraceDeadlineRecorder interface {
	getRefreshTokenGraceDeadline() (deadline time.Time, ok bool)
	setRefreshTokenGraceDeadline(deadline time.Time)
}

func getRefreshTokenGraceDeadlineForRequest(ctx context.Context, config RefreshTokenGracePeriodConfigProvider, request Requester, now time.Time) (deadline time.Time) {
	if config == nil || IsRefreshTokenRotationDisabledForRequest(ctx, config, request) {
		return time.Time{}
	}

	client, session := request.GetClient(), request.GetSession()

	grace := GetRefreshTokenGracePeriod(ctx, config, client)
	if grace <= 0 {
		return time.Time{}
	}

	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients; one without sender-constrained
	// tokens has no grace period for a rotated refresh token.
	if client != nil && client.IsPublic() && !isSenderConstrained(ctx, config, session) {
		return time.Time{}
	}

	deadline = now.Add(grace)

	// ASVS v5.0.0-10.4.8: refresh tokens must have an absolute expiration; the grace period never extends past the
	// expiry of the token.
	if session != nil {
		if expires := session.GetExpiresAt(RefreshToken); !expires.IsZero() && expires.Before(deadline) {
			deadline = expires
		}
	}

	if !deadline.After(now) {
		return time.Time{}
	}

	return deadline
}

// IsSenderConstrainedAccessTokenEnforced determines if a token request must bind its tokens to a DPoP proof or a
// mutual-TLS client certificate, being when either the provider-wide option or the client's own policy is set.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func IsSenderConstrainedAccessTokenEnforced(ctx context.Context, config EnforceSenderConstrainedAccessTokensProvider, client Client) (enforce bool) {
	// ASVS v5.0.0-10.4.14: only sender-constrained access tokens may be issued; DPoP or mTLS is mandatory under FAPI
	// 2.0 or when EnforceSenderConstrainedAccessTokens is set, which is not the default.
	if (config != nil && config.GetEnforceSenderConstrainedAccessTokens(ctx)) || IsFAPI2SecurityProfileClient(client) {
		return true
	}

	// FAPI 1.0 Advanced Section 5.2.2: only sender-constrained access tokens.
	// ASVS v5.0.0-10.4.14: only sender-constrained access tokens may be issued; DPoP or mTLS is mandatory for a client
	// held to FAPI 1.0 Advanced.
	if GetFAPI1SecurityProfile(ctx, config, client) == FAPI1SecurityProfileAdvanced {
		return true
	}

	c, ok := client.(SenderConstrainedAccessTokensClient)

	return ok && c.GetEnforceSenderConstrainedAccessTokens()
}

// IsCrossDeviceSenderConstrainedAccessTokenEnforced determines if the tokens of a cross-device grant, being the RFC
// 8628 device authorization grant or the OpenID Connect CIBA grant, must be bound to a DPoP proof or a mutual-TLS
// client certificate, being when either the provider-wide option for the grant type or the client's own policy for it
// is set. It is false for any other grant type; see IsSenderConstrainedAccessTokenEnforced for the requirement which
// applies to every grant type.
//
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.12
func IsCrossDeviceSenderConstrainedAccessTokenEnforced(ctx context.Context, config CrossDeviceSenderConstrainedAccessTokensProvider, client Client, grantType GrantType) (enforce bool) {
	c, _ := client.(CrossDeviceSenderConstrainedAccessTokensClient)

	switch grantType {
	case GrantTypeDeviceCode:
		// ASVS v5.0.0-10.4.14: only sender-constrained access tokens may be issued; this is mandatory for the device
		// grant when RFC8628EnforceSenderConstrainedAccessTokens is set, which is not the default.
		return (config != nil && config.GetRFC8628EnforceSenderConstrainedAccessTokens(ctx)) || (c != nil && c.GetRFC8628EnforceSenderConstrainedAccessTokens())
	case GrantTypeCIBA:
		// ASVS v5.0.0-10.4.14: only sender-constrained access tokens may be issued; this is mandatory for the CIBA
		// grant when CIBAEnforceSenderConstrainedAccessTokens is set, which is not the default.
		return (config != nil && config.GetCIBAEnforceSenderConstrainedAccessTokens(ctx)) || (c != nil && c.GetCIBAEnforceSenderConstrainedAccessTokens())
	default:
		return false
	}
}

func isSenderConstrained(ctx context.Context, config any, session Session) bool {
	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients using sender-constrained tokens; a
	// DPoP binding only counts while DPoP is enabled and the binding is checked.
	if s, ok := session.(DPoPBoundSession); ok && s.GetDPoPJWKThumbprint() != "" {
		if c, ok := config.(interface {
			GetDPoPEnabled(ctx context.Context) bool
		}); ok && c.GetDPoPEnabled(ctx) {
			return true
		}
	}

	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients using sender-constrained tokens; a
	// certificate binding only counts while mTLS is enabled and the binding is checked.
	if s, ok := session.(MTLSBoundSession); ok && s.GetClientCertificateSHA256Thumbprint() != "" {
		if c, ok := config.(interface {
			GetMTLSEnabled(ctx context.Context) bool
		}); ok && c.GetMTLSEnabled(ctx) {
			return true
		}
	}

	return false
}

var (
	_ Provider                = (*Fosite)(nil)
	_ GrantManagementProvider = (*Fosite)(nil)
)
