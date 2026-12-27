// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/x509"
	"fmt"
	"hash"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
)

// Config is the default configuration, implementing the configuration provider interfaces.
type Config struct {
	// AccessTokenLifespan sets how long an access token is going to be valid. Defaults to one hour.
	AccessTokenLifespan time.Duration

	// RefreshTokenLifespan sets how long a refresh token is going to be valid. Defaults to 30 days. Set to -1 for
	// refresh tokens that never expire.
	RefreshTokenLifespan time.Duration

	// AuthorizeCodeLifespan sets how long an authorize code is going to be valid. Defaults to two minutes. Keep it
	// short, as an authorization code only has to survive a single redirect.
	AuthorizeCodeLifespan time.Duration

	// IDTokenLifespan sets the default id token lifetime. Defaults to one hour.
	IDTokenLifespan time.Duration

	// RFC8628CodeLifespan sets how long a device code and user code pair is valid for. Defaults to ten minutes, as
	// does a negative value. A client implementing CustomTokenLifespansClient overrides it.
	RFC8628CodeLifespan time.Duration

	// Issuer is the canonical issuer identifier of the authorization server. It is the issuer of every token and
	// response the authorization server issues.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
	Issuer string

	// EndpointURLs are the absolute URLs of the endpoints of the authorization server. An endpoint without one uses the
	// URL RequestURL rebuilds from the request, so set them to keep audiences independent of the request.
	EndpointURLs EndpointURLs

	// JWTProfileAccessTokenDefaultAudience is the default resource indicators used as the 'aud' claim of a JWT profile
	// access token whose request granted no audience or resource. Without one such a token cannot be issued, as RFC 9068
	// Section 2.2 requires the claim.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9068#section-3
	JWTProfileAccessTokenDefaultAudience []string

	// DisableAuthorizationServerIdentification disables the 'iss' authorization response parameter. When it is false
	// and Issuer is set, the parameter is returned by an RFC9207ResponseModeParameterHandler registered in
	// ResponseModeParameterHandlers, and to a client resolved from a Client ID Metadata Document. Disabling it also
	// omits the 'authorization_response_iss_parameter_supported' discovery member and disables Client ID Metadata
	// Document resolution, which requires the 'iss' parameter.
	//
	// The parameter is a mix-up defense, so this should stay disabled. Compose and ComposeAllEnabled register the
	// RFC9207ResponseModeParameterHandler; it must be registered when composing by other means.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc9207#section-2
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.1
	DisableAuthorizationServerIdentification bool

	// IntrospectionJWTResponseStrategy is the signer for Introspection Responses. Has no default.
	IntrospectionJWTResponseStrategy jwt.Strategy

	// IDTokenValidationStrategy validates ID Tokens presented to the authorization server by a client, such as the
	// 'id_token_hint' of an RP-Initiated Logout request. Has no default.
	IDTokenValidationStrategy TokenValidationStrategy

	// BackChannelLogoutTokenStrategy generates the Logout Tokens delivered to Relying Parties for OpenID
	// Connect Back-Channel Logout. Has no default.
	BackChannelLogoutTokenStrategy BackChannelLogoutTokenStrategy

	// BackChannelLogoutLifespan is the lifespan of a Logout Token. Defaults to 2 minutes, the longest OpenID Connect
	// Back-Channel Logout 1.0 Section 4 encourages.
	BackChannelLogoutLifespan time.Duration

	// BackChannelLogoutConcurrency is the maximum number of Back-Channel Logout requests delivered
	// concurrently. Defaults to 10.
	BackChannelLogoutConcurrency int

	// HashCost sets the cost of the password hashing cost. Defaults to 12.
	HashCost int

	// DisableRefreshTokenValidation sets the introspection endpoint to disable refresh token validation. Access tokens
	// are still resolved against storage, so a revoked JWT access token stays rejected.
	DisableRefreshTokenValidation bool

	// DisableRefreshTokenRotation keeps the presented refresh token during the refresh token grant rather than issuing
	// a new one. The refresh token keeps the expiry it was issued with, and access tokens previously issued for the
	// grant are revoked. FAPI 2.0 Security Profile Section 5.3.2.1 permits rotation only in extraordinary circumstances.
	// It does not apply to a public client whose refresh token is not sender-constrained by an enabled DPoP or mTLS
	// binding, as RFC 9700 Section 4.14.2 requires such a refresh token to be rotated. A token exchange which issues a
	// refresh token also keeps a refresh token 'subject_token', unless the client overrides this with
	// rfc8693.RefreshTokenRotationOverrideClient.
	DisableRefreshTokenRotation bool

	// RefreshTokenGracePeriod is the time a rotated refresh token remains redeemable after it is first redeemed, so
	// that a client which did not receive the response, or which made concurrent requests, can redeem it again. Each
	// redemption issues its own access and refresh token. Defaults to 0, which deactivates a refresh token when it is
	// rotated. A client may override it with RefreshTokenGracePeriodClient. It does not apply to a public client whose
	// refresh token is not sender-constrained by an enabled DPoP or mTLS binding, as RFC 9700 Section 4.14.2 requires
	// rotation to detect the replay of such a refresh token, nor when the storage does not implement the refresh token
	// grant handler's RefreshTokenGracePeriodStorage.
	RefreshTokenGracePeriod time.Duration

	// RefreshTokenMaximumLifespan is the time after the first refresh token of a grant is issued beyond which no
	// refresh token of the grant may expire, however often it is rotated. RefreshTokenLifespan then acts as the time
	// a refresh token expires after if it is not used. RFC 10017 Section 6.3.2.3 requires this for browser-based
	// applications when refresh tokens are rotated. Defaults to 0, which applies no limit. A client can set its own
	// through RefreshTokenMaximumLifespanClient, or opt out with a negative duration. A session not implementing
	// ExpiryDeadlineSetterSession fails with server_error when a limit applies, and a grant issued without a limit is
	// limited from its next refresh.
	//
	// Without it, each rotation issues a refresh token with the full RefreshTokenLifespan, so a client which keeps
	// refreshing keeps its grant indefinitely. Each rotated refresh token expires at whichever comes first.
	//
	// An authorization is extended out of band by updating the deadline on the persisted session and raising the stored
	// expiry of the grant's current refresh token. With rotation, updating the deadline alone only helps a client that
	// refreshes before the old deadline. Without rotation, through DisableRefreshTokenRotation or a client that disables
	// it, the stored refresh token keeps its issued expiry, so its stored expiry must always be raised. An application
	// can record a deadline of its own, such as one the user chose, with ExpiryDeadlineSetterSession.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc10017#section-6.3.2.3
	RefreshTokenMaximumLifespan time.Duration

	// DisableRefreshTokenExpirationParameters disables the refresh_token_timeout and authorization_expires_in token
	// response parameters, the matching introspection response members and the refresh_token_expiration_types_supported
	// metadata member of draft-ietf-oauth-refresh-token-expiration. They are enabled by default.
	DisableRefreshTokenExpirationParameters bool

	// SendDebugMessagesToClients if set to true, includes error debug messages in response payloads. Be aware that sensitive
	// data may be exposed, depending on your implementation of Fosite. Such sensitive data might include database error
	// codes or other information. Proceed with caution!
	SendDebugMessagesToClients bool

	// ClientAuthenticationRealm is the realm of the 'Basic' challenge sent in the 'WWW-Authenticate' header of a 401
	// invalid_client response to a client that authenticated with the 'Authorization' header, per RFC 6749 Section 5.2
	// and RFC 7617 Section 2. The value is sent as a quoted-string per RFC 9110 Section 5.6.4: '"' and '\' are
	// backslash-escaped and control characters other than horizontal tab are removed. Defaults to 'oauth2'.
	ClientAuthenticationRealm string

	// RevokeRefreshTokensExplicit determines if Refresh Tokens should only be revoked explicitly.
	RevokeRefreshTokensExplicit bool

	// EnforceRevokeFlowRevokeRefreshTokensExplicitClient determines if a RevokeFlowRevokeRefreshTokensExplicitClient
	// should be prioritized even if it returns false.
	EnforceRevokeFlowRevokeRefreshTokensExplicitClient bool

	// ScopeStrategy sets the scope strategy that should be supported, for example oauth2.WildcardScopeStrategy.
	ScopeStrategy ScopeStrategy

	// AudienceStrategy sets the audience matching strategy that should be supported, defaults to oauth2.ExactAudienceStrategy.
	AudienceStrategy AudienceStrategy

	// ResourceStrategy sets the RFC 8707 resource indicator matching strategy, defaults to oauth2.DefaultAudienceStrategy.
	ResourceStrategy ResourceStrategy

	// AuthorizationDetailsTypeHandlers enables RFC 9396 Rich Authorization Requests for the types these handlers
	// implement. The 'authorization_details' parameter is ignored when empty.
	AuthorizationDetailsTypeHandlers []AuthorizationDetailsTypeHandler

	// AuthorizationDetailsMaxObjects sets the maximum number of RFC 9396 authorization details objects accepted in a
	// single 'authorization_details' parameter. Defaults to 32.
	AuthorizationDetailsMaxObjects int

	// ClaimsParameterMaxLength sets the maximum length in bytes of the OpenID Connect 1.0 'claims' request parameter.
	// Defaults to 8192.
	ClaimsParameterMaxLength int

	// AuthorizeRequestMaxLength sets the maximum combined length in bytes of the query and the form body of an
	// authorization request. The parameters of a pushed authorization request and the contents of a Request Object
	// fetched from a 'request_uri' are not counted. Defaults to 10240, as a larger request is better pushed. A Request
	// Object which has the Trust Chains of OpenID Federation in its header can be larger, so a provider which accepts
	// one here should set a larger value.
	//
	// This limits the size of one request and not how many are sent, which the application must limit. See the Security
	// Considerations of the package.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1
	AuthorizeRequestMaxLength int

	// PushedAuthorizeRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a
	// pushed authorization request. Defaults to 65536.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9126#section-2.3
	PushedAuthorizeRequestMaxLength int

	// DeviceAuthorizeRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a
	// device authorization request. Defaults to 32768.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.1
	DeviceAuthorizeRequestMaxLength int

	// DeviceUserAuthorizeRequestMaxLength sets the maximum combined length in bytes of the query and the form body
	// of a device user authorization request. Defaults to 8192.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	DeviceUserAuthorizeRequestMaxLength int

	// BackChannelAuthenticationRequestMaxLength sets the maximum combined length in bytes of the query and the form
	// body of a backchannel authentication request. Defaults to 65536.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	BackChannelAuthenticationRequestMaxLength int

	// AccessRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a token
	// request. Defaults to 65536.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.2
	AccessRequestMaxLength int

	// RevocationRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a
	// revocation request. Defaults to 32768.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.1
	RevocationRequestMaxLength int

	// IntrospectionRequestMaxLength sets the maximum combined length in bytes of the query and the form body of an
	// introspection request. Defaults to 32768.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7662#section-2.1
	IntrospectionRequestMaxLength int

	// UserinfoRequestMaxLength sets the maximum combined length in bytes of the query and the form body of a
	// UserInfo request. Defaults to 16384.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoRequest
	UserinfoRequestMaxLength int

	// RPInitiatedLogoutRequestMaxLength sets the maximum combined length in bytes of the query and the form body of
	// a logout request. Defaults to 16384.
	//
	// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout
	RPInitiatedLogoutRequestMaxLength int

	// RequestObjectMaxLength sets the maximum length in bytes of the encoded Request Object of an authorization
	// request or a pushed authorization request, provided by either the 'request' parameter or the location in the
	// 'request_uri' parameter. One in the 'request' parameter also counts towards the maximum length of the request.
	// Defaults to 65536.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
	RequestObjectMaxLength int

	// DisableRequestQueryEncodingValidation accepts a request whose query has characters which RFC 3986 requires to be
	// percent-encoded, being '"', '#', '<', '>', '[', '\', ']', '^', '`', '{', '|', '}' and any which is not ASCII.
	// Defaults to false, which refuses it with 'invalid_request' at each endpoint which has a maximum length for its
	// requests. Browsers send some of these as they are written in a link or a redirect, such as the JSON of an
	// unencoded 'claims' parameter, so this should be enabled only for clients which do not encode their parameters and
	// can not be changed. A space, a control character and an incomplete percent-encoding are refused in either case.
	//
	// See: https://www.rfc-editor.org/rfc/rfc3986#section-3.4
	DisableRequestQueryEncodingValidation bool

	// EnforceStrictRequestQueryEncodingValidation refuses a request whose query is not encoded in the
	// 'application/x-www-form-urlencoded' format which RFC 6749 requires, with 'invalid_request' at each endpoint which
	// has a maximum length for its requests. In addition to what is refused by default, this refuses the characters
	// '!', '$', "'", '(', ')', ',', '/', ':', ';', '?' and '@' when they are not percent-encoded, and a name or value
	// which is not UTF-8. The characters '-', '.', '_', '~' and '*' are accepted as common encoders do not encode them,
	// and a space can be '%20' or '+'. Defaults to false, as clients commonly send a 'redirect_uri' or a scope without
	// encoding its ':' and '/'. It takes precedence over DisableRequestQueryEncodingValidation.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-B
	EnforceStrictRequestQueryEncodingValidation bool

	ClientCredentialsFlowImplicitGrantRequested bool

	// EnforcePKCE, if set to true, requires clients to perform authorize code flows with PKCE, which RFC 9700 Section
	// 2.1.1 recommends for confidential clients. A client which does not send a 'code_challenge' is refused. A client
	// can be required individually through ProofKeyCodeExchangeClient. Defaults to false.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
	EnforcePKCE bool

	// AllowPublicClientsWithoutPKCE, if set to true, permits public clients and clients with the 'native'
	// 'application_type' to perform the authorize code flow without PKCE, which RFC 9700 Section 2.1.1 requires of
	// public clients and RFC 8252 Section 8.1 of native ones. Defaults to false.
	AllowPublicClientsWithoutPKCE bool

	// FrontChannelLogoutEnabled advertises OpenID Connect Front-Channel Logout 1.0 support, with session support, in
	// the OpenID Connect Discovery 1.0 metadata. Rendering the front-channel logout URIs when a session ends and
	// including the 'sid' claim in ID Tokens is the integrator's responsibility. Defaults to false.
	FrontChannelLogoutEnabled bool

	// SessionStateStrategy provides the OP User Agent state the OpenID Connect Session Management 1.0 'session_state'
	// authorization response parameter is calculated from. Nil omits the parameter. Defaults to nil.
	SessionStateStrategy SessionStateStrategy

	// CheckSessionIFrameHTMLTemplate is the HTML template of the OpenID Connect Session Management 1.0
	// check_session_iframe page. Nil uses DefaultCheckSessionIFrameTemplate.
	CheckSessionIFrameHTMLTemplate *template.Template

	// PreserveIDTokenNullClaims keeps a claim of an ID Token whose value is null, such as one of the extra claims of the
	// session which is nil. Defaults to false, which removes such a claim as a claim that is not returned is omitted,
	// see RemoveNullClaims.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
	PreserveIDTokenNullClaims bool

	// PreserveUserinfoNullClaims keeps a claim of a UserInfo Response whose value is null, such as one of the extra
	// claims which is nil. Defaults to false, which removes such a claim: a claim that is not returned SHOULD be omitted
	// and SHOULD NOT be present with a null value, see RemoveNullClaims.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
	PreserveUserinfoNullClaims bool

	// EnforceClaimsParameter enforces the requirements of the OpenID Connect 1.0 'claims' request parameter: a
	// requested 'sub' value, an Essential 'acr' value, an Essential 'auth_time' in the ID Token, and the access token
	// needed for a 'userinfo' request. Defaults to false.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
	EnforceClaimsParameter bool

	// EnableRedirectFragmentGuard appends the '#_' fragment to the 'Location' of an authorization response redirect in
	// a query response mode, so a browser does not reattach the fragment of the request URL to it. Defaults to false.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.1.3
	EnableRedirectFragmentGuard bool

	// AllowPostLogoutRedirectWithoutIDTokenHint exposes a registered 'post_logout_redirect_uri' from an RP-Initiated
	// Logout request that carries no 'id_token_hint'. Only enable it when the caller has other means of confirming the
	// legitimacy of the post-logout redirection target, and confirm it before redirecting, or the logout endpoint
	// becomes an open redirector. Defaults to false.
	//
	// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.11
	AllowPostLogoutRedirectWithoutIDTokenHint bool

	// EnforceAuthenticationRequirements treats the 'acr_values' and 'max_age' authorization request parameters as
	// requirements for every response type and for the approval of a device authorization request: it fails with
	// unmet_authentication_requirements unless the 'acr' recorded on the ID Token claims of the session is one of the
	// requested values, and the 'auth_time' recorded there is no older than 'max_age' seconds before the request. When
	// a request names neither, the client's registered 'default_acr_values' and 'default_max_age' apply. Defaults to
	// false.
	//
	// Without it the classes are only requested, and the client must check the 'acr' claim it receives. The OpenID
	// Connect handlers hold an ID Token to the Maximum Authentication Age either way, and to the client's registered
	// 'require_auth_time'; GetRequestedMaxAge returns the age which applies to a request. An attacker can alter or remove
	// the requested classes in an unsigned request, including by adding an 'acr' claim request with its own values,
	// which replaces the defaults, so a client which depends on a class should send signed or pushed requests. The
	// application decides which class an authentication meets, such as 'phr' for a phishing-resistant method.
	//
	// See: https://openid.net/specs/openid-connect-eap-acr-values-1_0.html#section-4
	EnforceAuthenticationRequirements bool

	// RFC9470StepUpAuthenticationEnabled advertises 'acr_values_supported' in the OAuth 2.0 Authorization Server
	// Metadata, which signals that the 'acr_values' and 'max_age' authorization request parameters are honored for
	// requests which do not grant the 'openid' scope. Defaults to false.
	RFC9470StepUpAuthenticationEnabled bool

	// EnablePKCEPlainChallengeMethod permits the 'plain' PKCE challenge method, which exposes the verifier in the
	// authorization request. It should stay disabled. Defaults to false.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
	EnablePKCEPlainChallengeMethod bool

	// PKCEMissingVerifierInvalidRequest sets whether a token request which omits the 'code_verifier' for an
	// authorization code issued with a 'code_challenge' fails as 'invalid_request' instead of 'invalid_grant'. Defaults
	// to false.
	PKCEMissingVerifierInvalidRequest bool

	// AllowedPromptValues sets which OpenID Connect prompt values the server supports. Defaults to []string{"login", "none", "consent", "select_account"}.
	AllowedPromptValues []string

	// DisableClientAssertionIssuerAudience stops requiring a JWT client authentication assertion to carry the issuer
	// identifier as the sole value of its 'aud' claim. See GetDisableClientAssertionIssuerAudience.
	DisableClientAssertionIssuerAudience bool

	// RequireStringClientAssertionAudience requires the 'aud' claim of a JWT client authentication assertion which
	// must have the issuer identifier as its sole value to be a JSON string and not an array. It has no effect on an
	// assertion DisableClientAssertionIssuerAudience exempts.
	RequireStringClientAssertionAudience bool

	// ClientAssertionClientSecretEncryptionDisabled rejects client assertions encrypted with a key derived from the
	// client secret. Defaults to false, which accepts them when the request includes the 'client_id' parameter. See
	// ClientAssertionClientSecretEncryptionDisabledProvider.
	ClientAssertionClientSecretEncryptionDisabled bool

	// AllowedJWTAssertionAudiences are audiences accepted for an RFC 7523 JWT authorization grant in addition to the
	// issuer identifier and the token endpoint URL. They are never accepted for a JWT client authentication assertion.
	AllowedJWTAssertionAudiences []string

	// AllowedIntrospectionAudiences is a list of audiences permitted for an Access Token used to authenticate a request
	// to the introspection endpoint. Such an Access Token MUST have at least one of these values within its granted
	// audience or granted RFC 8707 resource indicators. Defaults to empty, which does not disable the check: the
	// EndpointURLs.Introspection value is expected instead, then the URL the request was made to.
	AllowedIntrospectionAudiences []string

	// AllowedIntrospectionScopes is a list of scopes permitted for an Access Token used to authenticate a request to
	// the introspection endpoint. Such an Access Token MUST have at least one of these values within its granted
	// scopes. Defaults to consts.ScopeIntrospection.
	AllowedIntrospectionScopes []string

	// JWKSFetcherStrategy is responsible for fetching JSON Web Keys from remote URLs. This is required when the private_key_jwt
	// client authentication method is used. Defaults to oauth2.DefaultJWKSFetcherStrategy.
	JWKSFetcherStrategy jwt.JWKSFetcherStrategy

	// TokenEntropy indicates the entropy of the random string, used as the "message" part of the HMAC token.
	// Defaults to 32.
	TokenEntropy int

	// RFC8628UserVerificationURL is the URL of the device verification endpoint, this is is included with the device code request responses.
	RFC8628UserVerificationURL string

	// RFC8628TokenPollingInterval sets the interval that clients should check for device code grants.
	RFC8628TokenPollingInterval time.Duration

	// RFC8628SlowDownLimit is the number of consecutive 'slow_down' responses after which a device code is
	// invalidated. Defaults to 0 (disabled).
	RFC8628SlowDownLimit int

	// RFC8628EnableVerificationURIComplete includes the 'verification_uri_complete' member in the device authorization
	// response for every client. When false, a client implementing RFC8628VerificationURICompleteClient decides.
	RFC8628EnableVerificationURIComplete bool

	// RFC8628DisableUserCodeSubjectBinding allows a subject to present an undecided user code another subject
	// presented first.
	RFC8628DisableUserCodeSubjectBinding bool

	// RFC8628UserCodeRateLimiter limits the user code attempts made at the device grant user interaction endpoint.
	// Defaults to nil (no limit).
	RFC8628UserCodeRateLimiter RFC8628UserCodeRateLimiter

	// CIBATokenDeliveryModes are the supported CIBA token delivery modes. Defaults to poll, ping and push. A value
	// other than poll, ping or push is ignored, so a list holding none of them supports no mode.
	CIBATokenDeliveryModes []string

	// CIBAAuthRequestLifespan is the default CIBA authentication request lifespan. Defaults to 5 minutes.
	CIBAAuthRequestLifespan time.Duration

	// CIBARequestedExpiryMinimum is the minimum accepted 'requested_expiry'. Defaults to 30 seconds.
	CIBARequestedExpiryMinimum time.Duration

	// CIBARequestedExpiryMaximum is the maximum accepted 'requested_expiry'. Defaults to 30 minutes.
	CIBARequestedExpiryMaximum time.Duration

	// CIBAPollingInterval is the minimum CIBA polling interval. Defaults to 5 seconds.
	CIBAPollingInterval time.Duration

	// CIBALongPollingTimeout is how long the token endpoint holds a CIBA poll open. Defaults to 0 (disabled) and
	// values above 30 seconds are treated as 30 seconds.
	CIBALongPollingTimeout time.Duration

	// CIBASlowDownLimit is the number of 'slow_down' responses after which a CIBA request is denied. Defaults to 0
	// (disabled).
	CIBASlowDownLimit int

	// CIBAUserCodeSupported indicates the 'user_code' parameter is supported.
	CIBAUserCodeSupported bool

	// CIBARequestSigningAlgValues are the JWS algorithms accepted for a signed authentication request. Defaults to
	// the asymmetric algorithms of RequestObjectSigningAlgValues.
	CIBARequestSigningAlgValues []string

	// CIBADisableOpenIDScopeRequirement allows a CIBA authentication request without the 'openid' scope.
	CIBADisableOpenIDScopeRequirement bool

	// CIBAIDTokenHintMaximumAge is how long past its expiry an 'id_token_hint' is accepted. Defaults to 24 hours.
	CIBAIDTokenHintMaximumAge time.Duration

	// CIBADisableBindingMessageRequirement allows a CIBA authentication request without the 'binding_message'
	// parameter. The parameter is otherwise required, unless the request carries an authorization detail which its
	// AuthorizationDetailsTypeUniqueContextHandler reports identifies a unique authorization context. A client
	// implementing CIBABindingMessageClient overrides it.
	CIBADisableBindingMessageRequirement bool

	// CIBAMaximumBindingMessageLength is the maximum 'binding_message' length. Defaults to 64.
	CIBAMaximumBindingMessageLength int

	// CIBARequireRequestContext requires the 'request_context' parameter.
	CIBARequireRequestContext bool

	// CIBASignedRequestMaximumLifetime is the maximum lifetime between the 'nbf' and 'exp' claims of a signed
	// authentication request. Defaults to RequestObjectMaximumLifetime, or 60 minutes when that is disabled.
	CIBASignedRequestMaximumLifetime time.Duration

	// CIBARequireSingleAudienceAssertion requires a client assertion at the backchannel authentication endpoint to have
	// the issuer as its sole 'aud' value, even when DisableClientAssertionIssuerAudience is set.
	CIBARequireSingleAudienceAssertion bool

	// CIBALoginHintTokenTypes are the 'login_hint_token' types the backchannel authentication endpoint accepts.
	CIBALoginHintTokenTypes []string

	// BackChannelNotifier delivers CIBA ping and push notifications. Defaults to an HTTPBackChannelNotifier which
	// applies the special-use address guard settings of the configuration to each delivery.
	BackChannelNotifier BackChannelNotifier

	// PublicClientIdentityChecker is a function that returns true if the authorization request assures the identity of
	// a public client, which is required to process a 'prompt' of 'none' for a public client. Any app can send the
	// client ID of a public client, so the application also checks it before approving a public client's authorization
	// request without asking the user, a client the user approved before included. Defaults to
	// IsPublicClientIdentityAssured.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc10017#section-6.3.3.2
	// See: https://datatracker.ietf.org/doc/html/rfc8252#section-8.6
	PublicClientIdentityChecker func(context.Context, AuthorizeRequester) bool

	// RedirectSecureChecker is a function that returns true if the provided URL can be securely used as a redirect URL.
	// It applies to every client unless AllowInsecureRedirectURIForPublicClients exempts public clients. When nil,
	// IsRedirectURISecureForClient applies, which permits 'http' only for native clients using loopback redirection.
	RedirectSecureChecker func(context.Context, *url.URL) bool

	// AllowInsecureRedirectURIForPublicClients exempts public clients from RedirectSecureChecker: the checker is not
	// called for them, so any redirect URI scheme and host it would reject is accepted, including 'http' for any host.
	// This is not compliant with RFC 9700 Section 2.6. Defaults to false.
	AllowInsecureRedirectURIForPublicClients bool

	// RefreshTokenScopes limits refresh tokens to grants including one of these scopes, in line with the risk
	// assessment RFC 9700 Section 4.14.2 asks for. Defaults to 'offline' and 'offline_access'. An empty list issues a
	// refresh token for every authorization code and device code grant.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
	RefreshTokenScopes []string

	// RefreshTokenOnlineScopes defines which OAuth scopes give a grant without any of the RefreshTokenScopes an online
	// refresh token; see RefreshTokenModeOnline. A request with one of these and one of the RefreshTokenScopes is
	// rejected. Disabled when empty, which is the default; ScopeOnlineAccess is the suggested value.
	RefreshTokenOnlineScopes []string

	// MinParameterEntropy controls the minimum size of the state and nonce parameters when they are present. Defaults to
	// oauth2.MinParameterEntropy when 0, and -1 disables the minimum.
	MinParameterEntropy int

	// UseLegacyErrorFormat controls whether the legacy error format (with `error_debug`, `error_hint`, ...)
	// should be used or not.
	UseLegacyErrorFormat bool

	// GrantTypeJWTBearerCanSkipClientAuth indicates, if client authentication can be skipped, when using jwt as assertion.
	//
	// When enabled an unauthenticated caller can present assertions, and the time taken to reject one can reveal
	// whether a key is registered for its issuer and subject. Deployments enabling it SHOULD rate limit failed
	// assertions.
	GrantTypeJWTBearerCanSkipClientAuth bool

	// GrantTypeJWTBearerIDOptional indicates, if jti (JWT ID) claim required or not in JWT.
	GrantTypeJWTBearerIDOptional bool

	// GrantTypeJWTBearerIssuedDateOptional indicates, if "iat" (issued at) claim required or not in JWT.
	GrantTypeJWTBearerIssuedDateOptional bool

	// GrantTypeJWTBearerMaxDuration sets the maximum time after JWT issued date, during which the JWT is considered valid.
	GrantTypeJWTBearerMaxDuration time.Duration

	// ClientAuthenticationStrategy indicates the Strategy to authenticate client requests.
	ClientAuthenticationStrategy ClientAuthenticationStrategy

	// TokenEndpointClientAuthStrategy indicates the EndpointClientAuthStrategy used to authenticate clients at the token
	// endpoint. Defaults to a TokenEndpointClientAuthStrategy.
	TokenEndpointClientAuthStrategy EndpointClientAuthStrategy

	// IntrospectionEndpointClientAuthStrategy indicates the EndpointClientAuthStrategy used to authenticate clients at
	// the introspection endpoint. Defaults to an IntrospectionEndpointClientAuthStrategy.
	IntrospectionEndpointClientAuthStrategy EndpointClientAuthStrategy

	// IntrospectionEndpointClientAuthDisabled turns off client authentication at the introspection endpoint, leaving
	// an Access Token presented as a bearer credential the only way to authorize a call to it. Defaults to false,
	// which permits both. See IntrospectionEndpointClientAuthDisabledProvider for why a deployment would set it.
	IntrospectionEndpointClientAuthDisabled bool

	// IntrospectionTokenTypeEnabled includes the RFC 7662 Section 2.2 'token_type' member in the response for an
	// active access token. Defaults to false, which omits it. See IntrospectionTokenTypeEnabledProvider.
	IntrospectionTokenTypeEnabled bool

	// TokenRequestRedirectURIOptional permits an authorization code token request protected by PKCE to omit the
	// 'redirect_uri' parameter as OAuth 2.1 Section 10.2 does. Defaults to false, which enforces RFC 6749 Section
	// 4.1.3. See TokenRequestRedirectURIOptionalProvider.
	TokenRequestRedirectURIOptional bool

	// AccessTokenURIQueryParameterEnabled accepts an access token in the RFC 6750 Section 2.3 'access_token' URI query
	// parameter. Defaults to false, which ignores it. See AccessTokenURIQueryParameterEnabledProvider.
	AccessTokenURIQueryParameterEnabled bool

	// RevocationEndpointClientAuthStrategy indicates the EndpointClientAuthStrategy used to authenticate clients at the
	// revocation endpoint. Defaults to a RevocationEndpointClientAuthStrategy.
	RevocationEndpointClientAuthStrategy EndpointClientAuthStrategy

	// AuthorizeErrorFieldResponseStrategy handles authorize error responses when the user can't be redirected in a
	// normal way for example when the redirect uri is invalid or for any other reason, just writing the fields in some
	// way to the response. By default this happens as a JSON document but this may also be a redirect to a internal
	// page as well.
	AuthorizeErrorFieldResponseStrategy AuthorizeErrorFieldResponseStrategy

	// AuthorizeErrorRedirectPolicy decides whether an authorization error is delivered by redirecting the user agent
	// automatically to the redirect URI, or written by the AuthorizeErrorFieldResponseStrategy. Defaults to a
	// DefaultAuthorizeErrorRedirectPolicy, which trusts dynamically registered clients, so set a policy which also
	// distrusts them when Dynamic Client Registration is allowed.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.11.2
	AuthorizeErrorRedirectPolicy AuthorizeErrorRedirectPolicy

	// ResponseModeHandlers provides the handlers for performing response mode formatting.
	ResponseModeHandlers ResponseModeHandlers

	// ResponseModeParameterHandlers provides handlers for injecting additional parameters into the authorize responses.
	ResponseModeParameterHandlers ResponseModeParameterHandlers

	// MessageCatalog is the message bundle used for i18n.
	MessageCatalog i18n.MessageCatalog

	// FormPostHTMLTemplate sets html template for rendering the authorization response when the request has response_mode=form_post.
	FormPostHTMLTemplate *template.Template

	// FormPostResponseWriter is the FormPostResponseWriter used for writing the form post response. Useful for
	// overwriting the behavior of this element.
	FormPostResponseWriter FormPostResponseWriter

	// IncludeRedirectScopeParam returns the granted scopes as the 'scope' parameter of an authorization response of the
	// 'code' response type, which RFC 6749 Section 4.1.2 does not define, for clients which read it there.
	IncludeRedirectScopeParam bool

	// SanitationWhiteList is a list of additional form values retained when an authorize request is stored for the
	// token endpoint. These values must be safe for storage in a database (cleartext). The list extends the parameters
	// the token endpoint always requires ('scope' and 'redirect_uri') and cannot remove them.
	SanitationWhiteList []string

	// JWTScopeClaimKey defines the claim key to be used to set the scope in. Valid fields are "scope" or "scp" or both.
	JWTScopeClaimKey jwt.JWTScopeFieldEnum

	// JWTSecuredAuthorizeResponseModeLifespan sets the default lifetime for the tokens issued in the
	// JWT Secured Authorization Response Mode. Defaults to 10 minutes.
	JWTSecuredAuthorizeResponseModeLifespan time.Duration

	// AuthorizationSignedResponseAlgValues restricts the JWS algorithms which may sign a JWT Secured Authorization
	// Response Mode response, and those offered for the 'authorization_signed_response_alg' client metadata. A client
	// registered with another algorithm is refused a signed response, and the first value signs the response of a
	// client registered with none. Empty permits every algorithm the JARM strategy and the client secret support,
	// including the HMAC algorithms, which provide no non-repudiation. When set, only the listed algorithms are
	// advertised and accepted at registration.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.2
	AuthorizationSignedResponseAlgValues []string

	// IntrospectionSignedResponseAlgValues restricts the JWS algorithms which may sign an RFC 9701 introspection
	// response, and those offered for the 'introspection_signed_response_alg' client metadata. A caller registered
	// with another algorithm is answered with 'server_error', and a caller registered with none is answered with RS256
	// when it is permitted and otherwise the first value. Empty permits every algorithm the introspection JWT response
	// strategy and the client secret support, including the HMAC algorithms, which provide no non-repudiation. When
	// set, only the listed algorithms are advertised and accepted at registration.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.2
	IntrospectionSignedResponseAlgValues []string

	// JWTSecuredAuthorizeResponseModeStrategy is the signer for JWT Secured Authorization Response Mode, whose signed
	// authorization responses carry the issuer. Only clients that request a JWT response mode are affected; see
	// ResponseModeClient to require it. Has no default.
	JWTSecuredAuthorizeResponseModeStrategy jwt.Strategy

	// JWTStrategy handles less specific jwt.Strategy cases.
	JWTStrategy jwt.Strategy

	// JWEPBES2CountMinimum is the smallest accepted 'p2c' header value of a JWE using a password based key algorithm.
	// Defaults to jwt.DefaultJWEPBES2CountMinimum.
	JWEPBES2CountMinimum int

	// JWEPBES2CountMaximum is the largest accepted 'p2c' header value of a JWE using a password based key algorithm.
	// The value is chosen by the sender and the client identifier it names may be supplied by a party that is not yet
	// authenticated, so it bounds the PBKDF2 iterations such a party can cause. Defaults to
	// jwt.DefaultJWEPBES2CountMaximum. The JOSE implementation rejects values above 1,000,000 regardless.
	JWEPBES2CountMaximum int

	// EnableRSA15KeyManagement permits the 'RSA1_5' JWE key management algorithm, which is open to Bleichenbacher
	// padding oracle attacks. RFC 8725 Section 3.2 and FAPI 1.0 Advanced Section 8.6.1 exclude it. When false it is not
	// advertised, accepted at registration, used for encryption, or accepted for decryption. Defaults to false.
	EnableRSA15KeyManagement bool

	// EnforceJWTProfileAccessTokens forces the issuer to return JWT Profile Access Tokens to all clients.
	EnforceJWTProfileAccessTokens bool

	// HTTPClient is the HTTP client to use for requests. URL validation cannot block private addresses because DNS can
	// change, so a deployment that fetches or delivers to untrusted URLs must also check the resolved address at
	// connection time. Such fetches refuse special-use addresses unless DisableSpecialUseAddressGuard is set.
	//
	// A cache which the client has from resilient.WithETagCache is used by every fetch of this library. A document or
	// a JSON Web Key Set which was changed is then only seen once the response in the cache is not fresh, also when a
	// refresh is forced. A response in the cache is also returned without a connection, so the special-use address
	// guard does not check its address, and the cache should not be shared with a client which is not guarded. A CIBA
	// notification and a Security Event Token push are not seen by the logger or the log hooks of the client, but a
	// cache which fails logs the URL of the request, without its header, with the logger it was given.
	HTTPClient *resilient.Client

	// DisableSpecialUseAddressGuard disables the special-use address guard. While the guard is enabled every fetch of,
	// or delivery to, a location supplied by a client or another party that is not trusted refuses to connect to a
	// special-use address, as the HTTP client used for it is guarded with GuardHTTPClient, which also ignores the proxy.
	// It covers the 'request_uri', the 'jwks_uri' of a client fetched by a DefaultJWKSFetcherStrategy, the
	// 'backchannel_logout_uri', the 'sector_identifier_uri', the Shared Signals Framework push endpoint and the
	// 'backchannel_client_notification_endpoint' the default BackChannelNotifier delivers to. A custom
	// JWKSFetcherStrategy or BackChannelNotifier is not guarded and must guard itself. The HTTP clients of Client ID Metadata Documents are not
	// changed, as they must already refuse special-use addresses, and neither are those of OpenID Federation. Defaults
	// to false.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
	DisableSpecialUseAddressGuard bool

	// SpecialUseAddressGuardAllowedNetworks permits the special-use address guard to connect to an address within any
	// of these networks, even when it is a special-use address, such as an internal network that clients are trusted
	// to name.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
	SpecialUseAddressGuardAllowedNetworks []*net.IPNet

	// ClientIDMetadataDocumentResolver resolves a Client Identifier URL which is not a registered client. Client ID
	// Metadata Documents are disabled when it is nil.
	ClientIDMetadataDocumentResolver ClientIDMetadataDocumentResolver

	// ClientIDMetadataDocumentHTTPClient is the HTTP client used to fetch a URL taken from a Client ID Metadata
	// Document. See NewSpecialUseAddressGuardedHTTPClient. A cache which it has from resilient.WithETagCache is used, as
	// described for HTTPClient: with resilient.WithFreshness a JSON Web Key Set or a Request Object which was changed is
	// seen only once the response in the cache is not fresh, also when a refresh is forced.
	//
	// It is not the HTTP client which fetches the document itself. That is the one of the resolver, such as
	// cimd.Config.HTTPClient, which should have no cache of its own.
	ClientIDMetadataDocumentHTTPClient *resilient.Client

	// ClientIDMetadataDocumentJWKSFetcherStrategy fetches the 'jwks_uri' of a Client ID Metadata Document. It should
	// be built on ClientIDMetadataDocumentHTTPClient.
	ClientIDMetadataDocumentJWKSFetcherStrategy jwt.JWKSFetcherStrategy

	// ClientIDMetadataDocumentAllowedDomainSuffixes restricts the hosts whose Client ID Metadata Documents are
	// resolved to those with one of these domain suffixes. A suffix matches the domain itself and its subdomains, or
	// only its subdomains when it begins with a dot. Every host is permitted when it is empty.
	ClientIDMetadataDocumentAllowedDomainSuffixes []string

	// ClientIDMetadataDocumentReservedIdentifiers is the identifiers of the authorization servers and resource servers
	// this authorization server trusts. A Client Identifier URL equal to one of them, to an issuer identifier or
	// accepted assertion audience of this authorization server, or to an identifier a token exchange token type
	// configures, is not resolved. See ClientIDMetadataDocumentReservedIdentifiersProvider for what it must include.
	ClientIDMetadataDocumentReservedIdentifiers []string

	// OpenIDFederationClientResolver resolves an Entity Identifier which is not a registered client. No client is
	// resolved through OpenID Federation when it is nil.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	OpenIDFederationClientResolver OpenIDFederationClientResolver

	// OpenIDFederationHTTPClient is the HTTP client used for a request to a URL which a client registered through OpenID
	// Federation chose: its 'request_uri', 'backchannel_logout_uri', 'backchannel_client_notification_endpoint' and
	// Shared Signals Framework push endpoint. It must refuse to connect to a special-use address, such as a loopback,
	// private or link-local one, and not follow a redirect to one, as NewSpecialUseAddressGuardedHTTPClient and
	// GuardHTTPClient do. It is used as it is: DisableSpecialUseAddressGuard and SpecialUseAddressGuardAllowedNetworks do
	// not apply to it. There is no default, and no such request is sent when it is nil or has no HTTPClient, or when it
	// evidently connects to every address, see OpenIDFederationConfigProvider.
	//
	// It and OpenIDFederationJWKSFetcherStrategy are also used for an ordinary client whose identifier is an Entity
	// Identifier while any of the OpenID Federation resolver, registration types, HTTP client and JWKS fetcher is
	// configured, see OpenIDFederationConfigProvider. Keep both configured until the last registration has expired.
	//
	// A cache which it has from resilient.WithETagCache is used, as
	// described for HTTPClient: with resilient.WithFreshness a Request Object which was changed is
	// seen only once the response in the cache is not fresh, also when a refresh is forced.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	OpenIDFederationHTTPClient *resilient.Client

	// OpenIDFederationJWKSFetcherStrategy fetches the 'jwks_uri' of the clients OpenIDFederationHTTPClient is used for.
	// It must refuse to connect to a special-use address and not follow a redirect to one, as
	// NewDefaultJWKSFetcherStrategy with JWKSFetcherWithHTTPClient and an HTTP client of
	// NewSpecialUseAddressGuardedHTTPClient does. Without that option its HTTP client refuses no address, and neither
	// does the one it has when the option is given a resilient.Client without an HTTPClient. It should not share a
	// cache with JWKSFetcherStrategy. There is no default, and no such 'jwks_uri' is fetched when it is nil.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	OpenIDFederationJWKSFetcherStrategy jwt.JWKSFetcherStrategy

	// OpenIDFederationClientRegistrationTypes is the supported OpenID Federation client registration types, each
	// OpenIDFederationRegistrationTypeAutomatic or OpenIDFederationRegistrationTypeExplicit. An Entity Identifier is
	// resolved as a client only when it includes the registration type of that client.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	OpenIDFederationClientRegistrationTypes []string

	// OpenIDFederationMetadata is the informational metadata, the 'signed_jwks_uri' and the 'jwks' which are published
	// with the OpenIDFederationClientRegistrationTypes. Its own registration types and registration endpoint are left
	// empty, as they are those of this configuration. See OpenIDFederationConfigProvider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	OpenIDFederationMetadata *OpenIDFederationMetadata

	// OpenIDFederationReservedIdentifiers is the Entity Identifiers of the Trust Anchors and of the superiors of this
	// authorization server. Those of the Trust Anchors of an *oidfed.Resolver need not be repeated. An Entity Identifier
	// which is one of them, an identifier that a Client Identifier URL may not equal, or an endpoint URL, in any
	// spelling, is not resolved as a client.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
	OpenIDFederationReservedIdentifiers []string

	// AuthorizeEndpointHandlers is a list of handlers that are called before the authorization endpoint is served.
	AuthorizeEndpointHandlers AuthorizeEndpointHandlers

	// TokenEndpointHandlers is a list of handlers that are called before the token endpoint is served.
	TokenEndpointHandlers TokenEndpointHandlers

	// AuthorizeEndpointBindingHandlers is a list of handlers that record a proof-of-possession binding on an
	// authorize request before the authorize endpoint handlers run.
	AuthorizeEndpointBindingHandlers AuthorizeEndpointBindingHandlers

	// TokenEndpointBindingHandlers is a list of handlers that record and enforce a proof-of-possession binding on
	// an access request a grant handler has accepted.
	TokenEndpointBindingHandlers TokenEndpointBindingHandlers

	// RFC8628DeviceAuthorizeEndpointBindingHandlers is a list of handlers that record a proof-of-possession binding
	// on a device authorization request before the device authorization endpoint handlers run.
	RFC8628DeviceAuthorizeEndpointBindingHandlers RFC8628DeviceAuthorizeEndpointBindingHandlers

	// BackChannelAuthenticationEndpointBindingHandlers is a list of handlers that record a proof-of-possession binding
	// on a CIBA authentication request before the backchannel authentication endpoint handlers run.
	BackChannelAuthenticationEndpointBindingHandlers BackChannelAuthenticationEndpointBindingHandlers

	// BackChannelAuthenticationEndpointHandlers is a list of handlers that issue and persist the 'auth_req_id' of a
	// CIBA authentication request.
	BackChannelAuthenticationEndpointHandlers BackChannelAuthenticationEndpointHandlers

	// BackChannelAuthenticationDecisionHandlers is a list of handlers that record the end user's decision on a CIBA
	// authentication request.
	BackChannelAuthenticationDecisionHandlers BackChannelAuthenticationDecisionHandlers

	// TokenIntrospectionHandlers is a list of handlers that are called before the token introspection endpoint is served.
	TokenIntrospectionHandlers TokenIntrospectionHandlers

	// RevocationHandlers is a list of handlers that are called before the revocation endpoint is served.
	RevocationHandlers RevocationHandlers

	// PushedAuthorizeEndpointHandlers is a list of handlers that are called before the PAR endpoint is served.
	PushedAuthorizeEndpointHandlers PushedAuthorizeEndpointHandlers

	// RFC8628DeviceAuthorizeEndpointHandlers is a list of handlers that are called before the device authorization endpoint is served.
	RFC8628DeviceAuthorizeEndpointHandlers RFC8628DeviceAuthorizeEndpointHandlers

	// RFC8628UserAuthorizeEndpointHandlers is a list of handlers that are called before the device grant user interaction endpoint is served.
	RFC8628UserAuthorizeEndpointHandlers RFC8628UserAuthorizeEndpointHandlers

	// RFC7591ClientRegistrationEndpointHandlers is a list of handlers that are called before the client registration endpoint is served.
	RFC7591ClientRegistrationEndpointHandlers RFC7591ClientRegistrationEndpointHandlers

	// RFC7592ClientConfigurationEndpointHandlers is a list of handlers that are called before the client configuration endpoint is served.
	RFC7592ClientConfigurationEndpointHandlers RFC7592ClientConfigurationEndpointHandlers

	// GlobalSecret is the global secret used to sign and verify signatures.
	GlobalSecret []byte

	// GlobalSecretKeyID is the identifier of GlobalSecret, which makes the two the global secret key. It is required by
	// the strategies which embed the key identifier in a token, and must be changed whenever GlobalSecret is.
	GlobalSecretKeyID string

	// AdditionalGlobalSecretKeys is a list of global secret keys used to sign with an algorithm other than
	// HMACAlgorithm, which a client asks for as a HMACAlgorithmClient. The first key with the algorithm is the one
	// signed with. They are also used to verify signatures, and share their identifiers with no other key.
	AdditionalGlobalSecretKeys []HMACKey

	// RotatedGlobalSecretKeys is a list of rotated global secret keys, which are used to verify signatures. No two
	// keys, GlobalSecretKeyID included, may share an identifier.
	RotatedGlobalSecretKeys []HMACKey

	// HMACAlgorithm is the HMAC algorithm of the global secret key and of the client registration token secret key,
	// and so the one the strategies which honor it sign with: one of HMACAlgorithmHS256, HMACAlgorithmHS384 and
	// HMACAlgorithmHS512, or empty to use HMACHasher. A client may override it as a HMACAlgorithmClient, for which a
	// key with the algorithm must be in AdditionalGlobalSecretKeys. See HMACKey.
	HMACAlgorithm string

	// HMACHasher is the hasher used to generate HMAC signatures.
	HMACHasher func() hash.Hash

	// PushedAuthorizeRequestURIPrefix is the URI prefix for the PAR request_uri.
	// This is defaulted to 'urn:ietf:params:oauth:request_uri:'.
	PushedAuthorizeRequestURIPrefix string

	// PushedAuthorizeContextLifespan is the lifespan of the PAR context.
	PushedAuthorizeContextLifespan time.Duration

	// RequirePushedAuthorizationRequests requires pushed authorization requests at the authorization endpoint, so the
	// client sends the authorization request, the redirect URI included, directly to the authorization server, which
	// authenticates a confidential client. A public client pushes its request with the 'none' authentication method, so
	// PAR alone does not establish its identity. Every client must support PAR. A client can be required individually
	// through PushedAuthorizationRequestClient.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.1.3
	RequirePushedAuthorizationRequests bool

	// RequireRedirectURIPushedAuthorizationRequests requires the 'redirect_uri' parameter in Pushed Authorization
	// Requests. This is required by FAPI 2.0 Security Profile Section 5.3.2.2.
	RequireRedirectURIPushedAuthorizationRequests bool

	// DisablePushedAuthorizationRequestClientRefetch disables fetching the current client registration when a Pushed
	// Authorization Request 'request_uri' is redeemed at the 'authorize' endpoint, so the client stored with the
	// pushed request is used as is. RFC 9126 Section 7.4 recommends the pushed request is checked against the current
	// client policy.
	DisablePushedAuthorizationRequestClientRefetch bool

	// RequireSignedRequestObject requires all authorization requests be protected as a signed Request Object provided
	// by either the 'request' or 'request_uri' parameter. This is equivalent to the 'require_signed_request_object'
	// authorization server metadata value.
	RequireSignedRequestObject bool

	// RequireSignedRequestObjectSkipPushedAuthorizationRequests skips the signed Request Object requirement for
	// requests made directly to the Pushed Authorization Request endpoint. This applies to the requirement from both
	// the authorization server and client metadata values.
	RequireSignedRequestObjectSkipPushedAuthorizationRequests bool

	// RequireRequestObjectAudienceAndLifetime requires a Request Object to contain the 'aud', 'nbf' and 'exp' claims,
	// and bounds its lifetime to RequestObjectMaximumLifetime. This is required by FAPI 2.0 Message Signing Section
	// 5.3.1.
	RequireRequestObjectAudienceAndLifetime bool

	// RequestObjectMaximumLifetime bounds a Request Object's 'nbf' and 'exp' claims when
	// RequireRequestObjectAudienceAndLifetime is enabled. Defaults to 60 minutes when zero, and is disabled when
	// negative.
	//
	// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3.1
	RequestObjectMaximumLifetime time.Duration

	RFC8693TokenTypes map[string]RFC8693TokenType

	// RFC8693MaxActorChainDepth is the maximum number of actors, including nested 'act' claims, a token issued by Token
	// Exchange may record. The default is 8 when not positive.
	RFC8693MaxActorChainDepth int

	// RFC8693DisableSubjectTokenExpiryCap permits a token issued by a token exchange to expire after the
	// 'subject_token'. By default the expiry of every issued token is capped at the expiry of the 'subject_token', which
	// RFC 8693 Section 2.1 permits. A client may decide this for itself with the
	// rfc8693.SubjectTokenExpiryCapOverrideClient interface.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
	RFC8693DisableSubjectTokenExpiryCap bool

	DefaultRequestedTokenType string

	// IDJAGLifespan is the lifespan of an issued Identity Assertion JWT Authorization Grant. Defaults to 5 minutes when
	// zero.
	IDJAGLifespan time.Duration

	// IDJAGSingleUse rejects a second redemption of the same Identity Assertion JWT Authorization Grant.
	IDJAGSingleUse bool

	// IDJAGAccessTokenAllowance is how long an access token issued for an Identity Assertion JWT Authorization Grant
	// may outlive the grant. The access token expires no later than the grant when zero, and is not limited by the
	// grant when negative.
	IDJAGAccessTokenAllowance time.Duration

	// IDJAGResourceOptional lets a client omit the 'resource' parameter when its Identity Assertion JWT Authorization
	// Grant relationship lists resources, which issues a grant not restricted to a protected resource.
	IDJAGResourceOptional bool

	// JWTClockSkew is how far into the future an 'iat' or 'nbf' claim may be in a JWT received from a client: a client
	// assertion, a request object, or an RFC 7523 authorization grant. Defaults to 10 seconds when zero, is disabled
	// when negative, and is capped at 60 seconds.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	JWTClockSkew time.Duration

	// Clock returns the current time. RealClock is used when nil. The storage must decide the expiry of the records it
	// keeps with the same Clock, such as by setting storage.MemoryStore.Clock to its Now method.
	Clock Clock

	// SSF is the OpenID Shared Signals Framework transmitter configuration. Has no default and may be nil.
	SSF *SSFConfig

	// GrantManagement is the OpenID Grant Management for OAuth 2.0 configuration. Has no default; nil disables grant
	// management.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
	GrantManagement *GrantManagementConfig

	// CredentialIssuer is the OpenID4VCI Credential Issuer configuration. Has no default; nil disables the Credential
	// Issuer.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2
	CredentialIssuer *CredentialIssuerConfig

	// ClientAttestation is the OAuth 2.0 Attestation-Based Client Authentication configuration. Has no default; nil
	// disables the 'attest_jwt_client_auth' client authentication method.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12
	ClientAttestation *ClientAttestationConfig

	// ClientAssertionSigningAlgValues is the JWS algorithms accepted for a client assertion. Defaults to every
	// supported signature algorithm except 'none'.
	ClientAssertionSigningAlgValues []string

	// ScopesSupported lists the scopes advertised in addition to the derived scopes.
	ScopesSupported []string

	// ClaimsSupported lists the claims advertised in addition to the protocol claims.
	ClaimsSupported []string

	// ACRValuesSupported lists the Authentication Context Class References advertised.
	ACRValuesSupported []string

	// DisplayValuesSupported lists the 'display' values advertised.
	DisplayValuesSupported []string

	// ClaimTypesSupported lists the claim types advertised.
	ClaimTypesSupported []string

	// SubjectTypesSupported lists the subject types advertised. Defaults to []string{"public"}.
	SubjectTypesSupported []string

	// UILocalesSupported lists the user interface locales advertised.
	UILocalesSupported []string

	// ClaimsLocalesSupported lists the claims locales advertised.
	ClaimsLocalesSupported []string

	// DiscoveryMetadataHooks run, in order, after the discovery metadata is built.
	DiscoveryMetadataHooks []DiscoveryMetadataHook

	// DiscoveryMetadataSigningStrategy signs the discovery metadata as 'signed_metadata' when set.
	DiscoveryMetadataSigningStrategy jwt.Strategy

	// ServiceDocumentation is the service documentation URL advertised.
	ServiceDocumentation string

	// OPPolicyURI is the policy URL advertised.
	OPPolicyURI string

	// OPTOSURI is the terms of service URL advertised.
	OPTOSURI string

	// TokenEndpointAuthMethods narrows the client authentication methods accepted at the token endpoint. Nil is not configured.
	TokenEndpointAuthMethods []string

	// RevocationEndpointAuthMethods is the client authentication methods accepted at the revocation endpoint. Nil is not configured.
	RevocationEndpointAuthMethods []string

	// IntrospectionEndpointAuthMethods is the client authentication methods accepted at the introspection endpoint. Nil is not configured.
	IntrospectionEndpointAuthMethods []string

	// RevocationEndpointAuthSigningAlgValues replaces ClientAssertionSigningAlgValues for assertions at the revocation endpoint. Nil is not configured.
	RevocationEndpointAuthSigningAlgValues []string

	// IntrospectionEndpointAuthSigningAlgValues replaces ClientAssertionSigningAlgValues for assertions at the introspection endpoint. Nil is not configured.
	IntrospectionEndpointAuthSigningAlgValues []string

	// ClientAssertionEncryptionAlgValues is the JWE 'alg' values accepted for an encrypted client assertion. Defaults
	// to every supported key management algorithm.
	ClientAssertionEncryptionAlgValues []string

	// ClientAssertionEncryptionEncValues is the JWE 'enc' values accepted for an encrypted client assertion. Defaults
	// to every supported content encryption algorithm.
	ClientAssertionEncryptionEncValues []string

	// RequestObjectSigningAlgValues is the JWS algorithms accepted for a request object. Defaults to every supported
	// signature algorithm including 'none'.
	RequestObjectSigningAlgValues []string

	// RequestObjectEncryptionAlgValues is the JWE 'alg' values accepted for an encrypted request object. Defaults to
	// every symmetric key management algorithm, which use the client secret, and the algorithms of the JWTStrategy
	// decryption keys.
	RequestObjectEncryptionAlgValues []string

	// RequestObjectEncryptionEncValues is the JWE 'enc' values accepted for an encrypted request object. Defaults to
	// every supported content encryption algorithm.
	RequestObjectEncryptionEncValues []string

	// RFC7523AssertionSigningAlgValues is the JWS algorithms accepted for a JWT bearer grant assertion.
	RFC7523AssertionSigningAlgValues []string

	// IDJAGRedeemSigningAlgValues is the JWS algorithms accepted for an ID-JAG presented for redemption. 'none' and the
	// HMAC algorithms are never accepted, whether listed or not, as the keys of the issuer are public.
	IDJAGRedeemSigningAlgValues []string

	// RFC7591TrustedIssuerSigningAlgValues is the JWS algorithms accepted for a trusted issuer's software statement
	// or initial access token. 'none' and the HMAC algorithms are never accepted, whether listed or not, as the keys of
	// a trusted issuer are public.
	RFC7591TrustedIssuerSigningAlgValues []string

	// ResponseEncryptionAlgValues is the JWE 'alg' values supported per response. A missing or empty entry means every
	// supported key management algorithm, and the HPKE algorithms of the keys the JWTStrategy decrypts with.
	ResponseEncryptionAlgValues map[ResponseEncryptionTarget][]string

	// ResponseEncryptionEncValues is the JWE 'enc' values supported per response. A missing or empty entry means every
	// supported content encryption algorithm.
	ResponseEncryptionEncValues map[ResponseEncryptionTarget][]string

	// ProtectedResources is the resource identifiers of the protected resources advertised in the RFC 9728
	// 'protected_resources' authorization server metadata parameter. Has no default and may be nil.
	ProtectedResources []string

	// ProtectedResourceMetadataURL returns the URL of the RFC 9728 protected resource metadata carried in the
	// 'resource_metadata' parameter of the 'WWW-Authenticate' challenge for the request. Has no default and may be nil.
	ProtectedResourceMetadataURL func(ctx context.Context, r *http.Request) string

	// DPoPEnabled enables RFC 9449 DPoP handling, which sender-constrains the tokens of clients that request it.
	// Resource servers must also verify the binding.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.2.1
	DPoPEnabled bool

	// DPoPEnforce requires DPoP for all clients regardless of client metadata, so every client must support it. See
	// EnforceSenderConstrainedAccessTokens to accept either DPoP or mutual-TLS.
	DPoPEnforce bool

	// DPoPAllowedJWSAlgorithms is the permitted asymmetric DPoP proof signing algorithms.
	DPoPAllowedJWSAlgorithms []string

	// DPoPClockSkew is the tolerance allowed for disagreement between this server's clock and the client's when
	// judging a DPoP proof's 'iat' claim. Defaults to ten seconds.
	//
	// It is not how long a proof lasts; that is DPoPProofLifespan. Skew widens the acceptance window at both ends,
	// so a proof is accepted from DPoPClockSkew before its 'iat' until DPoPProofLifespan+DPoPClockSkew after it.
	// Raise this, and only this, to tolerate clients whose clocks are not synchronized.
	DPoPClockSkew time.Duration

	// DPoPProofLifespan is how long a DPoP proof remains valid after the 'iat' it was minted with. Defaults to ten
	// seconds.
	//
	// A proof is single use, so this bounds how long a captured one could be replayed if the replay record were
	// lost, and how long a client may sit on a proof before sending it. Combined with the default DPoPClockSkew a
	// proof is usable for at most 20 seconds after it was minted.
	DPoPProofLifespan time.Duration

	// DPoPNonceRequired requires a server nonce in DPoP proofs.
	DPoPNonceRequired bool

	// DPoPNonceLifespan is the lifespan of issued DPoP server nonces. Defaults to one hour.
	DPoPNonceLifespan time.Duration

	// DPoPNonceStateless issues DPoP server nonces that carry the time at the server and are authenticated with a key
	// derived from GlobalSecret, so they are validated without storage. Proofs verify against RotatedGlobalSecretKeys too.
	// Every server must share GlobalSecret. Defaults to false, which stores each nonce until it expires. A nonce can be
	// issued to a sender which is not authenticated, so without this the application must limit the rate of requests
	// which are issued one, see the Security Considerations of the package.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9449#section-11.1
	DPoPNonceStateless bool

	// DPoPStrategy is the configured DPoP strategy.
	DPoPStrategy DPoPStrategy

	// DPoPStrictRefreshTokenBinding keeps a confidential client's DPoP bound refresh token bound to the key it was
	// issued for, so a refresh with a proof for another key is rejected. Defaults to false, which re-binds the grant
	// to the key of the presented proof, as RFC 9449 Section 5 does not bind the refresh tokens of confidential
	// clients to the proof key. Public clients are always strictly bound.
	DPoPStrictRefreshTokenBinding bool

	// OIDCKeyBindingEnabled enables OpenID Connect Key Binding 1.0, which issues an ID Token carrying the 'cnf'
	// claim of a DPoP proof-of-possession key. Requires DPoPEnabled. Defaults to false.
	OIDCKeyBindingEnabled bool

	// MTLSEnabled enables RFC 8705 Mutual-TLS handling, which sender-constrains the tokens of clients that request it.
	// Resource servers must also verify the binding.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.2.1
	MTLSEnabled bool

	// MTLSEnforce requires certificate-bound access tokens for all clients regardless of client metadata, so every
	// client must support it. See EnforceSenderConstrainedAccessTokens to accept either DPoP or mutual-TLS.
	MTLSEnforce bool

	// AcceptBoundTokensWhenBindingDisabled accepts a grant or token bound to a DPoP key or a client certificate while
	// that binding method is disabled, treating it as a bearer credential. Defaults to false, which rejects it, as the
	// binding it records can no longer be verified.
	AcceptBoundTokensWhenBindingDisabled bool

	// EnforceSenderConstrainedAccessTokens requires every token request to bind its tokens to a DPoP proof or a
	// mutual-TLS client certificate, whichever the client presents, as FAPI 2.0 Security Profile Section 5.3.2.1
	// requires. Unlike DPoPEnforce and MTLSEnforce, either method satisfies it, so each client may use the one it
	// supports. DPoP is used when the request carries a DPoP proof, and otherwise the client certificate is bound. A
	// client can be required individually through SenderConstrainedAccessTokensClient.
	EnforceSenderConstrainedAccessTokens bool

	// FAPI1SecurityProfile declares the FAPI 1.0 profile the authorization server is held to, as
	// compose.ApplyFAPI1SecurityProfile sets. Every request is then held to the authorization request, client
	// authentication and, for FAPI 1.0 Advanced, request object, sender-constrained access token and JWS algorithm
	// provisions of the profile, as a FAPI1SecurityProfileClient would be, and under FAPI 1.0 Advanced the discovery
	// metadata lists only the JWS algorithms the profile permits.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1SecurityProfile FAPI1SecurityProfile

	// FAPI2SecurityProfile declares that the authorization server is held to the FAPI 2.0 Security Profile, as
	// compose.ApplyFAPI2SecurityProfile sets. The discovery metadata then lists only the JWS algorithms the profile
	// permits, rather than including 'RS256' for the ID Token as OpenID Connect Discovery 1.0 requires, and no JWT
	// signing algorithm offered for a client secret, and a JWT signed with any other algorithm, or not signed, is never
	// issued to any client. It does not by itself apply the other requirements of the profile.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
	FAPI2SecurityProfile bool

	// RFC8628EnforceSenderConstrainedAccessTokens requires every token request of the RFC 8628 device authorization
	// grant to bind its tokens to a DPoP proof or a mutual-TLS client certificate. A client can be held to it alone
	// by implementing CrossDeviceSenderConstrainedAccessTokensClient.
	//
	// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.12
	RFC8628EnforceSenderConstrainedAccessTokens bool

	// CIBAEnforceSenderConstrainedAccessTokens requires the tokens of every OpenID Connect CIBA authentication
	// request to be bound to a DPoP proof or a mutual-TLS client certificate. A client can be held to it alone by
	// implementing CrossDeviceSenderConstrainedAccessTokensClient.
	//
	// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.12
	CIBAEnforceSenderConstrainedAccessTokens bool

	// EnforceIntrospectionPermission permits only a client implementing IntrospectionClient whose
	// GetIntrospectionPermitted returns true to call the introspection endpoint, as FAPI 2.0 Message Signing Section
	// 6.2 requires. Any other caller is refused with 'request_unauthorized'.
	EnforceIntrospectionPermission bool

	// MTLSClientCertificateHeader is the name of the header a trusted TLS terminating proxy forwards the client
	// certificate in, for example 'X-Forwarded-Tls-Client-Cert'. It is empty by default, which disables the header so
	// that only a certificate from the TLS connection itself is used.
	//
	// The header is not authenticated: it is trusted as authored by the proxy, and establishing that trust is the
	// responsibility of the application, not this package. The header carries no proof of possession, so the proxy must
	// complete the TLS handshake in which the client proves possession of the certificate's private key. An application
	// that sets this MUST:
	//
	//   - accept the header only from the trusted proxy, and remove both this header and
	//     MTLSClientCertificateChainHeader from every request that did not arrive through it;
	//   - ensure the proxy overwrites or removes both headers on every request it forwards, rather than appending to
	//     them, including requests whose client presented no certificate. Traefik's 'passTLSClientCert' sets
	//     'X-Forwarded-Tls-Client-Cert' only when a certificate was presented and otherwise forwards one the client
	//     supplied; Envoy needs 'forward_client_cert_details: SANITIZE_SET' at the edge, as its appending modes keep the
	//     client's 'x-forwarded-client-cert' element first, which is the one used.
	//
	// Every encoding nginx, HAProxy, Traefik, Caddy and Envoy emit is accepted, as is the RFC 9440 'Client-Cert'
	// field; see ParseClientCertificateHeader. A forwarded certificate satisfies the 'tls_client_auth' method only when
	// its chain validates against MTLSClientCertificateRoots, whatever the proxy itself validated.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8705#section-6.5
	// See: https://www.rfc-editor.org/rfc/rfc8705#section-7.4
	// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.2
	MTLSClientCertificateHeader string

	// MTLSClientCertificateChainHeader is the name of the header a trusted TLS terminating proxy forwards the
	// intermediate certificates of the client certificate in, for example the RFC 9440 'Client-Cert-Chain' field or
	// one carrying HAProxy's 'ssl_c_chain_der'. It is empty by default. It is only read alongside
	// MTLSClientCertificateHeader and only to validate a chain for the 'tls_client_auth' method. The application MUST
	// remove it from every request that did not arrive through the trusted proxy, and the proxy MUST overwrite or
	// remove it on every request, exactly as for MTLSClientCertificateHeader.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9440#section-2.3
	MTLSClientCertificateChainHeader string

	// MTLSClientCertificateRoots are the trust anchors a client certificate chain must validate against to satisfy
	// the 'tls_client_auth' method when the certificate was forwarded by a proxy, or when Go did not validate the
	// chain of a direct connection. When nil, which is the default, only a chain Go validated against the listener's
	// ClientCAs satisfies it.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8705#section-2.1
	MTLSClientCertificateRoots *x509.CertPool

	// MTLSClientCertificateIntermediates are intermediate certificates used to build a client certificate chain to
	// MTLSClientCertificateRoots, in addition to any the client or the proxy presented. They are required for a proxy
	// that forwards only the leaf, such as nginx or Caddy, unless the clients' certificates are issued by a root
	// directly.
	MTLSClientCertificateIntermediates *x509.CertPool

	// MTLSStrictRefreshTokenBinding keeps a confidential client's certificate-bound refresh token bound to the
	// certificate it was issued for, so a refresh with another certificate is rejected. Defaults to false, which
	// re-binds the grant to the presented certificate, as RFC 8705 Section 4 binds the refresh tokens of public
	// clients only, and those of confidential clients are sender-constrained by the client authentication RFC 6749
	// Section 6 requires, which RFC 8705 Section 7.1 notes for the mutual-TLS client authentication methods. Public
	// clients are always strictly bound.
	MTLSStrictRefreshTokenBinding bool

	// RFC7591ClientRegistrationGlobalSecret is the secret used to sign client registration tokens. It is
	// deliberately separate from GlobalSecret: a client management token never expires and RFC 7592 provides no way
	// to re-issue one, so signing it with the global secret would mean routine rotation of that secret permanently
	// locked every registered client out of its own registration.
	RFC7591ClientRegistrationGlobalSecret []byte

	// RFC7591ClientRegistrationGlobalSecretKeyID is the identifier of RFC7591ClientRegistrationGlobalSecret, which
	// makes the two a client registration token secret key. It is required by the strategies which embed the key
	// identifier in a token, and must be changed whenever RFC7591ClientRegistrationGlobalSecret is.
	RFC7591ClientRegistrationGlobalSecretKeyID string

	// RFC7591ClientRegistrationRotatedGlobalSecretKeys is a list of rotated client registration token secret keys,
	// which remain valid for verification but are not used for signing. No two keys,
	// RFC7591ClientRegistrationGlobalSecretKeyID included, may share an identifier.
	RFC7591ClientRegistrationRotatedGlobalSecretKeys []HMACKey

	// RFC7591ClientSecretLifespan is the lifespan used to derive 'client_secret_expires_at'. Zero means the secret
	// does not expire.
	RFC7591ClientSecretLifespan time.Duration

	// RFC7591ClientRegistrationStrategy is the strategy used to construct and patch clients.
	RFC7591ClientRegistrationStrategy ClientRegistrationStrategy

	// RFC7591ClientRegistrationMetadataStrategy is the strategy used to filter client metadata before it reaches
	// the client registration strategy and before it is returned to the client.
	RFC7591ClientRegistrationMetadataStrategy ClientRegistrationMetadataStrategy

	// RFC7591ClientRegistrationEndpointAuthStrategy is the strategy used to authenticate requests at the client
	// registration and client configuration endpoints.
	RFC7591ClientRegistrationEndpointAuthStrategy ClientRegistrationEndpointAuthStrategy

	// RFC7591ClientRegistrationValidators are the validators run in order against submitted metadata. When nil, the
	// rfc7591 handlers apply rfc7591.LocalValidator and reject any 'sector_identifier_uri', which OpenID Connect
	// Dynamic Client Registration 1.0 Section 5 requires to be dereferenced at registration; include
	// rfc7591.SectorIdentifierValidator in a configured list to accept it.
	RFC7591ClientRegistrationValidators []ClientRegistrationValidator

	// RFC7591AllowNativeImplicitGrant permits client registration to accept the 'implicit' grant type for a client
	// with the 'native' 'application_type', which RFC 8252 Section 8.2 does not recommend. Defaults to false.
	RFC7591AllowNativeImplicitGrant bool

	// RFC7591ClientRegistrationEndpointAudiences are the audiences a client creation token may carry. The token must
	// carry at least one of them. Empty means the configured registration endpoint URL is expected, falling back to
	// the request URL.
	RFC7591ClientRegistrationEndpointAudiences []string

	// RFC7591ClientRegistrationScopes are the scopes a client creation token may carry. The token must carry at least
	// one of them. Empty means consts.ScopeClientRegistration.
	RFC7591ClientRegistrationScopes []string

	// RFC7591ClientRegistrationGrantTypes are the grant types a client may register for. Empty permits any grant
	// except 'urn:ietf:params:oauth:grant-type:device_code' and 'urn:openid:params:grant-type:ciba', which a client
	// may only register for when they are listed. See GetRFC7591ClientRegistrationGrantTypes for why, and when a
	// deployment should set it.
	RFC7591ClientRegistrationGrantTypes []string

	// RFC7591ClientRegistrationPolicyClaim is the name of the claim carrying the registration policy. When empty it
	// defaults to the issuer suffixed with ':authelia:oauth2:dynamic-client-registration:policy'.
	RFC7591ClientRegistrationPolicyClaim string

	// RFC7591ClientRegistrationStatelessAccessTokens accepts a JWT client creation token issued by this server without
	// consulting access token storage, in which case it cannot be revoked before it expires. A token whose registration
	// policy sets 'max_registrations' is always resolved from storage.
	RFC7591ClientRegistrationStatelessAccessTokens bool

	// RFC7591ClientRegistrationTrustedIssuers are the issuers trusted to issue JWT client creation tokens, with or
	// without a registration policy claim. They are only consulted when a JWT strategy is available.
	RFC7591ClientRegistrationTrustedIssuers []RFC7591TrustedIssuer

	// RFC7591ClientRegistrationPatternIssuers are the trusted issuers whose registration policies may hold 'pattern'
	// rules. A policy from this server may always hold them.
	RFC7591ClientRegistrationPatternIssuers []string

	// RFC7591SoftwareStatementIssuers are the issuers whose software statements (RFC 7591 Section 2.3) are approved.
	// A request carrying a software statement from any other issuer is rejected; when empty every software statement
	// is rejected.
	RFC7591SoftwareStatementIssuers []RFC7591TrustedIssuer

	// RFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType accepts a software statement without a 'typ' header,
	// provided 'JWT' is one of RFC7591SoftwareStatementJWTValidationHeaderAllowTypes.
	RFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType bool

	// RFC7591SoftwareStatementJWTValidationHeaderAllowTypes are the 'typ' header values a software statement may carry.
	// When empty it defaults to 'software-statement+jwt' alone.
	RFC7591SoftwareStatementJWTValidationHeaderAllowTypes []string

	// RFC7591SoftwareStatementRequireSoftwareID requires a software statement to carry a non-empty 'software_id'.
	RFC7591SoftwareStatementRequireSoftwareID bool

	backChannelNotifierOnce                     sync.Once
	formPostResponseWriterOnce                  sync.Once
	responseModeHandlersOnce                    sync.Once
	jwtStrategyOnce                             sync.Once
	scopeStrategyOnce                           sync.Once
	audienceStrategyOnce                        sync.Once
	resourceStrategyOnce                        sync.Once
	jwksFetcherStrategyOnce                     sync.Once
	httpClientOnce                              sync.Once
	authorizeErrorFieldResponseStrategyOnce     sync.Once
	tokenEndpointClientAuthStrategyOnce         sync.Once
	introspectionEndpointClientAuthStrategyOnce sync.Once
	revocationEndpointClientAuthStrategyOnce    sync.Once
}

// GetUseLegacyErrorFormat returns whether the legacy error format should be used.
func (c *Config) GetUseLegacyErrorFormat(ctx context.Context) bool {
	return c.UseLegacyErrorFormat
}

// GetRotatedGlobalSecretKeys returns the rotated global secret keys which are only used to verify signatures.
func (c *Config) GetRotatedGlobalSecretKeys(ctx context.Context) (keys []HMACKey, err error) {
	// ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: secrets must be replaceable, so a rotated global secret still verifies but no
	// longer signs.
	return c.RotatedGlobalSecretKeys, nil
}

// GetGlobalSecretKey returns the global secret key used to sign with the given algorithm, or nil when there is none.
// GlobalSecret identified by GlobalSecretKeyID is the key of HMACAlgorithm and of no particular algorithm, and the key
// of any other algorithm is the first in AdditionalGlobalSecretKeys which has it.
func (c *Config) GetGlobalSecretKey(ctx context.Context, algorithm string) (key *HMACKey, err error) {
	if algorithm == "" || algorithm == c.HMACAlgorithm {
		return c.globalSecretKey(), nil
	}

	for i := range c.AdditionalGlobalSecretKeys {
		if c.AdditionalGlobalSecretKeys[i].Algorithm == algorithm {
			return &c.AdditionalGlobalSecretKeys[i], nil
		}
	}

	return nil, nil
}

// GetGlobalSecretKeyByID returns the global secret key with the given identifier, or nil when there is none. It is an
// error for more than one key to have the identifier.
func (c *Config) GetGlobalSecretKeyByID(ctx context.Context, id string) (key *HMACKey, err error) {
	// ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: secrets must be replaceable, so keys are selected by identifier and rotated
	// ones still verify.
	return findHMACKey(id, *c.globalSecretKey(), c.AdditionalGlobalSecretKeys, c.RotatedGlobalSecretKeys)
}

// GetHMACAlgorithm returns the HMAC algorithm opaque tokens are signed with.
func (c *Config) GetHMACAlgorithm(ctx context.Context) (algorithm string) {
	// ASVS v5.0.0-11.2.2: MAC algorithms must be replaceable, so the one for opaque tokens is configurable.
	return c.HMACAlgorithm
}

func (c *Config) globalSecretKey() (key *HMACKey) {
	return &HMACKey{ID: c.GlobalSecretKeyID, Algorithm: c.HMACAlgorithm, Secret: c.GlobalSecret}
}

func (c *Config) clientRegistrationGlobalSecretKey() (key *HMACKey) {
	return &HMACKey{ID: c.RFC7591ClientRegistrationGlobalSecretKeyID, Algorithm: c.HMACAlgorithm, Secret: c.RFC7591ClientRegistrationGlobalSecret}
}

// findHMACKey returns the one key among current and the others with the given identifier, or nil when there is none.
func findHMACKey(id string, current HMACKey, others ...[]HMACKey) (key *HMACKey, err error) {
	if id == "" {
		return nil, nil
	}

	if current.ID == id {
		key = &current
	}

	for _, keys := range others {
		for i := range keys {
			if keys[i].ID != id {
				continue
			}

			// ASVS v5.0.0-16.5.3: fail securely, so an ambiguous key identifier is an error rather than a silent choice
			// of key.
			if key != nil {
				return nil, fmt.Errorf("the HMAC key identifier '%s' is not unique: more than one key is configured with it", id)
			}

			key = &keys[i]
		}
	}

	return key, nil
}

// GetHMACHasher returns the hasher used to generate HMAC signatures.
func (c *Config) GetHMACHasher(ctx context.Context) func() hash.Hash {
	return c.HMACHasher
}

// GetAuthorizeEndpointHandlers returns the handlers called before the authorization endpoint is served.
func (c *Config) GetAuthorizeEndpointHandlers(ctx context.Context) AuthorizeEndpointHandlers {
	return c.AuthorizeEndpointHandlers
}

// GetTokenEndpointHandlers returns the handlers called before the token endpoint is served.
func (c *Config) GetTokenEndpointHandlers(ctx context.Context) TokenEndpointHandlers {
	return c.TokenEndpointHandlers
}

// GetAuthorizeEndpointBindingHandlers returns the handlers that record a proof-of-possession binding on an authorize
// request before the authorize endpoint handlers run.
func (c *Config) GetAuthorizeEndpointBindingHandlers(ctx context.Context) AuthorizeEndpointBindingHandlers {
	return c.AuthorizeEndpointBindingHandlers
}

// GetTokenEndpointBindingHandlers returns the handlers that record and enforce a proof-of-possession binding on an
// access request a grant handler has accepted.
func (c *Config) GetTokenEndpointBindingHandlers(ctx context.Context) TokenEndpointBindingHandlers {
	return c.TokenEndpointBindingHandlers
}

// GetRFC8628DeviceAuthorizeEndpointBindingHandlers returns the handlers that record a proof-of-possession binding on a
// device authorization request before the device authorization endpoint handlers run.
func (c *Config) GetRFC8628DeviceAuthorizeEndpointBindingHandlers(ctx context.Context) RFC8628DeviceAuthorizeEndpointBindingHandlers {
	return c.RFC8628DeviceAuthorizeEndpointBindingHandlers
}

// GetBackChannelAuthenticationEndpointBindingHandlers returns the handlers that record a proof-of-possession binding on
// a CIBA authentication request before the backchannel authentication endpoint handlers run.
func (c *Config) GetBackChannelAuthenticationEndpointBindingHandlers(_ context.Context) BackChannelAuthenticationEndpointBindingHandlers {
	return c.BackChannelAuthenticationEndpointBindingHandlers
}

// GetBackChannelAuthenticationEndpointHandlers returns the handlers that issue and persist the 'auth_req_id' of a CIBA
// authentication request.
func (c *Config) GetBackChannelAuthenticationEndpointHandlers(_ context.Context) BackChannelAuthenticationEndpointHandlers {
	return c.BackChannelAuthenticationEndpointHandlers
}

// GetBackChannelAuthenticationDecisionHandlers returns the handlers that record the end user's decision on a CIBA
// authentication request.
func (c *Config) GetBackChannelAuthenticationDecisionHandlers(_ context.Context) BackChannelAuthenticationDecisionHandlers {
	return c.BackChannelAuthenticationDecisionHandlers
}

// GetTokenIntrospectionHandlers returns the handlers called before the token introspection endpoint is served.
func (c *Config) GetTokenIntrospectionHandlers(ctx context.Context) TokenIntrospectionHandlers {
	return c.TokenIntrospectionHandlers
}

// GetRevocationHandlers returns the handlers called before the revocation endpoint is served.
func (c *Config) GetRevocationHandlers(ctx context.Context) RevocationHandlers {
	return c.RevocationHandlers
}

// GetRFC8628DeviceAuthorizeEndpointHandlers returns the handlers called before the device authorization endpoint is
// served.
func (c *Config) GetRFC8628DeviceAuthorizeEndpointHandlers(_ context.Context) RFC8628DeviceAuthorizeEndpointHandlers {
	return c.RFC8628DeviceAuthorizeEndpointHandlers
}

// GetRFC8628UserAuthorizeEndpointHandlers returns the handlers called before the device grant user interaction endpoint
// is served.
func (c *Config) GetRFC8628UserAuthorizeEndpointHandlers(_ context.Context) RFC8628UserAuthorizeEndpointHandlers {
	return c.RFC8628UserAuthorizeEndpointHandlers
}

// GetRFC7591ClientRegistrationEndpointHandlers returns the handlers called before the client registration endpoint is
// served.
func (c *Config) GetRFC7591ClientRegistrationEndpointHandlers(_ context.Context) RFC7591ClientRegistrationEndpointHandlers {
	return c.RFC7591ClientRegistrationEndpointHandlers
}

// GetRFC7592ClientConfigurationEndpointHandlers returns the handlers called before the client configuration endpoint is
// served.
func (c *Config) GetRFC7592ClientConfigurationEndpointHandlers(_ context.Context) RFC7592ClientConfigurationEndpointHandlers {
	return c.RFC7592ClientConfigurationEndpointHandlers
}

// GetHTTPClient returns the HTTP client to use for requests. Defaults to a resilient.Client shared by every request,
// so they share a connection pool, whose attempts each have DefaultFetchAttemptTimeout for the header of a response.
func (c *Config) GetHTTPClient(ctx context.Context) *resilient.Client {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.httpClientOnce.Do(func() {
		if c.HTTPClient == nil {
			// ASVS v5.0.0-12.1.1, v5.0.0-12.3.2, v5.0.0-13.2.6, v5.0.0-15.2.2: TLS clients must use TLS 1.2 or later,
			// validate the certificate of the server, and time out; the default client keeps the Go TLS defaults, which
			// do the first two, and limits each attempt.
			c.HTTPClient = resilient.New(resilient.WithAttemptTimeout(DefaultFetchAttemptTimeout))
		}
	})

	return c.HTTPClient
}

// GetDisableSpecialUseAddressGuard returns the value of DisableSpecialUseAddressGuard.
func (c *Config) GetDisableSpecialUseAddressGuard(_ context.Context) (disable bool) {
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: outbound requests must be protected against SSRF; the guard which refuses
	// special-use addresses is on unless this is set, which is not the default.
	return c.DisableSpecialUseAddressGuard
}

// GetSpecialUseAddressGuardAllowedNetworks returns the value of SpecialUseAddressGuardAllowedNetworks.
func (c *Config) GetSpecialUseAddressGuardAllowedNetworks(_ context.Context) (networks []*net.IPNet) {
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: internal destinations need an allowlist, which is empty by default so that none
	// is reachable.
	return c.SpecialUseAddressGuardAllowedNetworks
}

// GetClientIDMetadataDocumentResolver returns the Client ID Metadata Document resolver, or nil when disabled.
func (c *Config) GetClientIDMetadataDocumentResolver(_ context.Context) ClientIDMetadataDocumentResolver {
	return c.ClientIDMetadataDocumentResolver
}

// GetClientIDMetadataDocumentHTTPClient returns the HTTP client used to fetch a URL taken from a Client ID Metadata
// Document. There is no default.
func (c *Config) GetClientIDMetadataDocumentHTTPClient(_ context.Context) *resilient.Client {
	return c.ClientIDMetadataDocumentHTTPClient
}

// GetClientIDMetadataDocumentJWKSFetcherStrategy returns the strategy used to fetch the 'jwks_uri' of a Client ID
// Metadata Document. There is no default.
func (c *Config) GetClientIDMetadataDocumentJWKSFetcherStrategy(_ context.Context) jwt.JWKSFetcherStrategy {
	return c.ClientIDMetadataDocumentJWKSFetcherStrategy
}

// GetClientIDMetadataDocumentReservedIdentifiers returns the identifiers of the authorization servers and resource
// servers this authorization server trusts.
func (c *Config) GetClientIDMetadataDocumentReservedIdentifiers(_ context.Context) []string {
	return c.ClientIDMetadataDocumentReservedIdentifiers
}

// GetClientIDMetadataDocumentAllowedDomainSuffixes returns the domain suffixes a Client Identifier URL host must have
// for its Client ID Metadata Document to be resolved. It is empty by default, which permits every host.
func (c *Config) GetClientIDMetadataDocumentAllowedDomainSuffixes(_ context.Context) []string {
	// DEFAULT MISS ASVS v5.0.0-13.2.4: outbound destinations should be on an allowlist; the default is empty, so once a
	// resolver is configured a Client ID Metadata Document is fetched from any host which is not at a special-use
	// address.
	return c.ClientIDMetadataDocumentAllowedDomainSuffixes
}

// GetOpenIDFederationClientResolver returns the OpenID Federation client resolver, or nil when disabled.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
func (c *Config) GetOpenIDFederationClientResolver(_ context.Context) OpenIDFederationClientResolver {
	return c.OpenIDFederationClientResolver
}

// GetOpenIDFederationHTTPClient returns the HTTP client used to fetch a URL taken from the metadata of a client
// registered through OpenID Federation. There is no default.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (c *Config) GetOpenIDFederationHTTPClient(_ context.Context) *resilient.Client {
	return c.OpenIDFederationHTTPClient
}

// GetOpenIDFederationJWKSFetcherStrategy returns the strategy used to fetch the 'jwks_uri' of a client registered
// through OpenID Federation. There is no default.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func (c *Config) GetOpenIDFederationJWKSFetcherStrategy(_ context.Context) jwt.JWKSFetcherStrategy {
	return c.OpenIDFederationJWKSFetcherStrategy
}

// GetOpenIDFederationClientRegistrationTypes returns the supported OpenID Federation client registration types. It is
// empty by default, which disables OpenID Federation client registration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
func (c *Config) GetOpenIDFederationClientRegistrationTypes(_ context.Context) []string {
	return c.OpenIDFederationClientRegistrationTypes
}

// GetOpenIDFederationMetadata returns the OpenID Federation metadata which is published with the registration types.
// There is no default.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
func (c *Config) GetOpenIDFederationMetadata(_ context.Context) *OpenIDFederationMetadata {
	return c.OpenIDFederationMetadata
}

// GetOpenIDFederationReservedIdentifiers returns the Entity Identifiers of the Trust Anchors and of the superiors of
// this authorization server.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func (c *Config) GetOpenIDFederationReservedIdentifiers(_ context.Context) []string {
	return c.OpenIDFederationReservedIdentifiers
}

// GetAllowedJWTAssertionAudiences returns the audiences accepted for an RFC 7523 JWT authorization grant in addition
// to the issuer identifier and the token endpoint URL. See AllowedJWTAssertionAudiencesProvider.
func (c *Config) GetAllowedJWTAssertionAudiences(ctx context.Context) []string {
	return c.AllowedJWTAssertionAudiences
}

// GetDisableClientAssertionIssuerAudience returns whether a JWT client authentication assertion may carry an 'aud'
// claim other than this server's issuer identifier as its sole value. When true, the sole 'aud' value may be the
// issuer identifier, or the EndpointURLs value or RFC 8705 mutual TLS alias of the endpoint the assertion is presented
// to. An 'aud' claim with more than one value is rejected either way. Defaults to false.
//
// See: https://www.rfc-editor.org/rfc/rfc10070#section-4
// See: https://www.rfc-editor.org/rfc/rfc10070#section-5
func (c *Config) GetDisableClientAssertionIssuerAudience(ctx context.Context) (disable bool) {
	// ASVS v5.0.0-9.2.3: a token must be meant for this service, so a client assertion must have the issuer as its sole
	// audience unless this is set, which is not the default.
	return c.DisableClientAssertionIssuerAudience
}

// GetRequireStringClientAssertionAudience returns true if a JWT client authentication assertion which must have the
// issuer identifier as its sole audience must carry it as a JSON string and not as an array. Defaults to false.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func (c *Config) GetRequireStringClientAssertionAudience(_ context.Context) (require bool) {
	// ASVS v5.0.0-9.2.3: a token must be meant for this service; an assertion must have the issuer as its sole audience
	// in either form, and this also refuses the array form.
	return c.RequireStringClientAssertionAudience
}

// GetClientAssertionClientSecretEncryptionDisabled returns whether client assertions encrypted with a key derived from
// the client secret are rejected. See ClientAssertionClientSecretEncryptionDisabledProvider.
func (c *Config) GetClientAssertionClientSecretEncryptionDisabled(ctx context.Context) (disabled bool) {
	return c.ClientAssertionClientSecretEncryptionDisabled
}

// GetAllowedIntrospectionAudiences returns the audiences permitted for an Access Token used to authenticate a request
// to the introspection endpoint.
func (c *Config) GetAllowedIntrospectionAudiences(ctx context.Context) (audiences []string) {
	return c.AllowedIntrospectionAudiences
}

// GetAllowedIntrospectionScopes returns the scopes permitted for an Access Token used to authenticate a request to the
// introspection endpoint. Defaults to consts.ScopeIntrospection.
func (c *Config) GetAllowedIntrospectionScopes(ctx context.Context) (scopes []string) {
	if len(c.AllowedIntrospectionScopes) == 0 {
		// ASVS v5.0.0-8.2.1, v5.0.0-10.3.2: function level access needs an explicit permission, so an access token
		// which authorizes introspection must have this scope.
		return []string{consts.ScopeIntrospection}
	}

	return c.AllowedIntrospectionScopes
}

// GetFormPostHTMLTemplate returns the HTML template used to render the authorization response when the 'response_mode'
// is 'form_post'.
func (c *Config) GetFormPostHTMLTemplate(ctx context.Context) *template.Template {
	return c.FormPostHTMLTemplate
}

// GetFormPostResponseWriter returns the FormPostResponseWriter used to write the form post response. Defaults to
// DefaultFormPostResponseWriter.
func (c *Config) GetFormPostResponseWriter(ctx context.Context) FormPostResponseWriter {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.formPostResponseWriterOnce.Do(func() {
		if c.FormPostResponseWriter == nil {
			c.FormPostResponseWriter = DefaultFormPostResponseWriter
		}
	})

	return c.FormPostResponseWriter
}

// GetMessageCatalog returns the message catalog used for i18n.
func (c *Config) GetMessageCatalog(ctx context.Context) i18n.MessageCatalog {
	return c.MessageCatalog
}

// GetResponseModeHandlers returns the handlers which perform response mode formatting. Defaults to a
// DefaultResponseModeHandler.
func (c *Config) GetResponseModeHandlers(ctx context.Context) ResponseModeHandlers {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.responseModeHandlersOnce.Do(func() {
		if len(c.ResponseModeHandlers) == 0 {
			c.ResponseModeHandlers = []ResponseModeHandler{&DefaultResponseModeHandler{Config: c}}
		}
	})

	return c.ResponseModeHandlers
}

// GetResponseModeParameterHandlers returns the handlers which inject additional parameters into the authorize
// responses.
func (c *Config) GetResponseModeParameterHandlers(ctx context.Context) ResponseModeParameterHandlers {
	return c.ResponseModeParameterHandlers
}

// GetSendDebugMessagesToClients returns whether error debug messages are included in response payloads.
func (c *Config) GetSendDebugMessagesToClients(ctx context.Context) bool {
	// ASVS v5.0.0-13.4.2, v5.0.0-16.5.1: debug details must not reach the consumer, so they are withheld unless this is
	// set, which is not the default.
	return c.SendDebugMessagesToClients
}

// GetClientAuthenticationRealm returns the ClientAuthenticationRealm, or 'oauth2' when it is unset.
func (c *Config) GetClientAuthenticationRealm(ctx context.Context) (realm string) {
	return cmp.Or(c.ClientAuthenticationRealm, defaultClientAuthenticationRealm)
}

// GetRevokeRefreshTokensExplicit returns true if a refresh token should only be revoked explicitly.
func (c *Config) GetRevokeRefreshTokensExplicit(ctx context.Context) bool {
	return c.RevokeRefreshTokensExplicit
}

// GetEnforceRevokeFlowRevokeRefreshTokensExplicitClient returns true if a RevokeFlowRevokeRefreshTokensExplicitClient
// returning false should be enforced.
func (c *Config) GetEnforceRevokeFlowRevokeRefreshTokensExplicitClient(ctx context.Context) bool {
	return c.EnforceRevokeFlowRevokeRefreshTokensExplicitClient
}

// GetIssuer returns the canonical issuer identifier of the authorization server. Has no default.
func (c *Config) GetIssuer(ctx context.Context) (issuer string) {
	return c.Issuer
}

// GetEndpointURLs returns the absolute URLs of the endpoints of the authorization server. Has no default.
func (c *Config) GetEndpointURLs(ctx context.Context) (urls EndpointURLs) {
	return c.EndpointURLs
}

// GetIDTokenValidationStrategy returns the strategy which validates ID Tokens presented to the authorization server by
// a client. Has no default.
func (c *Config) GetIDTokenValidationStrategy(ctx context.Context) (strategy TokenValidationStrategy) {
	return c.IDTokenValidationStrategy
}

// GetBackChannelLogoutTokenStrategy returns the strategy which generates the Logout Tokens for OpenID Connect
// Back-Channel Logout. Has no default.
func (c *Config) GetBackChannelLogoutTokenStrategy(ctx context.Context) (strategy BackChannelLogoutTokenStrategy) {
	return c.BackChannelLogoutTokenStrategy
}

// GetBackChannelLogoutLifespan returns the lifespan of a Logout Token. Defaults to 2 minutes.
//
// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#Security
func (c *Config) GetBackChannelLogoutLifespan(ctx context.Context) (lifespan time.Duration) {
	// ASVS v5.0.0-10.5.5: a logout token should expire within about 2 minutes to limit forced logout by replay, which
	// is the default.
	return positiveOr(c.BackChannelLogoutLifespan, defaultBackChannelLogoutLifespan)
}

// GetBackChannelLogoutConcurrency returns the maximum number of Back-Channel Logout requests delivered concurrently.
// Defaults to 10.
func (c *Config) GetBackChannelLogoutConcurrency(ctx context.Context) (n int) {
	// ASVS v5.0.0-15.2.2: resource demanding work must be bounded, so at most this many logout tokens are delivered at
	// once.
	return positiveOr(c.BackChannelLogoutConcurrency, defaultBackChannelLogoutConcurrency)
}

// GetAuthorizationServerIdentificationEnabled returns true unless DisableAuthorizationServerIdentification is set.
//
// See: https://datatracker.ietf.org/doc/html/rfc9207#section-2
func (c *Config) GetAuthorizationServerIdentificationEnabled(ctx context.Context) (enabled bool) {
	// ASVS v5.0.0-10.2.2: a client of several authorization servers needs a defence against mix-up attacks, so the
	// 'iss' authorization response parameter is returned by default.
	return !c.DisableAuthorizationServerIdentification
}

// GetIntrospectionJWTResponseStrategy returns the signer for introspection responses. Has no default.
func (c *Config) GetIntrospectionJWTResponseStrategy(ctx context.Context) jwt.Strategy {
	return c.IntrospectionJWTResponseStrategy
}

// GetGrantTypeJWTBearerIssuedDateOptional returns the GrantTypeJWTBearerIssuedDateOptional field.
func (c *Config) GetGrantTypeJWTBearerIssuedDateOptional(ctx context.Context) bool {
	// ASVS v5.0.0-9.2.1: the validity time span must be verified, so the 'iat' claim it is measured from is required
	// unless this is set, which is not the default.
	return c.GrantTypeJWTBearerIssuedDateOptional
}

// GetGrantTypeJWTBearerIDOptional returns the GrantTypeJWTBearerIDOptional field.
func (c *Config) GetGrantTypeJWTBearerIDOptional(ctx context.Context) bool {
	// ASVS v5.0.0-2.3.4: a single use grant must not be usable twice, so the 'jti' claim is required unless this is
	// set, which is not the default.
	return c.GrantTypeJWTBearerIDOptional
}

// GetGrantTypeJWTBearerCanSkipClientAuth returns the GrantTypeJWTBearerCanSkipClientAuth field.
func (c *Config) GetGrantTypeJWTBearerCanSkipClientAuth(ctx context.Context) bool {
	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated, so the JWT bearer grant requires it unless this
	// is set, which is not the default.
	return c.GrantTypeJWTBearerCanSkipClientAuth
}

// GetEnforcePKCE If set to true, public clients must use PKCE.
func (c *Config) GetEnforcePKCE(ctx context.Context) bool {
	// DEFAULT MISS ASVS v5.0.0-10.4.6: PKCE must be required for every use of the code grant; the default requires it
	// of public and native clients and lets a confidential client omit it.
	return c.EnforcePKCE
}

// GetPKCEMissingVerifierInvalidRequest returns true if a token request which omits the 'code_verifier' for an
// authorization code issued with a 'code_challenge' fails as 'invalid_request' instead of 'invalid_grant'.
func (c *Config) GetPKCEMissingVerifierInvalidRequest(ctx context.Context) bool {
	return c.PKCEMissingVerifierInvalidRequest
}

// GetEnablePKCEPlainChallengeMethod returns whether or not to allow the plain challenge method (S256 should be used whenever possible, plain is really discouraged).
func (c *Config) GetEnablePKCEPlainChallengeMethod(ctx context.Context) bool {
	// ASVS v5.0.0-10.4.6: the 'plain' code challenge method must not be accepted, and is not unless this is set, which
	// is not the default.
	return c.EnablePKCEPlainChallengeMethod
}

// GetAllowPublicClientsWithoutPKCE returns the value of AllowPublicClientsWithoutPKCE.
func (c *Config) GetAllowPublicClientsWithoutPKCE(ctx context.Context) bool {
	// ASVS v5.0.0-10.4.6: PKCE must be required, and is for public and native clients unless this is set, which is not
	// the default.
	return c.AllowPublicClientsWithoutPKCE
}

// GetEnforceAuthenticationRequirements returns the value of EnforceAuthenticationRequirements.
func (c *Config) GetEnforceAuthenticationRequirements(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-7.5.3, v5.0.0-7.6.1: re-authentication and authentication strength should be enforced as
	// requested; the default only holds an ID Token to 'max_age' and leaves 'acr_values' for the client to check.
	return c.EnforceAuthenticationRequirements
}

// GetEnableRedirectFragmentGuard returns the value of EnableRedirectFragmentGuard.
func (c *Config) GetEnableRedirectFragmentGuard(_ context.Context) (enable bool) {
	return c.EnableRedirectFragmentGuard
}

// GetAllowPostLogoutRedirectWithoutIDTokenHint returns the value of AllowPostLogoutRedirectWithoutIDTokenHint.
func (c *Config) GetAllowPostLogoutRedirectWithoutIDTokenHint(_ context.Context) (allow bool) {
	// ASVS v5.0.0-3.7.2, v5.0.0-10.6.2: logout requests must be validated and redirects limited to trusted
	// destinations, so a post logout redirect needs an 'id_token_hint' unless this is set, which is not the default.
	return c.AllowPostLogoutRedirectWithoutIDTokenHint
}

// GetFrontChannelLogoutEnabled returns the value of FrontChannelLogoutEnabled.
func (c *Config) GetFrontChannelLogoutEnabled(_ context.Context) (enabled bool) {
	return c.FrontChannelLogoutEnabled
}

// GetSessionStateStrategy returns the value of SessionStateStrategy.
func (c *Config) GetSessionStateStrategy(_ context.Context) (strategy SessionStateStrategy) {
	return c.SessionStateStrategy
}

// GetCheckSessionIFrameHTMLTemplate returns the value of CheckSessionIFrameHTMLTemplate.
func (c *Config) GetCheckSessionIFrameHTMLTemplate(_ context.Context) (t *template.Template) {
	return c.CheckSessionIFrameHTMLTemplate
}

// GetPreserveIDTokenNullClaims returns the value of PreserveIDTokenNullClaims.
func (c *Config) GetPreserveIDTokenNullClaims(ctx context.Context) bool {
	return c.PreserveIDTokenNullClaims
}

// GetPreserveUserinfoNullClaims returns the value of PreserveUserinfoNullClaims.
func (c *Config) GetPreserveUserinfoNullClaims(ctx context.Context) bool {
	return c.PreserveUserinfoNullClaims
}

// GetEnforceClaimsParameter returns the value of EnforceClaimsParameter.
func (c *Config) GetEnforceClaimsParameter(ctx context.Context) bool {
	// DEFAULT MISS ASVS v5.0.0-7.6.1: re-authentication should be enforced as requested; by default an essential 'acr'
	// or 'auth_time' in the 'claims' parameter is not.
	return c.EnforceClaimsParameter
}

// GetRFC9470StepUpAuthenticationEnabled returns the value of RFC9470StepUpAuthenticationEnabled.
func (c *Config) GetRFC9470StepUpAuthenticationEnabled(ctx context.Context) bool {
	return c.RFC9470StepUpAuthenticationEnabled
}

// GetSanitationWhiteList returns the value of SanitationWhiteList.
func (c *Config) GetSanitationWhiteList(ctx context.Context) []string {
	// ASVS v5.0.0-14.2.7, v5.0.0-15.3.1: sensitive data should be minimized, so only the form values the token endpoint
	// needs and those named here are stored.
	return c.SanitationWhiteList
}

// GetIncludeRedirectScopeParam returns whether the 'scope' parameter is returned in an authorization response of the
// 'code' response type.
func (c *Config) GetIncludeRedirectScopeParam(ctx context.Context) bool {
	return c.IncludeRedirectScopeParam
}

// GetJWTScopeField returns the claim key the scope is set in for a JWT.
func (c *Config) GetJWTScopeField(ctx context.Context) jwt.JWTScopeFieldEnum {
	return c.JWTScopeClaimKey
}

// GetJWTSecuredAuthorizeResponseModeStrategy returns the signer for the JWT Secured Authorization Response Mode. Has no
// default.
func (c *Config) GetJWTSecuredAuthorizeResponseModeStrategy(ctx context.Context) jwt.Strategy {
	return c.JWTSecuredAuthorizeResponseModeStrategy
}

// GetJWTStrategy returns the jwt.Strategy used for less specific cases. Defaults to a jwt.DefaultStrategy.
func (c *Config) GetJWTStrategy(ctx context.Context) jwt.Strategy {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.jwtStrategyOnce.Do(func() {
		if c.JWTStrategy == nil {
			c.JWTStrategy = &jwt.DefaultStrategy{
				Config: c,
			}
		}
	})

	return c.JWTStrategy
}

// GetJWTProfileAccessTokenDefaultAudience returns the default resource indicators of a JWT profile access token.
func (c *Config) GetJWTProfileAccessTokenDefaultAudience(ctx context.Context) (audience []string) {
	return c.JWTProfileAccessTokenDefaultAudience
}

// GetEnforceJWTProfileAccessTokens returns whether JWT Profile Access Tokens are issued to all clients.
func (c *Config) GetEnforceJWTProfileAccessTokens(ctx context.Context) (enable bool) {
	return c.EnforceJWTProfileAccessTokens
}

// GetAllowedPrompts returns the configured OpenID Connect prompt values. SupportedPromptValues applies the default when
// none are configured.
func (c *Config) GetAllowedPrompts(_ context.Context) []string {
	return c.AllowedPromptValues
}

// GetScopeStrategy returns the scope strategy to be used. Defaults to glob scope strategy.
func (c *Config) GetScopeStrategy(_ context.Context) ScopeStrategy {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.scopeStrategyOnce.Do(func() {
		if c.ScopeStrategy == nil {
			// ASVS v5.0.0-8.2.1, v5.0.0-10.4.11: only the scopes assigned to a client may be granted; a wildcard
			// matches only where the registration of the client has one.
			c.ScopeStrategy = WildcardScopeStrategy
		}
	})

	return c.ScopeStrategy
}

// GetAudienceStrategy returns the audience matching strategy. Defaults to ExactAudienceStrategy
// (audience parameter values are matched against the client's allowed audience list via exact string equality).
func (c *Config) GetAudienceStrategy(_ context.Context) AudienceStrategy {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.audienceStrategyOnce.Do(func() {
		if c.AudienceStrategy == nil {
			// ASVS v5.0.0-9.2.4: a requested audience must be validated by the issuer, so it must be one of those
			// registered for the client.
			c.AudienceStrategy = DefaultAudienceStrategy
		}
	})

	return c.AudienceStrategy
}

// GetResourceStrategy returns the RFC 8707 resource indicator matching strategy. Defaults to
// DefaultAudienceStrategy, which requires an exact match against the client's allowed resource list.
func (c *Config) GetResourceStrategy(_ context.Context) ResourceStrategy {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.resourceStrategyOnce.Do(func() {
		if c.ResourceStrategy == nil {
			// ASVS v5.0.0-9.2.4: a requested resource must be validated by the issuer, so it must be one of those
			// registered for the client.
			c.ResourceStrategy = DefaultAudienceStrategy
		}
	})

	return c.ResourceStrategy
}

// GetAuthorizationDetailsTypeHandlers returns the configured RFC 9396 authorization details type handlers keyed by
// the type each implements. When two handlers share a Type, the last one wins.
func (c *Config) GetAuthorizationDetailsTypeHandlers(_ context.Context) map[string]AuthorizationDetailsTypeHandler {
	handlers := make(map[string]AuthorizationDetailsTypeHandler, len(c.AuthorizationDetailsTypeHandlers))

	for _, handler := range c.AuthorizationDetailsTypeHandlers {
		if handler != nil {
			handlers[handler.Type()] = handler
		}
	}

	return handlers
}

// GetAuthorizationDetailsMaxObjects returns the maximum number of RFC 9396 authorization details objects accepted in
// a single 'authorization_details' parameter. Defaults to 32.
func (c *Config) GetAuthorizationDetailsMaxObjects(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the number of authorization details objects is limited, and
	// the limit cannot be turned off.
	return positiveOr(c.AuthorizationDetailsMaxObjects, defaultAuthorizationDetailsMaxObjects)
}

// GetClaimsParameterMaxLength returns the maximum length in bytes of the OpenID Connect 1.0 'claims' request
// parameter. Defaults to 8192.
func (c *Config) GetClaimsParameterMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the 'claims' parameter is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.ClaimsParameterMaxLength, defaultClaimsParameterMaxLength)
}

// GetAuthorizeRequestMaxLength returns the maximum combined length in bytes of the query and the form body of an
// authorization request. Defaults to 10240.
func (c *Config) GetAuthorizeRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the authorization request is limited, and the
	// limit cannot be turned off.
	return positiveOr(c.AuthorizeRequestMaxLength, defaultAuthorizeRequestMaxLength)
}

// GetPushedAuthorizeRequestMaxLength returns the maximum combined length in bytes of the query and the form body of a
// pushed authorization request. Defaults to 65536.
func (c *Config) GetPushedAuthorizeRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the pushed authorization request is limited, and
	// the limit cannot be turned off.
	return positiveOr(c.PushedAuthorizeRequestMaxLength, defaultPushedAuthorizeRequestMaxLength)
}

// GetDeviceAuthorizeRequestMaxLength returns the maximum combined length in bytes of the query and the form body of a
// device authorization request. Defaults to 32768.
func (c *Config) GetDeviceAuthorizeRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the device authorization request is limited, and
	// the limit cannot be turned off.
	return positiveOr(c.DeviceAuthorizeRequestMaxLength, defaultDeviceAuthorizeRequestMaxLength)
}

// GetDeviceUserAuthorizeRequestMaxLength returns the maximum combined length in bytes of the query and the form body
// of a device user authorization request. Defaults to 8192.
func (c *Config) GetDeviceUserAuthorizeRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the device user code request is limited, and the
	// limit cannot be turned off.
	return positiveOr(c.DeviceUserAuthorizeRequestMaxLength, defaultDeviceUserAuthorizeRequestMaxLength)
}

// GetBackChannelAuthenticationRequestMaxLength returns the maximum combined length in bytes of the query and the form
// body of a backchannel authentication request. Defaults to 65536.
func (c *Config) GetBackChannelAuthenticationRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the backchannel authentication request is
	// limited, and the limit cannot be turned off.
	return positiveOr(c.BackChannelAuthenticationRequestMaxLength, defaultBackChannelAuthenticationRequestMaxLength)
}

// GetAccessRequestMaxLength returns the maximum combined length in bytes of the query and the form body of a token
// request. Defaults to 65536.
func (c *Config) GetAccessRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the token request is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.AccessRequestMaxLength, defaultAccessRequestMaxLength)
}

// GetRevocationRequestMaxLength returns the maximum combined length in bytes of the query and the form body of a
// revocation request. Defaults to 32768.
func (c *Config) GetRevocationRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the revocation request is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.RevocationRequestMaxLength, defaultRevocationRequestMaxLength)
}

// GetIntrospectionRequestMaxLength returns the maximum combined length in bytes of the query and the form body of an
// introspection request. Defaults to 32768.
func (c *Config) GetIntrospectionRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the introspection request is limited, and the
	// limit cannot be turned off.
	return positiveOr(c.IntrospectionRequestMaxLength, defaultIntrospectionRequestMaxLength)
}

// GetUserinfoRequestMaxLength returns the maximum combined length in bytes of the query and the form body of a
// UserInfo request. Defaults to 16384.
func (c *Config) GetUserinfoRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the UserInfo request is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.UserinfoRequestMaxLength, defaultUserinfoRequestMaxLength)
}

// GetRPInitiatedLogoutRequestMaxLength returns the maximum combined length in bytes of the query and the form body of
// a logout request. Defaults to 16384.
func (c *Config) GetRPInitiatedLogoutRequestMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the logout request is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.RPInitiatedLogoutRequestMaxLength, defaultRPInitiatedLogoutRequestMaxLength)
}

// GetDisableRequestQueryEncodingValidation returns true if a request whose query has characters which must be
// percent-encoded is accepted.
func (c *Config) GetDisableRequestQueryEncodingValidation(_ context.Context) (disable bool) {
	// ASVS v5.0.0-2.2.1: input must match its expected structure, so a query with characters which must be
	// percent-encoded is refused unless this is set, which is not the default.
	return c.DisableRequestQueryEncodingValidation
}

// GetEnforceStrictRequestQueryEncodingValidation returns true if a request whose query is not encoded in the
// 'application/x-www-form-urlencoded' format is refused.
func (c *Config) GetEnforceStrictRequestQueryEncodingValidation(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-1.5.3: Level 3 requires parsers to use the same character encoding; by default a query
	// name or value which is not UTF-8 is not refused.
	return c.EnforceStrictRequestQueryEncodingValidation
}

// GetRequestObjectMaxLength returns the maximum length in bytes of the Request Object of an authorization request.
// Defaults to 65536.
func (c *Config) GetRequestObjectMaxLength(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the size of the Request Object is limited, and the limit
	// cannot be turned off.
	return positiveOr(c.RequestObjectMaxLength, defaultRequestObjectMaxLength)
}

// GetClientCredentialsFlowImplicitGrantRequested returns true if the client credentials grant should implicitly grant
// all requested and validated scopes and audiences.
func (c *Config) GetClientCredentialsFlowImplicitGrantRequested(_ context.Context) bool {
	return c.ClientCredentialsFlowImplicitGrantRequested
}

// GetAuthorizeCodeLifespan returns how long an authorize code should be valid. Defaults to two minutes. Authorization
// codes must be short lived, with a recommended maximum lifetime of 10 minutes.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
func (c *Config) GetAuthorizeCodeLifespan(_ context.Context) time.Duration {
	// DEFAULT MISS ASVS v5.0.0-10.4.3: an authorization code may last 10 minutes for Levels 1 and 2, which the 2 minute
	// default meets, and 1 minute for Level 3, which it does not.
	return cmp.Or(c.AuthorizeCodeLifespan, time.Minute*2)
}

// GetIDTokenLifespan returns how long an id token should be valid. Defaults to one hour.
func (c *Config) GetIDTokenLifespan(_ context.Context) time.Duration {
	return cmp.Or(c.IDTokenLifespan, time.Hour)
}

// GetRFC8628CodeLifespan returns the device and user code lifespan. Defaults to ten minutes.
func (c *Config) GetRFC8628CodeLifespan(_ context.Context) time.Duration {
	// ASVS v5.0.0-6.5.5: an out-of-band code may last at most 10 minutes, which is the default for the device and user
	// code.
	return positiveOr(c.RFC8628CodeLifespan, time.Minute*10)
}

// GetAccessTokenLifespan returns how long an access token should be valid. Defaults to one hour.
func (c *Config) GetAccessTokenLifespan(_ context.Context) time.Duration {
	return cmp.Or(c.AccessTokenLifespan, time.Hour)
}

// GetDisableRefreshTokenExpirationParameters returns true when the refresh token expiration parameters are disabled.
func (c *Config) GetDisableRefreshTokenExpirationParameters(_ context.Context) (disable bool) {
	return c.DisableRefreshTokenExpirationParameters
}

// GetRefreshTokenLifespan sets how long a refresh token is going to be valid. Defaults to 30 days. Set to -1 for
// refresh tokens that never expire.
func (c *Config) GetRefreshTokenLifespan(_ context.Context) time.Duration {
	// ASVS v5.0.0-10.4.8: a refresh token must expire, which it does 30 days after it is issued by default; see
	// GetRefreshTokenMaximumLifespan for the absolute limit.
	return cmp.Or(c.RefreshTokenLifespan, time.Hour*24*30)
}

// GetJWTSecuredAuthorizeResponseModeLifespan returns how long a JWT issued by the JWT Secured Authorize Response Mode should be valid. Defaults to 10 minutes.
func (c *Config) GetJWTSecuredAuthorizeResponseModeLifespan(_ context.Context) time.Duration {
	return cmp.Or(c.JWTSecuredAuthorizeResponseModeLifespan, time.Minute*10)
}

// GetAuthorizationSignedResponseAlgValues returns the JWS algorithms which may sign a JWT Secured Authorization Response
// Mode response, or nil for every supported algorithm.
func (c *Config) GetAuthorizationSignedResponseAlgValues(_ context.Context) []string {
	return c.AuthorizationSignedResponseAlgValues
}

// GetIntrospectionSignedResponseAlgValues returns the JWS algorithms which may sign an RFC 9701 introspection response,
// or nil for every supported algorithm.
func (c *Config) GetIntrospectionSignedResponseAlgValues(_ context.Context) []string {
	return c.IntrospectionSignedResponseAlgValues
}

// GetBCryptCost returns the bcrypt cost factor. Defaults to 12.
func (c *Config) GetBCryptCost(_ context.Context) int {
	// ASVS v5.0.0-11.4.2: secrets must be stored with a computationally intensive hash; the default is bcrypt with a
	// cost of 12, over the approved minimum of 10.
	return cmp.Or(c.HashCost, DefaultBCryptWorkFactor)
}

// GetEnableRSA15KeyManagement returns true if the 'RSA1_5' JWE key management algorithm is permitted.
func (c *Config) GetEnableRSA15KeyManagement(_ context.Context) bool {
	// ASVS v5.0.0-11.3.1: PKCS#1 v1.5 encryption padding must not be used, so 'RSA1_5' is refused unless this is set,
	// which is not the default.
	return c.EnableRSA15KeyManagement
}

// GetJWEPBES2CountMinimum returns JWEPBES2CountMinimum if positive. Defaults to jwt.DefaultJWEPBES2CountMinimum.
func (c *Config) GetJWEPBES2CountMinimum(_ context.Context) int {
	// DEFAULT MISS ASVS v5.0.0-11.4.4: keys derived from passwords need enough PBKDF2 iterations, which are at least
	// 600,000 with SHA-256, and the default minimum is 200,000.
	return positiveOr(c.JWEPBES2CountMinimum, jwt.DefaultJWEPBES2CountMinimum)
}

// GetJWEPBES2CountMaximum returns JWEPBES2CountMaximum if positive. Defaults to jwt.DefaultJWEPBES2CountMaximum.
func (c *Config) GetJWEPBES2CountMaximum(_ context.Context) int {
	// ASVS v5.0.0-15.2.2: costly operations must be bounded, so the PBKDF2 iterations a sender can demand are limited.
	return positiveOr(c.JWEPBES2CountMaximum, jwt.DefaultJWEPBES2CountMaximum)
}

// GetJWKSFetcherStrategy returns the jwt.JWKSFetcherStrategy.
func (c *Config) GetJWKSFetcherStrategy(_ context.Context) jwt.JWKSFetcherStrategy {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.jwksFetcherStrategyOnce.Do(func() {
		if c.JWKSFetcherStrategy == nil {
			c.JWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy()
		}
	})

	return c.JWKSFetcherStrategy
}

// GetClientJWKSFetcherStrategy returns the strategy used to fetch the 'jwks_uri' of the given client, which is the
// OpenIDFederationJWKSFetcherStrategy for a client registered through OpenID Federation, or for any other client whose
// identifier is an Entity Identifier while any part of OpenID Federation is configured, and may then be nil. It is the
// ClientIDMetadataDocumentJWKSFetcherStrategy for a client resolved from a Client ID Metadata Document, or for any
// client whose identifier is a Client Identifier URL while the feature is enabled, and may then be nil. Otherwise it is
// the JWKSFetcherStrategy wrapped by SpecialUseAddressGuardJWKSFetcherStrategy, which refuses special-use addresses
// unless DisableSpecialUseAddressGuard is true or it is not a *DefaultJWKSFetcherStrategy.
func (c *Config) GetClientJWKSFetcherStrategy(ctx context.Context, client any) jwt.JWKSFetcherStrategy {
	if isClientIDMetadataDocumentFetchClient(ctx, c, client) {
		return c.ClientIDMetadataDocumentJWKSFetcherStrategy
	}

	if isOpenIDFederationFetchClient(ctx, c, client) {
		if reflection.IsNil(c.OpenIDFederationJWKSFetcherStrategy) {
			// ASVS v5.0.0-1.3.6, v5.0.0-16.5.3: fail closed, so without a dedicated fetcher the keys of a federated
			// client are not fetched.
			return nil
		}

		return c.OpenIDFederationJWKSFetcherStrategy
	}

	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: a location a client supplies must not reach internal services, so its
	// 'jwks_uri' is fetched through the special-use address guard by default.
	return SpecialUseAddressGuardJWKSFetcherStrategy(ctx, c, c.GetJWKSFetcherStrategy(ctx))
}

// GetTokenEntropy returns the entropy of the "message" part of a HMAC Token. Defaults to 32.
func (c *Config) GetTokenEntropy(_ context.Context) int {
	// ASVS v5.0.0-7.2.3, v5.0.0-11.5.1: reference tokens need at least 128 bits of entropy from a CSPRNG; the default
	// is 32 random bytes, being 256 bits.
	return cmp.Or(c.TokenEntropy, 32)
}

// GetPublicClientIdentityChecker returns the checker to check if an authorization request assures the identity of a
// public client. Defaults to oauth2.IsPublicClientIdentityAssured.
func (c *Config) GetPublicClientIdentityChecker(_ context.Context) func(context.Context, AuthorizeRequester) bool {
	if c.PublicClientIdentityChecker == nil {
		// ASVS v5.0.0-10.7.1: when the identity of a client is not assured the user must be asked for consent, so by
		// default 'prompt=none' is refused for such a public client.
		return IsPublicClientIdentityAssured
	}

	return c.PublicClientIdentityChecker
}

// GetRedirectSecureChecker returns the configured RedirectSecureChecker, or nil when none is configured, in which case
// ValidateRedirectURISecurity applies IsRedirectURISecureForClient.
func (c *Config) GetRedirectSecureChecker(_ context.Context) func(context.Context, *url.URL) bool {
	// ASVS v5.0.0-12.2.1: external connections must use TLS; without a checker the default permits 'http' only for a
	// native client on a loopback address.
	return c.RedirectSecureChecker
}

// GetAllowInsecureRedirectURIForPublicClients returns the value of AllowInsecureRedirectURIForPublicClients.
func (c *Config) GetAllowInsecureRedirectURIForPublicClients(_ context.Context) (allow bool) {
	// ASVS v5.0.0-12.2.1: external connections must use TLS, so public clients are held to the redirect URI check
	// unless this is set, which is not the default.
	return c.AllowInsecureRedirectURIForPublicClients
}

// GetRefreshTokenScopes returns which scopes will provide refresh tokens.
func (c *Config) GetRefreshTokenScopes(_ context.Context) []string {
	if c.RefreshTokenScopes == nil {
		return []string{consts.ScopeOffline, consts.ScopeOfflineAccess}
	}

	return c.RefreshTokenScopes
}

// GetRefreshTokenOnlineScopes returns the value of RefreshTokenOnlineScopes.
func (c *Config) GetRefreshTokenOnlineScopes(_ context.Context) (scopes []string) {
	return c.RefreshTokenOnlineScopes
}

// GetMinParameterEntropy returns MinParameterEntropy if set. Defaults to oauth2.MinParameterEntropy.
func (c *Config) GetMinParameterEntropy(_ context.Context) int {
	// DEFAULT MISS ASVS v5.0.0-11.5.1: non-guessable values need 128 bits of entropy; the client generates 'state' and
	// 'nonce', but the default minimum of 8 characters accepts values which can not have it.
	return cmp.Or(c.MinParameterEntropy, MinParameterEntropy)
}

// GetJWTMaxDuration specified the maximum amount of allowed `exp` time for a JWT. It compares
// the time with the JWT's `exp` time if the JWT time is larger, will cause the JWT to be invalid.
//
// Defaults to a day.
func (c *Config) GetJWTMaxDuration(_ context.Context) time.Duration {
	// ASVS v5.0.0-9.2.1: the validity time span must be verified, and an assertion which claims a longer one than this
	// is refused.
	return cmp.Or(c.GrantTypeJWTBearerMaxDuration, time.Hour*24)
}

// GetClock returns the Clock, which is nil when unset.
func (c *Config) GetClock(_ context.Context) Clock {
	return c.Clock
}

// GetJWTClockSkew returns how far into the future an 'iat' or 'nbf' claim may be in a JWT received from a client.
// Defaults to 10 seconds when zero, is disabled when negative, and is capped at 60 seconds.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func (c *Config) GetJWTClockSkew(_ context.Context) time.Duration {
	switch {
	case c.JWTClockSkew == 0:
		// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, so the tolerance for clock
		// differences is 10 seconds.
		return defaultJWTClockSkew
	case c.JWTClockSkew < 0:
		return 0
	default:
		// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, so the tolerance can not be
		// configured over 60 seconds.
		return min(c.JWTClockSkew, maxJWTClockSkew)
	}
}

// GetClientAuthenticationStrategy returns the configured client authentication strategy.
// Defaults to nil.
// Note that on a nil strategy `oauth2.Fosite` fallbacks to its default client authentication strategy
// `oauth2.Fosite.DefaultClientAuthenticationStrategy`.
func (c *Config) GetClientAuthenticationStrategy(_ context.Context) ClientAuthenticationStrategy {
	return c.ClientAuthenticationStrategy
}

// GetDisableRefreshTokenValidation returns whether to disable the validation of the refresh token.
func (c *Config) GetDisableRefreshTokenValidation(_ context.Context) bool {
	return c.DisableRefreshTokenValidation
}

// GetDisableRefreshTokenRotation returns whether the refresh token grant keeps the presented refresh token.
func (c *Config) GetDisableRefreshTokenRotation(_ context.Context) bool {
	// ASVS v5.0.0-10.4.5: refresh token replay must be mitigated for public clients, so rotation is the default, and
	// turning it off does not apply to a public client whose refresh token is not sender-constrained.
	return c.DisableRefreshTokenRotation
}

// GetRefreshTokenGracePeriod returns the time a rotated refresh token remains redeemable after it is first redeemed.
// Defaults to 0, which is none.
func (c *Config) GetRefreshTokenGracePeriod(_ context.Context) time.Duration {
	// ASVS v5.0.0-10.4.5: a used refresh token must be invalidated, which happens at once by default, and a grace
	// period does not apply to a public client whose refresh token is not sender-constrained.
	return c.RefreshTokenGracePeriod
}

// GetRefreshTokenMaximumLifespan returns the maximum lifespan of a grant's refresh tokens. Defaults to 0, which applies
// no limit.
func (c *Config) GetRefreshTokenMaximumLifespan(_ context.Context) time.Duration {
	// DEFAULT MISS ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration also when they slide; the default of
	// 0 sets none, so a grant which keeps being refreshed never expires.
	return c.RefreshTokenMaximumLifespan
}

// GetPushedAuthorizeEndpointHandlers returns the handlers.
func (c *Config) GetPushedAuthorizeEndpointHandlers(ctx context.Context) PushedAuthorizeEndpointHandlers {
	return c.PushedAuthorizeEndpointHandlers
}

// GetPushedAuthorizeRequestURIPrefix is the request URI prefix. This is
// usually 'urn:ietf:params:oauth:request_uri:'.
func (c *Config) GetPushedAuthorizeRequestURIPrefix(ctx context.Context) string {
	return cmp.Or(c.PushedAuthorizeRequestURIPrefix, defaultPARPrefix)
}

// GetPushedAuthorizeContextLifespan is the lifespan of the short-lived PAR context.
func (c *Config) GetPushedAuthorizeContextLifespan(ctx context.Context) time.Duration {
	return positiveOr(c.PushedAuthorizeContextLifespan, defaultPARContextLifetime)
}

// GetRequirePushedAuthorizationRequests indicates if PAR is enforced. In this mode, a client
// cannot pass authorize parameters at the 'authorize' endpoint. The 'authorize' endpoint
// must contain the PAR request_uri.
func (c *Config) GetRequirePushedAuthorizationRequests(ctx context.Context) bool {
	// DEFAULT MISS ASVS v5.0.0-10.4.13, v5.0.0-10.4.15: Level 3 requires the code grant to always use pushed
	// authorization requests, which also protects 'authorization_details' from the user; the default does not.
	return c.RequirePushedAuthorizationRequests
}

// GetRequireRedirectURIPushedAuthorizationRequests indicates if the 'redirect_uri' parameter is required in Pushed
// Authorization Requests.
func (c *Config) GetRequireRedirectURIPushedAuthorizationRequests(ctx context.Context) bool {
	return c.RequireRedirectURIPushedAuthorizationRequests
}

// GetDisablePushedAuthorizationRequestClientRefetch indicates if the client stored with a Pushed Authorization Request
// is used as is when its 'request_uri' is redeemed, instead of the current client registration.
//
// See: https://datatracker.ietf.org/doc/html/rfc9126#section-7.4
func (c *Config) GetDisablePushedAuthorizationRequestClientRefetch(ctx context.Context) bool {
	// ASVS v5.0.0-8.3.2: changes to values used for authorization must apply immediately, so the current client
	// registration is fetched when a pushed request is redeemed unless this is set, which is not the default.
	return c.DisablePushedAuthorizationRequestClientRefetch
}

// GetRequireSignedRequestObject indicates if JWT-Secured Authorization Requests are enforced. In this mode, a client
// cannot pass authorization parameters via the OAuth 2.0 request syntax alone; the request must be protected as a
// signed Request Object provided by either the 'request' or 'request_uri' parameter.
func (c *Config) GetRequireSignedRequestObject(ctx context.Context) bool {
	// DEFAULT MISS ASVS v5.0.0-4.1.5: Level 3 asks for message signatures on highly sensitive requests; the default
	// does not require a signed Request Object.
	return c.RequireSignedRequestObject
}

// GetRequireSignedRequestObjectSkipPushedAuthorizationRequests indicates if the signed Request Object requirement is
// skipped for requests made directly to the Pushed Authorization Request endpoint.
func (c *Config) GetRequireSignedRequestObjectSkipPushedAuthorizationRequests(ctx context.Context) bool {
	return c.RequireSignedRequestObjectSkipPushedAuthorizationRequests
}

// GetRequireRequestObjectAudienceAndLifetime indicates if a Request Object must contain the 'aud', 'nbf' and 'exp'
// claims, and have a lifetime of no more than 60 minutes.
func (c *Config) GetRequireRequestObjectAudienceAndLifetime(ctx context.Context) bool {
	// DEFAULT MISS ASVS v5.0.0-9.2.3: a token must be meant for this service; by default a Request Object without an
	// 'aud' claim is not refused for lacking it.
	return c.RequireRequestObjectAudienceAndLifetime
}

// GetRequestObjectMaximumLifetime returns the bound applied to a Request Object's 'nbf' and 'exp' claims. Defaults to
// 60 minutes when zero, and is disabled when negative.
//
// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3.1
func (c *Config) GetRequestObjectMaximumLifetime(_ context.Context) time.Duration {
	switch {
	case c.RequestObjectMaximumLifetime == 0:
		// ASVS v5.0.0-9.2.1: the validity time span must be verified, and is at most 60 minutes when
		// RequireRequestObjectAudienceAndLifetime is set, which is not the default.
		return defaultRequestObjectMaximumLifetime
	case c.RequestObjectMaximumLifetime < 0:
		return 0
	default:
		return c.RequestObjectMaximumLifetime
	}
}

// GetRFC8693TokenTypes returns the supported token types for RFC 8693 Token Exchange keyed by their token type
// identifier.
func (c *Config) GetRFC8693TokenTypes(ctx context.Context) map[string]RFC8693TokenType {
	return c.RFC8693TokenTypes
}

// GetRFC8693MaxActorChainDepth returns the maximum number of actors a token issued by Token Exchange may record.
func (c *Config) GetRFC8693MaxActorChainDepth(ctx context.Context) int {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the nesting of 'act' claims is limited.
	return positiveOr(c.RFC8693MaxActorChainDepth, defaultRFC8693MaxActorChainDepth)
}

// GetRFC8693DisableSubjectTokenExpiryCap returns whether a token issued by a token exchange may expire after the
// 'subject_token'.
func (c *Config) GetRFC8693DisableSubjectTokenExpiryCap(_ context.Context) (disable bool) {
	// ASVS v5.0.0-8.3.2: stale authorization must be limited, so an exchanged token expires no later than its subject
	// token unless this is set, which is not the default.
	return c.RFC8693DisableSubjectTokenExpiryCap
}

// GetDefaultRFC8693RequestedTokenType returns the token type identifier used as the 'requested_token_type' when the RFC
// 8693 Token Exchange request does not specify one.
func (c *Config) GetDefaultRFC8693RequestedTokenType(ctx context.Context) string {
	return c.DefaultRequestedTokenType
}

// GetIDJAGLifespan returns the lifespan of an issued Identity Assertion JWT Authorization Grant.
func (c *Config) GetIDJAGLifespan(ctx context.Context) (lifespan time.Duration) {
	return positiveOr(c.IDJAGLifespan, 5*time.Minute)
}

// GetIDJAGSingleUse returns true when an Identity Assertion JWT Authorization Grant may only be redeemed once.
func (c *Config) GetIDJAGSingleUse(ctx context.Context) (single bool) {
	// DEFAULT MISS ASVS v5.0.0-2.3.4: a single use grant must not be usable twice; by default an Identity Assertion JWT
	// Authorization Grant can be redeemed more than once until it expires.
	return c.IDJAGSingleUse
}

// GetIDJAGAccessTokenAllowance returns how long an access token may outlive the Identity Assertion JWT Authorization
// Grant it was issued for.
func (c *Config) GetIDJAGAccessTokenAllowance(ctx context.Context) (allowance time.Duration) {
	return c.IDJAGAccessTokenAllowance
}

// GetIDJAGResourceOptional returns true when a client may omit the 'resource' parameter even though its Identity
// Assertion JWT Authorization Grant relationship lists resources.
func (c *Config) GetIDJAGResourceOptional(ctx context.Context) (optional bool) {
	return c.IDJAGResourceOptional
}

// GetRFC8628UserVerificationURL returns the URL of the device verification endpoint.
func (c *Config) GetRFC8628UserVerificationURL(_ context.Context) string {
	return c.RFC8628UserVerificationURL
}

// GetRFC8628TokenPollingInterval returns the interval at which clients should poll for device code grants. Defaults to
// 10 seconds.
func (c *Config) GetRFC8628TokenPollingInterval(_ context.Context) time.Duration {
	// ASVS v5.0.0-2.4.1: excessive calls must be limited, so a device which polls more often is told to slow down.
	return cmp.Or(c.RFC8628TokenPollingInterval, time.Second*10)
}

// GetRFC8628SlowDownLimit returns the number of consecutive 'slow_down' responses after which the device code is
// invalidated. Defaults to 0 (disabled).
func (c *Config) GetRFC8628SlowDownLimit(_ context.Context) (limit int) {
	// DEFAULT MISS ASVS v5.0.0-2.4.1: excessive calls must be limited; the default of 0 never invalidates a device code
	// however often its client ignores 'slow_down'.
	return max(c.RFC8628SlowDownLimit, 0)
}

// GetRFC8628VerificationURIComplete returns true if the device authorization response includes the
// 'verification_uri_complete' member.
func (c *Config) GetRFC8628VerificationURIComplete(_ context.Context) (enabled bool) {
	return c.RFC8628EnableVerificationURIComplete
}

// GetRFC8628UserCodeSubjectBinding returns true if an undecided user code is bound to the subject who first presents
// it. Defaults to true.
func (c *Config) GetRFC8628UserCodeSubjectBinding(_ context.Context) (enforce bool) {
	// ASVS v5.0.0-6.6.2: an out-of-band code must be bound to its original request, so once a user presents a user code
	// no other user can, unless this is turned off.
	return !c.RFC8628DisableUserCodeSubjectBinding
}

// GetRFC8628UserCodeRateLimiter returns the limiter of user code attempts, or nil for no limit.
func (c *Config) GetRFC8628UserCodeRateLimiter(_ context.Context) (limiter RFC8628UserCodeRateLimiter) {
	// DEFAULT MISS ASVS v5.0.0-6.6.3: a code based out-of-band mechanism must be rate limited against brute force; the
	// default is nil, which does not limit attempts to guess a user code.
	return c.RFC8628UserCodeRateLimiter
}

// GetCIBATokenDeliveryModes returns the supported CIBA token delivery modes. Defaults to poll, ping and push. Only
// the poll, ping and push modes are defined, so any other configured value is omitted.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.5
func (c *Config) GetCIBATokenDeliveryModes(_ context.Context) (modes []string) {
	if len(c.CIBATokenDeliveryModes) == 0 {
		return []string{consts.CIBAModePoll, consts.CIBAModePing, consts.CIBAModePush}
	}

	for _, mode := range c.CIBATokenDeliveryModes {
		switch mode {
		case consts.CIBAModePoll, consts.CIBAModePing, consts.CIBAModePush:
			if !slices.Contains(modes, mode) {
				modes = append(modes, mode)
			}
		}
	}

	return modes
}

// GetCIBAAuthRequestLifespan returns the default CIBA authentication request lifespan. Defaults to 5 minutes.
func (c *Config) GetCIBAAuthRequestLifespan(_ context.Context) (lifespan time.Duration) {
	// ASVS v5.0.0-6.5.5: an out-of-band request may last at most 10 minutes, and the default is 5.
	return positiveOr(c.CIBAAuthRequestLifespan, defaultCIBAAuthRequestLifespan)
}

// GetCIBARequestedExpiryMinimum returns the minimum accepted 'requested_expiry'. Defaults to 30 seconds.
func (c *Config) GetCIBARequestedExpiryMinimum(_ context.Context) (minimum time.Duration) {
	return positiveOr(c.CIBARequestedExpiryMinimum, defaultCIBARequestedExpiryMinimum)
}

// GetCIBARequestedExpiryMaximum returns the maximum accepted 'requested_expiry'. Defaults to 30 minutes.
func (c *Config) GetCIBARequestedExpiryMaximum(_ context.Context) (maximum time.Duration) {
	// DEFAULT MISS ASVS v5.0.0-6.5.5: an out-of-band request may last at most 10 minutes; by default a client can ask
	// for 30.
	return positiveOr(c.CIBARequestedExpiryMaximum, defaultCIBARequestedExpiryMaximum)
}

// GetCIBAPollingInterval returns the minimum CIBA polling interval. Defaults to 5 seconds.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
func (c *Config) GetCIBAPollingInterval(_ context.Context) (interval time.Duration) {
	// ASVS v5.0.0-2.4.1: excessive calls must be limited, so a client which polls more often is told to slow down.
	return positiveOr(c.CIBAPollingInterval, defaultCIBAPollingInterval)
}

// GetCIBALongPollingTimeout returns how long the token endpoint holds a CIBA poll open. Defaults to 0 (disabled) and
// is capped at 30 seconds.
func (c *Config) GetCIBALongPollingTimeout(_ context.Context) (timeout time.Duration) {
	switch {
	case c.CIBALongPollingTimeout <= 0:
		return 0
	case c.CIBALongPollingTimeout > maxCIBALongPollingTimeout:
		// ASVS v5.0.0-15.2.2: resources must not be held indefinitely, so a held poll is limited to 30 seconds.
		return maxCIBALongPollingTimeout
	default:
		return c.CIBALongPollingTimeout
	}
}

// GetCIBASlowDownLimit returns the number of 'slow_down' responses after which the request is denied. Defaults to 0
// (disabled).
func (c *Config) GetCIBASlowDownLimit(_ context.Context) (limit int) {
	// DEFAULT MISS ASVS v5.0.0-2.4.1: excessive calls must be limited; the default of 0 never denies a request however
	// often its client ignores 'slow_down'.
	return max(c.CIBASlowDownLimit, 0)
}

// GetCIBAUserCodeSupported returns true if the 'user_code' parameter is supported.
func (c *Config) GetCIBAUserCodeSupported(_ context.Context) (supported bool) {
	return c.CIBAUserCodeSupported
}

// GetCIBARequestSigningAlgValues returns the JWS algorithms accepted for a signed authentication request. Defaults
// to the asymmetric algorithms of GetRequestObjectSigningAlgValues.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1.1
func (c *Config) GetCIBARequestSigningAlgValues(ctx context.Context) (algs []string) {
	if len(c.CIBARequestSigningAlgValues) != 0 {
		return c.CIBARequestSigningAlgValues
	}

	for _, alg := range c.GetRequestObjectSigningAlgValues(ctx) {
		// ASVS v5.0.0-9.1.2: only allowlisted algorithms may be used, never 'none' and without mixing symmetric and
		// asymmetric ones, so a signed CIBA request is limited to asymmetric ones.
		if alg == string(jwt.JSONWebTokenAlgNone) || strings.HasPrefix(alg, "HS") {
			continue
		}

		algs = append(algs, alg)
	}

	return algs
}

// GetCIBARequireOpenIDScope returns true if the 'openid' scope is required. Defaults to true.
func (c *Config) GetCIBARequireOpenIDScope(_ context.Context) (require bool) {
	return !c.CIBADisableOpenIDScopeRequirement
}

// GetCIBAIDTokenHintMaximumAge returns how long past its expiry an 'id_token_hint' is accepted. Defaults to 24 hours.
func (c *Config) GetCIBAIDTokenHintMaximumAge(_ context.Context) (age time.Duration) {
	// DEFAULT MISS ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span; by default an
	// 'id_token_hint' is accepted for 24 hours after it expired.
	return positiveOr(c.CIBAIDTokenHintMaximumAge, defaultCIBAIDTokenHintMaximumAge)
}

// GetCIBARequireBindingMessage returns true if the 'binding_message' parameter is required. Defaults to true.
func (c *Config) GetCIBARequireBindingMessage(_ context.Context) (require bool) {
	// ASVS v5.0.0-6.6.4: push based requests need a defence against push bombing, such as a message the user can match
	// on both devices, which is required by default.
	return !c.CIBADisableBindingMessageRequirement
}

// GetCIBAMaximumBindingMessageLength returns the maximum 'binding_message' length. Defaults to 64.
func (c *Config) GetCIBAMaximumBindingMessageLength(_ context.Context) (length int) {
	return positiveOr(c.CIBAMaximumBindingMessageLength, defaultCIBAMaximumBindingMessageLen)
}

// GetCIBARequireRequestContext returns true if the 'request_context' parameter is required.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func (c *Config) GetCIBARequireRequestContext(_ context.Context) (require bool) {
	return c.CIBARequireRequestContext
}

// GetCIBASignedRequestMaximumLifetime returns the maximum lifetime between the 'nbf' and 'exp' claims of a signed
// authentication request. Defaults to GetRequestObjectMaximumLifetime, or 60 minutes when that is disabled, so the
// 'jti' of a signed request is never retained indefinitely.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func (c *Config) GetCIBASignedRequestMaximumLifetime(ctx context.Context) (lifetime time.Duration) {
	if c.CIBASignedRequestMaximumLifetime > 0 {
		return c.CIBASignedRequestMaximumLifetime
	}

	if lifetime = c.GetRequestObjectMaximumLifetime(ctx); lifetime > 0 {
		return lifetime
	}

	// ASVS v5.0.0-9.2.1: the validity time span must be verified, and is always bounded so that the 'jti' of a request
	// can be remembered for all of it.
	return defaultRequestObjectMaximumLifetime
}

// GetCIBARequireSingleAudienceAssertion returns true if a client assertion at the backchannel authentication endpoint
// must have the issuer as its sole 'aud' value.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func (c *Config) GetCIBARequireSingleAudienceAssertion(_ context.Context) (require bool) {
	return c.CIBARequireSingleAudienceAssertion
}

// GetCIBALoginHintTokenTypes returns the 'login_hint_token' types the backchannel authentication endpoint accepts.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.3
func (c *Config) GetCIBALoginHintTokenTypes(_ context.Context) (types []string) {
	return c.CIBALoginHintTokenTypes
}

// GetBackChannelNotifier returns the BackChannelNotifier. Defaults to an HTTPBackChannelNotifier which applies the
// special-use address guard settings of the configuration to each delivery.
func (c *Config) GetBackChannelNotifier(_ context.Context) (notifier BackChannelNotifier) {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.backChannelNotifierOnce.Do(func() {
		if c.BackChannelNotifier == nil {
			// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: a location a client supplies must not reach internal services, so the
			// default notifier applies the special-use address guard.
			c.BackChannelNotifier = &HTTPBackChannelNotifier{Config: c}
		}
	})

	return c.BackChannelNotifier
}

// GetAuthorizeErrorRedirectPolicy returns the policy deciding whether an authorization error is delivered by
// redirecting the user agent automatically. Defaults to a DefaultAuthorizeErrorRedirectPolicy.
func (c *Config) GetAuthorizeErrorRedirectPolicy(_ context.Context) (policy AuthorizeErrorRedirectPolicy) {
	if c.AuthorizeErrorRedirectPolicy == nil {
		// DEFAULT MISS ASVS v5.0.0-3.7.2, v5.0.0-10.4.7: automatic redirects must only go to trusted destinations; the
		// default does not trust clients from Client ID Metadata Documents, but trusts any which registered
		// dynamically.
		return DefaultAuthorizeErrorRedirectPolicy{}
	}

	return c.AuthorizeErrorRedirectPolicy
}

// GetAuthorizeErrorFieldResponseStrategy returns the strategy which handles authorize error responses when the user
// can't be redirected. Defaults to a JSONAuthorizeErrorFieldResponseStrategy.
func (c *Config) GetAuthorizeErrorFieldResponseStrategy(ctx context.Context) (strategy AuthorizeErrorFieldResponseStrategy) {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.authorizeErrorFieldResponseStrategyOnce.Do(func() {
		if c.AuthorizeErrorFieldResponseStrategy == nil {
			c.AuthorizeErrorFieldResponseStrategy = &JSONAuthorizeErrorFieldResponseStrategy{Config: c}
		}
	})

	return c.AuthorizeErrorFieldResponseStrategy
}

// GetTokenEndpointClientAuthStrategy returns the EndpointClientAuthStrategy used to authenticate clients at the token
// endpoint. Defaults to a TokenEndpointClientAuthStrategy.
func (c *Config) GetTokenEndpointClientAuthStrategy(ctx context.Context) (strategy EndpointClientAuthStrategy) {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.tokenEndpointClientAuthStrategyOnce.Do(func() {
		if c.TokenEndpointClientAuthStrategy == nil {
			c.TokenEndpointClientAuthStrategy = &TokenEndpointClientAuthStrategy{}
		}
	})

	return c.TokenEndpointClientAuthStrategy
}

// GetIntrospectionEndpointClientAuthStrategy returns the EndpointClientAuthStrategy used to authenticate clients at the
// introspection endpoint. Defaults to an IntrospectionEndpointClientAuthStrategy.
func (c *Config) GetIntrospectionEndpointClientAuthStrategy(ctx context.Context) (strategy EndpointClientAuthStrategy) {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.introspectionEndpointClientAuthStrategyOnce.Do(func() {
		if c.IntrospectionEndpointClientAuthStrategy == nil {
			c.IntrospectionEndpointClientAuthStrategy = &IntrospectionEndpointClientAuthStrategy{}
		}
	})

	return c.IntrospectionEndpointClientAuthStrategy
}

// GetIntrospectionEndpointClientAuthDisabled returns whether client authentication is turned off at the introspection
// endpoint. See IntrospectionEndpointClientAuthDisabledProvider.
func (c *Config) GetIntrospectionEndpointClientAuthDisabled(ctx context.Context) (disabled bool) {
	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated at a backchannel endpoint, so it is unless this
	// is set, and then an access token is required.
	return c.IntrospectionEndpointClientAuthDisabled
}

// GetTokenRequestRedirectURIOptional returns the value of TokenRequestRedirectURIOptional.
func (c *Config) GetTokenRequestRedirectURIOptional(ctx context.Context) (optional bool) {
	return c.TokenRequestRedirectURIOptional
}

// GetIntrospectionTokenTypeEnabled returns whether the introspection response includes the 'token_type' member.
func (c *Config) GetIntrospectionTokenTypeEnabled(ctx context.Context) (enabled bool) {
	return c.IntrospectionTokenTypeEnabled
}

// GetAccessTokenURIQueryParameterEnabled returns whether an access token in the 'access_token' URI query parameter is
// accepted. See AccessTokenURIQueryParameterEnabledProvider.
func (c *Config) GetAccessTokenURIQueryParameterEnabled(ctx context.Context) (enabled bool) {
	// ASVS v5.0.0-14.2.1: the URL must not contain tokens, so an access token in the query is ignored unless this is
	// set, which is not the default.
	return c.AccessTokenURIQueryParameterEnabled
}

// GetRevocationEndpointClientAuthStrategy returns the EndpointClientAuthStrategy used to authenticate clients at the
// revocation endpoint. Defaults to a RevocationEndpointClientAuthStrategy.
func (c *Config) GetRevocationEndpointClientAuthStrategy(ctx context.Context) (strategy EndpointClientAuthStrategy) {
	// ASVS v5.0.0-15.4.1: shared state must be accessed safely, so the default is set exactly once however many
	// requests race for it.
	c.revocationEndpointClientAuthStrategyOnce.Do(func() {
		if c.RevocationEndpointClientAuthStrategy == nil {
			c.RevocationEndpointClientAuthStrategy = &RevocationEndpointClientAuthStrategy{}
		}
	})

	return c.RevocationEndpointClientAuthStrategy
}

// GetSSFConfig returns a copy of the Shared Signals Framework configuration with MaxRequestBytes defaulted to 64 KiB, or
// nil if it is not configured.
func (c *Config) GetSSFConfig(ctx context.Context) (config *SSFConfig) {
	if c.SSF == nil {
		return nil
	}

	cfg := c.SSF.WithDefaults()

	return &cfg
}

// GetGrantManagementConfig returns a copy of the grant management configuration with Audience defaulted to the issuer,
// or nil if it is not configured.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
func (c *Config) GetGrantManagementConfig(ctx context.Context) (config *GrantManagementConfig) {
	if c.GrantManagement == nil {
		return nil
	}

	cfg := *c.GrantManagement

	cfg.Actions = slices.Clone(cfg.Actions)

	if cfg.Audience == "" {
		cfg.Audience = c.GetIssuer(ctx)
	}

	return &cfg
}

// GetClientAttestationConfig returns a copy of the attestation-based client authentication configuration, or nil when
// the method is disabled.
func (c *Config) GetClientAttestationConfig(ctx context.Context) (config *ClientAttestationConfig) {
	if c.ClientAttestation == nil {
		return nil
	}

	clone := *c.ClientAttestation

	clone.SigningAlgs = slices.Clone(c.ClientAttestation.SigningAlgs)
	clone.PoPSigningAlgs = slices.Clone(c.ClientAttestation.PoPSigningAlgs)

	return &clone
}

// GetCredentialIssuerConfig returns a copy of the Credential Issuer configuration with the defaults applied, or nil if
// it is not configured. The endpoints default to the issuer with the paths '/credential' and '/nonce', the nonce and
// offer lifespans to 5 minutes, the deferred issuance lifespan to 24 hours and its interval to 5 seconds, the 'tx_code'
// length to 6 and its maximum attempts to 5, each format to 'dc+sd-jwt' and the proof signing algorithms of a
// configuration which requires binding to ES256, the notification lifespan to 7 days, and the status list to 1 bit,
// 131072 entries, a 50 percent fill, a 24 hour token lifespan and a 1 hour 'ttl'. The Deferred Credential Endpoint and
// the Notification Endpoint have no default.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func (c *Config) GetCredentialIssuerConfig(ctx context.Context) (config *CredentialIssuerConfig) {
	if c.CredentialIssuer == nil {
		return nil
	}

	config = cloneCredentialIssuerConfig(c.CredentialIssuer)

	if issuer := strings.TrimSuffix(c.GetIssuer(ctx), "/"); issuer != "" {
		config.CredentialEndpoint = cmp.Or(config.CredentialEndpoint, issuer+"/credential")
		config.NonceEndpoint = cmp.Or(config.NonceEndpoint, issuer+"/nonce")
	}

	config.NonceLifespan = positiveOr(config.NonceLifespan, 5*time.Minute)
	// ASVS v5.0.0-6.5.5: an out-of-band code may last at most 10 minutes, and a Credential Offer with its 'tx_code'
	// lasts 5 by default.
	config.OfferLifespan = positiveOr(config.OfferLifespan, defaultCredentialOfferLifespan)
	config.DeferredLifespan = positiveOr(config.DeferredLifespan, defaultDeferredCredentialLifespan)
	config.DeferredInterval = positiveOr(config.DeferredInterval, defaultDeferredCredentialInterval)
	config.NotificationLifespan = positiveOr(config.NotificationLifespan, defaultCredentialNotificationLifespan)
	// ASVS v5.0.0-6.5.4: an out-of-band code needs about 20 bits of entropy, which ASVS deems 6 random digits to have.
	config.TxCodeLength = positiveOr(config.TxCodeLength, defaultCredentialOfferTxCodeLength)
	// ASVS v5.0.0-6.6.3: an out-of-band code must be protected against brute force, so a 'tx_code' has 5 attempts by
	// default.
	config.TxCodeMaxAttempts = positiveOr(config.TxCodeMaxAttempts, defaultCredentialOfferTxCodeMaxAttempts)

	if status := config.Status; status != nil {
		status.Bits = cmp.Or(status.Bits, defaultCredentialStatusBits)
		status.Size = cmp.Or(status.Size, defaultCredentialStatusSize)
		status.FillPercent = cmp.Or(status.FillPercent, defaultCredentialStatusFill)
		status.TokenLifespan = cmp.Or(status.TokenLifespan, defaultCredentialStatusLifespan)
		status.TokenTTL = cmp.Or(status.TokenTTL, defaultCredentialStatusTTL)
	}

	for _, configuration := range config.Configurations {
		if configuration == nil {
			continue
		}

		configuration.Format = cmp.Or(configuration.Format, FormatSDJWTVC)

		if configuration.RequiresBinding() && len(configuration.ProofSigningAlgValuesSupported) == 0 {
			// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, and the default for
			// key proofs is ES256.
			configuration.ProofSigningAlgValuesSupported = []jose.SignatureAlgorithm{jose.ES256}
		}
	}

	return config
}

// GetProtectedResources returns the resource identifiers of the protected resources that can be used with this
// authorization server.
//
// See: https://datatracker.ietf.org/doc/html/rfc9728#section-4
func (c *Config) GetProtectedResources(ctx context.Context) (resources []string) {
	return c.ProtectedResources
}

// GetProtectedResourceMetadataURL returns the URL of the protected resource metadata for the protected resource r was
// made to, or an empty string when ProtectedResourceMetadataURL is nil.
//
// See: https://datatracker.ietf.org/doc/html/rfc9728#section-5.1
func (c *Config) GetProtectedResourceMetadataURL(ctx context.Context, r *http.Request) (location string) {
	if c.ProtectedResourceMetadataURL == nil {
		return ""
	}

	return c.ProtectedResourceMetadataURL(ctx, r)
}

// GetDPoPEnabled returns true if RFC 9449 DPoP handling is enabled, which is also the case whenever DPoP is enforced.
func (c *Config) GetDPoPEnabled(ctx context.Context) (enabled bool) {
	// DEFAULT MISS ASVS v5.0.0-10.3.5, v5.0.0-10.4.14: Level 3 requires sender-constrained access tokens; DPoP is off
	// by default.
	return c.DPoPEnabled || c.DPoPEnforce
}

// GetDPoPEnforce returns true if DPoP is required for all clients regardless of client metadata.
func (c *Config) GetDPoPEnforce(ctx context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-10.4.14: Level 3 requires that only sender-constrained access tokens are issued; the
	// default does not require DPoP.
	return c.DPoPEnforce
}

// GetOIDCKeyBindingEnabled returns true if OpenID Connect Key Binding 1.0 handling is enabled.
func (c *Config) GetOIDCKeyBindingEnabled(ctx context.Context) (enabled bool) {
	return c.OIDCKeyBindingEnabled
}

// GetDPoPAllowedJWSAlgorithms returns the asymmetric algorithms a DPoP proof may be signed with.
//
// Both Edwards-curve identifiers are listed: 'EdDSA' from RFC 8037 Section 3.1, and the fully-specified 'Ed25519'
// that RFC 9864 Table 2 registers for the same parameter set and recommends in its place, so a client using either
// identifier is accepted. RFC 9864's 'Ed448' is absent because authelia.com/provider/jose does not implement it.
func (c *Config) GetDPoPAllowedJWSAlgorithms(ctx context.Context) (algs []string) {
	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, and those for a DPoP proof are asymmetric
	// only.
	return signatureAlgorithmsOrDefault(ctx, c, c.DPoPAllowedJWSAlgorithms, defaultDPoPAllowedJWSAlgorithms)
}

// GetClientAssertionSigningAlgValues returns the JWS algorithms accepted for a client assertion.
func (c *Config) GetClientAssertionSigningAlgValues(ctx context.Context) (algs []string) {
	// DEFAULT MISS ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: an allowlist should be either symmetric or asymmetric and without
	// disallowed signatures; the default excludes 'none' but has the HMAC algorithms of 'client_secret_jwt' and RSA
	// PKCS#1 v1.5, which OpenID Connect needs.
	return signatureAlgorithmsOrDefault(ctx, c, c.ClientAssertionSigningAlgValues, jwt.SignatureAlgorithms)
}

// GetClientAssertionEncryptionAlgValues returns the JWE 'alg' values accepted for an encrypted client assertion.
func (c *Config) GetClientAssertionEncryptionAlgValues(ctx context.Context) (algs []string) {
	return keyAlgorithmsOrDefault(ctx, c, c.ClientAssertionEncryptionAlgValues)
}

// GetClientAssertionEncryptionEncValues returns the JWE 'enc' values accepted for an encrypted client assertion.
func (c *Config) GetClientAssertionEncryptionEncValues(ctx context.Context) (encs []string) {
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved authenticated encryption may be used, and each default is
	// AES-GCM or AES-CBC with HMAC.
	return algorithmsOrDefault(c.ClientAssertionEncryptionEncValues, jwt.ContentEncryptionAlgorithms)
}

// GetRequestObjectSigningAlgValues returns the JWS algorithms accepted for a request object, which include 'none'.
func (c *Config) GetRequestObjectSigningAlgValues(ctx context.Context) (algs []string) {
	// DEFAULT MISS ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: the allowlist must not include 'none' or disallowed signatures;
	// the default has 'none' and RSA PKCS#1 v1.5, which OpenID Connect needs.
	return signatureAlgorithmsOrDefault(ctx, c, c.RequestObjectSigningAlgValues, jwt.SignatureAlgorithmsNone)
}

// GetRequestObjectEncryptionAlgValues returns the JWE 'alg' values accepted for an encrypted request object. The
// default is every symmetric key management algorithm and the algorithms of the JWTStrategy decryption keys. A configured
// HPKE algorithm is omitted when the JWTStrategy has no key to decrypt it with.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *Config) GetRequestObjectEncryptionAlgValues(ctx context.Context) (algs []string) {
	if len(c.RequestObjectEncryptionAlgValues) != 0 {
		held := jwt.OptInKeyAlgorithms(ctx, c.GetJWTStrategy(ctx))

		return slices.DeleteFunc(jwt.FilterKeyAlgorithms(ctx, c, c.RequestObjectEncryptionAlgValues), func(alg string) bool {
			return isHPKEKeyAlgorithm(alg) && !slices.Contains(held, jose.KeyAlgorithm(alg))
		})
	}

	var decryption []string

	if strategy := c.GetJWTStrategy(ctx); strategy != nil {
		decryption = strategy.DecryptionAlgValues(ctx)
	}

	for _, alg := range slices.Concat(jwt.GetEncryptionKeyAlgorithms(ctx, c), jwt.OptInKeyAlgorithms(ctx, c.GetJWTStrategy(ctx))) {
		if jwt.IsEncryptedJWTClientSecretAlg(alg) || slices.Contains(decryption, string(alg)) {
			algs = append(algs, string(alg))
		}
	}

	return algs
}

// GetRequestObjectEncryptionEncValues returns the JWE 'enc' values accepted for an encrypted request object.
func (c *Config) GetRequestObjectEncryptionEncValues(ctx context.Context) (encs []string) {
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved authenticated encryption may be used, and each default is
	// AES-GCM or AES-CBC with HMAC.
	return algorithmsOrDefault(c.RequestObjectEncryptionEncValues, jwt.ContentEncryptionAlgorithms)
}

// GetRFC7523AssertionSigningAlgValues returns the JWS algorithms accepted for a JWT bearer grant assertion.
func (c *Config) GetRFC7523AssertionSigningAlgValues(ctx context.Context) (algs []string) {
	return signatureAlgorithmsOrDefault(ctx, c, c.RFC7523AssertionSigningAlgValues, defaultRFC7523AssertionSigningAlgValues)
}

// GetIDJAGRedeemSigningAlgValues returns the JWS algorithms accepted for an ID-JAG presented for redemption.
func (c *Config) GetIDJAGRedeemSigningAlgValues(ctx context.Context) (algs []string) {
	return signatureAlgorithmsOrDefault(ctx, c, c.IDJAGRedeemSigningAlgValues, defaultIDJAGRedeemSigningAlgValues)
}

// GetRFC7591TrustedIssuerSigningAlgValues returns the JWS algorithms accepted for a trusted issuer's software
// statement or initial access token.
func (c *Config) GetRFC7591TrustedIssuerSigningAlgValues(ctx context.Context) (algs []string) {
	return signatureAlgorithmsOrDefault(ctx, c, c.RFC7591TrustedIssuerSigningAlgValues, defaultRFC7591TrustedIssuerSigningAlgValues)
}

// GetResponseEncryptionAlgValues returns the JWE 'alg' values supported for the given response.
func (c *Config) GetResponseEncryptionAlgValues(ctx context.Context, target ResponseEncryptionTarget) (algs []string) {
	return keyAlgorithmsOrDefault(ctx, c, c.ResponseEncryptionAlgValues[target])
}

// GetResponseEncryptionEncValues returns the JWE 'enc' values supported for the given response.
func (c *Config) GetResponseEncryptionEncValues(ctx context.Context, target ResponseEncryptionTarget) (encs []string) {
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved authenticated encryption may be used, and each default is
	// AES-GCM or AES-CBC with HMAC.
	return algorithmsOrDefault(c.ResponseEncryptionEncValues[target], jwt.ContentEncryptionAlgorithms)
}

func keyAlgorithmsOrDefault(ctx context.Context, c *Config, configured []string) []string {
	if len(configured) != 0 {
		return jwt.FilterKeyAlgorithms(ctx, c, configured)
	}

	return algorithmStrings(slices.Concat(jwt.GetEncryptionKeyAlgorithms(ctx, c), jwt.OptInKeyAlgorithms(ctx, c.GetJWTStrategy(ctx))))
}

func isHPKEKeyAlgorithm(alg string) bool {
	return jwt.IsIntegratedEncryptionAlgStr(alg) || jwt.IsHPKEKeyEncryptionAlg(jose.KeyAlgorithm(alg))
}

func signatureAlgorithmsOrDefault[T ~string](ctx context.Context, c *Config, configured []string, defaults []T) []string {
	if len(configured) != 0 {
		return configured
	}

	return slices.Concat(algorithmStrings(defaults), algorithmStrings(jwt.OptInSignatureAlgorithms(ctx, c.GetJWTStrategy(ctx))))
}

func algorithmsOrDefault[T ~string](configured []string, defaults []T) []string {
	if len(configured) != 0 {
		return configured
	}

	return algorithmStrings(defaults)
}

func algorithmStrings[T ~string](values []T) []string {
	out := make([]string, len(values))

	for i, v := range values {
		out[i] = string(v)
	}

	return out
}

// GetDPoPClockSkew returns the tolerance allowed when judging the 'iat' claim of a DPoP proof. Defaults to 10 seconds.
func (c *Config) GetDPoPClockSkew(ctx context.Context) (skew time.Duration) {
	// ASVS v5.0.0-9.2.1: a proof may only be accepted within its validity time span, so the tolerance for clock
	// differences is 10 seconds by default.
	return positiveOr(c.DPoPClockSkew, defaultDPoPClockSkew)
}

// GetDPoPProofLifespan returns how long a DPoP proof remains valid after its 'iat' claim. Defaults to 10 seconds.
func (c *Config) GetDPoPProofLifespan(ctx context.Context) (lifespan time.Duration) {
	// ASVS v5.0.0-9.2.1: a proof may only be accepted within its validity time span, which is 10 seconds by default.
	return positiveOr(c.DPoPProofLifespan, defaultDPoPProofLifespan)
}

// GetDPoPNonceRequired returns true if a server nonce is required in DPoP proofs.
func (c *Config) GetDPoPNonceRequired(ctx context.Context) (required bool) {
	// DEFAULT MISS ASVS v5.0.0-10.3.5: replay of a stolen proof must be prevented; each proof is single use, but by
	// default no server nonce is required, so one can be made in advance.
	return c.DPoPNonceRequired
}

// GetDPoPNonceLifespan returns the lifespan of issued DPoP server nonces. Defaults to one hour.
func (c *Config) GetDPoPNonceLifespan(ctx context.Context) (lifespan time.Duration) {
	return positiveOr(c.DPoPNonceLifespan, time.Hour)
}

// GetDPoPNonceStateless returns true if DPoP server nonces are stateless.
func (c *Config) GetDPoPNonceStateless(ctx context.Context) (stateless bool) {
	return c.DPoPNonceStateless
}

// GetDPoPStrategy returns the configured DPoP strategy.
func (c *Config) GetDPoPStrategy(ctx context.Context) (strategy DPoPStrategy) {
	return c.DPoPStrategy
}

// GetDPoPStrictRefreshTokenBinding returns whether a confidential client's DPoP bound refresh token stays bound to
// the key it was issued for.
func (c *Config) GetDPoPStrictRefreshTokenBinding(ctx context.Context) (strict bool) {
	return c.DPoPStrictRefreshTokenBinding
}

// GetMTLSEnabled returns true if RFC 8705 Mutual-TLS handling is enabled, which is also the case whenever it is
// enforced.
func (c *Config) GetMTLSEnabled(ctx context.Context) (enabled bool) {
	// DEFAULT MISS ASVS v5.0.0-10.3.5, v5.0.0-10.4.14: Level 3 requires sender-constrained access tokens; mutual TLS is
	// off by default.
	return c.MTLSEnabled || c.MTLSEnforce
}

// GetMTLSEnforce returns true if certificate-bound access tokens are required for all clients regardless of client
// metadata.
func (c *Config) GetMTLSEnforce(ctx context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-10.4.14: Level 3 requires that only sender-constrained access tokens are issued; the
	// default does not require mutual TLS.
	return c.MTLSEnforce
}

// GetRFC8628EnforceSenderConstrainedAccessTokens returns true if every token request of the RFC 8628 device
// authorization grant must bind its tokens to a DPoP proof or a mutual-TLS client certificate.
func (c *Config) GetRFC8628EnforceSenderConstrainedAccessTokens(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-10.4.14: Level 3 requires that only sender-constrained access tokens are issued; by
	// default the device authorization grant also issues bearer tokens.
	return c.RFC8628EnforceSenderConstrainedAccessTokens
}

// GetCIBAEnforceSenderConstrainedAccessTokens returns true if the tokens of every OpenID Connect CIBA authentication
// request must be bound to a DPoP proof or a mutual-TLS client certificate.
func (c *Config) GetCIBAEnforceSenderConstrainedAccessTokens(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-10.4.14: Level 3 requires that only sender-constrained access tokens are issued; by
	// default the CIBA grant also issues bearer tokens.
	return c.CIBAEnforceSenderConstrainedAccessTokens
}

// GetAcceptBoundTokensWhenBindingDisabled returns true if a grant or token bound by a disabled binding method is
// accepted as a bearer credential.
func (c *Config) GetAcceptBoundTokensWhenBindingDisabled(_ context.Context) (accept bool) {
	// ASVS v5.0.0-10.3.5, v5.0.0-16.5.3: fail closed, so a sender-constrained token whose binding can not be verified
	// is refused unless this is set, which is not the default.
	return c.AcceptBoundTokensWhenBindingDisabled
}

// GetEnforceSenderConstrainedAccessTokens returns true if every token request must bind its tokens to a DPoP proof or a
// mutual-TLS client certificate.
func (c *Config) GetEnforceSenderConstrainedAccessTokens(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-10.4.14: Level 3 requires that only sender-constrained access tokens are issued; the
	// default also issues bearer tokens.
	return c.EnforceSenderConstrainedAccessTokens
}

// GetFAPI1SecurityProfile returns the FAPI1SecurityProfile field.
func (c *Config) GetFAPI1SecurityProfile(_ context.Context) (profile FAPI1SecurityProfile) {
	return c.FAPI1SecurityProfile
}

// GetFAPI2SecurityProfile returns the FAPI2SecurityProfile field.
func (c *Config) GetFAPI2SecurityProfile(_ context.Context) (enabled bool) {
	return c.FAPI2SecurityProfile
}

// GetEnforceIntrospectionPermission returns true if only a permitted client may call the introspection endpoint.
func (c *Config) GetEnforceIntrospectionPermission(_ context.Context) (enforce bool) {
	// DEFAULT MISS ASVS v5.0.0-8.2.1: function level access needs an explicit permission; by default any client which
	// authenticates can call the introspection endpoint.
	return c.EnforceIntrospectionPermission
}

// GetMTLSClientCertificateHeader returns the name of the header a trusted TLS terminating proxy forwards the client
// certificate in. Empty disables the header. See the MTLSClientCertificateHeader field.
func (c *Config) GetMTLSClientCertificateHeader(ctx context.Context) (header string) {
	// ASVS v5.0.0-4.1.3: a header set by an intermediary must not be one the end user can override, so none is read
	// unless this names it, and the application must then have its proxy overwrite it.
	return c.MTLSClientCertificateHeader
}

// GetMTLSClientCertificateChainHeader returns the name of the header a trusted TLS terminating proxy forwards the
// client certificate's intermediates in. See the MTLSClientCertificateChainHeader field.
func (c *Config) GetMTLSClientCertificateChainHeader(ctx context.Context) (header string) {
	// ASVS v5.0.0-4.1.3: a header set by an intermediary must not be one the end user can override, so none is read
	// unless this names it, and the application must then have its proxy overwrite it.
	return c.MTLSClientCertificateChainHeader
}

// GetMTLSClientCertificateRoots returns the trust anchors a client certificate chain is validated against. See the
// MTLSClientCertificateRoots field.
func (c *Config) GetMTLSClientCertificateRoots(ctx context.Context) (roots *x509.CertPool) {
	// ASVS v5.0.0-12.1.3: a client certificate must be trusted before its identity is used, so without roots only a
	// chain which the TLS listener validated is accepted.
	return c.MTLSClientCertificateRoots
}

// GetMTLSClientCertificateIntermediates returns the intermediate certificates used to build a client certificate
// chain. See the MTLSClientCertificateIntermediates field.
func (c *Config) GetMTLSClientCertificateIntermediates(ctx context.Context) (intermediates *x509.CertPool) {
	return c.MTLSClientCertificateIntermediates
}

// GetMTLSStrictRefreshTokenBinding returns whether a confidential client's certificate-bound refresh token stays
// bound to the certificate it was issued for.
func (c *Config) GetMTLSStrictRefreshTokenBinding(ctx context.Context) (strict bool) {
	return c.MTLSStrictRefreshTokenBinding
}

// GetRFC7591ClientRegistrationRotatedGlobalSecretKeys returns the rotated client registration token secret keys which
// are only used to verify signatures.
func (c *Config) GetRFC7591ClientRegistrationRotatedGlobalSecretKeys(ctx context.Context) (keys []HMACKey, err error) {
	// ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: secrets must be replaceable, so a rotated secret still verifies but no longer
	// signs.
	return c.RFC7591ClientRegistrationRotatedGlobalSecretKeys, nil
}

// GetRFC7591ClientRegistrationGlobalSecretKey returns the key used to sign client registration tokens with the given
// algorithm, or nil when there is none. RFC7591ClientRegistrationGlobalSecret identified by
// RFC7591ClientRegistrationGlobalSecretKeyID is the key of HMACAlgorithm and of no particular algorithm.
func (c *Config) GetRFC7591ClientRegistrationGlobalSecretKey(ctx context.Context, algorithm string) (key *HMACKey, err error) {
	if algorithm == "" || algorithm == c.HMACAlgorithm {
		return c.clientRegistrationGlobalSecretKey(), nil
	}

	return nil, nil
}

// GetRFC7591ClientRegistrationGlobalSecretKeyByID returns the client registration token secret key with the given
// identifier, or nil when there is none. It is an error for more than one key to have the identifier.
func (c *Config) GetRFC7591ClientRegistrationGlobalSecretKeyByID(ctx context.Context, id string) (key *HMACKey, err error) {
	return findHMACKey(id, *c.clientRegistrationGlobalSecretKey(), c.RFC7591ClientRegistrationRotatedGlobalSecretKeys)
}

// GetRFC7591ClientRegistrationEndpointURL returns the absolute URL of the client registration endpoint, which is
// EndpointURLs.Registration.
func (c *Config) GetRFC7591ClientRegistrationEndpointURL(ctx context.Context) (endpoint string) {
	return c.EndpointURLs.Registration
}

// GetRFC7591ClientSecretLifespan returns the lifespan used to derive 'client_secret_expires_at'. Zero means the secret
// does not expire.
func (c *Config) GetRFC7591ClientSecretLifespan(ctx context.Context) (lifespan time.Duration) {
	// DEFAULT MISS ASVS v5.0.0-13.3.4: Level 3 requires secrets to expire and be rotated; by default a registered
	// client secret does not expire.
	return c.RFC7591ClientSecretLifespan
}

// GetRFC7591ClientRegistrationStrategy returns the strategy used to construct and patch clients.
func (c *Config) GetRFC7591ClientRegistrationStrategy(ctx context.Context) (strategy ClientRegistrationStrategy) {
	return c.RFC7591ClientRegistrationStrategy
}

// GetRFC7591ClientRegistrationMetadataStrategy returns the strategy used to filter client metadata before it reaches
// the client registration strategy and before it is returned to the client.
func (c *Config) GetRFC7591ClientRegistrationMetadataStrategy(ctx context.Context) (strategy ClientRegistrationMetadataStrategy) {
	return c.RFC7591ClientRegistrationMetadataStrategy
}

// GetRFC7591ClientRegistrationEndpointAuthStrategy returns the strategy used to authenticate requests at the client
// registration and client configuration endpoints.
func (c *Config) GetRFC7591ClientRegistrationEndpointAuthStrategy(ctx context.Context) (strategy ClientRegistrationEndpointAuthStrategy) {
	return c.RFC7591ClientRegistrationEndpointAuthStrategy
}

// GetRFC7591ClientRegistrationValidators returns the validators run in order against submitted metadata.
func (c *Config) GetRFC7591ClientRegistrationValidators(ctx context.Context) (validators []ClientRegistrationValidator) {
	return c.RFC7591ClientRegistrationValidators
}

// GetRFC7591AllowNativeImplicitGrant returns whether client registration accepts the 'implicit' grant type for a client
// with the 'native' 'application_type'.
func (c *Config) GetRFC7591AllowNativeImplicitGrant(ctx context.Context) (allow bool) {
	// ASVS v5.0.0-10.4.4: the implicit grant must no longer be used, and a native client can not register it unless
	// this is set, which is not the default.
	return c.RFC7591AllowNativeImplicitGrant
}

// GetRFC7591ClientRegistrationEndpointAudiences returns the audiences a client creation token may carry. Empty means
// the registration endpoint URL is expected.
func (c *Config) GetRFC7591ClientRegistrationEndpointAudiences(ctx context.Context) (audiences []string) {
	return c.RFC7591ClientRegistrationEndpointAudiences
}

// GetRFC7591ClientRegistrationGrantTypes returns the grant types a client may register for, or nil to permit any but
// the cross-device grant types, 'urn:ietf:params:oauth:grant-type:device_code' and
// 'urn:openid:params:grant-type:ciba', which must be listed. It is empty by default.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.7
func (c *Config) GetRFC7591ClientRegistrationGrantTypes(ctx context.Context) (grantTypes []string) {
	// DEFAULT MISS ASVS v5.0.0-10.4.4: a client may only use the grants it needs, and never 'implicit' or 'password';
	// the default excludes only the cross-device grants from registration.
	return c.RFC7591ClientRegistrationGrantTypes
}

// GetRFC7591ClientRegistrationPolicyClaim returns the name of the claim carrying the registration policy. Defaults to
// the issuer suffixed with ':authelia:oauth2:dynamic-client-registration:policy', or
// 'authelia:oauth2:dynamic-client-registration:policy' when there is no issuer.
func (c *Config) GetRFC7591ClientRegistrationPolicyClaim(ctx context.Context) (claim string) {
	if c.RFC7591ClientRegistrationPolicyClaim != "" {
		return c.RFC7591ClientRegistrationPolicyClaim
	}

	if issuer := strings.TrimSuffix(c.GetIssuer(ctx), "/"); issuer != "" {
		return issuer + ":authelia:oauth2:dynamic-client-registration:policy"
	}

	return "authelia:oauth2:dynamic-client-registration:policy"
}

// GetRFC7591ClientRegistrationStatelessAccessTokens returns true if a JWT client creation token issued by this server
// is accepted without consulting access token storage.
func (c *Config) GetRFC7591ClientRegistrationStatelessAccessTokens(ctx context.Context) (enabled bool) {
	// ASVS v5.0.0-7.4.1: a terminated token must not be usable, so a client creation token is checked in storage unless
	// this is set, which is not the default.
	return c.RFC7591ClientRegistrationStatelessAccessTokens
}

// GetRFC7591ClientRegistrationTrustedIssuers returns the issuers trusted to issue JWT client creation tokens, with or
// without a registration policy claim.
func (c *Config) GetRFC7591ClientRegistrationTrustedIssuers(ctx context.Context) (issuers []RFC7591TrustedIssuer) {
	// ASVS v5.0.0-9.1.3: keys must come from preconfigured sources, so only a listed issuer is trusted, and none is by
	// default.
	return c.RFC7591ClientRegistrationTrustedIssuers
}

// GetRFC7591ClientRegistrationPatternIssuers returns the trusted issuers whose registration policies may hold 'pattern'
// rules.
func (c *Config) GetRFC7591ClientRegistrationPatternIssuers(ctx context.Context) (issuers []string) {
	return c.RFC7591ClientRegistrationPatternIssuers
}

// GetRFC7591SoftwareStatementIssuers returns the issuers whose software statements are approved.
func (c *Config) GetRFC7591SoftwareStatementIssuers(ctx context.Context) (issuers []RFC7591TrustedIssuer) {
	// ASVS v5.0.0-9.1.3: keys must come from preconfigured sources, so a software statement is refused unless its
	// issuer is listed, and none is by default.
	return c.RFC7591SoftwareStatementIssuers
}

// GetRFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType returns true if a software statement without a 'typ'
// header is accepted.
func (c *Config) GetRFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType(ctx context.Context) (allow bool) {
	// ASVS v5.0.0-9.2.2: a token must be of the correct type, so a software statement without a 'typ' is refused unless
	// this is set, which is not the default.
	return c.RFC7591SoftwareStatementJWTValidationHeaderAllowEmptyType
}

// GetRFC7591SoftwareStatementJWTValidationHeaderAllowTypes returns the 'typ' header values a software statement may
// carry, defaulting to 'software-statement+jwt' alone.
func (c *Config) GetRFC7591SoftwareStatementJWTValidationHeaderAllowTypes(ctx context.Context) (types []string) {
	if len(c.RFC7591SoftwareStatementJWTValidationHeaderAllowTypes) == 0 {
		// ASVS v5.0.0-9.2.2: a token must be of the correct type, so the default accepts only 'software-statement+jwt'.
		return []string{consts.JSONWebTokenTypeSoftwareStatement}
	}

	return c.RFC7591SoftwareStatementJWTValidationHeaderAllowTypes
}

// GetRFC7591SoftwareStatementRequireSoftwareID returns true if a software statement must carry a non-empty
// 'software_id'.
func (c *Config) GetRFC7591SoftwareStatementRequireSoftwareID(ctx context.Context) (require bool) {
	return c.RFC7591SoftwareStatementRequireSoftwareID
}

// GetRFC7591ClientRegistrationScopes returns the scopes a client creation token may carry. Defaults to
// consts.ScopeClientRegistration.
func (c *Config) GetRFC7591ClientRegistrationScopes(ctx context.Context) (scopes []string) {
	if len(c.RFC7591ClientRegistrationScopes) == 0 {
		// ASVS v5.0.0-8.2.1: function level access needs an explicit permission, so a client creation token must have
		// this scope.
		return []string{consts.ScopeClientRegistration}
	}

	return c.RFC7591ClientRegistrationScopes
}

// GetTokenEndpointAuthMethods returns the client authentication methods accepted at the token endpoint, or nil when
// not configured.
func (c *Config) GetTokenEndpointAuthMethods(ctx context.Context) (methods []string) {
	// DEFAULT MISS ASVS v5.0.0-10.4.16: Level 3 requires strong client authentication which resists replay; the default
	// also accepts client secrets and public clients.
	return c.TokenEndpointAuthMethods
}

// GetRevocationEndpointAuthMethods returns the client authentication methods accepted at the revocation endpoint, or
// nil when not configured.
func (c *Config) GetRevocationEndpointAuthMethods(ctx context.Context) (methods []string) {
	return c.RevocationEndpointAuthMethods
}

// GetIntrospectionEndpointAuthMethods returns the client authentication methods accepted at the introspection
// endpoint, or nil when not configured.
func (c *Config) GetIntrospectionEndpointAuthMethods(ctx context.Context) (methods []string) {
	return c.IntrospectionEndpointAuthMethods
}

// GetRevocationEndpointAuthSigningAlgValues returns the JWS algorithms accepted for a client assertion at the
// revocation endpoint, or nil when not configured.
func (c *Config) GetRevocationEndpointAuthSigningAlgValues(ctx context.Context) (algs []string) {
	return c.RevocationEndpointAuthSigningAlgValues
}

// GetIntrospectionEndpointAuthSigningAlgValues returns the JWS algorithms accepted for a client assertion at the
// introspection endpoint, or nil when not configured.
func (c *Config) GetIntrospectionEndpointAuthSigningAlgValues(ctx context.Context) (algs []string) {
	return c.IntrospectionEndpointAuthSigningAlgValues
}

// GetScopesSupported returns the configured 'scopes_supported' values.
func (c *Config) GetScopesSupported(_ context.Context) (scopes []string) {
	return c.ScopesSupported
}

// GetClaimsSupported returns the configured 'claims_supported' values.
func (c *Config) GetClaimsSupported(_ context.Context) (claims []string) {
	return c.ClaimsSupported
}

// GetACRValuesSupported returns the configured 'acr_values_supported' values.
func (c *Config) GetACRValuesSupported(_ context.Context) (values []string) {
	return c.ACRValuesSupported
}

// GetDisplayValuesSupported returns the configured 'display_values_supported' values.
func (c *Config) GetDisplayValuesSupported(_ context.Context) (values []string) {
	return c.DisplayValuesSupported
}

// GetClaimTypesSupported returns the configured 'claim_types_supported' values.
func (c *Config) GetClaimTypesSupported(_ context.Context) (types []string) {
	return c.ClaimTypesSupported
}

// GetSubjectTypesSupported returns the configured 'subject_types_supported' values, defaulting to 'public'.
func (c *Config) GetSubjectTypesSupported(_ context.Context) (types []string) {
	if len(c.SubjectTypesSupported) == 0 {
		return []string{consts.SubjectTypePublic}
	}

	return c.SubjectTypesSupported
}

// GetUILocalesSupported returns the configured 'ui_locales_supported' values.
func (c *Config) GetUILocalesSupported(_ context.Context) (locales []string) {
	return c.UILocalesSupported
}

// GetClaimsLocalesSupported returns the configured 'claims_locales_supported' values.
func (c *Config) GetClaimsLocalesSupported(_ context.Context) (locales []string) {
	return c.ClaimsLocalesSupported
}

// GetDiscoveryMetadataHooks returns the configured discovery metadata hooks.
func (c *Config) GetDiscoveryMetadataHooks(_ context.Context) (hooks []DiscoveryMetadataHook) {
	return c.DiscoveryMetadataHooks
}

// GetDiscoveryMetadataSigningStrategy returns the configured strategy which signs the discovery metadata, nil by
// default.
func (c *Config) GetDiscoveryMetadataSigningStrategy(_ context.Context) (strategy jwt.Strategy) {
	return c.DiscoveryMetadataSigningStrategy
}

// GetServiceDocumentation returns the configured 'service_documentation' URL.
func (c *Config) GetServiceDocumentation(_ context.Context) (value string) {
	return c.ServiceDocumentation
}

// GetOPPolicyURI returns the configured 'op_policy_uri' URL.
func (c *Config) GetOPPolicyURI(_ context.Context) (value string) {
	return c.OPPolicyURI
}

// GetOPTOSURI returns the configured 'op_tos_uri' URL.
func (c *Config) GetOPTOSURI(_ context.Context) (value string) {
	return c.OPTOSURI
}

var (
	_ jwt.ClientJWKSFetcherStrategyProvider                    = (*Config)(nil)
	_ jwt.EnableRSA15KeyManagementProvider                     = (*Config)(nil)
	_ AuthorizeCodeLifespanProvider                            = (*Config)(nil)
	_ RefreshTokenLifespanProvider                             = (*Config)(nil)
	_ DisableRefreshTokenExpirationParametersProvider          = (*Config)(nil)
	_ AccessTokenLifespanProvider                              = (*Config)(nil)
	_ ScopeStrategyProvider                                    = (*Config)(nil)
	_ AudienceStrategyProvider                                 = (*Config)(nil)
	_ RedirectSecureCheckerProvider                            = (*Config)(nil)
	_ PublicClientIdentityCheckerProvider                      = (*Config)(nil)
	_ RefreshTokenScopesProvider                               = (*Config)(nil)
	_ RefreshTokenOnlineScopesProvider                         = (*Config)(nil)
	_ DisableRefreshTokenValidationProvider                    = (*Config)(nil)
	_ DisableRefreshTokenRotationProvider                      = (*Config)(nil)
	_ RefreshTokenGracePeriodProvider                          = (*Config)(nil)
	_ RefreshTokenMaximumLifespanProvider                      = (*Config)(nil)
	_ DiscoveryMetadataHooksProvider                           = (*Config)(nil)
	_ DiscoveryMetadataSigningStrategyProvider                 = (*Config)(nil)
	_ JWTScopeFieldProvider                                    = (*Config)(nil)
	_ JWTSecuredAuthorizeResponseModeStrategyProvider          = (*Config)(nil)
	_ JWTSecuredAuthorizeResponseModeLifespanProvider          = (*Config)(nil)
	_ JWTProfileAccessTokensProvider                           = (*Config)(nil)
	_ AllowedPromptsProvider                                   = (*Config)(nil)
	_ IncludeRedirectScopeParamProvider                        = (*Config)(nil)
	_ MinParameterEntropyProvider                              = (*Config)(nil)
	_ SanitationAllowedProvider                                = (*Config)(nil)
	_ AllowPublicClientsWithoutPKCEProvider                    = (*Config)(nil)
	_ AllowInsecureRedirectURIForPublicClientsProvider         = (*Config)(nil)
	_ EnablePKCEPlainChallengeMethodProvider                   = (*Config)(nil)
	_ PKCEMissingVerifierInvalidRequestProvider                = (*Config)(nil)
	_ ClaimsParameterEnforcementProvider                       = (*Config)(nil)
	_ IDTokenNullClaimsProvider                                = (*Config)(nil)
	_ UserinfoNullClaimsProvider                               = (*Config)(nil)
	_ FrontChannelLogoutProvider                               = (*Config)(nil)
	_ SessionStateStrategyProvider                             = (*Config)(nil)
	_ CheckSessionIFrameHTMLTemplateProvider                   = (*Config)(nil)
	_ RedirectFragmentGuardProvider                            = (*Config)(nil)
	_ PostLogoutRedirectWithoutIDTokenHintProvider             = (*Config)(nil)
	_ AuthenticationRequirementsEnforcementProvider            = (*Config)(nil)
	_ RFC9470StepUpAuthenticationProvider                      = (*Config)(nil)
	_ EnforcePKCEProvider                                      = (*Config)(nil)
	_ GrantTypeJWTBearerCanSkipClientAuthProvider              = (*Config)(nil)
	_ GrantTypeJWTBearerIDOptionalProvider                     = (*Config)(nil)
	_ GrantTypeJWTBearerIssuedDateOptionalProvider             = (*Config)(nil)
	_ GetJWTMaxDurationProvider                                = (*Config)(nil)
	_ JWTClockSkewProvider                                     = (*Config)(nil)
	_ IDTokenLifespanProvider                                  = (*Config)(nil)
	_ IDTokenValidationStrategyProvider                        = (*Config)(nil)
	_ BackChannelLogoutTokenStrategyProvider                   = (*Config)(nil)
	_ BackChannelLogoutLifespanProvider                        = (*Config)(nil)
	_ BackChannelLogoutConcurrencyProvider                     = (*Config)(nil)
	_ AuthorizationServerIdentificationProvider                = (*Config)(nil)
	_ JWKSFetcherStrategyProvider                              = (*Config)(nil)
	_ ClientAuthenticationStrategyProvider                     = (*Config)(nil)
	_ SendDebugMessagesToClientsProvider                       = (*Config)(nil)
	_ ClientAuthenticationRealmProvider                        = (*Config)(nil)
	_ ResponseModeHandlerProvider                              = (*Config)(nil)
	_ MessageCatalogProvider                                   = (*Config)(nil)
	_ FormPostHTMLTemplateProvider                             = (*Config)(nil)
	_ FormPostResponseProvider                                 = (*Config)(nil)
	_ AllowedJWTAssertionAudiencesProvider                     = (*Config)(nil)
	_ CIBAConfigProvider                                       = (*Config)(nil)
	_ BackChannelNotifierProvider                              = (*Config)(nil)
	_ ClaimsParameterMaxLengthProvider                         = (*Config)(nil)
	_ AuthorizeRequestMaxLengthProvider                        = (*Config)(nil)
	_ PushedAuthorizeRequestMaxLengthProvider                  = (*Config)(nil)
	_ DeviceAuthorizeRequestMaxLengthProvider                  = (*Config)(nil)
	_ DeviceUserAuthorizeRequestMaxLengthProvider              = (*Config)(nil)
	_ BackChannelAuthenticationRequestMaxLengthProvider        = (*Config)(nil)
	_ AccessRequestMaxLengthProvider                           = (*Config)(nil)
	_ RevocationRequestMaxLengthProvider                       = (*Config)(nil)
	_ IntrospectionRequestMaxLengthProvider                    = (*Config)(nil)
	_ UserinfoRequestMaxLengthProvider                         = (*Config)(nil)
	_ RPInitiatedLogoutRequestMaxLengthProvider                = (*Config)(nil)
	_ DisableRequestQueryEncodingValidationProvider            = (*Config)(nil)
	_ EnforceStrictRequestQueryEncodingValidationProvider      = (*Config)(nil)
	_ RequestObjectMaxLengthProvider                           = (*Config)(nil)
	_ ClientAssertionClientSecretEncryptionDisabledProvider    = (*Config)(nil)
	_ AllowedIntrospectionAudiencesProvider                    = (*Config)(nil)
	_ AllowedIntrospectionScopesProvider                       = (*Config)(nil)
	_ HTTPClientProvider                                       = (*Config)(nil)
	_ ProtectedResourcesProvider                               = (*Config)(nil)
	_ ProtectedResourceMetadataURLProvider                     = (*Config)(nil)
	_ SpecialUseAddressGuardProvider                           = (*Config)(nil)
	_ ClientJWKSFetcherStrategyProvider                        = (*Config)(nil)
	_ ClientIDMetadataDocumentConfigProvider                   = (*Config)(nil)
	_ ClientIDMetadataDocumentReservedIdentifiersProvider      = (*Config)(nil)
	_ OpenIDFederationConfigProvider                           = (*Config)(nil)
	_ OpenIDFederationReservedIdentifiersProvider              = (*Config)(nil)
	_ HMACHashingProvider                                      = (*Config)(nil)
	_ AuthorizeEndpointHandlersProvider                        = (*Config)(nil)
	_ TokenEndpointHandlersProvider                            = (*Config)(nil)
	_ AuthorizeEndpointBindingHandlersProvider                 = (*Config)(nil)
	_ TokenEndpointBindingHandlersProvider                     = (*Config)(nil)
	_ RFC8628DeviceAuthorizeEndpointBindingHandlersProvider    = (*Config)(nil)
	_ BackChannelAuthenticationEndpointBindingHandlersProvider = (*Config)(nil)
	_ BackChannelAuthenticationEndpointHandlersProvider        = (*Config)(nil)
	_ BackChannelAuthenticationDecisionHandlersProvider        = (*Config)(nil)
	_ TokenIntrospectionHandlersProvider                       = (*Config)(nil)
	_ RevocationHandlersProvider                               = (*Config)(nil)
	_ PushedAuthorizeRequestHandlersProvider                   = (*Config)(nil)
	_ PushedAuthorizeRequestConfigProvider                     = (*Config)(nil)
	_ RFC8693ConfigProvider                                    = (*Config)(nil)
	_ RFC8693SubjectTokenExpiryCapProvider                     = (*Config)(nil)
	_ IDJAGConfigProvider                                      = (*Config)(nil)
	_ RFC8628DeviceAuthorizeConfigProvider                     = (*Config)(nil)
	_ RFC8628SlowDownLimitProvider                             = (*Config)(nil)
	_ RFC8628VerificationURICompleteProvider                   = (*Config)(nil)
	_ RFC8628UserCodeSubjectBindingProvider                    = (*Config)(nil)
	_ RFC8628UserCodeRateLimiterProvider                       = (*Config)(nil)
	_ RFC8628DeviceAuthorizeEndpointHandlersProvider           = (*Config)(nil)
	_ RFC8628UserAuthorizeEndpointHandlersProvider             = (*Config)(nil)
	_ IntrospectionJWTResponseStrategyProvider                 = (*Config)(nil)
	_ AuthorizeErrorFieldResponseStrategyProvider              = (*Config)(nil)
	_ TokenEndpointClientAuthStrategyProvider                  = (*Config)(nil)
	_ IntrospectionEndpointClientAuthStrategyProvider          = (*Config)(nil)
	_ IntrospectionEndpointClientAuthDisabledProvider          = (*Config)(nil)
	_ IntrospectionTokenTypeEnabledProvider                    = (*Config)(nil)
	_ AccessTokenURIQueryParameterEnabledProvider              = (*Config)(nil)
	_ RevocationEndpointClientAuthStrategyProvider             = (*Config)(nil)
	_ SSFConfigProvider                                        = (*Config)(nil)
	_ GrantManagementConfigProvider                            = (*Config)(nil)
	_ CredentialIssuerConfigProvider                           = (*Config)(nil)
	_ ClientAttestationConfigProvider                          = (*Config)(nil)
	_ DPoPConfigProvider                                       = (*Config)(nil)
	_ ClientAssertionAlgorithmsProvider                        = (*Config)(nil)
	_ DiscoveryInformationProvider                             = (*Config)(nil)
	_ ClientAuthMethodsProvider                                = (*Config)(nil)
	_ RequestObjectAlgorithmsProvider                          = (*Config)(nil)
	_ GrantAssertionAlgorithmsProvider                         = (*Config)(nil)
	_ ResponseEncryptionAlgorithmsProvider                     = (*Config)(nil)
	_ DPoPStrictRefreshTokenBindingProvider                    = (*Config)(nil)
	_ OIDCKeyBindingConfigProvider                             = (*Config)(nil)
	_ MTLSConfigProvider                                       = (*Config)(nil)
	_ EnforceSenderConstrainedAccessTokensProvider             = (*Config)(nil)
	_ FAPI1SecurityProfileProvider                             = (*Config)(nil)
	_ FAPI2SecurityProfileProvider                             = (*Config)(nil)
	_ CrossDeviceSenderConstrainedAccessTokensProvider         = (*Config)(nil)
	_ IntrospectionPermissionProvider                          = (*Config)(nil)
	_ SignedResponseAlgValuesProvider                          = (*Config)(nil)
	_ MTLSStrictRefreshTokenBindingProvider                    = (*Config)(nil)
	_ RFC7591ClientRegistrationConfigProvider                  = (*Config)(nil)
	_ GlobalSecretKeyProvider                                  = (*Config)(nil)
	_ HMACAlgorithmProvider                                    = (*Config)(nil)
	_ RFC7591ClientRegistrationTokenSecretKeyProvider          = (*Config)(nil)
	_ RFC7591ClientRegistrationPolicyProvider                  = (*Config)(nil)
	_ RFC7591ClientRegistrationEndpointHandlersProvider        = (*Config)(nil)
	_ RFC7592ClientConfigurationEndpointHandlersProvider       = (*Config)(nil)
	_ TokenRequestRedirectURIOptionalProvider                  = (*Config)(nil)
)
