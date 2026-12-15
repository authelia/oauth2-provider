// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/asn1"
	"html/template"
	"math/big"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	// ACRMinimum is the 'acr' value of an End-User authentication which did not meet the requirements of ISO/IEC 29115
	// level 1.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#IDToken
	ACRMinimum = "0"

	// ACRPhishingResistant is the 'acr' value of a phishing-resistant End-User authentication.
	//
	// See: https://openid.net/specs/openid-connect-eap-acr-values-1_0.html#section-2
	ACRPhishingResistant = "phr"

	// ACRPhishingResistantHardware is the 'acr' value of a phishing-resistant End-User authentication whose
	// authentication secret is held in a hardware-protected device or component.
	//
	// See: https://openid.net/specs/openid-connect-eap-acr-values-1_0.html#section-2
	ACRPhishingResistantHardware = "phrh"

	// AMRProofOfPossession is the 'amr' value of an End-User authentication by proof-of-possession of a key, which may
	// be hardware-secured or software-secured.
	//
	// See: https://openid.net/specs/openid-connect-eap-acr-values-1_0.html#section-3
	AMRProofOfPossession = "pop"
)

const (
	authorizationDetailMemberType       = "type"
	authorizationDetailMemberLocations  = "locations"
	authorizationDetailMemberActions    = "actions"
	authorizationDetailMemberDataTypes  = "datatypes"
	authorizationDetailMemberIdentifier = "identifier"
	authorizationDetailMemberPrivileges = "privileges"
)

const (
	// ResponseModeDefault is the unset response mode, which selects the default for the response type.
	ResponseModeDefault = ResponseModeType("")
	// ResponseModeFormPost is the form_post response mode.
	ResponseModeFormPost = ResponseModeType(consts.ResponseModeFormPost)
	// ResponseModeQuery is the query response mode.
	ResponseModeQuery = ResponseModeType(consts.ResponseModeQuery)
	// ResponseModeFragment is the fragment response mode.
	ResponseModeFragment = ResponseModeType(consts.ResponseModeFragment)
	// ResponseModeFormPostJWT is the form_post.jwt response mode.
	ResponseModeFormPostJWT = ResponseModeType(consts.ResponseModeFormPostJWT)
	// ResponseModeQueryJWT is the query.jwt response mode.
	ResponseModeQueryJWT = ResponseModeType(consts.ResponseModeQueryJWT)
	// ResponseModeFragmentJWT is the fragment.jwt response mode.
	ResponseModeFragmentJWT = ResponseModeType(consts.ResponseModeFragmentJWT)
	// ResponseModeJWT is the jwt response mode, which selects the JWT variant for the response type.
	ResponseModeJWT = ResponseModeType(consts.ResponseModeJWT)
)

// backChannelLogoutResponseBodyLimit bounds how much of a Relying Party's response body is drained. The body is
// discarded, but draining it lets the connection be reused.
const backChannelLogoutResponseBodyLimit = 1 << 16

const (
	// CIBAStatusPending marks a request the end user has not yet decided. The client keeps receiving
	// 'authorization_pending'.
	CIBAStatusPending CIBAStatus = iota

	// CIBAStatusApproved marks a request the end user has approved.
	CIBAStatusApproved

	// CIBAStatusDenied marks a request the end user has denied. The client receives 'access_denied'.
	CIBAStatusDenied

	// CIBAStatusFailed marks a request which failed after it was accepted, such as a failed ping or push notification.
	CIBAStatusFailed

	// CIBAStatusExpired marks a push request which expired before the end user decided it, recorded by
	// ExpireBackChannelAuthentication. The client receives 'expired_token'.
	CIBAStatusExpired
)

const (
	// CIBAHintKindLoginHint is the 'login_hint' parameter. Under the FAPI-CIBA profile it should not convey an intent
	// id or any other authorization metadata.
	//
	// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
	CIBAHintKindLoginHint CIBAHintKind = "login_hint"

	// CIBAHintKindLoginHintToken is the 'login_hint_token' parameter. It SHOULD be signed by its issuer, and its
	// signature verified before the end user it identifies is trusted. Under the FAPI-CIBA profile it should not convey
	// an intent id or any other authorization metadata.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.14
	// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
	CIBAHintKindLoginHintToken CIBAHintKind = "login_hint_token" //nolint:gosec // This is a parameter name, not a credential.

	// CIBAHintKindIDTokenHint is the 'id_token_hint' parameter.
	CIBAHintKindIDTokenHint CIBAHintKind = "id_token_hint"
)

const cibaClientNotificationTokenMaximumLength = 1024

const cibaSignedRequestJTIPrefix = "ciba-request:"

const jsonNull = "null"

const (
	claimsRequestMemberIDToken  = "id_token"
	claimsRequestMemberUserInfo = "userinfo"

	claimRequestMemberEssential = "essential"
	claimRequestMemberValue     = "value"
	claimRequestMemberValues    = "values"
)

const defaultClientAuthenticationRealm = "oauth2"

const (
	defaultJWKSFetcherStrategyCachePrefix        = "authelia.com/provider/oauth2.DefaultJWKSFetcherStrategy:"
	defaultJWKSFetcherStrategyGuardedCachePrefix = "authelia.com/provider/oauth2.DefaultJWKSFetcherStrategy:guarded:"
)

const hintClientKeySet = "The JSON Web Key Set of the client could not be retrieved."

// DefaultBCryptWorkFactor is the default bcrypt cost used to hash client secrets.
const DefaultBCryptWorkFactor = 12

// ClientIDMetadataDocumentSupportedMetadataName is the authorization server metadata name an authorization server
// which resolves Client ID Metadata Documents publishes with the value true.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-8
//
// Deprecated: use the DraftClientIDMetadataDocumentMetadata.ClientIDMetadataDocumentSupported field.
const ClientIDMetadataDocumentSupportedMetadataName = consts.DiscoveryClientIDMetadataDocumentSupported

const (
	// EndpointToken is the token endpoint.
	EndpointToken EndpointName = "token"
	// EndpointRevocation is the revocation endpoint.
	EndpointRevocation EndpointName = "revocation"
	// EndpointIntrospection is the introspection endpoint.
	EndpointIntrospection EndpointName = "introspection"
	// EndpointPushedAuthorizationRequest is the pushed authorization request endpoint.
	EndpointPushedAuthorizationRequest EndpointName = "pushed_authorization_request"
	// EndpointDeviceAuthorization is the device authorization endpoint.
	EndpointDeviceAuthorization EndpointName = "device_authorization"
	// EndpointUserInfo is the userinfo endpoint.
	EndpointUserInfo EndpointName = "userinfo"
	// EndpointRegistration is the client registration endpoint.
	EndpointRegistration EndpointName = "registration"
	// EndpointEndSession is the end session endpoint.
	EndpointEndSession EndpointName = "end_session"
	// EndpointBackChannelAuthentication is the backchannel authentication endpoint.
	EndpointBackChannelAuthentication EndpointName = "backchannel_authentication"
)

const (
	// ResponseEncryptionTargetIDToken is the ID Token.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
	ResponseEncryptionTargetIDToken ResponseEncryptionTarget = "id_token"

	// ResponseEncryptionTargetUserInfo is the UserInfo response.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
	ResponseEncryptionTargetUserInfo ResponseEncryptionTarget = "userinfo"

	// ResponseEncryptionTargetAuthorization is the JWT-secured authorization response.
	//
	// See: https://openid.net/specs/oauth-v2-jarm.html#section-2.2
	ResponseEncryptionTargetAuthorization ResponseEncryptionTarget = "authorization"

	// ResponseEncryptionTargetIntrospection is the JWT introspection response.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9701#section-5
	ResponseEncryptionTargetIntrospection ResponseEncryptionTarget = "introspection"

	// ResponseEncryptionTargetAccessToken is a JWT access token.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9068#section-4
	ResponseEncryptionTargetAccessToken ResponseEncryptionTarget = "access_token"
)

const (
	defaultPARPrefix                      = consts.PrefixRequestURI
	defaultPARContextLifetime             = 5 * time.Minute
	defaultBackChannelLogoutLifespan      = 2 * time.Minute
	defaultBackChannelLogoutConcurrency   = 10
	defaultDPoPClockSkew                  = 10 * time.Second
	defaultDPoPProofLifespan              = 10 * time.Second
	defaultJWTClockSkew                   = 10 * time.Second
	maxJWTClockSkew                       = 60 * time.Second
	defaultRequestObjectMaximumLifetime   = 60 * time.Minute
	defaultAuthorizationDetailsMaxObjects = 32
	defaultRFC8693MaxActorChainDepth      = 8
	defaultClaimsParameterMaxLength       = 8192
	defaultCIBAAuthRequestLifespan        = 5 * time.Minute
	defaultCIBARequestedExpiryMinimum     = 30 * time.Second
	defaultCIBARequestedExpiryMaximum     = 30 * time.Minute
	defaultCIBAPollingInterval            = 5 * time.Second
	maxCIBALongPollingTimeout             = 30 * time.Second
	defaultCIBAIDTokenHintMaximumAge      = 24 * time.Hour
	defaultCIBAMaximumBindingMessageLen   = 64
)

const (
	defaultClientAttestationPoPMaxAge         = 5 * time.Minute
	defaultClientAttestationChallengeLifespan = 5 * time.Minute

	// clientAttestationHeaderMaxLength limits each attestation header value; neither draft sets a limit.
	clientAttestationHeaderMaxLength = 16384

	clientAttestationChallengeKeyInfo      = "authelia.com/provider/oauth2 client attestation challenge"
	clientAttestationChallengeVersion      = byte(1)
	clientAttestationChallengeTimeLength   = 8
	clientAttestationChallengeLength       = 1 + clientAttestationChallengeTimeLength + 32
	clientAttestationChallengeKeyLength    = 32
	clientAttestationChallengeSecretLength = 32

	claimClientAttestationStatus     = "status"
	claimClientAttestationWalletName = "wallet_name"
	claimClientAttestationWalletLink = "wallet_link"
	claimClientAttestationChallenge  = "challenge"

	clientAttestationChallengeResponseMember = "attestation_challenge"
)

const (
	// RequestContextKey is the context key for the [http.Request].
	RequestContextKey = ContextKey("request")
	// AccessRequestContextKey is the context key for the AccessRequester.
	AccessRequestContextKey = ContextKey("accessRequest")
	// AccessResponseContextKey is the context key for the AccessResponder.
	AccessResponseContextKey = ContextKey("accessResponse")
	// AuthorizeRequestContextKey is the context key for the AuthorizeRequester.
	AuthorizeRequestContextKey = ContextKey("authorizeRequest")
	// AuthorizeResponseContextKey is the context key for the AuthorizeResponder.
	AuthorizeResponseContextKey = ContextKey("authorizeResponse")
	// PushedAuthorizeResponseContextKey is the context key for the PushedAuthorizeResponder.
	PushedAuthorizeResponseContextKey = ContextKey("pushedAuthorizeResponse")
	// DPoPProofContextKey is the context key for the DPoP proof.
	DPoPProofContextKey = ContextKey("dpopProof")
	// DPoPProofClientContextKey is the context key for the Client a DPoP proof is validated for.
	DPoPProofClientContextKey = ContextKey("dpopProofClient")
	// ClientAttestationContextKey is the context key for the ClientAttestationHolder.
	ClientAttestationContextKey = ContextKey("clientAttestation")
	// SkipStatelessIntrospectionContextKey is the context key which, when set to true, makes the stateless JWT Profile
	// access token introspector decline every token so it is resolved from storage instead.
	SkipStatelessIntrospectionContextKey = ContextKey("skipStatelessIntrospection")
)

const (
	// ClientAuthEndpointToken is the token endpoint.
	ClientAuthEndpointToken ClientAuthEndpoint = "token"
	// ClientAuthEndpointRevocation is the token revocation endpoint.
	ClientAuthEndpointRevocation ClientAuthEndpoint = "revocation"
	// ClientAuthEndpointIntrospection is the token introspection endpoint.
	ClientAuthEndpointIntrospection ClientAuthEndpoint = "introspection"

	// ClientAuthEndpointBackChannelAuthentication is the OpenID Connect CIBA backchannel authentication endpoint,
	// which authenticates clients as the token endpoint does.
	ClientAuthEndpointBackChannelAuthentication ClientAuthEndpoint = "backchannel_authentication"
)

const (
	// WellKnownOAuthAuthorizationServerSuffix is the well-known URI suffix of the authorization server metadata.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-3
	WellKnownOAuthAuthorizationServerSuffix = consts.WellKnownOAuthAuthorizationServerSuffix

	// WellKnownOpenIDConfigurationSuffix is the well-known URI suffix of the OpenID Provider Configuration.
	//
	// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest
	WellKnownOpenIDConfigurationSuffix = consts.WellKnownOpenIDConfigurationSuffix

	// WellKnownOpenIDCredentialIssuer is the well-known URI suffix of the Credential Issuer metadata.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2
	WellKnownOpenIDCredentialIssuer = consts.WellKnownOpenIDCredentialIssuerSuffix
)

// DPoPJWKThumbprintLength is the length of a well-formed 'dpop_jkt' value, being the number of characters a 32 byte
// SHA-256 digest occupies when base64url encoded without padding.
const DPoPJWKThumbprintLength = 43

const hintValidTokenFormat = "Check that you provided a valid token in the right format."

const (
	errInvalidRequestURIName           = "invalid_request_uri"
	errInvalidRequestObjectName        = "invalid_request_object"
	errConsentRequiredName             = "consent_required"
	errInteractionRequiredName         = "interaction_required"
	errLoginRequiredName               = "login_required"
	errRequestUnauthorizedName         = "request_unauthorized"
	errInvalidRequestName              = "invalid_request"
	errUnauthorizedClientName          = "unauthorized_client"
	errAccessDeniedName                = "access_denied"
	errUnsupportedResponseTypeName     = "unsupported_response_type"
	errInvalidScopeName                = "invalid_scope"
	errInsufficientScopeName           = "insufficient_scope"
	errServerErrorName                 = "server_error"
	errTemporarilyUnavailableName      = "temporarily_unavailable"
	errUnsupportedGrantTypeName        = "unsupported_grant_type"
	errInvalidGrantName                = "invalid_grant"
	errInvalidClientName               = "invalid_client"
	errNotFoundName                    = "not_found"
	errConflictName                    = "conflict"
	errTooManyRequestsName             = "too_many_requests"
	errUnsupportedTokenTypeName        = "unsupported_token_type"
	errInvalidStateName                = "invalid_state"
	errMisconfigurationName            = "misconfiguration"
	errInsufficientEntropyName         = "insufficient_entropy"
	errInvalidTokenFormatName          = "invalid_token"
	errTokenSignatureMismatchName      = "token_signature_mismatch"
	errTokenExpiredName                = "invalid_token" // https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
	errScopeNotGrantedName             = "scope_not_granted"
	errTokenClaimName                  = "token_claim"
	errTokenInactiveName               = "token_inactive"
	errUnknownErrorName                = "error"
	errRequestNotSupportedName         = "request_not_supported"
	errRequestURINotSupportedName      = "request_uri_not_supported"
	errRegistrationNotSupportedName    = "registration_not_supported"
	errJTIKnownName                    = "jti_known"
	errAuthorizationPendingName        = "authorization_pending"
	errDeviceExpiredTokenName          = "expired_token"
	errSlowDownName                    = "slow_down"
	errUnknownUserIDName               = "unknown_user_id"
	errExpiredLoginHintTokenName       = "expired_login_hint_token"
	errMissingUserCodeName             = "missing_user_code"
	errInvalidUserCodeName             = "invalid_user_code"
	errInvalidBindingMessageName       = "invalid_binding_message"
	errTransactionFailedName           = "transaction_failed"
	errInvalidTargetName               = "invalid_target"
	errInvalidAuthorizationDetailsName = "invalid_authorization_details"
	errInvalidGrantIDName              = consts.ErrorInvalidGrantID

	errInsufficientUserAuthenticationName  = "insufficient_user_authentication"
	errUnmetAuthenticationRequirementsName = "unmet_authentication_requirements"

	errInvalidDPoPProofName            = "invalid_dpop_proof"
	errUseDPoPNonceName                = "use_dpop_nonce"
	errUseAttestationChallengeName     = "use_attestation_challenge"
	errUseFreshAttestationName         = "use_fresh_attestation"
	errInvalidNonceName                = "invalid_nonce"
	errInvalidProofName                = "invalid_proof"
	errInvalidCredentialRequestName    = "invalid_credential_request" //nolint:gosec // G101: error code, not a credential.
	errUnknownCredentialConfigName     = "unknown_credential_configuration"
	errUnknownCredentialIdentifierName = "unknown_credential_identifier"
	errInvalidEncryptionParametersName = "invalid_encryption_parameters"
	errCredentialRequestDeniedName     = "credential_request_denied" //nolint:gosec // G101: error code, not a credential.
	errInvalidTransactionIDName        = "invalid_transaction_id"
	errInvalidNotificationIDName       = "invalid_notification_id"
	errInvalidNotificationRequestName  = "invalid_notification_request"
	errInvalidClientMetadataName       = "invalid_client_metadata"
	errInvalidRedirectURIName          = "invalid_redirect_uri"
	errInvalidSoftwareStatementName    = "invalid_software_statement"
	errUnapprovedSoftwareStatementName = "unapproved_software_statement"
	errInvalidTrustChainName           = "invalid_trust_chain"
	errInvalidTrustAnchorName          = "invalid_trust_anchor"
	errInvalidMetadataName             = "invalid_metadata"

	errServerErrorDescription = "The authorization server encountered an unexpected condition that prevented it from fulfilling the request."
)

const (
	errJSONFormat      = `{"error":"%s","error_description":"%s"}`
	errJSONFormatDebug = `{"error":"%s","error_description":"%s","error_debug":"%s"}`
)

const (
	hintClientCredentialsInvalid                    = "The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect."
	hintRequestObjectClientCapabilities             = "%s parameter '%s' was used, but the OAuth 2.0 Client does not implement advanced authorization capabilities."
	hintRequestObjectPrefixOpenID                   = "OpenID Connect 1.0"
	hintRequestObjectPrefixJAR                      = "OAuth 2.0 JWT-Secured Authorization Request"
	hintRequestObjectRequiredRequestSyntaxParameter = "%s parameter '%s' must be accompanied by the '%s' parameter in the request syntax."
	hintRequestObjectFetchRequestURI                = "%s request failed to fetch request parameters from the provided 'request_uri'."
	hintRequestObjectRequired                       = "%s requests must be protected as a Request Object provided by either the 'request' or 'request_uri' parameter, but neither parameter was included in this request."
	hintRequestObjectRequiredSigned                 = "%s requests must be protected as a signed Request Object, but the OAuth 2.0 Client is registered with a 'request_object_signing_alg' value of 'none'."
	hintRequestObjectValidate                       = "%s request failed with an error attempting to validate the request object."
	hintRequestObjectInvalidAuthorizationClaim      = "%s request included a request object which excluded claims that are required or included claims that did not match the OAuth 2.0 request syntax or are generally not permitted."
	debugRequestObjectClaimMissing                  = "The OAuth 2.0 client with id '%s' included a request object without the '%s' claim which a request object that is not an OpenID Connect request object must contain."
	debugRequestObjectValueMismatch                 = "The OAuth 2.0 client with id '%s' included a request object with a '%s' claim with a value of '%s' which is required to match the value '%s' in the parameter with the same name from the OAuth 2.0 request syntax."
	debugRequestObjectValueTypeNotString            = "The OAuth 2.0 client with id '%s' included a request object with a '%s' claim with a value of '%v' which is required to match the value '%s' in the parameter with the same name from the OAuth 2.0 request syntax but instead of a string it had the %T type."
	debugRequestObjectSignedAbsentClaim             = "The OAuth 2.0 client with id '%s' provided a request object that was signed but it did not include the '%s' claim which is required."
)

const (
	// FAPI1SecurityProfileNone holds the authorization server or client to neither FAPI 1.0 profile.
	FAPI1SecurityProfileNone FAPI1SecurityProfile = iota

	// FAPI1SecurityProfileBaseline holds the authorization server or client to FAPI 1.0 Part 1: Baseline.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	FAPI1SecurityProfileBaseline

	// FAPI1SecurityProfileAdvanced holds the authorization server or client to FAPI 1.0 Part 2: Advanced.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1SecurityProfileAdvanced
)

const (
	// FAPI1AdvancedMaximumRequestObjectLifetime is the longest a request object may be valid for, from its 'nbf' claim to
	// its 'exp' claim, and the furthest in the past its 'nbf' claim may be, under FAPI 1.0 Advanced.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1AdvancedMaximumRequestObjectLifetime = 60 * time.Minute
)

const fapi1SecurityProfileContextKey = ContextKey("fapi1SecurityProfile")

const (
	profileNameFAPI2 = "the FAPI 2.0 Security Profile"
	profileNameHAIP  = "HAIP 1.0"
)

const (
	// FAPI2SecurityProfileMaximumAuthorizeCodeLifespan is the longest lifetime the FAPI 2.0 Security Profile permits
	// for an authorization code.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	FAPI2SecurityProfileMaximumAuthorizeCodeLifespan = time.Minute

	// FAPI2SecurityProfileMaximumPushedAuthorizeContextLifespan is the longest pushed authorization request lifetime
	// below the 600 second 'expires_in' the FAPI 2.0 Security Profile requires it to be less than.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
	FAPI2SecurityProfileMaximumPushedAuthorizeContextLifespan = 10*time.Minute - time.Second

	// FAPI2SecurityProfileMinimumClockSkew is the shortest time into the future the FAPI 2.0 Security Profile requires
	// an 'iat' or 'nbf' claim to be accepted.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	FAPI2SecurityProfileMinimumClockSkew = 10 * time.Second

	// FAPI2SecurityProfileMaximumClockSkew is the time into the future beyond which the FAPI 2.0 Security Profile
	// requires an 'iat' or 'nbf' claim to be rejected.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	FAPI2SecurityProfileMaximumClockSkew = time.Minute
)

const fapi2SecurityProfileContextKey = ContextKey("fapi2SecurityProfile")

// MinParameterEntropy is the default minimum length of the state and nonce parameters.
const MinParameterEntropy = 8

const (
	// GrantManagementActionCreate requests a new grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionCreate GrantManagementAction = consts.GrantManagementActionCreate

	// GrantManagementActionMerge requests the consented permissions be added to an existing grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionMerge GrantManagementAction = consts.GrantManagementActionMerge

	// GrantManagementActionReplace requests the consented permissions replace those of an existing grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionReplace GrantManagementAction = consts.GrantManagementActionReplace

	// GrantManagementActionQuery is the Grant Management API action which queries the status of a grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
	GrantManagementActionQuery GrantManagementAction = consts.GrantManagementActionQuery

	// GrantManagementActionRevoke is the Grant Management API action which revokes a grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
	GrantManagementActionRevoke GrantManagementAction = consts.GrantManagementActionRevoke
)

const (
	// GrantUpdatedByClient is the Grant UpdatedBy value of a grant last updated by a request of the client.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
	GrantUpdatedByClient = consts.GrantUpdatedByClient

	// GrantUpdatedByAuthorizationServer is the Grant UpdatedBy value of a grant last updated by the authorization
	// server.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
	GrantUpdatedByAuthorizationServer = consts.GrantUpdatedByAuthorizationServer
)

const (
	grantUpdateAttempts = 16
	grantUpdateMaxDelay = 50 * time.Millisecond
)

// MaxFetchedBodyBytes bounds the number of bytes read from a response to a fetch of a client-supplied URI, being a
// 'jwks_uri' or a 'request_uri'. RFC 9101 Section 10.4.1 names a "request_uri" returning "extremely large content" as
// a denial of service against the authorization server; the same reasoning covers a 'jwks_uri'.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
const MaxFetchedBodyBytes = 1 << 20

// FetchTimeout limits an outbound request for a location supplied by a client, including its retries and reading the
// response body. RFC 9101 Section 10.4.1 calls for a timeout on a 'request_uri', and the same reasoning covers a
// 'jwks_uri', a 'sector_identifier_uri' and a 'backchannel_logout_uri'.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
const FetchTimeout = 30 * time.Second

// addressDialDelay is the delay before the next address is attempted while an earlier attempt is still pending.
//
// See: https://www.rfc-editor.org/rfc/rfc8305#section-5
const addressDialDelay = 250 * time.Millisecond

const (
	// maxPresentedIntermediates bounds the certificates a client or proxy can present for chain building.
	maxPresentedIntermediates = 10

	// maxPresentedRSAKeyBits bounds the RSA keys of presented certificates, matching the limit crypto/tls applies to
	// handshake certificates, as Go's x509 package applies none and verification cost grows with the modulus.
	maxPresentedRSAKeyBits = 8192
)

const (
	pemArmorBegin = "-----BEGIN"
	pemArmorEnd   = "-----END"
	pemArmorDelim = "-----"
	pemLabelCert  = " CERTIFICATE"
)

const (
	// AccessToken is the access token type.
	AccessToken TokenType = consts.TokenTypeAccessToken
	// RefreshToken is the refresh token type.
	RefreshToken TokenType = consts.TokenTypeRefreshToken
	// ClientRegistrationToken is the client registration access token type.
	ClientRegistrationToken TokenType = consts.TokenTypeClientRegistrationToken
	// DeviceCode is the RFC 8628 device code type.
	DeviceCode TokenType = consts.CodeDevice
	// UserCode is the RFC 8628 user code type.
	UserCode TokenType = consts.CodeUser

	// CIBAAuthRequestID represents the CIBA auth_req_id.
	CIBAAuthRequestID TokenType = consts.FormParameterAuthReqID

	// PushedAuthorizeRequestContext represents the PAR context object.
	PushedAuthorizeRequestContext TokenType = "par_context"

	// AuthorizeCode is the authorization code type.
	AuthorizeCode TokenType = "authorize_code"
	// IDToken is the ID Token type.
	IDToken TokenType = "id_token"
	// LogoutToken is the OpenID Connect Back-Channel Logout 1.0 Logout Token type. It is not issued by a grant, so its
	// lifespan is resolved independently of the GrantType.
	LogoutToken TokenType = "logout_token"

	// GrantTypeImplicit is the implicit grant type.
	GrantTypeImplicit GrantType = consts.GrantTypeImplicit
	// GrantTypeRefreshToken is the refresh token grant type.
	GrantTypeRefreshToken GrantType = consts.GrantTypeRefreshToken
	// GrantTypeAuthorizationCode is the authorization code grant type.
	GrantTypeAuthorizationCode GrantType = consts.GrantTypeAuthorizationCode
	// GrantTypePassword is the resource owner password credentials grant type.
	GrantTypePassword GrantType = consts.GrantTypeResourceOwnerPasswordCredentials
	// GrantTypeClientCredentials is the client credentials grant type.
	GrantTypeClientCredentials GrantType = consts.GrantTypeClientCredentials
	// GrantTypeJWTBearer is the JWT bearer grant type.
	GrantTypeJWTBearer GrantType = consts.GrantTypeOAuthJWTBearer
	// GrantTypeDeviceCode is the RFC 8628 device authorization grant type.
	GrantTypeDeviceCode GrantType = consts.GrantTypeOAuthDeviceCode
	// GrantTypeTokenExchange is the RFC 8693 token exchange grant type.
	GrantTypeTokenExchange GrantType = consts.GrantTypeOAuthTokenExchange
	// GrantTypeCIBA is the OpenID Connect CIBA grant type.
	GrantTypeCIBA GrantType = consts.GrantTypeOpenIDCIBA
	// GrantTypePreAuthorizedCode is the OpenID4VCI 1.0 pre-authorized code grant type.
	GrantTypePreAuthorizedCode GrantType = consts.GrantTypeOAuthPreAuthorizedCode

	// BearerAccessToken is the standard OAuth 2.0 Token type.
	BearerAccessToken string = "bearer"

	// DPoPAccessToken is the RFC 9449 token_type value for access tokens bound to a DPoP proof-of-possession key.
	DPoPAccessToken string = "DPoP"

	// RFC8693NAToken is the N/A token.
	RFC8693NAToken string = "N_A"

	// AuthorizationServerMetadataIdentityChainingRequestedTokenTypesSupported is the authorization server metadata
	// parameter listing the token types a client can request when performing identity and authorization chaining.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-3
	//
	// Deprecated: use the DraftIdentityChainingMetadata.IdentityChainingRequestedTokenTypesSupported field.
	AuthorizationServerMetadataIdentityChainingRequestedTokenTypesSupported string = consts.DiscoveryIdentityChainingRequestedTokenTypesSupported
)

const (
	// ErrorPARNotSupported is the error description for a provider without Pushed Authorization Request support.
	ErrorPARNotSupported = "The OAuth 2.0 provider does not support Pushed Authorization Requests"
	// DebugPARStorageInvalid is the debug message for storage lacking Pushed Authorization Request support.
	DebugPARStorageInvalid = "The Pushed Authorization Request storage is not implemented"
	// DebugPARConfigMissing is the debug message for a missing PushedAuthorizeRequestConfigProvider.
	DebugPARConfigMissing = "'PushedAuthorizeRequestConfigProvider' not implemented"
	// DebugPARRequestsHandlerMissing is the debug message for a missing PushedAuthorizeRequestHandlersProvider.
	DebugPARRequestsHandlerMissing = "'PushedAuthorizeRequestHandlersProvider' not implemented"
	// DebugPARRequestURIMissing is the debug message for when no handler set the request_uri.
	DebugPARRequestURIMissing = "No pushed authorize endpoint handler stored the request and set the 'request_uri'."
)

// ScopeOnlineAccess is the suggested value of Config.RefreshTokenOnlineScopes.
const ScopeOnlineAccess = "online_access"

const (
	// RefreshTokenModeNone is a grant without a refresh token.
	RefreshTokenModeNone RefreshTokenMode = ""

	// RefreshTokenModeOnline is a grant whose refresh token was issued with one of the refresh token online scopes and
	// without any of the refresh token scopes.
	RefreshTokenModeOnline RefreshTokenMode = "online"

	// RefreshTokenModeOffline is a grant whose refresh token was issued with one of the refresh token scopes, or while
	// no refresh token scopes are configured.
	RefreshTokenModeOffline RefreshTokenMode = "offline"
)

const (
	// DebugRFC7591ConfigMissing is the debug message returned when no RFC 7591 client registration endpoint auth
	// strategy is configured.
	DebugRFC7591ConfigMissing = "'RFC7591ClientRegistrationConfigProvider' not implemented"
)

// maxClientRegistrationRequestBodyBytes bounds the size of the JSON request body read at the client registration
// (RFC 7591) and client configuration (RFC 7592) endpoints, both of which read it before the caller is authenticated.
const maxClientRegistrationRequestBodyBytes = 1 << 20

const clientConfigurationAllowedMethods = http.MethodGet + ", " + http.MethodPut + ", " + http.MethodDelete

const (
	// DeviceAuthorizeStatusNew marks a request the device authorization endpoint has issued but no end user has acted
	// on. It is undecided, so the device keeps receiving 'authorization_pending'.
	DeviceAuthorizeStatusNew DeviceAuthorizeStatus = iota

	// DeviceAuthorizeStatusApproved marks a request the end user has approved. The device receives tokens on its next
	// poll of the token endpoint.
	DeviceAuthorizeStatusApproved

	// DeviceAuthorizeStatusDenied marks a request the end user has denied. The device receives 'access_denied' on its
	// next poll of the token endpoint.
	DeviceAuthorizeStatusDenied

	// DeviceAuthorizeStatusClaimed marks a request whose user code an end user has entered but not yet approved or
	// denied. Like DeviceAuthorizeStatusNew it is undecided, so the device keeps receiving 'authorization_pending'.
	DeviceAuthorizeStatusClaimed
)

// WellKnownOAuthProtectedResourceSuffix is the well-known URI suffix of the protected resource metadata.
//
// See: https://datatracker.ietf.org/doc/html/rfc9728#section-3
const WellKnownOAuthProtectedResourceSuffix = consts.WellKnownOAuthProtectedResourceSuffix

const (
	// FormatSDJWTVC is the Credential Format identifier of IETF SD-JWT VC.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3
	FormatSDJWTVC = "dc+sd-jwt"

	// CredentialBindingMethodJWK is the cryptographic binding method of a key in JWK format.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
	CredentialBindingMethodJWK = "jwk"

	// CredentialProofTypeJWT is the 'jwt' key proof type.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
	CredentialProofTypeJWT = "jwt"

	// CredentialProofTypeAttestation is the 'attestation' key proof type, a key attestation without proof of
	// possession.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.3
	CredentialProofTypeAttestation = "attestation"
)

const (
	// CredentialNotificationEventAccepted is the Notification Request 'event' of Credentials stored by the Wallet.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
	CredentialNotificationEventAccepted = "credential_accepted" //nolint:gosec // G101: event name, not a credential.

	// CredentialNotificationEventFailure is the Notification Request 'event' of an issuance flow which failed for a
	// reason other than a user action.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
	CredentialNotificationEventFailure = "credential_failure" //nolint:gosec // G101: event name, not a credential.

	// CredentialNotificationEventDeleted is the Notification Request 'event' of an issuance flow which failed due to a
	// user action.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.1
	CredentialNotificationEventDeleted = "credential_deleted" //nolint:gosec // G101: event name, not a credential.
)

const (
	// AuthorizationDetailsTypeOpenIDCredential is the authorization details type requesting issuance of a credential.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.1
	AuthorizationDetailsTypeOpenIDCredential = "openid_credential" //nolint:gosec // G101: authorization details type, not a credential.

	// CredentialMemberConfigurationID is the 'credential_configuration_id' member of an 'openid_credential' detail.
	CredentialMemberConfigurationID = "credential_configuration_id" //nolint:gosec // G101: member name, not a credential.

	// CredentialMemberIdentifiers is the 'credential_identifiers' member of an 'openid_credential' detail in the token
	// response.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
	CredentialMemberIdentifiers = "credential_identifiers" //nolint:gosec // G101: member name, not a credential.

	// CredentialMemberClaims is the 'claims' member of an 'openid_credential' detail.
	CredentialMemberClaims = "claims"

	// CredentialMemberDerivedFromScope is the member of an 'openid_credential' detail granted for a configuration
	// requested only by its scope, holding that scope value. It is not defined by OpenID4VCI 1.0, and Section 6.2
	// requires the Wallet to ignore it. A value a client supplies only restricts the detail, which then lapses with
	// that scope.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
	CredentialMemberDerivedFromScope = "derived_from_scope" //nolint:gosec // G101: member name, not a credential.
)

const (
	vciParameterFormat                    = "format"
	vciParameterScope                     = "scope"
	vciParameterSigningAlgValuesSupported = "credential_signing_alg_values_supported"
	vciParameterBindingMethodsSupported   = "cryptographic_binding_methods_supported"
	vciParameterProofTypesSupported       = "proof_types_supported"
	vciParameterVCT                       = "vct"
	vciParameterMetadata                  = "credential_metadata"
	vciParameterClaimPath                 = "path"
	vciParameterClaimMandatory            = "mandatory"
)

const (
	vciParameterCredentialIdentifier         = "credential_identifier" //nolint:gosec // G101: parameter name, not a credential.
	vciParameterProofs                       = "proofs"
	vciParameterCredentialResponseEncryption = "credential_response_encryption" //nolint:gosec // G101: parameter name, not a credential.
	vciParameterTransactionID                = "transaction_id"
	vciParameterNotificationID               = "notification_id"
	vciParameterEvent                        = "event"
	vciParameterEventDescription             = "event_description"
	vciClaimIssuedAt                         = "iat"

	// credentialRequestMaxBodySize is the largest Credential Request body read.
	credentialRequestMaxBodySize = 1 << 20

	// credentialBearerAccessTokenMaxLifespan is the longest lifetime of an access token which is not
	// sender-constrained accepted at the Credential Endpoint. OpenID4VCI 1.0 Section 13.10.
	credentialBearerAccessTokenMaxLifespan = 5 * time.Minute
)

const (
	// CredentialIssuerMetadataJWTType is the 'typ' header of signed Credential Issuer metadata.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
	CredentialIssuerMetadataJWTType = "openidvci-issuer-metadata+jwt" //nolint:gosec // G101: a media type, not a credential.

	vciHeaderX5C            = "x5c"
	vciMediaRangeAny        = "*/*"
	vciMediaRangeAnyApp     = "application/*"
	vciMediaParameterWeight = "q"
)

var (
	// credentialIssuerMetadataReservedClaims are the JWT claims a Credential Issuer metadata member must not collide
	// with in the signed metadata.
	credentialIssuerMetadataReservedClaims = []string{
		consts.ClaimIssuer, consts.ClaimSubject, consts.ClaimIssuedAt, consts.ClaimExpirationTime,
		consts.ClaimNotBefore, consts.ClaimJWTID, consts.ClaimAudience,
	}

	// credentialIssuerMetadataSignerProbe is the payload signed when a metadata signer is built.
	credentialIssuerMetadataSignerProbe = []byte(`{}`)

	// regexMediaRangeWeight matches a qvalue. RFC 9110 Section 12.4.2.
	regexMediaRangeWeight = regexp.MustCompile(`^(0(\.[0-9]{0,3})?|1(\.0{0,3})?)$`)
)

const (
	vciParameterJWK = "jwk"
	vciParameterEnc = "enc"
	vciParameterZip = "zip"

	// credentialEncryptionRSAMinimumBits is the smallest RSA modulus accepted for 'RSA-OAEP-256'.
	credentialEncryptionRSAMinimumBits = 2048
)

var (
	// credentialEncryptionKeyAlgorithms is the allowlist of JWE 'alg' values of the Credential Issuer. 'RSA1_5' is
	// never permitted.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
	credentialEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A256KW, jose.RSA_OAEP_256}

	// credentialEncryptionContentEncryptions is the allowlist of JWE 'enc' values of the Credential Issuer.
	credentialEncryptionContentEncryptions = []jose.ContentEncryption{jose.A128GCM, jose.A256GCM}

	// defaultCredentialEncryptionKeyAlgorithms is the default JWE 'alg' values, after HAIP Section 5.1.
	defaultCredentialEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.ECDH_ES}

	// defaultCredentialEncryptionContentEncryptions is the default JWE 'enc' values, after HAIP Section 5.1.
	defaultCredentialEncryptionContentEncryptions = []jose.ContentEncryption{jose.A128GCM, jose.A256GCM}

	// credentialEncryptionPrivateJWKMembers is the JWK members which carry private or symmetric key material.
	credentialEncryptionPrivateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}
)

const (
	// credentialOfferURIScheme is the scheme of a Credential Offer URI.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1
	credentialOfferURIScheme = "openid-credential-offer://" //nolint:gosec // G101: URI scheme, not a credential.

	credentialOfferParameterValue     = "credential_offer"     //nolint:gosec // G101: parameter name, not a credential.
	credentialOfferParameterReference = "credential_offer_uri" //nolint:gosec // G101: parameter name, not a credential.

	// credentialOfferIDLength is the number of random bytes of a Credential Offer identifier.
	credentialOfferIDLength = 32

	// credentialOfferTxCodeDescriptionMaxLength is the most characters of a tx_code description.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	credentialOfferTxCodeDescriptionMaxLength = 300

	defaultCredentialOfferLifespan = 5 * time.Minute

	// credentialOfferTxCodeInputModeNumeric is the input mode of the tx_code the library generates.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	credentialOfferTxCodeInputModeNumeric = "numeric"

	// credentialOfferTxCodeAlphabet is the characters a numeric tx_code is drawn from.
	credentialOfferTxCodeAlphabet = "0123456789"

	// credentialOfferTxCodeMinLength is the fewest digits of a tx_code.
	credentialOfferTxCodeMinLength = 4

	defaultCredentialOfferTxCodeLength      = 6
	defaultCredentialOfferTxCodeMaxAttempts = 5
)

const (
	defaultDeferredCredentialLifespan = 24 * time.Hour
	defaultDeferredCredentialInterval = 5 * time.Second
)

const defaultCredentialNotificationLifespan = 7 * 24 * time.Hour

const (
	defaultCredentialStatusBits     = 1
	defaultCredentialStatusSize     = 131072
	defaultCredentialStatusFill     = 50
	defaultCredentialStatusLifespan = 24 * time.Hour
	defaultCredentialStatusTTL      = time.Hour

	// credentialStatusListIDBytes is the number of random bytes of a Status List identifier.
	credentialStatusListIDBytes = 16

	// credentialStatusMaxDraws is the most index draws on one list before a server error.
	credentialStatusMaxDraws = 32

	// credentialStatusMaxListAttempts is the most lists tried for one entry before a server error.
	credentialStatusMaxListAttempts = 8

	// statusListFetchTimeout is the timeout of a Status List Token request of NewStatusListHTTPFetcher.
	statusListFetchTimeout = 10 * time.Second

	// statusListParameterTime is the historical resolution query parameter. Token Status List Section 8.4.
	statusListParameterTime = "time"
)

const (
	// ScopeSSFRead grants read access to the SSF stream management endpoints.
	ScopeSSFRead = consts.ScopeSSFRead

	// ScopeSSFManage grants read and write access to the SSF stream management endpoints.
	ScopeSSFManage = consts.ScopeSSFManage
)

const defaultSSFMaxRequestBytes int64 = 1 << 16

// SSFSpecVersion is the 'spec_version' of the implemented final specification.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.1
const SSFSpecVersion = "1_0"

// SSFAuthorizationSchemeOAuth2 is the 'spec_urn' of the OAuth 2.0 authorization scheme, which the CAEP
// Interoperability Profile requires the Transmitter Configuration Metadata to list.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.1.1
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.3.7
const SSFAuthorizationSchemeOAuth2 = "urn:ietf:rfc:6749"

// SSFDefaultSubjectsAll and SSFDefaultSubjectsNone are the values of the 'default_subjects' Transmitter Configuration
// Metadata member.
//
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.1
const (
	SSFDefaultSubjectsAll  = "ALL"
	SSFDefaultSubjectsNone = "NONE"
)

const (
	ssfConfigurationWellKnownPath = "/.well-known/ssf-configuration"

	ssfMetadataIssuer                = "issuer"
	ssfMetadataSpecVersion           = "spec_version"
	ssfMetadataJWKSURI               = "jwks_uri"
	ssfMetadataDeliveryMethods       = "delivery_methods_supported"
	ssfMetadataConfigurationEndpoint = "configuration_endpoint"
	ssfMetadataStatusEndpoint        = "status_endpoint"
	ssfMetadataAddSubjectEndpoint    = "add_subject_endpoint"
	ssfMetadataRemoveSubjectEndpoint = "remove_subject_endpoint"
	ssfMetadataVerificationEndpoint  = "verification_endpoint"
	ssfMetadataAuthorizationSchemes  = "authorization_schemes"
	ssfMetadataDefaultSubjects       = "default_subjects"
)

const ssfPollAllowedMethods = http.MethodPost

// RFC 8935 Section 2.4 Security Event Token Error Codes used by WriteSSFPollError.
const (
	ssfPollErrInvalidRequest       = "invalid_request"
	ssfPollErrAuthenticationFailed = "authentication_failed"
	ssfPollErrAccessDenied         = "access_denied"
)

const (
	ssfPollMemberMaxEvents         = "maxEvents"
	ssfPollMemberReturnImmediately = "returnImmediately"
	ssfPollMemberAck               = "ack"
	ssfPollMemberSetErrs           = "setErrs"
	ssfPollMemberErr               = "err"
	ssfPollMemberDescription       = "description"
)

const ssfContentTypeSecurityEventToken = "application/secevent+jwt"

const (
	// SSFPushUnknown is the zero value, which no push attempt reports. A result holding it says nothing about the
	// delivery, so the Security Event Token must not be treated as delivered.
	SSFPushUnknown SSFPushOutcome = iota

	// SSFPushDelivered means the receiver accepted the Security Event Token with a 202.
	SSFPushDelivered

	// SSFPushRejected means the token was not delivered and repeating the request unchanged is not expected to help,
	// so it should not be retransmitted (RFC 8935 Section 2): a 400, a 501, a 505, a 511, any other status that is not
	// retryable, a delivery that is refused without a request, a receiver certificate that fails verification, an
	// error matching ErrSpecialUseAddress, which stays matchable in SSFPushResult.Err, or a disabled stream, which
	// gives an error matching ErrSSFStreamDisabled.
	SSFPushRejected

	// SSFPushRetryable means the failure is potentially recoverable and the attempt may succeed later: a 408, a 425, a
	// 429, any other 5xx, a network error, a timeout, an SSFEndpointValidator error matching ErrTemporarilyUnavailable,
	// or a paused stream, which gives an error matching ErrSSFStreamPaused.
	SSFPushRetryable
)

const (
	// SSFDeliveryMethodPush is the RFC 8935 push delivery method URI.
	SSFDeliveryMethodPush = "urn:ietf:rfc:8935"

	// SSFDeliveryMethodPoll is the RFC 8936 poll delivery method URI.
	SSFDeliveryMethodPoll = "urn:ietf:rfc:8936"
)

const (
	// SSFStreamStatusEnabled means the Transmitter delivers events on the stream.
	SSFStreamStatusEnabled = jwt.SSFStreamStatusEnabled

	// SSFStreamStatusPaused means the Transmitter does not deliver events on the stream.
	SSFStreamStatusPaused = jwt.SSFStreamStatusPaused

	// SSFStreamStatusDisabled means the Transmitter neither delivers nor holds events on the stream.
	SSFStreamStatusDisabled = jwt.SSFStreamStatusDisabled
)

const ssfStreamAllowedMethods = http.MethodGet + ", " + http.MethodPost + ", " + http.MethodPut + ", " + http.MethodPatch + ", " + http.MethodDelete

const ssfStreamQueryStreamID = "stream_id"

const ssfStatusAllowedMethods = http.MethodGet + ", " + http.MethodPost

const ssfVerificationAllowedMethods = http.MethodPost

const ssfInteroperabilityProfileSignatureBytes = 2048 / 8

const (
	pathSegmentCurrent = "."
	pathSegmentParent  = ".."
)

const hostLocalhost = "localhost"

// DefaultFormPostTemplate is the HTML template used for the form_post response mode.
var DefaultFormPostTemplate = template.Must(template.New("form_post").Parse(`<html>
   <head>
      <title>Submit This Form</title>
   </head>
   <body onload="javascript:document.forms[0].submit()">
      <form method="post" action="{{ .RedirURL }}">
         {{ range $key,$value := .Parameters }}
            {{ range $parameter:= $value }}
		      <input type="hidden" name="{{ $key }}" value="{{ $parameter }}"/>
            {{ end }}
         {{ end }}
      </form>
   </body>
</html>`))

var errBackChannelAuthenticationDecided = ErrInvalidRequest.WithHint("The backchannel authentication request is already decided.")

var (
	// regexCIBAClientNotificationToken matches the RFC 6750 Section 2.1 b64token syntax.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	regexCIBAClientNotificationToken = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

	// cibaRecognizedParameters are the parameters of a CIBA authentication request this endpoint recognizes.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	cibaRecognizedParameters = append(slices.Clone(cibaAuthenticationRequestParameters),
		consts.FormParameterRequest,
		consts.FormParameterClientID,
		consts.FormParameterClientSecret,
		consts.FormParameterClientAssertion,
		consts.FormParameterClientAssertionType,
	)

	// cibaIgnoredParameters are the authorization endpoint parameters which are not CIBA authentication request
	// parameters but which ID Token issuance or the authorization code grant read from the request form.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.2
	cibaIgnoredParameters = []string{
		consts.FormParameterPrompt,
		consts.FormParameterMaximumAge,
		consts.FormParameterRedirectURI,
	}
)

var (
	// cibaSignedRequestFormParameters are the parameters a signed authentication request keeps outside of the JWT: the
	// request itself and the parameters of the client authentication method.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1.1
	cibaSignedRequestFormParameters = []string{
		consts.FormParameterRequest,
		consts.FormParameterClientID,
		consts.FormParameterClientAssertion,
		consts.FormParameterClientAssertionType,
		consts.FormParameterClientSecret,
	}

	// cibaAuthenticationRequestParameters are the authentication request parameters this endpoint recognizes, which a
	// signed authentication request must only include within the JWT.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1.1
	cibaAuthenticationRequestParameters = []string{
		consts.FormParameterScope,
		consts.FormParameterClientNotificationToken,
		consts.FormParameterAuthenticationContextClassReferenceValues,
		consts.FormParameterLoginHintToken,
		consts.FormParameterIDTokenHint,
		consts.FormParameterLoginHint,
		consts.FormParameterBindingMessage,
		consts.FormParameterUserCode,
		consts.FormParameterRequestedExpiry,
		consts.FormParameterRequestContext,
		consts.FormParameterResource,
		consts.FormParameterAudience,
		consts.FormParameterAuthorizationDetails,
		consts.FormParameterDPoPJKT,
		consts.FormParameterNonce,
		consts.FormParameterClaims,
		consts.FormParameterGrantManagementAction,
		consts.FormParameterGrantID,
	}
)

var (
	// ErrClientSecretNotRegistered is returned when the client has no secret registered to check against.
	ErrClientSecretNotRegistered = errors.New("error occurred checking the client secret: the client is not registered with a secret")

	// ErrClientSecretExpired is returned when the client's secret has passed the expiry recorded at registration.
	ErrClientSecretExpired = errors.New("error occurred checking the client secret: the client secret has expired")
)

var distinguishedNameAttributeTypes = map[string]string{
	"CN":           "2.5.4.3",
	"SERIALNUMBER": "2.5.4.5",
	"C":            "2.5.4.6",
	"L":            "2.5.4.7",
	"ST":           "2.5.4.8",
	"STREET":       "2.5.4.9",
	"O":            "2.5.4.10",
	"OU":           "2.5.4.11",
	"POSTALCODE":   "2.5.4.17",
	"UID":          "0.9.2342.19200300.100.1.1",
	"DC":           "0.9.2342.19200300.100.1.25",
	"EMAILADDRESS": "1.2.840.113549.1.9.1",
}

var distinguishedNameStringTags = []int{
	asn1.TagUTF8String,
	asn1.TagNumericString,
	asn1.TagPrintableString,
	asn1.TagT61String,
	asn1.TagIA5String,
	asn1.TagGeneralString,
	asn1.TagBMPString,
}

var berStringTags = []byte{
	asn1.TagBitString,
	asn1.TagOctetString,
	asn1.TagUTF8String,
	asn1.TagNumericString,
	asn1.TagPrintableString,
	asn1.TagT61String,
	21,
	asn1.TagIA5String,
	25,
	26,
	asn1.TagGeneralString,
	28,
	asn1.TagBMPString,
}

// ErrClientRegistrationLimitReached is returned by ClientRegistrationCounterStorage.ReserveClientRegistration when the
// count for the key already equals the maximum.
var ErrClientRegistrationLimitReached = errors.New("client registration limit reached")

var (
	clientRegistrationMetadataNames     []string
	clientRegistrationMetadataNamesOnce sync.Once
)

var (
	defaultRFC7523AssertionSigningAlgValues = []string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}

	defaultIDJAGRedeemSigningAlgValues = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}

	defaultRFC7591TrustedIssuerSigningAlgValues = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}
)

// confirmationMethods enumerates every RFC 7800 confirmation method this library understands. Adding an entry is all
// that is required for a binding to be minted into JWT profile access tokens, reported by token introspection, and
// recovered from a stateless token; the call sites iterate this table and need no change.
var confirmationMethods = []confirmationMethod{
	{
		name:    jwt.ClaimConfirmationJWKThumbprint,
		binding: "a DPoP key",
		method:  "DPoP",
		enabled: func(ctx context.Context, config ConfirmationConfigProvider) bool {
			return config.GetDPoPEnabled(ctx)
		},
		get: func(session Session) (jkt string) {
			if bound, ok := session.(DPoPBoundSession); ok {
				return bound.GetDPoPJWKThumbprint()
			}

			return ""
		},
		set: func(session Session, value string) {
			if bound, ok := session.(DPoPBoundSession); ok {
				bound.SetDPoPJWKThumbprint(value)
			}
		},
	},
	{
		name:    jwt.ClaimConfirmationX509SHA256Thumbprint,
		binding: "a client certificate",
		method:  "mutual-TLS",
		enabled: func(ctx context.Context, config ConfirmationConfigProvider) bool {
			return config.GetMTLSEnabled(ctx)
		},
		get: func(session Session) (x5t string) {
			if bound, ok := session.(MTLSBoundSession); ok {
				return bound.GetClientCertificateSHA256Thumbprint()
			}

			return ""
		},
		set: func(session Session, value string) {
			if bound, ok := session.(MTLSBoundSession); ok {
				bound.SetClientCertificateSHA256Thumbprint(value)
			}
		},
	},
}

// idTokenConfirmationGrants are the grant types that may produce a key-bound ID Token. OpenID Connect Key Binding 1.0
// Section 1.4 defines key binding for the Authorization Code Flow and the Device Authorization Flow, and Section 5
// extends it to a refresh of either. The OpenID Connect CIBA grant is included as an extension: its key is the DPoP
// proof verified at the backchannel authentication endpoint.
var idTokenConfirmationGrants = []string{
	consts.GrantTypeAuthorizationCode,
	consts.GrantTypeOAuthDeviceCode,
	consts.GrantTypeOpenIDCIBA,
	consts.GrantTypeRefreshToken,
}

// ErrDiscoveryOpenIDConnectNotRegistered is returned when the OpenID Provider Metadata is requested but no OpenID
// Connect handler is registered.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
var ErrDiscoveryOpenIDConnectNotRegistered = errors.New("the openid provider metadata requires an OpenID Connect handler to be registered")

var (
	// ErrInvalidatedAuthorizeCode is an error indicating that an authorization code has been
	// used previously.
	ErrInvalidatedAuthorizeCode = errors.New("Authorization code has ben invalidated")

	// ErrInvalidatedDeviceCode is an error indicating that a device code has been used previously.
	ErrInvalidatedDeviceCode = errors.New("Device code has been invalidated")

	// ErrCredentialOfferConsumed is an error indicating that the issuer_state or the pre-authorized code of a Credential
	// Offer has been used previously.
	ErrCredentialOfferConsumed = errors.New("credential offer handle has been consumed")

	// ErrCredentialOfferTxCodeExhausted is an error indicating that the 'tx_code' attempts of a Credential Offer have
	// all been used.
	ErrCredentialOfferTxCodeExhausted = errors.New("credential offer tx_code attempts have been exhausted")

	// ErrCredentialIssuancePending is returned by a CredentialDatasetProvider or a DeferredCredentialDatasetProvider to
	// defer the issuance of a credential. Return a CredentialIssuancePending to also set the polling interval.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
	ErrCredentialIssuancePending = errors.New("credential issuance is pending")

	// ErrCredentialStatusListConflict is returned by CredentialStatusStorage when a Status List identifier is already
	// stored.
	ErrCredentialStatusListConflict = errors.New("credential status list already exists")

	// ErrCredentialStatusIndexTaken is returned by CredentialStatusStorage when a Status List index is already
	// reserved.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.3
	ErrCredentialStatusIndexTaken = errors.New("credential status index is already allocated")

	// ErrCredentialStatusListClosed is returned by CredentialStatusStorage when a Status List takes no more entries.
	ErrCredentialStatusListClosed = errors.New("credential status list is closed")

	// ErrCredentialStatusValue is returned when a status value does not fit the bits of a Status List.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-4.1
	ErrCredentialStatusValue = errors.New("credential status value does not fit the status list bits")

	// errCredentialStatusDrawsExhausted is returned when credentialStatusMaxDraws draws on one list found no free index.
	errCredentialStatusDrawsExhausted = errors.New("no free status list index was drawn")

	// ErrInvalidatedUserCode is an error indicating that a user code has been used previously.
	ErrInvalidatedUserCode = errors.New("user code has been invalidated")

	// ErrDeviceAuthorizeDecided is an error indicating that the user already approved or denied a device authorization
	// request.
	ErrDeviceAuthorizeDecided = errors.New("device authorization has already been decided")

	// ErrInvalidatedCIBASession is an error indicating that a CIBA authentication request has been used previously.
	ErrInvalidatedCIBASession = errors.New("CIBA authentication request has been invalidated")

	// ErrCIBADecided is an error indicating that the user already approved or denied a CIBA authentication request.
	ErrCIBADecided = errors.New("CIBA authentication request has already been decided")

	// ErrDuplicateUserCode is an error indicating that a user code signature is already held by another device code
	// session.
	ErrDuplicateUserCode = errors.New("user code is already in use")

	// ErrUserCodeUnknown is an error indicating that no device authorization request holds the presented user code.
	ErrUserCodeUnknown = errors.New("user code is unknown")

	// ErrUserCodeExpired is an error indicating that the presented user code has expired.
	ErrUserCodeExpired = errors.New("user code has expired")

	// ErrUserCodeDecided is an error indicating that the device authorization request of the presented user code was
	// already approved, denied or redeemed.
	ErrUserCodeDecided = errors.New("user code has already been decided")

	// ErrUserCodeClaimed is an error indicating that the presented user code is bound to another subject, the one who
	// first presented it.
	ErrUserCodeClaimed = errors.New("user code has been claimed by another subject")

	// ErrPKCEChallengeReused is an error indicating that the client already used the PKCE code challenge in an
	// authorization request whose record has not yet expired.
	ErrPKCEChallengeReused = errors.New("PKCE code challenge has already been used by the client")

	// ErrOpenIDConnectNonceReused is an error indicating that the client already used the OpenID Connect nonce in an
	// authorization request whose record has not yet expired.
	ErrOpenIDConnectNonceReused = errors.New("OpenID Connect nonce has already been used by the client")

	// ErrSerializationFailure is an error indicating that the transactional capable storage could not guarantee
	// consistency of Update & Delete operations on the same rows between multiple sessions. It does not by itself mean a
	// token was replayed. The token endpoint handlers read the code or refresh token again after rolling the transaction
	// back, and treat the request as a replay only if another request has invalidated it.
	ErrSerializationFailure = errors.New("The request could not be completed due to concurrent access")

	// ErrSSFStreamUpdatePending is returned by an SSFStreamPolicy that is unable to decide whether a Shared Signals
	// Framework stream status update may complete. The update is answered with 202 and the stored status, which is not
	// changed.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.2
	ErrSSFStreamUpdatePending = errors.New("the stream status update is pending")

	// ErrSSFStreamPaused is matched by the error of a delivery that was not attempted because the Shared Signals
	// Framework stream is paused. The Security Event Token should be held and sent once the stream is enabled.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
	ErrSSFStreamPaused = errors.New("the stream is paused")

	// ErrSSFStreamDisabled is matched by the error of a delivery that was not attempted because the Shared Signals
	// Framework stream is disabled. The Security Event Token is not held for later.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
	ErrSSFStreamDisabled = errors.New("the stream is disabled")

	// ErrUnknownRequest is returned when the handler is not responsible for the request.
	ErrUnknownRequest = &RFC6749Error{
		ErrorField:       errUnknownErrorName,
		DescriptionField: "The handler is not responsible for this request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequest is returned when the request is missing a required parameter, includes an invalid parameter value or a repeated parameter, or is otherwise malformed (the 'invalid_request' error).
	ErrInvalidRequest = &RFC6749Error{
		ErrorField:       errInvalidRequestName,
		DescriptionField: "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.",
		HintField:        "Make sure that the various parameters are correct, be aware of case sensitivity and trim your parameters. Make sure that the client you are using has exactly whitelisted the redirect_uri you specified.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnauthorizedClient is returned when the client is not authorized to request a token using the method used (the 'unauthorized_client' error).
	ErrUnauthorizedClient = &RFC6749Error{
		ErrorField:       errUnauthorizedClientName,
		DescriptionField: "The client is not authorized to request a token using this method.",
		HintField:        "Make sure that client id and secret are correctly specified and that the client exists.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrAccessDenied is returned when the resource owner or authorization server denied the request (the 'access_denied' error).
	ErrAccessDenied = &RFC6749Error{
		ErrorField:       errAccessDeniedName,
		DescriptionField: "The resource owner or authorization server denied the request.",
		HintField:        "Make sure that the request you are making is valid. Maybe the credential or request parameters you are using are limited in scope or otherwise restricted.",
		CodeField:        http.StatusForbidden,
	}
	// ErrUnsupportedResponseType is returned when the authorization server does not support obtaining a token using the response type (the 'unsupported_response_type' error).
	ErrUnsupportedResponseType = &RFC6749Error{
		ErrorField:       errUnsupportedResponseTypeName,
		DescriptionField: "The authorization server does not support obtaining a token using this method.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidScope is returned when the requested scope is invalid, unknown, or malformed (the 'invalid_scope' error).
	ErrInvalidScope = &RFC6749Error{
		ErrorField:       errInvalidScopeName,
		DescriptionField: "The requested scope is invalid, unknown, or malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInsufficientScope is returned when the request requires higher privileges than the access token provides (the 'insufficient_scope' error).
	ErrInsufficientScope = &RFC6749Error{
		ErrorField:       errInsufficientScopeName,
		DescriptionField: "The request requires higher privileges than provided by the Access Token.",
		CodeField:        http.StatusForbidden,
	}
	// ErrServerError is returned when the authorization server encountered an unexpected condition (the 'server_error' error).
	ErrServerError = &RFC6749Error{
		ErrorField:       errServerErrorName,
		DescriptionField: errServerErrorDescription,
		CodeField:        http.StatusInternalServerError,
	}
	// ErrTemporarilyUnavailable is returned when the authorization server is temporarily unable to handle the request (the 'temporarily_unavailable' error).
	ErrTemporarilyUnavailable = &RFC6749Error{
		ErrorField:       errTemporarilyUnavailableName,
		DescriptionField: "The authorization server is currently unable to handle the request due to a temporary overloading or maintenance of the server.",
		CodeField:        http.StatusServiceUnavailable,
	}
	// ErrUnsupportedTokenType is returned when the authorization server does not support the revocation of the presented
	// token type (the 'unsupported_token_type' error).
	//
	// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.2.1
	ErrUnsupportedTokenType = &RFC6749Error{
		ErrorField:       errUnsupportedTokenTypeName,
		DescriptionField: "The authorization server does not support the revocation of the presented token type.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnsupportedGrantType is returned when the authorization grant type is not supported by the authorization server (the 'unsupported_grant_type' error).
	ErrUnsupportedGrantType = &RFC6749Error{
		ErrorField:       errUnsupportedGrantTypeName,
		DescriptionField: "The authorization grant type is not supported by the authorization server.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidGrant is returned when the authorization grant or refresh token is invalid, expired, revoked, mismatched, or was issued to another client (the 'invalid_grant' error).
	ErrInvalidGrant = &RFC6749Error{
		ErrorField:       errInvalidGrantName,
		DescriptionField: "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidClient is returned when client authentication failed (the 'invalid_client' error).
	ErrInvalidClient = &RFC6749Error{
		ErrorField:       errInvalidClientName,
		DescriptionField: "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method).",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInvalidState is returned when the state parameter is missing or too short to be considered secure.
	ErrInvalidState = &RFC6749Error{
		ErrorField:       errInvalidStateName,
		DescriptionField: "The state is missing or does not have enough characters and is therefore considered too weak.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrMisconfiguration is returned when the request failed because of an internal error that is probably caused by misconfiguration.
	ErrMisconfiguration = &RFC6749Error{
		ErrorField:       errMisconfigurationName,
		DescriptionField: "The request failed because of an internal error that is probably caused by misconfiguration.",
		CodeField:        http.StatusInternalServerError,
	}
	// ErrInsufficientEntropy is returned when a security parameter such as state or nonce has insufficient entropy.
	ErrInsufficientEntropy = &RFC6749Error{
		ErrorField:       errInsufficientEntropyName,
		DescriptionField: "The request used a security parameter (e.g., anti-replay, anti-csrf) with insufficient entropy.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrNotFound is returned when a requested resource could not be found.
	ErrNotFound = &RFC6749Error{
		ErrorField:       errNotFoundName,
		DescriptionField: "Could not find the requested resource(s).",
		CodeField:        http.StatusNotFound,
	}
	// ErrSSFStreamConflict is returned when the client already has a Shared Signals Framework stream.
	ErrSSFStreamConflict = &RFC6749Error{
		ErrorField:       errConflictName,
		DescriptionField: "The client already has a stream.",
		CodeField:        http.StatusConflict,
	}
	// ErrSSFVerificationThrottled is returned when a Shared Signals Framework stream was verified too recently.
	ErrSSFVerificationThrottled = &RFC6749Error{
		ErrorField:       errTooManyRequestsName,
		DescriptionField: "The stream was verified too recently.",
		CodeField:        http.StatusTooManyRequests,
	}
	// ErrTooManyRequests is returned when a rate limit refuses the request.
	ErrTooManyRequests = &RFC6749Error{
		ErrorField:       errTooManyRequestsName,
		DescriptionField: "The request was refused because too many requests have been made.",
		CodeField:        http.StatusTooManyRequests,
	}
	// ErrRequestUnauthorized is returned when the request could not be authorized.
	ErrRequestUnauthorized = &RFC6749Error{
		ErrorField:       errRequestUnauthorizedName,
		DescriptionField: "The request could not be authorized.",
		HintField:        "Check that you provided valid credentials in the right format.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrTokenSignatureMismatch is returned when the token signature does not match.
	ErrTokenSignatureMismatch = &RFC6749Error{
		ErrorField:       errTokenSignatureMismatchName,
		DescriptionField: "Token signature mismatch.",
		HintField:        hintValidTokenFormat,
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTokenFormat is returned when the token is expired, revoked, malformed, or otherwise invalid.
	ErrInvalidTokenFormat = &RFC6749Error{
		ErrorField:       errInvalidTokenFormatName,
		DescriptionField: "The token provided is expired, revoked, malformed, or invalid for other reasons.",
		HintField:        hintValidTokenFormat,
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidToken is a resource-server rejection per RFC 8705 Section 3: a protected-resource request bearing a
	// certificate-bound access token whose certificate does not match the binding must be rejected with HTTP 401 and
	// the 'invalid_token' error code. It deliberately reuses errInvalidTokenFormatName, the same error code as
	// ErrInvalidTokenFormat, but with HTTP 401 instead of 400; RFC6749Error.Is compares both ErrorField and CodeField,
	// so the two remain distinguishable by [errors.Is].
	ErrInvalidToken = &RFC6749Error{
		ErrorField:       errInvalidTokenFormatName,
		DescriptionField: "The access token provided is expired, revoked, malformed, or invalid for other reasons.",
		HintField:        "The access token is invalid or was not presented in the manner it is bound to.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInvalidDPoPProof is returned when the DPoP proof is missing or invalid (the 'invalid_dpop_proof' error).
	ErrInvalidDPoPProof = &RFC6749Error{
		ErrorField:       errInvalidDPoPProofName,
		DescriptionField: "The DPoP proof is missing or invalid.",
		HintField:        "The request was made with an invalid, malformed, expired, or missing DPoP proof JWT.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseDPoPNonce is returned when the authorization server requires a nonce in the DPoP proof (the 'use_dpop_nonce' error).
	ErrUseDPoPNonce = &RFC6749Error{
		ErrorField:       errUseDPoPNonceName,
		DescriptionField: "Authorization server requires nonce in DPoP proof.",
		HintField:        "Retry the request including a 'nonce' claim in the DPoP proof using the value from the most recent 'DPoP-Nonce' response header.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseAttestationChallenge is returned when the Client Attestation PoP JWT does not carry an expected
	// server-provided challenge (the 'use_attestation_challenge' error). The written response carries a fresh
	// challenge in the OAuth-Client-Attestation-Challenge header.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7.4
	ErrUseAttestationChallenge = &RFC6749Error{
		ErrorField:       errUseAttestationChallengeName,
		DescriptionField: "Authorization server requires a fresh challenge in the client attestation proof of possession.",
		HintField:        "Retry the request including a 'challenge' claim in the client attestation proof of possession using the value from the 'OAuth-Client-Attestation-Challenge' response header.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUseFreshAttestation is returned when the Client Attestation JWT is not fresh enough (the
	// 'use_fresh_attestation' error).
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-7.4
	ErrUseFreshAttestation = &RFC6749Error{
		ErrorField:       errUseFreshAttestationName,
		DescriptionField: "The client attestation is not fresh enough.",
		HintField:        "Retry the request with a newly issued client attestation.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNonce is returned when a key proof in a Credential Request has an invalid 'c_nonce' (the
	// 'invalid_nonce' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidNonce = &RFC6749Error{
		ErrorField:       errInvalidNonceName,
		DescriptionField: "At least one of the key proofs contains an invalid 'c_nonce' value.",
		HintField:        "Retrieve a new 'c_nonce' value from the Nonce Endpoint.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidProof is returned when a key proof in a Credential Request is invalid (the 'invalid_proof' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidProof = &RFC6749Error{
		ErrorField:       errInvalidProofName,
		DescriptionField: "At least one of the key proofs is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidCredentialRequest is returned when a Credential Request is missing a required parameter, includes an
	// unsupported parameter or parameter value, repeats a parameter, or is otherwise malformed (the
	// 'invalid_credential_request' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidCredentialRequest = &RFC6749Error{
		ErrorField:       errInvalidCredentialRequestName,
		DescriptionField: "The Credential Request is missing a required parameter, includes an unsupported parameter or parameter value, repeats the same parameter, or is otherwise malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownCredentialConfiguration is returned when the requested credential configuration is unknown (the
	// 'unknown_credential_configuration' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrUnknownCredentialConfiguration = &RFC6749Error{
		ErrorField:       errUnknownCredentialConfigName,
		DescriptionField: "The requested Credential Configuration is unknown.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownCredentialIdentifier is returned when the requested credential identifier is unknown (the
	// 'unknown_credential_identifier' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrUnknownCredentialIdentifier = &RFC6749Error{
		ErrorField:       errUnknownCredentialIdentifierName,
		DescriptionField: "The requested Credential identifier is unknown.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidEncryptionParameters is returned when the encryption parameters of a Credential Request are invalid
	// or missing (the 'invalid_encryption_parameters' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrInvalidEncryptionParameters = &RFC6749Error{
		ErrorField:       errInvalidEncryptionParametersName,
		DescriptionField: "The encryption parameters in the Credential Request are either invalid or missing.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrCredentialRequestDenied is returned when the Credential Issuer does not accept the Credential Request (the
	// 'credential_request_denied' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1.2
	ErrCredentialRequestDenied = &RFC6749Error{
		ErrorField:       errCredentialRequestDeniedName,
		DescriptionField: "The Credential Request has not been accepted by the Credential Issuer.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTransactionID is returned when a Deferred Credential Request carries a 'transaction_id' which was not
	// issued by the Credential Issuer, has expired, belongs to another grant, or was already used to obtain a Credential
	// (the 'invalid_transaction_id' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
	ErrInvalidTransactionID = &RFC6749Error{
		ErrorField:       errInvalidTransactionIDName,
		DescriptionField: "The Deferred Credential Request contains an invalid 'transaction_id'.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNotificationID is returned when a Notification Request carries a 'notification_id' which was not
	// issued by the Credential Issuer, has expired, or belongs to another grant (the 'invalid_notification_id' error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
	ErrInvalidNotificationID = &RFC6749Error{
		ErrorField:       errInvalidNotificationIDName,
		DescriptionField: "The Notification Request contains an invalid 'notification_id'.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidNotificationRequest is returned when a Notification Request is missing a required parameter, includes
	// an unsupported parameter value, repeats a parameter, or is otherwise malformed (the 'invalid_notification_request'
	// error).
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11.3
	ErrInvalidNotificationRequest = &RFC6749Error{
		ErrorField:       errInvalidNotificationRequestName,
		DescriptionField: "The Notification Request is missing a required parameter, includes an unsupported parameter value, repeats a parameter, or is otherwise malformed.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrTokenExpired is returned when the token has expired.
	ErrTokenExpired = &RFC6749Error{
		ErrorField:       errTokenExpiredName,
		DescriptionField: "Token expired.",
		HintField:        "The token expired.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrScopeNotGranted is returned when the token was not granted the requested scope.
	ErrScopeNotGranted = &RFC6749Error{
		ErrorField:       errScopeNotGrantedName,
		DescriptionField: "The token was not granted the requested scope.",
		HintField:        "The resource owner did not grant the requested scope.",
		CodeField:        http.StatusForbidden,
	}
	// ErrTokenClaim is returned when the token failed validation due to a claim mismatch.
	ErrTokenClaim = &RFC6749Error{
		ErrorField:       errTokenClaimName,
		DescriptionField: "The token failed validation due to a claim mismatch.",
		HintField:        "One or more token claims failed validation.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrInactiveToken is returned when the token is inactive because it is malformed, expired, or otherwise invalid.
	ErrInactiveToken = &RFC6749Error{
		ErrorField:       errTokenInactiveName,
		DescriptionField: "Token is inactive because it is malformed, expired or otherwise invalid.",
		HintField:        "Token validation failed.",
		CodeField:        http.StatusUnauthorized,
	}
	// ErrLoginRequired is returned when the authorization server requires end-user authentication (the 'login_required' error).
	ErrLoginRequired = &RFC6749Error{
		ErrorField:       errLoginRequiredName,
		DescriptionField: "The Authorization Server requires End-User authentication.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInteractionRequired is returned when the authorization server requires end-user interaction to proceed (the 'interaction_required' error).
	ErrInteractionRequired = &RFC6749Error{
		DescriptionField: "The Authorization Server requires End-User interaction of some form to proceed.",
		ErrorField:       errInteractionRequiredName,
		CodeField:        http.StatusBadRequest,
	}
	// ErrConsentRequired is returned when the authorization server requires end-user consent (the 'consent_required' error).
	ErrConsentRequired = &RFC6749Error{
		ErrorField:       errConsentRequiredName,
		DescriptionField: "The Authorization Server requires End-User consent.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRequestNotSupported is returned when the authorization server does not support the request parameter (the 'request_not_supported' error).
	ErrRequestNotSupported = &RFC6749Error{
		ErrorField:       errRequestNotSupportedName,
		DescriptionField: "The authorization server does not support the use of the request parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRequestURINotSupported is returned when the authorization server does not support the request_uri parameter (the 'request_uri_not_supported' error).
	ErrRequestURINotSupported = &RFC6749Error{
		ErrorField:       errRequestURINotSupportedName,
		DescriptionField: "The authorization server does not support the use of the request_uri parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrRegistrationNotSupported is returned when the OpenID Provider does not support the registration parameter (the 'registration_not_supported' error).
	ErrRegistrationNotSupported = &RFC6749Error{
		ErrorField:       errRegistrationNotSupportedName,
		DescriptionField: "The OP does not support use of the registration parameter.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequestURI is returned when the request_uri returns an error or contains invalid data (the 'invalid_request_uri' error).
	ErrInvalidRequestURI = &RFC6749Error{
		ErrorField:       errInvalidRequestURIName,
		DescriptionField: "The request_uri in the authorization request returns an error or contains invalid data.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRequestObject is returned when the request parameter contains an invalid Request Object (the 'invalid_request_object' error).
	ErrInvalidRequestObject = &RFC6749Error{
		ErrorField:       errInvalidRequestObjectName,
		DescriptionField: "The request parameter contains an invalid Request Object.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrJTIKnown is returned when the jti was already used.
	ErrJTIKnown = &RFC6749Error{
		ErrorField:       errJTIKnownName,
		DescriptionField: "The jti was already used.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrAuthorizationPending is returned when the device authorization request is still pending (the 'authorization_pending' error per RFC 8628 Section 3.5).
	ErrAuthorizationPending = &RFC6749Error{
		ErrorField:       errAuthorizationPendingName,
		DescriptionField: "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrDeviceExpiredToken is returned when the device_code has expired (the 'expired_token' error per RFC 8628 Section 3.5).
	ErrDeviceExpiredToken = &RFC6749Error{
		ErrorField:       errDeviceExpiredTokenName,
		DescriptionField: "The device_code has expired, and the device authorization session has concluded.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrSlowDown is returned when the client polled too frequently (the 'slow_down' error per RFC 8628 Section 3.5).
	ErrSlowDown = &RFC6749Error{
		ErrorField:       errSlowDownName,
		DescriptionField: "Too many requests within a short time period.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnknownUserID is the 'unknown_user_id' error. It tells a client whether a hint identifies an end user, so
	// requests should be rate limited per end user and client to limit enumeration.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.13
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.14
	ErrUnknownUserID = &RFC6749Error{
		ErrorField:       errUnknownUserIDName,
		DescriptionField: "The OpenID Provider is not able to identify which end-user the Client wishes to be authenticated.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrExpiredLoginHintToken is returned when the login_hint_token has expired (the 'expired_login_hint_token' error).
	ErrExpiredLoginHintToken = &RFC6749Error{
		ErrorField:       errExpiredLoginHintTokenName,
		DescriptionField: "The login_hint_token provided in the authentication request is not valid because it has expired.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrMissingUserCode is returned when a required user code is missing from the authentication request (the 'missing_user_code' error).
	ErrMissingUserCode = &RFC6749Error{
		ErrorField:       errMissingUserCodeName,
		DescriptionField: "The user code was required but missing from the authentication request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidUserCode is returned when the user code is invalid (the 'invalid_user_code' error).
	ErrInvalidUserCode = &RFC6749Error{
		ErrorField:       errInvalidUserCodeName,
		DescriptionField: "The user code was invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidBindingMessage is returned when the binding message is invalid or unacceptable (the 'invalid_binding_message' error).
	ErrInvalidBindingMessage = &RFC6749Error{
		ErrorField:       errInvalidBindingMessageName,
		DescriptionField: "The binding message is invalid or unacceptable for use in the context of the given request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrTransactionFailed is returned when the OpenID Provider could not complete the transaction (the 'transaction_failed' error).
	ErrTransactionFailed = &RFC6749Error{
		ErrorField:       errTransactionFailedName,
		DescriptionField: "The OpenID Provider encountered an unexpected condition that prevented it from successfully completing the transaction.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTarget is returned when the requested resource is invalid, missing, unknown, or malformed (the 'invalid_target' error per RFC 8707 Section 2).
	ErrInvalidTarget = &RFC6749Error{
		ErrorField:       errInvalidTargetName,
		DescriptionField: "The requested resource is invalid, missing, unknown, or malformed.",
		HintField:        "Ensure the requested resource is an absolute URI without a fragment component that identifies a resource server known to the authorization server and that it is permitted for this client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInsufficientUserAuthentication is returned when the end-user authentication does not meet the requirements of the request (the 'insufficient_user_authentication' error).
	ErrInsufficientUserAuthentication = &RFC6749Error{
		ErrorField:       errInsufficientUserAuthenticationName,
		DescriptionField: "The authentication of the End-User does not meet the requirements of the request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnmetAuthenticationRequirements is returned when the authorization server cannot meet the authentication requirements of the relying party (the 'unmet_authentication_requirements' error).
	ErrUnmetAuthenticationRequirements = &RFC6749Error{
		ErrorField:       errUnmetAuthenticationRequirementsName,
		DescriptionField: "The Authorization Server is unable to meet the requirements of the Relying Party for the authentication of the End-User.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidAuthorizationDetails is returned when the requested authorization details are invalid, unknown, or malformed (the 'invalid_authorization_details' error per RFC 9396).
	ErrInvalidAuthorizationDetails = &RFC6749Error{
		ErrorField:       errInvalidAuthorizationDetailsName,
		DescriptionField: "The requested authorization details are invalid, unknown, or malformed.",
		HintField:        "Ensure every authorization details object has a type supported by the authorization server, conforms to that type's definition, and is permitted for this client.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidGrantID is returned when the requested grant is unknown or invalid (the 'invalid_grant_id' error).
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.4
	ErrInvalidGrantID = &RFC6749Error{
		ErrorField:       errInvalidGrantIDName,
		DescriptionField: "The requested grant is unknown or invalid.",
		HintField:        "Ensure the 'grant_id' parameter identifies a grant which was issued to this client and has not been revoked.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidClientMetadata is returned when a client metadata field value is invalid (the 'invalid_client_metadata' error per RFC 7591 Section 3.2.2).
	ErrInvalidClientMetadata = &RFC6749Error{
		ErrorField:       errInvalidClientMetadataName,
		DescriptionField: "The value of one of the client metadata fields is invalid and the server has rejected this request.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidRedirectURI is returned when a redirection URI is invalid (the 'invalid_redirect_uri' error per RFC 7591 Section 3.2.2).
	ErrInvalidRedirectURI = &RFC6749Error{
		ErrorField:       errInvalidRedirectURIName,
		DescriptionField: "The value of one or more redirection URIs is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidSoftwareStatement is returned when the software statement is invalid (the 'invalid_software_statement' error per RFC 7591 Section 3.2.2).
	ErrInvalidSoftwareStatement = &RFC6749Error{
		ErrorField:       errInvalidSoftwareStatementName,
		DescriptionField: "The software statement presented is invalid.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrUnapprovedSoftwareStatement is returned when the software statement is not approved for use by the authorization server (the 'unapproved_software_statement' error per RFC 7591 Section 3.2.2).
	ErrUnapprovedSoftwareStatement = &RFC6749Error{
		ErrorField:       errUnapprovedSoftwareStatementName,
		DescriptionField: "The software statement presented is not approved for use by this authorization server.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTrustChain is returned when the Trust Chain of an entity cannot be validated (the 'invalid_trust_chain'
	// error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidTrustChain = &RFC6749Error{
		ErrorField:       errInvalidTrustChainName,
		DescriptionField: "The Trust Chain cannot be validated.",
		CodeField:        http.StatusBadRequest,
	}
	// ErrInvalidTrustAnchor is returned when the Trust Anchor cannot be found or used (the 'invalid_trust_anchor'
	// error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidTrustAnchor = &RFC6749Error{
		ErrorField:       errInvalidTrustAnchorName,
		DescriptionField: "The Trust Anchor cannot be found or used.",
		CodeField:        http.StatusNotFound,
	}
	// ErrInvalidMetadata is returned when metadata or metadata policy values are invalid or conflict (the
	// 'invalid_metadata' error).
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
	ErrInvalidMetadata = &RFC6749Error{
		ErrorField:       errInvalidMetadataName,
		DescriptionField: "Metadata or Metadata Policy values are invalid or conflict.",
		CodeField:        http.StatusBadRequest,
	}
)

var (
	// FAPI1AdvancedSigningAlgValues are the JWS algorithms FAPI 1.0 Advanced permits: PS256 and ES256.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
	FAPI1AdvancedSigningAlgValues = []string{string(jose.PS256), string(jose.ES256)}

	// FAPI1BaselineClientAuthMethods are the methods FAPI 1.0 Baseline permits a confidential client to authenticate
	// with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	FAPI1BaselineClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT}

	// FAPI1AdvancedClientAuthMethods are the methods FAPI 1.0 Advanced permits a client to authenticate with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1AdvancedClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodPrivateKeyJWT}
)

var (
	// FAPI2SecurityProfileSigningAlgValues are the JWS algorithms the FAPI 2.0 Security Profile permits: PS256, ES256,
	// and EdDSA using the Ed25519 variant, also identified by the fully-specified Ed25519 of RFC 9864.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
	FAPI2SecurityProfileSigningAlgValues = []string{string(jose.PS256), string(jose.ES256), string(jose.EdDSA), string(jose.Ed25519)}

	// FAPI2SecurityProfileClientAuthMethods are the client authentication methods the FAPI 2.0 Security Profile
	// permits.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	FAPI2SecurityProfileClientAuthMethods = []string{consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth}

	// HAIPProfileClientAuthMethods are the client authentication methods permitted to a HAIPProfileClient: those of the
	// FAPI 2.0 Security Profile and Wallet Attestation.
	//
	// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-4
	HAIPProfileClientAuthMethods = []string{consts.ClientAuthMethodAttestJWTClientAuth, consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth}
)

var scopesWithoutTarget = Arguments{consts.ScopeOpenID, consts.ScopeBoundKey, consts.ScopeOfflineAccess, consts.ScopeOffline}

// ErrSpecialUseAddress is returned, wrapped, when a guarded HTTP client refuses to connect to a special-use address.
var ErrSpecialUseAddress = errors.New("the address is a special-use address")

var specialUsePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 791, this network.
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918, private use.
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598, shared address space.
	netip.MustParsePrefix("127.0.0.0/8"),     // RFC 1122, loopback.
	netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927, link local.
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918, private use.
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890, IETF protocol assignments.
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737, documentation.
	netip.MustParsePrefix("192.31.196.0/24"), // RFC 7535, AS112-v4.
	netip.MustParsePrefix("192.52.193.0/24"), // RFC 7450, AMT.
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526, deprecated 6to4 relay anycast.
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918, private use.
	netip.MustParsePrefix("192.175.48.0/24"), // RFC 7534, direct delegation AS112 service.
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544, benchmarking.
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737, documentation.
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737, documentation.
	netip.MustParsePrefix("224.0.0.0/4"),     // RFC 5771, multicast.
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112, reserved, and RFC 919, limited broadcast.

	netip.MustParsePrefix("::/128"),            // RFC 4291, unspecified.
	netip.MustParsePrefix("::1/128"),           // RFC 4291, loopback.
	netip.MustParsePrefix("::/96"),             // RFC 4291, deprecated IPv4-compatible.
	netip.MustParsePrefix("::ffff:0:0/96"),     // RFC 4291, IPv4-mapped.
	netip.MustParsePrefix("64:ff9b::/96"),      // RFC 6052, IPv4-IPv6 translation.
	netip.MustParsePrefix("64:ff9b:1::/48"),    // RFC 8215, IPv4-IPv6 translation.
	netip.MustParsePrefix("100::/64"),          // RFC 6666, discard only.
	netip.MustParsePrefix("100:0:0:1::/64"),    // RFC 9780, dummy IPv6 prefix.
	netip.MustParsePrefix("2001::/23"),         // RFC 2928, IETF protocol assignments.
	netip.MustParsePrefix("2001:db8::/32"),     // RFC 3849, documentation.
	netip.MustParsePrefix("2002::/16"),         // RFC 3056, 6to4.
	netip.MustParsePrefix("2620:4f:8000::/48"), // RFC 7534, direct delegation AS112 service.
	netip.MustParsePrefix("3fff::/20"),         // RFC 9637, documentation.
	netip.MustParsePrefix("5f00::/16"),         // RFC 9602, segment routing SIDs.
	netip.MustParsePrefix("fc00::/7"),          // RFC 4193, unique local.
	netip.MustParsePrefix("fe80::/10"),         // RFC 4291, link local.
	netip.MustParsePrefix("fec0::/10"),         // RFC 3879, deprecated site local.
	netip.MustParsePrefix("ff00::/8"),          // RFC 4291, multicast.
}

var guardedHTTPClients sync.Map

// credentialOfferTxCodeAlphabetSize is the number of characters a numeric tx_code is drawn from.
var credentialOfferTxCodeAlphabetSize = big.NewInt(int64(len(credentialOfferTxCodeAlphabet)))

var xfccKeys = []string{"by", "hash", "cert", "chain", "subject", "uri", "dns", "issuer"}

var alwaysAllowedParameters = []string{
	consts.FormParameterGrantType,
	consts.FormParameterResponseType,
	consts.FormParameterScope,
	consts.FormParameterClientID,
}

var authorizeRedirectRequestParameters = []string{
	consts.FormParameterClientID,
	consts.FormParameterRedirectURI,
	consts.FormParameterResponseType,
	consts.FormParameterResponseMode,
	consts.FormParameterState,
	consts.FormParameterRequest,
	consts.FormParameterRequestURI,
}

var singleValuedRequestParameters = append(append([]string{}, authorizeRedirectRequestParameters...),
	consts.FormParameterScope,
	consts.FormParameterNonce,
	consts.FormParameterCodeChallenge,
	consts.FormParameterCodeChallengeMethod,
	consts.FormParameterClaims,
	consts.FormParameterAuthorizationDetails,
	consts.FormParameterRegistration,
	consts.FormParameterPrompt,
	consts.FormParameterMaximumAge,
	consts.FormParameterDisplay,
	consts.FormParameterUILocales,
	consts.FormParameterAuthenticationContextClassReferenceValues,
	consts.FormParameterIDTokenHint,
	consts.FormParameterDPoPJKT,
	consts.FormParameterGrantType,
	consts.FormParameterAuthorizationCode,
	consts.FormParameterCodeVerifier,
	consts.FormParameterRefreshToken,
	consts.FormParameterUsername,
	consts.FormParameterPassword,
	consts.FormParameterAssertion,
	consts.FormParameterClientSecret,
	consts.FormParameterClientAssertion,
	consts.FormParameterClientAssertionType,
	consts.FormParameterDeviceCode,
	consts.FormParameterUserCode,
	consts.FormParameterSubjectToken,
	consts.FormParameterSubjectTokenType,
	consts.FormParameterActorToken,
	consts.FormParameterActorTokenType,
	consts.FormParameterRequestedTokenType,
	consts.FormParameterRequestContext,
	consts.FormParameterRequestDetails,
	consts.FormParameterToken,
	consts.FormParameterTokenTypeHint,
	consts.FormParameterAccessToken,
	consts.FormParameterAuthReqID,
	consts.FormParameterLoginHint,
	consts.FormParameterLoginHintToken,
	consts.FormParameterBindingMessage,
	consts.FormParameterRequestedExpiry,
	consts.FormParameterClientNotificationToken,
	consts.FormParameterLogoutHint,
	consts.FormParameterPostLogoutRedirectURI,
	consts.FormParameterGrantManagementAction,
	consts.FormParameterGrantID,
	consts.FormParameterIssuerState,
	consts.FormParameterPreAuthorizedCode,
	consts.FormParameterTxCode,
)

var revocationResponseErrors = map[string]*RFC6749Error{
	errInvalidRequestName:         ErrInvalidRequest,
	errInvalidGrantName:           ErrInvalidGrant,
	errUnauthorizedClientName:     ErrUnauthorizedClient,
	errUnsupportedGrantTypeName:   ErrUnsupportedGrantType,
	errInvalidScopeName:           ErrInvalidScope,
	errUnsupportedTokenTypeName:   ErrUnsupportedTokenType,
	errTemporarilyUnavailableName: ErrTemporarilyUnavailable,
	errTooManyRequestsName:        ErrTooManyRequests,
}

// clientAttestationResponseErrors are the client authentication errors of Attestation-Based Client Authentication
// draft 12 Section 7.4 answered as they are at every endpoint which authenticates clients.
var clientAttestationResponseErrors = map[string]*RFC6749Error{
	errUseAttestationChallengeName: ErrUseAttestationChallenge,
	errUseFreshAttestationName:     ErrUseFreshAttestation,
}

// DefaultCheckSessionIFrameTemplate is the HTML template of the OpenID Connect Session Management 1.0 OP iframe
// served at the check_session_iframe URL. Its 'session_state' calculation is the one of NewSessionState.
//
// For each message of the form Client ID + " " + Session State it posts back 'error' when the message is malformed,
// the origin of the message is not an origin of the client, or the OP User Agent state cannot be read, 'changed' when
// the 'session_state' value does not match, and 'unchanged' when it does. A user agent which blocks third-party cookies
// cannot read the state, so the iframe posts 'error', which a Relying Party must not react to with a re-authentication.
//
// See: https://openid.net/specs/openid-connect-session-1_0.html#OPiframe
// See: https://openid.net/specs/openid-connect-session-1_0.html#ThirdPartyContent
var DefaultCheckSessionIFrameTemplate = template.Must(template.New("check_session_iframe").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Check Session</title></head>
<body>
<script{{ with .ScriptNonce }} nonce="{{ . }}"{{ end }}>
(function () {
	"use strict";

	var cookieName = {{ .UserAgentStateCookieName }};
	var originValidationURL = {{ .OriginValidationURL }};
	var origins = new Map();

	function readUserAgentState() {
		var cookies = document.cookie ? document.cookie.split("; ") : [];

		for (var i = 0; i < cookies.length; i++) {
			var j = cookies[i].indexOf("=");

			if (j > 0 && cookies[i].slice(0, j) === cookieName) {
				return cookies[i].slice(j + 1);
			}
		}

		return null;
	}

	function hasStorageAccess() {
		if (typeof document.hasStorageAccess !== "function") {
			return Promise.resolve(true);
		}

		return document.hasStorageAccess().catch(function () { return false; });
	}

	function isClientOrigin(clientID, origin) {
		if (!originValidationURL) {
			return Promise.resolve(false);
		}

		var key = clientID + " " + origin;

		if (!origins.has(key)) {
			var url = new URL(originValidationURL, window.location.href);

			url.searchParams.set("client_id", clientID);
			url.searchParams.set("origin", origin);

			origins.set(key, fetch(url.toString(), { credentials: "omit", cache: "no-store" }).then(function (response) {
				if (!response.ok && (response.status < 400 || response.status >= 500 || response.status === 408 || response.status === 429)) {
					origins.delete(key);
				}

				return response.ok;
			}, function () {
				origins.delete(key);

				return false;
			}));
		}

		return origins.get(key);
	}

	function sha256Hex(value) {
		return crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)).then(function (digest) {
			return Array.from(new Uint8Array(digest), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
		});
	}

	window.addEventListener("message", function (event) {
		var source = event.source, origin = event.origin, data = event.data;

		if (!source || typeof origin !== "string" || origin === "null") {
			return;
		}

		function reply(status) {
			source.postMessage(status, origin);
		}

		var i = typeof data === "string" ? data.lastIndexOf(" ") : -1;

		if (i <= 0) {
			reply("error");

			return;
		}

		var clientID = data.slice(0, i), sessionState = data.slice(i + 1), j = sessionState.lastIndexOf(".");

		if (j <= 0 || j === sessionState.length - 1) {
			reply("error");

			return;
		}

		var salt = sessionState.slice(j + 1);

		isClientOrigin(clientID, origin).then(function (allowed) {
			if (!allowed) {
				reply("error");

				return;
			}

			return hasStorageAccess().then(function (granted) {
				var state = granted ? readUserAgentState() : null;

				if (state === null) {
					reply("error");

					return;
				}

				return sha256Hex(clientID + " " + origin + " " + state + " " + salt).then(function (hash) {
					reply(hash + "." + salt === sessionState ? "unchanged" : "changed");
				});
			});
		}).catch(function () {
			reply("error");
		});
	});
})();
</script>
</body>
</html>
`))

var (
	// RegexSpecificationVSCHAR matches a non-empty string of VSCHAR, the ASCII characters %x20-7E, being the visible
	// characters and the space.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationVSCHAR = regexp.MustCompile(`^[\x20-\x7E]+$`)

	// RegexSpecificationNQCHAR matches a non-empty string of NQCHAR, the ASCII characters %x21 / %x23-5B / %x5D-7E,
	// being the visible characters other than the quotation mark and the backslash.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationNQCHAR = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

	// RegexSpecificationNQSCHAR matches a non-empty string of NQSCHAR, the ASCII characters %x20-21 / %x23-5B /
	// %x5D-7E, being the NQCHAR characters and the space.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	RegexSpecificationNQSCHAR = regexp.MustCompile(`^[\x20\x21\x23-\x5B\x5D-\x7E]+$`)
)
