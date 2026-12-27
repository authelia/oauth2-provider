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
	"regexp"
	"slices"
	"sync"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	// HMACAlgorithmHS256 is HMAC using SHA-256.
	HMACAlgorithmHS256 = consts.JSONWebTokenAlgHMACSHA256

	// HMACAlgorithmHS384 is HMAC using SHA-384.
	HMACAlgorithmHS384 = consts.JSONWebTokenAlgHMACSHA384

	// HMACAlgorithmHS512 is HMAC using SHA-512.
	HMACAlgorithmHS512 = consts.JSONWebTokenAlgHMACSHA512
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
// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this much of the response of a client is read.
const backChannelLogoutResponseBodyLimit = 1 << 16

// ASVS v5.0.0-2.2.1: input must be held to its logical limits, being 1024 characters for this token.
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
// ASVS v5.0.0-11.4.2: secrets must be stored with a computationally intensive hash, and 12 is over the approved minimum
// bcrypt cost of 10.
const DefaultBCryptWorkFactor = 12

// ClientIDMetadataDocumentSupportedMetadataName is the authorization server metadata name an authorization server
// which resolves Client ID Metadata Documents publishes with the value true.
//
// Deprecated: use the DraftClientIDMetadataDocumentMetadata.ClientIDMetadataDocumentSupported field.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-8
const ClientIDMetadataDocumentSupportedMetadataName = consts.DiscoveryClientIDMetadataDocumentSupported

const (
	defaultPARPrefix = consts.PrefixRequestURI
	// ASVS v5.0.0-2.3.2: business limits must be implemented, so a pushed request is only usable for a short time.
	defaultPARContextLifetime = 5 * time.Minute
	// ASVS v5.0.0-10.5.5: a logout token should expire within about 2 minutes.
	defaultBackChannelLogoutLifespan = 2 * time.Minute
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this many logout tokens are delivered at once.
	defaultBackChannelLogoutConcurrency = 10
	// ASVS v5.0.0-9.2.1: a proof may only be accepted within its validity time span, give or take this difference
	// between clocks.
	defaultDPoPClockSkew = 10 * time.Second
	// ASVS v5.0.0-9.2.1: a proof may only be accepted within its validity time span, which is this long.
	defaultDPoPProofLifespan = 10 * time.Second
	// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, give or take this difference
	// between clocks.
	defaultJWTClockSkew = 10 * time.Second
	// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, so the tolerance can not be
	// configured higher than this.
	maxJWTClockSkew = 60 * time.Second
	// ASVS v5.0.0-9.2.1: the validity time span of a token must be verified, and this is the longest one accepted.
	defaultRequestObjectMaximumLifetime = 60 * time.Minute
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a request has at most this many authorization details.
	defaultAuthorizationDetailsMaxObjects = 32
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so 'act' claims nest at most this deep.
	defaultRFC8693MaxActorChainDepth = 8
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the 'claims' parameter is at most this long.
	defaultClaimsParameterMaxLength = 8192
	// ASVS v5.0.0-6.5.5: an out-of-band request may last at most 10 minutes.
	defaultCIBAAuthRequestLifespan    = 5 * time.Minute
	defaultCIBARequestedExpiryMinimum = 30 * time.Second
	// DEFAULT MISS ASVS v5.0.0-6.5.5: an out-of-band request may last at most 10 minutes, and this lets a client ask
	// for 30.
	defaultCIBARequestedExpiryMaximum = 30 * time.Minute
	// ASVS v5.0.0-2.4.1: excessive calls must be limited, so a client polls at most this often.
	defaultCIBAPollingInterval = 5 * time.Second
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a poll is held for at most this long.
	maxCIBALongPollingTimeout = 30 * time.Second
	// DEFAULT MISS ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, and this accepts an
	// 'id_token_hint' for a day after it expired.
	defaultCIBAIDTokenHintMaximumAge = 24 * time.Hour
	// ASVS v5.0.0-2.2.1: input must be held to its logical limits, being a message a user can compare on two devices.
	defaultCIBAMaximumBindingMessageLen = 64
)

// The default maximum lengths in bytes of the requests, each for the largest parameters the operation has a use for.
const (
	// A front-channel request, which browsers, proxies and servers commonly limit to 8 KiB in a URL. A larger one is pushed.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultAuthorizeRequestMaxLength = 10 << 10

	// Carries a Request Object, authorization details and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultPushedAuthorizeRequestMaxLength = 64 << 10

	// The largest which can be pushed, and the same when it is fetched.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultRequestObjectMaxLength = 64 << 10

	// Carries authorization details and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultDeviceAuthorizeRequestMaxLength = 32 << 10

	// Carries a user code and the fields of the form of the application.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultDeviceUserAuthorizeRequestMaxLength = 8 << 10

	// Carries a signed request, a hint and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultBackChannelAuthenticationRequestMaxLength = 64 << 10

	// Carries up to two tokens to exchange, or an assertion, and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultAccessRequestMaxLength = 64 << 10

	// Carries one token and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultRevocationRequestMaxLength = 32 << 10

	// Carries one token and a client assertion.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultIntrospectionRequestMaxLength = 32 << 10

	// Carries one access token.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultUserinfoRequestMaxLength = 16 << 10

	// Carries one access token, as a UserInfo request does.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultAccessTokenFromRequestMaxLength = 16 << 10

	// Carries an ID Token hint, a redirect URI and a state.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer one is refused.
	defaultRPInitiatedLogoutRequestMaxLength = 16 << 10
)

// queryCharacters are the characters other than letters and digits which a query can have without percent-encoding.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-3.4
// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, which this is for the characters of a query.
const queryCharacters = "-._~!$&'()*+,;=:@/?"

// queryFormCharacters are the characters other than letters and digits which a query in the
// 'application/x-www-form-urlencoded' format can have without percent-encoding: the ones of the format itself, and the
// ones which the common encoders of it do not encode.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-B
// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, which this is for a query in the form encoding.
const queryFormCharacters = "&=+-._~*"

const (
	// ASVS v5.0.0-9.2.1: a proof may only be accepted within its validity time span, which is this long.
	defaultClientAttestationPoPMaxAge = 5 * time.Minute
	// ASVS v5.0.0-6.7.2: a challenge nonce must be unique and is only valid for a short time.
	defaultClientAttestationChallengeLifespan = 5 * time.Minute

	// clientAttestationHeaderMaxLength limits each attestation header value; neither draft sets a limit.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a longer header is refused.
	clientAttestationHeaderMaxLength = 16384

	clientAttestationChallengeKeyInfo    = "authelia.com/provider/oauth2 client attestation challenge"
	clientAttestationChallengeVersion    = byte(1)
	clientAttestationChallengeTimeLength = 8
	clientAttestationChallengeLength     = 1 + clientAttestationChallengeTimeLength + 32
	clientAttestationChallengeKeyLength  = 32
	// ASVS v5.0.0-11.2.3: cryptography needs at least 128 bits of security, so a key is derived from no fewer than 32
	// bytes.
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
	errTokenExpiredName                = "invalid_token" // RFC 6750 Section 3.1.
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
	hintQueryFormEncoding                           = "The request query is not encoded in the 'application/x-www-form-urlencoded' format."
	hintQueryEncoding                               = "The request query has a character which must be percent-encoded."
	hintRequestObjectTooLong                        = "%s request object must not be longer than %d bytes."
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
	// FAPI1AdvancedMaximumRequestObjectLifetime is the longest a request object may be valid for, from its 'nbf' claim to
	// its 'exp' claim, and the furthest in the past its 'nbf' claim may be, under FAPI 1.0 Advanced.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	// ASVS v5.0.0-9.2.1: the validity time span of a token must be verified, and this is the longest one the profile
	// permits.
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
	// ASVS v5.0.0-10.4.3: an authorization code may last at most 1 minute for Level 3.
	FAPI2SecurityProfileMaximumAuthorizeCodeLifespan = time.Minute

	// FAPI2SecurityProfileMaximumPushedAuthorizeContextLifespan is the longest pushed authorization request lifetime
	// below the 600 second 'expires_in' the FAPI 2.0 Security Profile requires it to be less than.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
	// ASVS v5.0.0-2.3.2: business limits must be implemented, so a pushed request is only usable for less than 10
	// minutes.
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
	// ASVS v5.0.0-9.2.1: a token may only be accepted within its validity time span, give or take at most this
	// difference between clocks.
	FAPI2SecurityProfileMaximumClockSkew = time.Minute
)

const fapi2SecurityProfileContextKey = ContextKey("fapi2SecurityProfile")

// MinParameterEntropy is the default minimum length of the state and nonce parameters.
// DEFAULT MISS ASVS v5.0.0-11.5.1: non-guessable values need 128 bits of entropy, which 8 characters of the 'state' or
// 'nonce' of a client can not have.
const MinParameterEntropy = 8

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
	// ASVS v5.0.0-15.4.3: code must not retry endlessly for a contended resource, so an update is tried at most this
	// often.
	grantUpdateAttempts = 16
	grantUpdateMaxDelay = 50 * time.Millisecond
)

// MaxFetchedBodyBytes bounds the number of bytes read from a response to a fetch of a client-supplied URI such as a
// 'jwks_uri'. RFC 9101 Section 10.4.1 names a "request_uri" returning "extremely large content" as a denial of service
// against the authorization server; the same reasoning covers a 'jwks_uri'. A 'request_uri' is bounded by
// RequestObjectMaxLengthProvider instead.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this much of a fetched document is read.
const MaxFetchedBodyBytes = 1 << 20

// FetchTimeout limits an outbound request for a location supplied by a client, including its retries and reading the
// response body. RFC 9101 Section 10.4.1 calls for a timeout on a 'request_uri', and the same reasoning covers a
// 'jwks_uri', a 'sector_identifier_uri' and a 'backchannel_logout_uri'.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
// ASVS v5.0.0-13.2.6, v5.0.0-15.2.2: connections must have timeouts, so an outbound request takes at most this long
// with its retries.
const FetchTimeout = 30 * time.Second

// DefaultFetchAttemptTimeout is the time each attempt of a request of a default HTTP client of this library has for the
// header of its response, which is less than FetchTimeout so that a server which does not answer leaves time for
// another attempt. It is not applied to an HTTP client which the application supplies.
// ASVS v5.0.0-13.2.6, v5.0.0-15.2.2: connections must have timeouts, so an attempt waits at most this long for a
// response.
const DefaultFetchAttemptTimeout = 10 * time.Second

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
	// DebugRFC7591ConfigMissing is the debug message returned when no RFC 7591 client registration endpoint auth
	// strategy is configured.
	DebugRFC7591ConfigMissing = "'RFC7591ClientRegistrationConfigProvider' not implemented"
)

// maxClientRegistrationRequestBodyBytes bounds the size of the JSON request body read at the client registration
// (RFC 7591) and client configuration (RFC 7592) endpoints, both of which read it before the caller is authenticated.
// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this much of a registration request is read.
const maxClientRegistrationRequestBodyBytes = 1 << 20

// ASVS v5.0.0-4.1.4: only the methods an endpoint supports may be used, and these are the ones it does.
const clientConfigurationAllowedMethods = http.MethodGet + ", " + http.MethodPut + ", " + http.MethodDelete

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
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this much of a Credential Request is read.
	credentialRequestMaxBodySize = 1 << 20

	// credentialBearerAccessTokenMaxLifespan is the longest lifetime of an access token which is not
	// sender-constrained accepted at the Credential Endpoint. OpenID4VCI 1.0 Section 13.10.
	// ASVS v5.0.0-10.3.5: the use of stolen access tokens must be prevented, so one which is not sender-constrained is
	// only accepted when it is short-lived.
	credentialBearerAccessTokenMaxLifespan = 5 * time.Minute
)

const (
	// CredentialIssuerMetadataJWTType is the 'typ' header of signed Credential Issuer metadata.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
	CredentialIssuerMetadataJWTType = "openidvci-issuer-metadata+jwt" //nolint:gosec // G101: a media type, not a credential.

	vciHeaderX5C            = "x5c"
	vciHeaderTrustChain     = "trust_chain"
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
	// ASVS v5.0.0-1.3.12: regular expressions must be free of exponential backtracking, which the linear time engine of
	// Go does not have.
	regexMediaRangeWeight = regexp.MustCompile(`^(0(\.[0-9]{0,3})?|1(\.0{0,3})?)$`)
)

const (
	vciParameterJWK = "jwk"
	vciParameterEnc = "enc"
	vciParameterZip = "zip"

	// credentialEncryptionRSAMinimumBits is the smallest RSA modulus accepted for 'RSA-OAEP-256', 'RSA-OAEP-384' and
	// 'RSA-OAEP-512'.
	// MISS ASVS v5.0.0-11.2.3: cryptography needs at least 128 bits of security, which takes a 3072-bit RSA key, and
	// this minimum of 2048 bits has 112.
	credentialEncryptionRSAMinimumBits = 2048
)

var (
	// credentialEncryptionKeyAlgorithms is the allowlist of JWE 'alg' values of the Credential Issuer, beside those of
	// jwt.IsHPKEKeyEncryptionAlg. 'RSA1_5' is never permitted, nor is an integrated encryption algorithm as the 'enc'
	// value is required.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
	// ASVS v5.0.0-11.3.1, v5.0.0-11.6.2: key exchange must use approved algorithms, so this allowlist has ECDH and
	// RSA-OAEP and never 'RSA1_5'.
	credentialEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A256KW, jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512}

	// credentialEncryptionContentEncryptions is the allowlist of JWE 'enc' values of the Credential Issuer.
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved authenticated encryption may be used, so this allowlist has only
	// AES-GCM.
	credentialEncryptionContentEncryptions = []jose.ContentEncryption{jose.A128GCM, jose.A256GCM}

	// defaultCredentialEncryptionKeyAlgorithms is the default JWE 'alg' values, after HAIP Section 5.1.
	// ASVS v5.0.0-11.6.2: key exchange must use approved algorithms, and the default is ECDH.
	defaultCredentialEncryptionKeyAlgorithms = []jose.KeyAlgorithm{jose.ECDH_ES}

	// defaultCredentialEncryptionContentEncryptions is the default JWE 'enc' values, after HAIP Section 5.1.
	// ASVS v5.0.0-11.3.2, v5.0.0-11.3.3: only approved authenticated encryption may be used, and the default is
	// AES-GCM.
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
	// ASVS v5.0.0-11.5.1: non-guessable values need at least 128 bits of entropy, and this is 256.
	credentialOfferIDLength = 32

	// credentialOfferTxCodeDescriptionMaxLength is the most characters of a tx_code description.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	// ASVS v5.0.0-2.2.1: input must be held to its logical limits, being 300 characters for this text.
	credentialOfferTxCodeDescriptionMaxLength = 300

	// ASVS v5.0.0-6.5.5: an out-of-band code may last at most 10 minutes.
	defaultCredentialOfferLifespan = 5 * time.Minute

	// credentialOfferTxCodeInputModeNumeric is the input mode of the tx_code the library generates.
	//
	// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
	credentialOfferTxCodeInputModeNumeric = "numeric"

	// credentialOfferTxCodeAlphabet is the characters a numeric tx_code is drawn from.
	credentialOfferTxCodeAlphabet = "0123456789"

	// credentialOfferTxCodeMinLength is the fewest digits of a tx_code.
	credentialOfferTxCodeMinLength = 4

	// ASVS v5.0.0-6.5.4: an out-of-band code needs about 20 bits of entropy, which ASVS deems 6 random digits to have;
	// the application can configure as few as 4, which do not.
	defaultCredentialOfferTxCodeLength = 6
	// ASVS v5.0.0-6.6.3: an out-of-band code must be protected against brute force, so it has this many attempts.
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
	// ASVS v5.0.0-11.5.1: non-guessable values need at least 128 bits of entropy, which this is.
	credentialStatusListIDBytes = 16

	// credentialStatusMaxDraws is the most index draws on one list before a server error.
	// ASVS v5.0.0-15.4.3: code must not retry endlessly for a contended resource, so an index is drawn at most this
	// often.
	credentialStatusMaxDraws = 32

	// credentialStatusMaxListAttempts is the most lists tried for one entry before a server error.
	// ASVS v5.0.0-15.4.3: code must not retry endlessly for a contended resource, so at most this many lists are tried.
	credentialStatusMaxListAttempts = 8

	// statusListFetchTimeout is the timeout of a Status List Token request of NewStatusListHTTPFetcher.
	// ASVS v5.0.0-13.2.6, v5.0.0-15.2.2: connections must have timeouts, so fetching a Status List Token takes at most
	// this long.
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

// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most this much of a request is read.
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

// ASVS v5.0.0-4.1.4: only the methods an endpoint supports may be used, and these are the ones it does.
const ssfStreamAllowedMethods = http.MethodGet + ", " + http.MethodPost + ", " + http.MethodPut + ", " + http.MethodPatch + ", " + http.MethodDelete

const ssfStreamQueryStreamID = "stream_id"

// ASVS v5.0.0-4.1.4: only the methods an endpoint supports may be used, and these are the ones it does.
const ssfStatusAllowedMethods = http.MethodGet + ", " + http.MethodPost

// ASVS v5.0.0-4.1.4: only the methods an endpoint supports may be used, and these are the ones it does.
const ssfVerificationAllowedMethods = http.MethodPost

const ssfInteroperabilityProfileSignatureBytes = 2048 / 8

const (
	pathSegmentCurrent = "."
	pathSegmentParent  = ".."
)

const hostLocalhost = "localhost"

// DefaultFormPostTemplate is the HTML template used for the form_post response mode.
// ASVS v5.0.0-1.2.1, v5.0.0-1.2.2, v5.0.0-1.3.7: output must be encoded for its context, which html/template does for
// each value and URL, and the template itself is not built from input.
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

var (
	// regexCIBAClientNotificationToken matches the RFC 6750 Section 2.1 b64token syntax.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	// ASVS v5.0.0-1.3.12, v5.0.0-2.2.1: input must match its expected structure, without exponential backtracking,
	// which the linear time engine of Go does not have.
	regexCIBAClientNotificationToken = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

	// cibaRecognizedParameters are the parameters of a CIBA authentication request this endpoint recognizes.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	// ASVS v5.0.0-15.3.7: parameter pollution must be prevented, so a request which repeats one of these is refused.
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
	// ASVS v5.0.0-15.3.3: only the fields meant for an action may be set, so these are removed from a CIBA request.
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
	// ASVS v5.0.0-15.3.3, v5.0.0-15.3.7: the source of a parameter must be unambiguous, so only these may be outside of
	// a signed request.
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

var (
	clientRegistrationMetadataNames     []string
	clientRegistrationMetadataNamesOnce sync.Once
)

var (
	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, and these exclude 'none' and are asymmetric
	// only.
	// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved signatures may be used, and these include RSA PKCS#1 v1.5, which
	// ASVS disallows.
	defaultDPoPAllowedJWSAlgorithms = []string{"ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512", "EdDSA", "Ed25519"}

	// DEFAULT MISS ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: an allowlist should be either symmetric or asymmetric and only
	// have approved signatures, and this has HMAC with public key algorithms and RSA PKCS#1 v1.5; 'none' is excluded.
	defaultRFC7523AssertionSigningAlgValues = []string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}

	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, and these exclude 'none' and are asymmetric
	// only.
	// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved signatures may be used, and these include RSA PKCS#1 v1.5, which
	// ASVS disallows.
	defaultIDJAGRedeemSigningAlgValues = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}

	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may verify a token, and these exclude 'none' and are asymmetric
	// only.
	// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved signatures may be used, and these include RSA PKCS#1 v1.5, which
	// ASVS disallows.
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

var (
	// FAPI1AdvancedSigningAlgValues are the JWS algorithms FAPI 1.0 Advanced permits: PS256 and ES256.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, and these are all asymmetric
	// without RSA PKCS#1 v1.5.
	FAPI1AdvancedSigningAlgValues = []string{string(jose.PS256), string(jose.ES256)}

	// FAPI1BaselineClientAuthMethods are the methods FAPI 1.0 Baseline permits a confidential client to authenticate
	// with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	// ASVS v5.0.0-10.4.10: a confidential client must be authenticated; this includes 'client_secret_jwt', which does
	// not meet the public key cryptography Level 3 requires.
	FAPI1BaselineClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT}

	// FAPI1AdvancedClientAuthMethods are the methods FAPI 1.0 Advanced permits a client to authenticate with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	// ASVS v5.0.0-10.4.16: Level 3 requires client authentication with public key cryptography which resists replay,
	// and these all are.
	FAPI1AdvancedClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodPrivateKeyJWT}
)

var (
	// FAPI2SecurityProfileSigningAlgValues are the JWS algorithms the FAPI 2.0 Security Profile permits: PS256, ES256,
	// and EdDSA using the Ed25519 variant, also identified by the fully-specified Ed25519 of RFC 9864.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
	// ASVS v5.0.0-9.1.2, v5.0.0-11.6.1: only allowlisted, approved algorithms may be used, and these are all asymmetric
	// without RSA PKCS#1 v1.5.
	FAPI2SecurityProfileSigningAlgValues = []string{string(jose.PS256), string(jose.ES256), string(jose.EdDSA), string(jose.Ed25519)}

	// FAPI2SecurityProfileClientAuthMethods are the client authentication methods the FAPI 2.0 Security Profile
	// permits.
	//
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	// ASVS v5.0.0-10.4.16: Level 3 requires client authentication with public key cryptography which resists replay,
	// and these all are.
	FAPI2SecurityProfileClientAuthMethods = []string{consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth}

	// HAIPProfileClientAuthMethods are the client authentication methods permitted to a HAIPProfileClient: those of the
	// FAPI 2.0 Security Profile and Wallet Attestation.
	//
	// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-4
	// ASVS v5.0.0-10.4.16: Level 3 requires client authentication with public key cryptography which resists replay,
	// and these all are.
	HAIPProfileClientAuthMethods = []string{consts.ClientAuthMethodAttestJWTClientAuth, consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth}
)

var scopesWithoutTarget = Arguments{consts.ScopeOpenID, consts.ScopeBoundKey, consts.ScopeOfflineAccess, consts.ScopeOffline}

// ASVS v5.0.0-15.4.1: shared objects must be accessed safely, so this cache is a concurrent map.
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

// ASVS v5.0.0-15.3.7: parameter pollution must be prevented, so a request which repeats one of these is refused.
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
// ASVS v5.0.0-1.2.1, v5.0.0-1.2.3, v5.0.0-1.3.7: output must be encoded for its context, which html/template does for
// each value within the script, and the template itself is not built from input.
// ASVS v5.0.0-3.4.3: scripts should be limited by a Content-Security-Policy, so the inline script has a nonce when one
// is given.
// ASVS v5.0.0-3.5.5: messages from an origin which is not trusted must not be acted on, so each origin is checked to be
// one of the client before the state is compared.
// ASVS v5.0.0-15.3.6: prototype pollution must be prevented, so origins are kept in a Map rather than an object.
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
	// ASVS v5.0.0-1.3.12, v5.0.0-2.2.1: input must match an allowlist of characters, without exponential backtracking,
	// which the linear time engine of Go does not have.
	RegexSpecificationVSCHAR = regexp.MustCompile(`^[\x20-\x7E]+$`)

	// RegexSpecificationNQCHAR matches a non-empty string of NQCHAR, the ASCII characters %x21 / %x23-5B / %x5D-7E,
	// being the visible characters other than the quotation mark and the backslash.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	// ASVS v5.0.0-1.3.12, v5.0.0-2.2.1: input must match an allowlist of characters, without exponential backtracking,
	// which the linear time engine of Go does not have.
	RegexSpecificationNQCHAR = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

	// RegexSpecificationNQSCHAR matches a non-empty string of NQSCHAR, the ASCII characters %x20-21 / %x23-5B /
	// %x5D-7E, being the NQCHAR characters and the space.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A
	// ASVS v5.0.0-1.3.12, v5.0.0-2.2.1: input must match an allowlist of characters, without exponential backtracking,
	// which the linear time engine of Go does not have.
	RegexSpecificationNQSCHAR = regexp.MustCompile(`^[\x20\x21\x23-\x5B\x5D-\x7E]+$`)
)

const (
	openIDFederationRequestObjectJTIPrefix = "federation-request:"

	// ASVS v5.0.0-9.2.1: the validity time span of a token must be verified, and a Request Object which is valid for
	// longer than this is refused.
	openIDFederationMaximumLifetime = 24 * time.Hour

	openIDFederationRequestObjectParameter = "openid_federation_request_object"
	openIDFederationRequestObjectProved    = "proved"
	openIDFederationRequestObjectPushed    = "pushed"

	// The largest Trust Chain package federation accepts: 10 Intermediate Entities, the Entity Configurations at both
	// ends, and the Subordinate Statement about the subject.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so nothing larger is decoded before it is verified.
	openIDFederationHintMaximumStatements = 13

	openIDFederationHintTrustChain     = "trust_chain"
	openIDFederationHintPeerTrustChain = "peer_trust_chain"

	// The largest statement package federation accepts by default.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so nothing larger is decoded before it is verified.
	openIDFederationHintMaximumStatementBytes = 64 << 10

	// Each of the two Trust Chains at its largest, and as much as one statement for every other member.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so nothing larger is decoded before it is verified.
	openIDFederationHintMaximumPartBytes = (2*openIDFederationHintMaximumStatements + 1) * openIDFederationHintMaximumStatementBytes

	// The header and the payload at their largest in base64url, and a signature.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so nothing larger is decoded before it is verified.
	openIDFederationHintMaximumObjectBytes = 2*((openIDFederationHintMaximumPartBytes+2)/3*4) + openIDFederationHintMaximumStatementBytes

	hintOpenIDFederationClientAuthMethod = "A client of OpenID Federation automatic registration must authenticate with one of its keys."

	hintOpenIDFederationRequestObject = "The request object does not meet the requirements of OpenID Federation automatic registration."
)

const (
	// OpenIDFederationRegistrationTypeAutomatic is the 'automatic' client registration type.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	OpenIDFederationRegistrationTypeAutomatic = "automatic"

	// OpenIDFederationRegistrationTypeExplicit is the 'explicit' client registration type.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2
	OpenIDFederationRegistrationTypeExplicit = "explicit"
)

const (
	// BearerAccessToken is the standard OAuth 2.0 Token type.
	BearerAccessToken string = "bearer"

	// DPoPAccessToken is the RFC 9449 token_type value for access tokens bound to a DPoP proof-of-possession key.
	DPoPAccessToken string = "DPoP"

	// RFC8693NAToken is the N/A token.
	RFC8693NAToken string = "N_A"

	// AuthorizationServerMetadataIdentityChainingRequestedTokenTypesSupported is the authorization server metadata
	// parameter listing the token types a client can request when performing identity and authorization chaining.
	//
	// Deprecated: use the DraftIdentityChainingMetadata.IdentityChainingRequestedTokenTypesSupported field.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17#section-3
	AuthorizationServerMetadataIdentityChainingRequestedTokenTypesSupported string = consts.DiscoveryIdentityChainingRequestedTokenTypesSupported
)
