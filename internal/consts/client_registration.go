// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package consts

// Client registration response parameters.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1
// See: https://datatracker.ietf.org/doc/html/rfc7592#section-3
const (
	ClientRegistrationResponseClientID                = "client_id"
	ClientRegistrationResponseClientSecret            = "client_secret"
	ClientRegistrationResponseClientIDIssuedAt        = "client_id_issued_at"
	ClientRegistrationResponseClientSecretExpiresAt   = "client_secret_expires_at"
	ClientRegistrationResponseRegistrationAccessToken = "registration_access_token"
	ClientRegistrationResponseRegistrationClientURI   = "registration_client_uri"
)

// Client metadata parameters validated by name.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
const (
	ClientMetadataRedirectURIs                 = "redirect_uris"
	ClientMetadataGrantTypes                   = "grant_types"
	ClientMetadataResponseTypes                = "response_types"
	ClientMetadataResponseModes                = "response_modes"
	ClientMetadataScope                        = valueScope
	ClientMetadataJSONWebKeys                  = "jwks"
	ClientMetadataJSONWebKeysURI               = "jwks_uri"
	ClientMetadataApplicationType              = "application_type"
	ClientMetadataSectorIdentifierURI          = "sector_identifier_uri"
	ClientMetadataRequestURIs                  = "request_uris"
	ClientMetadataBackChannelLogoutURI         = "backchannel_logout_uri"
	ClientMetadataFrontChannelLogoutURI        = "frontchannel_logout_uri"
	ClientMetadataPostLogoutRedirectURIs       = "post_logout_redirect_uris"
	ClientMetadataSubjectType                  = "subject_type"
	ClientMetadataInitiateLoginURI             = "initiate_login_uri"
	ClientMetadataSoftwareStatement            = "software_statement"
	ClientMetadataSoftwareID                   = "software_id"
	ClientMetadataClientName                   = "client_name"
	ClientMetadataClientURI                    = "client_uri"
	ClientMetadataLogoURI                      = "logo_uri"
	ClientMetadataPolicyURI                    = "policy_uri"
	ClientMetadataTOSURI                       = "tos_uri"
	ClientMetadataTokenEndpointAuthAlg         = "token_endpoint_auth_signing_alg"
	ClientMetadataIDTokenSignedResponseAlg     = "id_token_signed_response_alg"
	ClientMetadataIDTokenEncryptedResponseAlg  = "id_token_encrypted_response_alg"
	ClientMetadataIDTokenEncryptedResponseEnc  = "id_token_encrypted_response_enc"
	ClientMetadataUserinfoSignedResponseAlg    = "userinfo_signed_response_alg"
	ClientMetadataUserinfoEncryptedResponseAlg = "userinfo_encrypted_response_alg"
	ClientMetadataUserinfoEncryptedResponseEnc = "userinfo_encrypted_response_enc"
	ClientMetadataRequestObjectSigningAlg      = "request_object_signing_alg"
	ClientMetadataRequestObjectEncryptionAlg   = "request_object_encryption_alg"
	ClientMetadataRequestObjectEncryptionEnc   = "request_object_encryption_enc"
	ClientMetadataIntrospectionEndpointAuthAlg = "introspection_endpoint_auth_signing_alg"
	ClientMetadataRevocationEndpointAuthAlg    = "revocation_endpoint_auth_signing_alg"
)

// Client metadata parameters naming a response signing or encryption algorithm, validated by name.
const (
	ClientMetadataAuthorizationSignedResponseAlg    = "authorization_signed_response_alg"
	ClientMetadataAuthorizationEncryptedResponseAlg = "authorization_encrypted_response_alg"
	ClientMetadataAuthorizationEncryptedResponseEnc = "authorization_encrypted_response_enc"
	ClientMetadataIntrospectionSignedResponseAlg    = "introspection_signed_response_alg"
	ClientMetadataIntrospectionEncryptedResponseAlg = "introspection_encrypted_response_alg"
	ClientMetadataIntrospectionEncryptedResponseEnc = "introspection_encrypted_response_enc"
	ClientMetadataAccessTokenSignedResponseAlg      = "access_token_signed_response_alg"
	ClientMetadataAccessTokenEncryptedResponseAlg   = "access_token_encrypted_response_alg"
	ClientMetadataAccessTokenEncryptedResponseEnc   = "access_token_encrypted_response_enc"
)

// Client metadata parameters naming the key of the authorization server which signs a response.
const (
	ClientMetadataIDTokenSignedResponseKeyID       = "id_token_signed_response_kid"
	ClientMetadataUserinfoSignedResponseKeyID      = "userinfo_signed_response_kid"
	ClientMetadataAuthorizationSignedResponseKeyID = "authorization_signed_response_kid"
	ClientMetadataIntrospectionSignedResponseKeyID = "introspection_signed_response_kid"
	ClientMetadataAccessTokenSignedResponseKeyID   = "access_token_signed_response_kid"
)

// Client metadata parameters naming a client authentication method, validated by name.
const (
	ClientMetadataTokenEndpointAuthMethod         = "token_endpoint_auth_method"
	ClientMetadataIntrospectionEndpointAuthMethod = "introspection_endpoint_auth_method"
	ClientMetadataRevocationEndpointAuthMethod    = "revocation_endpoint_auth_method"
)

// RFC 8705 client metadata parameters validated by name.
//
// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.1.2
const (
	ClientMetadataTLSClientAuthSubjectDN = "tls_client_auth_subject_dn"
	ClientMetadataTLSClientAuthSANDNS    = "tls_client_auth_san_dns"
	ClientMetadataTLSClientAuthSANURI    = "tls_client_auth_san_uri"
	ClientMetadataTLSClientAuthSANIP     = "tls_client_auth_san_ip"
	ClientMetadataTLSClientAuthSANEmail  = "tls_client_auth_san_email"
)

// Client metadata 'application_type' values.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
const (
	ApplicationTypeWeb    = "web"
	ApplicationTypeNative = "native"
)

// Client metadata 'subject_type' values.
const (
	SubjectTypePublic   = "public"
	SubjectTypePairwise = "pairwise"
)

// Identity Assertion JWT Authorization Grant client metadata parameters.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-8
const (
	ClientMetadataAuthorizationGrantProfilesSupported = "authorization_grant_profiles_supported"
)

// OpenID Connect CIBA Core 1.0 client metadata parameters.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
const (
	ClientMetadataBackChannelTokenDeliveryMode               = "backchannel_token_delivery_mode"
	ClientMetadataBackChannelClientNotificationEndpoint      = "backchannel_client_notification_endpoint"
	ClientMetadataBackChannelAuthenticationRequestSigningAlg = "backchannel_authentication_request_signing_alg"
	ClientMetadataBackChannelUserCodeParameter               = "backchannel_user_code_parameter"
	ClientMetadataBackChannelEndpointLoginHintTokenTypes     = "backchannel_endpoint_login_hint_token_types"
)

// ClientRegistrationPolicyInternalKey is the fixed session extra claim key under which a client management token
// carries the registration policy it inherited, regardless of the configured claim name.
const (
	ClientRegistrationPolicyInternalKey = "authelia_registration_policy"
)
