// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
)

// DefaultRegisteredClient is a Client implementation capable of holding every client metadata value defined by
// OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591), OAuth 2.0 Dynamic Client Registration Management
// Protocol (RFC 7592), and OpenID Connect Dynamic Client Registration 1.0. It is the concrete client type produced
// by dynamic client registration; see ClientRegistrationMetadata for the wire format this type is populated from.
type DefaultRegisteredClient struct {
	*DefaultClient

	// ClientIDIssuedAt is the time at which the client identifier was issued. It is registration bookkeeping, not
	// client metadata.
	ClientIDIssuedAt time.Time

	// ClientSecretExpiresAt is the time at which the client secret will expire, or the zero value if it does not
	// expire. It is registration bookkeeping, not client metadata.
	ClientSecretExpiresAt time.Time

	// RFC 7591 Section 2 (OAuth 2.0 Dynamic Client Registration Protocol) client metadata not already covered by
	// DefaultClient.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7591#section-2

	TokenEndpointAuthMethod string              `json:"token_endpoint_auth_method"`
	ClientName              string              `json:"client_name"`
	ClientURI               string              `json:"client_uri"`
	LogoURI                 string              `json:"logo_uri"`
	Contacts                []string            `json:"contacts"`
	TOSURI                  string              `json:"tos_uri"`
	PolicyURI               string              `json:"policy_uri"`
	JSONWebKeysURI          string              `json:"jwks_uri"`
	JSONWebKeys             *jose.JSONWebKeySet `json:"jwks"`
	SoftwareID              string              `json:"software_id"`
	SoftwareStatement       string              `json:"software_statement"`
	SoftwareVersion         string              `json:"software_version"`

	// SoftwareStatementMembers names the metadata members whose values were taken from a verified software statement
	// (RFC 7591 Section 2.3), sorted. Every other value is self-asserted by the registrant (RFC 7591 Section 5).
	SoftwareStatementMembers []string `json:"software_statement_members,omitempty"`

	// OpenID Connect Dynamic Client Registration 1.0 Section 2 client metadata not already covered by DefaultClient.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata

	ApplicationType              string   `json:"application_type"`
	SectorIdentifierURI          string   `json:"sector_identifier_uri"`
	SubjectType                  string   `json:"subject_type"`
	IDTokenSignedResponseAlg     string   `json:"id_token_signed_response_alg"`
	IDTokenEncryptedResponseAlg  string   `json:"id_token_encrypted_response_alg"`
	IDTokenEncryptedResponseEnc  string   `json:"id_token_encrypted_response_enc"`
	UserinfoSignedResponseAlg    string   `json:"userinfo_signed_response_alg"`
	UserinfoEncryptedResponseAlg string   `json:"userinfo_encrypted_response_alg"`
	UserinfoEncryptedResponseEnc string   `json:"userinfo_encrypted_response_enc"`
	RequestObjectSigningAlg      string   `json:"request_object_signing_alg"`
	RequestObjectEncryptionAlg   string   `json:"request_object_encryption_alg"`
	RequestObjectEncryptionEnc   string   `json:"request_object_encryption_enc"`
	TokenEndpointAuthSigningAlg  string   `json:"token_endpoint_auth_signing_alg"`
	DefaultMaxAge                *int64   `json:"default_max_age,omitempty"`
	RequireAuthTime              bool     `json:"require_auth_time"`
	DefaultACRValues             []string `json:"default_acr_values"`
	InitiateLoginURI             string   `json:"initiate_login_uri"`
	RequestURIs                  []string `json:"request_uris"`

	// RFC 8693 (OAuth 2.0 Token Exchange) restrictions. An empty token type list applies no restriction.
	TokenExchangeSubjectTokenTypes []string `json:"token_exchange_subject_token_types"`
	TokenExchangeActorTokenTypes   []string `json:"token_exchange_actor_token_types"`
	TokenExchangeRequestTokenTypes []string `json:"token_exchange_request_token_types"`

	// TokenExchangePermittedClientIDs restricts the other clients which may exchange an access token issued to this
	// client. An empty list applies no restriction to a subject token, as the access token's audience must include the
	// other client either way, unless this client was resolved from a Client ID Metadata Document or registered through
	// OpenID Federation, and permits no actor token, which requires the other client to be listed. A refresh token is
	// only ever exchanged by this client.
	TokenExchangePermittedClientIDs []string `json:"token_exchange_permitted_client_ids"`

	// TokenExchangeOwnAccessTokenRestrictTargets limits the exchange of an access token issued to this client to the
	// audience and resources that access token was granted. It has no registration metadata.
	TokenExchangeOwnAccessTokenRestrictTargets bool `json:"token_exchange_own_access_token_restrict_targets"`

	// TokenExchangeOwnAccessToken permits this client to exchange an access token issued to itself. This is NOT
	// RECOMMENDED, see rfc8693.OwnAccessTokenExchangeClient. It has no registration metadata, so a client cannot grant it to itself.
	TokenExchangeOwnAccessToken bool `json:"token_exchange_own_access_token"`

	// TokenExchangeOwnRefreshToken permits this client to exchange a refresh token issued to itself, see
	// rfc8693.OwnRefreshTokenExchangeClient. It has no registration metadata, so a client cannot grant it to itself.
	TokenExchangeOwnRefreshToken bool `json:"token_exchange_own_refresh_token"`

	// TokenExchangeOwnIDToken permits this client to exchange an ID Token issued to itself, see
	// rfc8693.OwnIDTokenExchangeClient. It has no registration metadata, so a client cannot grant it to itself.
	TokenExchangeOwnIDToken bool `json:"token_exchange_own_id_token"`

	// TokenExchangeRefreshToken permits a token exchange to issue a refresh token to this client. It has no registration
	// metadata, so a client cannot grant it to itself.
	TokenExchangeRefreshToken bool `json:"token_exchange_refresh_token"`

	// TokenExchangeAuthorizationGrant permits a token exchange to issue a JWT authorization grant to this client. It has
	// no registration metadata, so a client cannot grant it to itself.
	TokenExchangeAuthorizationGrant bool `json:"token_exchange_authorization_grant"`

	// TokenExchangeRefreshTokenRotationOverride makes TokenExchangeRefreshTokenRotation decide whether a token exchange
	// rotates this client's refresh token 'subject_token', in place of the refresh token rotation options. It has no
	// registration metadata, so a client cannot set it itself.
	TokenExchangeRefreshTokenRotationOverride bool `json:"token_exchange_refresh_token_rotation_override"`

	// TokenExchangeRefreshTokenRotation is whether a token exchange rotates this client's refresh token 'subject_token'
	// when TokenExchangeRefreshTokenRotationOverride is set. It has no registration metadata, so a client cannot set it
	// itself.
	TokenExchangeRefreshTokenRotation bool `json:"token_exchange_refresh_token_rotation"`

	// TokenExchangeSubjectTokenExpiryCapOverride makes TokenExchangeSubjectTokenExpiryCap decide whether the tokens a
	// token exchange issues to this client are capped at the expiry of the 'subject_token', in place of the
	// RFC8693SubjectTokenExpiryCapProvider option. It has no registration metadata, so a client cannot set it itself.
	TokenExchangeSubjectTokenExpiryCapOverride bool `json:"token_exchange_subject_token_expiry_cap_override"`

	// TokenExchangeSubjectTokenExpiryCap is whether the tokens a token exchange issues to this client are capped at the
	// expiry of the 'subject_token' when TokenExchangeSubjectTokenExpiryCapOverride is set. It has no registration
	// metadata, so a client cannot set it itself.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
	TokenExchangeSubjectTokenExpiryCap bool `json:"token_exchange_subject_token_expiry_cap"`

	// AuthorizationGrantProfilesSupported is the advisory list of authorization grant profiles the client implements.
	AuthorizationGrantProfilesSupported []string `json:"authorization_grant_profiles_supported"`

	// RFC 9101 Section 10.5 (JWT-Secured Authorization Request) client metadata.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc9101#section-10.5

	RequireSignedRequestObject bool `json:"require_signed_request_object"`

	// RFC 9396 Section 10 (Rich Authorization Requests) client metadata. A nil value permits every type and a non-nil
	// empty value permits none.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-10

	AuthorizationDetailsTypes []string `json:"authorization_details_types"`

	// OpenID Connect RP-Initiated Logout 1.0, OpenID Connect Back-Channel Logout 1.0, and OpenID Connect Front-Channel
	// Logout 1.0 client metadata.
	//
	// See: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata
	// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRegistration
	// See: https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout

	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris"`
	BackChannelLogoutURI              string   `json:"backchannel_logout_uri"`
	BackChannelLogoutSessionRequired  bool     `json:"backchannel_logout_session_required"`
	FrontChannelLogoutURI             string   `json:"frontchannel_logout_uri"`
	FrontChannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required"`

	// OpenID Connect CIBA Core 1.0 and FAPI-CIBA client metadata.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
	// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.3

	BackChannelTokenDeliveryMode               string   `json:"backchannel_token_delivery_mode"`
	BackChannelClientNotificationEndpoint      string   `json:"backchannel_client_notification_endpoint"`
	BackChannelAuthenticationRequestSigningAlg string   `json:"backchannel_authentication_request_signing_alg"`
	BackChannelUserCodeParameter               bool     `json:"backchannel_user_code_parameter"`
	BackChannelEndpointLoginHintTokenTypes     []string `json:"backchannel_endpoint_login_hint_token_types"`

	// RFC 8705 Section 2.1.2 (Mutual-TLS Client Authentication) client metadata. A client registering the
	// 'tls_client_auth' method registers exactly one of these subject values. The
	// 'tls_client_certificate_bound_access_tokens' value of Section 3.4 is carried by the embedded DefaultClient.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8705#section-2.1.2

	TLSClientAuthSubjectDN string `json:"tls_client_auth_subject_dn"`
	TLSClientAuthSANDNS    string `json:"tls_client_auth_san_dns"`
	TLSClientAuthSANURI    string `json:"tls_client_auth_san_uri"`
	TLSClientAuthSANIP     string `json:"tls_client_auth_san_ip"`
	TLSClientAuthSANEmail  string `json:"tls_client_auth_san_email"`

	// Values this codebase already models on its own client interfaces (see client.go), not already covered by
	// DefaultClient.

	IDTokenSignedResponseKeyID          string             `json:"id_token_signed_response_kid"`
	IDTokenEncryptedResponseKeyID       string             `json:"id_token_encrypted_response_kid"`
	UserinfoSignedResponseKeyID         string             `json:"userinfo_signed_response_kid"`
	UserinfoEncryptedResponseKeyID      string             `json:"userinfo_encrypted_response_kid"`
	RequestObjectSigningKeyID           string             `json:"request_object_signing_kid"`
	RequestObjectEncryptionKeyID        string             `json:"request_object_encryption_kid"`
	AuthorizationSignedResponseKeyID    string             `json:"authorization_signed_response_kid"`
	AuthorizationSignedResponseAlg      string             `json:"authorization_signed_response_alg"`
	AuthorizationEncryptedResponseKeyID string             `json:"authorization_encrypted_response_kid"`
	AuthorizationEncryptedResponseAlg   string             `json:"authorization_encrypted_response_alg"`
	AuthorizationEncryptedResponseEnc   string             `json:"authorization_encrypted_response_enc"`
	IntrospectionSignedResponseKeyID    string             `json:"introspection_signed_response_kid"`
	IntrospectionSignedResponseAlg      string             `json:"introspection_signed_response_alg"`
	IntrospectionEncryptedResponseKeyID string             `json:"introspection_encrypted_response_kid"`
	IntrospectionEncryptedResponseAlg   string             `json:"introspection_encrypted_response_alg"`
	IntrospectionEncryptedResponseEnc   string             `json:"introspection_encrypted_response_enc"`
	AccessTokenSignedResponseKeyID      string             `json:"access_token_signed_response_kid"`
	AccessTokenSignedResponseAlg        string             `json:"access_token_signed_response_alg"`
	AccessTokenEncryptedResponseKeyID   string             `json:"access_token_encrypted_response_kid"`
	AccessTokenEncryptedResponseAlg     string             `json:"access_token_encrypted_response_alg"`
	AccessTokenEncryptedResponseEnc     string             `json:"access_token_encrypted_response_enc"`
	IntrospectionEndpointAuthMethod     string             `json:"introspection_endpoint_auth_method"`
	IntrospectionEndpointAuthSigningAlg string             `json:"introspection_endpoint_auth_signing_alg"`
	RevocationEndpointAuthMethod        string             `json:"revocation_endpoint_auth_method"`
	RevocationEndpointAuthSigningAlg    string             `json:"revocation_endpoint_auth_signing_alg"`
	RequirePushedAuthorizationRequests  bool               `json:"require_pushed_authorization_requests"`
	ResponseModes                       []ResponseModeType `json:"response_modes"`

	// RFC 8417 Section 5.1 (Security Event Token confidentiality) client metadata. The names are a convention of this
	// library, as no specification registers them.

	SecurityEventTokenEncryptedResponseKeyID string `json:"security_event_token_encrypted_response_kid"`
	SecurityEventTokenEncryptedResponseAlg   string `json:"security_event_token_encrypted_response_alg"`
	SecurityEventTokenEncryptedResponseEnc   string `json:"security_event_token_encrypted_response_enc"`

	// Client policy values which have no corresponding ClientRegistrationMetadata parameter because they are locally
	// administered rather than supplied by the registering client.

	EnableJWTProfileOAuthAccessTokens bool          `json:"-"`
	EnforcePKCE                       bool          `json:"-"`
	EnforcePKCEChallengeMethod        bool          `json:"-"`
	PKCEChallengeMethod               string        `json:"-"`
	PushedAuthorizeContextLifespan    time.Duration `json:"-"`

	RequireRedirectURIPushedAuthorizationRequests bool                 `json:"-"`
	RequireRequestObjectAudienceAndLifetime       bool                 `json:"-"`
	RequestObjectMaximumLifetime                  time.Duration        `json:"-"`
	DisableRefreshTokenRotation                   bool                 `json:"-"`
	RefreshTokenGracePeriod                       *time.Duration       `json:"-"`
	RefreshTokenMaximumLifespan                   time.Duration        `json:"-"`
	EnforceSenderConstrainedAccessTokens          bool                 `json:"-"`
	RFC8628VerificationURIComplete                bool                 `json:"-"`
	CIBARequireBindingMessage                     *bool                `json:"-"`
	RFC8628EnforceSenderConstrainedAccessTokens   bool                 `json:"-"`
	CIBAEnforceSenderConstrainedAccessTokens      bool                 `json:"-"`
	FAPI1SecurityProfile                          FAPI1SecurityProfile `json:"-"`
	FAPI2SecurityProfile                          bool                 `json:"-"`

	// Extra holds every unregistered client metadata parameter carried by ClientRegistrationMetadata.Extra so it can
	// survive a registration round trip. This type only provides the storage location; converting to and from
	// ClientRegistrationMetadata.Extra is not this type's responsibility.
	Extra map[string]any `json:"-"`
}

// GetSectorIdentifierURI returns the 'sector_identifier_uri' client metadata value.
func (c *DefaultRegisteredClient) GetSectorIdentifierURI() (uri string) {
	return c.SectorIdentifierURI
}

// GetSubjectType returns the 'subject_type' client metadata value.
func (c *DefaultRegisteredClient) GetSubjectType() (subjectType string) {
	return c.SubjectType
}

// GetJSONWebKeysURI returns the 'jwks_uri' client metadata value.
func (c *DefaultRegisteredClient) GetJSONWebKeysURI() string {
	return c.JSONWebKeysURI
}

// GetJSONWebKeys returns the 'jwks' client metadata value.
func (c *DefaultRegisteredClient) GetJSONWebKeys() *jose.JSONWebKeySet {
	return c.JSONWebKeys
}

// GetRequireSignedRequestObject returns the 'require_signed_request_object' client metadata value.
func (c *DefaultRegisteredClient) GetRequireSignedRequestObject() bool {
	return c.RequireSignedRequestObject
}

// GetRequestObjectSigningKeyID returns the 'request_object_signing_kid' client metadata value.
func (c *DefaultRegisteredClient) GetRequestObjectSigningKeyID() string {
	return c.RequestObjectSigningKeyID
}

// GetRequestObjectSigningAlg returns the 'request_object_signing_alg' client metadata value.
func (c *DefaultRegisteredClient) GetRequestObjectSigningAlg() string {
	return c.RequestObjectSigningAlg
}

// GetRequestObjectEncryptionKeyID returns the 'request_object_encryption_kid' client metadata value.
func (c *DefaultRegisteredClient) GetRequestObjectEncryptionKeyID() string {
	return c.RequestObjectEncryptionKeyID
}

// GetRequestObjectEncryptionAlg returns the 'request_object_encryption_alg' client metadata value.
func (c *DefaultRegisteredClient) GetRequestObjectEncryptionAlg() string {
	return c.RequestObjectEncryptionAlg
}

// GetRequestObjectEncryptionEnc returns the 'request_object_encryption_enc' client metadata value.
func (c *DefaultRegisteredClient) GetRequestObjectEncryptionEnc() string {
	return c.RequestObjectEncryptionEnc
}

// GetRequestURIs returns the 'request_uris' client metadata value.
func (c *DefaultRegisteredClient) GetRequestURIs() []string {
	return c.RequestURIs
}

// GetIDTokenSignedResponseKeyID returns the 'id_token_signed_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetIDTokenSignedResponseKeyID() string {
	return c.IDTokenSignedResponseKeyID
}

// GetSoftwareStatementMembers returns the metadata members whose values were taken from a verified software
// statement.
func (c *DefaultRegisteredClient) GetSoftwareStatementMembers() (members []string) {
	return c.SoftwareStatementMembers
}

// GetIDTokenSignedResponseAlg returns the 'id_token_signed_response_alg' value, defaulting to RS256 when unset per
// OpenID Connect Dynamic Client Registration 1.0's stated default.
func (c *DefaultRegisteredClient) GetIDTokenSignedResponseAlg() string {
	if c.IDTokenSignedResponseAlg == "" {
		// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature schemes may be used. A client which does not
		// register an algorithm has its ID Tokens signed with RSASSA-PKCS1-v1_5, which the ASVS disallows but OpenID
		// Connect defines as the default.
		return "RS256"
	}

	return c.IDTokenSignedResponseAlg
}

// GetIDTokenEncryptedResponseKeyID returns the 'id_token_encrypted_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetIDTokenEncryptedResponseKeyID() string {
	return c.IDTokenEncryptedResponseKeyID
}

// GetIDTokenEncryptedResponseAlg returns the 'id_token_encrypted_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetIDTokenEncryptedResponseAlg() string {
	return c.IDTokenEncryptedResponseAlg
}

// GetIDTokenEncryptedResponseEnc returns the 'id_token_encrypted_response_enc' client metadata value.
func (c *DefaultRegisteredClient) GetIDTokenEncryptedResponseEnc() string {
	return c.IDTokenEncryptedResponseEnc
}

// GetUserinfoSignedResponseKeyID returns the 'userinfo_signed_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetUserinfoSignedResponseKeyID() string {
	return c.UserinfoSignedResponseKeyID
}

// GetUserinfoSignedResponseAlg returns the 'userinfo_signed_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetUserinfoSignedResponseAlg() string {
	return c.UserinfoSignedResponseAlg
}

// GetUserinfoEncryptedResponseKeyID returns the 'userinfo_encrypted_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetUserinfoEncryptedResponseKeyID() string {
	return c.UserinfoEncryptedResponseKeyID
}

// GetUserinfoEncryptedResponseAlg returns the 'userinfo_encrypted_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetUserinfoEncryptedResponseAlg() string {
	return c.UserinfoEncryptedResponseAlg
}

// GetUserinfoEncryptedResponseEnc returns the 'userinfo_encrypted_response_enc' client metadata value.
func (c *DefaultRegisteredClient) GetUserinfoEncryptedResponseEnc() string {
	return c.UserinfoEncryptedResponseEnc
}

// GetAuthorizationSignedResponseKeyID returns the 'authorization_signed_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetAuthorizationSignedResponseKeyID() string {
	return c.AuthorizationSignedResponseKeyID
}

// GetAuthorizationSignedResponseAlg returns the 'authorization_signed_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetAuthorizationSignedResponseAlg() string {
	return c.AuthorizationSignedResponseAlg
}

// GetAuthorizationEncryptedResponseKeyID returns the 'authorization_encrypted_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetAuthorizationEncryptedResponseKeyID() string {
	return c.AuthorizationEncryptedResponseKeyID
}

// GetAuthorizationEncryptedResponseAlg returns the 'authorization_encrypted_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetAuthorizationEncryptedResponseAlg() string {
	return c.AuthorizationEncryptedResponseAlg
}

// GetAuthorizationEncryptedResponseEnc returns the 'authorization_encrypted_response_enc' client metadata value.
func (c *DefaultRegisteredClient) GetAuthorizationEncryptedResponseEnc() string {
	return c.AuthorizationEncryptedResponseEnc
}

// GetTokenEndpointAuthMethod returns the 'token_endpoint_auth_method' value, defaulting to client_secret_basic when
// unset per OpenID Connect Dynamic Client Registration 1.0 Section 2.
func (c *DefaultRegisteredClient) GetTokenEndpointAuthMethod() string {
	if c.TokenEndpointAuthMethod == "" {
		// DEFAULT MISS ASVS v5.0.0-10.4.16: Level 3 requires client authentication based on public-key cryptography. A
		// client which does not register a method uses a shared secret.
		return consts.ClientAuthMethodClientSecretBasic
	}

	return c.TokenEndpointAuthMethod
}

// GetTokenEndpointAuthSigningAlg returns the 'token_endpoint_auth_signing_alg' client metadata value.
func (c *DefaultRegisteredClient) GetTokenEndpointAuthSigningAlg() string {
	return c.TokenEndpointAuthSigningAlg
}

// GetIntrospectionEndpointAuthMethod returns the 'introspection_endpoint_auth_method' value, falling back to the
// client's token endpoint method when unset, as an empty value would let the introspection endpoint accept any
// method.
func (c *DefaultRegisteredClient) GetIntrospectionEndpointAuthMethod() string {
	if c.IntrospectionEndpointAuthMethod == "" {
		return c.GetTokenEndpointAuthMethod()
	}

	return c.IntrospectionEndpointAuthMethod
}

// GetIntrospectionEndpointAuthSigningAlg returns the 'introspection_endpoint_auth_signing_alg' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionEndpointAuthSigningAlg() string {
	return c.IntrospectionEndpointAuthSigningAlg
}

// GetRevocationEndpointAuthMethod returns the 'revocation_endpoint_auth_method' value, falling back to the client's
// token endpoint method when unset, for the reasons given on GetIntrospectionEndpointAuthMethod.
func (c *DefaultRegisteredClient) GetRevocationEndpointAuthMethod() string {
	if c.RevocationEndpointAuthMethod == "" {
		return c.GetTokenEndpointAuthMethod()
	}

	return c.RevocationEndpointAuthMethod
}

// GetRevocationEndpointAuthSigningAlg returns the 'revocation_endpoint_auth_signing_alg' client metadata value.
func (c *DefaultRegisteredClient) GetRevocationEndpointAuthSigningAlg() string {
	return c.RevocationEndpointAuthSigningAlg
}

// GetDefaultACRValues returns the 'default_acr_values' client metadata value.
func (c *DefaultRegisteredClient) GetDefaultACRValues() []string {
	return c.DefaultACRValues
}

// GetDefaultMaxAge returns the 'default_max_age' client metadata value in seconds, with ok false when the client
// registered none.
func (c *DefaultRegisteredClient) GetDefaultMaxAge() (maxAge int64, ok bool) {
	if c.DefaultMaxAge == nil {
		return 0, false
	}

	return *c.DefaultMaxAge, true
}

// GetRequireAuthTime returns the 'require_auth_time' client metadata value.
func (c *DefaultRegisteredClient) GetRequireAuthTime() (require bool) {
	return c.RequireAuthTime
}

// GetResponseModes returns the response modes the client is allowed to use.
func (c *DefaultRegisteredClient) GetResponseModes() []ResponseModeType {
	return c.ResponseModes
}

// GetAccessTokenSignedResponseKeyID returns the 'access_token_signed_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetAccessTokenSignedResponseKeyID() string {
	return c.AccessTokenSignedResponseKeyID
}

// GetAccessTokenSignedResponseAlg returns the 'access_token_signed_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetAccessTokenSignedResponseAlg() string {
	return c.AccessTokenSignedResponseAlg
}

// GetAccessTokenEncryptedResponseKeyID returns the 'access_token_encrypted_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetAccessTokenEncryptedResponseKeyID() string {
	return c.AccessTokenEncryptedResponseKeyID
}

// GetAccessTokenEncryptedResponseAlg returns the 'access_token_encrypted_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetAccessTokenEncryptedResponseAlg() string {
	return c.AccessTokenEncryptedResponseAlg
}

// GetAccessTokenEncryptedResponseEnc returns the 'access_token_encrypted_response_enc' client metadata value.
func (c *DefaultRegisteredClient) GetAccessTokenEncryptedResponseEnc() string {
	return c.AccessTokenEncryptedResponseEnc
}

// GetEnableJWTProfileOAuthAccessTokens returns true if JWT Profile Access Tokens should be issued to this client.
func (c *DefaultRegisteredClient) GetEnableJWTProfileOAuthAccessTokens() bool {
	return c.EnableJWTProfileOAuthAccessTokens
}

// GetIntrospectionSignedResponseKeyID returns the 'introspection_signed_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionSignedResponseKeyID() string {
	return c.IntrospectionSignedResponseKeyID
}

// GetIntrospectionSignedResponseAlg returns the 'introspection_signed_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionSignedResponseAlg() string {
	return c.IntrospectionSignedResponseAlg
}

// GetIntrospectionEncryptedResponseKeyID returns the 'introspection_encrypted_response_kid' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionEncryptedResponseKeyID() string {
	return c.IntrospectionEncryptedResponseKeyID
}

// GetIntrospectionEncryptedResponseAlg returns the 'introspection_encrypted_response_alg' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionEncryptedResponseAlg() string {
	return c.IntrospectionEncryptedResponseAlg
}

// GetIntrospectionEncryptedResponseEnc returns the 'introspection_encrypted_response_enc' client metadata value.
func (c *DefaultRegisteredClient) GetIntrospectionEncryptedResponseEnc() string {
	return c.IntrospectionEncryptedResponseEnc
}

// GetSecurityEventTokenEncryptedResponseKeyID returns the 'security_event_token_encrypted_response_kid' client metadata
// value.
func (c *DefaultRegisteredClient) GetSecurityEventTokenEncryptedResponseKeyID() string {
	return c.SecurityEventTokenEncryptedResponseKeyID
}

// GetSecurityEventTokenEncryptedResponseAlg returns the 'security_event_token_encrypted_response_alg' client metadata
// value. The default, if omitted, is that no encryption is performed. The value 'none' is refused by
// DefaultSecurityEventTokenStrategy.
func (c *DefaultRegisteredClient) GetSecurityEventTokenEncryptedResponseAlg() string {
	return c.SecurityEventTokenEncryptedResponseAlg
}

// GetSecurityEventTokenEncryptedResponseEnc returns the 'security_event_token_encrypted_response_enc' client metadata
// value. The default, if omitted, is A128CBC-HS256.
func (c *DefaultRegisteredClient) GetSecurityEventTokenEncryptedResponseEnc() string {
	return c.SecurityEventTokenEncryptedResponseEnc
}

// GetEnforcePKCE returns the client policy value which determines if PKCE is enforced for this client.
func (c *DefaultRegisteredClient) GetEnforcePKCE() bool {
	return c.EnforcePKCE
}

// GetEnforcePKCEChallengeMethod returns the client policy value which determines if the PKCE challenge method is
// enforced for this client.
func (c *DefaultRegisteredClient) GetEnforcePKCEChallengeMethod() bool {
	return c.EnforcePKCEChallengeMethod
}

// GetPKCEChallengeMethod returns the PKCE challenge method of the client policy.
func (c *DefaultRegisteredClient) GetPKCEChallengeMethod() string {
	return c.PKCEChallengeMethod
}

// GetRequirePushedAuthorizationRequests returns the 'require_pushed_authorization_requests' client metadata value.
func (c *DefaultRegisteredClient) GetRequirePushedAuthorizationRequests() bool {
	return c.RequirePushedAuthorizationRequests
}

// GetPushedAuthorizeContextLifespan returns the custom Pushed Authorization Request context lifespan for this client,
// or 0 to utilize the global lifespan.
func (c *DefaultRegisteredClient) GetPushedAuthorizeContextLifespan() time.Duration {
	return c.PushedAuthorizeContextLifespan
}

// GetRequireRedirectURIPushedAuthorizationRequests returns true if this client must include the 'redirect_uri'
// parameter in a Pushed Authorization Request.
func (c *DefaultRegisteredClient) GetRequireRedirectURIPushedAuthorizationRequests() bool {
	return c.RequireRedirectURIPushedAuthorizationRequests
}

// GetRequireRequestObjectAudienceAndLifetime returns true if this client's Request Objects must contain the 'aud',
// 'nbf' and 'exp' claims.
func (c *DefaultRegisteredClient) GetRequireRequestObjectAudienceAndLifetime() bool {
	return c.RequireRequestObjectAudienceAndLifetime
}

// GetRequestObjectMaximumLifetime returns the custom bound for this client's Request Object 'nbf' and 'exp' claims, or
// 0 to utilize the global lifetime.
func (c *DefaultRegisteredClient) GetRequestObjectMaximumLifetime() time.Duration {
	return c.RequestObjectMaximumLifetime
}

// GetApplicationType returns the 'application_type' client metadata value.
func (c *DefaultRegisteredClient) GetApplicationType() (applicationType string) {
	return c.ApplicationType
}

// GetEnforceSenderConstrainedAccessTokens returns true if this client's token requests must bind their tokens to a DPoP
// proof or a mutual-TLS client certificate.
func (c *DefaultRegisteredClient) GetEnforceSenderConstrainedAccessTokens() bool {
	return c.EnforceSenderConstrainedAccessTokens
}

// GetRFC8628VerificationURIComplete returns true if this client's device authorization responses include the
// 'verification_uri_complete' member.
func (c *DefaultRegisteredClient) GetRFC8628VerificationURIComplete() (enabled bool) {
	return c.RFC8628VerificationURIComplete
}

// GetCIBARequireBindingMessage returns true if this client's backchannel authentication requests must carry the
// 'binding_message' parameter, or the fallback value when CIBARequireBindingMessage is nil.
func (c *DefaultRegisteredClient) GetCIBARequireBindingMessage(fallback bool) (require bool) {
	if c.CIBARequireBindingMessage == nil {
		return fallback
	}

	return *c.CIBARequireBindingMessage
}

// GetRFC8628EnforceSenderConstrainedAccessTokens returns true if this client's token requests of the RFC 8628 device
// authorization grant must bind their tokens to a DPoP proof or a mutual-TLS client certificate.
func (c *DefaultRegisteredClient) GetRFC8628EnforceSenderConstrainedAccessTokens() bool {
	return c.RFC8628EnforceSenderConstrainedAccessTokens
}

// GetCIBAEnforceSenderConstrainedAccessTokens returns true if the tokens of this client's OpenID Connect CIBA
// authentication requests must be bound to a DPoP proof or a mutual-TLS client certificate.
func (c *DefaultRegisteredClient) GetCIBAEnforceSenderConstrainedAccessTokens() bool {
	return c.CIBAEnforceSenderConstrainedAccessTokens
}

// GetFAPI1SecurityProfile returns the FAPI 1.0 profile this client is held to.
func (c *DefaultRegisteredClient) GetFAPI1SecurityProfile() FAPI1SecurityProfile {
	return c.FAPI1SecurityProfile
}

// GetFAPI2SecurityProfile returns true if this client is held to the FAPI 2.0 Security Profile.
func (c *DefaultRegisteredClient) GetFAPI2SecurityProfile() bool {
	return c.FAPI2SecurityProfile
}

// GetDisableRefreshTokenRotation returns true if the refresh token grant should keep this client's refresh token rather
// than issue a new one.
func (c *DefaultRegisteredClient) GetDisableRefreshTokenRotation() bool {
	return c.DisableRefreshTokenRotation
}

// GetRefreshTokenGracePeriod returns the time a rotated refresh token of this client remains redeemable after it is
// first redeemed, or the fallback value when RefreshTokenGracePeriod is nil.
func (c *DefaultRegisteredClient) GetRefreshTokenGracePeriod(fallback time.Duration) (grace time.Duration) {
	if c.RefreshTokenGracePeriod == nil {
		return fallback
	}

	return *c.RefreshTokenGracePeriod
}

// GetRefreshTokenMaximumLifespan returns the maximum lifespan of the refresh tokens of this client's grants, a negative
// duration for no limit, or a duration of 0 seconds to utilize the global lifespan.
func (c *DefaultRegisteredClient) GetRefreshTokenMaximumLifespan() time.Duration {
	return c.RefreshTokenMaximumLifespan
}

// GetPostLogoutRedirectURIs returns the 'post_logout_redirect_uris' client metadata value.
func (c *DefaultRegisteredClient) GetPostLogoutRedirectURIs() (uris []string) {
	return c.PostLogoutRedirectURIs
}

// GetBackChannelLogoutURI returns the 'backchannel_logout_uri' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelLogoutURI() (uri string) {
	return c.BackChannelLogoutURI
}

// GetBackChannelLogoutSessionRequired returns the 'backchannel_logout_session_required' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelLogoutSessionRequired() (required bool) {
	return c.BackChannelLogoutSessionRequired
}

// GetFrontChannelLogoutURI returns the 'frontchannel_logout_uri' client metadata value.
func (c *DefaultRegisteredClient) GetFrontChannelLogoutURI() (uri string) {
	return c.FrontChannelLogoutURI
}

// GetFrontChannelLogoutSessionRequired returns the 'frontchannel_logout_session_required' client metadata value.
func (c *DefaultRegisteredClient) GetFrontChannelLogoutSessionRequired() (required bool) {
	return c.FrontChannelLogoutSessionRequired
}

// GetBackChannelTokenDeliveryMode returns the 'backchannel_token_delivery_mode' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelTokenDeliveryMode() (mode string) {
	return c.BackChannelTokenDeliveryMode
}

// GetBackChannelClientNotificationEndpoint returns the 'backchannel_client_notification_endpoint' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelClientNotificationEndpoint() (endpoint string) {
	return c.BackChannelClientNotificationEndpoint
}

// GetBackChannelAuthenticationRequestSigningAlg returns the 'backchannel_authentication_request_signing_alg' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelAuthenticationRequestSigningAlg() (alg string) {
	return c.BackChannelAuthenticationRequestSigningAlg
}

// GetBackChannelUserCodeParameter returns the 'backchannel_user_code_parameter' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelUserCodeParameter() (supported bool) {
	return c.BackChannelUserCodeParameter
}

// GetBackChannelEndpointLoginHintTokenTypes returns the 'backchannel_endpoint_login_hint_token_types' client metadata value.
func (c *DefaultRegisteredClient) GetBackChannelEndpointLoginHintTokenTypes() (types []string) {
	return c.BackChannelEndpointLoginHintTokenTypes
}

// GetTLSClientAuthSubjectDN returns the 'tls_client_auth_subject_dn' client metadata value.
func (c *DefaultRegisteredClient) GetTLSClientAuthSubjectDN() (dn string) {
	return c.TLSClientAuthSubjectDN
}

// GetTLSClientAuthSANDNS returns the 'tls_client_auth_san_dns' client metadata value.
func (c *DefaultRegisteredClient) GetTLSClientAuthSANDNS() (dns string) {
	return c.TLSClientAuthSANDNS
}

// GetTLSClientAuthSANURI returns the 'tls_client_auth_san_uri' client metadata value.
func (c *DefaultRegisteredClient) GetTLSClientAuthSANURI() (uri string) {
	return c.TLSClientAuthSANURI
}

// GetTLSClientAuthSANIP returns the 'tls_client_auth_san_ip' client metadata value.
func (c *DefaultRegisteredClient) GetTLSClientAuthSANIP() (ip string) {
	return c.TLSClientAuthSANIP
}

// GetTLSClientAuthSANEmail returns the 'tls_client_auth_san_email' client metadata value.
func (c *DefaultRegisteredClient) GetTLSClientAuthSANEmail() (email string) {
	return c.TLSClientAuthSANEmail
}

// GetAuthorizationDetailsTypes returns the RFC 9396 authorization details types this client may request.
func (c *DefaultRegisteredClient) GetAuthorizationDetailsTypes() (types []string) {
	return c.AuthorizationDetailsTypes
}

// GetClientIDIssuedAt returns the time the client identifier was issued, or the zero time when it is not recorded.
func (c *DefaultRegisteredClient) GetClientIDIssuedAt() (issued time.Time) {
	return c.ClientIDIssuedAt
}

// GetClientSecretExpiresAt returns the time the client secret expires, or the zero time when it does not.
func (c *DefaultRegisteredClient) GetClientSecretExpiresAt() (expires time.Time) {
	return c.ClientSecretExpiresAt
}

// GetSupportedSubjectTokenTypes returns the RFC 8693 'subject_token_type' values this client may present. Empty
// applies no restriction.
func (c *DefaultRegisteredClient) GetSupportedSubjectTokenTypes() (types []string) {
	return c.TokenExchangeSubjectTokenTypes
}

// GetSupportedActorTokenTypes returns the RFC 8693 'actor_token_type' values this client may present. Empty applies
// no restriction.
func (c *DefaultRegisteredClient) GetSupportedActorTokenTypes() (types []string) {
	return c.TokenExchangeActorTokenTypes
}

// GetSupportedRequestTokenTypes returns the RFC 8693 'requested_token_type' values this client may ask for. Empty
// applies no restriction.
func (c *DefaultRegisteredClient) GetSupportedRequestTokenTypes() (types []string) {
	return c.TokenExchangeRequestTokenTypes
}

// GetSupportedSubjectTokenIssuers returns no per-client issuer restriction, deferring to the token type's own issuer
// setting as the interface documents. There is no registered metadata for it.
func (c *DefaultRegisteredClient) GetSupportedSubjectTokenIssuers() (issuers []string) {
	return nil
}

// GetSupportedActorTokenIssuers returns no per-client issuer restriction, deferring to the token type's own issuer
// setting as the interface documents. There is no registered metadata for it.
func (c *DefaultRegisteredClient) GetSupportedActorTokenIssuers() (issuers []string) {
	return nil
}

// GetAuthorizationGrantProfilesSupported returns the authorization grant profiles the client implements.
func (c *DefaultRegisteredClient) GetAuthorizationGrantProfilesSupported() (profiles []string) {
	return c.AuthorizationGrantProfilesSupported
}

// GetTokenExchangePermittedClientIDs returns the clients permitted to exchange a token issued to this one. An empty
// list permits any client through GetTokenExchangePermitted, but no client when this client was resolved from a Client
// ID Metadata Document or registered through OpenID Federation.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
func (c *DefaultRegisteredClient) GetTokenExchangePermittedClientIDs() (ids []string) {
	return c.TokenExchangePermittedClientIDs
}

// GetTokenExchangePermitted reports whether client may exchange a token issued to this one, being one of the RFC 8693
// Section 2.1 authorization checks "as to which entities are permitted to impersonate or receive delegations from other
// entities".
//
// An empty list applies no restriction, as the token's audience must include the client either way. The requested token
// type is not consulted, so a deployment needing a rule of that shape supplies its own client type.
func (c *DefaultRegisteredClient) GetTokenExchangePermitted(client Client, requestedTokenType RFC8693TokenType) (allowed bool) {
	if client == nil {
		return false
	}

	// DEFAULT MISS ASVS v5.0.0-8.2.1: Access must require an explicit permission. An empty list permits every client to
	// exchange the tokens of this one, although the client must still be an audience of the token.
	return len(c.TokenExchangePermittedClientIDs) == 0 || slices.Contains(c.TokenExchangePermittedClientIDs, client.GetID())
}

// GetActorTokenExchangePermitted reports whether client is listed as permitted to present an access token issued to this
// client as an 'actor_token'. An empty list permits no other client.
func (c *DefaultRegisteredClient) GetActorTokenExchangePermitted(client Client, requestedTokenType RFC8693TokenType) (allowed bool) {
	// ASVS v5.0.0-8.2.1: Another client can not present an actor token of this client unless it is listed.
	return client != nil && slices.Contains(c.TokenExchangePermittedClientIDs, client.GetID())
}

// GetAllowActorTokenWithoutMayAct reports false: delegation on a subject token carrying no 'may_act' claim requires
// an out-of-band authorization mechanism, which registered metadata cannot express.
func (c *DefaultRegisteredClient) GetAllowActorTokenWithoutMayAct() (allow bool) {
	// ASVS v5.0.0-8.2.1: Delegation requires the permission of the subject token.
	return false
}

// GetRestrictOwnAccessTokenExchangeTargets reports whether the exchange of an access token issued to this client is
// limited to the audience and resources that access token was granted.
func (c *DefaultRegisteredClient) GetRestrictOwnAccessTokenExchangeTargets() (restrict bool) {
	return c.TokenExchangeOwnAccessTokenRestrictTargets
}

// GetAllowOwnAccessTokenExchange reports whether this client may exchange an access token issued to itself. Enabling it
// is NOT RECOMMENDED.
func (c *DefaultRegisteredClient) GetAllowOwnAccessTokenExchange() (allow bool) {
	return c.TokenExchangeOwnAccessToken
}

// GetAllowOwnRefreshTokenExchange reports whether this client may exchange a refresh token issued to itself.
func (c *DefaultRegisteredClient) GetAllowOwnRefreshTokenExchange() (allow bool) {
	return c.TokenExchangeOwnRefreshToken
}

// GetAllowOwnIDTokenExchange reports whether this client may exchange an ID Token issued to itself.
func (c *DefaultRegisteredClient) GetAllowOwnIDTokenExchange() (allow bool) {
	return c.TokenExchangeOwnIDToken
}

// GetAllowTokenExchangeRefreshToken reports whether a token exchange may issue a refresh token to this client.
func (c *DefaultRegisteredClient) GetAllowTokenExchangeRefreshToken() (allow bool) {
	return c.TokenExchangeRefreshToken
}

// GetAllowTokenExchangeAuthorizationGrant reports whether a token exchange may issue a JWT authorization grant to this
// client.
func (c *DefaultRegisteredClient) GetAllowTokenExchangeAuthorizationGrant() (allow bool) {
	return c.TokenExchangeAuthorizationGrant
}

// GetOverrideTokenExchangeRefreshTokenRotation reports whether GetTokenExchangeRefreshTokenRotation decides if a token
// exchange rotates this client's refresh token 'subject_token'.
func (c *DefaultRegisteredClient) GetOverrideTokenExchangeRefreshTokenRotation() (override bool) {
	return c.TokenExchangeRefreshTokenRotationOverride
}

// GetTokenExchangeRefreshTokenRotation reports whether a token exchange rotates this client's refresh token
// 'subject_token' when GetOverrideTokenExchangeRefreshTokenRotation is true.
func (c *DefaultRegisteredClient) GetTokenExchangeRefreshTokenRotation() (rotate bool) {
	return c.TokenExchangeRefreshTokenRotation
}

// GetOverrideTokenExchangeSubjectTokenExpiryCap reports whether GetTokenExchangeSubjectTokenExpiryCap decides if the
// tokens a token exchange issues to this client are capped at the expiry of the 'subject_token'.
func (c *DefaultRegisteredClient) GetOverrideTokenExchangeSubjectTokenExpiryCap() (override bool) {
	return c.TokenExchangeSubjectTokenExpiryCapOverride
}

// GetTokenExchangeSubjectTokenExpiryCap reports whether the tokens a token exchange issues to this client are capped at
// the expiry of the 'subject_token' when GetOverrideTokenExchangeSubjectTokenExpiryCap is true.
func (c *DefaultRegisteredClient) GetTokenExchangeSubjectTokenExpiryCap() (capped bool) {
	return c.TokenExchangeSubjectTokenExpiryCap
}

var (
	_ Client                                         = (*DefaultRegisteredClient)(nil)
	_ DefaultACRValuesClient                         = (*DefaultRegisteredClient)(nil)
	_ DefaultMaxAgeClient                            = (*DefaultRegisteredClient)(nil)
	_ RequireAuthTimeClient                          = (*DefaultRegisteredClient)(nil)
	_ RotatedClientSecretsClient                     = (*DefaultRegisteredClient)(nil)
	_ SoftwareStatementClient                        = (*DefaultRegisteredClient)(nil)
	_ JSONWebKeysClient                              = (*DefaultRegisteredClient)(nil)
	_ SectorIdentifierClient                         = (*DefaultRegisteredClient)(nil)
	_ SubjectTypeClient                              = (*DefaultRegisteredClient)(nil)
	_ JARClient                                      = (*DefaultRegisteredClient)(nil)
	_ IDTokenClient                                  = (*DefaultRegisteredClient)(nil)
	_ UserInfoClient                                 = (*DefaultRegisteredClient)(nil)
	_ JARMClient                                     = (*DefaultRegisteredClient)(nil)
	_ AuthenticationMethodClient                     = (*DefaultRegisteredClient)(nil)
	_ ResponseModeClient                             = (*DefaultRegisteredClient)(nil)
	_ DPoPClient                                     = (*DefaultRegisteredClient)(nil)
	_ JWTProfileClient                               = (*DefaultRegisteredClient)(nil)
	_ IntrospectionJWTResponseClient                 = (*DefaultRegisteredClient)(nil)
	_ SecurityEventTokenClient                       = (*DefaultRegisteredClient)(nil)
	_ ProofKeyCodeExchangeClient                     = (*DefaultRegisteredClient)(nil)
	_ PushedAuthorizationRequestClient               = (*DefaultRegisteredClient)(nil)
	_ PushedAuthorizationRequestRedirectURIClient    = (*DefaultRegisteredClient)(nil)
	_ RequestObjectLifetimeClient                    = (*DefaultRegisteredClient)(nil)
	_ RefreshTokenRotationClient                     = (*DefaultRegisteredClient)(nil)
	_ RefreshTokenGracePeriodClient                  = (*DefaultRegisteredClient)(nil)
	_ RFC8628VerificationURICompleteClient           = (*DefaultRegisteredClient)(nil)
	_ RPInitiatedLogoutClient                        = (*DefaultRegisteredClient)(nil)
	_ BackChannelLogoutClient                        = (*DefaultRegisteredClient)(nil)
	_ FrontChannelLogoutClient                       = (*DefaultRegisteredClient)(nil)
	_ CIBAClient                                     = (*DefaultRegisteredClient)(nil)
	_ CIBALoginHintTokenTypesClient                  = (*DefaultRegisteredClient)(nil)
	_ CIBABindingMessageClient                       = (*DefaultRegisteredClient)(nil)
	_ CrossDeviceSenderConstrainedAccessTokensClient = (*DefaultRegisteredClient)(nil)
	_ TLSClientAuthClient                            = (*DefaultRegisteredClient)(nil)
	_ MTLSClient                                     = (*DefaultRegisteredClient)(nil)
	_ AuthorizationDetailsClient                     = (*DefaultRegisteredClient)(nil)
)
