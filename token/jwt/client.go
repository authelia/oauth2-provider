// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"cmp"
	"time"

	"authelia.com/provider/jose"
)

// NewJARClient converts a type into a Client provided it implements the JARClient.
func NewJARClient(client any) Client {
	switch c := client.(type) {
	case JARClient:
		return &decoratedJARClient{JARClient: c}
	default:
		return nil
	}
}

// NewIDTokenClient converts a type into a Client provided it implements the IDTokenClient.
func NewIDTokenClient(client any) Client {
	switch c := client.(type) {
	case IDTokenClient:
		return &decoratedIDTokenClient{IDTokenClient: c}
	default:
		return nil
	}
}

// NewJARMClient converts a type into a Client provided it implements the JARMClient.
func NewJARMClient(client any) Client {
	switch c := client.(type) {
	case JARMClient:
		return &decoratedJARMClient{JARMClient: c}
	default:
		return nil
	}
}

// NewUserInfoClient converts a type into a Client provided it implements the UserInfoClient.
func NewUserInfoClient(client any) Client {
	switch c := client.(type) {
	case UserInfoClient:
		return &decoratedUserInfoClient{UserInfoClient: c}
	default:
		return nil
	}
}

// NewJWTProfileAccessTokenClient converts a type into a Client provided it implements the JWTProfileAccessTokenClient.
func NewJWTProfileAccessTokenClient(client any) Client {
	switch c := client.(type) {
	case JWTProfileAccessTokenClient:
		return &decoratedJWTProfileAccessTokenClient{JWTProfileAccessTokenClient: c}
	default:
		return nil
	}
}

// NewIntrospectionClient converts a type into a Client provided it implements the IntrospectionClient.
func NewIntrospectionClient(client any) Client {
	switch c := client.(type) {
	case IntrospectionClient:
		return &decoratedIntrospectionClient{IntrospectionClient: c}
	default:
		return nil
	}
}

// NewStatelessJWTProfileIntrospectionClient converts a type into a Client provided it implements either the
// IntrospectionClient or JWTProfileAccessTokenClient.
func NewStatelessJWTProfileIntrospectionClient(client any) Client {
	switch c := client.(type) {
	case IntrospectionClient:
		return &decoratedIntrospectionClient{IntrospectionClient: c}
	case JWTProfileAccessTokenClient:
		return &decoratedJWTProfileAccessTokenClient{JWTProfileAccessTokenClient: c}
	default:
		return nil
	}
}

// NewSecurityEventTokenClient converts a type into a Client provided it implements the SecurityEventTokenClient and has
// an encryption algorithm. The signingAlg selects the issuer key, and empty means RS256.
func NewSecurityEventTokenClient(client any, signingAlg string) Client {
	switch c := client.(type) {
	case SecurityEventTokenClient:
		if c.GetSecurityEventTokenEncryptedResponseAlg() == "" {
			return nil
		}

		return &decoratedSecurityEventTokenClient{SecurityEventTokenClient: c, signingAlg: signingAlg}
	default:
		return nil
	}
}

// Client represents a client which can be used to sign, verify, encrypt, and decrypt JWT's.
type Client interface {
	// GetSigningKeyID returns the 'kid' of the key registered for signing the JWT, if any.
	GetSigningKeyID() (kid string)
	// GetSigningAlg returns the JWS 'alg' registered for signing the JWT.
	GetSigningAlg() (alg string)
	// GetEncryptionKeyID returns the 'kid' of the key registered for encrypting the JWT, if any. It is ignored when
	// GetEncryptionAlg returns no algorithm, as no encryption is performed.
	GetEncryptionKeyID() (kid string)
	// GetEncryptionAlg returns the JWE 'alg' registered for encrypting the JWT, if any.
	GetEncryptionAlg() (alg string)
	// GetEncryptionEnc returns the JWE 'enc' registered for encrypting the JWT, if any.
	GetEncryptionEnc() (enc string)

	// IsClientSigned returns true if the JWT is signed by the client rather than the issuer, so its signature is verified
	// with the keys of the client.
	IsClientSigned() (is bool)

	BaseClient
}

// BaseClient represents the base implementation for any JWT compatible client.
type BaseClient interface {
	// GetID returns the client ID.
	GetID() string

	// IsPublic returns true if the client is a public (non-confidential) client, which must not use symmetric signatures
	// or symmetric encryption.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#Signing
	// See: https://openid.net/specs/openid-connect-core-1_0.html#Encryption
	IsPublic() bool

	// GetClientSecretPlainText returns the ClientSecret as plaintext if available. The semantics of this function
	// return values are important.
	// If the client is not configured with a secret the return should be:
	//   - secret with value nil, ok with value false, and err with value of nil
	// If the client is configured with a secret but is hashed or otherwise not a plaintext value:
	//   - secret with value nil, ok with value true, and err with value of nil
	// If an error occurs retrieving the secret other than this:
	//   - secret with value nil, ok with value true, and err with value of the error
	// If the plaintext secret is successful:
	//   - secret with value of the bytes of the plaintext secret, ok with value true, and err with value of nil
	GetClientSecretPlainText() (secret []byte, ok bool, err error)

	// GetJSONWebKeys returns the JSON Web Key Set containing the public key used by the client to authenticate.
	GetJSONWebKeys() (jwks *jose.JSONWebKeySet)

	// GetJSONWebKeysURI returns the URL for lookup of JSON Web Key Set containing the
	// public key used by the client to authenticate.
	GetJSONWebKeysURI() (uri string)
}

// ExpiringClientSecretClient represents a client whose secret expires. A zero time means the secret does not expire,
// which RFC 7591 Section 3.2.1 also assigns to a 'client_secret_expires_at' of 0. A secret past its expiry is not used
// as key material.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1
type ExpiringClientSecretClient interface {
	// GetClientSecretExpiresAt returns the time the client secret expires, or the zero time when it does not expire.
	GetClientSecretExpiresAt() (expires time.Time)
}

// JARClient represents the implementation for any JWT Authorization Request compatible client.
type JARClient interface {
	// GetRequestObjectSigningKeyID returns the specific key identifier used to satisfy JWS requirements of the request
	// object specifications. If unspecified the other available parameters will be utilized to select an appropriate
	// key.
	GetRequestObjectSigningKeyID() (kid string)

	// GetRequestObjectSigningAlg is equivalent to the 'request_object_signing_alg' client metadata value which
	// determines the JWS alg algorithm that MUST be used for signing Request Objects sent to the OP. Request Objects
	// not signed with this algorithm MUST be rejected. The default, if omitted, is that any supported algorithm MAY
	// be used.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	GetRequestObjectSigningAlg() (alg string)

	// GetRequestObjectEncryptionKeyID returns the specific key identifier used to satisfy JWE requirements of the
	// request object specifications. If unspecified the other available parameters will be utilized to select an
	// appropriate key.
	GetRequestObjectEncryptionKeyID() (kid string)

	// GetRequestObjectEncryptionAlg is equivalent to the 'request_object_encryption_alg' client metadata value which
	// determines the JWE alg algorithm the RP is declaring that it may use for encrypting Request Objects sent to the
	// OP. The default, if omitted, is that the RP is not declaring whether it might encrypt any Request Objects.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	GetRequestObjectEncryptionAlg() (alg string)

	// GetRequestObjectEncryptionEnc is equivalent to the 'request_object_encryption_enc' client metadata value which
	// determines the JWE enc algorithm [JWA] the RP is declaring that it may use for encrypting Request Objects sent to
	// the OP. If request_object_encryption_alg is specified, the default request_object_encryption_enc value is
	// A128CBC-HS256. When request_object_encryption_enc is included, request_object_encryption_alg MUST also be
	// provided.
	GetRequestObjectEncryptionEnc() (enc string)

	BaseClient
}

type decoratedJARClient struct {
	JARClient
}

func (r *decoratedJARClient) GetSigningKeyID() (kid string) {
	return r.GetRequestObjectSigningKeyID()
}

func (r *decoratedJARClient) GetSigningAlg() (alg string) {
	return r.GetRequestObjectSigningAlg()
}

func (r *decoratedJARClient) GetEncryptionKeyID() (kid string) {
	return r.GetRequestObjectEncryptionKeyID()
}

func (r *decoratedJARClient) GetEncryptionAlg() (alg string) {
	return r.GetRequestObjectEncryptionAlg()
}

func (r *decoratedJARClient) GetEncryptionEnc() (enc string) {
	return r.GetRequestObjectEncryptionEnc()
}

func (r *decoratedJARClient) IsClientSigned() (is bool) {
	return true
}

// IDTokenClient is a client that provides ID Token related metadata.
type IDTokenClient interface {
	// GetIDTokenSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements of the ID
	// Token specifications. If unspecified the other available parameters will be utilized to select an appropriate
	// key.
	GetIDTokenSignedResponseKeyID() (kid string)

	// GetIDTokenSignedResponseAlg is equivalent to the 'id_token_signed_response_alg' client metadata value which
	// determines the JWS alg algorithm REQUIRED for signing the ID Token issued to this Client. The default, if
	// omitted, is RS256.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	GetIDTokenSignedResponseAlg() (alg string)

	// GetIDTokenEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements of the ID
	// Token specifications. If unspecified the other available parameters will be utilized to select an appropriate
	// key.
	GetIDTokenEncryptedResponseKeyID() (kid string)

	// GetIDTokenEncryptedResponseAlg is equivalent to the 'id_token_encrypted_response_alg' client metadata value which
	// determines the JWE alg algorithm [JWA] REQUIRED for encrypting the ID Token issued to this Client. If this is
	// requested, the response will be signed then encrypted, with the result being a Nested JWT, as defined in [JWT].
	// The default, if omitted, is that no encryption is performed.
	GetIDTokenEncryptedResponseAlg() (alg string)

	// GetIDTokenEncryptedResponseEnc is equivalent to the 'id_token_encrypted_response_enc' client metadata value which
	// determines the JWE enc algorithm [JWA] REQUIRED for encrypting the ID Token issued to this Client. If
	// id_token_encrypted_response_alg is specified, the default id_token_encrypted_response_enc value is A128CBC-HS256.
	// When id_token_encrypted_response_enc is included, id_token_encrypted_response_alg MUST also be provided.
	GetIDTokenEncryptedResponseEnc() (enc string)

	BaseClient
}

type decoratedIDTokenClient struct {
	IDTokenClient
}

func (r *decoratedIDTokenClient) GetSigningKeyID() (kid string) {
	return r.GetIDTokenSignedResponseKeyID()
}

func (r *decoratedIDTokenClient) GetSigningAlg() (alg string) {
	return r.GetIDTokenSignedResponseAlg()
}

func (r *decoratedIDTokenClient) GetEncryptionKeyID() (kid string) {
	return r.GetIDTokenEncryptedResponseKeyID()
}

func (r *decoratedIDTokenClient) GetEncryptionAlg() (alg string) {
	return r.GetIDTokenEncryptedResponseAlg()
}

func (r *decoratedIDTokenClient) GetEncryptionEnc() (enc string) {
	return r.GetIDTokenEncryptedResponseEnc()
}

func (r *decoratedIDTokenClient) IsClientSigned() (is bool) {
	return false
}

// JARMClient is a client that provides JWT Secured Authorization Response Mode (JARM) related metadata.
type JARMClient interface {
	// GetAuthorizationSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements of the
	// JWT-secured Authorization Response Method (JARM) specifications. If unspecified the other available parameters
	// will be utilized to select an appropriate key.
	GetAuthorizationSignedResponseKeyID() (kid string)

	// GetAuthorizationSignedResponseAlg is equivalent to the 'authorization_signed_response_alg' client metadata
	// value which determines the JWS [RFC7515] alg algorithm JWA [RFC7518] REQUIRED for signing authorization
	// responses. If this is specified, the response will be signed using JWS and the configured algorithm. The
	// algorithm none is not allowed. The default, if omitted, is RS256.
	GetAuthorizationSignedResponseAlg() (alg string)

	// GetAuthorizationEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements of
	// the JWT-secured Authorization Response Method (JARM) specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetAuthorizationEncryptedResponseKeyID() (kid string)

	// GetAuthorizationEncryptedResponseAlg is equivalent to the 'authorization_encrypted_response_alg' client metadata
	// value which determines the JWE [RFC7516] alg algorithm JWA [RFC7518] REQUIRED for encrypting authorization
	// responses. If both signing and encryption are requested, the response will be signed then encrypted, with the
	// result being a Nested JWT, as defined in JWT [RFC7519]. The default, if omitted, is that no encryption is
	// performed.
	GetAuthorizationEncryptedResponseAlg() (alg string)

	// GetAuthorizationEncryptedResponseEnc is equivalent to the 'authorization_encrypted_response_enc' client
	// metadata value which determines the JWE [RFC7516] enc algorithm JWA [RFC7518] REQUIRED for encrypting
	// authorization responses. If authorization_encrypted_response_alg is specified, the default for this value is
	// A128CBC-HS256. When authorization_encrypted_response_enc is included, authorization_encrypted_response_alg MUST
	// also be provided.
	GetAuthorizationEncryptedResponseEnc() (alg string)

	BaseClient
}

type decoratedJARMClient struct {
	JARMClient
}

func (r *decoratedJARMClient) GetSigningKeyID() (kid string) {
	return r.GetAuthorizationSignedResponseKeyID()
}

func (r *decoratedJARMClient) GetSigningAlg() (alg string) {
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not one. A
	// JARM response is signed with RS256 when the client registered no algorithm, as the specification requires.
	return cmp.Or(r.GetAuthorizationSignedResponseAlg(), string(jose.RS256))
}

func (r *decoratedJARMClient) GetEncryptionKeyID() (kid string) {
	return r.GetAuthorizationEncryptedResponseKeyID()
}

func (r *decoratedJARMClient) GetEncryptionAlg() (alg string) {
	return r.GetAuthorizationEncryptedResponseAlg()
}

func (r *decoratedJARMClient) GetEncryptionEnc() (enc string) {
	return r.GetAuthorizationEncryptedResponseEnc()
}

func (r *decoratedJARMClient) IsClientSigned() (is bool) {
	return false
}

// UserInfoClient is a client that provides UserInfo response related metadata.
type UserInfoClient interface {
	// GetUserinfoSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements of the User
	// Info specifications. If unspecified the other available parameters will be utilized to select an appropriate
	// key.
	GetUserinfoSignedResponseKeyID() (kid string)

	// GetUserinfoSignedResponseAlg is equivalent to the 'userinfo_signed_response_alg' client metadata value which
	// determines the JWS alg algorithm [JWA] REQUIRED for signing UserInfo Responses. If this is specified, the
	// response will be JWT [JWT] serialized, and signed using JWS. The default, if omitted, is for the UserInfo
	// Response to return the Claims as a UTF-8 [RFC3629] encoded JSON object using the application/json content-type.
	GetUserinfoSignedResponseAlg() (alg string)

	// GetUserinfoEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements of the
	// User Info specifications. If unspecified the other available parameters will be utilized to select an appropriate
	// key.
	GetUserinfoEncryptedResponseKeyID() (kid string)

	// GetUserinfoEncryptedResponseAlg is equivalent to the 'userinfo_encrypted_response_alg' client metadata value
	// which determines the JWE alg algorithm [JWA] REQUIRED for encrypting the ID Token issued to this Client. If
	// this is requested, the response will be signed then encrypted, with the result being a Nested JWT, as defined in
	// [JWT]. The default, if omitted, is that no encryption is performed.
	GetUserinfoEncryptedResponseAlg() (alg string)

	// GetUserinfoEncryptedResponseEnc is equivalent to the 'userinfo_encrypted_response_enc' client metadata value
	// which determines the JWE enc algorithm [JWA] REQUIRED for encrypting UserInfo Responses. If
	// userinfo_encrypted_response_alg is specified, the default userinfo_encrypted_response_enc value is A128CBC-HS256.
	// When userinfo_encrypted_response_enc is included, userinfo_encrypted_response_alg MUST also be provided.
	GetUserinfoEncryptedResponseEnc() (enc string)

	BaseClient
}

type decoratedUserInfoClient struct {
	UserInfoClient
}

func (r *decoratedUserInfoClient) GetSigningKeyID() (kid string) {
	return r.GetUserinfoSignedResponseKeyID()
}

func (r *decoratedUserInfoClient) GetSigningAlg() (alg string) {
	return r.GetUserinfoSignedResponseAlg()
}

func (r *decoratedUserInfoClient) GetEncryptionKeyID() (kid string) {
	return r.GetUserinfoEncryptedResponseKeyID()
}

func (r *decoratedUserInfoClient) GetEncryptionAlg() (alg string) {
	return r.GetUserinfoEncryptedResponseAlg()
}

func (r *decoratedUserInfoClient) GetEncryptionEnc() (enc string) {
	return r.GetUserinfoEncryptedResponseEnc()
}

func (r *decoratedUserInfoClient) IsClientSigned() (is bool) {
	return false
}

// JWTProfileAccessTokenClient is a client that provides JWT Profile for OAuth 2.0 Access Tokens (RFC 9068) related metadata.
type JWTProfileAccessTokenClient interface {
	// GetAccessTokenSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements for
	// JWT Profile for OAuth 2.0 Access Tokens specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetAccessTokenSignedResponseKeyID() (kid string)

	// GetAccessTokenSignedResponseAlg determines the JWS [RFC7515] algorithm (alg value) as defined in JWA [RFC7518]
	// for signing JWT Profile Access Token responses. If this is specified, the response will be signed using JWS and
	// the configured algorithm. The default, if omitted, is none; i.e. unsigned responses unless the
	// GetEnableJWTProfileOAuthAccessTokens receiver returns true in which case the default is RS256.
	GetAccessTokenSignedResponseAlg() (alg string)

	// GetAccessTokenEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements for
	// JWT Profile for OAuth 2.0 Access Tokens specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetAccessTokenEncryptedResponseKeyID() (kid string)

	// GetAccessTokenEncryptedResponseAlg determines the JWE algorithm (alg value) for content key encryption of access
	// token responses. The default, if omitted, is that no encryption is performed.
	GetAccessTokenEncryptedResponseAlg() (alg string)

	// GetAccessTokenEncryptedResponseEnc determines the JWE [RFC7516] algorithm (enc value) as defined in JWA [RFC7518]
	// for content encryption of access token responses. The default, if omitted, is A128CBC-HS256. Note: This parameter
	// MUST NOT be specified without setting access_token_encrypted_response_alg.
	GetAccessTokenEncryptedResponseEnc() (alg string)

	// GetEnableJWTProfileOAuthAccessTokens indicates this client should or should not issue JWT Profile Access Tokens.
	GetEnableJWTProfileOAuthAccessTokens() (enforce bool)

	BaseClient
}

type decoratedJWTProfileAccessTokenClient struct {
	JWTProfileAccessTokenClient
}

func (r *decoratedJWTProfileAccessTokenClient) GetSigningKeyID() (kid string) {
	return r.GetAccessTokenSignedResponseKeyID()
}

func (r *decoratedJWTProfileAccessTokenClient) GetSigningAlg() (alg string) {
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not one.
	// An access token is signed with RS256 when the client registered no algorithm, as RFC 9068 requires its support.
	return cmp.Or(r.GetAccessTokenSignedResponseAlg(), string(jose.RS256))
}

func (r *decoratedJWTProfileAccessTokenClient) GetEncryptionKeyID() (kid string) {
	return r.GetAccessTokenEncryptedResponseKeyID()
}

func (r *decoratedJWTProfileAccessTokenClient) GetEncryptionAlg() (alg string) {
	return r.GetAccessTokenEncryptedResponseAlg()
}

func (r *decoratedJWTProfileAccessTokenClient) GetEncryptionEnc() (enc string) {
	return r.GetAccessTokenEncryptedResponseEnc()
}

func (r *decoratedJWTProfileAccessTokenClient) IsClientSigned() (is bool) {
	return false
}

// IntrospectionClient is a client that provides token introspection response related metadata.
type IntrospectionClient interface {
	// GetIntrospectionSignedResponseKeyID returns the specific key identifier used to satisfy JWS requirements for
	// OAuth 2.0 JWT introspection response specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetIntrospectionSignedResponseKeyID() (kid string)

	// GetIntrospectionSignedResponseAlg is equivalent to the 'introspection_signed_response_alg' client metadata
	// value which determines the JWS [RFC7515] algorithm (alg value) as defined in JWA [RFC7518] for signing
	// introspection responses. If this is specified, the response will be signed using JWS and the configured
	// algorithm. The default, if omitted, is RS256.
	GetIntrospectionSignedResponseAlg() (alg string)

	// GetIntrospectionEncryptedResponseKeyID returns the specific key identifier used to satisfy JWE requirements for
	// OAuth 2.0 JWT introspection response specifications. If unspecified the other available parameters will be
	// utilized to select an appropriate key.
	GetIntrospectionEncryptedResponseKeyID() (kid string)

	// GetIntrospectionEncryptedResponseAlg is equivalent to the 'introspection_encrypted_response_alg' client metadata
	// value which determines the JWE algorithm (alg value) for content key encryption. The default, if omitted, is that
	// no encryption is performed.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9701#section-6
	GetIntrospectionEncryptedResponseAlg() (alg string)

	// GetIntrospectionEncryptedResponseEnc is equivalent to the 'introspection_encrypted_response_enc' client metadata
	// value which determines the  JWE [RFC7516] algorithm (enc value) as defined in JWA [RFC7518] for content
	// encryption of introspection responses. The default, if omitted, is A128CBC-HS256. Note: This parameter MUST NOT
	// be specified without setting introspection_encrypted_response_alg.
	GetIntrospectionEncryptedResponseEnc() (enc string)

	BaseClient
}

type decoratedIntrospectionClient struct {
	IntrospectionClient
}

func (r *decoratedIntrospectionClient) GetSigningKeyID() (kid string) {
	return r.GetIntrospectionSignedResponseKeyID()
}

func (r *decoratedIntrospectionClient) GetSigningAlg() (alg string) {
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not one.
	// An introspection response is signed with RS256 when the client registered no algorithm, as RFC 9701 requires.
	return cmp.Or(r.GetIntrospectionSignedResponseAlg(), string(jose.RS256))
}

func (r *decoratedIntrospectionClient) GetEncryptionKeyID() (kid string) {
	return r.GetIntrospectionEncryptedResponseKeyID()
}

func (r *decoratedIntrospectionClient) GetEncryptionAlg() (alg string) {
	return r.GetIntrospectionEncryptedResponseAlg()
}

func (r *decoratedIntrospectionClient) GetEncryptionEnc() (enc string) {
	return r.GetIntrospectionEncryptedResponseEnc()
}

func (r *decoratedIntrospectionClient) IsClientSigned() (is bool) {
	return false
}

// SecurityEventTokenClient is a client that provides Security Event Token related metadata.
//
// See: https://www.rfc-editor.org/rfc/rfc8417.html#section-5.1
type SecurityEventTokenClient interface {
	// GetSecurityEventTokenEncryptedResponseKeyID is equivalent to the 'security_event_token_encrypted_response_kid'
	// client metadata value which is the specific key identifier used to satisfy JWE requirements for Security Event
	// Tokens. If unspecified the other available parameters will be utilized to select an appropriate key.
	GetSecurityEventTokenEncryptedResponseKeyID() (kid string)

	// GetSecurityEventTokenEncryptedResponseAlg is equivalent to the 'security_event_token_encrypted_response_alg'
	// client metadata value which determines the JWE [RFC7516] algorithm (alg value) as defined in JWA [RFC7518] for
	// content key encryption of Security Event Tokens. The default, if omitted, is that no encryption is performed.
	GetSecurityEventTokenEncryptedResponseAlg() (alg string)

	// GetSecurityEventTokenEncryptedResponseEnc is equivalent to the 'security_event_token_encrypted_response_enc'
	// client metadata value which determines the JWE [RFC7516] algorithm (enc value) as defined in JWA [RFC7518] for
	// content encryption of Security Event Tokens. The default, if omitted, is A128CBC-HS256. Note: This parameter
	// has no effect without setting security_event_token_encrypted_response_alg.
	GetSecurityEventTokenEncryptedResponseEnc() (enc string)

	BaseClient
}

type decoratedSecurityEventTokenClient struct {
	SecurityEventTokenClient

	signingAlg string
}

func (r *decoratedSecurityEventTokenClient) GetSigningKeyID() (kid string) {
	return ""
}

func (r *decoratedSecurityEventTokenClient) GetSigningAlg() (alg string) {
	// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used, and RSASSA-PKCS1-v1_5 is not one. A
	// security event token is signed with RS256 when no algorithm is configured.
	return cmp.Or(r.signingAlg, string(jose.RS256))
}

func (r *decoratedSecurityEventTokenClient) GetEncryptionKeyID() (kid string) {
	return r.GetSecurityEventTokenEncryptedResponseKeyID()
}

func (r *decoratedSecurityEventTokenClient) GetEncryptionAlg() (alg string) {
	return r.GetSecurityEventTokenEncryptedResponseAlg()
}

func (r *decoratedSecurityEventTokenClient) GetEncryptionEnc() (enc string) {
	return r.GetSecurityEventTokenEncryptedResponseEnc()
}

func (r *decoratedSecurityEventTokenClient) IsClientSigned() (is bool) {
	return false
}

func isClientSecretExpired(client BaseClient) bool {
	var inner any = client

unwrap:
	for {
		switch c := inner.(type) {
		case *decoratedJARClient:
			inner = c.JARClient
		case *decoratedIDTokenClient:
			inner = c.IDTokenClient
		case *decoratedJARMClient:
			inner = c.JARMClient
		case *decoratedUserInfoClient:
			inner = c.UserInfoClient
		case *decoratedJWTProfileAccessTokenClient:
			inner = c.JWTProfileAccessTokenClient
		case *decoratedIntrospectionClient:
			inner = c.IntrospectionClient
		case *decoratedSecurityEventTokenClient:
			inner = c.SecurityEventTokenClient
		default:
			break unwrap
		}
	}

	expiring, ok := inner.(ExpiringClientSecretClient)
	if !ok {
		return false
	}

	expires := expiring.GetClientSecretExpiresAt()

	// ASVS v5.0.0-13.3.4: Secrets expire. A client secret past its expiry is not used as a key.
	return !expires.IsZero() && !expires.After(time.Now())
}
