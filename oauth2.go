// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/text/language"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// TokenUse is an alias of TokenType used as a token type hint.
type TokenUse = TokenType

// TokenType identifies a kind of token or code.
type TokenType string

// GrantType is an OAuth 2.0 grant type.
type GrantType string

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

// Provider is an interface that enables you to write OAuth2 handlers with only a few lines of code.
// Check Fosite for an implementation of this interface.
type Provider interface {
	// NewAuthorizeRequest returns an AuthorizeRequest.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.2
	NewAuthorizeRequest(ctx context.Context, r *http.Request) (requester AuthorizeRequester, err error)

	// NewAuthorizeResponse iterates through all response type handlers and returns their result or
	// ErrUnsupportedResponseType if none of the handlers were able to handle it.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.1
	NewAuthorizeResponse(ctx context.Context, request AuthorizeRequester, session Session) (responder AuthorizeResponder, err error)

	// WriteAuthorizeError returns the error codes to the redirection endpoint or shows the error to the user, if no valid
	// redirect uri was given.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.2
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
	WriteAuthorizeError(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, err error)

	// WriteAuthorizeResponse persists the AuthorizeSession in the store and redirects the user agent to the provided
	// redirect url or returns an error if storage failed.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.2
	WriteAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, response AuthorizeResponder)

	// NewAccessRequest creates a new access request object and validates
	// various parameters.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc6749#section-3.2 (everything)
	// * https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1 (everything)
	//
	// Furthermore the registered handlers should implement their specs accordingly.
	NewAccessRequest(ctx context.Context, r *http.Request, session Session) (requester AccessRequester, err error)

	// NewAccessResponse creates a new access response and validates that access_token and token_type are set.
	//
	// The following specs must be considered in any implementation of this method:
	// https://datatracker.ietf.org/doc/html/rfc6749#section-5.1
	NewAccessResponse(ctx context.Context, request AccessRequester) (responder AccessResponder, err error)

	// WriteAccessError writes an access request error response.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc6749#section-5.2 (everything).
	WriteAccessError(ctx context.Context, rw http.ResponseWriter, request AccessRequester, err error)

	// WriteAccessResponse writes the access response.
	//
	// The following specs must be considered in any implementation of this method:
	// https://datatracker.ietf.org/doc/html/rfc6749#section-5.1
	WriteAccessResponse(ctx context.Context, rw http.ResponseWriter, request AccessRequester, response AccessResponder)

	// NewRevocationRequest handles incoming token revocation requests and validates various parameters.
	//
	// The following specs must be considered in any implementation of this method:
	// https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
	NewRevocationRequest(ctx context.Context, r *http.Request) (err error)

	// WriteRevocationResponse writes the revoke response.
	//
	// The following specs must be considered in any implementation of this method:
	// https://datatracker.ietf.org/doc/html/rfc7009#section-2.2
	WriteRevocationResponse(ctx context.Context, rw http.ResponseWriter, err error)

	// IntrospectToken returns token metadata, if the token is valid. Tokens generated by the authorization endpoint,
	// such as the authorization code, can not be introspected. IntrospectionServerFailure tells an error which is a
	// failure of the server or a rate limit apart from one rejecting the token.
	IntrospectToken(ctx context.Context, token string, tokenUse TokenUse, session Session, scope ...string) (actualTokenUse TokenUse, requester AccessRequester, err error)

	// NewIntrospectionRequest initiates token introspection.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.1
	NewIntrospectionRequest(ctx context.Context, r *http.Request, session Session) (responder IntrospectionResponder, err error)

	// WriteIntrospectionError responds with an error if token introspection failed. r is the request being answered
	// and may be nil. A request which included no access token is answered with HTTP 401 and the 'WWW-Authenticate'
	// challenge alone, without a body (RFC 6750 Section 3.1).
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.3
	WriteIntrospectionError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error)

	// WriteIntrospectionResponse responds with token metadata discovered by token introspection.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.2
	WriteIntrospectionResponse(ctx context.Context, rw http.ResponseWriter, response IntrospectionResponder)

	// WriteBearerAuthorizationChallenge sets the 'WWW-Authenticate' challenge, and the 'DPoP-Nonce' header for a nonce
	// challenge, for an endpoint acting as an OAuth 2.0 protected resource, and returns the error with its status
	// corrected for that context. The caller writes the response body.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://www.rfc-editor.org/rfc/rfc6750#section-3
	// * https://www.rfc-editor.org/rfc/rfc9449#section-7.1
	// * https://www.rfc-editor.org/rfc/rfc9449#section-7.2
	// * https://www.rfc-editor.org/rfc/rfc9470#section-3
	WriteBearerAuthorizationChallenge(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) (rfc *RFC6749Error)

	// WriteSSFConfiguration writes the Transmitter Configuration Metadata, or a 'server_error' for metadata that
	// ValidateSSFConfiguration refuses.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.2.3
	WriteSSFConfiguration(ctx context.Context, rw http.ResponseWriter, configuration *SSFConfiguration)

	// ValidateSSFConfiguration returns an error for Transmitter Configuration Metadata that must not be published.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-7.1
	ValidateSSFConfiguration(ctx context.Context, configuration *SSFConfiguration) (err error)

	// NewPushedAuthorizeRequest validates the request and produces an AuthorizeRequester object that can be stored.
	NewPushedAuthorizeRequest(ctx context.Context, r *http.Request) (requester AuthorizeRequester, err error)

	// NewPushedAuthorizeResponse executes the handlers and builds the response.
	NewPushedAuthorizeResponse(ctx context.Context, request AuthorizeRequester, session Session) (responder PushedAuthorizeResponder, err error)

	// WritePushedAuthorizeResponse writes the PAR response.
	WritePushedAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, responder PushedAuthorizeResponder)

	// WritePushedAuthorizeError writes the PAR error.
	WritePushedAuthorizeError(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, err error)

	// NewRFC862DeviceAuthorizeRequest validate the OAuth 2.0 Device Authorization Flow Request
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.1
	NewRFC862DeviceAuthorizeRequest(ctx context.Context, r *http.Request) (requester DeviceAuthorizeRequester, err error)

	// NewRFC862DeviceAuthorizeResponse persists the DeviceCodeSession and UserCodeSession in the store
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.2
	NewRFC862DeviceAuthorizeResponse(ctx context.Context, request DeviceAuthorizeRequester, session Session) (responder DeviceAuthorizeResponder, err error)

	// WriteRFC862DeviceAuthorizeResponse return to the user both codes and some configuration information in a JSON
	// formatted manner
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.2
	WriteRFC862DeviceAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request DeviceAuthorizeRequester, response DeviceAuthorizeResponder)

	// WriteRFC8628UserAuthorizeResponse returns the device grant user verification result in a JSON formatted manner.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	WriteRFC8628UserAuthorizeResponse(cxt context.Context, rw http.ResponseWriter, request DeviceAuthorizeRequester, response DeviceUserAuthorizeResponder)

	// WriteRFC8628UserAuthorizeError returns the device grant user verification error in a JSON formatted manner.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	WriteRFC8628UserAuthorizeError(_ context.Context, rw http.ResponseWriter, request DeviceAuthorizeRequester, err error)

	// NewRFC8628UserAuthorizeRequest validate the OAuth 2.0 Device Authorization Flow - User interaction Request
	//
	// The session is the session the stored device authorization request is hydrated into and must not be nil.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	NewRFC8628UserAuthorizeRequest(ctx context.Context, r *http.Request, session Session) (requester DeviceAuthorizeRequester, err error)

	// NewRFC8628UserAuthorizeResponse replaces the session of the device authorization request with the given session
	// and returns the response of the user authorization handlers.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	NewRFC8628UserAuthorizeResponse(ctx context.Context, request DeviceAuthorizeRequester, session Session) (responder DeviceUserAuthorizeResponder, err error)

	// NewBackChannelAuthenticationRequest parses and validates an OpenID Connect CIBA authentication request at the
	// backchannel authentication endpoint. The session is set on the returned requester.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	NewBackChannelAuthenticationRequest(ctx context.Context, r *http.Request, session Session) (requester BackChannelAuthenticationRequester, err error)

	// NewBackChannelAuthenticationResponse runs the backchannel authentication endpoint handlers, which issue and
	// persist the 'auth_req_id'. The application must resolve the end-user and set the session subject first.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
	NewBackChannelAuthenticationResponse(ctx context.Context, request BackChannelAuthenticationRequester) (response BackChannelAuthenticationResponder, err error)

	// WriteBackChannelAuthenticationResponse writes the successful authentication request acknowledgement.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
	WriteBackChannelAuthenticationResponse(ctx context.Context, rw http.ResponseWriter, request BackChannelAuthenticationRequester, response BackChannelAuthenticationResponder)

	// WriteBackChannelAuthenticationError writes an authentication error response: 401 with the client authentication
	// challenge for invalid_client, 403 for access_denied, and the status of the error otherwise.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.13
	WriteBackChannelAuthenticationError(ctx context.Context, rw http.ResponseWriter, request BackChannelAuthenticationRequester, err error)

	// NewBackChannelAuthenticationDecisionRequest loads the pending CIBA authentication request with the given request
	// ID so the application can show it to the end user. It errors when the request is unknown, decided or expired; an
	// expired request is returned with the error, for ExpireBackChannelAuthentication.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
	NewBackChannelAuthenticationDecisionRequest(ctx context.Context, requestID string, session Session) (request BackChannelAuthenticationRequester, err error)

	// ApproveBackChannelAuthentication records the end user's approval of the CIBA authentication request. The session
	// replaces the stored session and must carry the subject set when the request was made.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
	ApproveBackChannelAuthentication(ctx context.Context, request BackChannelAuthenticationRequester, session Session) (result *BackChannelAuthenticationDecisionResult, err error)

	// DenyBackChannelAuthentication records the end user's denial of the CIBA authentication request.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
	DenyBackChannelAuthentication(ctx context.Context, request BackChannelAuthenticationRequester) (result *BackChannelAuthenticationDecisionResult, err error)

	// FailBackChannelAuthentication records that the CIBA authentication request failed for the given cause.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.12
	FailBackChannelAuthentication(ctx context.Context, request BackChannelAuthenticationRequester, cause string) (result *BackChannelAuthenticationDecisionResult, err error)

	// ExpireBackChannelAuthentication sends the 'expired_token' push error notification for an expired CIBA
	// authentication request of a push client.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.12
	ExpireBackChannelAuthentication(ctx context.Context, request BackChannelAuthenticationRequester) (result *BackChannelAuthenticationDecisionResult, err error)

	// NewRFC7591ClientRegistrationRequest validates the request and produces a ClientRegistrationRequester.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7591#section-3.1 (everything MUST be implemented).
	NewRFC7591ClientRegistrationRequest(ctx context.Context, r *http.Request) (requester ClientRegistrationRequester, err error)

	// NewRFC7591ClientRegistrationResponse executes the configured client registration endpoint handlers and builds
	// the response.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1 (everything MUST be implemented).
	NewRFC7591ClientRegistrationResponse(ctx context.Context, requester ClientRegistrationRequester) (responder ClientRegistrationResponder, err error)

	// WriteRFC7591ClientRegistrationResponse writes the client registration response with a 201 (Created) status.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1 (everything MUST be implemented).
	WriteRFC7591ClientRegistrationResponse(ctx context.Context, rw http.ResponseWriter, requester ClientRegistrationRequester, responder ClientRegistrationResponder)

	// WriteRFC7591ClientRegistrationError writes a client registration endpoint error response. r is the request
	// being answered and may be nil. A request which included no access token is answered with HTTP 401 and the
	// 'WWW-Authenticate' challenge alone, without a body (RFC 6750 Section 3.1).
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2 (everything MUST be implemented).
	WriteRFC7591ClientRegistrationError(ctx context.Context, rw http.ResponseWriter, r *http.Request, requester ClientRegistrationRequester, err error)

	// NewRFC7592ClientConfigurationRequest validates the request and produces a ClientConfigurationRequester.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7592#section-2 (everything MUST be implemented).
	NewRFC7592ClientConfigurationRequest(ctx context.Context, r *http.Request) (requester ClientConfigurationRequester, err error)

	// NewRFC7592ClientConfigurationResponse executes the configured client configuration endpoint handlers and
	// builds the response.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7592#section-2 (everything MUST be implemented).
	NewRFC7592ClientConfigurationResponse(ctx context.Context, requester ClientConfigurationRequester) (responder ClientConfigurationResponder, err error)

	// WriteRFC7592ClientConfigurationResponse writes the client configuration response. A 204 (No Content) status,
	// written for a successful DELETE, carries no body.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7592#section-2.3 (everything MUST be implemented)
	// * https://datatracker.ietf.org/doc/html/rfc7592#section-3 (everything MUST be implemented).
	WriteRFC7592ClientConfigurationResponse(ctx context.Context, rw http.ResponseWriter, requester ClientConfigurationRequester, responder ClientConfigurationResponder)

	// WriteRFC7592ClientConfigurationError writes a client configuration endpoint error response, mapping to the
	// status codes described in RFC 7592 Section 2: 401 (with a 'WWW-Authenticate: Bearer' header) for a
	// missing or invalid registration access token or a client that does not exist, and 405 for an unsupported method.
	// r is the request being answered and may be nil. A request which included no access token is answered with HTTP
	// 401 and the challenge alone, without a body (RFC 6750 Section 3.1).
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc7592#section-2 (everything MUST be implemented).
	WriteRFC7592ClientConfigurationError(ctx context.Context, rw http.ResponseWriter, r *http.Request, requester ClientConfigurationRequester, err error)

	// NewRPInitiatedLogoutRequest parses and validates a request to the OpenID Connect end session endpoint. It does
	// not authenticate the client, end any session, or write a response; on error the returned requester carries no
	// post logout redirect URI.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout (everything MUST be implemented)
	// * https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ValidationAndErrorHandling (everything MUST be implemented).
	NewRPInitiatedLogoutRequest(ctx context.Context, r *http.Request) (requester RPInitiatedLogoutRequester, err error)

	// NewUserinfoRequest parses and validates a request to the OpenID Connect UserInfo endpoint, resolving the Access
	// Token presented and the client it was issued to. The returned requester is never nil.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-core-1_0.html#UserInfoRequest (everything MUST be implemented)
	// * https://www.rfc-editor.org/rfc/rfc6750#section-2 (everything MUST be implemented).
	NewUserinfoRequest(ctx context.Context, r *http.Request, session Session) (requester UserinfoRequester, err error)

	// WriteUserinfoError writes a UserInfo endpoint error response.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-core-1_0.html#UserInfoError (everything MUST be implemented)
	// * https://www.rfc-editor.org/rfc/rfc6750#section-3 (everything MUST be implemented).
	WriteUserinfoError(ctx context.Context, rw http.ResponseWriter, requester UserinfoRequester, err error)

	// WriteUserinfoResponse writes the UserInfo Response as JSON or, as the client registered, as a signed and/or
	// encrypted JWT.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse (everything MUST be implemented).
	WriteUserinfoResponse(ctx context.Context, rw http.ResponseWriter, requester UserinfoRequester, claims *UserinfoClaims)

	// SendBackChannelLogout delivers a Logout Token to each client supplied by the requester. Delivery is best effort:
	// a result is returned for every client, in the order supplied, and only whole-operation failures are returned as
	// err.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken (everything MUST be implemented)
	// * https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRequest (everything MUST be implemented).
	SendBackChannelLogout(ctx context.Context, requester BackChannelLogoutRequester) (results []BackChannelLogoutResult, err error)

	// BuildFrontChannelLogout returns the front-channel logout URI of each client supplied by the requester, for the
	// caller to render as the source of an iframe. A result is returned for every client, in the order supplied. The
	// 'iss' and 'sid' query parameters are added, together, for a client which requires them.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout (everything MUST be implemented)
	// * https://openid.net/specs/openid-connect-frontchannel-1_0.html#OPLogout (everything MUST be implemented).
	BuildFrontChannelLogout(ctx context.Context, requester FrontChannelLogoutRequester) (results []FrontChannelLogoutResult)

	// WriteCheckSessionIFrame writes the OP iframe page served at the check_session_iframe URL.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-session-1_0.html#OPiframe (everything MUST be implemented).
	WriteCheckSessionIFrame(ctx context.Context, rw http.ResponseWriter, data CheckSessionIFrameData)

	// ValidateCheckSessionOrigin returns nil when the origin is the origin of one of the redirect URIs of the client,
	// for the check_session_iframe to reject messages from any other origin.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-session-1_0.html#OPiframe (everything MUST be implemented)
	// * https://openid.net/specs/openid-connect-session-1_0.html#Security (everything MUST be implemented).
	ValidateCheckSessionOrigin(ctx context.Context, clientID, origin string) (err error)

	// GenerateSecurityEventToken returns a signed Security Event Token carrying the event for the subject, issued by
	// and addressed to the audience of the stream, and the 'jti' it used. An empty jti generates one. A retry of the
	// same event should reuse the same 'jti', which is also the key of a poll response and of an acknowledgement. It
	// does not deliver the token.
	//
	// The client that owns the stream is loaded from the store, and a stream with no owner or one that does not load
	// is ErrServerError. The token is a JWE nesting the signed Security Event Token when the owner configures
	// 'security_event_token_encrypted_response_alg', and a token that is not a JWE is then ErrServerError.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://www.rfc-editor.org/rfc/rfc8417.html#section-2 (everything MUST be implemented)
	// * https://www.rfc-editor.org/rfc/rfc8417.html#section-5.1 (everything MUST be implemented).
	GenerateSecurityEventToken(ctx context.Context, stream *SSFStream, subject *jwt.SubjectIdentifier, event jwt.SecurityEvent, jti, txn string) (token, usedJTI string, err error)

	// PushSecurityEventToken makes one RFC 8935 push attempt of the Security Event Token to the delivery endpoint and
	// returns a typed outcome. It never retries and never follows redirects, and refuses an endpoint the
	// SSFEndpointValidator does not permit for the client.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8935.html
	PushSecurityEventToken(ctx context.Context, client Client, delivery SSFDelivery, token string) (result SSFPushResult)

	// PushSecurityEventTokenToStream makes one RFC 8935 push attempt on a stream of the client after reading its
	// status again. Only a stream-updated event is sent on a stream that is not enabled: any other token is reported
	// with ErrSSFStreamPaused, to be held, or ErrSSFStreamDisabled, to be dropped.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2.1
	PushSecurityEventTokenToStream(ctx context.Context, client Client, streamID, eventType, token string) (result SSFPushResult)

	// NewSSFStreamRequest authorizes a request to the Shared Signals Framework stream configuration endpoint and
	// decodes its body. The session must implement DPoPBoundSession and MTLSBoundSession.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
	NewSSFStreamRequest(ctx context.Context, r *http.Request, session Session) (requester SSFStreamRequester, err error)

	// NewSSFStreamResponse creates, reads, lists, updates, replaces or deletes the streams of the requesting client.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1
	NewSSFStreamResponse(ctx context.Context, requester SSFStreamRequester) (responder SSFStreamResponder, err error)

	// ReconcileSSFStream applies the current stream policy of the client to the 'events_supported' and
	// 'events_delivered' of its stored stream, which a stream configuration update otherwise leaves alone, and returns
	// the stream as it now stands. It is called by the application after it changes the policy of a client.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.1.3
	ReconcileSSFStream(ctx context.Context, client Client, streamID string) (stream *SSFStream, err error)

	// WriteSSFStreamResponse writes the stream configuration response.
	WriteSSFStreamResponse(ctx context.Context, rw http.ResponseWriter, requester SSFStreamRequester, responder SSFStreamResponder)

	// WriteSSFError writes a stream endpoint error, with the bearer challenge for a rejected credential.
	WriteSSFError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error)

	// NewSSFStreamStatusRequest authorizes a request to the Shared Signals Framework stream status endpoint and decodes
	// its body. The session must implement DPoPBoundSession and MTLSBoundSession.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2
	NewSSFStreamStatusRequest(ctx context.Context, r *http.Request, session Session) (requester SSFStreamStatusRequester, err error)

	// NewSSFStreamStatusResponse reads or updates the status of a stream of the requesting client. An update the
	// SSFStreamPolicy defers with ErrSSFStreamUpdatePending is answered with 202 and the stored status.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.2
	NewSSFStreamStatusResponse(ctx context.Context, requester SSFStreamStatusRequester) (responder SSFStreamResponder, err error)

	// WriteSSFStreamStatusResponse writes the stream status response.
	WriteSSFStreamStatusResponse(ctx context.Context, rw http.ResponseWriter, requester SSFStreamStatusRequester, responder SSFStreamResponder)

	// HandleSSFVerificationRequest authorizes a Shared Signals Framework verification request and hands it to the
	// configured SSFVerificationHandler. The application writes 204 on nil and uses WriteSSFError otherwise.
	//
	// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-8.1.4
	HandleSSFVerificationRequest(ctx context.Context, r *http.Request, session Session) (err error)

	// NewSSFPollRequest authorizes an RFC 8936 poll request for the poll stream of the requesting client and parses its
	// body. The session must implement DPoPBoundSession and MTLSBoundSession.
	//
	// The provider does not long poll: when the request does not set 'returnImmediately' and no SET is available, the
	// application delays its response until one is or until its timeout elapses (RFC 8936 Section 2.5).
	//
	// See: https://www.rfc-editor.org/rfc/rfc8936.html#section-2.2
	// See: https://www.rfc-editor.org/rfc/rfc8936.html#section-2.5
	NewSSFPollRequest(ctx context.Context, r *http.Request, session Session, streamID string) (request *SSFPollRequest, err error)

	// WriteSSFPollResponse writes the poll response of SETs keyed by 'jti'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8936.html#section-2.3
	WriteSSFPollResponse(ctx context.Context, rw http.ResponseWriter, sets map[string]string, moreAvailable bool)

	// WriteSSFPollError writes a poll endpoint error with the RFC 8936 Section 2.6 'err' and 'description' members,
	// and the bearer challenge for a rejected credential.
	WriteSSFPollError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error)

	// RequireRedirectURIPushedAuthorizationRequest determines if the 'redirect_uri' parameter is required in a Pushed
	// Authorization Request, being when either the provider-wide option or the client's own policy is set.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
	RequireRedirectURIPushedAuthorizationRequest(ctx context.Context, client Client) (require bool)

	// RequestObjectAudienceAndLifetime determines if a Request Object must contain the 'aud', 'nbf' and 'exp' claims,
	// and the lifetime bounding them, from the provider-wide options and the client's own policy.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3.1
	RequestObjectAudienceAndLifetime(ctx context.Context, client JARClient) (require bool, lifetime time.Duration)

	// DisableRefreshTokenRotation determines if the refresh token grant keeps the presented refresh token, being when
	// either the provider-wide option or the client's own policy is set.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	DisableRefreshTokenRotation(ctx context.Context, client Client) (disable bool)

	// NewOAuth2AuthorizationServerMetadata builds the OAuth 2.0 Authorization Server Metadata document from the
	// registered handlers and the configuration, omitting every extension whose feature is disabled.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc8414#section-2 (everything MUST be implemented).
	NewOAuth2AuthorizationServerMetadata(ctx context.Context) (metadata *OAuth2AuthorizationServerMetadata, err error)

	// NewOpenIDConnectProviderMetadata builds the OpenID Provider Metadata document from the OAuth 2.0 Authorization
	// Server Metadata, the registered handlers and the configuration, omitting every extension whose feature is
	// disabled. It returns ErrDiscoveryOpenIDConnectNotRegistered when no OpenID Connect handler is registered.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata (everything MUST be implemented).
	NewOpenIDConnectProviderMetadata(ctx context.Context) (metadata *OpenIDConnectProviderMetadata, err error)

	// WriteDiscoveryResponse writes a discovery metadata document as a 200 JSON response, or a 500 without a body when
	// it cannot be marshaled. Caching headers are left to the caller.
	//
	// The following specs must be considered in any implementation of this method:
	// * https://datatracker.ietf.org/doc/html/rfc8414#section-3.2
	WriteDiscoveryResponse(ctx context.Context, rw http.ResponseWriter, metadata any)
}

// GrantManagementProvider is the Grant Management API of OpenID Grant Management for OAuth 2.0. It is implemented by
// *Fosite and is not part of Provider.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6
type GrantManagementProvider interface {
	// NewGrantManagementRequest authorizes a request to the Grant Management API for the grant with the given ID,
	// which the caller takes from the grant resource URL.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.3
	NewGrantManagementRequest(ctx context.Context, r *http.Request, grantID string, session Session) (requester GrantManagementRequester, err error)

	// NewGrantManagementResponse queries or revokes the grant of the request.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
	NewGrantManagementResponse(ctx context.Context, requester GrantManagementRequester) (responder GrantManagementResponder, err error)

	// WriteGrantManagementResponse writes the Grant Management API response.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
	WriteGrantManagementResponse(ctx context.Context, rw http.ResponseWriter, requester GrantManagementRequester, responder GrantManagementResponder)

	// WriteGrantManagementError writes a Grant Management API error, with the bearer challenge for a rejected
	// credential.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.6
	WriteGrantManagementError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error)

	// RevokeGrant revokes the tokens issued under the grant with the given ID and deletes it.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
	RevokeGrant(ctx context.Context, id string) (err error)
}

// IntrospectionResponder is the response object that will be returned when token introspection was successful,
// for example when the client is allowed to perform token introspection. Refer to
// https://datatracker.ietf.org/doc/html/rfc7662#section-2.2 for more details.
type IntrospectionResponder interface {
	// IsActive returns true if the introspected token is active and false otherwise.
	IsActive() (active bool)

	// GetAccessRequester returns the AccessRequester which returns nil when IsActive() is false and the original access request object otherwise.
	GetAccessRequester() (requester AccessRequester)

	// GetTokenUse optionally returns the type of the token that was introspected. This could be "access_token", "refresh_token",
	// or if the type can not be determined an empty string.
	GetTokenUse() (tokenUse TokenUse)

	// GetAccessTokenType optionally returns the type of the access token that was introspected. This could be "bearer", "mac",
	// or empty string if the type of the token is refresh token.
	GetAccessTokenType() (tokenType string)

	// ToMap returns the audience values for this introspection for use with signed introspection responses, and map
	// values for this introspection regardless of what kind of introspection response.
	ToMap() (audience []string, introspection map[string]any)
}

// IntrospectionResponderClient is an IntrospectionResponder which reports the client the introspection response is
// sent to, being the caller rather than the client the introspected token was issued to. RFC 9701 Section 6 bases the
// response signing and encryption parameters on that client's registered metadata, and Section 5 requires 'aud' to
// identify it.
//
// A responder which does not implement this is written as plain JSON: the parameters cannot be resolved from any
// other party without keying the response to one that is not receiving it.
type IntrospectionResponderClient interface {
	IntrospectionResponder

	// GetClient returns the client the introspection response is sent to.
	GetClient() (client Client)
}

// Requester is an abstract interface for handling requests in Fosite.
type Requester interface {
	// SetID sets the unique identifier.
	SetID(id string)

	// GetID returns a unique identifier.
	GetID() (id string)

	// GetRequestedAt returns the time the request was created.
	GetRequestedAt() (requestedAt time.Time)

	// SetRequestedAt sets the time the request was created.
	SetRequestedAt(rat time.Time)

	// GetClient returns the request's client.
	GetClient() (client Client)

	// GetRequestedScopes returns the request's scopes.
	GetRequestedScopes() (scopes Arguments)

	// GetRequestedAudience returns the requested audiences for this request.
	GetRequestedAudience() (audience Arguments)

	// SetRequestedScopes sets the request's scopes.
	SetRequestedScopes(scopes Arguments)

	// SetRequestedAudience sets the requested audience.
	SetRequestedAudience(audience Arguments)

	// AppendRequestedScope appends a scope to the request.
	AppendRequestedScope(scope string)

	// GetGrantedScopes returns all granted scopes.
	GetGrantedScopes() (grantedScopes Arguments)

	// GetGrantedAudience returns all granted audiences.
	GetGrantedAudience() (grantedAudience Arguments)

	// GrantScope marks a request's scope as granted.
	GrantScope(scope string)

	// GrantAudience marks a request's audience as granted.
	GrantAudience(audience string)

	// GetRequestedResource returns the requested resource indicators (RFC 8707) for this request.
	GetRequestedResource() (resource Arguments)

	// SetRequestedResource sets the requested resource indicators.
	SetRequestedResource(resource Arguments)

	// GetGrantedResource returns all granted resource indicators.
	GetGrantedResource() (grantedResource Arguments)

	// GrantResource marks a request's resource indicator as granted.
	GrantResource(resource string)

	// GetRequestedAuthorizationDetails returns the requested RFC 9396 authorization details.
	GetRequestedAuthorizationDetails() (details AuthorizationDetails)

	// SetRequestedAuthorizationDetails sets the requested RFC 9396 authorization details.
	SetRequestedAuthorizationDetails(details AuthorizationDetails)

	// GetGrantedAuthorizationDetails returns the granted RFC 9396 authorization details.
	GetGrantedAuthorizationDetails() (details AuthorizationDetails)

	// SetGrantedAuthorizationDetails sets the granted RFC 9396 authorization details.
	SetGrantedAuthorizationDetails(details AuthorizationDetails)

	// GetSession returns a pointer to the request's session or nil if none is set.
	GetSession() (session Session)

	// SetSession sets the request's session pointer.
	SetSession(session Session)

	// GetRequestForm returns the request's form input.
	GetRequestForm() (form url.Values)

	// Merge merges the argument into the method receiver.
	Merge(requester Requester)

	// Sanitize returns a sanitized clone of the request which can be used for storage.
	Sanitize(allowedParameters []string) (sanitized Requester)
}

// ClaimsRequester is implemented by the requesters which carry the OpenID Connect 1.0 'claims' request parameter.
//
// A storage implementation must persist the claims request with the request. A type which wraps a stored request by
// embedding the Requester interface must forward both methods, otherwise the value is lost.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
type ClaimsRequester interface {
	// GetClaims returns the claims request, or nil when the authorization request did not include one.
	GetClaims() (claims *ClaimsRequest)

	// SetClaims sets the claims request.
	SetClaims(claims *ClaimsRequest)
}

// AccessRequester is a token endpoint's request context.
type AccessRequester interface {
	// GetGrantTypes returns the requests grant type.
	GetGrantTypes() (grantTypes Arguments)

	// GetRefreshTokenRotationDisabled returns the decision IsRefreshTokenRotationDisabledForRequest recorded for the
	// presented refresh token, with ok false when none is recorded.
	GetRefreshTokenRotationDisabled() (disable, ok bool)

	// SetRefreshTokenRotationDisabled records the decision IsRefreshTokenRotationDisabledForRequest makes for the
	// presented refresh token, which every later call returns.
	SetRefreshTokenRotationDisabled(disable bool)

	ClaimsRequester

	Requester
}

// RefreshTokenAccessRequester is an extended AccessRequester implementation that allows preserving
// the original Requester.
type RefreshTokenAccessRequester interface {
	// SanitizeRestoreRefreshTokenOriginalRequester returns a sanitized copy of this Requester and mutates the relevant
	// values from the provided Requester which is the original refresh token session Requester.
	SanitizeRestoreRefreshTokenOriginalRequester(requester Requester) (sanitized Requester)

	AccessRequester
}

// AuthorizeRequester is an authorize endpoint's request context.
type AuthorizeRequester interface {
	// GetResponseTypes returns the requested response types.
	GetResponseTypes() (responseTypes Arguments)

	// SetResponseTypeHandled marks a response_type (e.g. token or code) as handled indicating that the response type
	// is supported.
	SetResponseTypeHandled(responseType string)

	// DidHandleAllResponseTypes returns if all requested response types have been handled correctly.
	DidHandleAllResponseTypes() (didHandle bool)

	// GetRedirectURI returns the requested redirect URI.
	GetRedirectURI() (uri *url.URL)

	// IsRedirectURIValid returns false if the redirect is not rfc-conform (i.e. missing client, not on white list,
	// or malformed).
	IsRedirectURIValid() (isValid bool)

	// GetState returns the request's state.
	GetState() (state string)

	// GetResponseMode returns response_mode of the authorization request.
	GetResponseMode() (responseMode ResponseModeType)

	// SetDefaultResponseMode sets default response mode for a response type in a flow.
	SetDefaultResponseMode(responseMode ResponseModeType)

	// GetDefaultResponseMode gets default response mode for a response type in a flow.
	GetDefaultResponseMode() (responseMode ResponseModeType)

	ClaimsRequester

	Requester
}

// DeviceAuthorizeRequester is a device authorization endpoint's request context.
type DeviceAuthorizeRequester interface {
	// SetDeviceCodeSignature set the device code signature.
	SetDeviceCodeSignature(signature string)

	// GetDeviceCodeSignature returns the device code signature.
	GetDeviceCodeSignature() (signature string)

	// SetUserCodeSignature set the user code signature.
	SetUserCodeSignature(signature string)

	// GetUserCodeSignature returns the user code signature.
	GetUserCodeSignature() (signature string)

	// SetStatus sets the end user's authorization status of the request.
	SetStatus(status DeviceAuthorizeStatus)

	// GetStatus returns the end user's authorization status of the request.
	GetStatus() (status DeviceAuthorizeStatus)

	// SetLastChecked sets the time the device last polled the token endpoint for the request.
	SetLastChecked(lastChecked time.Time)

	// GetLastChecked returns the time the device last polled the token endpoint for the request.
	GetLastChecked() (lastChecked time.Time)

	Requester
}

// AccessResponder is a token endpoint's response.
type AccessResponder interface {
	// SetExtra sets a key value pair for the access response.
	SetExtra(key string, value any)

	// GetExtra returns a key's value.
	GetExtra(key string) (extra any)

	// SetExpiresIn sets the 'expires_in' response parameter to the lifetime of the access token.
	SetExpiresIn(time.Duration)

	// SetScopes sets the 'scope' response parameter to the granted scopes.
	SetScopes(scopes Arguments)

	// SetAccessToken sets the responses mandatory access token.
	SetAccessToken(token string)

	// SetTokenType set's the responses mandatory token type.
	SetTokenType(tokenType string)

	// GetAccessToken returns the responses access token.
	GetAccessToken() (token string)

	// GetTokenType returns the responses token type.
	GetTokenType() (token string)

	// ToMap converts the response to a map.
	ToMap() (values map[string]any)
}

// AuthorizeResponder is an authorization endpoint's response.
type AuthorizeResponder interface {
	// GetCode returns the response's authorize code if set.
	GetCode() (code string)

	// GetHeader returns the response's header.
	GetHeader() (header http.Header)

	// AddHeader adds a header key value pair to the response.
	AddHeader(key, value string)

	// GetParameters returns the response's parameters.
	GetParameters() (query url.Values)

	// AddParameter adds key value pair to the response.
	AddParameter(key, value string)
}

// PushedAuthorizeResponder is the response object for PAR.
type PushedAuthorizeResponder interface {
	// GetRequestURI returns the request_uri.
	GetRequestURI() (uri string)

	// SetRequestURI sets the request_uri.
	SetRequestURI(requestURI string)

	// GetExpiresIn gets the expires_in.
	GetExpiresIn() (expires int)

	// SetExpiresIn sets the expires_in.
	SetExpiresIn(seconds int)

	// GetHeader returns the response's header.
	GetHeader() (header http.Header)

	// AddHeader adds a header key value pair to the response.
	AddHeader(key, value string)

	// SetExtra sets a key value pair for the response.
	SetExtra(key string, value any)

	// GetExtra returns a key's value.
	GetExtra(key string) (extra any)

	// ToMap converts the response to a map.
	ToMap() (values map[string]any)
}

// BackChannelAuthenticationResponder is the OpenID Connect CIBA authentication request acknowledgement.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
type BackChannelAuthenticationResponder interface {
	// GetAuthRequestID returns the 'auth_req_id'.
	GetAuthRequestID() (id string)

	// SetAuthRequestID sets the 'auth_req_id'.
	SetAuthRequestID(id string)

	// GetExpiresIn returns the lifetime of the 'auth_req_id' in seconds.
	GetExpiresIn() (seconds int64)

	// SetExpiresIn sets the lifetime of the 'auth_req_id' in seconds.
	SetExpiresIn(seconds int64)

	// GetInterval returns the minimum polling interval in seconds, or 0 when it is omitted.
	GetInterval() (seconds int64)

	// SetInterval sets the minimum polling interval in seconds. 0 omits the member.
	SetInterval(seconds int64)

	// ToMap returns the response members.
	ToMap() (data map[string]any)
}

// DeviceAuthorizeResponder is the RFC 8628 device authorization response.
type DeviceAuthorizeResponder interface {
	// GetDeviceCode returns the 'device_code' of the response.
	GetDeviceCode() string

	// SetDeviceCode sets the 'device_code' of the response.
	SetDeviceCode(code string)

	// GetHeader returns the response's header.
	GetHeader() (header http.Header)

	// AddHeader adds an header key value pair to the response.
	AddHeader(key, value string)

	// GetUserCode returns the 'user_code' of the response.
	GetUserCode() (code string)

	// SetUserCode sets the 'user_code' of the response.
	SetUserCode(code string)

	// GetVerificationURI returns the 'verification_uri' of the response.
	GetVerificationURI() (uri string)

	// SetVerificationURI sets the 'verification_uri' of the response.
	SetVerificationURI(uri string)

	// GetVerificationURIComplete returns the 'verification_uri_complete' of the response.
	GetVerificationURIComplete() (completeURI string)

	// SetVerificationURIComplete sets the 'verification_uri_complete' of the response.
	SetVerificationURIComplete(uri string)

	// GetExpiresIn returns the lifetime of the device code and user code in seconds.
	GetExpiresIn() (expires int64)

	// SetExpiresIn sets the lifetime of the device code and user code in seconds.
	SetExpiresIn(seconds int64)

	// GetInterval returns the minimum polling interval in seconds.
	GetInterval() (interval int)

	// SetInterval sets the minimum polling interval in seconds.
	SetInterval(seconds int)

	// SetExtra sets a key value pair for the access response.
	SetExtra(key string, value any)

	// GetExtra returns a key's value.
	GetExtra(key string) (extra any)

	// ToMap converts the response to a map.
	ToMap() (values map[string]any)
}

// DeviceUserAuthorizeResponder is device grant user verification endpoint response.
type DeviceUserAuthorizeResponder interface {
	// GetHeader returns the response's header.
	GetHeader() (header http.Header)

	// AddHeader adds an header key value pair to the response.
	AddHeader(key, value string)

	// GetParameters returns the response's parameters.
	GetParameters() (query url.Values)

	// AddParameter adds key value pair to the response.
	AddParameter(key, value string)

	// GetStatus returns the device grant user verification status.
	GetStatus() (status string)

	// SetStatus sets the device grant user verification status.
	SetStatus(status string)

	// SetExtra sets a key value pair for the access response.
	SetExtra(key string, value any)

	// GetExtra returns a key's value.
	GetExtra(key string) (extra any)

	// ToMap converts the response to a map.
	ToMap() (values map[string]any)
}

// G11NContext is the globalization context.
type G11NContext interface {
	// GetLang returns the current language in the context.
	GetLang() (lang language.Tag)
}

// RFC8693TokenType identifies an RFC 8693 token type by name and type URN.
type RFC8693TokenType interface {
	// GetName returns the name of the token type.
	GetName(ctx context.Context) (name string)

	// GetType returns the token type identifier, such as an RFC 8693 Section 3 token type URI.
	GetType(ctx context.Context) (tokenType string)
}

// TokenExchangeCustomJWT identifies a single-use JSON Web Token consumed by an RFC 8693 token exchange. The JTI is only
// unique among the JWTs of the Issuer per RFC 7519 Section 4.1.7.
type TokenExchangeCustomJWT struct {
	// Issuer is the 'iss' claim of the token.
	Issuer string

	// JTI is the 'jti' claim of the token.
	JTI string

	// ExpiresAt is the time after which the token is refused regardless, so the JTI no longer has to be known.
	ExpiresAt time.Time
}

// RFC8693TokenTypeIdentifiersProvider is optionally implemented by an RFC8693TokenType to report the identifiers it
// configures which identify this authorization server or a party it trusts, such as the issuer of the tokens it issues
// or accepts. A Client Identifier URL equal to one of them is not resolved.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.1
type RFC8693TokenTypeIdentifiersProvider interface {
	// GetIdentifiers returns the identifiers, which may include empty values.
	GetIdentifiers(ctx context.Context) (identifiers []string)
}

// IDTokenValidationOpts are the resolved options for TokenValidationStrategy.ValidateIDToken.
type IDTokenValidationOpts struct {
	// AllowExpired permits an ID Token whose 'exp' claim is in the past to validate successfully.
	AllowExpired bool

	// AllowUnverified skips signature verification and all claim validation.
	AllowUnverified bool

	// IDTokenHint permits an ID Token signed with the client secret of a client registered for that algorithm.
	IDTokenHint bool

	// SigningAlgValues restricts the JWS algorithms the ID Token may be signed with. When empty, every algorithm the
	// strategy supports is permitted.
	SigningAlgValues []string

	// ClockSkew accepts an 'iat' or 'nbf' claim up to this duration in the future.
	ClockSkew time.Duration
}

// IDTokenValidationOpt configures IDTokenValidationOpts.
type IDTokenValidationOpt func(opts *IDTokenValidationOpts)

// NewIDTokenValidationOpts resolves the given options. Implementations of TokenValidationStrategy should use this
// rather than looping over the options themselves.
func NewIDTokenValidationOpts(opts ...IDTokenValidationOpt) (o *IDTokenValidationOpts) {
	o = &IDTokenValidationOpts{}

	for _, opt := range opts {
		opt(o)
	}

	return o
}

// WithAllowExpired permits an ID Token with an 'exp' claim in the past to validate successfully. It narrowly disables
// the expiration check; the 'exp' and 'iat' claims must still be present, the 'iat' and 'nbf' claims remain enforced,
// as do signature verification and every other check.
//
// This exists for OpenID Connect RP-Initiated Logout, where the 'id_token_hint' identifies the session the Relying
// Party is asking to end and is therefore expected to be expired.
func WithAllowExpired() IDTokenValidationOpt {
	return func(opts *IDTokenValidationOpts) {
		opts.AllowExpired = true
	}
}

// WithAllowUnverified decodes the token WITHOUT verifying its signature and WITHOUT validating any claim.
//
// The result is untrusted. It must only be used to discover which client a token was issued to, so that the token can
// then be validated properly against that client's keys. Never return claims obtained this way to a caller and never
// make an authorization decision based on them.
func WithAllowUnverified() IDTokenValidationOpt {
	return func(opts *IDTokenValidationOpts) {
		opts.AllowUnverified = true
	}
}

// WithIDTokenSigningAlgValues restricts the JWS algorithms the ID Token may be signed with.
func WithIDTokenSigningAlgValues(algs ...string) IDTokenValidationOpt {
	return func(opts *IDTokenValidationOpts) {
		opts.SigningAlgValues = algs
	}
}

// WithIDTokenClockSkew accepts an 'iat' or 'nbf' claim of the ID Token up to skew in the future.
func WithIDTokenClockSkew(skew time.Duration) IDTokenValidationOpt {
	return func(opts *IDTokenValidationOpts) {
		opts.ClockSkew = skew
	}
}

// WithIDTokenHint validates the ID Token as an 'id_token_hint', so one signed with the client secret of a client
// registered for that algorithm verifies. The client holds that secret and so can forge such a token, which means this
// may only be used for a value which is a hint and never to establish the identity of an End-User.
func WithIDTokenHint() IDTokenValidationOpt {
	return func(opts *IDTokenValidationOpts) {
		opts.IDTokenHint = true
	}
}

// TokenValidationStrategy validates tokens presented to the authorization server by a client, as opposed to tokens
// the authorization server itself issued and stored.
type TokenValidationStrategy interface {
	// ValidateIDToken decodes and verifies an ID Token, returning its claims. Application-specific claim policy
	// ('iss' and 'aud' in particular) is the caller's responsibility; see DefaultIDTokenValidationStrategy.
	//
	// The request is always supplied, but it may carry no client: a caller which does not yet know the client, such
	// as one decoding a token with WithAllowUnverified in order to discover it, supplies an otherwise empty Requester.
	// Implementations must therefore tolerate Requester.GetClient returning nil.
	ValidateIDToken(ctx context.Context, request Requester, token string, opts ...IDTokenValidationOpt) (claims jwt.MapClaims, err error)
}

// BackChannelLogoutTokenStrategy generates the Logout Tokens delivered to Relying Parties for OpenID Connect
// Back-Channel Logout 1.0.
//
// See: https://openid.net/specs/openid-connect-backchannel-1_0.html
type BackChannelLogoutTokenStrategy interface {
	// GenerateBackChannelLogoutToken returns a signed Logout Token for the given client. The audience should
	// name exactly the client the token is delivered to, so that each Relying Party receives a token with its
	// own 'jti'.
	GenerateBackChannelLogoutToken(ctx context.Context, client Client, lifespan time.Duration, subject, sid string, audience []string, extra map[string]any) (token string, err error)
}
