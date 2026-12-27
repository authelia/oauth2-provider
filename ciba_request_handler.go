// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewBackChannelAuthenticationRequest parses and validates an OpenID Connect CIBA authentication request at the
// backchannel authentication endpoint. The client is authenticated as at the token endpoint, must have a token
// delivery mode the server supports, and the request parameters are validated against its registration.
//
// The application then resolves the end user from the hint, verifies the 'user_code' when one is present, and sets
// the subject on the session before calling NewBackChannelAuthenticationResponse.
//
// The rate of requests is not limited. The application should limit it per client before calling this method, and per
// end user once the end user is resolved and before they are contacted, as a client could otherwise fill the storage or
// prompt an end user repeatedly. See the Security Considerations of the package.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7
//
//nolint:gocyclo
func (f *Fosite) NewBackChannelAuthenticationRequest(ctx context.Context, r *http.Request, session Session) (requester BackChannelAuthenticationRequester, err error) {
	request := NewBackChannelAuthenticationRequest()
	request.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	request.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)
	request.Session = session
	request.httpRequest = r

	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: The backchannel authentication endpoint accepts only the POST method.
	if r.Method != http.MethodPost {
		return request, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method))
	}

	// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
	if err = f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, BackChannelAuthenticationRequestMaxLengthProvider.GetBackChannelAuthenticationRequestMaxLength, defaultBackChannelAuthenticationRequestMaxLength), http.StatusBadRequest); err != nil {
		return request, err
	}

	// The OP ignores the parameters it does not recognize, repeated or not.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.2
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.13
	// ASVS v5.0.0-15.3.7: A repeated parameter is refused as its value would be ambiguous.
	if err = validateRequestParametersNotRepeatedWithin(r.PostForm, cibaRecognizedParameters); err != nil {
		return request, err
	}

	// ASVS v5.0.0-14.2.4: The client credentials are not kept with the request.
	request.Form = withoutClientCredentials(r.PostForm)

	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
	// ASVS v5.0.0-11.3.1: A client assertion encrypted with RSAES-PKCS1-v1_5 is refused.
	if isCIBARSA15Encrypted(r.PostForm.Get(consts.FormParameterClientAssertion)) {
		return request, withClientAuthenticationChallenge(r, errorsx.WithStack(ErrInvalidClient.WithHintf("The client assertion must not be encrypted with the '%s' key management algorithm.", jose.RSA1_5)), f.Config.GetClientAuthenticationRealm(ctx))
	}

	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
	strategy := &BackChannelAuthenticationEndpointClientAuthStrategy{}

	// ASVS v5.0.0-10.4.10: The client is authenticated before the request is processed.
	client, method, err := f.AuthenticateClientWithAuthHandler(ctx, r, r.PostForm, strategy)
	if err != nil {
		return request, f.clientAuthenticationEndpointError(ctx, r, err)
	}

	request.Client = client

	mode, err := f.validateCIBAClient(ctx, r, client, method)

	request.DeliveryMode = mode

	if err != nil {
		return request, err
	}

	signed := request.Form.Has(consts.FormParameterRequest)

	if c, ok := client.(CIBAClient); ok && c.GetBackChannelAuthenticationRequestSigningAlg() != "" {
		signed = true
	}

	if signed {
		var resolved Client

		params, requestContext, err := f.decodeBackChannelSignedRequest(ctx, client, r.PostForm, &resolved)
		if err != nil {
			return request, err
		}

		// The client of the new registration is the one of the request, and is checked as the former one was.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
		if resolved != nil {
			client, request.Client = resolved, resolved

			if err = f.checkReplacedClientAuthMethod(ctx, client, method, strategy); err != nil {
				return request, withClientAuthenticationChallenge(r, err, f.Config.GetClientAuthenticationRealm(ctx))
			}

			mode, err = f.validateCIBAClient(ctx, r, client, method)

			request.DeliveryMode = mode

			if err != nil {
				return request, err
			}
		}

		// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.2
		request.Form = cibaSignedRequestForm(request.Form, params)

		request.RequestContext = requestContext
	}

	for _, parameter := range cibaIgnoredParameters {
		delete(request.Form, parameter)
	}

	if err = f.validateCIBAScope(ctx, r, request); err != nil {
		return request, err
	}

	if err = f.validateCIBAHint(ctx, request); err != nil {
		return request, err
	}

	if err = f.validateCIBAClientNotificationToken(request); err != nil {
		return request, err
	}

	if err = f.validateCIBABindingMessage(ctx, request); err != nil {
		return request, err
	}

	f.validateCIBAUserCode(ctx, request)

	if err = validateCIBARequestedExpiry(request); err != nil {
		return request, err
	}

	if err = ValidateResourceIndicators(request.Form); err != nil {
		return request, err
	}

	if err = f.validateAudience(ctx, r, request); err != nil {
		return request, err
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-3
	if err = f.validateAuthorizationDetails(ctx, request); err != nil {
		return request, err
	}

	if err = f.validateCIBABindingMessageRequired(ctx, request); err != nil {
		return request, err
	}

	if err = f.validateNonceEntropy(ctx, request.Form); err != nil {
		return request, err
	}

	if !signed {
		if err = validateCIBARequestContext(request); err != nil {
			return request, err
		}
	}

	// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
	if len(request.RequestContext) == 0 && f.Config.GetCIBARequireRequestContext(ctx) {
		return request, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'request_context' parameter is required."))
	}

	return request, nil
}

func (f *Fosite) validateCIBAClient(ctx context.Context, r *http.Request, client Client, method string) (mode string, err error) {
	mode = GetCIBADeliveryMode(client)

	// ASVS v5.0.0-10.4.4: The delivery mode of the client must be one which the configuration enables.
	if mode == "" || !slices.Contains(f.Config.GetCIBATokenDeliveryModes(ctx), mode) {
		return "", errorsx.WithStack(ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not registered for a token delivery mode the server supports.").WithDebugf("The client with id '%s' has the token delivery mode '%s'.", client.GetID(), mode))
	}

	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
	// ASVS v5.0.0-10.4.4: The client must be registered for the CIBA grant type.
	if mode != consts.CIBAModePush && !client.GetGrantTypes().Has(consts.GrantTypeOpenIDCIBA) {
		return mode, errorsx.WithStack(ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use the '%s' grant type.", consts.GrantTypeOpenIDCIBA).WithDebugf("The client with id '%s' uses the token delivery mode '%s' without registering the grant type.", client.GetID(), mode))
	}

	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
	if mode == consts.CIBAModePing || mode == consts.CIBAModePush {
		// ASVS v5.0.0-12.2.1: The notification endpoint of a ping or push client must be https.
		if c, ok := client.(CIBAClient); !ok || !isCIBANotificationEndpointSecure(c.GetBackChannelClientNotificationEndpoint()) {
			return mode, errorsx.WithStack(ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client must register an https 'backchannel_client_notification_endpoint' to use the ping or push token delivery mode.").WithDebugf("The client with id '%s' uses the token delivery mode '%s' without an https client notification endpoint.", client.GetID(), mode))
		}
	}

	// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
	// ASVS v5.0.0-11.3.1: A client registered for RSAES-PKCS1-v1_5 responses is refused.
	if err = validateCIBAResponseEncryption(client); err != nil {
		return mode, err
	}

	// A pairwise poll or ping client proves ownership of its 'jwks_uri' host by authenticating or signing with its keys.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
	// ASVS v5.0.0-10.4.10: A client with pairwise subject identifiers must prove possession of its registered keys.
	if isCIBAPairwiseClientWithoutProof(r, client, mode, method) {
		return mode, withClientAuthenticationChallenge(r, errorsx.WithStack(ErrInvalidClient.WithHint("A pairwise OAuth 2.0 Client using the poll or ping token delivery mode must authenticate with 'private_key_jwt' or 'self_signed_tls_client_auth', or send a signed authentication request.").WithDebugf("The client with id '%s' authenticated using '%s'.", client.GetID(), method)), f.Config.GetClientAuthenticationRealm(ctx))
	}

	return mode, nil
}

func isCIBAPairwiseClientWithoutProof(r *http.Request, client Client, mode, method string) (is bool) {
	c, ok := client.(SubjectTypeClient)

	return ok && c.GetSubjectType() == consts.SubjectTypePairwise && mode != consts.CIBAModePush &&
		method != consts.ClientAuthMethodPrivateKeyJWT && method != consts.ClientAuthMethodSelfSignedTLSClientAuth && !r.PostForm.Has(consts.FormParameterRequest)
}

// cibaSignedRequestForm returns the form of a signed authentication request: the parameters of the JWT and the client
// authentication parameters kept in the form. Any other parameter outside of the JWT is unrecognized and ignored.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1.1
func cibaSignedRequestForm(form, params url.Values) (signed url.Values) {
	signed = url.Values{}

	for key, values := range form {
		if key != consts.FormParameterRequest && slices.Contains(cibaSignedRequestFormParameters, key) {
			signed[key] = values
		}
	}

	maps.Copy(signed, params)

	return signed
}

// validateCIBAResponseEncryption refuses a client which registered the 'RSA1_5' key management algorithm for the ID
// Token or the access token, as no token this flow delivers is encrypted with it.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
func validateCIBAResponseEncryption(client Client) (err error) {
	// ASVS v5.0.0-11.3.1: ID Tokens are not encrypted with RSAES-PKCS1-v1_5.
	if c, ok := client.(IDTokenClient); ok && c.GetIDTokenEncryptedResponseAlg() == string(jose.RSA1_5) {
		return errorsx.WithStack(ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client must not register the '%s' key management algorithm for the 'id_token_encrypted_response_alg' to use this authentication flow.", jose.RSA1_5).WithDebugf("The client with id '%s' registered the 'id_token_encrypted_response_alg' value '%s'.", client.GetID(), jose.RSA1_5))
	}

	// ASVS v5.0.0-11.3.1: Access tokens are not encrypted with RSAES-PKCS1-v1_5.
	if c, ok := client.(JWTProfileClient); ok && c.GetAccessTokenEncryptedResponseAlg() == string(jose.RSA1_5) {
		return errorsx.WithStack(ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client must not register the '%s' key management algorithm for the 'access_token_encrypted_response_alg' to use this authentication flow.", jose.RSA1_5).WithDebugf("The client with id '%s' registered the 'access_token_encrypted_response_alg' value '%s'.", client.GetID(), jose.RSA1_5))
	}

	return nil
}

// isCIBARSA15Encrypted reports whether the token is a JWE whose protected header uses the 'RSA1_5' key management
// algorithm. The header is read without decrypting the token.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.2
func isCIBARSA15Encrypted(token string) (encrypted bool) {
	if !jwt.IsEncryptedJWT(token) {
		return false
	}

	jwe, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{jose.RSA1_5}, jwt.ContentEncryptionAlgorithms)
	if err != nil {
		return false
	}

	return jwe.Header.Algorithm == string(jose.RSA1_5)
}

// validateCIBAScope requires the 'scope' parameter, and the 'openid' scope unless the requirement is disabled and the
// client does not use the push mode, then checks the scopes against the client.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (f *Fosite) validateCIBAScope(ctx context.Context, r *http.Request, request *BackChannelAuthenticationRequest) (err error) {
	scopes := splitSpaceDelimited(request.Form.Get(consts.FormParameterScope))

	if len(scopes) == 0 {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'scope' parameter is required."))
	}

	if !scopes.Has(consts.ScopeOpenID) && (f.Config.GetCIBARequireOpenIDScope(ctx) || request.DeliveryMode == consts.CIBAModePush) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'scope' parameter must include the 'openid' scope."))
	}

	// ASVS v5.0.0-10.4.11: The client can only request scopes which are registered for it.
	return f.validateScope(ctx, r, request)
}

// validateCIBAHint requires exactly one of 'login_hint_token', 'id_token_hint' and 'login_hint', and validates an
// 'id_token_hint'.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (f *Fosite) validateCIBAHint(ctx context.Context, request *BackChannelAuthenticationRequest) (err error) {
	var count int

	for _, kind := range []CIBAHintKind{CIBAHintKindLoginHintToken, CIBAHintKindIDTokenHint, CIBAHintKindLoginHint} {
		if value := request.Form.Get(string(kind)); value != "" {
			count++

			request.HintKind, request.HintValue = kind, value
		}
	}

	// ASVS v5.0.0-2.2.3: Exactly one hint must identify the End-User.
	if count != 1 {
		request.HintKind, request.HintValue = "", ""

		return errorsx.WithStack(ErrInvalidRequest.WithHint("Exactly one of the 'login_hint_token', 'id_token_hint' or 'login_hint' parameters is required."))
	}

	if request.HintKind != CIBAHintKindIDTokenHint {
		return nil
	}

	// An unlimited grace period is never applied; a configuration which returns none gets the default.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.14
	maxAge := f.Config.GetCIBAIDTokenHintMaximumAge(ctx)
	if maxAge <= 0 {
		maxAge = defaultCIBAIDTokenHintMaximumAge
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.2.1: The signature of the 'id_token_hint' is verified and its age is limited.
	if request.IDTokenHintClaims, err = f.validateIDTokenHintForClient(ctx, request.Client, request.HintValue, maxAge); err != nil {
		return err
	}

	return nil
}

// validateCIBAClientNotificationToken requires a 'client_notification_token' of at most 1024 characters in the RFC 6750
// Section 2.1 b64token syntax for the ping and push modes. The poll mode ignores it. The token is a credential, so it is
// removed from the form whatever the mode and kept only in the ClientNotificationToken field.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (f *Fosite) validateCIBAClientNotificationToken(request *BackChannelAuthenticationRequest) (err error) {
	token := request.Form.Get(consts.FormParameterClientNotificationToken)

	delete(request.Form, consts.FormParameterClientNotificationToken)

	if request.DeliveryMode != consts.CIBAModePing && request.DeliveryMode != consts.CIBAModePush {
		return nil
	}

	switch {
	case token == "":
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'client_notification_token' parameter is required for the ping and push token delivery modes."))
	// ASVS v5.0.0-2.2.1: The length of the notification token is limited.
	case len(token) > cibaClientNotificationTokenMaximumLength:
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'client_notification_token' parameter must not exceed %d characters.", cibaClientNotificationTokenMaximumLength))
	// ASVS v5.0.0-2.2.1, v5.0.0-1.2.1: The notification token must have the syntax of a bearer token, so it can not
	// alter the header it is later sent in.
	case !regexCIBAClientNotificationToken.MatchString(token):
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'client_notification_token' parameter must use the RFC 6750 b64token syntax."))
	}

	request.ClientNotificationToken = token

	return nil
}

// validateCIBABindingMessage bounds the 'binding_message' length and requires printable characters.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (f *Fosite) validateCIBABindingMessage(ctx context.Context, request *BackChannelAuthenticationRequest) (err error) {
	message := request.Form.Get(consts.FormParameterBindingMessage)

	if message == "" {
		return nil
	}

	// ASVS v5.0.0-1.3.3: The message shown to the End-User is limited in length.
	if maximum := f.Config.GetCIBAMaximumBindingMessageLength(ctx); utf8.RuneCountInString(message) > maximum {
		return errorsx.WithStack(ErrInvalidBindingMessage.WithHintf("The 'binding_message' parameter must not exceed %d characters.", maximum))
	}

	for _, char := range message {
		// ASVS v5.0.0-1.3.3: The message shown to the End-User may only have printable characters.
		if char == utf8.RuneError || !unicode.IsPrint(char) {
			return errorsx.WithStack(ErrInvalidBindingMessage.WithHint("The 'binding_message' parameter must only contain printable characters."))
		}
	}

	request.BindingMessage = message

	return nil
}

// validateCIBABindingMessageRequired requires the 'binding_message' parameter unless the configuration or the client
// waives it, or the request carries an authorization detail whose AuthorizationDetailsTypeUniqueContextHandler reports
// it identifies a unique authorization context.
//
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.17
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
func (f *Fosite) validateCIBABindingMessageRequired(ctx context.Context, request *BackChannelAuthenticationRequest) (err error) {
	if request.BindingMessage != "" {
		return nil
	}

	require := f.Config.GetCIBARequireBindingMessage(ctx)

	if c, ok := request.Client.(CIBABindingMessageClient); ok {
		require = c.GetCIBARequireBindingMessage(require)
	}

	// ASVS v5.0.0-6.6.2: A message which binds the approval to this request is required unless
	// CIBADisableBindingMessageRequirement is set, which is not the default, or the client waives it.
	if !require {
		return nil
	}

	handlers := GetAuthorizationDetailsTypeHandlers(ctx, f.Config)

	for _, detail := range request.GetRequestedAuthorizationDetails() {
		if handler, ok := handlers[detail.Type].(AuthorizationDetailsTypeUniqueContextHandler); ok && handler.IsUniqueAuthorizationContext(ctx, request, detail) {
			return nil
		}
	}

	return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'binding_message' parameter is required."))
}

// validateCIBAUserCode keeps the 'user_code' in the UserCode field only when both the server and the client support it.
// The code is a credential, so it is always removed from the form.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (f *Fosite) validateCIBAUserCode(ctx context.Context, request *BackChannelAuthenticationRequest) {
	if c, ok := request.Client.(CIBAClient); ok && c.GetBackChannelUserCodeParameter() && f.Config.GetCIBAUserCodeSupported(ctx) {
		request.UserCode = request.Form.Get(consts.FormParameterUserCode)
	}

	// ASVS v5.0.0-14.2.4: The user code is a secret, so it is not kept in the form.
	delete(request.Form, consts.FormParameterUserCode)
}

// validateCIBARequestedExpiry requires a 'requested_expiry' to be a positive integer number of seconds. A value too
// large to represent is kept as the largest representable number of seconds, which the lifespan is clamped from.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func validateCIBARequestedExpiry(request *BackChannelAuthenticationRequest) (err error) {
	raw := request.Form.Get(consts.FormParameterRequestedExpiry)

	if raw == "" {
		return nil
	}

	for _, char := range raw {
		if char < '0' || char > '9' {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'requested_expiry' parameter must be a positive integer."))
		}
	}

	const maximum = math.MaxInt64 / int64(time.Second)

	seconds, err := strconv.ParseInt(raw, 10, 64)

	switch {
	// ASVS v5.0.0-1.4.2: The requested expiry is limited so that converting it to a duration does not overflow.
	case errors.Is(err, strconv.ErrRange), seconds > maximum:
		seconds = maximum
	case err != nil, seconds <= 0:
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'requested_expiry' parameter must be a positive integer."))
	}

	request.RequestedExpiry = time.Duration(seconds) * time.Second

	return nil
}

// validateCIBARequestContext requires a 'request_context' to be a JSON object and keeps it raw.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.3
func validateCIBARequestContext(request *BackChannelAuthenticationRequest) (err error) {
	raw := request.Form.Get(consts.FormParameterRequestContext)

	if raw == "" {
		return nil
	}

	var object map[string]json.RawMessage

	// ASVS v5.0.0-1.5.3: Duplicate members are refused so that every parser reads the same value.
	if err = strictjson.Unmarshal([]byte(raw), &object); err != nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'request_context' parameter must be a JSON object without repeated members.").WithWrap(err).WithDebugError(err))
	}

	if object == nil {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'request_context' parameter must be a JSON object without repeated members."))
	}

	request.RequestContext = json.RawMessage(raw)

	return nil
}
