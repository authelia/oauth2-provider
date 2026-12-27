// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewAuthorizeResponse dispatches the authorize request to each configured AuthorizeEndpointHandler to produce the
// response parameters. Returns ErrUnsupportedResponseType when not every requested response_type was handled, or
// ErrInvalidRequest if the negotiated response mode would expose tokens via the URL query for a flow that
// defaults to fragment delivery. When grant management is enabled the granted values of the request are restored
// if an error is returned, so a retry does not take the permissions of a merged grant as approved.
//
// The Request Object of a client registered through OpenID Federation automatic registration is used up before the first
// AuthorizeEndpointHandler is called, also when a handler then fails, unless the request was pushed. A Request Object
// which was used or has expired is ErrInvalidRequestObject. The request must have the request form of the request which
// NewAuthorizeRequest returned: without it, the request of such a client is ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
func (f *Fosite) NewAuthorizeResponse(ctx context.Context, request AuthorizeRequester, session Session) (responder AuthorizeResponder, err error) {
	var response = &AuthorizeResponse{
		Header:     http.Header{},
		Parameters: url.Values{},
	}

	ctx = context.WithValue(ctx, AuthorizeRequestContextKey, request)
	ctx = context.WithValue(ctx, AuthorizeResponseContextKey, response)

	if IsGrantManagementEnabled(ctx, f.Config) {
		granted := newGrantedValues(request)

		defer func() {
			// ASVS v5.0.0-2.3.3: an operation must succeed entirely or be rolled back; the granted values are restored
			// when the approval fails.
			if err != nil {
				granted.restore(request)
			}
		}()
	}

	request.SetSession(session)

	RecordAuthenticationContextRequirements(request, session)

	// ASVS v5.0.0-7.6.1: the user must be authenticated again when required; a login that does not meet the requested
	// acr or max_age is refused when EnforceAuthenticationRequirements is set, which is not the default.
	if f.isAuthenticationRequirementsEnforced(ctx) {
		if err = validateAuthenticationRequirements(request, session); err != nil {
			return nil, err
		}
	}

	if err = f.bindAuthorizeRequest(ctx, request); err != nil {
		return nil, err
	}

	if err = validateGrantMergeRestorable(request, session); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.4.2: a state check and the action relying on it must be atomic; the request object is used up
	// before anything is issued for it.
	if err = f.useOpenIDFederationRequestObjectOfAuthorizeRequest(ctx, request); err != nil {
		return nil, err
	}

	for _, h := range f.Config.GetAuthorizeEndpointHandlers(ctx) {
		if err = h.HandleAuthorizeEndpointRequest(ctx, request, response); err != nil {
			return nil, err
		}
	}

	// ASVS v5.0.0-16.5.3: fail securely; a response type no handler processed is an error.
	if !request.DidHandleAllResponseTypes() {
		return nil, errorsx.WithStack(ErrUnsupportedResponseType)
	}

	if request.GetDefaultResponseMode() == ResponseModeFragment {
		switch mode := request.GetResponseMode(); {
		// ASVS v5.0.0-14.2.1: sensitive data must not be in the query string; the query mode is refused for a response
		// that has tokens.
		case mode == ResponseModeQuery:
			return nil, ErrInvalidRequest.WithHintf("Insecure response_mode '%s' for the response_type '%s'.", mode, request.GetResponseTypes())
		// ASVS v5.0.0-14.2.1: sensitive data must not be in the query string; query.jwt is refused for a response that
		// has tokens unless it is encrypted.
		case mode == ResponseModeQueryJWT && !isEncryptedJARMClient(request.GetClient()):
			// JWT Secured Authorization Response Mode for OAuth 2.0 (JARM) Section 2.3.1: 'query.jwt' MUST NOT be used
			// with response types containing 'token' or 'id_token' unless the response JWT is encrypted.
			return nil, ErrInvalidRequest.WithHintf("Insecure response_mode '%s' for the response_type '%s' unless the authorization response is encrypted.", mode, request.GetResponseTypes())
		}
	}

	return response, nil
}

func (f *Fosite) bindAuthorizeRequest(ctx context.Context, request AuthorizeRequester) (err error) {
	for _, h := range f.Config.GetAuthorizeEndpointBindingHandlers(ctx) {
		if err = h.BindAuthorizeRequest(ctx, request); err != nil {
			return err
		}
	}

	return nil
}

func isEncryptedJARMClient(client Client) bool {
	if c, ok := client.(jwt.JARMClient); ok {
		return !jwt.IsNoneAlg(c.GetAuthorizationEncryptedResponseAlg())
	}

	return false
}
