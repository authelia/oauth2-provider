// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/iox"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewAuthorizeRequest parses and validates an authorization endpoint request per RFC 6749 Section 3.1 and OpenID
// Connect 1.0. The HTTP method must be GET or POST as defined by the specification; any other method results in
// ErrInvalidRequest. The returned AuthorizeRequester carries the parsed client, scopes, audience, redirect URI and
// response type. Every AuthorizeRequestValidator among the authorize endpoint binding handlers and authorize endpoint
// handlers is run before the request is returned, as OAuth 2.1 Section 4.1.1 validates the request before the resource
// owner is authenticated. Errors from this method should be sent to the client via WriteAuthorizeError.
//
// The sender is not authenticated and the rate of requests is not limited. The application MUST limit it before calling
// this method, in particular when it stores the request while the resource owner is authenticated, as the sender could
// otherwise fill the storage. See the Security Considerations of the package.
//
// The Request Object of a client registered through OpenID Federation automatic registration is not used up by this
// method, so it can be called again with the same parameters after the resource owner is authenticated.
// NewAuthorizeResponse uses it up, after which a call with the same Request Object is ErrInvalidRequestObject.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
func (f *Fosite) NewAuthorizeRequest(ctx context.Context, r *http.Request) (AuthorizeRequester, error) {
	switch r.Method {
	case http.MethodGet, http.MethodPost:
		return f.newAuthorizeRequest(ctx, r, nil)
	default:
		request := NewAuthorizeRequest()
		request.RequestedAt = GetClock(ctx, f.Config).NowUTC()
		request.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)

		return request, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'GET' or 'POST'.", r.Method))
	}
}

//nolint:gocyclo
func (f *Fosite) newAuthorizeRequest(ctx context.Context, r *http.Request, authenticated Client) (requester *AuthorizeRequest, err error) {
	isPARRequest := authenticated != nil

	request := NewAuthorizeRequest()
	request.RequestedAt = GetClock(ctx, f.Config).NowUTC()
	request.Lang = i18n.GetLangFromRequest(f.Config.GetMessageCatalog(ctx), r)

	defer func() {
		if err != nil {
			setAuthorizeErrorDefaultResponseMode(request)
			setAuthorizeErrorClientResponseMode(request)
		}
	}()

	ctx = context.WithValue(ctx, RequestContextKey, r)
	ctx = context.WithValue(ctx, AuthorizeRequestContextKey, request)

	if !isPARRequest {
		if err = f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, AuthorizeRequestMaxLengthProvider.GetAuthorizeRequestMaxLength, defaultAuthorizeRequestMaxLength), http.StatusBadRequest); err != nil {
			return request, err
		}
	}

	if err = validateRequestParametersNotRepeated(r.Form, authorizeRedirectRequestParameters); err != nil {
		return request, err
	}

	errRepeated := ValidateRequestParametersNotRepeated(r.Form)

	request.Form = r.Form
	request.Form.Del(openIDFederationRequestObjectParameter)

	request.State = request.Form.Get(consts.FormParameterState)

	if !isPARRequest {
		var isPAR bool

		if isPAR, err = f.authorizeRequestFromPAR(ctx, r, request); err != nil {
			return request, err
		}

		if isPAR {
			if errRepeated != nil {
				return request, errRepeated
			}

			if err = f.validateAuthorizeRequest(ctx, request); err != nil {
				return request, err
			}

			return request, nil
		}

		if f.Config.GetRequirePushedAuthorizationRequests(ctx) {
			return request, errorsx.WithStack(ErrInvalidRequest.WithHint("Pushed Authorization Requests are required but this Authorization Request was not made as a Pushed Authorization Request.").WithDebug("The Authorization Server policy requires Pushed Authorization Requests be used for all clients."))
		}
	}

	var client Client

	if client, err = f.authorizeRequestClient(ctx, request, authenticated); err != nil {
		return request, err
	}

	if !isPARRequest {
		if err = checkPushedAuthorizationRequestRequired(client); err != nil {
			return request, err
		}
	}

	request.Client = client

	// Now that the base fields (state and client) are populated, we extract all the information
	// from the request object or request object uri, if one is set.
	//
	// All other parse methods should come afterwards so that we ensure that the data is taken
	// from the request_object if set.
	if err = f.authorizeRequestParametersFromJAR(ctx, request, isPARRequest); err != nil {
		return request, err
	}

	// The request context is now fully available and we can start processing the individual
	// fields.
	if err = f.ParseResponseMode(ctx, r, request); err != nil {
		return request, err
	}

	if err = f.validateAuthorizeRedirectURI(ctx, r, request); err != nil {
		return request, err
	}

	if errRepeated != nil {
		return request, errRepeated
	}

	if err = f.validateScope(ctx, r, request); err != nil {
		return request, err
	}

	if err = ValidateResourceIndicators(request.Form); err != nil {
		return request, err
	}

	if err = f.validateAudience(ctx, r, request); err != nil {
		return request, err
	}

	if err = f.validateAuthorizationDetails(ctx, request); err != nil {
		return request, err
	}

	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
	var claims *ClaimsRequest

	if claims, err = ParseRequestedClaims(ctx, f.Config, request.Form); err != nil {
		return request, err
	}

	request.SetClaims(claims)

	if len(request.Form.Get(consts.FormParameterRegistration)) > 0 {
		return request, errorsx.WithStack(ErrRegistrationNotSupported)
	}

	if err = f.validateResponseTypes(ctx, r, request); err != nil {
		return request, err
	}

	if err = f.validateResponseMode(ctx, r, request); err != nil {
		return request, err
	}

	// A fallback handler to set the default response mode in cases where we can not reach the Authorize Handlers
	// but still need the e.g. correct error response mode.
	if request.GetResponseMode() == ResponseModeDefault {
		request.SetDefaultResponseMode(defaultResponseModeForResponseTypes(request.ResponseTypes))
	}

	if err = validateFAPI1AuthorizeRequest(ctx, f.Config, request, isPARRequest); err != nil {
		return request, err
	}

	// The 'state' parameter is optional, but when present it must not be guessable.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-4.1.1
	// See: https://www.rfc-editor.org/rfc/rfc6819#section-4.4.1.8
	if minimum := f.GetMinParameterEntropy(ctx); len(request.State) != 0 && len(request.State) < minimum {
		return request, errorsx.WithStack(ErrInvalidRequest.WithHintf("Request parameter 'state' is set but does not satisfy the minimum entropy of %d characters.", minimum))
	}

	if err = f.validateNonceEntropy(ctx, request.Form); err != nil {
		return request, err
	}

	// OAuth 2.1 Section 4.1.1: the request is validated before the resource owner is authenticated. The pushed
	// authorization request endpoint runs these checks itself once it has resolved the DPoP proof.
	if !isPARRequest {
		if err = f.validateAuthorizeRequest(ctx, request); err != nil {
			return request, err
		}

		if err = f.checkOpenIDFederationRequestObject(ctx, request); err != nil {
			return request, err
		}
	}

	return request, nil
}

func (f *Fosite) authorizeRequestClient(ctx context.Context, request *AuthorizeRequest, authenticated Client) (client Client, err error) {
	// The registration whose key was proved is the one the pushed request is held to: another lookup can give another.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	if jwt.OpenIDFederationRegistrationType(authenticated) != "" {
		return authenticated, nil
	}

	if client, err = GetClient(openIDFederationTrustChainHint(ctx, f.Config, request.Form), f.Config, f.Store, request.GetRequestForm().Get(consts.FormParameterClientID)); err != nil {
		// A failure to look the client up says nothing about the client, so it is answered as server_error or
		// temporarily_unavailable.
		//
		// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
		if failure, ok := IntrospectionServerFailure(err); ok {
			return nil, errorsx.WithStack(failure)
		}

		return nil, errorsx.WithStack(withOpenIDFederationLookupHint(err, ErrInvalidClient.WithHint("The requested OAuth 2.0 Client does not exist.").WithWrap(err).WithDebugError(err)))
	}

	return client, nil
}

func (f *Fosite) validateAuthorizeRequest(ctx context.Context, request AuthorizeRequester) (err error) {
	for _, h := range f.Config.GetAuthorizeEndpointBindingHandlers(ctx) {
		if v, ok := h.(AuthorizeRequestValidator); ok {
			if err = v.ValidateAuthorizeRequest(ctx, request); err != nil {
				return err
			}
		}
	}

	for _, h := range f.Config.GetAuthorizeEndpointHandlers(ctx) {
		if v, ok := h.(AuthorizeRequestValidator); ok {
			if err = v.ValidateAuthorizeRequest(ctx, request); err != nil {
				return err
			}
		}
	}

	return nil
}

func (f *Fosite) validateNonceEntropy(ctx context.Context, form url.Values) (err error) {
	if nonce := form.Get(consts.FormParameterNonce); len(nonce) > 0 && len(nonce) < f.GetMinParameterEntropy(ctx) {
		return errorsx.WithStack(ErrInsufficientEntropy.WithHintf("Parameter 'nonce' is set but does not satisfy the minimum entropy of %d characters.", f.GetMinParameterEntropy(ctx)))
	}

	return nil
}

// setAuthorizeErrorClientResponseMode makes an error raised before the response mode was validated against the client
// use a response mode the client registered, and one which can deliver it to the redirect URI. A client which registered
// response modes receives the error in the default response mode of the response type when it registered it, and in
// the first it registered otherwise. The 'form_post' response modes are replaced by the 'query' ones for a redirect URI
// that is not an HTTP URI, which a form cannot be posted to.
//
// See: https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html#FormPostResponseMode
func setAuthorizeErrorClientResponseMode(request *AuthorizeRequest) {
	if request.RedirectURI == nil {
		return
	}

	responseTypes := splitSpaceDelimited(request.Form.Get(consts.FormParameterResponseType))

	// A refused response mode delivers its error unencoded in the default response mode of the response type, as no
	// response mode was agreed.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
	// See: https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#ResponseModes
	if request.responseModeRefused {
		request.ResponseMode = defaultResponseModeForResponseTypes(responseTypes)

		return
	}

	if client, ok := request.GetClient().(ResponseModeClient); ok {
		if modes := client.GetResponseModes(); len(modes) != 0 && !slices.Contains(modes, request.ResponseMode) {
			if mode := defaultResponseModeForResponseTypes(responseTypes); slices.Contains(modes, mode) {
				request.ResponseMode = mode
			} else {
				request.ResponseMode = modes[0]
			}
		}
	}

	// JWT Secured Authorization Response Mode Section 2.3.4: 'jwt' is the default redirect encoding for the response
	// type, 'query.jwt' where the default response mode is 'query' and 'fragment.jwt' otherwise, which the response
	// types parsed from the form decide, as the request may not have them.
	//
	// See: https://openid.net/specs/oauth-v2-jarm-final.html#section-2.3.4
	if request.ResponseMode == ResponseModeJWT {
		if defaultResponseModeForResponseTypes(responseTypes) == ResponseModeQuery {
			request.ResponseMode = ResponseModeQueryJWT
		} else {
			request.ResponseMode = ResponseModeFragmentJWT
		}
	}

	if isHTTPRedirectURI(request.RedirectURI) {
		return
	}

	switch request.ResponseMode {
	case ResponseModeFormPost:
		request.ResponseMode = ResponseModeQuery
	case ResponseModeFormPostJWT:
		request.ResponseMode = ResponseModeQueryJWT
	}
}

func isHTTPRedirectURI(uri *url.URL) bool {
	return uri != nil && (uri.Scheme == consts.SchemeHTTP || uri.Scheme == consts.SchemeHTTPS)
}

func setAuthorizeErrorDefaultResponseMode(request *AuthorizeRequest) {
	if request.GetResponseMode() != ResponseModeDefault || request.Form == nil {
		return
	}

	responseTypes := splitSpaceDelimited(request.Form.Get(consts.FormParameterResponseType))

	if responseTypes.HasOneOf(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken) {
		request.SetDefaultResponseMode(ResponseModeFragment)
	}
}

// checkPushedAuthorizationRequestRequired refuses an Authorization Request which was not pushed for a client which
// requires Pushed Authorization Requests.
//
// See: https://www.rfc-editor.org/rfc/rfc9126#section-6
func checkPushedAuthorizationRequestRequired(client Client) (err error) {
	if parc, ok := client.(PushedAuthorizationRequestClient); (ok && parc.GetRequirePushedAuthorizationRequests()) || IsFAPI2SecurityProfileClient(client) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("Pushed Authorization Requests are required but this Authorization Request was not made as a Pushed Authorization Request.").WithDebugf("The registered OAuth 2.0 client with id '%s' is registered with a policy which requires Pushed Authorization Requests be used.", client.GetID()))
	}

	return nil
}

//nolint:gocyclo
func (f *Fosite) authorizeRequestParametersFromJAR(ctx context.Context, request *AuthorizeRequest, isPARRequest bool) (err error) {
	scope := splitSpaceDelimited(request.Form.Get(consts.FormParameterScope))

	openid := scope.Has(consts.ScopeOpenID)

	var (
		parameter             string
		nrequest, nrequestURI int
	)

	// The 'require_signed_request_object' authorization server and client metadata values indicate the authorization
	// request must be protected as a Request Object provided by either the 'request' or 'request_uri' parameter.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-9.2
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-9.3
	required := f.requireSignedRequestObject(ctx, request.Client, isPARRequest)

	switch nrequest, nrequestURI = len(request.Form.Get(consts.FormParameterRequest)), len(request.Form.Get(consts.FormParameterRequestURI)); {
	case nrequest+nrequestURI == 0:
		if required {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf(hintRequestObjectRequired, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' is subject to a policy which requires a signed request object but neither the 'request' nor 'request_uri' parameter was included in the request.", request.GetClient().GetID()))
		}

		return nil
	case nrequest > 0 && nrequestURI > 0:
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("%s parameters 'request' and 'request_uri' were both used, but only one may be used in any given request.", hintRequestObjectPrefix(openid)))
	case nrequest > 0:
		parameter = consts.FormParameterRequest
	case nrequestURI > 0:
		parameter = consts.FormParameterRequestURI
	}

	client, ok := request.Client.(JARClient)
	if !ok {
		if nrequestURI > 0 {
			return errorsx.WithStack(ErrRequestURINotSupported.WithHintf(hintRequestObjectClientCapabilities, hintRequestObjectPrefix(openid), parameter).WithDebugf("The OAuth 2.0 client with id '%s' doesn't implement the correct functionality for this request.", request.GetClient().GetID()))
		}

		return errorsx.WithStack(ErrRequestNotSupported.WithHintf(hintRequestObjectClientCapabilities, hintRequestObjectPrefix(openid), parameter).WithDebugf("The OAuth 2.0 client with id '%s' doesn't implement the correct functionality for this request.", request.GetClient().GetID()))
	}

	if request.Form.Get(consts.FormParameterClientID) == "" {
		// The 'client_id' parameter must be included using the OAuth 2.0 request syntax.
		//
		// See: https://www.rfc-editor.org/rfc/rfc9101#section-5
		return errorsx.WithStack(ErrInvalidRequest.WithHintf(hintRequestObjectRequiredRequestSyntaxParameter, hintRequestObjectPrefix(openid), parameter, consts.FormParameterClientID).WithDebugf("The OAuth 2.0 client with id '%s' provided the '%s' with value but did not include the 'client_id' parameter.", request.GetClient().GetID(), parameter))
	}

	var (
		alg    string
		algAny bool
	)

	switch alg = client.GetRequestObjectSigningAlg(); alg {
	case consts.JSONWebTokenAlgNone:
		// A client explicitly registered with a 'request_object_signing_alg' of 'none' can only ever produce an
		// unsigned request object as the registered value is strictly enforced by the header validation below, so this
		// requirement can never be satisfied by such a client.
		if required {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf(hintRequestObjectRequiredSigned, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' is subject to a policy which requires a signed request object but the client is registered with a 'request_object_signing_alg' value of 'none'.", request.GetClient().GetID()))
		}
	case "":
		algAny = true
	case consts.JSONWebTokenAlgHMACSHA256, consts.JSONWebTokenAlgHMACSHA384, consts.JSONWebTokenAlgHMACSHA512:
		if _, ok, err = client.GetClientSecretPlainText(); err != nil {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("%s parameter '%s' was used, but the OAuth 2.0 Client does not have a compatible secret for the 'request_object_signing_alg' value registered for this client.", hintRequestObjectPrefix(openid), parameter).WithDebugf("The OAuth 2.0 client with id '%s' doesn't have a secret or the secret is a digest which is not compatible with a 'request_object_signing_alg' value of '%s'. Error occurred retrieving the client secret: %+v", request.GetClient().GetID(), alg, err))
		} else if !ok {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("%s parameter '%s' was used, but the OAuth 2.0 Client does not have a compatible secret for the 'request_object_signing_alg' value registered for this client.", hintRequestObjectPrefix(openid), parameter).WithDebugf("The OAuth 2.0 client with id '%s' doesn't have a secret or the secret is a digest which is not compatible with a 'request_object_signing_alg' value of '%s'.", request.GetClient().GetID(), alg))
		}
	default:
		if client.GetJSONWebKeys() == nil && len(client.GetJSONWebKeysURI()) == 0 {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf("%s parameter '%s' was used, but the OAuth 2.0 Client does not have any JSON Web Keys registered which is required for the 'request_object_signing_alg' value registered for this client.", hintRequestObjectPrefix(openid), parameter).WithDebugf("The OAuth 2.0 client with id '%s' doesn't have any known JSON Web Keys but requires them when not explicitly registered with a 'request_object_signing_alg' with the value of 'none' or an empty value but it's registered with '%s'.", request.GetClient().GetID(), alg))
		}
	}

	var assertion string

	maximum := RequestObjectMaxLength(ctx, f.Config)

	if nrequestURI > 0 {
		// Reject the request if the "request_uri" authorization request parameter is provided.
		if isPARRequest {
			return errorsx.WithStack(ErrInvalidRequest.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided the 'request_uri' parameter within a Pushed Authorization Request which is invalid.", request.GetClient().GetID()))
		}

		requestURI := request.Form.Get(consts.FormParameterRequestURI)

		if !slices.Contains(client.GetRequestURIs(), requestURI) {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided the 'request_uri' parameter with value '%s' which is not whitelisted.", request.GetClient().GetID(), requestURI))
		}

		// The 'request_uri' fetch is bounded: the location must be registered, the request carries the caller's
		// context and FetchTimeout, redirects are refused, and the body is limited. The response media type is
		// deliberately not checked as request objects are commonly served as 'text/plain'.
		//
		// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.4.1
		base, err := httpClientForClient(ctx, f.Config, f.Config.GetHTTPClient(ctx), client)
		if err != nil {
			return err
		}

		hc := HTTPClientWithoutRedirects(base)

		fetch, cancel := context.WithTimeout(ctx, FetchTimeout)
		defer cancel()

		req, err := http.NewRequestWithContext(fetch, http.MethodGet, requestURI, nil)
		if err != nil {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithWrap(err).WithDebugf("The OAuth 2.0 client with id '%s' provided the 'request_uri' parameter with value '%s' which could not be used to build a request: %+v.", request.GetClient().GetID(), requestURI, err))
		}

		response, err := hc.Do(req)
		if err != nil {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithWrap(err).WithDebugf("The OAuth 2.0 client with id '%s' failed to fetch the request object from the URI '%s' with an error: %+v.", request.GetClient().GetID(), requestURI, err))
		}
		defer response.Body.Close()

		if response.StatusCode != http.StatusOK {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' failed to fetch the request object as the response code was %d %s but a 200 OK is expected.", request.GetClient().GetID(), response.StatusCode, http.StatusText(response.StatusCode)))
		}

		body, large, err := iox.ReadLimited(response.Body, int64(maximum))
		if err != nil {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectFetchRequestURI, hintRequestObjectPrefix(openid)).WithWrap(err).WithDebugf("The OAuth 2.0 client with id '%s' provided a response body that could not be read with error: %+v.", request.GetClient().GetID(), err))
		}

		if large {
			return errorsx.WithStack(ErrInvalidRequestURI.WithHintf(hintRequestObjectTooLong, hintRequestObjectPrefix(openid), maximum).WithDebugf("The OAuth 2.0 client with id '%s' provided the 'request_uri' parameter with value '%s' which returned a longer request object.", request.GetClient().GetID(), requestURI))
		}

		assertion = string(body)
	} else {
		assertion = request.Form.Get(consts.FormParameterRequest)

		if len(assertion) > maximum {
			return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectTooLong, hintRequestObjectPrefix(openid), maximum).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object with a length of %d bytes.", request.GetClient().GetID(), len(assertion)))
		}
	}

	issuer := f.Config.GetIssuer(ctx)

	strategy := f.Config.GetJWTStrategy(ctx)

	// The keys of a client of OpenID Federation automatic registration are resolved again for a 'kid' it does not have.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	token, client, replaced, err := decodeOpenIDFederationClientJWT(openIDFederationTrustChainHint(ctx, f.Config, request.Form), f.Config, client, func(client JARClient) (*jwt.Token, error) {
		return strategy.Decode(ctx, assertion, jwt.WithSigAlgorithm(jwt.ToSignatureAlgorithms(FilterSecurityProfileSigningAlgValues(ctx, f.Config, client, f.Config.GetRequestObjectSigningAlgValues(ctx)))...), jwt.WithKeyAlgorithm(jwt.ToKeyAlgorithms(f.Config.GetRequestObjectEncryptionAlgValues(ctx))...), jwt.WithContentEncryption(jwt.ToContentEncryptions(f.Config.GetRequestObjectEncryptionEncValues(ctx))...), jwt.WithJARClient(client))
	})

	// The request is validated from the start for the client of the new registration, whose metadata can differ. That
	// client has the 'kid', so the entity is not resolved once more.
	if replaced {
		if !isPARRequest {
			if err = checkPushedAuthorizationRequestRequired(client); err != nil {
				return err
			}
		}

		request.Client, request.clientReplaced = client, true

		return f.authorizeRequestParametersFromJAR(ctx, request, isPARRequest)
	}

	if err != nil {
		// A transient failure to fetch the 'jwks_uri' of the client says nothing about the Request Object, so it is
		// answered as temporarily_unavailable and not as invalid_request_object.
		//
		// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
		// See: https://www.rfc-editor.org/rfc/rfc9101#section-6.2
		if failure, ok := decodeKeySourceFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(fmtRequestObjectDecodeError(token, client, issuer, openid, err))
	}

	// An OpenID Connect request has 'openid' in the request syntax 'scope', assembles its parameters from the Request
	// Object and the request syntax, and remains one only when the assembled 'scope' contains 'openid'. Every other
	// Request Object is used alone, so it must contain every parameter and be signed.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#RequestObject
	// See: https://openid.net/specs/openid-connect-core-1_0.html#RequestParameterValidation
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-6.3
	merge := openid && !isPARRequest && !required && requestObjectScopeIsOpenIDConnect(token.Claims.ToMapClaims())

	if merge && request.Form.Get(consts.FormParameterResponseType) == "" {
		// OpenID Connect requires the 'response_type' parameter be included using the OAuth 2.0 request syntax.
		//
		// See: https://openid.net/specs/openid-connect-core-1_0.html#RequestObject
		return errorsx.WithStack(ErrInvalidRequest.WithHintf(hintRequestObjectRequiredRequestSyntaxParameter, hintRequestObjectPrefix(openid), parameter, consts.FormParameterResponseType).WithDebugf("The OAuth 2.0 client with id '%s' provided the '%s' with value but did not include the 'response_type' parameter.", request.GetClient().GetID(), parameter))
	}

	if !merge && token.SignatureAlgorithm == consts.JSONWebTokenAlgNone {
		return errorsx.WithStack(
			ErrInvalidRequestObject.
				WithHintf("%s client provided a request object that is not signed.", hintRequestObjectPrefix(openid)).
				WithDebugf("%s client with id '%s' provided a request object with the 'alg' value 'none' but a request object which is not an OpenID Connect request object must be signed.", hintRequestObjectPrefix(openid), client.GetID()))
	}

	var (
		allowEmptyType bool
		types          []string
	)

	if vclient, ok := client.(JWTSecuredAuthorizationRequestJWTValidationOptionsClient); ok {
		allowEmptyType = vclient.GetJWTSecuredAuthorizationRequestJWTValidationHeaderAllowEmptyType()
		types = vclient.GetJWTSecuredAuthorizationRequestJWTValidationHeaderAllowTypes()

		if len(types) == 0 {
			types = []string{jwt.JSONWebTokenTypeJWTSecuredAuthorizationRequest, jwt.JSONWebTokenTypeJWT}
		}
	} else {
		allowEmptyType = false
		types = []string{jwt.JSONWebTokenTypeJWTSecuredAuthorizationRequest, jwt.JSONWebTokenTypeJWT}
	}

	optsHeader := []jwt.HeaderValidationOption{
		jwt.ValidateTypes(types...),
		jwt.ValidateAllowEmptyType(allowEmptyType),
		jwt.ValidateKeyID(client.GetRequestObjectSigningKeyID()),
		jwt.ValidateAlgorithm(client.GetRequestObjectSigningAlg()),
		jwt.ValidateEncryptionKeyID(client.GetRequestObjectEncryptionKeyID()),
		jwt.ValidateKeyAlgorithm(client.GetRequestObjectEncryptionAlg()),
		jwt.ValidateContentEncryption(client.GetRequestObjectEncryptionEnc()),
	}

	// This check precedes token.Valid so a client that did not explicitly register 'none' receives the specific
	// reason its unsigned request object was refused. An unsigned token is never marked as having a verified
	// signature, so token.Valid would otherwise reject it first with a generic signature error.
	if algAny && token.SignatureAlgorithm == consts.JSONWebTokenAlgNone {
		return errorsx.WithStack(
			ErrInvalidRequestObject.
				WithHintf("%s client provided a request object that has an invalid 'kid' or 'alg' header value.", hintRequestObjectPrefix(openid)).
				WithDebugf("%s client with id '%s' was not explicitly registered with a 'request_object_signing_alg' value of 'none' but the request object had the 'alg' value 'none' in the header.", hintRequestObjectPrefix(openid), client.GetID()))
	}

	if err = token.Valid(optsHeader...); err != nil {
		return errorsx.WithStack(fmtRequestObjectDecodeError(token, client, issuer, openid, err))
	}

	claims := token.Claims

	if !merge {
		request.Form = requestObjectSyntaxForm(request.Form)
	}

	var (
		k, value                 string
		v                        any
		raw                      map[string]json.RawMessage
		hasClientID, hasRespType bool
	)

	if err = token.UnsafeClaimsWithoutVerification(&raw); err != nil {
		return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithWrap(err).WithDebugError(err))
	}

	for k, v = range claims.ToMapClaims() {
		switch k {
		case consts.FormParameterAuthorizationDetails, consts.FormParameterClaims:
			// These claims are JSON values whose numbers must reach the parameter exactly as the client signed them.
			if value, err = requestObjectJSONFormValue(raw[k]); err != nil {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object with a '%s' claim whose value could not be represented as an authorization request parameter: %v.", request.GetClient().GetID(), k, err))
			}

			request.Form.Set(k, value)
		case consts.FormParameterRequest, consts.FormParameterRequestURI:
			// The request and request_uri parameters MUST NOT be included in Request Objects.
			return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' included a request object which contained the 'request' or 'request_uri' claims but this is not permitted.", request.GetClient().GetID()))
		case consts.ClaimIssuer, consts.ClaimAudience, consts.ClaimSubject:
			// The subject is not relevant, and the issuer and audience are validated below.
			continue
		case consts.FormParameterClientID:
			// The request syntax 'client_id' must match the Request Object value.
			//
			// See: https://www.rfc-editor.org/rfc/rfc9101#section-5
			rsyntax := request.Form.Get(consts.FormParameterClientID)

			if value, ok = v.(string); !ok {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf(debugRequestObjectValueTypeNotString, request.GetClient().GetID(), consts.FormParameterClientID, v, rsyntax, v))
			}

			if rsyntax != value {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf(debugRequestObjectValueMismatch, request.GetClient().GetID(), consts.FormParameterClientID, value, rsyntax))
			}

			hasClientID = true
		case consts.FormParameterResponseType:
			// The request syntax 'response_type', if present, must match the Request Object value.
			//
			// See: https://openid.net/specs/openid-connect-core-1_0.html#RequestObject
			rsyntax := request.Form.Get(consts.FormParameterResponseType)

			if value, ok = v.(string); !ok {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf(debugRequestObjectValueTypeNotString, request.GetClient().GetID(), consts.FormParameterResponseType, v, rsyntax, v))
			}

			if rsyntax == "" {
				request.Form.Set(consts.FormParameterResponseType, value)
			} else if rsyntax != value {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf(debugRequestObjectValueMismatch, request.GetClient().GetID(), consts.FormParameterResponseType, value, rsyntax))
			}

			hasRespType = true
		case consts.FormParameterResource, consts.FormParameterAudience:
			// RFC 8707 Section 2.1: multiple values are an array of strings in a request object, which correspond to
			// repeating the parameter in the request syntax.
			//
			// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.1
			var values []string

			if values, err = requestObjectFormValues(v); err != nil {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object with a '%s' claim which must be a string or an array of strings: %s.", request.GetClient().GetID(), k, err.Error()))
			}

			request.Form[k] = values
		default:
			if value, err = requestObjectFormValue(v); err != nil {
				return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectInvalidAuthorizationClaim, hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object with a '%s' claim whose value could not be represented as an authorization request parameter: %v.", request.GetClient().GetID(), k, err))
			}

			request.Form.Set(k, value)
		}
	}

	// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
	// See: https://www.rfc-editor.org/rfc/rfc9126#section-3
	if !merge {
		switch {
		case !hasClientID:
			return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectMissingClaim, hintRequestObjectPrefix(openid), consts.FormParameterClientID).WithDebugf(debugRequestObjectClaimMissing, request.GetClient().GetID(), consts.FormParameterClientID))
		case !hasRespType:
			return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectMissingClaim, hintRequestObjectPrefix(openid), consts.FormParameterResponseType).WithDebugf(debugRequestObjectClaimMissing, request.GetClient().GetID(), consts.FormParameterResponseType))
		}
	}

	// FAPI 1.0 Advanced Section 5.2.2 and 5.2.3: only the parameters of the request object are used, and it carries all
	// of them, the scope included.
	if _, ok := claims.ToMapClaims()[consts.FormParameterScope]; !ok && GetFAPI1SecurityProfile(ctx, f.Config, client) == FAPI1SecurityProfileAdvanced {
		return errorsx.WithStack(ErrInvalidRequestObject.WithHintf(hintRequestObjectMissingClaim, hintRequestObjectPrefix(openid), consts.FormParameterScope).WithDebugf("The OAuth 2.0 client with id '%s' is held to %s, which requires the request object to carry every authorization request parameter, but it has no '%s' claim.", client.GetID(), FAPI1SecurityProfileAdvanced, consts.FormParameterScope))
	}

	if len(issuer) == 0 {
		return errorsx.WithStack(ErrServerError.WithHintf("%s request could not be processed due to an authorization server configuration issue.", hintRequestObjectPrefix(openid)).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object that was signed but the issuer for this authorization server is not known.", request.GetClient().GetID()))
	}

	optsValidClaims := []jwt.ClaimValidationOption{
		jwt.ValidateTimeFunc(GetClock(ctx, f.Config).NowUTC),
		jwt.ValidateClockSkew(GetJWTClockSkew(ctx, f.Config, client)),
		jwt.ValidateIssuer(client.GetID()),
		jwt.ValidateDoNotRequireIssuer(),
		jwt.ValidateAudienceAny(issuer),
	}

	// FAPI 2.0 Message Signing Section 5.3.1. RFC 9101 requires none of these claims, so they are opt-in.
	if require, lifetime := f.RequestObjectAudienceAndLifetime(ctx, client); require {
		optsValidClaims = append(optsValidClaims,
			jwt.ValidateRequireNotBefore(),
			jwt.ValidateRequireExpiresAt(),
			jwt.ValidateMaximumLifetime(lifetime),
		)
	} else {
		optsValidClaims = append(optsValidClaims, jwt.ValidateDoNotRequireAudience())
	}

	if err = claims.Valid(optsValidClaims...); err != nil {
		return errorsx.WithStack(fmtRequestObjectDecodeError(token, client, issuer, openid, err))
	}

	request.Form.Del(openIDFederationRequestObjectParameter)

	if isOpenIDFederationAutomaticClient(client) {
		if err = f.validateOpenIDFederationRequestObject(ctx, client, token, issuer); err != nil {
			return err
		}

		setOpenIDFederationRequestObject(request, claims.ToMapClaims())
	}

	request.State = request.Form.Get(consts.FormParameterState)

	return nil
}

func requestObjectScopeIsOpenIDConnect(claims jwt.MapClaims) bool {
	v, ok := claims[consts.FormParameterScope]
	if !ok {
		return true
	}

	scope, _ := v.(string)

	return splitSpaceDelimited(scope).Has(consts.ScopeOpenID)
}

func requestObjectSyntaxForm(form url.Values) (syntax url.Values) {
	syntax = url.Values{}

	for _, k := range []string{consts.FormParameterClientID, consts.FormParameterResponseType, consts.FormParameterRequest, consts.FormParameterRequestURI} {
		if values, ok := form[k]; ok {
			syntax[k] = values
		}
	}

	return syntax
}

// requestObjectFormValue renders a Request Object claim value as the string the equivalent OAuth 2.0 request syntax
// parameter would have carried. A claim is not necessarily a string: numerical values are JSON numbers, and 'claims'
// and 'authorization_details' are JSON objects.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
func requestObjectFormValue(v any) (value string, err error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case bool:
		return strconv.FormatBool(t), nil
	case json.Number:
		return t.String(), nil
	case float64:
		// JSON numbers decode to float64. An integral value must render without a fractional part or an exponent.
		return strconv.FormatFloat(t, 'f', -1, 64), nil
	case float32:
		return strconv.FormatFloat(float64(t), 'f', -1, 32), nil
	case int:
		return strconv.Itoa(t), nil
	case int32:
		return strconv.FormatInt(int64(t), 10), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case uint:
		return strconv.FormatUint(uint64(t), 10), nil
	case uint32:
		return strconv.FormatUint(uint64(t), 10), nil
	case uint64:
		return strconv.FormatUint(t, 10), nil
	case nil:
		return "", nil
	default:
		// Objects and arrays are carried as JSON text in the OAuth 2.0 request syntax, which is how a client sending
		// 'claims' or 'authorization_details' as a query parameter would have encoded them.
		var data []byte

		if data, err = json.Marshal(t); err != nil {
			return "", err
		}

		return string(data), nil
	}
}

// requestObjectJSONFormValue renders a Request Object claim carrying a JSON value as the string the equivalent OAuth
// 2.0 request syntax parameter would have carried, from the claim's source text. A string is the parameter value
// itself, and any other value is its compacted JSON text.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
// See: https://www.rfc-editor.org/rfc/rfc9396#section-3
func requestObjectJSONFormValue(raw json.RawMessage) (value string, err error) {
	if isJSONNull(raw) {
		return "", nil
	}

	if err = json.Unmarshal(raw, &value); err == nil {
		return value, nil
	}

	buf := &bytes.Buffer{}

	if err = json.Compact(buf, raw); err != nil {
		return "", err
	}

	return buf.String(), nil
}

func requestObjectFormValues(v any) (values []string, err error) {
	switch t := v.(type) {
	case string:
		return []string{t}, nil
	case []string:
		return t, nil
	case []any:
		values = make([]string, len(t))

		for i, item := range t {
			var ok bool

			if values[i], ok = item.(string); !ok {
				return nil, fmt.Errorf("the array has a value of type %T where a string is required", item)
			}
		}

		return values, nil
	default:
		return nil, fmt.Errorf("the value of type %T is neither a string nor an array of strings", v)
	}
}

// RequestObjectAudienceAndLifetime determines if a Request Object must contain the 'aud', 'nbf' and 'exp' claims, and
// the lifetime bounding them. The claims are required when either the provider-wide option or the client's own policy
// is set, and a positive client lifetime overrides the provider-wide lifetime.
//
// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.3.1
func (f *Fosite) RequestObjectAudienceAndLifetime(ctx context.Context, client JARClient) (require bool, lifetime time.Duration) {
	require, lifetime = f.Config.GetRequireRequestObjectAudienceAndLifetime(ctx), f.Config.GetRequestObjectMaximumLifetime(ctx)

	if roc, ok := client.(RequestObjectLifetimeClient); ok {
		require = require || roc.GetRequireRequestObjectAudienceAndLifetime()

		if clientLifetime := roc.GetRequestObjectMaximumLifetime(); clientLifetime > 0 {
			lifetime = clientLifetime
		}
	}

	// FAPI 1.0 Advanced Section 5.2.2: 'aud', 'nbf' and 'exp' claims, with 'exp' at most 60 minutes after 'nbf' and 'nbf'
	// at most 60 minutes in the past.
	if GetFAPI1SecurityProfile(ctx, f.Config, client) == FAPI1SecurityProfileAdvanced {
		require = true

		if lifetime <= 0 || lifetime > FAPI1AdvancedMaximumRequestObjectLifetime {
			lifetime = FAPI1AdvancedMaximumRequestObjectLifetime
		}
	}

	return require, lifetime
}

// requireSignedRequestObject determines if the 'require_signed_request_object' policy applies to this request. It
// applies when either the authorization server metadata value of the same name is set, or when the individual client
// is registered with the client metadata value of the same name. It always applies to a client of OpenID Federation
// automatic registration at the authorization endpoint. The policy is skipped for requests made directly to
// the Pushed Authorization Request endpoint if the authorization server is configured to do so.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-9.2
// See: https://www.rfc-editor.org/rfc/rfc9101#section-9.3
func (f *Fosite) requireSignedRequestObject(ctx context.Context, client Client, isPARRequest bool) (require bool) {
	// FAPI 1.0 Advanced Section 5.2.2: a signed request object, which a pushed authorization request also carries.
	if GetFAPI1SecurityProfile(ctx, f.Config, client) == FAPI1SecurityProfileAdvanced {
		return true
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1
	if !isPARRequest && isOpenIDFederationAutomaticClient(client) {
		return true
	}

	if isPARRequest && f.Config.GetRequireSignedRequestObjectSkipPushedAuthorizationRequests(ctx) {
		return false
	}

	if f.Config.GetRequireSignedRequestObject(ctx) {
		return true
	}

	if jarc, ok := client.(JARClient); ok && jarc.GetRequireSignedRequestObject() {
		return true
	}

	return false
}

func hintRequestObjectPrefix(openid bool) string {
	if openid {
		return hintRequestObjectPrefixOpenID
	}

	return hintRequestObjectPrefixJAR
}

func (f *Fosite) validateAuthorizeRedirectURI(ctx context.Context, _ *http.Request, request *AuthorizeRequest) (err error) {
	raw := request.GetRequestForm().Get(consts.FormParameterRedirectURI)

	// This ensures that the 'redirect_uri' parameter is present for OpenID Connect 1.0 authorization requests of the
	// Authorization Code Flow, the Implicit Flow and the Hybrid Flow.
	//
	// Note: As per the Hybrid Flow documentation the Hybrid Flow has the same requirements as the Authorization Code Flow.
	//
	// See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
	// See: https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthRequest
	// See: https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthRequest
	if len(raw) == 0 && splitSpaceDelimited(request.GetRequestForm().Get(consts.FormParameterScope)).Has(consts.ScopeOpenID) {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'redirect_uri' parameter is required when using OpenID Connect 1.0."))
	}

	var redirectURI *url.URL

	if redirectURI, err = MatchRedirectURIWithClientRedirectURIs(raw, request.Client); err != nil {
		return err
	} else if !IsValidRedirectURI(redirectURI) {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The redirect URI '%s' contains an illegal character (for example #) or is otherwise invalid.", redirectURI))
	}

	// Authorization responses, error responses included, MUST NOT be sent to an insecure redirect URI.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.6
	if err = ValidateRedirectURISecurity(ctx, f.Config, request.Client, redirectURI); err != nil {
		return err
	}

	request.RedirectURI = redirectURI

	return nil
}

func (f *Fosite) validateAuthorizationDetails(ctx context.Context, request Requester) (err error) {
	var details AuthorizationDetails

	if details, err = ParseRequestedAuthorizationDetails(ctx, f.Config, request.GetClient(), request.GetRequestForm()); err != nil {
		return err
	}

	if err = ValidateAuthorizationDetails(ctx, f.Config, request, details); err != nil {
		return err
	}

	request.SetRequestedAuthorizationDetails(details)

	return nil
}

func (f *Fosite) validateScope(ctx context.Context, _ *http.Request, request Requester) error {
	requested := splitSpaceDelimited(request.GetRequestForm().Get(consts.FormParameterScope))

	client := request.GetClient()
	strategy := GetScopeStrategy(ctx, f.Config, client)
	scopes := client.GetScopes()

	for _, scope := range requested {
		if !strategy(scopes, scope) {
			return errorsx.WithStack(ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	if err := ValidateRefreshTokenModeScopes(ctx, f.Config, requested); err != nil {
		return err
	}

	request.SetRequestedScopes(requested)

	return nil
}

func (f *Fosite) validateResponseTypes(_ context.Context, _ *http.Request, request *AuthorizeRequest) error {
	// The order of the space-delimited response type values is not significant.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1.1
	responseTypes := splitSpaceDelimited(request.Form.Get(consts.FormParameterResponseType))
	if len(responseTypes) == 0 {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The request is missing the 'response_type' parameter."))
	}

	var found bool

	for _, t := range request.GetClient().GetResponseTypes() {
		if responseTypes.Matches(splitSpaceDelimited(t)...) {
			found = true

			break
		}
	}

	if !found {
		return errorsx.WithStack(ErrUnsupportedResponseType.WithHint("The OAuth 2.0 Client is not allowed to request the value of the 'response_type' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request response_type '%s'.", request.Form.Get(consts.FormParameterResponseType)))
	}

	if err := validateFAPI2ResponseTypes(request.GetClient(), responseTypes); err != nil {
		return err
	}

	request.ResponseTypes = responseTypes

	return nil
}

// ParseResponseMode reads the 'response_mode' parameter from the request form and, if a configured
// ResponseModeHandler supports it, records it on the request. It returns ErrInsufficientEntropy if the form parameter
// has insufficient entropy and ErrInvalidRequest for unrecognized values.
func (f *Fosite) ParseResponseMode(ctx context.Context, _ *http.Request, request *AuthorizeRequest) error {
	m := request.Form.Get(consts.FormParameterResponseMode)

	for _, handler := range f.Config.GetResponseModeHandlers(ctx) {
		mode := ResponseModeType(m)

		if handler.ResponseModesSupported(ctx).Has(mode) {
			request.ResponseMode = mode

			return nil
		}
	}

	request.responseModeRefused = true

	return errorsx.WithStack(ErrInvalidRequest.WithHint("The value of the 'response_mode' parameter is not supported.").WithDebugf("Request with unsupported response_mode '%s'.", m))
}

// defaultResponseModeForResponseTypes returns the response mode for the response types when the 'response_mode'
// parameter is omitted: 'fragment' when they include 'token' or 'id_token', being the implicit and hybrid flows, and
// 'query' otherwise, which covers the 'code' and 'none' response types and a request whose response type is missing
// or unknown, as no response type defines another default for it.
//
// See: https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#ResponseModes
func defaultResponseModeForResponseTypes(responseTypes Arguments) ResponseModeType {
	if responseTypes.HasOneOf(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken) {
		return ResponseModeFragment
	}

	return ResponseModeQuery
}

func (f *Fosite) validateResponseMode(_ context.Context, _ *http.Request, request *AuthorizeRequest) error {
	if request.ResponseMode == ResponseModeDefault {
		return validateDefaultResponseMode(request)
	}

	// OAuth 2.0 Form Post Response Mode Section 2: the response is posted to the redirect URI, so it must be an HTTP URI.
	//
	// See: https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html#FormPostResponseMode
	if (request.ResponseMode == ResponseModeFormPost || request.ResponseMode == ResponseModeFormPostJWT) && !isHTTPRedirectURI(request.RedirectURI) {
		request.responseModeRefused = true

		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'response_mode' requested was '%s', which cannot be used with a redirect URI which is not an HTTP URI.", request.ResponseMode))
	}

	client, ok := request.GetClient().(ResponseModeClient)
	if !ok {
		request.responseModeRefused = true

		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'response_mode' requested was '%s', but the Authorization Server or registered OAuth 2.0 client doesn't allow or support this mode.", request.ResponseMode).WithDebugf("The registered OAuth 2.0 Client with id '%s' does not the 'response_mode' type '%s', as it's not registered to support any.", request.GetClient().GetID(), request.ResponseMode))
	}

	// FAPI 2.0 Message Signing Section 5.3.3: a client which registered no response modes may use any the server
	// supports, which ParseResponseMode has already checked.
	if len(client.GetResponseModes()) == 0 {
		return nil
	}

	if !slices.Contains(client.GetResponseModes(), request.ResponseMode) {
		request.responseModeRefused = true

		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'response_mode' requested was '%s', but the Authorization Server or registered OAuth 2.0 client doesn't allow or support this mode.", request.ResponseMode).WithDebugf("The registered OAuth 2.0 Client with id '%s' does not the 'response_mode' type '%s'.", client.GetID(), request.ResponseMode))
	}

	return nil
}

// validateDefaultResponseMode requires the response mode a request omitting the 'response_mode' parameter receives to
// be one of the client's registered response modes, if it registered any. A client registered only for JWT Secured
// Authorization Response Mode must therefore request it.
//
// See: https://openid.net/specs/fapi-message-signing-2_0-final.html#section-5.4.1
func validateDefaultResponseMode(request *AuthorizeRequest) error {
	client, ok := request.GetClient().(ResponseModeClient)
	if !ok {
		return nil
	}

	modes := client.GetResponseModes()
	if len(modes) == 0 {
		return nil
	}

	if mode := defaultResponseModeForResponseTypes(request.ResponseTypes); !slices.Contains(modes, mode) {
		request.responseModeRefused = true

		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'response_mode' parameter was omitted, but the OAuth 2.0 Client is not registered for the default response mode '%s' of the 'response_type'.", mode).WithDebugf("The registered OAuth 2.0 Client with id '%s' does not allow the 'response_mode' type '%s'.", client.GetID(), mode))
	}

	return nil
}

//nolint:gocyclo
func (f *Fosite) authorizeRequestFromPAR(ctx context.Context, r *http.Request, request *AuthorizeRequest) (isPAR bool, err error) {
	var (
		storage    PARStorage
		requestURI string
		ok         bool
	)

	if requestURI = r.Form.Get(consts.FormParameterRequestURI); requestURI == "" {
		return false, nil
	}

	if !strings.HasPrefix(requestURI, f.Config.GetPushedAuthorizeRequestURIPrefix(ctx)) {
		return false, nil
	}

	if storage, ok = f.Store.(PARStorage); !ok {
		return false, errorsx.WithStack(ErrServerError.WithHint(ErrorPARNotSupported).WithDebug(DebugPARStorageInvalid))
	}

	clientID := r.Form.Get(consts.FormParameterClientID)

	var par AuthorizeRequester
	if par, err = storage.GetPARSession(ctx, requestURI); err != nil {
		// A failure to look the request up says nothing about the 'request_uri'.
		//
		// See: https://www.rfc-editor.org/rfc/rfc9126#section-4
		if failure, ok := IntrospectionServerFailure(err); ok {
			return false, errorsx.WithStack(failure)
		}

		return false, errorsx.WithStack(ErrInvalidRequestURI.WithHint("The 'request_uri' provided is invalid, expired, or otherwise incorrect.").WithWrap(err).WithDebugError(err))
	} else if par == nil {
		return false, errorsx.WithStack(ErrServerError.WithHint("OAuth 2.0 request could not be processed due to an authorization server configuration issue.").WithDebug("The Pushed Authorization Request is nil."))
	}

	if client := par.GetClient(); client == nil || clientID != client.GetID() {
		return false, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'client_id' must match the one sent in the pushed authorization request."))
	}

	var client Client

	if !f.Config.GetDisablePushedAuthorizationRequestClientRefetch(ctx) {
		if client, err = GetClient(ctx, f.Config, f.Store, clientID); err != nil {
			if failure, ok := IntrospectionServerFailure(err); ok {
				return false, errorsx.WithStack(failure)
			}

			return false, errorsx.WithStack(withOpenIDFederationLookupHint(err, ErrInvalidClient.WithHint("The requested OAuth 2.0 Client does not exist.").WithWrap(err).WithDebugError(err)))
		} else if client == nil {
			return false, errorsx.WithStack(ErrInvalidClient.WithHint("The requested OAuth 2.0 Client does not exist."))
		}
	}

	effective := client
	if effective == nil {
		effective = par.GetClient()
	}

	if err = checkOpenIDFederationPushedRequest(effective, par.GetRequestForm()); err != nil {
		return false, err
	}

	request.Form = url.Values{
		consts.FormParameterClientID:   {clientID},
		consts.FormParameterRequestURI: {requestURI},
	}

	request.Merge(par)
	request.RedirectURI = par.GetRedirectURI()
	request.ResponseTypes = par.GetResponseTypes()
	request.State = par.GetState()
	request.ResponseMode = par.GetResponseMode()

	setOpenIDFederationPushedRequest(effective, request.Form)

	// Authorization responses, error responses included, MUST NOT be sent to an insecure redirect URI.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.6
	if err = ValidateRedirectURISecurity(ctx, f.Config, effective, request.RedirectURI); err != nil {
		request.RedirectURI = nil

		return false, err
	}

	var mismatch error

	// RFC 6749 Section 4.1.2.1: an error is not redirected to a redirect URI the current registration does not hold.
	if client != nil {
		request.Client = client

		var raw string

		if request.RedirectURI != nil {
			raw = request.getRawRedirectURI()
		}

		if _, mismatch = MatchRedirectURIWithClientRedirectURIs(raw, client); mismatch != nil {
			request.RedirectURI = nil
		}
	}

	if request.GetClaims() == nil {
		var claims *ClaimsRequest

		if claims, err = ParseRequestedClaims(ctx, f.Config, request.Form); err != nil {
			return false, err
		}

		request.SetClaims(claims)
	}

	if err = storage.DeletePARSession(ctx, requestURI); IsOutermostError(err, ErrNotFound) {
		return false, errorsx.WithStack(ErrInvalidRequestURI.WithHint("The 'request_uri' provided is invalid, expired, or otherwise incorrect.").WithWrap(err).WithDebug("The Pushed Authorization Request session has already been redeemed."))
	} else if err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return false, errorsx.WithStack(failure)
		}

		return false, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if session := par.GetSession(); session == nil || session.GetExpiresAt(PushedAuthorizeRequestContext).Before(GetClock(ctx, f.Config).NowUTC()) {
		return false, errorsx.WithStack(ErrInvalidRequestURI.WithHint("The 'request_uri' provided is invalid, expired, or otherwise incorrect.").WithDebug("The Pushed Authorization Request session is expired."))
	}

	if mismatch != nil {
		return false, mismatch
	}

	if client != nil {
		if err = f.validateAuthorizeRequestFromPARClient(ctx, r, request); err != nil {
			return false, err
		}
	}

	return true, nil
}

func (f *Fosite) validateAuthorizeRequestFromPARClient(ctx context.Context, r *http.Request, request *AuthorizeRequest) (err error) {
	client := request.GetClient()

	strategy := GetScopeStrategy(ctx, f.Config, client)

	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	if err = GetAudienceStrategy(ctx, f.Config, client)(client.GetAudience(), request.GetRequestedAudience()); err != nil {
		return err
	}

	if err = GetResourceStrategy(ctx, f.Config, client)(client.GetResource(), request.GetRequestedResource()); err != nil {
		return err
	}

	if err = ValidateAuthorizationDetails(ctx, f.Config, request, request.GetRequestedAuthorizationDetails()); err != nil {
		return err
	}

	var found bool

	for _, t := range client.GetResponseTypes() {
		if request.ResponseTypes.Matches(splitSpaceDelimited(t)...) {
			found = true

			break
		}
	}

	if !found {
		return errorsx.WithStack(ErrUnsupportedResponseType.WithHint("The OAuth 2.0 Client is not allowed to request the value of the 'response_type' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request response_type '%s'.", strings.Join(request.ResponseTypes, " ")))
	}

	if err = validateFAPI2ResponseTypes(client, request.ResponseTypes); err != nil {
		return err
	}

	if err = validateFAPI1AuthorizeRequest(ctx, f.Config, request, true); err != nil {
		return err
	}

	if len(request.Form.Get(consts.FormParameterResponseMode)) == 0 {
		return validateDefaultResponseMode(request)
	}

	return f.validateResponseMode(ctx, r, request)
}

//nolint:gocyclo
func fmtRequestObjectDecodeError(token *jwt.Token, client JARClient, issuer string, openid bool, inner error) (outer *RFC6749Error) {
	// The hint is what the End-User and the client are shown, so it gives the reason without the values which were
	// expected, which are only in the debug message. A failure to decrypt or decode has no reason in the hint.
	withHint := func(hint string, args ...any) *RFC6749Error {
		return ErrInvalidRequestObject.WithWrap(inner).WithHintf(hint, append([]any{hintRequestObjectPrefix(openid)}, args...)...)
	}

	outer = withHint(hintRequestObjectInvalid)

	if token == nil {
		token = &jwt.Token{Claims: jwt.MapClaims{}}
	}

	if errJWTValidation, ok := errors.AsType[*jwt.ValidationError](inner); ok {
		switch {
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyIDInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be signed with the 'kid' header value '%s' due to the client registration 'request_object_signing_key_id' value but the request object was signed with the 'kid' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetRequestObjectSigningKeyID(), token.KeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderAlgorithmInvalid):
			return withHint(hintRequestObjectInvalidAlgorithm).WithDebugf("%s client with id '%s' expects request objects to be signed with the 'alg' header value '%s' due to the client registration 'request_object_signing_alg' value but the request object was signed with the 'alg' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetRequestObjectSigningAlg(), token.SignatureAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderTypeInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be signed with the 'typ' header value '%s' but the request object was signed with the 'typ' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), consts.JSONWebTokenTypeJWT, headerValueString(consts.JSONWebTokenHeaderType, token.Header))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionTypeInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be encrypted without a 'typ' header or with the 'typ' header value '%s' or that of the signed request object but the request object was encrypted with the 'typ' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), consts.JSONWebTokenTypeJWT, headerValueString(consts.JSONWebTokenHeaderType, token.HeaderJWE))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentTypeInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be encrypted with the 'cty' header value '%s' but the request object was encrypted with the 'cty' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), consts.JSONWebTokenTypeJWT, headerValueString(consts.JSONWebTokenHeaderContentType, token.HeaderJWE))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionKeyIDInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be encrypted with the 'kid' header value '%s' due to the client registration 'request_object_encryption_key_id' value but the request object was encrypted with the 'kid' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetRequestObjectEncryptionKeyID(), token.EncryptionKeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyAlgorithmInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be encrypted with the 'alg' header value '%s' due to the client registration 'request_object_encryption_alg' value but the request object was encrypted with the 'alg' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetRequestObjectEncryptionAlg(), token.KeyAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentEncryptionInvalid):
			return outer.WithDebugf("%s client with id '%s' expects request objects to be encrypted with the 'enc' header value '%s' due to the client registration 'request_object_encryption_enc' value but the request object was encrypted with the 'enc' header value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetRequestObjectEncryptionEnc(), token.ContentEncryption)
		case errJWTValidation.Has(jwt.ValidationErrorMalformedNotCompactSerialized):
			return outer.WithDebugf("%s client with id '%s' provided a request object that was malformed. The request object does not appear to be a JWE or JWS compact serialized JWT.", hintRequestObjectPrefix(openid), client.GetID())
		case errJWTValidation.Has(jwt.ValidationErrorMalformed):
			// The decoder refuses an algorithm which is not permitted before the header is validated.
			if _, ok = errors.AsType[*jose.ErrUnexpectedSignatureAlgorithm](errJWTValidation.Inner); ok {
				outer = withHint(hintRequestObjectInvalidAlgorithm)
			}

			return outer.WithDebugf("%s client with id '%s' provided a request object that was malformed. %s.", hintRequestObjectPrefix(openid), client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorUnverifiable):
			return outer.WithDebugf("%s client with id '%s' provided a request object that was not able to be verified. %s.", hintRequestObjectPrefix(openid), client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorSignatureInvalid):
			return withHint(hintRequestObjectInvalidSignature).WithDebugf("%s client with id '%s' provided a request object that has an invalid signature.", hintRequestObjectPrefix(openid), client.GetID())
		case errJWTValidation.Has(jwt.ValidationErrorExpired):
			exp, err := token.Claims.GetExpirationTime()
			switch {
			case err == nil && exp == nil:
				return withHint(hintRequestObjectMissingClaim, consts.ClaimExpirationTime).WithDebugf("%s client with id '%s' provided a request object without the required 'exp' claim.", hintRequestObjectPrefix(openid), client.GetID())
			case err == nil:
				return withHint(hintRequestObjectExpired).WithDebugf("%s client with id '%s' provided a request object that was expired. The request object expired at %d.", hintRequestObjectPrefix(openid), client.GetID(), exp.Int64())
			default:
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimExpirationTime).WithDebugf("%s client with id '%s' provided a request object that was expired. The request object does not have an 'exp' claim or it has an invalid type.", hintRequestObjectPrefix(openid), client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuedAt):
			iat, err := token.Claims.GetIssuedAt()
			if err == nil && iat != nil {
				return withHint(hintRequestObjectFromTheFuture, consts.ClaimIssuedAt).WithDebugf("%s client with id '%s' provided a request object that was issued in the future. The request object was issued at %d.", hintRequestObjectPrefix(openid), client.GetID(), iat.Int64())
			} else {
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimIssuedAt).WithDebugf("%s client with id '%s' provided a request object that was issued in the future. The request object does not have an 'iat' claim or it has an invalid type.", hintRequestObjectPrefix(openid), client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorNotValidYet):
			nbf, err := token.Claims.GetNotBefore()
			switch {
			case err == nil && nbf == nil:
				return withHint(hintRequestObjectMissingClaim, consts.ClaimNotBefore).WithDebugf("%s client with id '%s' provided a request object without the required 'nbf' claim.", hintRequestObjectPrefix(openid), client.GetID())
			case err == nil:
				return withHint(hintRequestObjectFromTheFuture, consts.ClaimNotBefore).WithDebugf("%s client with id '%s' provided a request object that was issued in the future. The request object is not valid before %d.", hintRequestObjectPrefix(openid), client.GetID(), nbf.Int64())
			default:
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimNotBefore).WithDebugf("%s client with id '%s' provided a request object that was issued in the future. The request object does not have an 'nbf' claim or it has an invalid type.", hintRequestObjectPrefix(openid), client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuer):
			iss, err := token.Claims.GetIssuer()
			if err == nil {
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimIssuer).WithDebugf("%s client with id '%s' provided a request object that has an invalid issuer. The request object was expected to have an 'iss' claim which matches the value '%s' but the 'iss' claim had the value '%s'.", hintRequestObjectPrefix(openid), client.GetID(), client.GetID(), iss)
			} else {
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimIssuer).WithDebugf("%s client with id '%s' provided a request object that has an invalid issuer. The request object does not have an 'iss' claim or it has an invalid type.", hintRequestObjectPrefix(openid), client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorAudience):
			aud, err := token.Claims.GetAudience()
			switch {
			case err == nil && len(aud) == 0:
				return withHint(hintRequestObjectMissingClaim, consts.ClaimAudience).WithDebugf("%s client with id '%s' provided a request object without the required 'aud' claim.", hintRequestObjectPrefix(openid), client.GetID())
			case err == nil:
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimAudience).WithDebugf("%s client with id '%s' provided a request object that has an invalid audience. The request object was expected to have an 'aud' claim which matches the issuer value of '%s' but the 'aud' claim had the values '%s'.", hintRequestObjectPrefix(openid), client.GetID(), issuer, strings.Join(aud, "', '"))
			default:
				return withHint(hintRequestObjectInvalidClaim, consts.ClaimAudience).WithDebugf("%s client with id '%s' provided a request object that has an invalid audience. The request object does not have an 'aud' claim or it has an invalid type.", hintRequestObjectPrefix(openid), client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorLifetime):
			nbf, _ := token.Claims.GetNotBefore()
			exp, _ := token.Claims.GetExpirationTime()

			if nbf == nil || exp == nil {
				return withHint(hintRequestObjectLifetime).WithDebugf("%s client with id '%s' provided a request object that exceeds the maximum lifetime. The request object does not have both an 'nbf' and an 'exp' claim.", hintRequestObjectPrefix(openid), client.GetID())
			}

			return withHint(hintRequestObjectLifetime).WithDebugf("%s client with id '%s' provided a request object that exceeds the maximum lifetime. The 'nbf' claim was %d and the 'exp' claim was %d.", hintRequestObjectPrefix(openid), client.GetID(), nbf.Int64(), exp.Int64())
		case errJWTValidation.Has(jwt.ValidationErrorClaimsInvalid):
			return outer.WithDebugf("%s client with id '%s' provided a request object that had one or more invalid claims. Error occurred trying to validate the request objects claims: %s", hintRequestObjectPrefix(openid), client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		default:
			return outer.WithDebugf("%s client with id '%s' provided a request object that could not be validated. Error occurred trying to validate the request object: %s", hintRequestObjectPrefix(openid), client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		}
	} else if errJWKLookup, ok := errors.AsType[*jwt.JWKLookupError](inner); ok {
		return outer.WithDebugf("%s client with id '%s' provided a request object that could not be validated due to a key lookup error. %s.", hintRequestObjectPrefix(openid), client.GetID(), errJWKLookup.Description)
	} else {
		return outer.WithDebugf("%s client with id '%s' provided a request object that could not be validated. %s.", hintRequestObjectPrefix(openid), client.GetID(), ErrorToDebugRFC6749Error(inner).Error())
	}
}

func headerValueString(key string, headers map[string]any) string {
	if value, ok := headers[key]; !ok || value == nil {
		return ""
	} else {
		return fmt.Sprintf("%s", value)
	}
}
