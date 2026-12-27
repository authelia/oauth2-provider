// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jarm"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultResponseModeHandler is the default ResponseModeHandler.
type DefaultResponseModeHandler struct {
	Config ResponseModeHandlerConfigurator
}

// ResponseModes returns the response modes this fosite.ResponseModeHandler is responsible for.
func (h *DefaultResponseModeHandler) ResponseModes() ResponseModeTypes {
	return ResponseModeTypes{
		ResponseModeDefault,
		ResponseModeQuery,
		ResponseModeFragment,
		ResponseModeFormPost,
		ResponseModeJWT,
		ResponseModeQueryJWT,
		ResponseModeFragmentJWT,
		ResponseModeFormPostJWT,
	}
}

// ResponseModesSupported returns the response modes ParseResponseMode accepts for this handler. The JWT Secured
// Authorization Response Mode values are omitted when no JARM strategy is configured.
//
// See: https://openid.net/specs/oauth-v2-jarm.html#section-2.3
func (h *DefaultResponseModeHandler) ResponseModesSupported(ctx context.Context) (modes ResponseModeTypes) {
	modes = h.ResponseModes()

	if h.Config != nil && h.Config.GetJWTSecuredAuthorizeResponseModeStrategy(ctx) != nil {
		return modes
	}

	return slices.DeleteFunc(modes, func(mode ResponseModeType) bool {
		switch mode {
		case ResponseModeJWT, ResponseModeQueryJWT, ResponseModeFragmentJWT, ResponseModeFormPostJWT:
			return true
		}

		return false
	})
}

// WriteAuthorizeResponse writes authorization responses.
func (h *DefaultResponseModeHandler) WriteAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, response AuthorizeResponder) {
	header := rw.Header()

	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached; Cache-Control: no-store and Pragma:
	// no-cache are set.
	setNoStoreHeaders(header)

	setHeaders(header, response.GetHeader())

	h.handleWriteAuthorizeResponse(ctx, rw, request, response.GetParameters())
}

// WriteAuthorizeError writes authorization errors.
func (h *DefaultResponseModeHandler) WriteAuthorizeError(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, e error) {
	// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug field is withheld unless
	// SendDebugMessagesToClients is set, which is not the default.
	rfc := ErrorToRFC6749Error(e).
		WithLegacyFormat(h.Config.GetUseLegacyErrorFormat(ctx)).
		WithExposeDebug(h.Config.GetSendDebugMessagesToClients(ctx)).
		WithLocalizer(h.Config.GetMessageCatalog(ctx), getLangFromRequester(request))

	// ASVS v5.0.0-3.7.2, v5.0.0-10.4.1: the user may only be redirected to a pre-registered redirect URI; without one
	// the error is shown rather than redirected.
	if !request.IsRedirectURIValid() {
		h.handleWriteAuthorizeErrorFieldResponse(ctx, rw, request, rfc)

		return
	}

	parameters := rfc.ToValues()

	if state := request.GetState(); len(state) != 0 {
		parameters.Set(consts.FormParameterState, state)
	}

	h.handleWriteAuthorizeResponse(ctx, rw, request, parameters)
}

func (h *DefaultResponseModeHandler) handleWriteAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, parameters url.Values) {
	uri := *request.GetRedirectURI()
	redirectURI := &uri
	redirectURI.Fragment = ""

	var (
		form     url.Values
		err      error
		location string
	)

	rm := request.GetResponseMode()

	if rm == ResponseModeJWT {
		if defaultResponseModeForResponseTypes(request.GetResponseTypes()) == ResponseModeQuery {
			rm = ResponseModeQueryJWT
		} else {
			rm = ResponseModeFragmentJWT
		}
	}

	for _, handler := range h.Config.GetResponseModeParameterHandlers(ctx) {
		if handler.ResponseModes().Has(rm) {
			handler.WriteParameters(ctx, request, parameters)
		}
	}

	setClientIDMetadataDocumentIssuer(ctx, h.Config, request, rm, parameters)

	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
	setFAPI2SecurityProfileIssuer(ctx, h.Config, request, rm, parameters)

	switch rm {
	case ResponseModeFormPost, ResponseModeFormPostJWT:
		if form, err = h.EncodeResponseForm(ctx, rm, request, parameters); err != nil {
			h.handleWriteAuthorizeErrorFieldResponse(ctx, rw, request, ErrorToRFC6749Error(ServerFailureError(err)))

			return
		}

		// ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; HTML with a UTF-8 charset.
		// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
		// guessed, and this one does not unless the application adds it.
		rw.Header().Set(consts.HeaderContentType, consts.ContentTypeTextHTML)
		h.Config.GetFormPostResponseWriter(ctx)(rw, GetPostFormHTMLTemplate(ctx, h.Config), redirectURI.String(), form)

		return
	case ResponseModeQuery, ResponseModeDefault, ResponseModeQueryJWT, ResponseModeJWT:
		if rm == ResponseModeQueryJWT && redirectURI.Query().Has(consts.FormParameterResponse) {
			h.handleWriteAuthorizeErrorFieldResponse(ctx, rw, request, ErrInvalidRequest.WithHintf("The 'redirect_uri' must not contain the '%s' query parameter when using the '%s' response mode.", consts.FormParameterResponse, ResponseModeQueryJWT))

			return
		}

		if form, err = h.EncodeResponseForm(ctx, rm, request, parameters); err != nil {
			h.handleWriteAuthorizeErrorFieldResponse(ctx, rw, request, ErrorToRFC6749Error(ServerFailureError(err)))

			return
		}

		for key, values := range redirectURI.Query() {
			for _, value := range values {
				form.Add(key, value)
			}
		}

		// ASVS v5.0.0-1.2.2: untrusted data must be encoded when building a URL; the response parameters are URL
		// encoded in the query.
		redirectURI.RawQuery = form.Encode()

		location = h.guardRedirectFragment(ctx, redirectURI.String())
	case ResponseModeFragment, ResponseModeFragmentJWT:
		if form, err = h.EncodeResponseForm(ctx, rm, request, parameters); err != nil {
			h.handleWriteAuthorizeErrorFieldResponse(ctx, rw, request, ErrorToRFC6749Error(ServerFailureError(err)))

			return
		}

		// ASVS v5.0.0-1.2.2: untrusted data must be encoded when building a URL; the response parameters are URL
		// encoded in the fragment.
		location = redirectURI.String() + "#" + form.Encode()
	}

	rw.Header().Set(consts.HeaderLocation, location)
	rw.WriteHeader(http.StatusSeeOther)
}

func (h *DefaultResponseModeHandler) guardRedirectFragment(ctx context.Context, location string) string {
	if provider, ok := h.Config.(RedirectFragmentGuardProvider); ok && provider.GetEnableRedirectFragmentGuard(ctx) {
		return location + "#_"
	}

	return location
}

// EncodeResponseForm encodes the response form if necessary. A failure to retrieve the JSON Web Key Set of a client a
// JWT-Secured Authorization Response is encrypted to is returned with its own error name and status, and a hint which
// names neither the location nor the reason; see ClientKeySetEncodeError.
func (h *DefaultResponseModeHandler) EncodeResponseForm(ctx context.Context, rm ResponseModeType, request AuthorizeRequester, parameters url.Values) (form url.Values, err error) {
	switch rm {
	case ResponseModeFormPostJWT, ResponseModeQueryJWT, ResponseModeFragmentJWT:
		client := request.GetClient()

		jclient, ok := client.(JARMClient)
		if !ok {
			return nil, errorsx.WithStack(ErrServerError.WithDebug("The client is not capable of handling the JWT-Secured Authorization Response Mode."))
		}

		if form, err = jarm.EncodeParameters(jarm.Generate(ctx, h.Config, jclient, request.GetSession(), parameters, slices.Concat(SecurityProfileEncodeOptions(ctx, h.Config, request.GetClient()), ResponseEncryptionEncodeOptions(ctx, h.Config, ResponseEncryptionTargetAuthorization))...)); err != nil {
			return nil, ClientKeySetEncodeError(err)
		}

		return form, nil
	default:
		return parameters, nil
	}
}

func (h *DefaultResponseModeHandler) handleWriteAuthorizeErrorFieldResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, rfc *RFC6749Error) {
	if strategy := h.Config.GetAuthorizeErrorFieldResponseStrategy(ctx); strategy != nil {
		strategy.WriteErrorFieldResponse(ctx, rw, request, rfc)
	} else {
		h.handleWriteAuthorizeErrorFieldResponseJSON(ctx, rw, rfc)
	}
}

func (h *DefaultResponseModeHandler) handleWriteAuthorizeErrorFieldResponseJSON(ctx context.Context, rw http.ResponseWriter, rfc *RFC6749Error) {
	// ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; JSON with a UTF-8 charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	rfc = withClientAuthenticationStatus(rw, rfc)

	var (
		data []byte
		err  error
	)

	if data, err = json.Marshal(rfc); err != nil {
		writeFallbackJSONError(ctx, h.Config, rw, err)

		return
	}

	rw.WriteHeader(rfc.CodeField)
	_, _ = rw.Write(data)
}

// setClientIDMetadataDocumentIssuer sets the RFC 9207 'iss' parameter of an authorization response to a client resolved
// from a Client ID Metadata Document when no ResponseModeParameterHandler set it. A JWT response mode carries the
// issuer in the response JWT instead.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-7
func setClientIDMetadataDocumentIssuer(ctx context.Context, config ResponseModeHandlerConfigurator, request AuthorizeRequester, rm ResponseModeType, parameters url.Values) {
	switch rm {
	case ResponseModeQueryJWT, ResponseModeFragmentJWT, ResponseModeFormPostJWT:
		return
	}

	if parameters.Has(consts.FormParameterIssuer) {
		return
	}

	if cimd, ok := config.(ClientIDMetadataDocumentConfigProvider); !ok || cimd.GetClientIDMetadataDocumentResolver(ctx) == nil {
		return
	}

	if !config.GetAuthorizationServerIdentificationEnabled(ctx) {
		return
	}

	// ASVS v5.0.0-10.2.2: a client needs a defense against mix-up attacks; the RFC 9207 iss parameter lets it validate
	// which server responded, and is added for a client resolved from a metadata document.
	if issuer := config.GetIssuer(ctx); len(issuer) != 0 && jwt.IsClientIDMetadataDocumentClient(request.GetClient()) {
		parameters.Set(consts.FormParameterIssuer, issuer)
	}
}

func setFAPI2SecurityProfileIssuer(ctx context.Context, config ResponseModeHandlerConfigurator, request AuthorizeRequester, rm ResponseModeType, parameters url.Values) {
	switch rm {
	case ResponseModeQueryJWT, ResponseModeFragmentJWT, ResponseModeFormPostJWT:
		return
	}

	if parameters.Has(consts.FormParameterIssuer) {
		return
	}

	// ASVS v5.0.0-10.2.2: a client needs a defense against mix-up attacks; the RFC 9207 iss parameter lets it validate
	// which server responded, and is always added for a client held to the FAPI 2.0 Security Profile.
	if issuer := config.GetIssuer(ctx); len(issuer) != 0 && IsFAPI2SecurityProfileClient(request.GetClient()) {
		parameters.Set(consts.FormParameterIssuer, issuer)
	}
}

// RFC9207ResponseModeParameterHandler adds the RFC 9207 'iss' parameter to the authorization response when GetIssuer
// is not empty and either GetAuthorizationServerIdentificationEnabled is true or the client is held to the FAPI 2.0
// Security Profile.
//
// See: https://datatracker.ietf.org/doc/html/rfc9207#section-2
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
type RFC9207ResponseModeParameterHandler struct {
	Config interface {
		IssuerProvider
		AuthorizationServerIdentificationProvider
	}
}

// ResponseModes returns the set of response modes the RFC 9207 issuer identification parameter handler applies to:
// query, fragment, form_post, and the implicit default mode.
func (h *RFC9207ResponseModeParameterHandler) ResponseModes() ResponseModeTypes {
	return ResponseModeTypes{
		ResponseModeDefault,
		ResponseModeQuery,
		ResponseModeFragment,
		ResponseModeFormPost,
	}
}

// WriteParameters injects the RFC 9207 'iss' parameter into the authorization response when GetIssuer is not empty and
// either GetAuthorizationServerIdentificationEnabled is true or the client is held to the FAPI 2.0 Security Profile.
//
// See: https://datatracker.ietf.org/doc/html/rfc9207#section-2
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
func (h *RFC9207ResponseModeParameterHandler) WriteParameters(ctx context.Context, request AuthorizeRequester, parameters url.Values) {
	if !h.Config.GetAuthorizationServerIdentificationEnabled(ctx) && (request == nil || !IsFAPI2SecurityProfileClient(request.GetClient())) {
		return
	}

	// ASVS v5.0.0-10.2.2: a client needs a defense against mix-up attacks; the RFC 9207 iss parameter lets it validate
	// which server responded.
	if issuer := h.Config.GetIssuer(ctx); len(issuer) != 0 {
		parameters.Set(consts.FormParameterIssuer, issuer)
	}
}

// ResponseModeHandler provides a contract for handling response modes.
type ResponseModeHandler interface {
	// ResponseModes returns a set of supported response modes handled
	// by the interface implementation.
	//
	// In an authorize request with any of the provide response modes
	// methods `WriteAuthorizeResponse` and `WriteAuthorizeError` will be
	// invoked to write the successful or error authorization responses respectively.
	ResponseModes() ResponseModeTypes

	// WriteAuthorizeResponse writes successful responses
	//
	// Implementations of this interface are expected to set the Cache-Control header to no-store and the Pragma header
	// to no-cache.
	WriteAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, response AuthorizeResponder)

	// WriteAuthorizeError writes error responses
	//
	// Implementations of this interface are expected to set the Cache-Control header to no-store and the Pragma header
	// to no-cache.
	WriteAuthorizeError(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, err error)

	// ResponseModesSupported returns the response modes the handler currently accepts, which is the set the
	// 'response_mode' parameter is parsed against and the server metadata advertises. It may be narrower than
	// ResponseModes when an accepted mode depends on configuration.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
	// See: https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#ResponseModes
	ResponseModesSupported(ctx context.Context) (modes ResponseModeTypes)
}

// ResponseModeParameterHandler handles the parameters of the response modes it supports.
type ResponseModeParameterHandler interface {
	// ResponseModes returns a set of supported response modes handled
	// by the interface implementation.
	//
	// In an authorize request with any of the provide response modes
	// methods `WriteAuthorizeResponse` and `WriteAuthorizeError` will be
	// invoked to write the successful or error authorization responses respectively.
	ResponseModes() ResponseModeTypes

	// WriteParameters is handed the parameters just before handing of to the response writer.
	WriteParameters(ctx context.Context, request AuthorizeRequester, parameters url.Values)
}

// ResponseModeTypes is a list of ResponseModeType values.
type ResponseModeTypes []ResponseModeType

// Has reports whether the slice contains the given response mode.
func (rs ResponseModeTypes) Has(item ResponseModeType) bool {
	return slices.Contains(rs, item)
}

// ResponseModeHandlerConfigurator is the configuration required by DefaultResponseModeHandler.
type ResponseModeHandlerConfigurator interface {
	ResponseModeParameterHandlerProvider
	FormPostHTMLTemplateProvider
	FormPostResponseProvider
	IssuerProvider
	AuthorizationServerIdentificationProvider
	JWTSecuredAuthorizeResponseModeStrategyProvider
	JWTSecuredAuthorizeResponseModeLifespanProvider
	MessageCatalogProvider
	SendDebugMessagesToClientsProvider
	AuthorizeErrorFieldResponseStrategyProvider
	UseLegacyErrorFormatProvider
}

var (
	_ ResponseModeHandler = (*DefaultResponseModeHandler)(nil)
)
