// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewPushedAuthorizeResponse executes the handlers and builds the response.
func (f *Fosite) NewPushedAuthorizeResponse(ctx context.Context, request AuthorizeRequester, session Session) (responder PushedAuthorizeResponder, err error) {
	// Get handlers. If no handlers are defined, this is considered a misconfigured Fosite instance.
	provider, ok := f.Config.(PushedAuthorizeRequestHandlersProvider)
	if !ok {
		return nil, errorsx.WithStack(ErrServerError.WithHint(ErrorPARNotSupported).WithDebug(DebugPARRequestsHandlerMissing))
	}

	var response = &PushedAuthorizeResponse{
		Header: http.Header{},
		Extra:  map[string]any{},
	}

	ctx = context.WithValue(ctx, AuthorizeRequestContextKey, request)
	ctx = context.WithValue(ctx, PushedAuthorizeResponseContextKey, response)

	request.SetSession(session)

	for _, h := range provider.GetPushedAuthorizeEndpointHandlers(ctx) {
		if err = h.HandlePushedAuthorizeEndpointRequest(ctx, request, response); err != nil {
			return nil, err
		}
	}

	// RFC 9126 Section 2.2: a successful response carries the 'request_uri' the stored request is referenced by.
	// ASVS v5.0.0-16.5.3: fail securely; a response without a request_uri is an error rather than a success.
	if response.GetRequestURI() == "" {
		return nil, errorsx.WithStack(ErrServerError.WithDebug(DebugPARRequestURIMissing))
	}

	return response, nil
}

// WritePushedAuthorizeResponse writes the PAR response.
func (f *Fosite) WritePushedAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, response PushedAuthorizeResponder) {
	setHeaders(rw.Header(), response.GetHeader())

	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached; Cache-Control: no-store and Pragma:
	// no-cache are set.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; JSON with a UTF-8 charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusCreated, response.ToMap())
}

// WritePushedAuthorizeError writes the PAR error.
func (f *Fosite) WritePushedAuthorizeError(ctx context.Context, rw http.ResponseWriter, request AuthorizeRequester, err error) {
	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached; Cache-Control: no-store and Pragma:
	// no-cache are set.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: a response must declare a Content-Type matching its body; JSON with a UTF-8 charset.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	// RFC 9449 Section 8: the 'use_dpop_nonce' error carries the nonce to retry with in the DPoP-Nonce header.
	if f.isErrUseDPoPNonce(ctx, err) {
		f.setDPoPNonceHeader(ctx, rw)
	}

	// ASVS v5.0.0-16.5.1: internal error detail must not reach the consumer; the debug field is withheld unless
	// SendDebugMessagesToClients is set, which is not the default.
	rfcerr := ErrorToRFC6749Error(err).WithLegacyFormat(f.Config.GetUseLegacyErrorFormat(ctx)).
		WithExposeDebug(f.Config.GetSendDebugMessagesToClients(ctx)).WithLocalizer(f.Config.GetMessageCatalog(ctx), getLangFromRequester(request))

	rfcerr = withClientAuthenticationStatus(rw, rfcerr)

	setClientAttestationChallengeHeader(rw, rfcerr)

	f.writeJSON(ctx, rw, rfcerr.CodeField, rfcerr)
}
