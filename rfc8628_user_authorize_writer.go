// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/internal/consts"
)

// WriteRFC8628UserAuthorizeResponse writes a successful user-facing device authorization response as JSON with the
// cache-control headers required by RFC 8628.
func (f *Fosite) WriteRFC8628UserAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, _ DeviceAuthorizeRequester, responder DeviceUserAuthorizeResponder) {
	setHeaders(rw.Header(), responder.GetHeader())

	// ASVS v5.0.0-14.3.2: The response is marked no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, responder.ToMap())
}

// WriteRFC8628UserAuthorizeError writes an error response for the user-facing device authorization endpoint as JSON.
// Debug information is included only when the provider is configured to send debug messages to clients.
func (f *Fosite) WriteRFC8628UserAuthorizeError(ctx context.Context, rw http.ResponseWriter, req DeviceAuthorizeRequester, err error) {
	// ASVS v5.0.0-14.3.2: Error responses are marked no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	// ASVS v5.0.0-16.5.1: The internal cause of an error is withheld from the End-User unless
	// SendDebugMessagesToClients is set, which is not the default.
	rfcerr := ErrorToRFC6749Error(err).WithExposeDebug(f.Config.GetSendDebugMessagesToClients(ctx)).WithLocalizer(f.Config.GetMessageCatalog(ctx), getLangFromRequester(req))
	rfcerr = withClientAuthenticationStatus(rw, rfcerr)

	setClientAttestationChallengeHeader(rw, rfcerr)

	f.writeJSON(ctx, rw, rfcerr.CodeField, rfcerr)
}
