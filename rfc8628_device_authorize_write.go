// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/internal/consts"
)

// WriteRFC862DeviceAuthorizeResponse writes a successful RFC 8628 device authorization endpoint response as JSON with
// the cache-control headers mandated by the specification. Any headers attached to the responder are copied to the
// HTTP response.
func (f *Fosite) WriteRFC862DeviceAuthorizeResponse(ctx context.Context, rw http.ResponseWriter, _ DeviceAuthorizeRequester, responder DeviceAuthorizeResponder) {
	setHeaders(rw.Header(), responder.GetHeader())

	// ASVS v5.0.0-14.3.2, v5.0.0-14.2.2: The device code and the user code are returned with no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, responder.ToMap())
}
