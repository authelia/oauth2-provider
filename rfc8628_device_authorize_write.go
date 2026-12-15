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

	setNoStoreHeaders(rw.Header())
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, responder.ToMap())
}
