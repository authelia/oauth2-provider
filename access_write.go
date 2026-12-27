// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
)

// WriteAccessResponse writes the successful token endpoint response per RFC 6749 Section 5.1 as JSON with the required
// cache-control headers. Use WriteAccessError to send error responses.
func (f *Fosite) WriteAccessResponse(ctx context.Context, rw http.ResponseWriter, request AccessRequester, response AccessResponder) {
	// ASVS v5.0.0-14.3.2, v5.0.0-14.2.2: Tokens are returned with no-store so that browsers and caches do not keep
	// them.
	setNoStoreHeaders(rw.Header())

	f.writeDPoPNonceOnSuccess(ctx, rw, request)

	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, response.ToMap())
}

// writeDPoPNonceOnSuccess supplies the client with a fresh nonce to carry into its next DPoP proof. A nonce is only
// issued when nonces are required, as each one issued is persisted for the nonce lifespan.
//
// See: https://www.rfc-editor.org/rfc/rfc9449#section-8.2
func (f *Fosite) writeDPoPNonceOnSuccess(ctx context.Context, rw http.ResponseWriter, request Requester) {
	if !f.Config.GetDPoPEnabled(ctx) || !f.Config.GetDPoPNonceRequired(ctx) {
		return
	}

	strategy := f.Config.GetDPoPStrategy(ctx)
	if strategy == nil {
		return
	}

	if reflection.IsNil(request) {
		return
	}

	dpop, ok := request.GetSession().(DPoPBoundSession)
	if !ok || dpop.GetDPoPJWKThumbprint() == "" {
		return
	}

	if nonce, nonceErr := strategy.NewDPoPNonce(ctx); nonceErr == nil {
		rw.Header().Set(consts.HeaderDPoPNonce, nonce)
	}
}
