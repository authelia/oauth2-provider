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

// WriteCredentialOfferResponse writes the Credential Offer as a 200 JSON response with 'Cache-Control: no-store'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.3
func (f *Fosite) WriteCredentialOfferResponse(ctx context.Context, rw http.ResponseWriter, offer *CredentialOffer) {
	if offer == nil {
		f.WriteCredentialOfferError(ctx, rw, errorsx.WithStack(ErrServerError.WithDebug("The Credential Offer could not be written as it is nil.")))

		return
	}

	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. The offer is sent with no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, offer)
}

// WriteCredentialOfferError writes an error response for the Credential Offer Endpoint as JSON with
// 'Cache-Control: no-store'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.3
func (f *Fosite) WriteCredentialOfferError(ctx context.Context, rw http.ResponseWriter, err error) {
	f.writeErrorJSONRFC(ctx, rw, ErrorToRFC6749Error(err))
}
