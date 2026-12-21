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

	setNoStoreHeaders(rw.Header())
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
