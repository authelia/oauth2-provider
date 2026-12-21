// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/x/errorsx"
)

// WriteDeferredCredentialResponse writes the Deferred Credential Response as JSON with 'Cache-Control: no-store': 200
// with the credentials, or 202 when it defers again. A 'DPoP-Nonce' header is written when DPoP nonces are required
// and the access token is DPoP-bound.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
func (f *Fosite) WriteDeferredCredentialResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, request *DeferredCredentialRequest, response *CredentialResponse) {
	if response == nil {
		f.WriteDeferredCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Deferred Credential Response could not be written as it is nil.")))

		return
	}

	var ar AccessRequester

	if request != nil {
		ar = request.AccessRequester
	}

	f.writeCredentialIssuerResponse(ctx, rw, ar, response)
}

// WriteDeferredCredentialError writes an error response for the Deferred Credential Endpoint as WriteCredentialError
// does.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func (f *Fosite) WriteDeferredCredentialError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	f.WriteCredentialError(ctx, rw, r, err)
}
