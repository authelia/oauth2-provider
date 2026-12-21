// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// WriteCredentialResponse writes the Credential Response as a 200 JSON response with 'Cache-Control: no-store', and a
// 'DPoP-Nonce' header when DPoP nonces are required and the access token is DPoP-bound.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
func (f *Fosite) WriteCredentialResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, request CredentialRequester, response *CredentialResponse) {
	if response == nil {
		f.WriteCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Credential Response could not be written as it is nil.")))

		return
	}

	setNoStoreHeaders(rw.Header())
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	if !reflection.IsNil(request) {
		if ar := request.GetAccessRequester(); !reflection.IsNil(ar) {
			f.writeDPoPNonceOnSuccess(ctx, rw, ar)
		}
	}

	f.writeJSON(ctx, rw, http.StatusOK, response)
}

// WriteCredentialError writes an error response for the Credential Endpoint with 'Cache-Control: no-store'. A rejected
// access token is answered with the RFC 6750 and RFC 9449 challenge due to r, a 405 names POST in the Allow header,
// and every error carries a JSON body.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1
func (f *Fosite) WriteCredentialError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	setNoStoreHeaders(rw.Header())

	var rfc *RFC6749Error

	// OpenID4VCI 1.0 Section 8.3.1.1.
	if IsBearerCredentialError(err) {
		rfc = f.WriteBearerAuthorizationChallenge(ctx, rw, r, err)
	} else {
		rfc = ErrorToRFC6749Error(err)
	}

	if rfc.CodeField == http.StatusMethodNotAllowed {
		rw.Header().Set(consts.HeaderAllow, http.MethodPost)
	}

	rfc = rfc.WithExposeDebug(f.Config.GetSendDebugMessagesToClients(ctx)).WithLegacyFormat(f.Config.GetUseLegacyErrorFormat(ctx))

	if r != nil {
		catalog := f.Config.GetMessageCatalog(ctx)

		rfc = rfc.WithLocalizer(catalog, i18n.GetLangFromRequest(catalog, r))
	}

	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, rfc.CodeField, rfc)
}
