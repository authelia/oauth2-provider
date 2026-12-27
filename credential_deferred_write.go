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
// with the credentials, or 202 when it defers again. With DeferredCredentialRequest.ResponseEncryption the body is a
// JWE encrypted to the key of the request instead, with the media type 'application/jwt'. When encryption is
// configured a nil request is written as a server error rather than a plaintext body. A 'DPoP-Nonce' header is
// written when DPoP nonces are required and the access token is DPoP-bound.
//
// A response with credentials is encrypted by NewDeferredCredentialResponse before the transaction is deleted or a
// notification record is stored, so a failure to encrypt it keeps the transaction for a retry, and that body is
// written as is. A failure to encrypt a response which defers again is written as a server error.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.2
func (f *Fosite) WriteDeferredCredentialResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, request *DeferredCredentialRequest, response *CredentialResponse) {
	if response == nil {
		f.WriteDeferredCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Deferred Credential Response could not be written as it is nil.")))

		return
	}

	var (
		ar         AccessRequester
		encryption *CredentialResponseEncryption
	)

	if request != nil {
		ar, encryption = request.AccessRequester, request.ResponseEncryption
	} else if f.credentialIssuerEncryptionConfigured(ctx) {
		// OpenID4VCI 1.0 Section 10: fail closed when the requested response encryption cannot be known.
		// ASVS v5.0.0-16.5.3: Errors must fail closed. The response is refused, never sent in plain text, when the
		// requested encryption is unknown.
		f.WriteDeferredCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Deferred Credential Request does not expose its response encryption.")))

		return
	}

	f.writeCredentialIssuerResponse(ctx, rw, r, ar, response, encryption)
}

// WriteDeferredCredentialError writes an error response for the Deferred Credential Endpoint as WriteCredentialError
// does.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9.3
func (f *Fosite) WriteDeferredCredentialError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	f.WriteCredentialError(ctx, rw, r, err)
}
