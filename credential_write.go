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

// WriteCredentialResponse writes the Credential Response as JSON with 'Cache-Control: no-store': 200 with the
// credentials, or 202 when it carries a 'transaction_id'. When the request implements
// CredentialResponseEncryptionRequester with encryption parameters the body is a JWE encrypted to the key of the
// request instead, with the media type 'application/jwt'. When encryption is configured and the request does not
// implement CredentialResponseEncryptionRequester, a server error is written rather than a plaintext body. A
// 'DPoP-Nonce' header is written when DPoP nonces are required and the access token is DPoP-bound.
//
// A failure to encrypt is written as a server error, and the response is then lost: the side effects of
// NewCredentialResponse, such as a stored deferred transaction or notification record, are not undone.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func (f *Fosite) WriteCredentialResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, request CredentialRequester, response *CredentialResponse) {
	if response == nil {
		f.WriteCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Credential Response could not be written as it is nil.")))

		return
	}

	var (
		ar         AccessRequester
		encryption *CredentialResponseEncryption
		exposed    bool
	)

	if !reflection.IsNil(request) {
		ar = request.GetAccessRequester()

		var requester CredentialResponseEncryptionRequester

		if requester, exposed = request.(CredentialResponseEncryptionRequester); exposed {
			encryption = requester.GetResponseEncryption()
		}
	}

	// OpenID4VCI 1.0 Section 10: fail closed when the requested response encryption cannot be known.
	// ASVS v5.0.0-16.5.3: Errors must fail closed. The response is refused, never sent in plain text, when the
	// requested encryption is unknown.
	if !exposed && f.credentialIssuerEncryptionConfigured(ctx) {
		f.WriteCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Credential Request does not expose its response encryption.")))

		return
	}

	f.writeCredentialIssuerResponse(ctx, rw, r, ar, response, encryption)
}

// credentialIssuerEncryptionConfigured reports whether the Credential Issuer configuration enables encryption.
func (f *Fosite) credentialIssuerEncryptionConfigured(ctx context.Context) bool {
	provider, ok := f.Config.(CredentialIssuerConfigProvider)
	if !ok {
		return false
	}

	config := provider.GetCredentialIssuerConfig(ctx)

	return config != nil && config.Encryption != nil
}

func (f *Fosite) writeCredentialIssuerResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, ar AccessRequester, response *CredentialResponse, encryption *CredentialResponseEncryption) {
	var (
		body []byte
		err  error
	)

	// OpenID4VCI 1.0 Section 10: the body of 200 and 202 responses is encrypted; errors never are.
	switch {
	case encryption == nil:
	case response.encrypted != nil:
		body = response.encrypted
	default:
		// ASVS v5.0.0-16.5.3: Errors must fail closed. The credential is never sent in plain text when its encryption
		// fails.
		if body, err = encryptCredentialResponse(response, encryption); err != nil {
			f.WriteCredentialError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The Credential Response could not be encrypted: %s.", err)))

			return
		}
	}

	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. The credential is sent with no-store.
	setNoStoreHeaders(rw.Header())

	if !reflection.IsNil(ar) {
		f.writeDPoPNonceOnSuccess(ctx, rw, ar)
	}

	status := http.StatusOK

	// OpenID4VCI 1.0 Section 8.3.
	if response.TransactionID != "" {
		status = http.StatusAccepted
	}

	if encryption == nil {
		// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
		// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
		// guessed, and this one does not unless the application adds it.
		rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

		f.writeJSON(ctx, rw, status, response)

		return
	}

	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type. An encrypted response is a JWT.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJWT)
	rw.WriteHeader(status)
	_, _ = rw.Write(body)
}

// WriteCredentialError writes an error response for the Credential Endpoint with 'Cache-Control: no-store'. A rejected
// access token is answered with the RFC 6750 and RFC 9449 challenge due to r, a 405 names POST in the Allow header,
// and every error carries a JSON body.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.3.1
func (f *Fosite) WriteCredentialError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. Errors are sent with no-store as well.
	setNoStoreHeaders(rw.Header())

	var rfc *RFC6749Error

	// OpenID4VCI 1.0 Section 8.3.1.1.
	if ErrorToRFC6749Error(err).StatusCode() < http.StatusInternalServerError && IsBearerCredentialError(err) {
		rfc = f.WriteBearerAuthorizationChallenge(ctx, rw, r, err)
	} else {
		rfc = ErrorToRFC6749Error(err)
	}

	if rfc.CodeField == http.StatusMethodNotAllowed {
		rw.Header().Set(consts.HeaderAllow, http.MethodPost)
	}

	// ASVS v5.0.0-16.5.1: Error messages must be generic. Debug information is only sent when
	// SendDebugMessagesToClients is set, which is not the default.
	rfc = rfc.WithExposeDebug(f.Config.GetSendDebugMessagesToClients(ctx)).WithLegacyFormat(f.Config.GetUseLegacyErrorFormat(ctx))

	if r != nil {
		catalog := f.Config.GetMessageCatalog(ctx)

		rfc = rfc.WithLocalizer(catalog, i18n.GetLangFromRequest(catalog, r))
	}

	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, rfc.CodeField, rfc)
}
