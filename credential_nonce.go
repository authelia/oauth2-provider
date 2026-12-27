// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"
	"slices"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialNonceResponse is the Nonce Response.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2
type CredentialNonceResponse struct {
	CNonce string `json:"c_nonce"`
}

// NewCredentialNonceResponse handles a Nonce Request, which is unauthenticated. The endpoint is not found unless a
// credential configuration requires cryptographic key binding, and accepts only POST.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.1
func (f *Fosite) NewCredentialNonceResponse(ctx context.Context, r *http.Request) (response *CredentialNonceResponse, err error) {
	var config *CredentialIssuerConfig

	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	// OpenID4VCI 1.0 Section 7.
	if config == nil || !slices.ContainsFunc(config.Configurations, (*CredentialConfiguration).RequiresBinding) {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The Nonce Endpoint is not available.").WithCode(http.StatusNotFound))
	}

	// OpenID4VCI 1.0 Section 7.1.
	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: Only the supported HTTP method may be used, and a safe method must not reach
	// sensitive functionality.
	if r.Method != http.MethodPost {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodPost))
	}

	if err = ValidateCredentialIssuerConfig(f.Config.GetIssuer(ctx), config); err != nil {
		return nil, err
	}

	if config.Strategy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var nonce string

	if nonce, err = config.Strategy.NewCredentialNonce(ctx); err != nil {
		return nil, err
	}

	return &CredentialNonceResponse{CNonce: nonce}, nil
}

// WriteCredentialNonceResponse writes the Nonce Response as a 200 JSON response with 'Cache-Control: no-store', and a
// 'DPoP-Nonce' header when DPoP nonces are required.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2
func (f *Fosite) WriteCredentialNonceResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request, response *CredentialNonceResponse) {
	if response == nil {
		f.WriteCredentialNonceError(ctx, rw, r, errorsx.WithStack(ErrServerError.WithDebug("The Nonce Response could not be written as it is nil.")))

		return
	}

	// ASVS v5.0.0-14.3.2: Sensitive data must not be cached. The nonce is sent with no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	// OpenID4VCI 1.0 Section 7.2.
	if f.Config.GetDPoPEnabled(ctx) && f.Config.GetDPoPNonceRequired(ctx) {
		f.setDPoPNonceHeader(ctx, rw)
	}

	f.writeJSON(ctx, rw, http.StatusOK, response)
}

// WriteCredentialNonceError writes an error response for the Nonce Endpoint as JSON with 'Cache-Control: no-store'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7
func (f *Fosite) WriteCredentialNonceError(ctx context.Context, rw http.ResponseWriter, r *http.Request, err error) {
	f.writeErrorJSONRFC(ctx, rw, ErrorToRFC6749Error(err))
}
