// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewRevocationRequest handles incoming token revocation requests and validates various parameters.
//
// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.2
func (f *Fosite) NewRevocationRequest(ctx context.Context, r *http.Request) error {
	ctx = context.WithValue(ctx, RequestContextKey, r)

	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: The revocation endpoint accepts only the POST method.
	if r.Method != http.MethodPost {
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s' but expected 'POST'.", r.Method))
	} else if err := f.parseRequestForm(ctx, r, RequestMaxLength(ctx, f.Config, RevocationRequestMaxLengthProvider.GetRevocationRequestMaxLength, defaultRevocationRequestMaxLength), http.StatusBadRequest); err != nil {
		// ASVS v5.0.0-15.2.2: The size of the request is limited before it is parsed.
		return err
	} else if len(r.PostForm) == 0 {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The POST body can not be empty."))
	} else if err = ValidateRequestParametersNotRepeated(r.PostForm); err != nil {
		// ASVS v5.0.0-15.3.7: A repeated parameter is refused as its value would be ambiguous.
		return err
	}

	// ASVS v5.0.0-10.4.10: The client is authenticated before the token is revoked.
	client, _, err := f.AuthenticateClientWithAuthHandler(ctx, r, r.PostForm, f.Config.GetRevocationEndpointClientAuthStrategy(ctx))
	if err != nil {
		return err
	}

	token := r.PostForm.Get(consts.FormParameterToken)
	if token == "" {
		// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
		return errorsx.WithStack(ErrInvalidRequest.WithHintf("The '%s' parameter is required.", consts.FormParameterToken))
	}

	tokenTypeHint := TokenType(r.PostForm.Get(consts.FormParameterTokenTypeHint))

	var found = false

	for _, loader := range f.Config.GetRevocationHandlers(ctx) {
		// ASVS v5.0.0-10.4.9, v5.0.0-7.4.1: The client can revoke its refresh tokens and access tokens.
		if err = loader.RevokeToken(ctx, token, tokenTypeHint, client); err == nil {
			found = true
		} else if IsOutermostError(err, ErrUnknownRequest) {
			// do nothing.
		} else if err != nil {
			return err
		}
	}

	if !found {
		return errorsx.WithStack(ErrInvalidRequest)
	}

	return nil
}

// WriteRevocationResponse writes a token revocation response. The outermost RFC6749Error of the error decides the
// answer. The RFC 6749 Section 5.2 errors, the RFC 7009 Section 2.2.1 unsupported_token_type error,
// temporarily_unavailable with the status 503, and too_many_requests with the status 429 are answered as they are, the
// last being for an error raised ahead of the revocation handlers, such as by client authentication, as are the
// use_attestation_challenge and use_fresh_attestation errors of client authentication. Any other
// RFC6749Error is answered as invalid_request when its status is below 500 and as server_error otherwise, as is an
// error which is not an RFC6749Error or has no error name of its own.
//
// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.2
// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.2.1
// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
func (f *Fosite) WriteRevocationResponse(ctx context.Context, rw http.ResponseWriter, err error) {
	// ASVS v5.0.0-14.3.2: The response is marked no-store.
	setNoStoreHeaders(rw.Header())

	if err == nil {
		rw.WriteHeader(http.StatusOK)

		return
	}

	rfc, ok := AsRFC6749Error(err)

	switch {
	// ASVS v5.0.0-16.5.1: An unexpected error has a generic answer.
	case !ok, rfc.ErrorField == "", rfc.ErrorField == errUnknownErrorName:
		f.writeRevocationResponseError(ctx, rw, ErrServerError)
	case rfc.ErrorField == errInvalidClientName:
		answer := *ErrInvalidClient
		answer.challenge = rfc.challenge

		f.writeRevocationResponseError(ctx, rw, withClientAuthenticationStatus(rw, &answer))
	case clientAttestationResponseErrors[rfc.ErrorField] != nil:
		// Attestation-Based Client Authentication draft 12 Section 6.1 and Section 7.4.
		answer := *clientAttestationResponseErrors[rfc.ErrorField]
		answer.attestationChallenge = rfc.attestationChallenge

		setClientAttestationChallengeHeader(rw, &answer)

		f.writeRevocationResponseError(ctx, rw, &answer)
	case revocationResponseErrors[rfc.ErrorField] != nil:
		f.writeRevocationResponseError(ctx, rw, revocationResponseErrors[rfc.ErrorField])
	case rfc.StatusCode() < http.StatusInternalServerError:
		f.writeRevocationResponseError(ctx, rw, ErrInvalidRequest)
	default:
		f.writeRevocationResponseError(ctx, rw, ErrServerError)
	}
}

//nolint:unparam
func (f *Fosite) writeRevocationResponseError(ctx context.Context, rw http.ResponseWriter, rfc *RFC6749Error) {
	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	js, err := json.Marshal(rfc)
	if err != nil {
		// MISS ASVS v5.0.0-16.5.1: An unexpected error must have a generic answer. The text of the error is returned
		// here when the response can not be encoded, without escaping it for JSON.
		http.Error(rw, fmt.Sprintf(`{"error": "%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}

	rw.WriteHeader(rfc.CodeField)

	_, _ = rw.Write(js)
}
