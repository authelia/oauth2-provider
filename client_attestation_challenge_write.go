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

// WriteClientAttestationChallengeResponse answers a request to the challenge endpoint of Attestation-Based Client
// Authentication. It is not found unless ClientAttestationConfig.ChallengeEndpoint is set and accepts only POST. The
// response is a 200 JSON response with the 'attestation_challenge' member and 'Cache-Control: no-store', and a
// 'DPoP-Nonce' header when DPoP nonces are required. A DPoP nonce which cannot be issued answers 'server_error'.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12#section-6.3
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07#section-8
func (f *Fosite) WriteClientAttestationChallengeResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request) {
	config := getClientAttestationConfig(ctx, f.Config)

	if config == nil || config.ChallengeEndpoint == "" {
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHint("The challenge endpoint is not available.").WithCode(http.StatusNotFound))

		return
	}

	// ASVS v5.0.0-4.1.4: The challenge endpoint accepts only the POST method.
	if r.Method != http.MethodPost {
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHintf("HTTP method is '%s', expected 'POST'.", r.Method).WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodPost))

		return
	}

	challenge, err := newClientAttestationChallenge(ctx, f.Config, GetClock(ctx, f.Config).NowUTC())
	if err != nil {
		f.writeErrorJSONRFC(ctx, rw, ErrorToRFC6749Error(errorsx.WithStack(err)))

		return
	}

	var nonce string

	// Draft 12 Section 6.3: the response MUST include a fresh DPoP nonce when the server requires them.
	if f.Config.GetDPoPEnabled(ctx) && f.Config.GetDPoPNonceRequired(ctx) {
		strategy := f.Config.GetDPoPStrategy(ctx)
		if strategy == nil {
			f.writeErrorJSONRFC(ctx, rw, ErrServerError.WithDebug("The DPoP nonce for the challenge response could not be issued as no DPoP strategy is configured."))

			return
		}

		if nonce, err = strategy.NewDPoPNonce(ctx); err != nil {
			f.writeErrorJSONRFC(ctx, rw, ErrServerError.WithWrap(err).WithDebugf("The DPoP nonce for the challenge response could not be issued: %s.", err.Error()))

			return
		}
	}

	// ASVS v5.0.0-14.3.2: A challenge must be fresh, so it is returned with no-store.
	setNoStoreHeaders(rw.Header())
	// ASVS v5.0.0-4.1.1: The content type matches the JSON body.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	if nonce != "" {
		rw.Header().Set(consts.HeaderDPoPNonce, nonce)
	}

	f.writeJSON(ctx, rw, http.StatusOK, map[string]string{clientAttestationChallengeResponseMember: challenge})
}
