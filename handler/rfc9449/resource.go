// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// AccessTokenFromRequest extracts the access token from an HTTP request and reports whether it was presented under the
// RFC 9449 DPoP authentication scheme (Authorization: DPoP <token>). When the DPoP scheme is not used it falls back to
// oauth2.AccessTokenFromRequest with opts (RFC 6750 Bearer header, then the access_token form body parameter, and the
// access_token URI query parameter only when oauth2.WithAccessTokenURIQueryParameter enables it), returning dpop=false.
// One or more spaces may separate the scheme from the token (RFC 9110 Section 11.4); a DPoP scheme without a token
// returns an empty token and dpop=false.
func AccessTokenFromRequest(r *http.Request, opts ...oauth2.AccessTokenFromRequestOption) (token string, dpop bool) {
	if scheme, value, found := strings.Cut(r.Header.Get(consts.HeaderAuthorization), " "); found && strings.EqualFold(scheme, oauth2.DPoPAccessToken) {
		if value = strings.TrimLeft(value, " "); value == "" {
			return "", false
		}

		return value, true
	}

	return oauth2.AccessTokenFromRequest(r, opts...), false
}

// ValidateResourceAccess performs the RFC 9449 7.1/7.2 resource-server checks for a DPoP-bound access token. boundJKT is
// the confirmed cnf.jkt the caller obtained via token introspection; accessToken is the raw token value the proof's
// 'ath' claim is verified against. On success it returns the validated proof.
//
// Error codes follow Section 7.1, which defines invalid_dpop_proof as indicating the proof "was deemed invalid based
// on the criteria of Section 4.3". So:
//
//   - Failures of those twelve criteria return oauth2.ErrInvalidDPoPProof.
//   - A missing or stale nonce returns oauth2.ErrUseDPoPNonce, so the caller can respond with a DPoP-Nonce challenge.
//   - Conditions that are not Section 4.3 criteria - a bound token presented under the wrong scheme (Section 7.2), or
//     a token that is not bound at all - return oauth2.ErrInvalidToken instead.
//
// The method is intended only for tokens already known to be DPoP-bound; an empty boundJKT is treated as caller misuse.
func (s *DefaultStrategy) ValidateResourceAccess(ctx context.Context, r *http.Request, accessToken, boundJKT string, requireNonce bool, alternates ...string) (parsed *oauth2.DPoPProof, err error) {
	// Not one of the RFC 9449 Section 4.3 criteria, so this reports ErrInvalidToken: an unbound token is caller
	// misuse and there is no proof to have been deemed invalid.
	if boundJKT == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidToken.WithHint("The access token is not bound to a DPoP key."))
	}

	// RFC 9449 7.2: a DPoP-bound access token MUST be presented under the DPoP authentication scheme. This reports
	// ErrInvalidToken, not ErrInvalidDPoPProof, as the wrong scheme is not one of the Section 4.3 criteria.
	token, dpop := AccessTokenFromRequest(r)
	// ASVS v5.0.0-10.3.5: stolen access tokens must not be usable, so a bound token presented as a bearer token is
	// refused.
	if !dpop || token != accessToken {
		// The client-facing hint stays generic so it does not reveal which sub-condition failed; the debug field (only
		// surfaced to clients when the server opts in) records the distinction for operators.
		return nil, errorsx.WithStack(oauth2.ErrInvalidToken.
			WithHint("The DPoP-bound access token was not presented using the DPoP authentication scheme.").
			WithDebugf("The access token must be presented via the DPoP scheme and match the introspected token (dpop scheme used: %t, token matches: %t).", dpop, token == accessToken))
	}

	var header string

	if header, err = singleDPoPHeader(r); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-10.3.5: stolen access tokens must not be usable, so a bound token without a proof is refused.
	if header == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The request to the protected resource requires a DPoP proof but none was provided."))
	}

	if parsed, err = s.ValidateDPoPProof(ctx, r.Method, oauth2.RequestURL(r), header, requireNonce, alternates...); err != nil {
		return nil, err
	}

	// RFC 9449 4.3 step 12: the 'ath' claim MUST equal the base64url SHA-256 hash of the access token's value.
	// ASVS v5.0.0-10.3.5: stolen access tokens must not be usable, so a proof which names no access token is refused.
	if parsed.AccessTokenHash == "" {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof is missing the required 'ath' claim."))
	}

	sum := sha256.Sum256([]byte(accessToken))

	// ASVS v5.0.0-10.3.5, v5.0.0-11.2.4: stolen access tokens must not be usable, so the proof must be for this token,
	// compared in constant time.
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(parsed.AccessTokenHash)) != 1 {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof 'ath' claim does not match the access token."))
	}

	// RFC 9449 4.3 step 12: the proof's public key MUST match the key the access token is bound to.
	// ASVS v5.0.0-10.3.5: stolen access tokens must not be usable, so the proof must be made with the key the token is
	// bound to.
	if parsed.Thumbprint != boundJKT {
		return nil, errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof key does not match the key the access token is bound to."))
	}

	return parsed, nil
}
