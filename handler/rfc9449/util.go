// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"errors"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/urls"
	"authelia.com/provider/oauth2/x/errorsx"
)

func singleDPoPHeader(r *http.Request) (header string, err error) {
	// ASVS v5.0.0-15.3.7: parameter pollution must be prevented, so a request with more than one DPoP header is
	// refused.
	if len(r.Header.Values(consts.HeaderDPoP)) > 1 {
		return "", errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The request contains more than one DPoP proof but only one is allowed."))
	}

	return r.Header.Get(consts.HeaderDPoP), nil
}

func validateDPoPJKT(jkt string) (err error) {
	// ASVS v5.0.0-2.2.1: input must be validated against its expected structure, so 'dpop_jkt' must be a SHA-256
	// thumbprint.
	if jkt != "" && !oauth2.IsValidDPoPJWKThumbprint(jkt) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHintf("The 'dpop_jkt' parameter must be the base64url encoded SHA-256 JWK Thumbprint of the DPoP proof-of-possession public key, which is %d characters long.", oauth2.DPoPJWKThumbprintLength))
	}

	return nil
}

// normalizeHTU prepares an absolute URI for the RFC 9449 4.3 'htu' comparison. RFC 9449 requires servers to apply
// syntax-based normalization (RFC 3986 Section 6.2.2) and scheme-based normalization (RFC 3986 Section 6.2.3) before
// comparing, and to compare ignoring the query and fragment parts.
func normalizeHTU(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}

	if u.Scheme == "" || u.Host == "" {
		return "", errors.New("the URI is not absolute")
	}

	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""

	return urls.Normalize(u), nil
}
