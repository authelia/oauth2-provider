// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"

	"authelia.com/provider/oauth2/internal/consts"
)

// IsPKCECodeVerifierMatch reports whether the 'code_verifier' matches the 'code_challenge' under the given
// 'code_challenge_method', comparing in constant time. Any method other than 'S256' is compared as 'plain'.
//
// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.6
func IsPKCECodeVerifierMatch(method, challenge, verifier string) (match bool) {
	// ASVS v5.0.0-10.4.6, v5.0.0-16.5.3: PKCE must mitigate code interception and fail securely; an empty challenge or
	// verifier never matches.
	if challenge == "" || verifier == "" {
		return false
	}

	if method == consts.PKCEChallengeMethodSHA256 {
		// ASVS v5.0.0-10.4.6, v5.0.0-11.4.3: the code_verifier must be checked using the S256 method; SHA-256 has a
		// 256-bit output.
		sum := sha256.Sum256([]byte(verifier))

		expected := make([]byte, base64.RawURLEncoding.EncodedLen(len(sum)))

		base64.RawURLEncoding.Strict().Encode(expected, sum[:])

		// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant-time; the challenge is compared without a
		// short circuit.
		return subtle.ConstantTimeCompare(expected, []byte(challenge)) == 1
	}

	// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant-time; the plain method, which v5.0.0-10.4.6
	// disallows, only reaches this when EnablePKCEPlainChallengeMethod is set, which is not the default.
	return subtle.ConstantTimeCompare([]byte(verifier), []byte(challenge)) == 1
}
