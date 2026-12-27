// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package sdjwt

import (
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"fmt"
	"slices"
)

// Digest returns the base64url-encoded digest of the US-ASCII bytes of input using the named hash algorithm. RFC 9901
// Section 4.2.3 and Section 4.3.1.
func Digest(hashAlgorithm, input string) (digest string, err error) {
	// ASVS v5.0.0-11.4.1: Only approved hash functions are used. One which is not listed is refused.
	hash, ok := hashAlgorithms[hashAlgorithm]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrHashAlgorithm, hashAlgorithm)
	}

	h := hash.New()
	h.Write([]byte(input))

	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// hashAlgorithmFromPayload returns the _sd_alg claim, sha-256 when absent, after checking it is permitted. RFC 9901
// Section 4.1.1 and Section 7.1 step 2.d.
func hashAlgorithmFromPayload(payload map[string]any, allowed []string) (name string, err error) {
	name = HashSHA256

	if raw, ok := payload[ClaimSDAlg]; ok {
		// ASVS v5.0.0-15.3.5: Untrusted values have their type checked. The name of the hash function is a string.
		if name, ok = raw.(string); !ok {
			return "", fmt.Errorf("%w: %s is not a string", ErrHashAlgorithm, ClaimSDAlg)
		}
	}

	if len(allowed) == 0 {
		allowed = defaultHashAlgorithms
	}

	// ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: Only approved hash functions of at least 256 bits are used. The token cannot
	// choose one the verifier does not permit, and only sha-256 is permitted by default.
	if _, ok := hashAlgorithms[name]; !ok || !slices.Contains(allowed, name) {
		return "", fmt.Errorf("%w: %q", ErrHashAlgorithm, name)
	}

	return name, nil
}
