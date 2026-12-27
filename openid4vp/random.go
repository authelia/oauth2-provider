// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// Signature returns the unpadded base64url SHA-256 digest of a secret value, the form in which the transaction ID and
// the response code are stored.
func Signature(value string) (signature string) {
	// ASVS v5.0.0-11.4.3: a hash used for integrity must be collision resistant with at least 256 bits of output, which
	// SHA-256 is. The value has 256 bits of entropy, so it needs no password hash.
	digest := sha256.Sum256([]byte(value))

	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// randomValue returns 256 bits from crypto/rand as unpadded base64url, which uses only the URL-safe alphabet
// required of nonce and state. OpenID4VP 1.0 Section 5.2.
func randomValue() (value string, err error) {
	data := make([]byte, randomBytes)

	// ASVS v5.0.0-11.5.1: a value which must not be guessed needs at least 128 bits of entropy from a CSPRNG; this has
	// 256.
	if _, err = rand.Read(data); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(data), nil
}
