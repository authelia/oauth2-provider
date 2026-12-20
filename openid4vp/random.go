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
	digest := sha256.Sum256([]byte(value))

	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// randomValue returns 256 bits from crypto/rand as unpadded base64url, which uses only the URL-safe alphabet
// required of nonce and state. OpenID4VP 1.0 Section 5.2.
func randomValue() (value string, err error) {
	data := make([]byte, randomBytes)

	if _, err = rand.Read(data); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(data), nil
}
