// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/subtle"
	"fmt"

	"authelia.com/provider/oauth2/x/errorsx"
)

// NewPlainTextClientSecret returns a new PlainTextClientSecret given a value.
func NewPlainTextClientSecret(value string) *PlainTextClientSecret {
	// MISS ASVS v5.0.0-11.4.2: Secrets must be stored with a password hashing function. This type keeps the secret in
	// plaintext, which 'client_secret_jwt' and symmetric algorithms need. Use BCryptClientSecret for any other client.
	return &PlainTextClientSecret{value: []byte(value)}
}

// PlainTextClientSecret is a ClientSecret stored as plain text.
type PlainTextClientSecret struct {
	value []byte
}

// IsPlainText returns true as the secret is held as plaintext.
func (s *PlainTextClientSecret) IsPlainText() (is bool) {
	return true
}

// GetPlainTextValue returns the plaintext secret.
func (s *PlainTextClientSecret) GetPlainTextValue() (secret []byte, err error) {
	return s.value, nil
}

// Compare returns nil if the given secret matches the plaintext secret using a constant time comparison, otherwise it
// returns an error.
func (s *PlainTextClientSecret) Compare(ctx context.Context, secret []byte) (err error) {
	// ASVS v5.0.0-11.2.4: The secrets are compared in constant time.
	if subtle.ConstantTimeCompare(s.value, secret) == 0 {
		return errorsx.WithStack(fmt.Errorf("secrets don't match"))
	}

	return nil
}

// Valid returns true if the secret is not nil and has a value.
func (s *PlainTextClientSecret) Valid() (valid bool) {
	return s != nil && len(s.value) != 0
}
