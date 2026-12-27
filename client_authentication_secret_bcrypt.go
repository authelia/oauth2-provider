// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"

	"golang.org/x/crypto/bcrypt"

	"authelia.com/provider/oauth2/x/errorsx"
)

// NewBCryptClientSecret returns a new BCryptClientSecret given a hash.
func NewBCryptClientSecret(hash string) *BCryptClientSecret {
	return &BCryptClientSecret{value: []byte(hash)}
}

// NewBCryptClientSecretPlain returns a new BCryptClientSecret given a plaintext secret.
func NewBCryptClientSecretPlain(rawSecret string, cost int) (secret *BCryptClientSecret, err error) {
	// ASVS v5.0.0-11.4.2: The secret is stored as a bcrypt hash. The caller chooses the cost, and
	// DefaultBCryptWorkFactor is 12.
	hashed, err := bcrypt.GenerateFromPassword([]byte(rawSecret), cost)
	if err != nil {
		return nil, err
	}

	return &BCryptClientSecret{value: hashed}, nil
}

// BCryptClientSecret is a ClientSecret stored as a bcrypt hash. Hashing slows each guess of a secret but does not limit
// how many are made; see ClientSecret.
type BCryptClientSecret struct {
	value []byte
}

// IsPlainText returns false as a bcrypt digest is not usable as a plaintext secret.
func (s *BCryptClientSecret) IsPlainText() (is bool) {
	return false
}

// GetPlainTextValue always returns an error as the plaintext value can't be recovered from a bcrypt digest.
func (s *BCryptClientSecret) GetPlainTextValue() (secret []byte, err error) {
	return nil, fmt.Errorf("this secret doesn't support plaintext")
}

// Compare returns nil if the given secret matches the bcrypt digest, otherwise it returns an error.
func (s *BCryptClientSecret) Compare(ctx context.Context, secret []byte) (err error) {
	// ASVS v5.0.0-11.4.2, v5.0.0-11.2.4: bcrypt compares the hashes in constant time.
	if err = bcrypt.CompareHashAndPassword(s.value, secret); err != nil {
		return errorsx.WithStack(err)
	}

	return nil
}

// Valid returns true if the secret is not nil and has a value.
func (s *BCryptClientSecret) Valid() (valid bool) {
	return s != nil && len(s.value) != 0
}
