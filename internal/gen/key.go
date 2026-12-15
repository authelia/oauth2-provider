// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package gen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

// MustRSAKey generates a 2048 bit RSA key and panics on failure.
func MustRSAKey() *rsa.PrivateKey {
	return must(rsa.GenerateKey(rand.Reader, 2048))
}

// MustES256Key generates an ECDSA key on the P-256 curve and panics on failure.
func MustES256Key() *ecdsa.PrivateKey {
	return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
}

// MustES521Key generates an ECDSA key on the P-521 curve and panics on failure.
func MustES521Key() *ecdsa.PrivateKey {
	return must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}

	return value
}
