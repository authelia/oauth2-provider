// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"crypto/sha256"

	"authelia.com/provider/oauth2/token/jwt"
)

const (
	// StatelessNonceSecretMinLength is the minimum length of the global secret the stateless nonce key is derived from.
	StatelessNonceSecretMinLength = 32

	statelessNonceVersion    byte = 1
	statelessNonceKeyInfo         = "authelia.com/provider/oauth2/rfc9449/nonce/v1"
	statelessNonceKeyLength       = 32
	statelessNonceTimeLength      = 8
	statelessNonceLength          = 1 + statelessNonceTimeLength + sha256.Size
)

// JTIMaxLength is the longest accepted 'jti' claim. RFC 9449 Section 11.1 recommends rejecting proofs carrying an
// unnecessarily large 'jti' (or storing only a hash of it) so that a client cannot exhaust the memory of the replay
// store, which retains every accepted value for the proof's 'iat' acceptance window. Section 4.2 only asks for at
// least 96 bits of pseudorandom data or a version 4 UUID, both of which are far shorter than this bound.
const JTIMaxLength = 255

// NonceMaxLength is the longest accepted 'nonce' claim, bounding what a DPoPReplayStorage that keys on the nonce
// retains. Server issued nonces (DefaultStrategy.NewDPoPNonce) are 43 characters.
const NonceMaxLength = 255

// RSAMinimumKeySize is the smallest accepted modulus for an RSA DPoP proof key. RFC 7518 Sections 3.3 and 3.5 require
// a key of at least 2048 bits for the RS* and PS* algorithms, which the JOSE layer does not enforce.
// MISS ASVS v5.0.0-11.2.3: cryptography needs at least 128 bits of security, which takes a 3072-bit RSA key, but this
// accepts 2048 bits, about 112, as RFC 7518 allows it. The minimum is not configurable.
const RSAMinimumKeySize = 2048

// RSAMaximumKeySize is the largest accepted modulus for an RSA DPoP proof key. Neither the JOSE layer nor crypto/rsa
// bounds the modulus, and the proof key is supplied by the client on every request, so without this check a proof
// carrying a very large key costs the server a modular exponentiation over that key before the signature is rejected.
const RSAMaximumKeySize = jwt.RSAMaximumKeySize
