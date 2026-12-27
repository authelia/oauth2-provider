// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwkset

// RSAMinimumKeySize is the size in bits of the smallest RSA key which is usable.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
// MISS ASVS v5.0.0-11.2.3: Keys must provide at least 128 bits of security, which for RSA is 3072 bits. A 2048 bit key
// provides about 112 bits, and is the minimum OpenID Federation 1.0 Section 5.2.1 requires to be accepted.
const RSAMinimumKeySize = 2048

var (
	signingKeyOperations = []string{"sign", "verify"}

	encryptionKeyOperations = []string{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"}

	encryptionAlgorithmPrefixes = []string{"RSA1_5", "RSA-OAEP", "ECDH-", "PBES2-", "HPKE-", "A128", "A192", "A256", "dir"}
)
