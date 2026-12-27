// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"bytes"
	"encoding/json"
	"fmt"

	"authelia.com/provider/jose"
)

// EncryptCompactJWK encrypts the plaintext as a compact serialized JWE to the recipient key. The 'alg' header is the
// 'alg' of the key, which is required, and the 'kid' header is the 'kid' of the key when it has one. A key whose 'use'
// or 'key_ops' does not permit the encryption is refused. No 'typ', 'cty' or 'zip' header is set.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func EncryptCompactJWK(plaintext []byte, recipient *jose.JSONWebKey, enc jose.ContentEncryption) (token string, err error) {
	switch {
	case recipient == nil:
		return "", errJWERecipientNil
	case recipient.Algorithm == "":
		return "", errJWERecipientAlgorithm
	}

	var encrypter jose.Encrypter

	// ASVS v5.0.0-11.3.3: Encrypted data is authenticated. Every JWE content encryption is authenticated encryption.
	if encrypter, err = jose.NewEncrypter(enc, jose.Recipient{Algorithm: jose.KeyAlgorithm(recipient.Algorithm), Key: recipient}, nil); err != nil {
		return "", fmt.Errorf("the JWE encrypter could not be created: %w", err)
	}

	var object *jose.JSONWebEncryption

	if object, err = encrypter.Encrypt(plaintext); err != nil {
		return "", fmt.Errorf("the JWE could not be encrypted: %w", err)
	}

	return object.CompactSerialize()
}

// DecryptCompactJSON decrypts a compact serialized JWE whose plaintext is a JSON object, such as the claims of an
// unsigned JWT. The 'alg' and 'enc' headers must be listed in algs and encs, and the key is the one whose 'kid' and
// 'alg' equal the 'kid' and 'alg' headers; its 'use' and 'key_ops' must permit the decryption. A JWE with a 'zip'
// header is refused, and so is a plaintext which is not a JSON object, such as a nested JWS.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10
func DecryptCompactJSON(token string, keys []jose.JSONWebKey, algs []jose.KeyAlgorithm, encs []jose.ContentEncryption) (header jose.Header, plaintext []byte, err error) {
	var object *jose.JSONWebEncryption

	// ASVS v5.0.0-11.3.2: Only approved ciphers are used. A JWE whose 'alg' or 'enc' is not listed is refused.
	if object, err = jose.ParseEncryptedCompact(token, algs, encs); err != nil {
		return jose.Header{}, nil, fmt.Errorf("the JWE could not be parsed: %w", err)
	}

	header = object.Header

	// OpenID4VCI 1.0 Section 10: compression is not supported.
	// ASVS v5.0.0-15.2.2: Decompression cannot exhaust memory. A compressed JWE is refused.
	if _, ok := header.ExtraHeaders[jose.HeaderKey("zip")]; ok {
		return header, nil, errJWECompression
	}

	if header.KeyID == "" {
		return header, nil, errJWEKeyIDMissing
	}

	var key *jose.JSONWebKey

	// RFC 7517 Section 4.5: keys sharing a 'kid' are told apart by 'alg'.
	for i := range keys {
		if keys[i].KeyID != header.KeyID {
			continue
		}

		if key == nil {
			key = &keys[i]
		}

		if keys[i].Algorithm == header.Algorithm {
			key = &keys[i]

			break
		}
	}

	switch {
	case key == nil:
		return header, nil, fmt.Errorf("the JWE 'kid' '%s' matches no decryption key", header.KeyID)
	// ASVS v5.0.0-11.3.2: Only approved ciphers are used. A key only decrypts with the algorithm it is labeled for.
	case key.Algorithm != header.Algorithm:
		// OpenID4VCI 1.0 Section 10.
		return header, nil, fmt.Errorf("the JWE 'alg' '%s' is not the 'alg' '%s' of the decryption key '%s'", header.Algorithm, key.Algorithm, key.KeyID)
	}

	var decrypted []byte

	if decrypted, err = object.Decrypt(key); err != nil {
		return header, nil, fmt.Errorf("the JWE could not be decrypted: %w", err)
	}

	if trimmed := bytes.TrimLeft(decrypted, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return header, nil, errJWEPlaintextNotObject
	}

	return header, decrypted, nil
}
