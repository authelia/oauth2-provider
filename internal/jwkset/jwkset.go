// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package jwkset holds the rules for the keys of the 'jwks' metadata parameter of OpenID Federation 1.0.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
package jwkset

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// RSAMinimumKeySize is the size in bits of the smallest RSA key which is usable.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
const RSAMinimumKeySize = 2048

// Uses checks the 'use' of the keys of a JWK Set, each of which is given to Add before Check is called. The zero value
// is ready to use.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
type Uses struct {
	signing                     bool
	encryption, unlabeled, both int
}

// Add adds a key by its 'use', 'key_ops' and 'alg'. It returns an error for a key without a 'use' which is a signing
// key and an encryption key.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func (u *Uses) Add(use string, operations []string, alg string) (err error) {
	signing, encryption := purposes(use, operations, alg)

	u.signing = u.signing || signing

	if encryption {
		u.encryption++
	}

	if use != "" {
		return nil
	}

	u.unlabeled++

	if !encryption {
		return nil
	}

	u.both++

	if signing {
		return errors.New("has a key without a 'use' which is a signing key and an encryption key")
	}

	return nil
}

// Check returns an error when the keys have an encryption key and a key without a 'use', unless every key without a
// 'use' is an encryption key and no key is a signing key.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func (u *Uses) Check() (err error) {
	switch {
	case u.encryption == 0 || u.unlabeled == 0:
		return nil
	case u.both == u.unlabeled && !u.signing:
		return nil
	default:
		return errors.New("has an encryption key and a key without a 'use'")
	}
}

// IsUsable returns true if the key is a valid public key whose size ValidateRSAKeySize accepts.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func IsUsable(key *jose.JSONWebKey) (usable bool) {
	return key.IsPublic() && key.Valid() && ValidateRSAKeySize(key) == nil
}

// ValidateRSAKeySize returns an error if the key is an RSA key which is smaller than RSAMinimumKeySize or larger than
// jwt.RSAMaximumKeySize.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func ValidateRSAKeySize(key *jose.JSONWebKey) (err error) {
	if err = jwt.ValidateRSAKeyMaximumSize(key); err != nil {
		return err
	}

	if public, ok := key.Public().Key.(*rsa.PublicKey); ok && public.N.BitLen() < RSAMinimumKeySize {
		return fmt.Errorf("the JSON Web Key is a %d bit RSA key but keys of at least %d bits are required", public.N.BitLen(), RSAMinimumKeySize)
	}

	return nil
}

// IsEncryptionAlgorithm returns true if the 'alg' is one of a key which encrypts.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func IsEncryptionAlgorithm(alg string) (encryption bool) {
	return slices.ContainsFunc(encryptionAlgorithmPrefixes, func(prefix string) bool { return strings.HasPrefix(alg, prefix) })
}

func purposes(use string, operations []string, alg string) (signing, encryption bool) {
	switch use {
	case "":
		break
	case consts.JSONWebTokenUseSignature:
		return true, false
	case consts.JSONWebTokenUseEncryption:
		return false, true
	default:
		return false, false
	}

	for _, operation := range operations {
		signing = signing || slices.Contains(signingKeyOperations, operation)
		encryption = encryption || slices.Contains(encryptionKeyOperations, operation)
	}

	if signing || encryption {
		return signing, encryption
	}

	if alg == "" {
		return false, false
	}

	encryption = IsEncryptionAlgorithm(alg)

	return !encryption, encryption
}

var (
	signingKeyOperations = []string{"sign", "verify"}

	encryptionKeyOperations = []string{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"}

	encryptionAlgorithmPrefixes = []string{"RSA1_5", "RSA-OAEP", "ECDH-", "PBES2-", "HPKE-", "A128", "A192", "A256", "dir"}
)
