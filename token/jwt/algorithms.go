// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"slices"

	"authelia.com/provider/jose"
)

// ToSignatureAlgorithms converts configured JWS 'alg' values to their typed form.
//
// See: https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.1
func ToSignatureAlgorithms(algs []string) (out []jose.SignatureAlgorithm) {
	out = make([]jose.SignatureAlgorithm, 0, len(algs))

	for _, alg := range algs {
		out = append(out, jose.SignatureAlgorithm(alg))
	}

	return out
}

// ToAsymmetricSignatureAlgorithms converts configured JWS 'alg' values to their typed form, dropping 'none' and the
// HMAC algorithms. It is for verifying a JWT from a party whose keys are public, which a symmetric algorithm would let
// anyone holding the public key forge.
//
// See: https://datatracker.ietf.org/doc/html/rfc8725#section-3.1
func ToAsymmetricSignatureAlgorithms(algs []string) (out []jose.SignatureAlgorithm) {
	out = make([]jose.SignatureAlgorithm, 0, len(algs))

	for _, alg := range algs {
		// ASVS v5.0.0-9.1.2: The allowlist has no 'none' and no symmetric algorithm, so a public key cannot be used as
		// an HMAC secret.
		if alg == JSONWebTokenAlgNone || IsSignedJWTClientSecretAlgStr(alg) {
			continue
		}

		out = append(out, jose.SignatureAlgorithm(alg))
	}

	return out
}

// ToKeyAlgorithms converts configured JWE 'alg' values to their typed form.
//
// See: https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.1
func ToKeyAlgorithms(algs []string) (out []jose.KeyAlgorithm) {
	out = make([]jose.KeyAlgorithm, 0, len(algs))

	for _, alg := range algs {
		out = append(out, jose.KeyAlgorithm(alg))
	}

	return out
}

// IsIntegratedEncryptionAlgStr returns true if the given alg string is one of HPKEIntegratedEncryptionAlgorithms.
func IsIntegratedEncryptionAlgStr(alg string) (integrated bool) {
	return slices.Contains(HPKEIntegratedEncryptionAlgorithms, jose.KeyAlgorithm(alg))
}

// IsHPKEKeyEncryptionAlg returns true if the given alg is one of HPKEEncryptionKeyAlgorithms or
// HPKEPostQuantumEncryptionKeyAlgorithms.
func IsHPKEKeyEncryptionAlg(alg jose.KeyAlgorithm) (encryption bool) {
	return slices.Contains(HPKEEncryptionKeyAlgorithms, alg) || slices.Contains(HPKEPostQuantumEncryptionKeyAlgorithms, alg)
}

func hpkeKeyAlgorithms() []jose.KeyAlgorithm {
	return slices.Concat(HPKEEncryptionKeyAlgorithms, HPKEIntegratedEncryptionAlgorithms, HPKEPostQuantumEncryptionKeyAlgorithms)
}

// DefaultContentEncryption returns the JWE 'enc' value of a client which has registered the JWE 'alg' value without
// one, which is 'A128CBC-HS256', or an empty value for an algorithm of HPKEIntegratedEncryptionAlgorithms as a JWE which
// uses one must not have an 'enc' header.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
func DefaultContentEncryption(alg string) (enc jose.ContentEncryption) {
	if IsIntegratedEncryptionAlgStr(alg) {
		return ""
	}

	// ASVS v5.0.0-11.3.3, v5.0.0-11.3.5: Encrypted data is authenticated. The default combines AES-CBC with HMAC in
	// encrypt-then-MAC mode, and is the default OpenID Connect Registration requires.
	return jose.A128CBC_HS256
}

// ToContentEncryptions converts configured JWE 'enc' values to their typed form.
//
// See: https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.2
func ToContentEncryptions(encs []string) (out []jose.ContentEncryption) {
	out = make([]jose.ContentEncryption, 0, len(encs))

	for _, enc := range encs {
		out = append(out, jose.ContentEncryption(enc))
	}

	return out
}
