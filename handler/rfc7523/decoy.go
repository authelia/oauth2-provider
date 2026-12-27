// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"sync"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

func verifyDecoy(token *jwt.JSONWebToken) {
	if len(token.Headers) == 0 {
		return
	}

	// ASVS v5.0.0-16.5.1: Internal data is not exposed by a security-sensitive error. A signature is verified for an
	// unknown issuer too, so the response time does not reveal which issuers are trusted.
	if key := decoyKey(jose.SignatureAlgorithm(token.Headers[0].Algorithm)); key != nil {
		_ = token.Claims(key, &jwt.Claims{})
	}
}

func decoyKey(alg jose.SignatureAlgorithm) any {
	switch alg {
	case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
		return decoyRSAKey()
	case jose.ES256:
		return decoyECDSAKey(elliptic.P256())
	case jose.ES384:
		return decoyECDSAKey(elliptic.P384())
	case jose.ES512:
		return decoyECDSAKey(elliptic.P521())
	case jose.HS256, jose.HS384, jose.HS512:
		return decoyHMACKey
	case jose.EdDSA, jose.Ed25519:
		return decoyEd25519Key()
	case jose.ML_DSA_44:
		return decoyMLDSA44Key()
	case jose.ML_DSA_65:
		return decoyMLDSA65Key()
	case jose.ML_DSA_87:
		return decoyMLDSA87Key()
	default:
		return nil
	}
}

func newDecoyMLDSAKey(params mldsa.Parameters) func() *mldsa.PublicKey {
	return sync.OnceValue(func() *mldsa.PublicKey {
		key, err := mldsa.NewPrivateKey(params, make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			return nil
		}

		return key.PublicKey()
	})
}

func decoyECDSAKey(curve elliptic.Curve) *ecdsa.PublicKey {
	params := curve.Params()
	size := (params.BitSize + 7) / 8

	point := make([]byte, 1+2*size)
	point[0] = 4

	params.Gx.FillBytes(point[1 : 1+size])
	params.Gy.FillBytes(point[1+size:])

	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil
	}

	return key
}
