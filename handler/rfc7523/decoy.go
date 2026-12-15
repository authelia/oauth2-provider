// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"crypto/ecdsa"
	"crypto/elliptic"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

func verifyDecoy(token *jwt.JSONWebToken) {
	if len(token.Headers) == 0 {
		return
	}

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
	default:
		return nil
	}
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
