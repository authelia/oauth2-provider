// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwtgrant_test

import "authelia.com/provider/jose"

const (
	testName   = "JWT Authorization Grant"
	testIssuer = "https://issuer.example.com"
	testURI    = "https://issuer.example.com/jwks.json"
)

var testAlgs = []jose.SignatureAlgorithm{jose.RS256}
