// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"crypto/rand"
	"crypto/rsa"

	"authelia.com/provider/oauth2/storage"
)

const (
	sig   = "sig"
	token = "token"
	keyID = "my_key"

	testTrustedIssuer = "trusted_issuer"

	hintRedeemed = "The JWT authorization grant was already redeemed."
)

const (
	issuer   = "https://as.example.com"
	tokenURL = "https://as.example.com/token"
	mtlsURL  = "https://mtls.as.example.com/token"
	parURL   = "https://as.example.com/par"
	listed   = "https://legacy.example.com"
	other    = "https://other.example.com"
)

var jwtBearerStores = []struct {
	name string
	new  func() fixtureStore
}{
	{name: "MemoryStore", new: func() fixtureStore { return storage.NewMemoryStore() }},
	{name: "HydratingMemoryStore", new: func() fixtureStore { return storage.NewHydratingMemoryStore() }},
}

var jwtBearerKey = func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	return key
}()
