// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

// ExampleApplyFAPI2SecurityProfile shows an authorization server held to the FAPI 2.0 Security Profile. The profile
// options are applied before composing, and the composed configuration is validated with the strategy passed to
// Compose, which signs with ES256 as the profile requires.
func ExampleApplyFAPI2SecurityProfile() {
	ctx := context.Background()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	issuer, _ := jwt.NewDefaultIssuer(jose.JSONWebKey{Key: key, KeyID: "fapi", Algorithm: string(jose.ES256), Use: "sig"})

	config := &oauth2.Config{
		Issuer:       "https://auth.example.com",
		GlobalSecret: []byte("a-global-secret-of-at-least-32-bytes"),
		DPoPEnabled:  true,
	}

	compose.ApplyFAPI2SecurityProfile(config)

	signer := &jwt.DefaultStrategy{Config: config, Issuer: issuer}

	strategy := &compose.CommonStrategy{
		CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(func(context.Context) (any, error) { return key, nil }, signer, config),
		Strategy:                   signer,
	}

	_ = compose.Compose(config, storage.NewMemoryStore(), strategy,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2PKCEFactory,
		compose.PushedAuthorizeHandlerFactory,
		compose.DPoPAuthorizeFactory,
		compose.DPoPTokenFactory,
	)

	if err := compose.ValidateFAPI2SecurityProfile(ctx, config, strategy); err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println("valid")

	// Output: valid
}

// ExampleApplyOAuth21Profile shows an authorization server held to The OAuth 2.1 Authorization Framework. The profile
// options are applied before composing, and the composed configuration is validated once the handlers are registered.
func ExampleApplyOAuth21Profile() {
	ctx := context.Background()

	key, _ := rsa.GenerateKey(rand.Reader, 2048)

	config := &oauth2.Config{
		Issuer:       "https://auth.example.com",
		GlobalSecret: []byte("a-global-secret-of-at-least-32-bytes"),
	}

	compose.ApplyOAuth21Profile(config)

	signer := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

	strategy := &compose.CommonStrategy{
		CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(func(context.Context) (any, error) { return key, nil }, signer, config),
		Strategy:                   signer,
	}

	_ = compose.Compose(config, storage.NewMemoryStore(), strategy,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2PKCEFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
	)

	if err := compose.ValidateOAuth21Profile(ctx, config); err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println("valid")

	// Output: valid
}
