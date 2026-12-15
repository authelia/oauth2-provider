// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/handler/oidfed"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	exampleIssuer           = "https://op.example.com"
	exampleSuperior         = "https://intermediate.example.org"
	exampleAnchor           = "https://anchor.example.org"
	exampleRegistrationPath = "/federation/register"
)

// Example puts an OpenID Provider together which registers the entities of a federation with both registration types,
// and publishes its Entity Configuration. The order of the steps matters.
func Example() {
	// The application loads its keys and its secret, which stay the same when it starts again. The Federation Entity Key
	// is not the key which signs the ID Tokens. The keys of the Trust Anchor are from its operator, and not from its URL.
	_, entityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	protocolKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		log.Fatal(err)
	}

	anchorKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	signer, err := federation.NewStaticSigner(jose.JSONWebKey{Key: entityKey})
	if err != nil {
		log.Fatal(err)
	}

	anchor := federation.TrustAnchor{
		EntityID: exampleAnchor,
		Keys:     &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: anchorKey, KeyID: "anchor"}}},
	}

	// The store of the application implements oauth2.OpenIDFederationStorage as well.
	router, err := newFederationProvider(context.Background(), storage.NewMemoryStore(), secret, signer, protocolKey, anchor)
	if err != nil {
		log.Fatal(err)
	}

	// An application calls http.Server.ListenAndServeTLS here.
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, exampleIssuer+federation.WellKnownPath, nil))

	statement, err := federation.ParseEntityStatement(recorder.Body.String(), federation.KindEntityStatement, nil)
	if err != nil {
		log.Fatal(err)
	}

	metadata := statement.Metadata[federation.EntityTypeOpenIDProvider]

	fmt.Println(recorder.Code, recorder.Header().Get("Content-Type"))
	fmt.Println(statement.Subject, statement.AuthorityHints)
	fmt.Println(metadata["client_registration_types_supported"])
	fmt.Println(metadata["federation_registration_endpoint"])

	// Output:
	// 200 application/entity-statement+jwt
	// https://op.example.com [https://intermediate.example.org]
	// [automatic explicit]
	// https://op.example.com/federation/register
}

func newFederationProvider(ctx context.Context, store *storage.MemoryStore, secret []byte, signer federation.Signer, key *rsa.PrivateKey, anchor federation.TrustAnchor) (router *http.ServeMux, err error) {
	// Every URL which an entity chose is requested with a client which refuses a special-use address.
	outbound := oauth2.NewSpecialUseAddressGuardedHTTPClient()

	// 1. The Config, which does not have the resolver yet.
	config := &oauth2.Config{
		Issuer:       exampleIssuer,
		GlobalSecret: secret,
		EnforcePKCE:  true,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization:              exampleIssuer + "/authorize",
			Token:                      exampleIssuer + "/token",
			JWKS:                       exampleIssuer + "/jwks.json",
			PushedAuthorizationRequest: exampleIssuer + "/par",
			FederationRegistration:     exampleIssuer + exampleRegistrationPath,
		},
		OpenIDFederationClientRegistrationTypes: []string{
			oauth2.OpenIDFederationRegistrationTypeAutomatic,
			oauth2.OpenIDFederationRegistrationTypeExplicit,
		},
		OpenIDFederationHTTPClient:          outbound,
		OpenIDFederationJWKSFetcherStrategy: oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(outbound)),
		OpenIDFederationReservedIdentifiers: []string{exampleSuperior},
	}

	// 2. The resolver, which reads the Config.
	options := &federation.Options{ClockSkew: 5 * time.Second}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: outbound},
		TrustAnchors: []federation.TrustAnchor{anchor},
		Options:      options,
	})
	if err != nil {
		return nil, err
	}

	resolver, err := oidfed.NewResolver(oidfed.Config{
		Storage:         store,
		Chains:          chains,
		Issuer:          exampleIssuer,
		HTTPClient:      outbound,
		ValidatorConfig: config,
		Scopes:          []string{"openid", "profile", "email"},
		OnError:         func(_ context.Context, err error) { log.Print(err) },
	})
	if err != nil {
		return nil, err
	}

	// 3. The Config gets the resolver, before the first request is served.
	config.OpenIDFederationClientResolver = resolver

	// 4. The provider, which has no handler for OpenID Federation.
	strategy := &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}

	provider := compose.Compose(config, store,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(func(context.Context) (any, error) { return key, nil }, strategy, config),
			Strategy:                   strategy,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2PKCEFactory,
		compose.PushedAuthorizeHandlerFactory,
	)

	// entity.New does not return the error of metadata which is not built.
	if _, err = provider.NewOpenIDConnectProviderMetadata(ctx); err != nil {
		return nil, err
	}

	// 5. The Entity Configuration, with the metadata of the provider, and the endpoint of Explicit Registration. Both
	// have the same Signer.
	self, err := entity.New(entity.Config{
		EntityID:       exampleIssuer,
		Signer:         signer,
		AuthorityHints: func(context.Context) ([]string, error) { return []string{exampleSuperior}, nil },
		Metadata:       oidfed.EntityMetadata(provider.NewOpenIDConnectProviderMetadata, map[string]any{"organization_name": "Example"}),
		Options:        options,
		OnError:        func(_ context.Context, err error) { log.Print(err) },
	})
	if err != nil {
		return nil, err
	}

	registration, err := oidfed.NewRegistrationHandler(oidfed.RegistrationConfig{Resolver: resolver, Signer: signer, Clients: store})
	if err != nil {
		return nil, err
	}

	// 6. The routes. Those of the EndpointURLs, such as '/authorize', are the same as without OpenID Federation.
	router = http.NewServeMux()
	router.HandleFunc(federation.WellKnownPath, self.ServeEntityConfiguration)
	router.Handle(exampleRegistrationPath, registration)

	return router, nil
}
