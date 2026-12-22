// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestRequestObjectOfAClientWhoseKeysAreResolvedAgain(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(client *federationTestClient)
		err    *RFC6749Error
	}{
		{name: "ShouldUseTheClientOfTheNewRegistration"},
		// The requirement which is checked before the Request Object is validated is checked for the new client.
		// A key of the new registration which can not verify the Request Object does not resolve the entity once more.
		{name: "ShouldResolveOnlyOnce", mutate: func(client *federationTestClient) { client.JSONWebKeys.Keys[0].Use = "enc" }, err: ErrInvalidRequestObject},
		{name: "ShouldCheckTheClientOfTheNewRegistrationFromTheStart", mutate: func(client *federationTestClient) { client.RequestObjectSigningAlg = "none" }, err: ErrInvalidRequest},
		{name: "ShouldRequireAPushedRequestOfTheClientOfTheNewRegistration", mutate: func(client *federationTestClient) { client.RequirePushedAuthorizationRequests = true }, err: ErrInvalidRequest},
	}

	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					env := newFederationTestEnv(t, store())

					key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					require.NoError(t, err)

					registered := *env.client.DefaultRegisteredClient
					registered.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "new", Use: "sig", Algorithm: "ES256"}}}

					next := &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &registered}

					if tc.mutate != nil {
						tc.mutate(next)
					}

					resolver := &keysTestFederationResolver{OpenIDFederationClientResolver: env.resolver, client: next}

					env.config.OpenIDFederationClientResolver = resolver

					requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, map[string]any{"kid": "new"}, key, "")}})

					assert.Equal(t, 1, resolver.calls)
					assert.Equal(t, "new", resolver.kid)

					if tc.err != nil {
						require.True(t, IsOutermostError(err, tc.err), "%+v", ErrorToDebugRFC6749Error(err))

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Same(t, next, requester.GetClient())
				})
			}
		})
	}
}

func TestPushedRequestObjectOfAClientWhoseKeysAreResolvedAgain(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(client *federationTestClient)
		err    *RFC6749Error
	}{
		{name: "ShouldUseTheClientOfTheNewRegistration"},
		{name: "ShouldRequireTheClientOfTheNewRegistrationToAuthenticate", mutate: func(client *federationTestClient) { client.FAPI2SecurityProfile = true }, err: ErrInvalidClient},
	}

	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					env := newFederationTestPushEnv(t, store())

					key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					require.NoError(t, err)

					registered := *env.client.DefaultRegisteredClient
					registered.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "new", Use: "sig", Algorithm: "ES256"}}}

					next := &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &registered}

					if tc.mutate != nil {
						tc.mutate(next)
					}

					resolver := &keysTestFederationResolver{OpenIDFederationClientResolver: env.resolver, client: next}

					env.config.OpenIDFederationClientResolver = resolver

					requester, err := env.push(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, map[string]any{"kid": "new"}, key, "")}})

					assert.Equal(t, 1, resolver.calls)
					assert.Equal(t, "new", resolver.kid)

					if tc.err != nil {
						require.True(t, IsOutermostError(err, tc.err), "%+v", ErrorToDebugRFC6749Error(err))
						assert.Empty(t, env.memory.ClientAssertionJTIs)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Same(t, next, requester.GetClient())
					assert.Len(t, env.memory.ClientAssertionJTIs, 1)
				})
			}
		})
	}
}

func TestAuthenticatedPushedRequestObjectOfAClientWhoseKeysAreResolvedAgain(t *testing.T) {
	testCases := []struct {
		name   string
		mutate func(client *federationTestClient)
		err    *RFC6749Error
	}{
		{name: "ShouldUseTheClientOfTheNewRegistration"},
		{name: "ShouldRequireTheAuthenticationMethodOfTheNewRegistration", mutate: func(client *federationTestClient) {
			client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		}, err: ErrInvalidClient},
	}

	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					env := newFederationTestEnv(t, store())

					key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					require.NoError(t, err)

					registered := *env.client.DefaultRegisteredClient
					registered.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "new", Use: "sig", Algorithm: "ES256"}}}

					next := &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &registered}

					if tc.mutate != nil {
						tc.mutate(next)
					}

					resolver := &keysTestFederationResolver{OpenIDFederationClientResolver: env.resolver, client: next}

					env.config.OpenIDFederationClientResolver = resolver

					requester, err := env.pushAuthenticated(t, url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, map[string]any{"kid": "new"}, key, "")}})

					assert.Equal(t, 1, resolver.calls)
					assert.Equal(t, "new", resolver.kid)

					if tc.err != nil {
						require.True(t, IsOutermostError(err, tc.err), "%+v", ErrorToDebugRFC6749Error(err))
						assert.Empty(t, env.memory.ClientAssertionJTIs)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Same(t, next, requester.GetClient())
				})
			}
		})
	}
}

func TestBackChannelSignedRequestOfAClientWhoseKeysAreResolvedAgain(t *testing.T) {
	const id = "https://rp.example.com"

	testCases := []struct {
		name   string
		mutate func(client *federationTestClient)
		err    *RFC6749Error
	}{
		{name: "ShouldUseTheClientOfTheNewRegistration"},
		{name: "ShouldCheckTheClientOfTheNewRegistration", mutate: func(client *federationTestClient) { client.BackChannelTokenDeliveryMode = consts.CIBAModePing }, err: ErrUnauthorizedClient},
		{name: "ShouldRequireTheAuthenticationMethodOfTheNewRegistration", mutate: func(client *federationTestClient) {
			client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		}, err: ErrInvalidClient},
		{name: "ShouldDecodeForTheClientOfTheNewRegistrationFromTheStart", mutate: func(client *federationTestClient) {
			client.BackChannelAuthenticationRequestSigningAlg = string(jose.HS256)
		}, err: ErrInvalidRequest},
	}

	stores := map[string]func() (Storage, *storage.MemoryStore){
		"MemoryStore": func() (Storage, *storage.MemoryStore) {
			store := storage.NewMemoryStore()

			return store, store
		},
		"HydratingMemoryStore": func() (Storage, *storage.MemoryStore) {
			store := storage.NewHydratingMemoryStore()

			return store, store.MemoryStore
		},
	}

	former, key := gen.MustES256Key(), gen.MustES256Key()

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					s, memory := store()

					provider := newCIBASignedTestProvider(func() (Storage, *storage.MemoryStore) { return s, memory }, former)

					registered := *memory.Clients[cibaSignedTestClientES256].(*DefaultRegisteredClient)
					registered.DefaultClient = &DefaultClient{ID: id, GrantTypes: []string{consts.GrantTypeOpenIDCIBA}, Scopes: []string{"openid", "profile"}}
					registered.TokenEndpointAuthMethod = consts.ClientAuthMethodPrivateKeyJWT

					replaced := registered
					replaced.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "new", Use: "sig", Algorithm: string(jose.ES256), Key: &key.PublicKey}}}

					current := &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &registered}
					next := &federationTestClient{registration: OpenIDFederationRegistrationTypeAutomatic, DefaultRegisteredClient: &replaced}

					if tc.mutate != nil {
						tc.mutate(next)
					}

					memory.Clients[id] = current

					resolver := &keysTestFederationResolver{client: next}

					config := provider.Config.(*Config)
					config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic}
					config.OpenIDFederationClientResolver = resolver

					now := time.Now()

					claims := func(subject bool) (claims jwt.MapClaims) {
						claims = jwt.MapClaims{
							jwt.ClaimIssuer:         id,
							jwt.ClaimAudience:       cibaTestIssuer,
							jwt.ClaimExpirationTime: now.Add(5 * time.Minute).Unix(),
							jwt.ClaimIssuedAt:       now.Unix(),
							jwt.ClaimNotBefore:      now.Unix(),
						}

						if subject {
							claims[jwt.ClaimSubject], claims[jwt.ClaimJWTID] = id, "assertion-"+tc.name

							return claims
						}

						claims[jwt.ClaimJWTID], claims[consts.FormParameterScope], claims[consts.FormParameterLoginHint] = "request-"+tc.name, "openid profile", "alice"
						claims[consts.FormParameterBindingMessage] = "W4SCT"

						return claims
					}

					// The client authenticates with the key of the stored registration, and signs the request with the new one.
					form := url.Values{
						consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
						consts.FormParameterClientAssertion:     {mustGenerateClientAssertion(t, claims(true), jose.ES256, "", cibaTestKID, former)},
						consts.FormParameterRequest:             {mustGenerateClientAssertion(t, claims(false), jose.ES256, "", "new", key)},
					}

					r := httptest.NewRequest(http.MethodPost, cibaTestURL, strings.NewReader(form.Encode()))
					r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

					requester, err := provider.NewBackChannelAuthenticationRequest(t.Context(), r, &DefaultSession{})

					assert.Equal(t, 1, resolver.calls)
					assert.Equal(t, "new", resolver.kid)

					if tc.err != nil {
						require.True(t, IsOutermostError(err, tc.err), "%+v", ErrorToDebugRFC6749Error(err))

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Same(t, next, requester.GetClient())
				})
			}
		})
	}
}

type keysTestFederationResolver struct {
	OpenIDFederationClientResolver

	client Client
	calls  int
	kid    string
}

func (r *keysTestFederationResolver) ResolveOpenIDFederationClientKeys(_ context.Context, _, kid string) (client Client, err error) {
	r.calls++
	r.kid = kid

	return r.client, nil
}
