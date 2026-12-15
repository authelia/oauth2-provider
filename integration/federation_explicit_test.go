// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestFederationExplicitRegistrationCodeFlow(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		// The client is not known before it is registered, and no request of it leads to a discovery.
		assertFederationRefusal(t, env.get("/auth", env.parameters()), http.StatusBadRequest, "invalid_client")
		assert.Empty(t, env.fetched())

		metadata := env.registered(nil)

		assert.Equal(t, consts.ClientAuthMethodPrivateKeyJWT, metadata["token_endpoint_auth_method"])
		assert.NotContains(t, metadata, "client_secret")
		assert.Equal(t, env.resolutions(1), env.fetched())

		// The requests are ordinary ones, without a Request Object.
		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))
		assert.NotEmpty(t, tokens.text("id_token"))

		env.tokens(env.authenticated(env.exchange(env.code(env.pushed(env.authenticated(env.parameters()))))))
		env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))

		// A client which sends one, as an automatic client has to, is accepted too.
		env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))))

		assert.Equal(t, env.resolutions(1), env.fetched())

		_, err := env.store.GetClient(t.Context(), federationRP)
		require.ErrorIs(t, err, oauth2.ErrNotFound)

		assert.Equal(t, oauth2.OpenIDFederationRegistrationTypeExplicit, env.stored().RegistrationType)
	})
}

func TestFederationExplicitRegistrationTrustChainBody(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			name   string
			header bool
		}{
			{"ShouldRegisterWithATrustChainAsTheBody", false},
			{"ShouldRegisterWithATrustChainInTheHeader", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes("explicit"))

				chain := env.rp.Chain(federationAnchor)

				// The anchor is not needed, as its statements are in the Trust Chain.
				env.federation.Fail(federationHostAnchor, http.StatusServiceUnavailable)

				contentType, body := federation.MediaTypeEntityStatement, env.request(nil, nil, map[string]any{"trust_chain": chain})

				if !tc.header {
					contentType, body = env.chainBody(env.request(nil, nil, nil), chain[1:])
				}

				env.accepted(env.register(contentType, body))

				// The entity and the Intermediate Entity confirm their parts.
				assert.Equal(t, map[string]int{
					federationFetcherStatements + " " + federationRP + federation.WellKnownPath:           1,
					federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath: 1,
				}, env.fetched())

				env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))
			})
		}
	})
}

func TestFederationExplicitRegistrationExpiry(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		env.registered(nil)

		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))

		code := env.code(env.parameters())
		request := env.pushed(env.authenticated(env.parameters()))

		env.advance(federationtest.DefaultLifetime - time.Second)

		tokens = env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))

		env.advance(time.Second)

		for _, refused := range []*federationResponse{
			env.post(tokenRelativePath, env.authenticated(env.exchange(code))),
			env.post(tokenRelativePath, env.authenticated(env.refresh(tokens.text("refresh_token")))),
			env.get("/auth", env.parameters()),
			env.get("/auth", request),
		} {
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
		}

		// Nothing evaluated a Trust Chain. Every endpoint tells what the entity has to do.
		for _, refused := range []*federationResponse{
			env.post("/par", env.authenticated(env.parameters())),
			env.post(tokenRelativePath, env.authenticated(env.exchange(code))),
			env.get("/auth", env.parameters()),
			env.get("/auth", request),
		} {
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
			assert.Contains(t, refused.text(consts.FormParameterErrorDescription), "register again")
		}

		// An expired registration is not resolved again without a request of the entity.
		assert.Equal(t, env.resolutions(1), env.fetched())

		env.registered(nil)

		// The refusals used up neither the code nor the refresh token.
		env.tokens(env.authenticated(env.exchange(code)))
		env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))
		env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))

		assert.Equal(t, env.resolutions(2), env.fetched())
	})
}

// The endpoints which the provider of this test has no handler for find the client as every other does.
func TestFederationExplicitRegistrationExpiryAtOtherEndpoints(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		env.registered(nil)

		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))

		post := func(path string, form url.Values) (r *http.Request) {
			r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, federationOP+path, strings.NewReader(env.authenticated(form).Encode()))
			r.Header.Set(consts.HeaderContentType, federationFormType)

			return r
		}

		endpoints := []struct {
			name string
			call func() (err error)
		}{
			{"Introspection", func() (err error) {
				_, err = env.server.NewIntrospectionRequest(t.Context(), post("/introspect", url.Values{consts.FormParameterToken: {tokens.text(consts.AccessResponseAccessToken)}}), newDefaultSession())

				return err
			}},
			{"Revocation", func() (err error) {
				return env.server.NewRevocationRequest(t.Context(), post("/revoke", url.Values{consts.FormParameterToken: {"a token which is not known"}}))
			}},
			{"EndSession", func() (err error) {
				query := url.Values{consts.FormParameterClientID: {env.rp.ID()}, consts.FormParameterIDTokenHint: {tokens.text(consts.AccessResponseIDToken)}}

				_, err = env.server.NewRPInitiatedLogoutRequest(t.Context(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, federationOP+"/logout?"+query.Encode(), nil))

				return err
			}},
			{"DeviceAuthorization", func() (err error) {
				_, err = env.server.NewRFC862DeviceAuthorizeRequest(t.Context(), post("/device", url.Values{consts.FormParameterClientID: {env.rp.ID()}, consts.FormParameterScope: {consts.ScopeOpenID}}))

				return err
			}},
			{"BackChannelAuthentication", func() (err error) {
				_, err = env.server.NewBackChannelAuthenticationRequest(t.Context(), post("/bc-authorize", url.Values{consts.FormParameterScope: {consts.ScopeOpenID}, consts.FormParameterLoginHint: {federationSubject}}), newDefaultSession())

				return err
			}},
		}

		// A request which is refused for another reason found the client.
		found := func() {
			for _, endpoint := range endpoints {
				assert.False(t, errors.Is(endpoint.call(), oauth2.ErrInvalidClient), endpoint.name)
			}
		}

		found()

		env.advance(federationtest.DefaultLifetime)

		for _, endpoint := range endpoints {
			err := endpoint.call()

			require.ErrorIs(t, err, oauth2.ErrInvalidClient, endpoint.name)
			assert.Contains(t, oauth2.ErrorToRFC6749Error(err).GetDescription(), "register again", endpoint.name)
		}

		// The access token of the client is not revoked with its registration.
		assert.True(t, env.active(tokens.text(consts.AccessResponseAccessToken)))

		// An expired registration is not resolved again without a request of the entity.
		assert.Equal(t, env.resolutions(1), env.fetched())

		env.registered(nil)

		found()
	})
}

func TestFederationExplicitRegistrationClientSecret(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			name, method string
			status       int
			send         func(env *federationEnv, form url.Values, secret string) (response *federationResponse)
		}{
			{"ShouldAuthenticateWithTheHeader", "client_secret_basic", http.StatusUnauthorized, func(env *federationEnv, form url.Values, secret string) (response *federationResponse) {
				return env.basic(tokenRelativePath, form, secret)
			}},
			{"ShouldAuthenticateWithTheForm", "client_secret_post", http.StatusBadRequest, func(env *federationEnv, form url.Values, secret string) (response *federationResponse) {
				form = maps.Clone(form)
				form.Set(consts.FormParameterClientSecret, secret)

				return env.post(tokenRelativePath, form)
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

				env.setMetadata(map[string]any{"token_endpoint_auth_method": tc.method})

				metadata := env.registered(nil)

				first, _ := metadata["client_secret"].(string)
				require.NotEmpty(t, first)
				assert.Equal(t, json.Number(strconv.FormatInt(env.federation.Now().Add(federationtest.DefaultLifetime).Unix(), 10)), metadata["client_secret_expires_at"])

				code := env.code(env.parameters())

				response := tc.send(env, env.exchange(env.code(env.parameters())), first)
				require.Equal(t, http.StatusOK, response.status, response.raw)
				assert.NotEmpty(t, response.text("id_token"))

				refresh := env.refresh(response.text("refresh_token"))

				// The client has no other way to authenticate.
				assertFederationRefusal(t, env.post(tokenRelativePath, env.authenticated(env.exchange(code))), http.StatusBadRequest, "invalid_client")
				assertFederationRefusal(t, env.post(tokenRelativePath, env.exchange(code)), http.StatusBadRequest, "invalid_client")

				env.advance(time.Second)

				second, _ := env.registered(nil)["client_secret"].(string)
				require.NotEmpty(t, second)
				require.NotEqual(t, first, second)

				for _, form := range []url.Values{env.exchange(code), refresh} {
					assertFederationRefusal(t, tc.send(env, form, first), tc.status, "invalid_client")

					response = tc.send(env, form, second)
					require.Equal(t, http.StatusOK, response.status, response.raw)
				}

				refresh = env.refresh(response.text("refresh_token"))

				env.advance(federationtest.DefaultLifetime)

				assertFederationRefusal(t, tc.send(env, refresh, second), tc.status, "invalid_client")

				third, _ := env.registered(nil)["client_secret"].(string)

				response = tc.send(env, refresh, third)
				assert.Equal(t, http.StatusOK, response.status, response.raw)
			})
		}

		// The default method is client_secret_basic, which is not permitted unless the operator does.
		t.Run("ShouldRefuseAnEntityWhichOmitsItsMethodWithoutTheOption", func(t *testing.T) {
			env := newFederationEnv(t, store(), withFederationTypes("explicit"))

			request := env.request(map[string]any{"token_endpoint_auth_method": nil}, nil, nil)

			assertFederationRefusal(t, env.register(federation.MediaTypeEntityStatement, request), http.StatusBadRequest, "invalid_client_metadata")
			assert.Nil(t, env.found())

			env.registered(nil)
		})
	})
}

// TestFederationExplicitRegistrationRedirectURI has an entity which registers again with another redirect URI.
func TestFederationExplicitRegistrationRedirectURI(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		env.registered(nil)

		token := env.tokens(env.authenticated(env.exchange(env.code(env.parameters())))).text("access_token")
		require.True(t, env.active(token))

		code := env.code(env.parameters())
		pushed := env.pushed(env.authenticated(env.parameters()))
		login := env.login(env.parameters())

		env.advance(time.Second)

		const replaced = federationRP + "/replaced"

		env.registered(map[string]any{"redirect_uris": []string{replaced}})

		// No response goes to the former redirect URI.
		for _, form := range []url.Values{pushed, login, env.parameters()} {
			assertFederationRefusal(t, env.get("/auth", form), http.StatusBadRequest, "invalid_request")
		}

		parameters := env.parameters()
		parameters.Set(consts.FormParameterRedirectURI, replaced)

		response := env.get("/auth", parameters)
		assert.Equal(t, replaced, response.location, response.raw)
		assert.NotEmpty(t, response.query.Get(consts.FormParameterAuthorizationCode))

		// What was issued before is not taken back.
		env.tokens(env.authenticated(env.exchange(code)))
		assert.True(t, env.active(token))

		env.advance(federationtest.DefaultLifetime)

		assertFederationRefusal(t, env.get("/auth", parameters), http.StatusBadRequest, "invalid_client")
		assert.True(t, env.active(token))
		assert.False(t, env.active(token+"a"))
	})
}

func TestFederationExplicitRegistrationKeys(t *testing.T) {
	const (
		host     = "files.example"
		location = "https://" + host
	)

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			name, parameter, path, fetched string
		}{
			{"ShouldFetchTheJWKSWithItsFetcher", "jwks_uri", "/jwks", federationFetcherJWKS},
			{"ShouldFetchTheSignedJWKSWithTheClientOfTheResolver", "signed_jwks_uri", "/signed", federationFetcherRegistration},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes("explicit"))

				signed, err := federation.SignJWKS(t.Context(), env.rp.Signer(), federationRP, env.jwks(), time.Hour, env.federation.Options())
				require.NoError(t, err)

				keys, err := json.Marshal(env.jwks())
				require.NoError(t, err)

				env.federation.Handle(host, federationFiles(map[string]federationFile{
					"/jwks":   {"application/jwk-set+json", string(keys)},
					"/signed": {"application/jwk-set+jwt", signed},
				}))

				metadata := env.registered(map[string]any{"jwks": nil, tc.parameter: location + tc.path})
				assert.Equal(t, location+tc.path, metadata[tc.parameter])

				tokens := env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))
				env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))

				expected := env.resolutions(1)
				expected[tc.fetched+" "+location+tc.path] = 1

				assert.Equal(t, expected, env.fetched())
			})
		}

		t.Run("ShouldAuthenticateWithASelfSignedCertificate", func(t *testing.T) {
			env := newFederationEnv(t, store(), withFederationTypes("explicit"))

			certificate, parsed := federationCertificate(t, env.rpKey.Key.(crypto.Signer))

			key := env.rpKey.Public()
			key.Certificates = []*x509.Certificate{parsed}

			env.registered(map[string]any{
				"token_endpoint_auth_method": consts.ClientAuthMethodSelfSignedTLSClientAuth,
				"jwks":                       &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}},
			})

			exchange := env.exchange(env.code(env.parameters()))

			assertFederationRefusal(t, env.post(tokenRelativePath, exchange), http.StatusBadRequest, "invalid_client")

			env.agent = env.newAgent(certificate)

			env.tokens(exchange)
		})
	})
}

func TestFederationExplicitRegistrationEndpoint(t *testing.T) {
	testCases := []struct {
		name, method, contentType string
		size                      int
		status                    int
	}{
		{"ShouldRefuseAnotherMethod", http.MethodPut, federation.MediaTypeEntityStatement, 0, http.StatusMethodNotAllowed},
		{"ShouldRefuseAnotherContentType", http.MethodPost, "application/json", 0, http.StatusBadRequest},
		{"ShouldRefuseALargeBody", http.MethodPost, federation.MediaTypeEntityStatement, 300000, http.StatusRequestEntityTooLarge},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				response := env.do(env.newRequest(tc.method, federationRegisterPath, tc.contentType, env.request(nil, nil, nil)+strings.Repeat("a", tc.size)))

				assertFederationRefusal(t, response, tc.status, "invalid_request")
			})
		}

		assert.Empty(t, env.fetched())

		env.registered(nil)
	})
}

// TestFederationRegistrationTypeChange has an entity which publishes the metadata of an automatic client with
// private_key_jwt, and registers explicitly with a client secret.
func TestFederationRegistrationTypeChange(t *testing.T) {
	const automatic, explicit = oauth2.OpenIDFederationRegistrationTypeAutomatic, oauth2.OpenIDFederationRegistrationTypeExplicit

	tailored := map[string]any{"token_endpoint_auth_method": consts.ClientAuthMethodClientSecretBasic}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes(automatic, explicit), withFederationClientSecret)

		object := func() (form url.Values) { return env.byValue(env.requestObject(nil, nil)) }

		become := func(registrationType string) {
			t.Helper()

			require.Equal(t, registrationType, env.stored().RegistrationType)
		}

		// The entity is an automatic client, with a code, a refresh token, a pushed request and a login page in flight.
		refresh := env.tokens(env.authenticated(env.exchange(env.code(object())))).text("refresh_token")
		code := env.code(object())
		pushed := env.pushed(env.authenticated(env.parameters()))
		login := env.login(object())

		become(automatic)
		env.advance(time.Second)

		secret, _ := env.registered(tailored)["client_secret"].(string)
		require.NotEmpty(t, secret)

		become(explicit)

		redeem := func(form url.Values) (response *federationResponse) {
			t.Helper()

			assertFederationRefusal(t, env.post(tokenRelativePath, env.authenticated(form)), http.StatusBadRequest, "invalid_client")

			response = env.basic(tokenRelativePath, form, secret)
			require.Equal(t, http.StatusOK, response.status, response.raw)

			return response
		}

		redeem(env.exchange(code))
		redeem(env.exchange(env.code(pushed)))
		redeem(env.exchange(env.code(login)))

		refresh = redeem(env.refresh(refresh)).text("refresh_token")

		// A later Entity Configuration in a Request Object does not make it an automatic client.
		env.advance(time.Second)

		fetched := env.fetched()

		redeem(env.exchange(env.code(env.byValue(env.requestObject(nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor)})))))
		become(explicit)
		assert.Equal(t, fetched, env.fetched())

		// The entity is an explicit client, with the same in flight, and is an automatic one when it expired.
		code = env.code(env.parameters())
		login = env.login(env.parameters())

		response := env.basic("/par", env.parameters(), secret)
		require.Equal(t, http.StatusCreated, response.status, response.raw)

		pushed = url.Values{consts.FormParameterClientID: {federationRP}, consts.FormParameterRequestURI: {response.text(consts.FormParameterRequestURI)}}

		env.advance(federationtest.DefaultLifetime)

		assertFederationRefusal(t, env.basic(tokenRelativePath, env.exchange(code), secret), http.StatusUnauthorized, "invalid_client")
		env.tokens(env.authenticated(env.exchange(code)))

		become(automatic)
		assert.Empty(t, env.stored().ClientSecretDigest)

		assertFederationRefusal(t, env.get("/auth", pushed), http.StatusBadRequest, "invalid_request_uri")
		assertFederationRefusal(t, env.get("/auth", login), http.StatusBadRequest, "invalid_request")
		assertFederationRefusal(t, env.get("/auth", env.parameters()), http.StatusBadRequest, "invalid_request")

		assertFederationRefusal(t, env.basic(tokenRelativePath, env.refresh(refresh), secret), http.StatusUnauthorized, "invalid_client")
		refresh = env.tokens(env.authenticated(env.refresh(refresh))).text("refresh_token")

		code = env.code(object())

		// The entity is an explicit client again, and its former secret stays invalid.
		env.advance(time.Second)

		former := secret

		secret, _ = env.registered(tailored)["client_secret"].(string)

		become(explicit)

		assertFederationRefusal(t, env.basic(tokenRelativePath, env.refresh(refresh), former), http.StatusUnauthorized, "invalid_client")
		redeem(env.refresh(refresh))
		redeem(env.exchange(code))
	})
}

// TestFederationExplicitRegistrationNotConfigured has an operator who ends explicit registration.
func TestFederationExplicitRegistrationNotConfigured(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"))

		env.registered(nil)

		code := env.code(env.parameters())

		env.config.OpenIDFederationClientRegistrationTypes = []string{oauth2.OpenIDFederationRegistrationTypeAutomatic}
		env.config.EndpointURLs.FederationRegistration = ""

		env.advance(time.Second)

		assertFederationRefusal(t, env.register(federation.MediaTypeEntityStatement, env.request(nil, nil, nil)), http.StatusBadRequest, "invalid_request")
		assertFederationRefusal(t, env.get("/auth", env.parameters()), http.StatusBadRequest, "invalid_request")

		env.tokens(env.authenticated(env.exchange(code)))
		env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))))

		assert.Equal(t, oauth2.OpenIDFederationRegistrationTypeAutomatic, env.stored().RegistrationType)
	})
}

func TestFederationExplicitRegistrationNarrowed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	replaced := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: federationKeyID, Algorithm: string(jose.ES256), Use: consts.JSONWebTokenUseSignature}}}

	testCases := []struct {
		name          string
		parameters    map[string]any
		refresh, code string
	}{
		{"ShouldHoldTheGrantsToTheGrantTypes", map[string]any{"grant_types": []string{consts.GrantTypeAuthorizationCode}}, "unauthorized_client", ""},
		{"ShouldHoldTheGrantsToTheScopes", map[string]any{"scope": consts.ScopeOpenID}, "invalid_scope", "invalid_scope"},
		{"ShouldHoldTheGrantsToTheKeys", map[string]any{"jwks": replaced}, "invalid_client", ""},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes("explicit"))

				env.registered(nil)

				refresh := env.refresh(env.tokens(env.authenticated(env.exchange(env.code(env.parameters())))).text("refresh_token"))

				env.advance(time.Second)
				env.registered(tc.parameters)

				assertFederationRefusal(t, env.post(tokenRelativePath, env.authenticated(refresh)), http.StatusBadRequest, tc.refresh)

				if tc.code == "" {
					env.code(env.parameters())

					return
				}

				response := env.get("/auth", env.parameters())

				require.Equal(t, http.StatusSeeOther, response.status, response.raw)
				assert.Equal(t, tc.code, response.query.Get(consts.FormParameterError))
			})
		}
	})
}

func TestFederationExplicitRegistrationReplay(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

		env.setMetadata(map[string]any{"token_endpoint_auth_method": consts.ClientAuthMethodClientSecretBasic})

		// A request for another provider.
		other := env.register(federation.MediaTypeEntityStatement, env.request(nil, map[string]any{"aud": "https://other-op.example"}, nil))
		assertFederationRefusal(t, other, http.StatusBadRequest, "invalid_request")

		// The Entity Configuration which the entity publishes is for no provider.
		assertFederationRefusal(t, env.register(federation.MediaTypeEntityStatement, env.rp.Configuration()), http.StatusBadRequest, "invalid_request")

		assert.Empty(t, env.fetched())

		_, err := env.store.GetOpenIDFederationRegistration(t.Context(), federationRP)
		require.ErrorIs(t, err, oauth2.ErrNotFound)

		// The request stays valid after the registration expired.
		request := env.request(nil, map[string]any{"exp": env.federation.Now().Add(3 * federationtest.DefaultLifetime).Unix()}, nil)

		secret, _ := env.accepted(env.register(federation.MediaTypeEntityStatement, request))["client_secret"].(string)

		refresh := func() (status int) {
			t.Helper()

			return env.basic(tokenRelativePath, env.exchange(env.code(env.parameters())), secret).status
		}

		require.Equal(t, http.StatusOK, refresh())

		replay := func() {
			t.Helper()

			stored := env.stored()

			assertFederationRefusal(t, env.register(federation.MediaTypeEntityStatement, request), http.StatusBadRequest, "invalid_request")

			contentType, body := env.chainBody(request, env.rp.Chain(federationAnchor)[1:])
			assertFederationRefusal(t, env.register(contentType, body), http.StatusBadRequest, "invalid_request")

			assert.Equal(t, stored, env.stored())
		}

		replay()
		require.Equal(t, http.StatusOK, refresh())

		env.advance(time.Second)

		secret, _ = env.registered(nil)["client_secret"].(string)

		replay()
		require.Equal(t, http.StatusOK, refresh())

		env.advance(federationtest.DefaultLifetime)
		replay()

		assertFederationRefusal(t, env.get("/auth", env.parameters()), http.StatusBadRequest, "invalid_client")
		assert.Equal(t, env.resolutions(2), env.fetched())
	})
}

func TestFederationExplicitRegistrationConcurrent(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"), withFederationClientSecret)

		env.setMetadata(map[string]any{"token_endpoint_auth_method": consts.ClientAuthMethodClientSecretBasic})

		compact := env.request(nil, nil, nil)

		const senders = 8

		var (
			wait      sync.WaitGroup
			responses = make([]*federationResponse, senders)
			errs      = make([]error, senders)
		)

		for i := range senders {
			request := env.newRequest(http.MethodPost, federationRegisterPath, federation.MediaTypeEntityStatement, compact)

			wait.Go(func() {
				var received *http.Response

				if received, errs[i] = env.agent.Do(request); errs[i] != nil {
					return
				}

				defer received.Body.Close()

				var data []byte

				data, errs[i] = io.ReadAll(received.Body)
				responses[i] = &federationResponse{status: received.StatusCode, contentType: received.Header.Get(consts.HeaderContentType), raw: string(data)}
			})
		}

		wait.Wait()

		var secrets []string

		for i, response := range responses {
			require.NoError(t, errs[i])

			if response.status == http.StatusOK {
				secret, _ := env.accepted(response)["client_secret"].(string)
				secrets = append(secrets, secret)

				continue
			}

			assert.Contains(t, []int{http.StatusBadRequest, http.StatusServiceUnavailable}, response.status, response.raw)
		}

		// One of the requests registered the entity, and its secret is the one which is stored.
		require.Len(t, secrets, 1)

		response := env.basic(tokenRelativePath, env.exchange(env.code(env.parameters())), secrets[0])
		assert.Equal(t, http.StatusOK, response.status, response.raw)
	})
}

// TestFederationExplicitRegistrationOfAnotherParty has a member of the federation which is the superior of an entity of
// its own with the Entity Identifier of the Relying Party. Its Trust Chain is valid.
func TestFederationExplicitRegistrationOfAnotherParty(t *testing.T) {
	testCases := []struct {
		name string

		// The status which the location of the Relying Party answers with, and the registration which it has.
		host       int
		registered string
		expired    bool

		status int
		code   string
	}{
		{"ShouldRefuseForAnEntityWhichIsNotRegistered", 0, "", false, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnAutomaticClient", 0, "automatic", false, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnExplicitClient", 0, "explicit", false, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnEntityWhoseHostIsDown", http.StatusServiceUnavailable, "", false, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"ShouldRefuseForAnAutomaticClientWhoseHostIsDown", http.StatusServiceUnavailable, "automatic", false, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"ShouldRefuseForAnExplicitClientWhoseHostIsDown", http.StatusServiceUnavailable, "explicit", false, http.StatusServiceUnavailable, "temporarily_unavailable"},
		{"ShouldRefuseForAnExplicitClientWhichPublishesNothing", http.StatusNotFound, "explicit", false, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnExplicitClientWhichExpired", 0, "explicit", true, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnExplicitClientWhichExpiredAndWhoseHostIsDown", http.StatusServiceUnavailable, "explicit", true, http.StatusServiceUnavailable, "temporarily_unavailable"},
		// Section 9 permits an entity which publishes nothing. Its superior is not one which the operator trusts.
		{"ShouldRefuseForAnEntityWhichPublishesNothing", http.StatusNotFound, "", false, http.StatusBadRequest, "invalid_trust_chain"},
		{"ShouldRefuseForAnExplicitClientWhichExpiredAndPublishesNothing", http.StatusNotFound, "explicit", true, http.StatusBadRequest, "invalid_trust_chain"},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			for _, form := range []string{"EntityConfiguration", "TrustChain"} {
				t.Run(tc.name+"/"+form, func(t *testing.T) {
					env := newFederationEnv(t, store(), withFederationTypes("automatic", "explicit"))

					var refresh url.Values

					switch tc.registered {
					case "automatic":
						refresh = env.refresh(env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil)))))).text("refresh_token"))
					case "explicit":
						env.registered(nil)

						refresh = env.refresh(env.tokens(env.authenticated(env.exchange(env.code(env.parameters())))).text("refresh_token"))
					}

					env.advance(time.Second)

					if tc.expired {
						env.advance(federationtest.DefaultLifetime)
					}

					own, chain := env.impersonated()

					contentType, body := federation.MediaTypeEntityStatement, own

					if form == "TrustChain" {
						contentType, body = env.chainBody(own, chain[1:])
					}

					before := env.found()

					env.federation.Fail(federationHostRP, tc.host)

					response := env.register(contentType, body)

					assertFederationRefusal(t, response, tc.status, tc.code)
					assert.Equal(t, before, env.found())

					env.federation.Fail(federationHostRP, 0)

					// The entity keeps its registration, and can register.
					if refresh != nil && !tc.expired {
						refresh = env.refresh(env.tokens(env.authenticated(refresh)).text("refresh_token"))
					}

					env.registered(nil)
					env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))

					if refresh != nil {
						env.tokens(env.authenticated(refresh))
					}
				})
			}
		}
	})
}

// TestFederationExplicitRegistrationRelyingParty has a Relying Party which resolves the provider, sends the request to
// the endpoint of its Resolved Metadata and processes the response by the steps of Section 12.2.5.
func TestFederationExplicitRegistrationRelyingParty(t *testing.T) {
	testCases := []struct {
		name      string
		superiors []string
		anchor    string
		superior  string
		request   func(env *federationEnv) (contentType, body string)
	}{
		{"ShouldAcceptTheResponse", []string{federationIntermediate}, federationAnchor, federationIntermediate, func(env *federationEnv) (contentType, body string) {
			return federation.MediaTypeEntityStatement, env.request(nil, nil, nil)
		}},
		// The shorter Trust Chain is used when the request selects no Trust Anchor.
		{"ShouldAcceptTheResponseOfTheAnchorWhichIsNearer", []string{federationIntermediate, federationOtherAnchor}, federationOtherAnchor, federationOtherAnchor, func(env *federationEnv) (contentType, body string) {
			return federation.MediaTypeEntityStatement, env.request(nil, nil, nil)
		}},
		{"ShouldAcceptTheResponseOfTheAnchorOfTheTrustChain", []string{federationIntermediate, federationOtherAnchor}, federationAnchor, federationIntermediate, func(env *federationEnv) (contentType, body string) {
			return federation.MediaTypeEntityStatement, env.request(nil, nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor)})
		}},
		{"ShouldAcceptTheResponseOfTheAnchorOfTheBody", []string{federationIntermediate, federationOtherAnchor}, federationAnchor, federationIntermediate, func(env *federationEnv) (contentType, body string) {
			return env.chainBody(env.request(nil, nil, nil), env.rp.Chain(federationAnchor)[1:])
		}},
		{"ShouldAcceptTheResponseOfTheAnchorOfThePeerTrustChain", []string{federationIntermediate, federationOtherAnchor}, federationAnchor, federationIntermediate, func(env *federationEnv) (contentType, body string) {
			return federation.MediaTypeEntityStatement, env.request(nil, nil, map[string]any{"peer_trust_chain": env.op.Chain(federationAnchor)})
		}},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes("explicit"), withFederationClientSecret, withFederationOtherAnchor)

				env.rp = env.federation.AddEntity("https://party.example", tc.superiors...)
				env.setMetadata(map[string]any{"contacts": []string{"rp@example"}, "organization_name": "Party", "token_endpoint_auth_method": nil})
				env.rp.SetMetadata(federation.Metadata{
					federation.EntityTypeOpenIDRelyingParty: env.metadata,
					federation.EntityTypeFederationEntity:   {"organization_name": "Party"},
				})

				// Each Trust Anchor has a policy, so that the metadata tells which one was chosen.
				for superior, subordinates := range map[string][]string{federationAnchor: {federationIntermediate}, federationOtherAnchor: {env.rp.ID()}} {
					for _, subordinate := range subordinates {
						env.federation.Entity(superior).SetPolicyFor(subordinate, federation.MetadataPolicy{federation.EntityTypeFederationEntity: {
							"information_uri": {"default": json.RawMessage(`"` + superior + `/information"`)},
						}, federation.EntityTypeOpenIDRelyingParty: {
							"information_uri":              {"default": json.RawMessage(`"` + superior + `/information"`)},
							"client_name":                  {"value": json.RawMessage(`"` + superior + `"`)},
							"contacts":                     {"add": json.RawMessage(`["superior@example"]`)},
							"grant_types":                  {"subset_of": json.RawMessage(`["authorization_code", "refresh_token"]`), "essential": json.RawMessage(`true`)},
							"id_token_signed_response_alg": {"default": json.RawMessage(`"RS256"`), "one_of": json.RawMessage(`["RS256", "ES256"]`)},
							"organization_name":            {"essential": json.RawMessage(`true`)},
						}})
					}
				}

				response := env.party(tc.request(env)).process(tc.anchor, tc.superior)
				assert.Equal(t, env.stored().ExpiresAt.Unix(), response.ExpiresAt)
				assert.Equal(t, map[string]any{"organization_name": "Party", "information_uri": tc.anchor + "/information"}, response.Metadata[federation.EntityTypeFederationEntity])

				metadata := response.Metadata[federation.EntityTypeOpenIDRelyingParty]

				keys, err := json.Marshal(metadata["jwks"])
				require.NoError(t, err)

				sent, err := json.Marshal(env.jwks())
				require.NoError(t, err)

				assert.JSONEq(t, string(sent), string(keys))
				assert.Equal(t, tc.anchor+"/information", metadata["information_uri"])
				assert.Equal(t, tc.anchor, metadata["client_name"])
				assert.ElementsMatch(t, []any{"rp@example", "superior@example"}, metadata["contacts"])
				assert.Equal(t, consts.ClientAuthMethodClientSecretBasic, metadata["token_endpoint_auth_method"])

				secret, _ := metadata["client_secret"].(string)

				tokens := env.basic(tokenRelativePath, env.exchange(env.code(env.parameters())), secret)
				assert.Equal(t, http.StatusOK, tokens.status, tokens.raw)
			})
		}
	})
}

// TestFederationProviderKeyRollover replaces the Federation Entity Key of the provider in the order which entity.Config
// describes. The Entity Configuration and the responses are signed by one Signer.
func TestFederationProviderKeyRollover(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store(), withFederationTypes("explicit"), withFederationOtherAnchor)

		var used []string

		register := func(keys int) {
			t.Helper()

			env.advance(time.Second)

			party := env.party(federation.MediaTypeEntityStatement, env.request(nil, nil, nil))
			party.process(federationAnchor, federationIntermediate)

			configuration := party.provider[0].Statements[0]
			require.Len(t, configuration.JWKS.Keys, keys)

			response, err := jose.ParseSignedCompact(party.response, []jose.SignatureAlgorithm{jose.EdDSA})
			require.NoError(t, err)

			id := response.Signatures[0].Header.KeyID
			require.Len(t, configuration.JWKS.Key(id), 1)

			used = append(used, id)
		}

		register(1)

		env.op.AddKey()
		require.NoError(t, env.entity.Refresh(t.Context()))
		register(2)

		env.op.SignWithNewKey()
		register(2)

		env.op.RemoveOldKeys()
		require.NoError(t, env.entity.Refresh(t.Context()))
		register(1)

		assert.Equal(t, used[0], used[1])
		assert.NotEqual(t, used[1], used[2])
		assert.Equal(t, used[2], used[3])
	})
}

// chainBody returns the body of an Explicit Registration request with the Trust Chain of the request.
func (e *federationEnv) chainBody(request string, superiors []string) (contentType, body string) {
	e.t.Helper()

	data, err := json.Marshal(append([]string{request}, superiors...))
	require.NoError(e.t, err)

	return federation.MediaTypeTrustChain, string(data)
}

// federationAttacker is the redirect URI of the request of impersonated.
const federationAttacker = "https://attacker.example/callback"

// impersonated returns the request and the Trust Chain of a member of the federation for the Entity Identifier of the
// Relying Party, with keys of both protocols and a redirect URI of its own. The host of the member serves its part of
// the Trust Chain.
func (e *federationEnv) impersonated() (request string, chain []string) {
	e.t.Helper()

	const member = "https://member.example"

	foreign := federationtest.New(e.t)
	foreign.SetNow(e.federation.Now())
	foreign.AddEntity(federationAnchor)
	foreign.AddEntity(member, federationAnchor)

	e.federation.AddEntity(member, federationAnchor)

	e.federation.Handle("member.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		response, err := foreign.HTTPClient().Get(member + r.URL.RequestURI())
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)

			return
		}

		defer response.Body.Close()

		rw.Header().Set(consts.HeaderContentType, response.Header.Get(consts.HeaderContentType))
		rw.WriteHeader(response.StatusCode)

		_, _ = io.Copy(rw, response.Body)
	}))

	entity := e.rp

	defer func() { e.rp = entity }()

	e.rp = foreign.AddEntity(entity.ID(), member)

	// The fixture derives the first keys from the identifier.
	e.rp.RotateKey()
	e.rp.RotateKey()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(e.t, err)

	metadata := federationMembers(e.metadata, map[string]any{
		"redirect_uris": []string{federationAttacker},
		"jwks":          &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: federationKeyID, Algorithm: string(jose.ES256), Use: consts.JSONWebTokenUseSignature}}},
	})

	e.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: metadata})

	return e.request(metadata, nil, nil), e.rp.Chain(federationAnchor)
}

// federationParty is the Relying Party with an Explicit Registration request which was answered.
type federationParty struct {
	env      *federationEnv
	chains   *federation.ChainResolver
	provider []*federation.TrustChain
	request  *federation.EntityStatement
	response string
}

// party resolves the provider and sends the request.
func (e *federationEnv) party(contentType, body string) (party *federationParty) {
	e.t.Helper()

	party = &federationParty{env: e, chains: e.chains(federationFetcherParty, e.anchor.TrustAnchor(), e.federation.Entity(federationOtherAnchor).TrustAnchor())}

	// Section 12.2.1 step 1.
	var err error

	party.provider, err = party.chains.ResolveAll(e.t.Context(), federationOP)
	require.NoError(e.t, err)
	require.Len(e.t, party.provider, 2)

	compact := body

	if contentType == federation.MediaTypeTrustChain {
		var chain []string

		require.NoError(e.t, json.Unmarshal([]byte(body), &chain))

		compact = chain[0]
	}

	party.request, err = federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationRequest, e.federation.Options())
	require.NoError(e.t, err)

	metadata := party.provider[0].Metadata[federation.EntityTypeOpenIDProvider]

	require.Contains(e.t, metadata["client_registration_types_supported"], oauth2.OpenIDFederationRegistrationTypeExplicit)

	endpoint, _ := metadata["federation_registration_endpoint"].(string)

	received, err := e.client(federationFetcherParty).Post(endpoint, contentType, strings.NewReader(body))
	require.NoError(e.t, err)

	defer received.Body.Close()

	data, err := io.ReadAll(received.Body)
	require.NoError(e.t, err)
	require.Equal(e.t, http.StatusOK, received.StatusCode, string(data))
	require.Equal(e.t, federation.MediaTypeExplicitRegistrationResponse, received.Header.Get(consts.HeaderContentType))

	party.response = string(data)

	return party
}

// process returns the response after the steps of Section 12.2.5.
func (p *federationParty) process(anchor, superior string) (response *federation.EntityStatement) {
	t, env := p.env.t, p.env

	t.Helper()

	// Step 1. The key is one which the superior of the provider has for it.
	response, err := federation.ParseEntityStatement(p.response, federation.KindExplicitRegistrationResponse, env.federation.Options())
	require.NoError(t, err)
	require.Equal(t, federationOP, response.Issuer)
	require.Equal(t, env.rp.ID(), response.Subject)

	i := slices.IndexFunc(p.provider, func(chain *federation.TrustChain) bool { return chain.TrustAnchor == response.TrustAnchor })
	require.GreaterOrEqual(t, i, 0)
	require.Equal(t, federationOP, p.provider[i].Statements[1].Subject)
	require.NoError(t, response.VerifySignature(p.provider[i].Statements[1].JWKS))

	// Step 2.
	require.Equal(t, []string{env.rp.ID()}, response.Audience)

	// Step 3.
	require.Contains(t, p.chains.TrustAnchors(), response.TrustAnchor)
	require.Equal(t, anchor, response.TrustAnchor)

	// Step 4. The Trust Chain is collected from the 'authority_hints' of the response to its 'trust_anchor'.
	require.Equal(t, []string{superior}, response.AuthorityHints)
	require.Subset(t, p.request.AuthorityHints, response.AuthorityHints)

	configuration, err := federation.ParseEntityStatement(env.rp.Configuration(), federation.KindEntityStatement, env.federation.Options())
	require.NoError(t, err)

	defer env.rp.SetAuthorityHints(configuration.AuthorityHints...)

	env.rp.SetAuthorityHints(response.AuthorityHints...)

	chain, err := p.chains.Resolve(t.Context(), env.rp.ID(), federation.WithEntityConfiguration(env.rp.Configuration()), federation.WithTrustAnchors(response.TrustAnchor))
	require.NoError(t, err)
	require.False(t, time.Unix(response.ExpiresAt, 0).After(chain.ExpiresAt))

	// Step 5.
	require.Equal(t, slices.Sorted(maps.Keys(p.request.Metadata)), slices.Sorted(maps.Keys(response.Metadata)))

	policy, err := federation.ResolveMetadataPolicy(chain.Statements, env.federation.Options())
	require.NoError(t, err)

	applied, err := federation.ApplyMetadataPolicy(response.Metadata, policy, env.federation.Options())
	require.NoError(t, err)
	require.Equal(t, response.Metadata, applied)

	// Section 12.2.3: the keys are those of the request.
	require.NoError(t, p.request.VerifySignature(p.request.JWKS))

	sent, ok := p.request.RawClaim("jwks")
	require.True(t, ok)

	returned, ok := response.RawClaim("jwks")
	require.True(t, ok)
	require.JSONEq(t, string(sent), string(returned))

	return response
}
