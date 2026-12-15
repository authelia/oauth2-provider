// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/cimd"
	"authelia.com/provider/oauth2/handler/oidfed"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestFederationAutomaticRequestObjectCodeFlow(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(map[string]any{"nonce": testState}, nil))))))

		token, err := jose.ParseSignedCompact(tokens.text("id_token"), []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)

		payload, err := token.Verify(&defaultRSAKey.PublicKey)
		require.NoError(t, err)

		var claims map[string]any

		require.NoError(t, json.Unmarshal(payload, &claims))

		assert.Equal(t, federationOP, claims["iss"])
		assert.Equal(t, []any{federationRP}, claims["aud"])
		assert.Equal(t, federationSubject, claims["sub"])
		assert.Equal(t, testState, claims["nonce"])

		assert.Equal(t, env.resolutions(1), env.fetched())

		_, err = env.store.GetClient(t.Context(), federationRP)
		require.ErrorIs(t, err, oauth2.ErrNotFound)

		registration, err := env.store.GetOpenIDFederationRegistration(t.Context(), federationRP)
		require.NoError(t, err)
		assert.Equal(t, federationAnchor, registration.TrustAnchor)
	})
}

func TestFederationAutomaticLogin(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		request := env.byValue(env.requestObject(nil, nil))

		// The resource owner opens the login page, loads it again, signs in, and is sent back with the form of the page.
		form := env.login(request)
		assert.Equal(t, form, env.login(request))
		assert.Equal(t, form, env.login(form))

		code := env.code(form)

		for _, used := range []url.Values{request, form} {
			for _, path := range []string{"/login", "/auth"} {
				replayed := env.get(path, used)

				assert.Equal(t, http.StatusSeeOther, replayed.status)
				assert.Equal(t, federationCallback, replayed.location)
				assert.Equal(t, "invalid_request_object", replayed.query.Get(consts.FormParameterError))
				assert.Empty(t, replayed.query.Get(consts.FormParameterAuthorizationCode))
			}
		}

		env.tokens(env.authenticated(env.exchange(code)))

		assert.Equal(t, env.resolutions(1), env.fetched())
	})
}

// TestFederationAutomaticPARLogin stores the pushed authorization request again after each time the login page read it,
// as it is removed when it is read.
func TestFederationAutomaticPARLogin(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			name   string
			object bool
		}{
			{"ShouldGoOnWithThePushedParameters", false},
			{"ShouldGoOnWithThePushedRequestObject", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store())

				parameters := env.parameters()

				if tc.object {
					parameters = env.byValue(env.requestObject(nil, nil))
				}

				request := env.pushed(env.authenticated(parameters))
				uri := request.Get(consts.FormParameterRequestURI)

				form := request

				sessions, ok := env.store.(oauth2.PARStorage)
				require.True(t, ok)

				for range 2 {
					pushed, err := sessions.GetPARSession(t.Context(), uri)
					require.NoError(t, err)

					form = env.login(form)

					_, err = sessions.GetPARSession(t.Context(), uri)
					require.ErrorIs(t, err, oauth2.ErrNotFound)

					require.NoError(t, sessions.CreatePARSession(t.Context(), uri, pushed))
				}

				env.tokens(env.authenticated(env.exchange(env.code(form))))

				for _, used := range []url.Values{request, form} {
					for _, path := range []string{"/login", "/auth"} {
						assertFederationRefusal(t, env.get(path, used), http.StatusBadRequest, "invalid_request_uri")
					}
				}

				assert.Equal(t, env.resolutions(1), env.fetched())
			})
		}
	})
}

func TestFederationAutomaticPARPrivateKeyJWT(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		// Section 12.1.1: a request which is not pushed must have a Request Object.
		unsigned := env.get("/auth", env.parameters())
		assertFederationRefusal(t, unsigned, http.StatusBadRequest, "invalid_request")

		unauthenticated := env.post("/par", env.parameters())
		assertFederationRefusal(t, unauthenticated, http.StatusBadRequest, "invalid_client")

		request := env.pushed(env.authenticated(env.parameters()))

		tokens := env.tokens(env.authenticated(env.exchange(env.code(request))))
		assert.NotEmpty(t, tokens.text("id_token"))

		reused := env.get("/auth", request)
		assertFederationRefusal(t, reused, http.StatusBadRequest, "invalid_request_uri")

		assert.Equal(t, env.resolutions(1), env.fetched())
	})
}

func TestFederationAutomaticPARRequestObject(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		form := env.byValue(env.requestObject(nil, nil))

		env.tokens(env.authenticated(env.exchange(env.code(env.pushed(env.authenticated(form))))))

		// The push used up the Request Object.
		assertFederationRefusal(t, env.post("/par", env.authenticated(form)), http.StatusBadRequest, "invalid_request_object")

		replayed := env.get("/auth", form)
		assert.Equal(t, "invalid_request_object", replayed.query.Get(consts.FormParameterError), replayed.raw)
		assert.Empty(t, replayed.query.Get(consts.FormParameterAuthorizationCode))

		assert.Equal(t, env.resolutions(1), env.fetched())
	})
}

func TestFederationAutomaticPARRequestObjectAlone(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		form := env.byValue(env.requestObject(nil, nil))

		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.pushed(form)))))
		assert.NotEmpty(t, tokens.text("id_token"))

		assertFederationRefusal(t, env.post("/par", form), http.StatusBadRequest, "invalid_request_object")

		assert.Equal(t, env.resolutions(1), env.fetched())
	})
}

func TestFederationAutomaticPARSelfSignedTLS(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		registered, certificate := federationCertificate(t, env.rpKey.Key.(crypto.Signer))
		other, _ := federationCertificate(t, stranger)

		key := env.rpKey.Public()
		key.Certificates = []*x509.Certificate{certificate}

		env.setMetadata(map[string]any{
			"token_endpoint_auth_method": consts.ClientAuthMethodSelfSignedTLSClientAuth,
			"jwks":                       &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}},
		})

		with := env.newAgent(registered)

		refuse := func(path string, form url.Values) {
			t.Helper()

			for _, agent := range []*http.Client{env.newAgent(), env.newAgent(other)} {
				env.agent = agent

				refused := env.post(path, form)
				assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
			}

			env.agent = with
		}

		refuse("/par", env.parameters())

		exchange := env.exchange(env.code(env.pushed(env.parameters())))

		refuse(tokenRelativePath, exchange)

		assert.NotEmpty(t, env.tokens(exchange).text("id_token"))
		assert.Equal(t, env.resolutions(1), env.fetched())
	})
}

func TestFederationAutomaticTrustChainHeader(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		configuration, err := env.entity.EntityConfiguration(t.Context())
		require.NoError(t, err)

		peer := []string{configuration, env.anchor.SubordinateStatement(federationOP), env.anchor.Configuration()}

		// The entity and the Intermediate Entity confirm the Trust Chain at their own locations.
		env.federation.Fail(federationHostAnchor, http.StatusServiceUnavailable)

		// Section 4.4: the 'peer_trust_chain' begins at the recipient.
		refused := env.get("/auth", env.byValue(env.requestObject(nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor), "peer_trust_chain": env.rp.Chain(federationAnchor)})))
		assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")

		request := env.byValue(env.requestObject(nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor), "peer_trust_chain": peer}))

		login := env.get("/login", request)
		require.Equal(t, http.StatusOK, login.status, login.raw)

		env.tokens(env.authenticated(env.exchange(env.code(request))))

		assert.Equal(t, map[string]int{
			federationFetcherStatements + " " + federationRP + federation.WellKnownPath:           1,
			federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath: 1,
		}, env.fetched())
	})
}

// TestFederationAutomaticPARTrustChain pushes a Request Object with a Trust Chain, which is the registration of an entity
// whose Trust Anchor does not answer.
func TestFederationAutomaticPARTrustChain(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		// The entity and the Intermediate Entity confirm the Trust Chain at their own locations.
		env.federation.Fail(federationHostAnchor, http.StatusServiceUnavailable)

		form := env.byValue(env.requestObject(nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor)}))

		env.tokens(env.authenticated(env.exchange(env.code(env.pushed(env.authenticated(form))))))

		assert.Equal(t, map[string]int{
			federationFetcherStatements + " " + federationRP + federation.WellKnownPath:           1,
			federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath: 1,
		}, env.fetched())

		registration, err := env.store.GetOpenIDFederationRegistration(t.Context(), federationRP)
		require.NoError(t, err)
		assert.Equal(t, federationAnchor, registration.TrustAnchor)
	})
}

func TestFederationAutomaticUntrusted(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		env.federation.AddEntity("https://stranger.example")
		env.rp = env.federation.AddEntity("https://untrusted.example", "https://stranger.example")
		env.setMetadata(nil)

		for range 2 {
			refused := env.get("/auth", env.byValue(env.requestObject(nil, nil)))
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
			assert.Contains(t, refused.text(consts.FormParameterErrorDescription), "The requested OAuth 2.0 Client does not exist.")

			refused = env.post("/par", env.authenticated(env.parameters()))
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_trust_chain")
			assert.Equal(t, "The Trust Chain cannot be validated. The client identifier is the Entity Identifier of an entity which could not be registered as a client.", refused.text(consts.FormParameterErrorDescription))
		}

		// Section 8.9 and Section 12.1.3: the reason is answered to a pushed authorization request alone.
		refused := env.post(tokenRelativePath, env.authenticated(env.exchange("a")))
		assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")

		_, err := env.store.GetOpenIDFederationRegistration(t.Context(), env.rp.ID())
		require.ErrorIs(t, err, oauth2.ErrNotFound)
	})
}

// TestFederationAutomaticPolicyWithoutAValue has a policy of a superior which leaves no value of a parameter, for which
// the default is not used.
func TestFederationAutomaticPolicyWithoutAValue(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range []struct {
			name, parameter, values string
		}{
			{"ShouldRefuseWithoutAGrantType", "grant_types", `["client_credentials"]`},
			{"ShouldRefuseWithoutAResponseType", "response_types", `["id_token"]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store())

				env.anchor.SetPolicyFor(federationIntermediate, federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {tc.parameter: {"subset_of": json.RawMessage(tc.values)}}})

				assertFederationRefusal(t, env.post("/par", env.authenticated(env.parameters())), http.StatusBadRequest, "invalid_metadata")
				assertFederationRefusal(t, env.get("/auth", env.byValue(env.requestObject(nil, nil))), http.StatusBadRequest, "invalid_client")
			})
		}
	})
}

func TestFederationAutomaticExpiryBetweenPushAndRedemption(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		t.Run("ShouldResolveTheEntityAgain", func(t *testing.T) {
			env := newFederationEnv(t, store())

			request := env.pushed(env.authenticated(env.parameters()))

			env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime))

			env.tokens(env.authenticated(env.exchange(env.code(request))))

			assert.Equal(t, env.resolutions(2), env.fetched())
		})

		t.Run("ShouldRefuseAnEntityWhichLeft", func(t *testing.T) {
			env := newFederationEnv(t, store())

			request := env.pushed(env.authenticated(env.parameters()))

			env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime))
			env.intermediate.RemoveSubordinate(federationRP)

			refused := env.get("/auth", request)
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
		})

		t.Run("ShouldNotNoticeAnEntityWhichLeftBeforeTheExpiry", func(t *testing.T) {
			env := newFederationEnv(t, store())

			request := env.pushed(env.authenticated(env.parameters()))

			env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime - time.Second))
			env.intermediate.RemoveSubordinate(federationRP)

			env.tokens(env.authenticated(env.exchange(env.code(request))))

			assert.Equal(t, env.resolutions(1), env.fetched())
		})
	})
}

func TestFederationAutomaticRefreshAfterExpiry(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		env := newFederationEnv(t, store())

		tokens := env.tokens(env.authenticated(env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))))
		require.NotEmpty(t, tokens.text("refresh_token"))

		env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime))

		tokens = env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))
		require.NotEmpty(t, tokens.text("refresh_token"))
		assert.NotEmpty(t, tokens.text("id_token"))
		assert.Equal(t, env.resolutions(2), env.fetched())

		env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime))
		env.federation.Fail(federationHostIntermediate, http.StatusServiceUnavailable)

		assertFederationRefusal(t, env.post(tokenRelativePath, env.authenticated(env.refresh(tokens.text("refresh_token")))), http.StatusServiceUnavailable, "temporarily_unavailable")

		env.federation.Fail(federationHostIntermediate, 0)

		// The failure did not use up the refresh token.
		tokens = env.tokens(env.authenticated(env.refresh(tokens.text("refresh_token"))))

		env.federation.SetNow(env.federation.Now().Add(federationtest.DefaultLifetime))
		env.intermediate.RemoveSubordinate(federationRP)

		refused := env.post(tokenRelativePath, env.authenticated(env.refresh(tokens.text("refresh_token"))))
		assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
		assert.Empty(t, refused.text("access_token"))
	})
}

func TestFederationAutomaticClientAssertion(t *testing.T) {
	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		// An ordinary client may use the URL of the endpoint as the audience.
		env := newFederationEnv(t, store(), func(_ *federationEnv, config *oauth2.Config, _ *oidfed.Config) {
			config.DisableClientAssertionIssuerAudience = true
		})

		exchange := env.exchange(env.code(env.byValue(env.requestObject(nil, nil))))

		refuse := func(form url.Values, assertion string) {
			t.Helper()

			refused := env.post(tokenRelativePath, env.asserted(form, assertion))
			assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
		}

		refuse(exchange, env.clientAssertion(federationOP+tokenRelativePath))

		assertion := env.clientAssertion(federationOP)

		refresh := env.refresh(env.tokens(env.asserted(exchange, assertion)).text("refresh_token"))

		refuse(refresh, assertion)

		env.tokens(env.authenticated(refresh))
	})
}

func TestFederationAutomaticTemporaryFailure(t *testing.T) {
	testCases := []struct {
		name string
		host string
		wait time.Duration
	}{
		{"ShouldResolveAsSoonAsTheSuperiorAnswers", federationHostIntermediate, 0},
		// An entity which was never seen and does not answer is not asked again for 30 seconds.
		{"ShouldResolveLaterWhenTheEntityAnswers", federationHostRP, 30 * time.Second},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store())

				request := env.byValue(env.requestObject(nil, nil))

				env.federation.Fail(tc.host, http.StatusServiceUnavailable)

				for _, refused := range []*federationResponse{env.get("/auth", request), env.post("/par", env.authenticated(env.parameters())), env.post(tokenRelativePath, env.authenticated(env.exchange("a")))} {
					assertFederationRefusal(t, refused, http.StatusServiceUnavailable, "temporarily_unavailable")
				}

				env.federation.Fail(tc.host, 0)
				env.federation.SetNow(env.federation.Now().Add(tc.wait))

				env.tokens(env.authenticated(env.exchange(env.code(request))))
			})
		}
	})
}

func TestFederationAutomaticRemoteKeys(t *testing.T) {
	const (
		host     = "files.example"
		location = "https://" + host
	)

	testCases := []struct {
		name     string
		metadata map[string]any
		fetched  string
	}{
		{"ShouldFetchTheJWKSWithItsFetcher", map[string]any{"jwks": nil, "jwks_uri": location + "/jwks"}, federationFetcherJWKS + " " + location + "/jwks"},
		{"ShouldFetchTheSignedJWKSWithTheClientOfTheResolver", map[string]any{"jwks": nil, "signed_jwks_uri": location + "/signed"}, federationFetcherRegistration + " " + location + "/signed"},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store())

				signed, err := federation.SignJWKS(t.Context(), env.rp.Signer(), federationRP, env.jwks(), time.Hour, env.federation.Options())
				require.NoError(t, err)

				keys, err := json.Marshal(env.jwks())
				require.NoError(t, err)

				env.federation.Handle(host, federationFiles(map[string]federationFile{
					"/jwks":    {"application/jwk-set+json", string(keys)},
					"/signed":  {"application/jwk-set+jwt", signed},
					"/request": {"application/oauth-authz-req+jwt", env.requestObject(nil, nil)},
				}))

				tc.metadata["request_uris"] = []string{location + "/request"}

				env.setMetadata(tc.metadata)

				request := url.Values{consts.FormParameterClientID: {federationRP}, consts.FormParameterRequestURI: {location + "/request"}}

				env.tokens(env.authenticated(env.exchange(env.code(request))))

				expected := env.resolutions(1)
				expected[tc.fetched] = 1
				expected[federationFetcherRequest+" "+location+"/request"] = 1

				assert.Equal(t, expected, env.fetched())
			})
		}
	})
}

func TestFederationProviderEntityConfiguration(t *testing.T) {
	const documentation = federationAnchor + "/documentation"

	testCases := []struct {
		name                string
		types               []string
		automatic, explicit bool
	}{
		{"ShouldPublishAutomaticRegistration", []string{"automatic"}, true, false},
		{"ShouldPublishExplicitRegistration", []string{"explicit"}, false, true},
		{"ShouldPublishBoth", []string{"automatic", "explicit"}, true, true},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), withFederationTypes(tc.types...))

				env.anchor.SetPolicyFor(federationOP, federation.MetadataPolicy{federation.EntityTypeOpenIDProvider: {
					"service_documentation":                 {"value": json.RawMessage(`"` + documentation + `"`)},
					"token_endpoint_auth_methods_supported": {"subset_of": json.RawMessage(`["private_key_jwt", "self_signed_tls_client_auth"]`)},
				}})

				chain, err := env.chains(federationFetcherParty, env.anchor.TrustAnchor()).Resolve(t.Context(), federationOP)
				require.NoError(t, err)

				published, resolved := chain.Statements[0].Metadata, chain.Metadata[federation.EntityTypeOpenIDProvider]

				// The document and the Entity Configuration tell the same.
				document := env.send(http.MethodGet, federationDiscoveryPath, nil)
				require.Equal(t, http.StatusOK, document.status, document.raw)

				metadata, err := json.Marshal(published[federation.EntityTypeOpenIDProvider])
				require.NoError(t, err)

				assert.JSONEq(t, document.raw, string(metadata))

				assert.Equal(t, federationOP, document.body["issuer"])
				assert.ElementsMatch(t, tc.types, document.body["client_registration_types_supported"])
				assert.Equal(t, federationOP+"/auth", document.body["authorization_endpoint"])
				assert.Equal(t, federationOP+"/par", document.body["pushed_authorization_request_endpoint"])

				assert.NotContains(t, document.body, "service_documentation")
				assert.Equal(t, documentation, resolved["service_documentation"])
				assert.Contains(t, document.body["token_endpoint_auth_methods_supported"], consts.ClientAuthMethodClientSecretBasic)
				assert.ElementsMatch(t, []string{consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodSelfSignedTLSClientAuth}, resolved["token_endpoint_auth_methods_supported"])
				assert.Equal(t, "Example", chain.Metadata[federation.EntityTypeFederationEntity]["organization_name"])

				// The endpoints do what the document tells.
				automatic := env.get("/auth", env.byValue(env.requestObject(nil, nil)))

				if tc.automatic {
					assert.NotEmpty(t, automatic.query.Get(consts.FormParameterAuthorizationCode), automatic.query)
				} else {
					assertFederationRefusal(t, automatic, http.StatusBadRequest, "invalid_client")
				}

				env.advance(time.Second)

				explicit := env.register(federation.MediaTypeEntityStatement, env.request(nil, nil, nil))

				if !tc.explicit {
					assert.NotContains(t, document.body, "federation_registration_endpoint")
					assertFederationRefusal(t, explicit, http.StatusBadRequest, "invalid_request")
					assertFederationRefusal(t, env.get("/auth", env.parameters()), http.StatusBadRequest, "invalid_request")

					return
				}

				assert.Equal(t, federationOP+federationRegisterPath, document.body["federation_registration_endpoint"])

				env.accepted(explicit)
				env.tokens(env.authenticated(env.exchange(env.code(env.parameters()))))
			})
		}
	})
}

func TestFederationAndClientIDMetadataDocument(t *testing.T) {
	const (
		root     = "https://both.example"
		slash    = root + "/"
		app      = root + "/app"
		query    = app + "?x=1"
		stranger = "https://stranger.example"

		documents = "documents"
	)

	// The stored client, the Entity Configuration and the document of one identifier differ in the redirect URI.
	const (
		ofStored   = root + "/stored"
		ofEntity   = root + "/entity"
		ofDocument = root + "/document"
	)

	testCases := []struct {
		name     string
		id       string
		superior string
		stored   bool
		status   int
		off      bool
		expected string
		fetched  map[string]int
	}{
		{"ShouldResolveAnIdentifierWithoutAPathThroughTheFederation", root, federationIntermediate, false, 0, false, ofEntity, map[string]int{federationFetcherStatements: 5}},
		{"ShouldNotResolveAnIdentifierWithoutAPathAsADocument", root, "", false, 0, false, "", map[string]int{federationFetcherStatements: 1}},
		{"ShouldPreferTheEntityToTheDocument", app, federationIntermediate, false, 0, false, ofEntity, map[string]int{federationFetcherStatements: 5}},
		{"ShouldNotResolveAnEntityWhichIsNotTrustedAsADocument", app, stranger, false, 0, false, "", map[string]int{federationFetcherStatements: 2}},
		{"ShouldResolveADocumentWithoutAnEntityConfiguration", app, "", false, 0, false, ofDocument, map[string]int{federationFetcherStatements: 1, documents: 1}},
		{"ShouldResolveAnIdentifierWithAQueryAsADocumentOnly", query, "", false, 0, false, ofDocument, map[string]int{documents: 1}},
		{"ShouldResolveAnIdentifierWithASlashThroughTheFederation", slash, federationIntermediate, false, 0, false, ofEntity, map[string]int{federationFetcherStatements: 5}},
		{"ShouldNotResolveAnIdentifierWithASlashAsADocument", slash, "", false, 0, false, "", map[string]int{federationFetcherStatements: 1}},
		{"ShouldResolveADocumentWhenTheEntityConfigurationIsGone", app, "", false, http.StatusGone, false, ofDocument, map[string]int{federationFetcherStatements: 1, documents: 1}},
		{"ShouldResolveADocumentWhenTheEntityConfigurationHasAnotherMediaType", app, "", false, http.StatusOK, false, ofDocument, map[string]int{federationFetcherStatements: 1, documents: 1}},
		{"ShouldResolveADocumentWhenTheEntityConfigurationIsNotAvailable", app, "", false, http.StatusServiceUnavailable, false, ofDocument, map[string]int{federationFetcherStatements: 1, documents: 1}},
		{"ShouldResolveADocumentWithoutTheFederation", app, federationIntermediate, false, 0, true, ofDocument, map[string]int{documents: 1}},
		{"ShouldPreferAStoredClient", app, federationIntermediate, true, 0, false, ofStored, map[string]int{}},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store(), func(env *federationEnv, config *oauth2.Config, _ *oidfed.Config) {
					resolver, err := cimd.NewResolver(cimd.Config{Storage: env.store, HTTPClient: env.client(documents), ValidatorConfig: config, Scopes: []string{consts.ScopeOpenID}})
					require.NoError(t, err)

					config.ClientIDMetadataDocumentResolver = resolver
					config.ClientIDMetadataDocumentHTTPClient = env.client(documents)
					config.ClientIDMetadataDocumentJWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(env.client(documents)))
				})

				files := map[string]federationFile{}

				for path, id := range map[string]string{"/": root, "/app": app, "/app?x=1": query} {
					document, err := json.Marshal(map[string]any{"client_id": id, "redirect_uris": []string{ofDocument}, "token_endpoint_auth_method": "none", "scope": consts.ScopeOpenID})
					require.NoError(t, err)

					files[path] = federationFile{"application/json", string(document)}
				}

				if tc.superior != "" {
					env.federation.AddEntity(stranger)
					env.rp = env.federation.AddEntity(tc.id, tc.superior)
					env.setMetadata(map[string]any{"redirect_uris": []string{ofEntity}})

					files[strings.TrimPrefix(strings.TrimSuffix(tc.id, "/"), root)+federation.WellKnownPath] = federationFile{federation.MediaTypeEntityStatement, env.rp.Configuration()}
				}

				location := strings.TrimPrefix(strings.TrimSuffix(tc.id, "/"), root) + federation.WellKnownPath

				env.federation.Handle("both.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					if tc.status != 0 && r.URL.Path == location {
						rw.Header().Set(consts.HeaderContentType, "application/json")
						rw.WriteHeader(tc.status)

						_, _ = rw.Write([]byte("{}"))

						return
					}

					federationFiles(files).ServeHTTP(rw, r)
				}))

				if tc.off {
					env.config.OpenIDFederationClientResolver = nil
					env.config.OpenIDFederationClientRegistrationTypes = nil
					env.config.OpenIDFederationHTTPClient = nil
					env.config.OpenIDFederationJWKSFetcherStrategy = nil
				}

				if tc.stored {
					require.NoError(t, env.store.CreateClient(t.Context(), &oauth2.DefaultClient{ID: tc.id, RedirectURIs: []string{ofStored}, ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow}, GrantTypes: []string{consts.GrantTypeAuthorizationCode}, Scopes: []string{consts.ScopeOpenID}}))
				}

				// Each client is the one whose redirect URI is accepted, with the request which it has to make.
				for _, callback := range []string{ofStored, ofDocument, ofEntity} {
					request := env.parameters()
					request.Set(consts.FormParameterClientID, tc.id)
					request.Set(consts.FormParameterScope, consts.ScopeOpenID)
					request.Set(consts.FormParameterRedirectURI, callback)

					if callback == ofEntity {
						request.Set(consts.FormParameterRequest, env.requestObject(map[string]any{"iss": tc.id, "client_id": tc.id, "scope": consts.ScopeOpenID, "redirect_uri": callback}, nil))
					}

					response := env.get("/auth", request)

					if callback == tc.expected {
						assert.Equal(t, callback, response.location, response.raw)
						assert.NotEmpty(t, response.query.Get(consts.FormParameterAuthorizationCode), response.query)

						continue
					}

					assert.Empty(t, response.location, callback)
					assert.Equal(t, http.StatusBadRequest, response.status, callback)

					if tc.expected == "" {
						assertFederationRefusal(t, response, http.StatusBadRequest, "invalid_client")
					}
				}

				fetched := map[string]int{}

				for request, count := range env.fetched() {
					fetcher, _, _ := strings.Cut(request, " ")

					fetched[fetcher] += count
				}

				assert.Equal(t, tc.fetched, fetched)
			})
		}
	})
}

func TestFederationDisabled(t *testing.T) {
	testCases := []struct {
		name    string
		disable func(config *oauth2.Config)
	}{
		{"ShouldNotResolveWithoutAConfiguration", func(config *oauth2.Config) {
			config.OpenIDFederationClientResolver = nil
			config.OpenIDFederationClientRegistrationTypes = nil
			config.OpenIDFederationHTTPClient = nil
			config.OpenIDFederationJWKSFetcherStrategy = nil
			config.OpenIDFederationReservedIdentifiers = nil
		}},
		{"ShouldNotResolveWithoutARegistrationType", func(config *oauth2.Config) { config.OpenIDFederationClientRegistrationTypes = nil }},
	}

	forEachFederationStore(t, func(t *testing.T, store func() federationStore) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationEnv(t, store())

				tc.disable(env.config)

				object := env.requestObject(nil, map[string]any{"trust_chain": env.rp.Chain(federationAnchor)})

				for _, refused := range []*federationResponse{
					env.get("/auth", env.byValue(object)),
					env.get("/auth", env.parameters()),
					env.post("/par", env.authenticated(env.parameters())),
					env.post(tokenRelativePath, env.authenticated(env.exchange("a"))),
				} {
					assertFederationRefusal(t, refused, http.StatusBadRequest, "invalid_client")
				}

				unknown := env.parameters()
				unknown.Set(consts.FormParameterClientID, "unknown")

				assert.Equal(t, env.get("/auth", unknown).raw, env.get("/auth", env.parameters()).raw)

				assert.Empty(t, env.fetched())
			})
		}
	})
}

// assertFederationRefusal asserts an error which is answered without a redirection.
func assertFederationRefusal(t *testing.T, response *federationResponse, status int, code string) {
	t.Helper()

	assert.Empty(t, response.location)
	assert.Equal(t, status, response.status, response.raw)
	assert.Equal(t, code, response.text(consts.FormParameterError), response.raw)
}

type federationFile struct {
	contentType string
	content     string
}

func federationFiles(files map[string]federationFile) (handler http.Handler) {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		file, ok := files[r.URL.RequestURI()]
		if !ok {
			http.NotFound(rw, r)

			return
		}

		rw.Header().Set(consts.HeaderContentType, file.contentType)

		_, _ = rw.Write([]byte(file.content))
	})
}

func federationCertificate(t *testing.T, key crypto.Signer) (certificate tls.Certificate, parsed *x509.Certificate) {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "rp.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	parsed, err = x509.ParseCertificate(der)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}
