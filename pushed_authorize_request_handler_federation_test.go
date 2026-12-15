// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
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
)

func TestAutomaticRegistrationPushWithoutClientAuthentication(t *testing.T) {
	for name, store := range federationTestStores() {
		t.Run("ShouldAcceptTheRequestObject/"+name, func(t *testing.T) {
			env := newFederationTestPushEnv(t, store())

			requester, err := env.push(t, env.form(t, nil))
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			assert.Same(t, env.client, requester.GetClient())
			assert.Equal(t, federationTestCallback, requester.GetRedirectURI().String())
			assert.Equal(t, federationTestState, requester.GetState())
			assert.Equal(t, "proved", requester.GetRequestForm().Get(federationTestParameter))
			assert.Equal(t, int64(1), env.resolver.calls.Load())
			assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: "federation-request:" + federationTestJTI})

			responder, err := env.provider.NewPushedAuthorizeResponse(t.Context(), requester, &DefaultSession{})
			require.NoError(t, ErrorToDebugRFC6749Error(err))

			env.accepts(t, responder.GetRequestURI(), "pushed")
		})
	}

	t.Run("ShouldGiveTheRequestOfAnAuthenticatedPush", func(t *testing.T) {
		env := newFederationTestPushEnv(t, storage.NewMemoryStore())

		object := env.sign(t, nil, nil, nil, "")
		form := url.Values{"client_id": {federationTestEntity}, "request": {object}}

		requester, err := env.push(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		authenticated := newFederationTestEnv(t, storage.NewMemoryStore())
		authenticated.client = env.client
		authenticated.authentication.client = env.client

		expected, err := authenticated.pushAuthenticated(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		assert.Same(t, expected.GetClient(), requester.GetClient())
		assert.Equal(t, expected.GetRequestForm(), requester.GetRequestForm())
		assert.Equal(t, expected.GetSession(), requester.GetSession())
		assert.Equal(t, expected.GetRequestedScopes(), requester.GetRequestedScopes())
		assert.Equal(t, expected.GetResponseTypes(), requester.GetResponseTypes())
		assert.Equal(t, expected.GetRedirectURI(), requester.GetRedirectURI())
		assert.Equal(t, expected.GetResponseMode(), requester.GetResponseMode())
		assert.Equal(t, expected.GetDefaultResponseMode(), requester.GetDefaultResponseMode())
	})

	t.Run("ShouldNotCallTheClientAuthenticationStrategy", func(t *testing.T) {
		strategy := &federationTestRefusal{}

		env := newFederationTestPushEnv(t, storage.NewMemoryStore())
		env.config.ClientAuthenticationStrategy = strategy

		_, err := env.push(t, env.form(t, nil))
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.Equal(t, 0, strategy.calls)

		_, err = env.pushAuthenticated(t, env.form(t, map[string]any{"jti": "another"}))
		require.ErrorIs(t, err, ErrInvalidClient)
		assert.Equal(t, 1, strategy.calls)
	})

	t.Run("ShouldAcceptWithOtherTokenEndpointAuthMethods", func(t *testing.T) {
		env := newFederationTestPushEnv(t, storage.NewMemoryStore())
		env.config.TokenEndpointAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth}

		_, err := env.push(t, env.form(t, nil))
		require.NoError(t, ErrorToDebugRFC6749Error(err))
	})

	cert := gen.MustCertificate(gen.CertificateOptions{})

	t.Run("ShouldAcceptAClientOfMutualTLSWithoutACertificate", func(t *testing.T) {
		env := newFederationTestPushEnv(t, storage.NewMemoryStore())
		env.config.MTLSEnabled = true
		env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth

		_, err := env.push(t, env.form(t, nil))
		require.NoError(t, ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldAcceptACertificateWhichIsNotACredential", func(t *testing.T) {
		env := newFederationTestPushEnv(t, storage.NewMemoryStore())
		env.config.MTLSEnabled = true

		r := federationTestRequest(http.MethodPost, env.form(t, nil))
		federationTestPresent(r, cert, false)

		_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)
		require.NoError(t, ErrorToDebugRFC6749Error(err))
	})

	stranger := gen.MustES256Key()

	trust := func(failure *RFC6749Error) func(t *testing.T, env *federationTestEnv) {
		return func(_ *testing.T, env *federationTestEnv) {
			env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, failure.WithHint("a") }
		}
	}

	become := func(kind string) func(t *testing.T, env *federationTestEnv) {
		return func(t *testing.T, env *federationTestEnv) {
			env.become(t, kind)
		}
	}

	object := func(claims map[string]any) func(t *testing.T, env *federationTestEnv) url.Values {
		return func(t *testing.T, env *federationTestEnv) url.Values {
			return env.form(t, claims)
		}
	}

	outer := func(name, value string) func(t *testing.T, env *federationTestEnv) url.Values {
		return func(t *testing.T, env *federationTestEnv) url.Values {
			form := env.form(t, nil)
			form.Set(name, value)

			return form
		}
	}

	testCases := []struct {
		name    string
		setup   func(t *testing.T, env *federationTestEnv)
		form    func(t *testing.T, env *federationTestEnv) url.Values
		request func(r *http.Request)
		query   []string
		err     error
		debug   string
	}{
		// 1. Only a client of automatic registration.
		{name: "ShouldRefuseAClientOfExplicitRegistration", setup: become("Explicit"), err: ErrInvalidClient},
		{name: "ShouldRefuseARegisteredClient", setup: become("OrdinaryWithAURL"), err: ErrInvalidClient},
		{name: "ShouldRefuseAClientOfAClientIDMetadataDocument", setup: become("ClientIDMetadataDocument"), err: ErrInvalidClient},
		{name: "ShouldRefuseWithoutFederation", setup: become("FederationDisabled"), err: ErrInvalidClient},
		{name: "ShouldRefuseWithoutAutomaticRegistration", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeExplicit}
		}, err: ErrInvalidClient},

		// 2. A Request Object which a key of the client signed and which meets Section 12.1.1.1.
		{name: "ShouldRefuseWithoutARequestObject", form: func(*testing.T, *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "scope": {"openid"}, "response_type": {"code"}, "redirect_uri": {federationTestCallback}, "state": {federationTestState}}
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseAnEmptyRequestObject", form: func(*testing.T, *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "request": {""}}
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseARequestURI", form: func(*testing.T, *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "request_uri": {"https://rp.example/object"}}
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseARequestURIBesideTheRequestObject", form: outer("request_uri", "https://rp.example/object"), err: ErrInvalidClient},
		{name: "ShouldRefuseAKeyWhichIsNotOfTheClient", form: func(t *testing.T, env *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, stranger, "")}}
		}, err: ErrInvalidRequestObject, debug: "invalid signature"},
		{name: "ShouldRefuseASymmetricSignature", setup: func(_ *testing.T, env *federationTestEnv) {
			env.client.ClientSecret = NewPlainTextClientSecret(strings.Repeat("s", 64))
		}, form: func(t *testing.T, env *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, map[string]any{"kid": nil}, []byte(strings.Repeat("s", 64)), jose.HS256)}}
		}, err: ErrInvalidRequestObject, debug: "'alg'"},
		{name: "ShouldRefuseAnObjectWithoutASignature", form: func(t *testing.T, env *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "none")}}
		}, err: ErrInvalidRequestObject, debug: "'alg' value 'none'"},
		{name: "ShouldRefuseAnotherAudience", form: object(map[string]any{"aud": []string{federationTestIssuer, "https://other.example"}}), err: ErrInvalidRequestObject, debug: "'aud'"},
		{name: "ShouldRefuseAnotherIssuer", form: object(map[string]any{"iss": "https://other.example"}), err: ErrInvalidRequestObject, debug: "'iss'"},
		{name: "ShouldRefuseASubject", form: object(map[string]any{"sub": federationTestEntity}), err: ErrInvalidRequestObject, debug: "'sub'"},
		{name: "ShouldRefuseWithoutAnIdentifier", form: object(map[string]any{"jti": nil}), err: ErrInvalidRequestObject, debug: "'jti'"},
		{name: "ShouldRefuseWithoutAnExpiration", form: object(map[string]any{"exp": nil}), err: ErrInvalidRequestObject, debug: "'exp'"},
		{name: "ShouldRefuseALateExpiration", form: object(map[string]any{"exp": time.Now().Add(24*time.Hour + time.Minute).Unix()}), err: ErrInvalidRequestObject, debug: "'exp'"},

		// 3. The 'client_id' of the request is the one of the Request Object.
		{name: "ShouldRefuseAnotherClientID", form: object(map[string]any{"client_id": "https://other.example"}), err: ErrInvalidRequestObject, debug: "'client_id'"},
		{name: "ShouldRefuseWithoutAClientID", form: object(map[string]any{"client_id": nil}), err: ErrInvalidRequestObject, debug: "'client_id'"},
		{name: "ShouldRefuseWithoutAClientIDOutside", form: func(t *testing.T, env *federationTestEnv) url.Values {
			return url.Values{"request": {env.sign(t, nil, nil, nil, "")}}
		}, err: ErrInvalidClient},

		{name: "ShouldRefuseTheParametersOfTheQuery", form: func(*testing.T, *federationTestEnv) url.Values { return url.Values{} }, query: []string{"client_id", "request"}, err: ErrInvalidClient},
		{name: "ShouldRefuseTheClientIDOfTheQuery", form: func(t *testing.T, env *federationTestEnv) url.Values {
			return url.Values{"request": {env.sign(t, nil, nil, nil, "")}}
		}, query: []string{"client_id"}, err: ErrInvalidClient},
		{name: "ShouldRefuseTheRequestObjectOfTheQuery", form: func(*testing.T, *federationTestEnv) url.Values {
			return url.Values{"client_id": {federationTestEntity}}
		}, query: []string{"request"}, err: ErrInvalidClient},

		// 5. Every parameter is of the Request Object.
		{name: "ShouldRefuseAScopeOutside", form: outer("scope", "openid"), err: ErrInvalidRequest, debug: "'scope'"},
		{name: "ShouldRefuseTheResponseTypeOutside", form: outer("response_type", "code"), err: ErrInvalidRequest, debug: "'response_type'"},
		{name: "ShouldRefuseARedirectURIOutside", form: outer("redirect_uri", federationTestCallback), err: ErrInvalidRequest, debug: "'redirect_uri'"},
		{name: "ShouldRefuseAStateOutside", form: outer("state", federationTestState), err: ErrInvalidRequest, debug: "'state'"},
		{name: "ShouldRefuseAThumbprintOutside", form: outer("dpop_jkt", "a"), err: ErrInvalidRequest, debug: "'dpop_jkt'"},
		{name: "ShouldRefuseTheRecordOutside", form: outer(federationTestParameter, "proved"), err: ErrInvalidRequest, debug: "'" + federationTestParameter + "'"},
		{name: "ShouldRefuseAParameterOfTheQuery", request: func(r *http.Request) { r.URL.RawQuery = "scope=openid" }, err: ErrInvalidRequest, debug: "'scope'"},

		// 6. No redirect URI which is not registered.
		{name: "ShouldRefuseARedirectURIWhichIsNotRegistered", form: object(map[string]any{"redirect_uri": federationTestHostile}), err: ErrInvalidRequest, debug: "'redirect_uris'"},
		{name: "ShouldRefuseWithoutARedirectURI", form: object(map[string]any{"redirect_uri": nil}), err: ErrInvalidRequest},

		// 7. A client held to a FAPI profile authenticates.
		{name: "ShouldRefuseWithTheFAPI2Profile", setup: func(_ *testing.T, env *federationTestEnv) { env.config.FAPI2SecurityProfile = true }, err: ErrInvalidClient},
		{name: "ShouldRefuseAClientOfTheFAPI2Profile", setup: func(_ *testing.T, env *federationTestEnv) { env.client.FAPI2SecurityProfile = true }, err: ErrInvalidClient},
		{name: "ShouldRefuseWithTheFAPI1BaselineProfile", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.FAPI1SecurityProfile = FAPI1SecurityProfileBaseline
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseWithTheFAPI1AdvancedProfile", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.FAPI1SecurityProfile = FAPI1SecurityProfileAdvanced
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseAClientOfTheFAPI1BaselineProfile", setup: func(_ *testing.T, env *federationTestEnv) {
			env.client.FAPI1SecurityProfile = FAPI1SecurityProfileBaseline
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseAClientOfTheFAPI1AdvancedProfile", setup: func(_ *testing.T, env *federationTestEnv) {
			env.client.FAPI1SecurityProfile = FAPI1SecurityProfileAdvanced
		}, err: ErrInvalidClient},

		// 9. The trust codes are named.
		{name: "ShouldNameATrustChainWhichIsNotValid", setup: trust(ErrInvalidTrustChain), err: ErrInvalidTrustChain},
		{name: "ShouldNameATrustAnchorWhichIsNotValid", setup: trust(ErrInvalidTrustAnchor), err: ErrInvalidTrustAnchor},
		{name: "ShouldNameMetadataWhichIsNotValid", setup: trust(ErrInvalidMetadata), err: ErrInvalidMetadata},
		{name: "ShouldRefuseAClientWhichHasToRegisterAgain", setup: trust(ErrInvalidClient), err: ErrInvalidClient},

		// Credentials which fail.
		{name: "ShouldRefuseAnAssertionWhichFails", form: func(t *testing.T, env *federationTestEnv) url.Values {
			form := env.form(t, nil)
			form.Set("client_assertion_type", consts.ClientAssertionTypeJWTBearer)
			form.Set("client_assertion", env.sign(t, map[string]any{"jti": "another"}, nil, stranger, ""))

			return form
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseAnAssertionTypeAlone", form: outer("client_assertion_type", consts.ClientAssertionTypeJWTBearer), err: ErrInvalidClient},
		{name: "ShouldRefuseAnEmptyAssertion", form: outer("client_assertion", ""), err: ErrInvalidClient},
		{name: "ShouldRefuseASecret", form: outer("client_secret", "a-secret"), err: ErrInvalidClient},
		{name: "ShouldRefuseAnEmptySecret", form: outer("client_secret", ""), err: ErrInvalidClient},
		{name: "ShouldRefuseTheAuthorizationHeader", request: func(r *http.Request) {
			r.SetBasicAuth(url.QueryEscape(federationTestEntity), "a-secret")
		}, err: ErrInvalidClient},
		{name: "ShouldRefuseAnEmptyAuthorizationHeader", request: func(r *http.Request) { r.Header.Set("Authorization", "") }, err: ErrInvalidClient},
		{name: "ShouldRefuseACertificateWhichFails", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.MTLSEnabled = true
			env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		}, request: func(r *http.Request) { federationTestPresent(r, cert, false) }, err: ErrInvalidClient},
		{name: "ShouldRefuseAForwardedCertificateWhichFails", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.MTLSEnabled = true
			env.config.MTLSClientCertificateHeader = federationTestCertificateHeader
			env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		}, request: func(r *http.Request) { federationTestPresent(r, cert, true) }, err: ErrInvalidClient},
		{name: "ShouldRefuseAForwardedCertificateWhichIsNotOne", setup: func(_ *testing.T, env *federationTestEnv) {
			env.config.MTLSEnabled = true
			env.config.MTLSClientCertificateHeader = federationTestCertificateHeader
			env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		}, request: func(r *http.Request) { r.Header.Set(federationTestCertificateHeader, "!") }, err: ErrInvalidClient},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationTestPushEnv(t, storage.NewMemoryStore())

			if tc.setup != nil {
				tc.setup(t, env)
			}

			form := env.form

			if tc.form != nil {
				form = func(t *testing.T, _ map[string]any) url.Values { return tc.form(t, env) }
			}

			r := federationTestRequest(http.MethodPost, form(t, nil))

			if tc.request != nil {
				tc.request(r)
			}

			// RFC 9126 Section 2.1: the parameters are of the request body.
			if tc.query != nil {
				query := env.form(t, nil)
				maps.DeleteFunc(query, func(name string, _ []string) bool { return !slices.Contains(tc.query, name) })

				r.URL.RawQuery = query.Encode()
			}

			_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)
			require.ErrorIs(t, err, tc.err)
			assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), tc.debug)
			assert.Empty(t, env.memory.ClientAssertionJTIs)
		})
	}
}

func TestAutomaticRegistrationPushWithoutClientAuthenticationIsUnchangedWithoutFederation(t *testing.T) {
	push := func(t *testing.T, federation bool) (description string) {
		env := newFederationTestPushEnv(t, storage.NewMemoryStore())

		env.become(t, "OrdinaryWithAURL")

		if !federation {
			env.config.OpenIDFederationClientResolver = nil
			env.config.OpenIDFederationClientRegistrationTypes = nil
		}

		form := env.form(t, nil)
		form.Set("scope", "openid")

		_, err := env.push(t, form)
		require.ErrorIs(t, err, ErrInvalidClient)

		return ErrorToDebugRFC6749Error(err).Error()
	}

	assert.Equal(t, push(t, false), push(t, true))
}

func TestAutomaticRegistrationPushWithoutClientAuthenticationUsesTheRequestObjectOnce(t *testing.T) {
	for name, store := range federationTestStores() {
		t.Run(name, func(t *testing.T) {
			t.Run("ShouldRefuseTheObjectAtASecondPush", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				form := env.form(t, nil)

				_, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				_, err = env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "already used")
			})

			t.Run("ShouldRefuseTheObjectAtAnAuthenticatedPush", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				form := env.form(t, nil)

				_, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				env.config.ClientAuthenticationStrategy = env.authentication

				_, err = env.pushAuthenticated(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "already used")
			})

			t.Run("ShouldRefuseTheObjectOfAnAuthenticatedPush", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				env.config.ClientAuthenticationStrategy = env.authentication

				form := env.form(t, nil)

				_, err := env.pushAuthenticated(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				env.config.ClientAuthenticationStrategy = nil

				_, err = env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "already used")
			})

			t.Run("ShouldRefuseTheObjectAtTheAuthorizationEndpoint", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				form := env.form(t, nil)

				_, err := env.push(t, form)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				for _, method := range []string{http.MethodPost, http.MethodGet} {
					_, err = env.provider.NewAuthorizeRequest(t.Context(), federationTestRequest(method, form))
					require.ErrorIs(t, err, ErrInvalidRequestObject)
					assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "already used")
				}
			})

			t.Run("ShouldRefuseTheObjectOfTheAuthorizationEndpoint", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				form := env.form(t, nil)

				requester, err := env.authorize(t, maps.Clone(form))
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				_, err = env.respond(t, requester)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				_, err = env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequestObject)
				assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "already used")
				assert.Len(t, env.memory.ClientAssertionJTIs, 1)
			})

			t.Run("ShouldNotUseTheObjectOfAPushWhichIsRefused", func(t *testing.T) {
				env := newFederationTestPushEnv(t, store())
				env.config.AuthorizeEndpointHandlers.Append(&federationTestHandler{err: ErrInvalidRequest})

				form := env.form(t, nil)

				_, err := env.push(t, form)
				require.ErrorIs(t, err, ErrInvalidRequest)
				assert.Empty(t, env.memory.ClientAssertionJTIs)
			})
		})
	}
}

func TestAutomaticRegistrationPushWithoutClientAuthenticationDPoP(t *testing.T) {
	thumbprint := strings.Repeat("a", DPoPJWKThumbprintLength)

	testCases := []struct {
		name     string
		claims   map[string]any
		proofs   []string
		failure  error
		err      error
		expected string
	}{
		{name: "ShouldBindTheRequestToTheProof", proofs: []string{"a"}, expected: thumbprint},
		{name: "ShouldAcceptTheThumbprintOfTheProof", claims: map[string]any{"dpop_jkt": thumbprint}, proofs: []string{"a"}, expected: thumbprint},
		{name: "ShouldKeepAThumbprintWithoutAProof", claims: map[string]any{"dpop_jkt": thumbprint}, expected: thumbprint},
		{name: "ShouldNotBindWithoutAProof"},
		{name: "ShouldRefuseAnotherThumbprint", claims: map[string]any{"dpop_jkt": strings.Repeat("b", DPoPJWKThumbprintLength)}, proofs: []string{"a"}, err: ErrInvalidRequest},
		{name: "ShouldRefuseAThumbprintWhichIsNotOne", claims: map[string]any{"dpop_jkt": "a"}, err: ErrInvalidRequest},
		{name: "ShouldRefuseAProofWhichFails", proofs: []string{"a"}, failure: ErrInvalidDPoPProof, err: ErrInvalidDPoPProof},
		{name: "ShouldRefuseTwoProofs", proofs: []string{"a", "b"}, err: ErrInvalidDPoPProof},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			strategy := &federationTestDPoPStrategy{proof: &DPoPProof{Thumbprint: thumbprint}, err: tc.failure}

			env := newFederationTestPushEnv(t, storage.NewMemoryStore())
			env.config.DPoPEnabled = true
			env.config.DPoPStrategy = strategy

			r := federationTestRequest(http.MethodPost, env.form(t, tc.claims))

			for _, proof := range tc.proofs {
				r.Header.Add("DPoP", proof)
			}

			requester, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Empty(t, env.memory.ClientAssertionJTIs)

				return
			}

			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Equal(t, tc.expected, requester.GetRequestForm().Get("dpop_jkt"))

			if len(tc.proofs) != 0 {
				assert.Same(t, env.client, strategy.client)
			}
		})
	}
}

// newFederationTestPushEnv has the client authentication of the provider and not the one of the environment.
func newFederationTestPushEnv(t *testing.T, store Storage) (env *federationTestEnv) {
	t.Helper()

	env = newFederationTestEnv(t, store)
	env.config.ClientAuthenticationStrategy = nil

	return env
}

type federationTestRefusal struct {
	calls int
}

func (s *federationTestRefusal) AuthenticateClient(context.Context, *http.Request, url.Values, EndpointClientAuthStrategy) (client Client, method string, err error) {
	s.calls++

	return nil, "", ErrInvalidClient
}

func (s *federationTestRefusal) AuthMethodsSupported(context.Context) (methods []string) {
	return nil
}

type federationTestDPoPStrategy struct {
	DPoPStrategy

	proof  *DPoPProof
	err    error
	client Client
}

func (s *federationTestDPoPStrategy) ValidateDPoPProof(ctx context.Context, _, _, _ string, _ bool, _ ...string) (proof *DPoPProof, err error) {
	s.client = DPoPProofClientFromContext(ctx)

	return s.proof, s.err
}
