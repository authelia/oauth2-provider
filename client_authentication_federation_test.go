// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/i18n"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

const federationTestCertificateHeader = "X-Forwarded-Client-Cert"

func TestAutomaticRegistrationClientAssertionAudience(t *testing.T) {
	other := "https://other.example"

	testCases := []struct {
		name      string
		aud       func(endpoint string) any
		automatic bool
		ordinary  bool
	}{
		{name: "ShouldAcceptTheIssuer", aud: func(string) any { return federationTestIssuer }, automatic: true, ordinary: true},
		{name: "ShouldAcceptTheIssuerAsAnArrayOfOne", aud: func(string) any { return []string{federationTestIssuer} }, automatic: true, ordinary: true},
		{name: "ShouldHoldTheURLOfTheEndpointToTheClient", aud: func(endpoint string) any { return federationTestURL(endpoint) }, ordinary: true},
		{name: "ShouldHoldTheURLOfTheEndpointAsAnArrayToTheClient", aud: func(endpoint string) any { return []string{federationTestURL(endpoint)} }, ordinary: true},
		{name: "ShouldRefuseTheIssuerWithTheURLOfTheEndpoint", aud: func(endpoint string) any { return []string{federationTestIssuer, federationTestURL(endpoint)} }},
		{name: "ShouldRefuseTheIssuerWithAnother", aud: func(string) any { return []string{federationTestIssuer, other} }},
		{name: "ShouldRefuseTheIssuerTwice", aud: func(string) any { return []string{federationTestIssuer, federationTestIssuer} }},
		{name: "ShouldRefuseTheIssuerWithANumber", aud: func(string) any { return []any{federationTestIssuer, 1} }},
		{name: "ShouldRefuseTheIssuerWithNull", aud: func(string) any { return []any{federationTestIssuer, nil} }},
		{name: "ShouldRefuseTheIssuerWithASlash", aud: func(string) any { return federationTestIssuer + "/" }},
		{name: "ShouldRefuseAnother", aud: func(string) any { return other }},
		{name: "ShouldRefuseAnEmptyArray", aud: func(string) any { return []string{} }},
		{name: "ShouldRefuseAbsence", aud: func(string) any { return nil }},
	}

	for _, endpoint := range federationTestEndpoints {
		for _, tc := range testCases {
			for kind, accepted := range map[string]bool{"Automatic": tc.automatic, "Ordinary": tc.ordinary} {
				t.Run(endpoint+"/"+kind+"/"+tc.name, func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.config.DisableClientAssertionIssuerAudience = true
					env.become(t, map[string]string{"Automatic": "", "Ordinary": "OrdinaryWithAURL"}[kind])

					client, method, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, env.assertion(t, map[string]any{"aud": tc.aud(endpoint)})))

					if !accepted {
						require.ErrorIs(t, err, ErrInvalidClient)
						assert.Nil(t, client)
						assert.Empty(t, env.memory.ClientAssertionJTIs)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Equal(t, federationTestEntity, client.GetID())
					assert.Equal(t, consts.ClientAuthMethodPrivateKeyJWT, method)
				})
			}
		}
	}

	t.Run("ShouldUseTheIssuerOfTheContext", func(t *testing.T) {
		type key struct{}

		for _, issuer := range []string{federationTestIssuer, other} {
			env := newFederationTestAuthEnv(t)
			env.config.DisableClientAssertionIssuerAudience = true
			env.provider.Config = &federationTestIssuerConfig{Config: env.config, issuer: func(ctx context.Context) string { return ctx.Value(key{}).(string) }}

			ctx := context.WithValue(t.Context(), key{}, other)

			form := env.plain()

			for name, value := range env.assertion(t, map[string]any{"aud": issuer}) {
				form[name] = value
			}

			_, err := env.provider.NewPushedAuthorizeRequest(ctx, federationTestRequest(http.MethodPost, form))

			if issuer == other {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
			} else {
				require.ErrorIs(t, err, ErrInvalidClient)
			}
		}
	})
}

func TestAutomaticRegistrationClientAssertionClaims(t *testing.T) {
	now := time.Now()

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name   string
		claims map[string]any
		header map[string]any
		key    any
		alg    jose.SignatureAlgorithm
		valid  bool
	}{
		{name: "ShouldAcceptTheAssertion", valid: true},
		{name: "ShouldRefuseAnotherIssuer", claims: map[string]any{"iss": "https://other.example"}},
		{name: "ShouldRefuseWithoutAnIssuer", claims: map[string]any{"iss": nil}},
		{name: "ShouldRefuseWithoutASubject", claims: map[string]any{"sub": nil}},
		{name: "ShouldRefuseWithoutAnIdentifier", claims: map[string]any{"jti": nil}},
		{name: "ShouldRefuseAnEmptyIdentifier", claims: map[string]any{"jti": ""}},
		{name: "ShouldRefuseWithoutAnExpiration", claims: map[string]any{"exp": nil}},
		{name: "ShouldRefuseAnExpirationWhichTruncatesToZero", claims: map[string]any{"exp": json.Number("0.5")}},
		{name: "ShouldRefuseAnExpiredAssertion", claims: map[string]any{"exp": now.Add(-time.Minute).Unix()}},
		{name: "ShouldRefuseTheKeyOfAnother", key: stranger},
		{name: "ShouldRefuseAnUnsignedAssertion", alg: "none"},
		{name: "ShouldRefuseTheTypeOfARequestObject", header: map[string]any{"typ": "oauth-authz-req+jwt"}},
		{name: "ShouldRefuseARequestParameter", claims: map[string]any{"response_type": "code"}},
	}

	for _, endpoint := range federationTestEndpoints {
		for _, tc := range testCases {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				env := newFederationTestAuthEnv(t)

				form := env.assertionWith(t, tc.claims, tc.header, tc.key, tc.alg)

				_, method, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, form))

				if !tc.valid {
					require.ErrorIs(t, err, ErrInvalidClient)
					assert.Empty(t, env.memory.ClientAssertionJTIs)

					return
				}

				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, consts.ClientAuthMethodPrivateKeyJWT, method)

				// RFC 7523 Section 3 item 7.
				_, _, err = env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, form))
				require.ErrorIs(t, err, ErrInvalidClient)
			})
		}
	}
}

func TestAutomaticRegistrationAssertionAndRequestObject(t *testing.T) {
	t.Run("ShouldNotAuthenticateWithARequestObject", func(t *testing.T) {
		for _, header := range []map[string]any{nil, {"typ": "JWT"}, {"typ": nil}} {
			for _, claims := range []map[string]any{nil, {"response_type": nil}} {
				for _, endpoint := range federationTestEndpoints {
					env := newFederationTestAuthEnv(t)
					object := env.sign(t, claims, header, nil, "")

					_, _, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, url.Values{
						"client_id":             {federationTestEntity},
						"client_assertion_type": {consts.ClientAssertionTypeJWTBearer},
						"client_assertion":      {object},
					}))

					require.ErrorIs(t, err, ErrInvalidClient)
					assert.Empty(t, env.memory.ClientAssertionJTIs)
				}
			}
		}
	})

	t.Run("ShouldNotRequestWithAnAssertion", func(t *testing.T) {
		for _, claims := range []map[string]any{nil, {"client_id": federationTestEntity, "response_type": "code", "scope": "openid", "redirect_uri": federationTestCallback}} {
			env := newFederationTestAuthEnv(t)
			object := env.assertion(t, claims).Get("client_assertion")

			form := env.assertion(t, map[string]any{"jti": "another"})
			form.Set("request", object)

			_, err := env.push(t, form)
			require.ErrorIs(t, err, ErrInvalidRequestObject)

			requester, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request": {object}})
			require.ErrorIs(t, err, ErrInvalidRequestObject)
			assert.Nil(t, requester.GetRedirectURI())
		}
	})

	t.Run("ShouldRecordTheIdentifiersApart", func(t *testing.T) {
		env := newFederationTestAuthEnv(t)

		form := env.assertion(t, map[string]any{"jti": federationTestJTI})
		form.Set("request", env.sign(t, nil, nil, nil, ""))

		_, err := env.push(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))

		assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: federationTestJTI})
		assert.Contains(t, env.memory.ClientAssertionJTIs, storage.JTIMarker{Issuer: federationTestEntity, JTI: "federation-request:" + federationTestJTI})
	})
}

func TestAutomaticRegistrationSelfSignedTLS(t *testing.T) {
	cert, key := gen.MustCertificateAndKey(gen.CertificateOptions{})
	authority, authorityKey := gen.MustCertificateAndKey(gen.CertificateOptions{SerialNumber: 2, IsCA: true})
	issued, issuedKey := gen.MustCertificateAndKey(gen.CertificateOptions{SerialNumber: 3, Issuer: authority, IssuerKey: authorityKey})
	other := gen.MustCertificate(gen.CertificateOptions{SerialNumber: 4})

	jwk := func(key any, certificates ...*x509.Certificate) jose.JSONWebKey {
		return jose.JSONWebKey{Key: key, KeyID: "tls", Certificates: certificates}
	}

	testCases := []struct {
		name  string
		keys  []jose.JSONWebKey
		cert  *x509.Certificate
		valid bool
	}{
		{name: "ShouldAcceptTheCertificateOfAKey", keys: []jose.JSONWebKey{jwk(key.Public(), cert)}, cert: cert, valid: true},
		{name: "ShouldAcceptTheCertificateOfAnotherKey", keys: []jose.JSONWebKey{jwk(issuedKey.Public(), issued), jwk(key.Public(), cert)}, cert: cert, valid: true},
		{name: "ShouldRefuseAnotherCertificate", keys: []jose.JSONWebKey{jwk(key.Public(), cert)}, cert: other},
		{name: "ShouldRefuseTheKeyWithoutACertificate", keys: []jose.JSONWebKey{jwk(key.Public())}, cert: cert},
		{name: "ShouldRefuseTheIssuerOfTheCertificate", keys: []jose.JSONWebKey{jwk(issuedKey.Public(), issued, authority)}, cert: authority},
		{name: "ShouldRefuseWithoutACertificate", keys: []jose.JSONWebKey{jwk(key.Public(), cert)}},
	}

	for _, forwarded := range []bool{false, true} {
		for _, endpoint := range federationTestEndpoints {
			for _, tc := range testCases {
				t.Run(fmt.Sprintf("Forwarded=%t/%s/%s", forwarded, endpoint, tc.name), func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.config.MTLSEnabled = true
					env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
					env.client.JSONWebKeys = federationTestPublished(t, tc.keys)

					if forwarded {
						env.config.MTLSClientCertificateHeader = federationTestCertificateHeader
					}

					r := federationTestRequest(http.MethodPost, env.plain())
					federationTestPresent(r, tc.cert, forwarded)

					client, method, err := env.authenticate(t, endpoint, r)

					if !tc.valid {
						require.ErrorIs(t, err, ErrInvalidClient)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Equal(t, federationTestEntity, client.GetID())
					assert.Equal(t, consts.ClientAuthMethodSelfSignedTLSClientAuth, method)

					if endpoint == federationTestPushed {
						_, err = env.provider.NewPushedAuthorizeRequest(t.Context(), r)
						require.NoError(t, ErrorToDebugRFC6749Error(err))
					}
				})
			}
		}
	}

	t.Run("ShouldNotReadTheHeaderOfTheConnection", func(t *testing.T) {
		env := newFederationTestAuthEnv(t)
		env.config.MTLSEnabled = true
		env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
		env.client.JSONWebKeys = federationTestPublished(t, []jose.JSONWebKey{jwk(key.Public(), cert)})

		r := federationTestRequest(http.MethodPost, env.plain())
		federationTestPresent(r, cert, true)

		_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)
		require.ErrorIs(t, err, ErrInvalidClient)
	})

	t.Run("ShouldFetchTheKeysOfALocation", func(t *testing.T) {
		for _, present := range []*x509.Certificate{cert, other} {
			env := newFederationTestAuthEnv(t)
			env.config.MTLSEnabled = true
			env.client.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth
			env.client.JSONWebKeys = nil
			env.client.JSONWebKeysURI = "https://rp.example/jwks.json"

			fetcher := &federationTestFetcher{jwks: federationTestPublished(t, []jose.JSONWebKey{jwk(key.Public(), cert)})}
			env.config.JWKSFetcherStrategy = fetcher
			env.config.OpenIDFederationJWKSFetcherStrategy = fetcher

			r := federationTestRequest(http.MethodPost, env.plain())
			federationTestPresent(r, present, false)

			_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)

			if present == cert {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, []string{env.client.JSONWebKeysURI}, fetcher.locations)
			} else {
				require.ErrorIs(t, err, ErrInvalidClient)
			}
		}
	})
}

func TestAutomaticRegistrationClientAuthenticationMethod(t *testing.T) {
	methods := map[string]bool{
		consts.ClientAuthMethodPrivateKeyJWT:           true,
		consts.ClientAuthMethodSelfSignedTLSClientAuth: true,
		consts.ClientAuthMethodTLSClientAuth:           false,
		consts.ClientAuthMethodClientSecretBasic:       false,
		consts.ClientAuthMethodClientSecretPost:        false,
		consts.ClientAuthMethodClientSecretJWT:         false,
		consts.ClientAuthMethodNone:                    false,
		"":                                             false,
	}

	for _, endpoint := range federationTestEndpoints {
		for method, permitted := range methods {
			for _, kind := range []string{"", "OrdinaryWithAURL", "ClientIDMetadataDocument", "Explicit"} {
				t.Run(fmt.Sprintf("ShouldHoldAReportedMethodToTheClient/%s/%s/%s", endpoint, method, kind), func(t *testing.T) {
					env := newFederationTestEnv(t, storage.NewMemoryStore())
					env.become(t, kind)
					env.authentication.method = method

					client, reported, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, env.plain()))

					if kind == "" && !permitted {
						require.ErrorIs(t, err, ErrInvalidClient)
						assert.Nil(t, client)
						assert.Empty(t, reported)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Equal(t, method, reported)
				})
			}
		}
	}
}

func TestAutomaticRegistrationRefusesASecret(t *testing.T) {
	secret := "a-secret-of-thirty-two-characters"

	for _, endpoint := range federationTestEndpoints {
		for _, method := range []string{consts.ClientAuthMethodClientSecretBasic, consts.ClientAuthMethodClientSecretPost, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodNone} {
			for _, kind := range []string{"", "OrdinaryWithAURL"} {
				t.Run(endpoint+"/"+method+"/"+kind, func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.become(t, kind)
					env.client.TokenEndpointAuthMethod = method
					env.client.ClientSecret = NewPlainTextClientSecret(secret)
					env.client.Public = method == consts.ClientAuthMethodNone

					form := env.plain()

					switch method {
					case consts.ClientAuthMethodClientSecretPost:
						form.Set("client_secret", secret)
					case consts.ClientAuthMethodClientSecretJWT:
						form = env.assertionWith(t, nil, map[string]any{"kid": nil}, []byte(secret), jose.HS256)
					}

					r := federationTestRequest(http.MethodPost, form)

					if method == consts.ClientAuthMethodClientSecretBasic {
						r.SetBasicAuth(url.QueryEscape(federationTestEntity), secret)
					}

					_, reported, err := env.authenticate(t, endpoint, r)

					if kind == "" || (method == consts.ClientAuthMethodNone && (endpoint == federationTestIntrospection || endpoint == federationTestBackChannel)) {
						require.ErrorIs(t, err, ErrInvalidClient)

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
					assert.Equal(t, method, reported)
				})
			}
		}
	}
}

func TestAutomaticRegistrationPushedAuthorizeRequestUsesOneRegistration(t *testing.T) {
	t.Run("ShouldResolveTheClientOnce", func(t *testing.T) {
		for _, object := range []bool{false, true} {
			env := newFederationTestAuthEnv(t)
			form := env.assertion(t, nil)

			if object {
				form.Set("request", env.sign(t, nil, nil, nil, ""))
			} else {
				for name, value := range env.plain() {
					form[name] = value
				}
			}

			requester, err := env.push(t, form)
			require.NoError(t, ErrorToDebugRFC6749Error(err))
			assert.Same(t, env.client, requester.GetClient())
			assert.Equal(t, int64(1), env.resolver.calls.Load())
		}
	})

	// The registration is replaced between client authentication and the use of the request.
	t.Run("ShouldUseTheRegistrationWhoseKeyWasProved", func(t *testing.T) {
		env := newFederationTestAuthEnv(t)

		replacement := *env.client.DefaultRegisteredClient
		replacement.DefaultClient = &DefaultClient{ID: federationTestEntity, RedirectURIs: []string{federationTestHostile}, ResponseTypes: []string{"code"}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"}}

		env.resolver.resolve = func(context.Context, string) (Client, error) {
			if env.resolver.calls.Load() == 1 {
				return env.client, nil
			}

			return &federationTestClient{DefaultRegisteredClient: &replacement, registration: OpenIDFederationRegistrationTypeAutomatic}, nil
		}

		form := env.plain()

		for name, value := range env.assertion(t, nil) {
			form[name] = value
		}

		requester, err := env.push(t, form)
		require.NoError(t, ErrorToDebugRFC6749Error(err))
		assert.Same(t, env.client, requester.GetClient())
		assert.Equal(t, federationTestCallback, requester.GetRedirectURI().String())
	})
}

func TestClientLookupFederationErrors(t *testing.T) {
	address := "https://10.0.0.1/internal"
	cause := errors.New("the fetch of " + address + " failed")

	testCases := []struct {
		name   string
		err    error
		pushed string
		status int
		other  string
	}{
		{name: "InvalidTrustChain", err: ErrInvalidTrustChain.WithWrap(cause).WithDebugError(cause), pushed: "invalid_trust_chain", status: http.StatusBadRequest, other: "invalid_client"},
		{name: "InvalidTrustAnchor", err: ErrInvalidTrustAnchor.WithWrap(cause).WithDebugError(cause), pushed: "invalid_trust_anchor", status: http.StatusNotFound, other: "invalid_client"},
		{name: "InvalidMetadata", err: ErrInvalidMetadata.WithWrap(cause).WithDebugError(cause), pushed: "invalid_metadata", status: http.StatusBadRequest, other: "invalid_client"},
		{name: "InvalidTrustChainOfAnInvalidClient", err: ErrInvalidTrustChain.WithWrap(ErrInvalidClient.WithDebugError(cause)), pushed: "invalid_trust_chain", status: http.StatusBadRequest, other: "invalid_client"},
		{name: "TemporarilyUnavailable", err: ErrTemporarilyUnavailable.WithWrap(cause).WithDebugError(cause), pushed: "temporarily_unavailable", status: http.StatusServiceUnavailable, other: "temporarily_unavailable"},
		{name: "Undetermined", err: ErrTemporarilyUnavailable.WithWrap(ErrNotFound.WithWrap(cause)), pushed: "temporarily_unavailable", status: http.StatusServiceUnavailable, other: "temporarily_unavailable"},
		{name: "ServerError", err: cause, pushed: "server_error", status: http.StatusInternalServerError, other: "server_error"},
		{name: "NotFound", err: ErrNotFound.WithWrap(cause), pushed: "invalid_client", status: http.StatusBadRequest, other: "invalid_client"},
		{name: "InvalidClient", err: ErrInvalidClient.WithWrap(cause), pushed: "invalid_client", status: http.StatusBadRequest, other: "invalid_client"},
		{name: "AnotherErrorOfATrustChain", err: ErrInvalidRequest.WithWrap(ErrInvalidTrustChain), pushed: "invalid_client", status: http.StatusBadRequest, other: "invalid_client"},
	}

	credentials := map[string]func(t *testing.T, env *federationTestEnv) (r *http.Request){
		"Assertion": func(t *testing.T, env *federationTestEnv) (r *http.Request) {
			return federationTestRequest(http.MethodPost, env.assertion(t, map[string]any{"nonce": nil}))
		},
		"Post": func(_ *testing.T, env *federationTestEnv) (r *http.Request) {
			form := env.plain()
			form.Set("client_secret", "a secret")

			return federationTestRequest(http.MethodPost, form)
		},
		"Basic": func(_ *testing.T, env *federationTestEnv) (r *http.Request) {
			r = federationTestRequest(http.MethodPost, env.plain())
			r.SetBasicAuth(url.QueryEscape(federationTestEntity), "a-secret")

			return r
		},
		"None": func(_ *testing.T, env *federationTestEnv) (r *http.Request) {
			return federationTestRequest(http.MethodPost, env.plain())
		},
	}

	for _, tc := range testCases {
		for credential, request := range credentials {
			for _, endpoint := range federationTestEndpoints {
				t.Run(tc.name+"/"+credential+"/"+endpoint, func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, tc.err }

					rw := httptest.NewRecorder()

					env.serve(t, endpoint, rw, request(t, env))

					code, status := tc.other, map[string]int{"invalid_client": http.StatusBadRequest, "temporarily_unavailable": http.StatusServiceUnavailable, "server_error": http.StatusInternalServerError}[tc.other]

					if endpoint == federationTestPushed {
						code, status = tc.pushed, tc.status
					}

					if code == "invalid_client" && credential == "Basic" {
						status = http.StatusUnauthorized

						assert.NotEmpty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
					} else {
						assert.Empty(t, rw.Header().Get(consts.HeaderWWWAuthenticate))
					}

					var body map[string]any

					require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body), rw.Body.String())
					assert.Equal(t, code, body["error"])
					assert.Equal(t, status, rw.Code)
					assert.NotContains(t, rw.Body.String(), "10.0.0.1")
					assert.NotContains(t, rw.Body.String(), "internal")

					if tc.name != "NotFound" {
						assert.Equal(t, int64(1), env.resolver.calls.Load())
					}
				})
			}
		}

		t.Run(tc.name+"/Authorize", func(t *testing.T) {
			env := newFederationTestAuthEnv(t)
			env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, tc.err }

			for _, form := range []url.Values{env.plain(), env.form(t, nil)} {
				requester, err := env.authorize(t, form)
				require.Error(t, err)
				assert.Nil(t, requester.GetRedirectURI())

				rw := httptest.NewRecorder()

				env.provider.WriteAuthorizeError(t.Context(), rw, requester, err)

				assert.Empty(t, rw.Header().Get("Location"))
				assert.Contains(t, rw.Body.String(), tc.other)
				assert.NotContains(t, rw.Body.String(), "invalid_trust")
				assert.NotContains(t, rw.Body.String(), "invalid_metadata")
				assert.NotContains(t, rw.Body.String(), "10.0.0.1")
				assert.GreaterOrEqual(t, rw.Code, http.StatusBadRequest)
			}
		})
	}

	// RFC 7521 Section 4.2.
	t.Run("ShouldRefuseAnAssertionOfAnotherClient", func(t *testing.T) {
		for _, err := range []error{ErrInvalidTrustChain, ErrTemporarilyUnavailable} {
			for _, basic := range []bool{false, true} {
				env := newFederationTestAuthEnv(t)
				env.memory.Clients[federationTestOrdinary] = &DefaultClient{ID: federationTestOrdinary}
				env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, err }

				form := env.assertion(t, nil)
				form.Set("client_id", federationTestOrdinary)

				if basic {
					form.Del("client_id")
				}

				r := federationTestRequest(http.MethodPost, form)

				if basic {
					r.SetBasicAuth(federationTestOrdinary, "a-secret")
				}

				_, actual := env.provider.NewPushedAuthorizeRequest(t.Context(), r)

				require.ErrorIs(t, actual, ErrInvalidClient)
				assert.NotErrorIs(t, actual, err)
				assert.Contains(t, ErrorToDebugRFC6749Error(actual).Error(), "identifies the client")
			}
		}
	})
}

func TestPushedAuthorizeRequestFederationErrorOfAnotherStrategy(t *testing.T) {
	t.Run("ShouldAnswerTheCodeWhichAnotherStrategyLookedUp", func(t *testing.T) {
		testCases := []struct {
			name     string
			wrap     func(err error) error
			expected error
		}{
			{name: "AsItIs", wrap: func(err error) error { return err }, expected: ErrInvalidTrustChain},
			{name: "AsInvalidClient", wrap: func(err error) error { return ErrInvalidClient.WithWrap(err) }, expected: ErrInvalidTrustChain},
			{name: "AsAServerFailure", wrap: func(err error) error { return ErrTemporarilyUnavailable.WithWrap(err) }, expected: ErrTemporarilyUnavailable},
			{name: "AsAnInvalidRequest", wrap: func(err error) error { return ErrInvalidRequest.WithWrap(err) }, expected: ErrInvalidRequest},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFederationTestAuthEnv(t)
				env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, ErrInvalidTrustChain }

				_, err := GetClient(t.Context(), env.config, env.memory, federationTestEntity)
				env.config.ClientAuthenticationStrategy = &federationTestFailingAuthentication{err: tc.wrap(err)}

				_, err = env.push(t, env.plain())
				assert.True(t, IsOutermostError(err, tc.expected), "%v", err)
			})
		}
	})

	t.Run("ShouldNotAnswerACodeWhichWasNotLookedUp", func(t *testing.T) {
		for _, kind := range []string{"", "OrdinaryWithAURL", "FederationDisabled"} {
			for _, code := range []error{ErrInvalidTrustChain, ErrInvalidClient.WithWrap(ErrInvalidMetadata)} {
				env := newFederationTestAuthEnv(t)
				env.become(t, kind)
				env.config.ClientAuthenticationStrategy = &federationTestFailingAuthentication{err: code}

				_, err := env.push(t, env.plain())
				assert.True(t, IsOutermostError(err, ErrInvalidClient), "%s %v", kind, err)
			}
		}
	})
}

// TestOpenIDFederationClientWhichHasToRegisterAgain has the answer of each endpoint for an expired registration.
func TestOpenIDFederationClientWhichHasToRegisterAgain(t *testing.T) {
	const hint = "The client has to register again."

	for name, returned := range map[string]error{
		"TheHint":   ErrInvalidClient.WithHint(hint),
		"NoHint":    ErrInvalidClient,
		"Untrusted": ErrInvalidTrustChain.WithHint(hint),
	} {
		newEnv := func(t *testing.T) (env *federationTestEnv) {
			env = newFederationTestAuthEnv(t)
			env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, errorsx.WithStack(returned) }

			return env
		}

		check := func(t *testing.T, err error, pushed bool) {
			t.Helper()

			rfc, ok := AsRFC6749Error(err)
			require.True(t, ok, "%v", err)

			// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.3
			if name == "Untrusted" && pushed {
				assert.Equal(t, ErrInvalidTrustChain.ErrorField, rfc.ErrorField)

				return
			}

			assert.Equal(t, ErrInvalidClient.ErrorField, rfc.ErrorField)
			assert.NotEmpty(t, rfc.HintField)
			assert.Equal(t, name == "TheHint", rfc.HintField == hint, rfc.HintField)
			assert.NotErrorIs(t, err, ErrNotFound)
		}

		for _, endpoint := range federationTestEndpoints {
			t.Run(name+"/"+endpoint, func(t *testing.T) {
				for _, assertion := range []bool{false, true} {
					env := newEnv(t)

					form := env.plain()

					if assertion {
						maps.Copy(form, env.assertion(t, nil))
					}

					_, _, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, form))
					check(t, err, false)
				}
			})
		}

		t.Run(name+"/Authorize", func(t *testing.T) {
			env := newEnv(t)

			_, err := env.authorize(t, env.plain())
			check(t, err, false)
		})

		t.Run(name+"/PushedAuthorizeRequest", func(t *testing.T) {
			env := newEnv(t)

			_, err := env.push(t, env.plain())
			check(t, err, true)
		})

		t.Run(name+"/AuthorizeWithAPushedRequest", func(t *testing.T) {
			env := newFederationTestAuthEnv(t)

			form := env.assertion(t, nil)
			form.Set("request", env.sign(t, nil, nil, nil, ""))

			_, uri := env.pushAndStore(t, form)

			env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, returned }

			_, err := env.authorize(t, url.Values{"client_id": {federationTestEntity}, "request_uri": {uri}})
			check(t, err, false)
		})

		t.Run(name+"/Logout", func(t *testing.T) {
			env := newEnv(t)

			_, err := env.provider.NewRPInitiatedLogoutRequest(t.Context(), federationTestRequest(http.MethodPost, url.Values{"client_id": {federationTestEntity}}))
			check(t, err, false)
		})
	}
}

func TestOpenIDFederationLookupHintIsTranslated(t *testing.T) {
	const generic, hint = "a generic hint", "The client %s has to register again."

	catalog := i18n.NewDefaultMessageCatalog([]*i18n.DefaultLocaleBundle{{LangTag: "es", Messages: []*i18n.DefaultMessage{
		{ID: "The requested OAuth 2.0 Client does not exist.", FormattedMessage: generic},
		{ID: "The provided 'client_id' is unknown.", FormattedMessage: generic},
		{ID: "The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect.", FormattedMessage: generic},
		{ID: hint, FormattedMessage: "La entidad %s tiene que registrarse de nuevo."},
	}}})

	for _, tc := range []struct {
		name     string
		returned error
		expected string
	}{
		{"ShouldTranslateTheHintOfTheLookupWithItsArguments", ErrInvalidClient.WithHintf(hint, "rp"), "La entidad rp tiene que registrarse de nuevo."},
		{"ShouldKeepAHintWhichTheCatalogDoesNotHave", ErrInvalidClient.WithHint("Register again."), "Register again."},
		{"ShouldKeepTheGenericHintWithoutAnother", ErrInvalidClient, generic},
	} {
		for endpoint, request := range map[string]func(env *federationTestEnv) error{
			"Authorize": func(env *federationTestEnv) error {
				_, err := env.authorize(t, env.plain())

				return err
			},
			"PushedAuthorizeRequest": func(env *federationTestEnv) error {
				_, err := env.push(t, env.plain())

				return err
			},
			"Token": func(env *federationTestEnv) error {
				_, _, err := env.authenticate(t, federationTestToken, federationTestRequest(http.MethodPost, env.plain()))

				return err
			},
			"Logout": func(env *federationTestEnv) error {
				_, err := env.provider.NewRPInitiatedLogoutRequest(t.Context(), federationTestRequest(http.MethodPost, url.Values{"client_id": {federationTestEntity}}))

				return err
			},
		} {
			t.Run(tc.name+"/"+endpoint, func(t *testing.T) {
				env := newFederationTestAuthEnv(t)
				env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, tc.returned }

				rfc, ok := AsRFC6749Error(request(env))
				require.True(t, ok)
				assert.Equal(t, ErrInvalidClient.ErrorField, rfc.ErrorField)
				assert.Contains(t, rfc.WithLocalizer(catalog, language.Spanish).GetDescription(), tc.expected)
			})
		}
	}
}

func TestOpenIDFederationReservedIdentifierIsAnsweredAsAnUnknownOne(t *testing.T) {
	const reserved = "https://anchor.example"

	answers := func(t *testing.T, id string) (answers []*httptest.ResponseRecorder) {
		t.Helper()

		env := newFederationTestAuthEnv(t)
		env.config.OpenIDFederationReservedIdentifiers = []string{reserved}
		env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, ErrNotFound }

		form := env.plain()
		form.Set("client_id", id)

		authorize := httptest.NewRecorder()

		requester, err := env.authorize(t, form)
		require.Error(t, err)

		env.provider.WriteAuthorizeError(t.Context(), authorize, requester, err)

		answers = append(answers, authorize)

		for _, endpoint := range []string{federationTestToken, federationTestPushed} {
			recorder := httptest.NewRecorder()

			env.serve(t, endpoint, recorder, federationTestRequest(http.MethodPost, form))

			answers = append(answers, recorder)
		}

		return answers
	}

	expected := answers(t, "unknown")

	for _, id := range []string{"https://unknown.example", reserved, federationTestIssuer, "https://2130706433"} {
		t.Run(id, func(t *testing.T) {
			for i, actual := range answers(t, id) {
				assert.Equal(t, expected[i].Code, actual.Code)
				assert.Equal(t, expected[i].Header(), actual.Header())
				assert.Equal(t, expected[i].Body.String(), actual.Body.String())
				assert.Contains(t, actual.Body.String(), "invalid_client")
			}
		})
	}
}

func TestGetClientFederationErrorIsUnchanged(t *testing.T) {
	for _, sentinel := range []*RFC6749Error{ErrInvalidTrustChain, ErrInvalidTrustAnchor, ErrInvalidMetadata, ErrInvalidClient} {
		cause := errors.New("a cause")
		expected := sentinel.WithHint("A hint.").WithWrap(cause)

		for name, returned := range map[string]error{"Pointer": expected, "Value": *expected} {
			t.Run(sentinel.ErrorField+"/"+name, func(t *testing.T) {
				env := newFederationTestAuthEnv(t)
				env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, returned }

				_, err := GetClient(t.Context(), env.config, env.memory, federationTestEntity)

				require.ErrorIs(t, err, sentinel)
				require.ErrorIs(t, err, cause)
				assert.True(t, IsOutermostError(err, sentinel))
				assert.Equal(t, returned.Error(), err.Error())

				rfc, ok := AsRFC6749Error(err)
				require.True(t, ok)
				assert.Equal(t, expected, rfc)

				var found, original *RFC6749Error

				assert.Equal(t, errors.As(returned, &original), errors.As(err, &found))
				assert.Equal(t, original, found)

				wanted, actual := httptest.NewRecorder(), httptest.NewRecorder()

				env.provider.WriteAccessError(t.Context(), wanted, nil, returned)
				env.provider.WriteAccessError(t.Context(), actual, nil, err)
				assert.Equal(t, wanted, actual)
			})
		}
	}
}

func TestPushedAuthorizeRequestWithAnErrorWhichWrapsItself(t *testing.T) {
	for _, kind := range []string{"", "OrdinaryWithAURL", "FederationDisabled"} {
		for _, source := range []string{"Strategy", "Store"} {
			t.Run(source+"/"+kind, func(t *testing.T) {
				env := newFederationTestAuthEnv(t)
				env.become(t, kind)

				if source == "Strategy" {
					env.config.ClientAuthenticationStrategy = &federationTestFailingAuthentication{err: &federationTestSelfError{}}
				} else {
					env.provider.Store = &userinfoFailingClientStore{MemoryStore: env.memory, err: &federationTestSelfError{}}
				}

				r := federationTestRequest(http.MethodPost, env.plain())
				done := make(chan error, 1)

				go func() {
					_, err := env.provider.NewPushedAuthorizeRequest(context.Background(), r)

					done <- err
				}()

				select {
				case err := <-done:
					assert.True(t, IsOutermostError(err, ErrInvalidClient), "%v", err)
				case <-time.After(5 * time.Second):
					t.Fatal("the request did not end")
				}
			})
		}
	}
}

// A chain of errors which returns to itself is never followed when OpenID Federation is not enabled.
func TestPushedAuthorizeRequestWithAnErrorChainWhichReturnsToItself(t *testing.T) {
	loop := ErrInvalidClient.WithHint("loop")
	loop.Wrap(loop)

	for name, returned := range map[string]error{"Unwrap": &federationTestUnwrapSelfError{}, "Wrap": loop} {
		t.Run(name, func(t *testing.T) {
			env := newFederationTestAuthEnv(t)
			env.become(t, "FederationDisabled")
			env.config.ClientAuthenticationStrategy = &federationTestFailingAuthentication{err: returned}

			r := federationTestRequest(http.MethodPost, env.plain())
			done := make(chan error, 1)

			go func() {
				_, err := env.provider.NewPushedAuthorizeRequest(context.Background(), r)

				done <- err
			}()

			select {
			case err := <-done:
				rfc, ok := AsRFC6749Error(err)
				require.True(t, ok)
				assert.Equal(t, ErrInvalidClient.ErrorField, rfc.ErrorField)
			case <-time.After(5 * time.Second):
				t.Fatal("the request did not end")
			}
		})
	}
}

func TestOpenIDFederationLookupErrorFormat(t *testing.T) {
	returned := errorsx.WithStack(ErrInvalidTrustChain.WithHint("a hint"))

	env := newFederationTestAuthEnv(t)
	env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, returned }

	_, err := GetClient(t.Context(), env.config, env.memory, federationTestEntity)
	require.Error(t, err)

	for _, format := range []string{"%s", "%v", "%+v", "%q"} {
		assert.Equal(t, fmt.Sprintf(format, returned), fmt.Sprintf(format, err))
	}
}

type federationTestUnwrapSelfError struct{}

func (e *federationTestUnwrapSelfError) Error() string { return "self" }

func (e *federationTestUnwrapSelfError) Unwrap() error { return ErrInvalidClient.WithWrap(e) }

func TestPushedAuthorizeRequestWithAFailedKeyFetch(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})

	for _, kind := range []string{"", "OrdinaryWithAURL", "FederationDisabled"} {
		for _, method := range []string{consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodSelfSignedTLSClientAuth} {
			for _, code := range []*RFC6749Error{ErrInvalidTrustChain, ErrInvalidTrustAnchor, ErrInvalidMetadata} {
				t.Run(method+"/"+kind+"/"+code.ErrorField, func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.become(t, kind)
					env.config.MTLSEnabled = true
					env.config.JWKSFetcherStrategy = &federationTestFetcher{err: code}
					env.config.OpenIDFederationJWKSFetcherStrategy = env.config.JWKSFetcherStrategy
					env.client.TokenEndpointAuthMethod = method
					env.client.JSONWebKeys = nil
					env.client.JSONWebKeysURI = "https://rp.example/jwks.json"

					form := env.plain()

					if method == consts.ClientAuthMethodPrivateKeyJWT {
						form = env.assertion(t, nil)
					}

					r := federationTestRequest(http.MethodPost, form)

					if method == consts.ClientAuthMethodSelfSignedTLSClientAuth {
						federationTestPresent(r, cert, false)
					}

					_, err := env.provider.NewPushedAuthorizeRequest(t.Context(), r)
					assert.True(t, IsOutermostError(err, ErrInvalidClient), "%v", err)
				})
			}
		}
	}
}

func TestPushedAuthorizeRequestWithAFailedFederationKeyFetch(t *testing.T) {
	cert := gen.MustCertificate(gen.CertificateOptions{})

	codes := []*RFC6749Error{ErrInvalidTrustChain, ErrInvalidTrustAnchor, ErrInvalidMetadata}

	served := func(handler http.HandlerFunc, guarded bool) func(t *testing.T) (fetcher jwt.JWKSFetcherStrategy, location string, hits *atomic.Int32) {
		return func(t *testing.T) (fetcher jwt.JWKSFetcherStrategy, location string, hits *atomic.Int32) {
			hits = &atomic.Int32{}

			server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				handler(rw, r)
			}))
			t.Cleanup(server.Close)

			client := NewSpecialUseAddressGuardedHTTPClient()

			if !guarded {
				client.HTTPClient = server.Client()
			}

			return NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(client)), server.URL + "/jwks.json", hits
		}
	}

	failed := func(err error) func(t *testing.T) (fetcher jwt.JWKSFetcherStrategy, location string, hits *atomic.Int32) {
		return func(*testing.T) (fetcher jwt.JWKSFetcherStrategy, location string, hits *atomic.Int32) {
			return &federationTestFetcher{err: err}, "https://rp.example/jwks.json", nil
		}
	}

	type failure struct {
		name      string
		build     func(t *testing.T) (fetcher jwt.JWKSFetcherStrategy, location string, hits *atomic.Int32)
		transient bool
		sent      bool
	}

	failures := []failure{
		{name: "ServerError", build: served(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusBadGateway) }, false), transient: true, sent: true},
		{name: "NotFound", build: served(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNotFound) }, false), sent: true},
		{name: "NotAKeySet", build: served(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("<html>")) }, false), sent: true},
		{name: "NoKeys", build: served(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(`{"keys":[]}`)) }, false), sent: true},
		{name: "SpecialUseAddress", build: served(func(http.ResponseWriter, *http.Request) {}, true)},
		{name: "NotConfigured", build: func(*testing.T) (jwt.JWKSFetcherStrategy, string, *atomic.Int32) {
			return nil, "https://rp.example/jwks.json", nil
		}},
		{name: "InvalidTrustChain", build: failed(ErrInvalidTrustChain)},
		{name: "InvalidTrustAnchor", build: failed(ErrInvalidTrustAnchor)},
		{name: "InvalidMetadata", build: failed(ErrInvalidMetadata)},
		{name: "TransientInvalidTrustChain", build: failed(ErrTemporarilyUnavailable.WithWrap(ErrInvalidTrustChain)), transient: true},
		{name: "TransientInvalidTrustAnchor", build: failed(ErrTemporarilyUnavailable.WithWrap(ErrInvalidTrustAnchor)), transient: true},
		{name: "TransientInvalidMetadata", build: failed(ErrTemporarilyUnavailable.WithWrap(ErrInvalidMetadata)), transient: true},
	}

	for _, method := range []string{consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodSelfSignedTLSClientAuth, "request_object"} {
		for _, tc := range failures {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				ordinary := &federationTestFetcher{err: ErrInvalidClient}

				env := newFederationTestAuthEnv(t)
				env.config.MTLSEnabled = true
				env.config.JWKSFetcherStrategy = ordinary
				env.client.JSONWebKeys = nil

				var hits *atomic.Int32

				env.config.OpenIDFederationJWKSFetcherStrategy, env.client.JSONWebKeysURI, hits = tc.build(t)

				expected := ErrInvalidClient.ErrorField

				var form url.Values

				switch method {
				case consts.ClientAuthMethodPrivateKeyJWT:
					form = env.assertion(t, nil)
				case consts.ClientAuthMethodSelfSignedTLSClientAuth:
					env.client.TokenEndpointAuthMethod = method
					form = env.plain()
				default:
					env.config.ClientAuthenticationStrategy = env.authentication
					form = url.Values{"client_id": {federationTestEntity}, "request": {env.sign(t, nil, nil, nil, "")}}
					expected = ErrInvalidRequestObject.ErrorField
				}

				if tc.transient {
					expected = ErrTemporarilyUnavailable.ErrorField
				}

				r := federationTestRequest(http.MethodPost, form)
				federationTestPresent(r, cert, false)

				rw := httptest.NewRecorder()
				env.serve(t, federationTestPushed, rw, r)

				var body struct {
					Error string `json:"error"`
				}

				require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body), rw.Body.String())
				assert.Equal(t, expected, body.Error)
				assert.NotContains(t, rw.Body.String(), "jwks.json")
				assert.Empty(t, ordinary.locations)

				for _, code := range codes {
					assert.NotContains(t, rw.Body.String(), code.ErrorField)
				}

				if hits != nil {
					assert.Equal(t, tc.sent, hits.Load() != 0)
				}
			})
		}
	}
}

func TestClientAssertionMaximumLifetime(t *testing.T) {
	const day = 24 * 60 * 60

	testCases := []struct {
		name  string
		exp   func(now int64) any
		skew  time.Duration
		valid bool
	}{
		{name: "ShouldAcceptADay", exp: func(now int64) any { return now + day }, skew: -1, valid: true},
		{name: "ShouldRefuseMoreThanADay", exp: func(now int64) any { return now + day + 30 }, skew: -1},
		{name: "ShouldAcceptADayWithTheClockSkew", exp: func(now int64) any { return now + day + 60 }, skew: time.Minute, valid: true},
		{name: "ShouldRefuseMoreThanADayWithTheClockSkew", exp: func(now int64) any { return now + day + 90 }, skew: time.Minute},
		{name: "ShouldRefuseAMillionYears", exp: func(int64) any { return int64(1) << 52 }},
		{name: "ShouldRefuseTheLargestInteger", exp: func(int64) any { return json.Number("9223372036854775807") }},
		{name: "ShouldRefuseMoreThanAnInteger", exp: func(int64) any { return json.Number("1e300") }},
	}

	for _, kind := range []string{"", "Ordinary", "OrdinaryWithAURL", "ClientIDMetadataDocument", "Explicit", "FederationDisabled"} {
		for _, endpoint := range federationTestEndpoints {
			for _, tc := range testCases {
				t.Run(endpoint+"/"+kind+"/"+tc.name, func(t *testing.T) {
					env := newFederationTestAuthEnv(t)
					env.config.JWTClockSkew = tc.skew
					id := env.become(t, kind)

					form := env.assertion(t, map[string]any{"iss": id, "sub": id, "exp": tc.exp(time.Now().Unix())})
					form.Set("client_id", id)

					_, _, err := env.authenticate(t, endpoint, federationTestRequest(http.MethodPost, form))

					if tc.valid || kind != "" {
						require.NoError(t, ErrorToDebugRFC6749Error(err))
						assert.Len(t, env.memory.ClientAssertionJTIs, 1)

						return
					}

					require.ErrorIs(t, err, ErrInvalidClient)
					assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "24 hours")
					assert.Empty(t, env.memory.ClientAssertionJTIs)
				})
			}
		}
	}
}

func TestGenerateSecurityEventTokenOfAFederationClient(t *testing.T) {
	subject := &jwt.SubjectIdentifier{Format: jwt.SubjectIdentifierFormatOpaque, ID: "a"}

	t.Run("ShouldNotResolveWhenTheStoreFails", func(t *testing.T) {
		env := newFederationTestAuthEnv(t)
		env.provider.Store = &userinfoFailingClientStore{MemoryStore: env.memory, err: ErrTemporarilyUnavailable}
		env.config.SSF = &SSFConfig{TokenStrategy: &ssfTestStrategy{token: ssfTestToken(jwt.JSONWebTokenTypeSecurityEventToken)}}

		_, _, err := env.provider.GenerateSecurityEventToken(t.Context(), &SSFStream{ClientID: federationTestEntity, Issuer: federationTestIssuer, Audience: []string{"rx"}}, subject, jwt.CAEPSessionRevoked{}, "", "")
		require.ErrorIs(t, err, ErrServerError)
		assert.Zero(t, env.resolver.calls.Load())
	})

	testCases := []struct {
		name  string
		kind  string
		err   error
		valid bool
		calls int64
	}{
		{name: "ShouldResolveAnAutomaticClient", valid: true, calls: 1},
		{name: "ShouldResolveAnExplicitClient", kind: "Explicit", valid: true, calls: 1},
		{name: "ShouldNotResolveAStoredClient", kind: "OrdinaryWithAURL", valid: true},
		{name: "ShouldFailForAClientWhichIsNotTrusted", err: ErrInvalidTrustChain, calls: 1},
		{name: "ShouldFailForAClientWhichIsNotResolved", err: ErrTemporarilyUnavailable, calls: 1},
		{name: "ShouldNotResolveAClientIDMetadataDocument", kind: "ClientIDMetadataDocument", calls: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationTestAuthEnv(t)
			env.become(t, tc.kind)

			if tc.err != nil {
				env.resolver.resolve = func(context.Context, string) (Client, error) { return nil, tc.err }
			}

			env.config.SSF = &SSFConfig{TokenStrategy: &ssfTestStrategy{token: ssfTestToken(jwt.JSONWebTokenTypeSecurityEventToken)}}

			token, _, err := env.provider.GenerateSecurityEventToken(t.Context(), &SSFStream{ClientID: federationTestEntity, Issuer: federationTestIssuer, Audience: []string{"rx"}}, subject, jwt.CAEPSessionRevoked{}, "", "")

			assert.Equal(t, tc.calls, env.resolver.calls.Load())

			if tc.valid {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.NotEmpty(t, token)

				return
			}

			require.ErrorIs(t, err, ErrServerError)
			assert.Empty(t, token)
		})
	}
}

const (
	federationTestToken         = "Token"
	federationTestPushed        = "Pushed"
	federationTestIntrospection = "Introspection"
	federationTestRevocation    = "Revocation"
	federationTestDevice        = "Device"
	federationTestBackChannel   = "BackChannel"
)

var federationTestEndpoints = []string{federationTestToken, federationTestPushed, federationTestIntrospection, federationTestRevocation, federationTestDevice, federationTestBackChannel}

func federationTestURL(endpoint string) (location string) {
	return federationTestIssuer + "/" + endpoint
}

func newFederationTestAuthEnv(t *testing.T) (env *federationTestEnv) {
	t.Helper()

	env = newFederationTestEnv(t, storage.NewMemoryStore())
	env.config.ClientAuthenticationStrategy = nil
	env.config.TokenEndpointHandlers.Append(&federationTestGrant{})
	env.config.EndpointURLs = EndpointURLs{
		Token:                      federationTestURL(federationTestToken),
		PushedAuthorizationRequest: federationTestURL(federationTestPushed),
		Introspection:              federationTestURL(federationTestIntrospection),
		Revocation:                 federationTestURL(federationTestRevocation),
		DeviceAuthorization:        federationTestURL(federationTestDevice),
		BackChannelAuthentication:  federationTestURL(federationTestBackChannel),
	}

	return env
}

func (e *federationTestEnv) plain() (form url.Values) {
	return url.Values{
		"client_id":     {federationTestEntity},
		"scope":         {"openid"},
		"response_type": {"code"},
		"redirect_uri":  {federationTestCallback},
		"state":         {federationTestState},
	}
}

func (e *federationTestEnv) assertion(t *testing.T, overrides map[string]any) (form url.Values) {
	t.Helper()

	return e.assertionWith(t, overrides, nil, nil, "")
}

func (e *federationTestEnv) assertionWith(t *testing.T, overrides, header map[string]any, key any, alg jose.SignatureAlgorithm) (form url.Values) {
	t.Helper()

	claims := map[string]any{
		"sub": federationTestEntity, "jti": "an-assertion", "client_id": nil, "response_type": nil, "scope": nil, "redirect_uri": nil, "state": nil,
	}

	for name, value := range overrides {
		claims[name] = value
	}

	members := map[string]any{"typ": "JWT"}

	for name, value := range header {
		members[name] = value
	}

	return url.Values{
		"client_id":             {federationTestEntity},
		"client_assertion_type": {consts.ClientAssertionTypeJWTBearer},
		"client_assertion":      {e.sign(t, claims, members, key, alg)},
	}
}

func (e *federationTestEnv) authenticate(t *testing.T, endpoint string, r *http.Request) (client Client, method string, err error) {
	t.Helper()

	require.NoError(t, r.ParseForm())

	var strategy EndpointClientAuthStrategy

	switch endpoint {
	case federationTestPushed:
		strategy = &AudienceEndpointClientAuthStrategy{EndpointClientAuthStrategy: &TokenEndpointClientAuthStrategy{}, AudienceEndpoint: EndpointPushedAuthorizationRequest}
	case federationTestIntrospection:
		strategy = &IntrospectionEndpointClientAuthStrategy{}
	case federationTestRevocation:
		strategy = &RevocationEndpointClientAuthStrategy{}
	case federationTestDevice:
		strategy = &AudienceEndpointClientAuthStrategy{EndpointClientAuthStrategy: &TokenEndpointClientAuthStrategy{}, AudienceEndpoint: EndpointDeviceAuthorization}
	case federationTestBackChannel:
		strategy = &BackChannelAuthenticationEndpointClientAuthStrategy{}
	default:
		strategy = &TokenEndpointClientAuthStrategy{}
	}

	return e.provider.AuthenticateClientWithAuthHandler(t.Context(), r, r.PostForm, strategy)
}

func (e *federationTestEnv) serve(t *testing.T, endpoint string, rw http.ResponseWriter, r *http.Request) {
	t.Helper()

	ctx := t.Context()

	require.NoError(t, r.ParseForm())

	switch endpoint {
	case federationTestPushed:
		requester, err := e.provider.NewPushedAuthorizeRequest(ctx, r)
		require.Error(t, err)

		e.provider.WritePushedAuthorizeError(ctx, rw, requester, err)
	case federationTestIntrospection:
		r.PostForm.Set("token", "a")

		_, err := e.provider.NewIntrospectionRequest(ctx, r, &DefaultSession{})
		require.Error(t, err)

		e.provider.WriteIntrospectionError(ctx, rw, r, err)
	case federationTestRevocation:
		r.PostForm.Set("token", "a")

		err := e.provider.NewRevocationRequest(ctx, r)
		require.Error(t, err)

		e.provider.WriteRevocationResponse(ctx, rw, err)
	case federationTestDevice:
		_, err := e.provider.NewRFC862DeviceAuthorizeRequest(ctx, r)
		require.Error(t, err)

		e.provider.WriteAccessError(ctx, rw, nil, err)
	case federationTestBackChannel:
		requester, err := e.provider.NewBackChannelAuthenticationRequest(ctx, r, &DefaultSession{})
		require.Error(t, err)

		e.provider.WriteBackChannelAuthenticationError(ctx, rw, requester, err)
	default:
		r.PostForm.Set("grant_type", "authorization_code")

		requester, err := e.provider.NewAccessRequest(ctx, r, &DefaultSession{})
		require.Error(t, err)

		e.provider.WriteAccessError(ctx, rw, requester, err)
	}
}

func federationTestPresent(r *http.Request, cert *x509.Certificate, forwarded bool) {
	switch {
	case cert == nil:
		return
	case forwarded:
		r.Header.Set(federationTestCertificateHeader, base64.StdEncoding.EncodeToString(cert.Raw))
	default:
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
}

// federationTestPublished returns the keys as they are read from metadata.
func federationTestPublished(t *testing.T, keys []jose.JSONWebKey) (jwks *jose.JSONWebKeySet) {
	t.Helper()

	data, err := json.Marshal(&jose.JSONWebKeySet{Keys: keys})
	require.NoError(t, err)

	jwks = &jose.JSONWebKeySet{}

	require.NoError(t, json.Unmarshal(data, jwks))

	return jwks
}

type federationTestFetcher struct {
	jwks      *jose.JSONWebKeySet
	err       error
	locations []string
}

func (f *federationTestFetcher) Resolve(_ context.Context, location string, _ bool) (jwks *jose.JSONWebKeySet, err error) {
	f.locations = append(f.locations, location)

	return f.jwks, f.err
}

type federationTestIssuerConfig struct {
	*Config

	issuer func(ctx context.Context) string
}

func (c *federationTestIssuerConfig) GetIssuer(ctx context.Context) (issuer string) {
	return c.issuer(ctx)
}

type federationTestFailingAuthentication struct {
	federationTestAuthentication

	err error
}

func (s *federationTestFailingAuthentication) AuthenticateClient(context.Context, *http.Request, url.Values, EndpointClientAuthStrategy) (client Client, method string, err error) {
	return nil, "", s.err
}

type federationTestSelfError struct{}

func (e *federationTestSelfError) Error() (message string) {
	return "a domain error"
}

func (e *federationTestSelfError) As(target any) (ok bool) {
	rfc, ok := target.(**RFC6749Error)
	if ok {
		*rfc = ErrInvalidClient.WithWrap(e)
	}

	return ok
}

type federationTestGrant struct {
	TokenEndpointHandler
}

func (h *federationTestGrant) CanHandleTokenEndpointRequest(context.Context, AccessRequester) (handle bool) {
	return true
}

func (h *federationTestGrant) CanSkipClientAuth(context.Context, AccessRequester) (skip bool) {
	return false
}
