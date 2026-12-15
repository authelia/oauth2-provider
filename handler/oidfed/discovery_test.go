// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/par"
	"authelia.com/provider/oauth2/storage"
)

// TestDiscoveryAgreesWithAutomaticRegistration compares whether the metadata builder advertises automatic registration
// with whether an RP registers and authenticates with any method which is permitted for automatic registration.
func TestDiscoveryAgreesWithAutomaticRegistration(t *testing.T) {
	methods := [][]string{
		nil,
		{"client_secret_basic"},
		{"client_secret_basic", "private_key_jwt"},
		{"private_key_jwt"},
		{"self_signed_tls_client_auth"},
		{"client_secret_jwt", "self_signed_tls_client_auth"},
		{"private_key_jwt", "self_signed_tls_client_auth"},
	}

	advertised, refused := 0, 0

	for _, mtls := range []bool{true, false} {
		for _, configured := range methods {
			for _, algs := range [][]string{nil, {"HS256"}, {"HS256", "ES256"}} {
				for _, fapi2 := range []bool{false, true} {
					t.Run(fmt.Sprintf("MTLS=%t/Methods=%s/Algs=%s/FAPI2=%t", mtls, strings.Join(configured, "+"), strings.Join(algs, "+"), fapi2), func(t *testing.T) {
						mutate := func(e *testEnv) {
							e.provider.MTLSEnabled, e.provider.TokenEndpointAuthMethods, e.provider.ClientAssertionSigningAlgValues = mtls, configured, algs
							e.provider.FAPI2SecurityProfile = fapi2
						}

						e := newAuthorizeTestEnv(t, storage.NewMemoryStore(), mutate)

						e.provider.EndpointURLs = oauth2.EndpointURLs{Authorization: testOP + "/authorize", Token: testOP + "/token", PushedAuthorizationRequest: testOP + "/par"}
						e.provider.OpenIDFederationHTTPClient = e.f.HTTPClient()
						e.provider.OpenIDFederationJWKSFetcherStrategy = oauth2.NewDefaultJWKSFetcherStrategy()

						metadata, err := e.server.NewOAuth2AuthorizationServerMetadata(t.Context())

						usable := canPush(t, mutate, "private_key_jwt") || canPush(t, mutate, "self_signed_tls_client_auth")

						switch {
						case err == nil:
							advertised++

							require.NotNil(t, metadata.OpenIDFederationMetadata)
							assert.Contains(t, metadata.ClientRegistrationTypesSupported, oauth2.OpenIDFederationRegistrationTypeAutomatic)
						case strings.Contains(err.Error(), "ClientAssertionSigningAlgValues"):
							refused++
						default:
							// The document is refused for another rule, with or without a registration type.
							e.provider.OpenIDFederationClientRegistrationTypes = nil

							_, plain := e.server.NewOAuth2AuthorizationServerMetadata(t.Context())
							require.EqualError(t, plain, err.Error())

							return
						}

						assert.Equal(t, usable, err == nil, "%v", err)
					})
				}
			}
		}
	}

	assert.NotZero(t, advertised)
	assert.NotZero(t, refused)
}

func canPush(t *testing.T, mutate func(e *testEnv), method string) (can bool) {
	t.Helper()

	e := newAuthorizeTestEnv(t, storage.NewMemoryStore(), mutate)

	e.provider.EndpointURLs = oauth2.EndpointURLs{Token: testOP + "/token", PushedAuthorizationRequest: testOP + "/par"}
	e.provider.PushedAuthorizeEndpointHandlers = oauth2.PushedAuthorizeEndpointHandlers{&par.PushedAuthorizeHandler{Storage: e.server.Store, Config: e.provider}}

	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

	der, err := x509.CreateCertificate(rand.Reader, template, template, e.private.Public(), e.private)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	e.key = jose.JSONWebKey{Key: e.private.Public(), KeyID: "rp", Use: "sig", Certificates: []*x509.Certificate{certificate}}
	e.setMetadata(map[string]any{"token_endpoint_auth_method": method})

	form := url.Values{"client_id": {testRP}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {testCallback}, "state": {"a-state-of-some-length"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}

	if method == "private_key_jwt" {
		form = e.authenticated(t, form, testOP)
	}

	r := httptest.NewRequest(http.MethodPost, testOP+"/par", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if method == "self_signed_tls_client_auth" {
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{certificate}}
	}

	_, err = e.server.NewPushedAuthorizeRequest(r.Context(), r)

	t.Logf("%s: %v", method, oauth2.ErrorToDebugRFC6749Error(err))

	return err == nil
}
