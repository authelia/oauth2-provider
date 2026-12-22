// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	federationFetchIssuer = "https://op.example"
	federationFetchPath   = "https://client.example.com/app"
	federationFetchHost   = "https://client.example.com"

	fetchNone       = ""
	fetchOrdinary   = "ordinary"
	fetchDocument   = "document"
	fetchFederation = "federation"
	fetchNotifier   = "notifier"
)

func TestOpenIDFederationClientFetchers(t *testing.T) {
	base, document, federation := retryablehttp.NewClient(), NewSpecialUseAddressGuardedHTTPClient(), NewSpecialUseAddressGuardedHTTPClient()

	clients := map[string]*retryablehttp.Client{fetchOrdinary: base, fetchDocument: document, fetchFederation: federation}
	fetchers := map[string]jwt.JWKSFetcherStrategy{fetchOrdinary: &staticJWKSFetcher{location: fetchOrdinary}, fetchDocument: &staticJWKSFetcher{location: fetchDocument}, fetchFederation: &staticJWKSFetcher{location: fetchFederation}}

	fetchersOf := func(config *Config) {
		config.OpenIDFederationHTTPClient = federation
		config.OpenIDFederationJWKSFetcherStrategy = fetchers[fetchFederation]
	}

	resolverOf := func(config *Config) {
		config.OpenIDFederationClientResolver = &federationFetchResolver{}
	}

	typesOf := func(config *Config) {
		config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeExplicit}
	}

	documentsOf := func(config *Config) {
		config.ClientIDMetadataDocumentResolver = &stubResolver{}
		config.ClientIDMetadataDocumentHTTPClient = document
		config.ClientIDMetadataDocumentJWKSFetcherStrategy = fetchers[fetchDocument]
	}

	type setting = func(config *Config)

	testCases := []struct {
		name     string
		settings []setting
		client   any
		expected string
	}{
		{"ShouldUseTheFederationFetchersForAnAutomaticClient", []setting{resolverOf, typesOf, fetchersOf}, newFederationFetchClient("automatic", federationFetchHost), fetchFederation},
		{"ShouldUseTheFederationFetchersForAnExplicitClient", []setting{resolverOf, typesOf, fetchersOf}, newFederationFetchClient("explicit", federationFetchHost), fetchFederation},
		{"ShouldUseTheFederationFetchersWhenDocumentsAreEnabled", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, newFederationFetchClient("automatic", federationFetchPath), fetchFederation},
		{"ShouldUseTheFederationFetchersAfterAChangeOfTheConfiguration", []setting{fetchersOf}, newFederationFetchClient("automatic", federationFetchHost), fetchFederation},
		{"ShouldUseTheFederationFetchersForADecoratedClient", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, jwt.NewJARClient(newFederationFetchClient("automatic", federationFetchPath)), fetchFederation},
		{"ShouldFailClosedWithoutFetchers", []setting{resolverOf, typesOf}, newFederationFetchClient("automatic", federationFetchHost), fetchNone},
		{"ShouldFailClosedWithoutFetchersWhenDocumentsAreEnabled", []setting{resolverOf, typesOf, documentsOf}, newFederationFetchClient("automatic", federationFetchPath), fetchNone},
		{"ShouldFailClosedWithoutAnyConfiguration", nil, newFederationFetchClient("explicit", federationFetchHost), fetchNone},
		{"ShouldFailClosedWithTypedNilFetchers", []setting{resolverOf, typesOf, func(config *Config) {
			config.OpenIDFederationJWKSFetcherStrategy = (*DefaultJWKSFetcherStrategy)(nil)
		}}, newFederationFetchClient("automatic", federationFetchHost), fetchNone},
		{"ShouldFailClosedForABareClientWithTypedNilFetchers", []setting{resolverOf, typesOf, func(config *Config) {
			config.OpenIDFederationJWKSFetcherStrategy = (*DefaultJWKSFetcherStrategy)(nil)
		}}, &DefaultClient{ID: federationFetchHost}, fetchNone},
		{"ShouldFailClosedWithAnHTTPClientWhichIsEmpty", []setting{resolverOf, typesOf, func(config *Config) {
			config.OpenIDFederationHTTPClient = &retryablehttp.Client{}
		}}, newFederationFetchClient("automatic", federationFetchHost), fetchNone},
		{"ShouldFailClosedWithAnHTTPClientWhichConnectsToEveryAddress", []setting{resolverOf, typesOf, func(config *Config) {
			config.OpenIDFederationHTTPClient = retryablehttp.NewClient()
		}}, newFederationFetchClient("automatic", federationFetchHost), fetchNone},
		{"ShouldFailClosedWithAnHTTPClientWithoutATransport", []setting{resolverOf, typesOf, func(config *Config) {
			config.OpenIDFederationHTTPClient = &retryablehttp.Client{HTTPClient: &http.Client{}}
		}}, newFederationFetchClient("automatic", federationFetchHost), fetchNone},

		{"ShouldUseTheFederationFetchersForABareClient", []setting{resolverOf, typesOf, fetchersOf}, &DefaultClient{ID: federationFetchHost}, fetchFederation},
		{"ShouldUseTheFederationFetchersForAWrappedClient", []setting{resolverOf, typesOf, fetchersOf}, &wrappedTestClient{Client: newFederationFetchClient("automatic", federationFetchPath)}, fetchFederation},
		{"ShouldUseTheFederationFetchersForABareClientWithoutTheResolver", []setting{typesOf, fetchersOf}, &DefaultClient{ID: federationFetchHost}, fetchFederation},
		{"ShouldUseTheFederationFetchersForABareClientWithoutTheTypes", []setting{resolverOf, fetchersOf}, &DefaultClient{ID: federationFetchHost}, fetchFederation},
		{"ShouldUseTheFederationFetchersForABareClientWithOnlyTheFetchers", []setting{fetchersOf}, &DefaultClient{ID: federationFetchHost}, fetchFederation},
		{"ShouldFailClosedForABareClientWithoutFetchers", []setting{resolverOf, typesOf}, &DefaultClient{ID: federationFetchHost}, fetchNone},
		{"ShouldFailClosedForABareClientWithOnlyTheResolver", []setting{resolverOf}, &DefaultClient{ID: federationFetchHost}, fetchNone},
		{"ShouldFailClosedForABareClientWithOnlyTheTypes", []setting{typesOf}, &DefaultClient{ID: federationFetchHost}, fetchNone},
		{"ShouldUseTheFederationFetchersForAnEntityIdentifierWhichIsNoDocument", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, &DefaultClient{ID: federationFetchHost}, fetchFederation},
		{"ShouldKeepTheDocumentFetchersForAnIdentifierOfBoth", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, &DefaultClient{ID: federationFetchPath}, fetchDocument},
		{"ShouldKeepTheDocumentFetchersForAnIdentifierOfBothWithoutTheFederationFetchers", []setting{resolverOf, typesOf, documentsOf}, &DefaultClient{ID: federationFetchPath}, fetchDocument},

		{"ShouldNotChangeADocumentClient", []setting{documentsOf}, newFederationFetchClient("document", federationFetchPath), fetchDocument},
		{"ShouldNotChangeADocumentClientWhenFederationIsEnabled", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, newFederationFetchClient("document", federationFetchPath), fetchDocument},
		{"ShouldNotUseTheFederationFetchersForADocumentClient", []setting{resolverOf, typesOf, fetchersOf}, newFederationFetchClient("document", federationFetchPath), fetchNone},
		{"ShouldNotChangeAnOrdinaryClient", []setting{resolverOf, typesOf, fetchersOf, documentsOf}, newFederationFetchClient("", "client"), fetchOrdinary},
		{"ShouldNotChangeAnOrdinaryClientWithoutFetchers", []setting{resolverOf, typesOf}, newFederationFetchClient("", "client"), fetchOrdinary},
		{"ShouldNotChangeAnOrdinaryURLWhichIsNoEntityIdentifier", []setting{resolverOf, typesOf, fetchersOf}, newFederationFetchClient("", "http://client.example.com"), fetchOrdinary},
		{"ShouldNotChangeAnOrdinaryURLWhenFederationIsDisabled", nil, newFederationFetchClient("", federationFetchHost), fetchOrdinary},
		{"ShouldNotChangeAnOrdinaryURLWithATypedNilResolver", []setting{func(config *Config) {
			config.OpenIDFederationClientResolver = (*federationFetchResolver)(nil)
			config.OpenIDFederationJWKSFetcherStrategy = (*DefaultJWKSFetcherStrategy)(nil)
		}}, newFederationFetchClient("", federationFetchHost), fetchOrdinary},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{DisableSpecialUseAddressGuard: true, JWKSFetcherStrategy: fetchers[fetchOrdinary]}

			for _, set := range tc.settings {
				set(config)
			}

			hc, err := httpClientForClient(t.Context(), config, base, tc.client)
			fetcher := config.GetClientJWKSFetcherStrategy(t.Context(), tc.client)

			if tc.expected == fetchNone {
				require.ErrorIs(t, err, ErrServerError)
				assert.Nil(t, hc)
				assert.True(t, fetcher == nil)

				_, err = jwt.ClientJWKSFetcherStrategy(t.Context(), config, tc.client).Resolve(t.Context(), "https://client.example.com/jwks.json", false)
				assert.ErrorContains(t, err, "no JSON Web Key Set fetcher is configured for clients ")

				return
			}

			require.NoError(t, err)
			assert.Same(t, clients[tc.expected], hc)
			assert.Same(t, fetchers[tc.expected], fetcher)
		})
	}

	t.Run("ShouldFailClosedWhenTheConfigurationIsNotAProvider", func(t *testing.T) {
		_, err := httpClientForClient(t.Context(), struct{}{}, base, newFederationFetchClient("automatic", federationFetchHost))
		require.ErrorIs(t, err, ErrServerError)
		assert.Contains(t, ErrorToDebugRFC6749Error(err).Error(), "no OpenID Federation HTTP client is configured")
	})

	t.Run("ShouldFailClosedForABareClientWithOneOfTheFetchers", func(t *testing.T) {
		config := &Config{DisableSpecialUseAddressGuard: true, OpenIDFederationHTTPClient: federation}

		hc, err := httpClientForClient(t.Context(), config, base, &DefaultClient{ID: federationFetchHost})
		require.NoError(t, err)
		assert.Same(t, federation, hc)
		assert.Nil(t, config.GetClientJWKSFetcherStrategy(t.Context(), &DefaultClient{ID: federationFetchHost}))

		config = &Config{DisableSpecialUseAddressGuard: true, OpenIDFederationJWKSFetcherStrategy: fetchers[fetchFederation]}

		_, err = httpClientForClient(t.Context(), config, base, &DefaultClient{ID: federationFetchHost})
		require.ErrorIs(t, err, ErrServerError)
		assert.Same(t, fetchers[fetchFederation], config.GetClientJWKSFetcherStrategy(t.Context(), &DefaultClient{ID: federationFetchHost}))
	})

	t.Run("ShouldIgnoreATypedNilClient", func(t *testing.T) {
		config := &Config{DisableSpecialUseAddressGuard: true}
		fetchersOf(config)

		hc, err := httpClientForClient(t.Context(), config, base, (*DefaultClient)(nil))
		require.NoError(t, err)
		assert.Same(t, base, hc)
	})
}

// TestClientURLFetches observes at a server which HTTP client each request to a URL of a client is sent with.
func TestClientURLFetches(t *testing.T) {
	configurations := []struct {
		name                           string
		documents, federation, fetcher bool
		types                          bool
	}{
		{name: "Disabled"},
		{name: "Documents", documents: true},
		{name: "Federation", federation: true, types: true, fetcher: true},
		{name: "FederationWithoutFetchers", federation: true, types: true},
		{name: "FederationWithoutTypes", federation: true, fetcher: true},
		{name: "Both", documents: true, federation: true, types: true, fetcher: true},
		{name: "BothWithoutFederationFetchers", documents: true, federation: true, types: true},
	}

	clients := []struct {
		name, kind, id string
		expected       map[string]string
	}{
		{name: "Ordinary", id: "client", expected: map[string]string{
			"Disabled": fetchOrdinary, "Documents": fetchOrdinary, "Federation": fetchOrdinary, "FederationWithoutFetchers": fetchOrdinary,
			"FederationWithoutTypes": fetchOrdinary, "Both": fetchOrdinary, "BothWithoutFederationFetchers": fetchOrdinary,
		}},
		{name: "BareWithAPath", id: federationFetchPath, expected: map[string]string{
			"Disabled": fetchOrdinary, "Documents": fetchDocument, "Federation": fetchFederation, "FederationWithoutFetchers": fetchNone,
			"FederationWithoutTypes": fetchFederation, "Both": fetchDocument, "BothWithoutFederationFetchers": fetchDocument,
		}},
		{name: "BareWithoutAPath", id: federationFetchHost, expected: map[string]string{
			"Disabled": fetchOrdinary, "Documents": fetchOrdinary, "Federation": fetchFederation, "FederationWithoutFetchers": fetchNone,
			"FederationWithoutTypes": fetchFederation, "Both": fetchFederation, "BothWithoutFederationFetchers": fetchNone,
		}},
		{name: "Document", kind: "document", id: federationFetchPath, expected: map[string]string{
			"Disabled": fetchNone, "Documents": fetchDocument, "Federation": fetchNone, "FederationWithoutFetchers": fetchNone,
			"FederationWithoutTypes": fetchNone, "Both": fetchDocument, "BothWithoutFederationFetchers": fetchDocument,
		}},
		{name: "Automatic", kind: "automatic", id: federationFetchPath, expected: map[string]string{
			"Disabled": fetchNone, "Documents": fetchNone, "Federation": fetchFederation, "FederationWithoutFetchers": fetchNone,
			"FederationWithoutTypes": fetchFederation, "Both": fetchFederation, "BothWithoutFederationFetchers": fetchNone,
		}},
		{name: "Explicit", kind: "explicit", id: federationFetchHost, expected: map[string]string{
			"Disabled": fetchNone, "Documents": fetchNone, "Federation": fetchFederation, "FederationWithoutFetchers": fetchNone,
			"FederationWithoutTypes": fetchFederation, "Both": fetchFederation, "BothWithoutFederationFetchers": fetchNone,
		}},
	}

	for _, configuration := range configurations {
		for _, client := range clients {
			for _, place := range federationFetchPlaces() {
				t.Run(configuration.name+"/"+client.name+"/"+place.name, func(t *testing.T) {
					env := newFederationFetchEnv(t, client.kind, client.id)

					if configuration.documents {
						env.config.ClientIDMetadataDocumentResolver = &stubResolver{}
						env.config.ClientIDMetadataDocumentHTTPClient = env.httpClient(fetchDocument)
						env.config.ClientIDMetadataDocumentJWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.httpClient(fetchDocument)))
					}

					if configuration.federation {
						env.config.OpenIDFederationClientResolver = &federationFetchResolver{}
					}

					if configuration.types {
						env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic, OpenIDFederationRegistrationTypeExplicit}
					}

					if configuration.fetcher {
						env.config.OpenIDFederationHTTPClient = env.httpClient(fetchFederation)
						env.config.OpenIDFederationJWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.httpClient(fetchFederation)))
					}

					expected := client.expected[configuration.name]

					switch place.name {
					case "Notification":
						expected = federationFetchNotification(expected)
					case "SecurityEventToken":
						expected = federationFetchPush(expected, client.kind, configuration.federation, configuration.fetcher)
					}

					err := place.fetch(t, env)

					assert.Equal(t, expected, env.channel())

					if expected == fetchNone {
						require.Error(t, err)
						assert.Empty(t, env.requests)

						return
					}

					assert.NotEmpty(t, env.requests)

					// The Request Object of an automatic registration client is refused after it was verified.
					if client.kind == "automatic" && !configuration.types && strings.HasPrefix(place.name, "Request") {
						require.ErrorIs(t, err, ErrServerError)
						assert.Contains(t, federationFetchDebug(err), "automatic registration, which is not enabled")

						return
					}

					require.NoError(t, ErrorToDebugRFC6749Error(err))
				})
			}
		}
	}
}

func TestOpenIDFederationClientFetchErrors(t *testing.T) {
	expected := map[string]struct {
		err   *RFC6749Error
		debug string
	}{
		"RequestURI":             {ErrServerError, "no OpenID Federation HTTP client is configured"},
		"RequestObjectKeys":      {ErrInvalidRequestObject, "no JSON Web Key Set fetcher is configured for clients registered through OpenID Federation"},
		"ClientAssertionKeys":    {ErrInvalidClient, "no JSON Web Key Set fetcher is configured for clients registered through OpenID Federation"},
		"SelfSignedKeys":         {ErrInvalidClient, "no JSON Web Key Set fetcher is configured for clients registered through OpenID Federation"},
		"ResponseEncryptionKeys": {nil, "no JSON Web Key Set fetcher is configured for clients registered through OpenID Federation"},
		"Logout":                 {ErrServerError, "no OpenID Federation HTTP client is configured"},
		"Notification":           {ErrServerError, "no OpenID Federation HTTP client is configured"},
		"SecurityEventToken":     {ErrServerError, "no OpenID Federation HTTP client is configured"},
	}

	for _, place := range federationFetchPlaces() {
		t.Run(place.name, func(t *testing.T) {
			env := newFederationFetchEnv(t, "automatic", federationFetchPath)

			err := place.fetch(t, env)
			require.Error(t, err)
			require.Contains(t, expected, place.name)

			if rfc := expected[place.name].err; rfc != nil {
				assert.ErrorIs(t, err, rfc)
			}

			assert.Contains(t, federationFetchDebug(err), expected[place.name].debug)
			assert.Empty(t, env.requests)
		})
	}
}

func TestOpenIDFederationClientFetchesAreGuarded(t *testing.T) {
	for _, place := range federationFetchPlaces() {
		t.Run(place.name, func(t *testing.T) {
			env := newFederationFetchEnv(t, "automatic", federationFetchPath)
			env.config.OpenIDFederationHTTPClient = NewSpecialUseAddressGuardedHTTPClient()
			env.config.OpenIDFederationJWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.config.OpenIDFederationHTTPClient))

			require.Error(t, place.fetch(t, env))
			assert.Empty(t, env.requests)
		})

		t.Run(place.name+"/ShouldNotFollowARedirect", func(t *testing.T) {
			env := newFederationFetchEnv(t, "automatic", federationFetchPath)
			env.redirect = true
			env.config.OpenIDFederationHTTPClient = env.httpClient(fetchFederation)
			env.config.OpenIDFederationJWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.config.OpenIDFederationHTTPClient))

			require.Error(t, place.fetch(t, env))
			assert.NotContains(t, env.requests, "/elsewhere")
			assert.NotEmpty(t, env.requests)
		})
	}
}

func TestOpenIDFederationClientJWKSCache(t *testing.T) {
	env := newFederationFetchEnv(t, "automatic", federationFetchPath)
	env.config.OpenIDFederationJWKSFetcherStrategy = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.httpClient(fetchFederation)))

	for _, client := range []Client{newFederationFetchClient("", "client"), env.client, newFederationFetchClient("", "client"), env.client} {
		_, err := jwt.ClientJWKSFetcherStrategy(t.Context(), env.config, client).Resolve(t.Context(), env.server.URL+"/jwks", false)
		require.NoError(t, err)
	}

	assert.Equal(t, []string{fetchOrdinary, fetchFederation}, env.channels)
}

func TestOpenIDFederationHTTPClientWithoutARetryPolicy(t *testing.T) {
	testCases := []struct {
		name  string
		fetch func(t *testing.T, env *federationFetchEnv) (err error)
	}{
		{"ShouldSendALogoutToken", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.BackChannelLogoutURI = env.server.URL + "/logout"

			results, err := env.provider.SendBackChannelLogout(t.Context(), NewBackChannelLogoutRequest("subject", "", []Client{env.client}))
			require.NoError(t, err)
			require.Len(t, results, 1)
			assert.Equal(t, http.StatusOK, results[0].Status)

			return results[0].Err
		}},
		{"ShouldFetchARequestObject", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.JSONWebKeysURI, env.registered.JSONWebKeys = "", env.keys(t)
			env.registered.RequestURIs = []string{env.server.URL + "/object"}

			return env.authorize(t, url.Values{consts.FormParameterRequestURI: {env.server.URL + "/object"}})
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationFetchEnv(t, OpenIDFederationRegistrationTypeAutomatic, federationFetchHost)

			env.config.OpenIDFederationClientResolver = &federationFetchResolver{}
			env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic}
			env.config.OpenIDFederationHTTPClient = &retryablehttp.Client{HTTPClient: env.httpClient(fetchFederation).HTTPClient}

			require.NotPanics(t, func() {
				require.NoError(t, ErrorToDebugRFC6749Error(tc.fetch(t, env)))
			})

			assert.Equal(t, fetchFederation, env.channel())
		})
	}
}

func TestBackChannelLogoutWithoutAnOpenIDFederationHTTPClient(t *testing.T) {
	env := newFederationFetchEnv(t, "", federationFetchHost)

	env.config.OpenIDFederationClientResolver = &federationFetchResolver{}
	env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic}

	eligible := newFederationFetchClient("", federationFetchPath)
	eligible.(*federationFetchClient).BackChannelLogoutURI = env.server.URL + "/logout"

	results, err := env.provider.SendBackChannelLogout(t.Context(), NewBackChannelLogoutRequest("subject", "", []Client{env.client, eligible}))
	require.NoError(t, err)
	require.Len(t, results, 2)

	assert.True(t, results[0].Skipped)
	assert.NotEmpty(t, results[0].Reason)
	assert.NoError(t, results[0].Err)

	assert.False(t, results[1].Skipped)
	require.ErrorIs(t, results[1].Err, ErrServerError)
	assert.Contains(t, federationFetchDebug(results[1].Err), "no OpenID Federation HTTP client is configured")

	assert.Empty(t, env.requests)
}

func TestHTTPBackChannelNotifierBoundsADeliveryToAFederationClient(t *testing.T) {
	hc := &retryablehttp.Client{HTTPClient: &http.Client{Transport: federationFetchTransport(http.DefaultTransport.RoundTrip)}}
	notifier := &HTTPBackChannelNotifier{Config: &Config{OpenIDFederationHTTPClient: hc}}

	client, err := notifier.deliveryClient(t.Context(), &BackChannelNotification{ClientID: federationFetchHost})
	require.NoError(t, err)
	assert.Equal(t, FetchTimeout, client.Timeout)
	assert.Zero(t, hc.HTTPClient.Timeout)

	hc.HTTPClient.Timeout = time.Second

	client, err = notifier.deliveryClient(t.Context(), &BackChannelNotification{ClientID: federationFetchHost})
	require.NoError(t, err)
	assert.Equal(t, time.Second, client.Timeout)
}

func TestHTTPBackChannelNotifierWithASuppliedClient(t *testing.T) {
	const supplied = "supplied"

	configurations := []struct {
		name  string
		build func(env *federationFetchEnv) (config any)
	}{
		{"NilConfig", func(*federationFetchEnv) (config any) { return nil }},
		{"TypedNilConfig", func(*federationFetchEnv) (config any) { return (*Config)(nil) }},
		{"Disabled", func(env *federationFetchEnv) (config any) { return env.config }},
		{"Documents", func(env *federationFetchEnv) (config any) {
			env.config.ClientIDMetadataDocumentResolver = &stubResolver{}

			return env.config
		}},
		{"Federation", func(env *federationFetchEnv) (config any) {
			env.config.OpenIDFederationHTTPClient = env.httpClient(fetchFederation)

			return env.config
		}},
		{"FederationWithoutHTTPClient", func(env *federationFetchEnv) (config any) {
			env.config.OpenIDFederationClientRegistrationTypes = []string{OpenIDFederationRegistrationTypeAutomatic}

			return env.config
		}},
		{"Both", func(env *federationFetchEnv) (config any) {
			env.config.ClientIDMetadataDocumentResolver = &stubResolver{}
			env.config.OpenIDFederationHTTPClient = env.httpClient(fetchFederation)

			return env.config
		}},
	}

	clients := []struct {
		name     string
		kind, id string
		expected map[string]string
	}{
		{"Ordinary", "", "client", nil},
		{"Document", "document", federationFetchPath, nil},
		{"BareHost", "", federationFetchHost, map[string]string{"Federation": fetchFederation, "FederationWithoutHTTPClient": fetchNone, "Both": fetchFederation}},
		{"BarePath", "", federationFetchPath, map[string]string{"Federation": fetchFederation, "FederationWithoutHTTPClient": fetchNone}},
		{"Automatic", "automatic", federationFetchPath, map[string]string{
			"NilConfig": fetchNone, "TypedNilConfig": fetchNone, "Disabled": fetchNone, "Documents": fetchNone,
			"Federation": fetchFederation, "FederationWithoutHTTPClient": fetchNone, "Both": fetchFederation,
		}},
		{"Explicit", "explicit", federationFetchHost, map[string]string{
			"NilConfig": fetchNone, "TypedNilConfig": fetchNone, "Disabled": fetchNone, "Documents": fetchNone,
			"Federation": fetchFederation, "FederationWithoutHTTPClient": fetchNone, "Both": fetchFederation,
		}},
	}

	for _, configuration := range configurations {
		for _, client := range clients {
			for _, carried := range []bool{true, false} {
				if !carried && client.kind != "" {
					continue
				}

				t.Run(fmt.Sprintf("%s/%s/%t", configuration.name, client.name, carried), func(t *testing.T) {
					env := newFederationFetchEnv(t, client.kind, client.id)

					notifier := NewHTTPBackChannelNotifier(env.httpClient(supplied).HTTPClient)
					notifier.Config = configuration.build(env)

					notification := &BackChannelNotification{ClientID: env.registered.ID, Endpoint: env.server.URL + "/notification", BearerToken: "token", Body: []byte(`{}`)}

					if carried {
						notification.Client = env.client
					}

					expected, ok := client.expected[configuration.name]
					if !ok {
						expected = supplied
					}

					err := notifier.NotifyBackChannelClient(t.Context(), notification)

					assert.Equal(t, expected, env.channel())

					if expected == fetchNone {
						require.Error(t, err)
						assert.Empty(t, env.requests)

						return
					}

					require.NoError(t, err)
					assert.Equal(t, []string{"/notification"}, env.requests)
				})
			}
		}
	}
}

func TestHTTPBackChannelNotifierGuardsASuppliedClientWithoutAConfig(t *testing.T) {
	env := newFederationFetchEnv(t, "automatic", federationFetchPath)

	supplied := env.server.Client()

	notify := func(notifier *HTTPBackChannelNotifier, endpoint string) (err error) {
		return notifier.NotifyBackChannelClient(t.Context(), &BackChannelNotification{Client: env.client, Endpoint: endpoint, BearerToken: "token", Body: []byte(`{}`)})
	}

	t.Run("ShouldRefuseASpecialUseAddress", func(t *testing.T) {
		assert.ErrorIs(t, notify(NewHTTPBackChannelNotifier(supplied), env.server.URL+"/notification"), ErrSpecialUseAddress)
		assert.Empty(t, env.requests)
	})

	t.Run("ShouldRefuseAClientWhichCanNotBeGuarded", func(t *testing.T) {
		assert.ErrorIs(t, notify(NewHTTPBackChannelNotifier(env.httpClient(fetchOrdinary).HTTPClient), env.server.URL+"/notification"), ErrSpecialUseAddress)
		assert.Empty(t, env.requests)
	})

	t.Run("ShouldRefuseWhenTheClientWasSetAfterADelivery", func(t *testing.T) {
		notifier := &HTTPBackChannelNotifier{}

		assert.ErrorIs(t, notify(notifier, env.server.URL+"/notification"), ErrSpecialUseAddress)

		notifier.Client = supplied

		assert.ErrorIs(t, notify(notifier, env.server.URL+"/notification"), ErrSpecialUseAddress)
		assert.Empty(t, env.requests)
	})

	t.Run("ShouldDeliverToAPublicAddressWithTheSuppliedClient", func(t *testing.T) {
		var dialed []string

		transport := supplied.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.ServerName = "example.com"
		transport.DialContext = func(ctx context.Context, network, address string) (conn net.Conn, err error) {
			dialed = append(dialed, address)

			if conn, err = (&net.Dialer{}).DialContext(ctx, network, env.server.Listener.Addr().String()); err != nil {
				return nil, err
			}

			return &federationFetchPublicConn{Conn: conn}, nil
		}

		base := &http.Client{Transport: transport}
		notifier := NewHTTPBackChannelNotifier(base)

		require.NoError(t, notify(notifier, "https://8.8.8.8/notification"))
		require.NoError(t, notify(notifier, "https://8.8.8.8/notification"))
		assert.Equal(t, []string{"/notification", "/notification"}, env.requests)
		require.Len(t, dialed, 1)
		assert.Contains(t, dialed[0], "8.8.8.8")

		first, err := notifier.deliveryClient(t.Context(), &BackChannelNotification{Client: env.client})
		require.NoError(t, err)

		second, err := notifier.deliveryClient(t.Context(), &BackChannelNotification{Client: env.client})
		require.NoError(t, err)

		assert.Same(t, first.Transport, second.Transport)
		assert.Equal(t, FetchTimeout, first.Timeout)
		assert.Zero(t, base.Timeout)
	})
}

func TestClientKeySetEncodeErrorOfATrustFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		expected *RFC6749Error
		cause    *RFC6749Error
	}{
		{"ShouldAnswerInvalidTrustChainAsAServerError", ErrInvalidTrustChain, ErrServerError, ErrInvalidTrustChain},
		{"ShouldAnswerInvalidTrustAnchorAsAServerError", ErrInvalidTrustAnchor, ErrServerError, ErrInvalidTrustAnchor},
		{"ShouldAnswerInvalidMetadataAsAServerError", ErrInvalidMetadata, ErrServerError, ErrInvalidMetadata},
		{"ShouldAnswerATrustFailureWithATransientCauseAsAServerError", ErrInvalidTrustChain.WithWrap(ErrTemporarilyUnavailable), ErrServerError, ErrInvalidTrustChain},
		{"ShouldKeepATransientFailure", ErrTemporarilyUnavailable.WithWrap(ErrInvalidTrustChain), ErrTemporarilyUnavailable, ErrTemporarilyUnavailable},
		{"ShouldKeepAnotherError", ErrInvalidRequest, ErrInvalidRequest, ErrInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newFederationFetchEnv(t, "automatic", federationFetchPath)
			env.config.OpenIDFederationJWKSFetcherStrategy = &federationFetchFailure{err: tc.err}
			env.registered.IDTokenSignedResponseAlg = "ES256"
			env.registered.IDTokenEncryptedResponseAlg = "RSA-OAEP-256"
			env.registered.IDTokenEncryptedResponseEnc = "A256GCM"

			_, _, err := env.config.JWTStrategy.Encode(t.Context(), jwt.MapClaims{"sub": "a"}, jwt.WithIDTokenClient(env.client))
			require.Error(t, err)

			err = ClientKeySetEncodeError(err)
			rfc := ErrorToRFC6749Error(err)

			assert.Equal(t, tc.expected.ErrorField, rfc.ErrorField)
			assert.Equal(t, tc.expected.DescriptionField, rfc.DescriptionField)
			assert.Equal(t, tc.expected.CodeField, rfc.CodeField)
			assert.Equal(t, hintClientKeySet, rfc.HintField)
			assert.Contains(t, rfc.DebugField, tc.cause.DescriptionField)
			assert.ErrorIs(t, err, tc.cause)
		})
	}
}

// federationFetchPublicConn reports a public remote address for a connection to the test server.
type federationFetchPublicConn struct {
	net.Conn
}

func (c *federationFetchPublicConn) RemoteAddr() (addr net.Addr) {
	return &net.TCPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 443}
}

type federationFetchFailure struct {
	err error
}

func (f *federationFetchFailure) Resolve(context.Context, string, bool) (jwks *jose.JSONWebKeySet, err error) {
	return nil, f.err
}

// federationFetchNotification returns the channel of the default notifier, which has its own HTTP client and guards it
// without exception for a Client ID Metadata Document client.
func federationFetchNotification(expected string) (channel string) {
	switch expected {
	case fetchOrdinary:
		return fetchNotifier
	case fetchDocument:
		return fetchNone
	default:
		return expected
	}
}

// federationFetchPush returns the channel of a push, which has no HTTP client for a Client ID Metadata Document client as
// such a client does not manage streams.
func federationFetchPush(expected, kind string, federation, fetcher bool) (channel string) {
	switch {
	case kind == "document":
		return fetchOrdinary
	case expected != fetchDocument:
		return expected
	case !federation:
		return fetchOrdinary
	case fetcher:
		return fetchFederation
	default:
		return fetchNone
	}
}

type federationFetchPlace struct {
	name  string
	fetch func(t *testing.T, env *federationFetchEnv) (err error)
}

func federationFetchPlaces() (places []federationFetchPlace) {
	return []federationFetchPlace{
		{"RequestURI", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.JSONWebKeysURI, env.registered.JSONWebKeys = "", env.keys(t)
			env.registered.RequestURIs = []string{env.server.URL + "/object"}

			return env.authorize(t, url.Values{consts.FormParameterRequestURI: {env.server.URL + "/object"}})
		}},
		{"RequestObjectKeys", func(t *testing.T, env *federationFetchEnv) (err error) {
			return env.authorize(t, url.Values{consts.FormParameterRequest: {env.object(t)}})
		}},
		{"ClientAssertionKeys", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.TokenEndpointAuthMethod = consts.ClientAuthMethodPrivateKeyJWT

			return env.authenticate(t, url.Values{
				consts.FormParameterClientID:            {env.registered.ID},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
				consts.FormParameterClientAssertion:     {env.sign(t, "JWT", map[string]any{"iss": env.registered.ID, "sub": env.registered.ID, "aud": federationFetchIssuer, "jti": "assertion", "exp": time.Now().Add(time.Minute).Unix()})},
			})
		}},
		{"SelfSignedKeys", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.TokenEndpointAuthMethod = consts.ClientAuthMethodSelfSignedTLSClientAuth

			return env.authenticate(t, url.Values{consts.FormParameterClientID: {env.registered.ID}})
		}},
		{"ResponseEncryptionKeys", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.IDTokenSignedResponseAlg = "ES256"
			env.registered.IDTokenEncryptedResponseAlg = "RSA-OAEP-256"
			env.registered.IDTokenEncryptedResponseEnc = "A256GCM"

			_, _, err = env.config.JWTStrategy.Encode(t.Context(), jwt.MapClaims{"sub": "a"}, jwt.WithIDTokenClient(env.client))

			return err
		}},
		{"Logout", func(t *testing.T, env *federationFetchEnv) (err error) {
			env.registered.BackChannelLogoutURI = env.server.URL + "/logout"

			results, err := env.provider.SendBackChannelLogout(t.Context(), NewBackChannelLogoutRequest("subject", "", []Client{env.client}))
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.False(t, results[0].Skipped)

			return results[0].Err
		}},
		{"Notification", func(t *testing.T, env *federationFetchEnv) (err error) {
			notifier := newBackChannelNotifierTestNotifier(env.server, env.config)

			notification := &BackChannelNotification{ClientID: env.registered.ID, Client: env.client, Endpoint: env.server.URL + "/notification", BearerToken: "token", Body: []byte(`{}`)}

			if jwt.OpenIDFederationRegistrationType(env.client) == "" && !jwt.IsClientIDMetadataDocumentClient(env.client) {
				notification.Client = nil
			}

			return notifier.NotifyBackChannelClient(t.Context(), notification)
		}},
		{"SecurityEventToken", func(t *testing.T, env *federationFetchEnv) (err error) {
			return env.provider.PushSecurityEventToken(t.Context(), env.client, SSFDelivery{EndpointURL: env.server.URL + "/events"}, "a.b.c").Err
		}},
	}
}

type federationFetchEnv struct {
	mu         sync.Mutex
	server     *httptest.Server
	config     *Config
	provider   *Fosite
	client     Client
	registered *DefaultRegisteredClient
	key        *ecdsa.PrivateKey
	cert       *x509.Certificate
	requests   []string
	channels   []string
	redirect   bool
}

func newFederationFetchEnv(t *testing.T, kind, id string) (env *federationFetchEnv) {
	t.Helper()

	env = &federationFetchEnv{client: newFederationFetchClient(kind, id), key: gen.MustES256Key(), cert: gen.MustCertificate(gen.CertificateOptions{})}

	env.registered = env.client.(interface {
		registered() *DefaultRegisteredClient
	}).registered()

	env.server = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { env.serve(t, rw, r) }))
	t.Cleanup(env.server.Close)

	env.registered.JSONWebKeysURI = env.server.URL + "/jwks"

	env.config = &Config{
		Issuer:                         federationFetchIssuer,
		DisableSpecialUseAddressGuard:  true,
		MTLSEnabled:                    true,
		HTTPClient:                     env.httpClient(fetchOrdinary),
		JWKSFetcherStrategy:            NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(env.httpClient(fetchOrdinary))),
		BackChannelLogoutTokenStrategy: &federationFetchLogoutStrategy{},
		SSF:                            &SSFConfig{EndpointValidator: federationFetchValidator{}},
	}

	env.config.JWTStrategy = &jwt.DefaultStrategy{Config: env.config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: env.key, KeyID: "op", Use: "sig", Algorithm: "ES256"}}})}

	env.provider = &Fosite{Store: &federationFetchStore{client: env.client}, Config: env.config}

	return env
}

func (e *federationFetchEnv) serve(t *testing.T, rw http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.requests = append(e.requests, r.URL.Path)
	e.mu.Unlock()

	if e.redirect && r.URL.Path != "/elsewhere" {
		http.Redirect(rw, r, "/elsewhere", http.StatusTemporaryRedirect)

		return
	}

	switch r.URL.Path {
	case "/jwks":
		assert.NoError(t, json.NewEncoder(rw).Encode(e.keys(t)))
	case "/object":
		_, _ = rw.Write([]byte(e.object(t)))
	case "/events":
		rw.WriteHeader(http.StatusAccepted)
	default:
		rw.WriteHeader(http.StatusOK)
	}
}

func (e *federationFetchEnv) httpClient(channel string) (hc *retryablehttp.Client) {
	hc = retryablehttp.NewClient()
	hc.Logger = nil
	hc.RetryMax = 0
	hc.HTTPClient = &http.Client{Transport: federationFetchTransport(func(r *http.Request) (*http.Response, error) {
		e.mu.Lock()
		e.channels = append(e.channels, channel)
		e.mu.Unlock()

		return e.server.Client().Transport.RoundTrip(r)
	})}

	return hc
}

func (e *federationFetchEnv) channel() (channel string) {
	switch {
	case len(e.channels) != 0:
		return strings.Join(e.channels, ",")
	case len(e.requests) != 0:
		return fetchNotifier
	default:
		return fetchNone
	}
}

func (e *federationFetchEnv) keys(t *testing.T) (jwks *jose.JSONWebKeySet) {
	t.Helper()

	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: e.key.Public(), KeyID: "sig", Use: "sig", Algorithm: "ES256"},
		{Key: federationFetchEncryptionKey().Public(), KeyID: "enc", Use: "enc", Algorithm: "RSA-OAEP-256"},
		{Key: e.cert.PublicKey, KeyID: "tls", Certificates: []*x509.Certificate{e.cert}},
	}}
}

func (e *federationFetchEnv) sign(t *testing.T, typ string, claims map[string]any) (compact string) {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: e.key, KeyID: "sig"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func (e *federationFetchEnv) object(t *testing.T) (compact string) {
	t.Helper()

	return e.sign(t, "oauth-authz-req+jwt", map[string]any{
		"iss": e.registered.ID, "aud": federationFetchIssuer, "client_id": e.registered.ID, "jti": "object", "exp": time.Now().Add(time.Minute).Unix(),
		"response_type": "code", "scope": "openid", "redirect_uri": "https://client.example.com/cb", "state": "some-state-some-state",
	})
}

func (e *federationFetchEnv) authorize(t *testing.T, form url.Values) (err error) {
	t.Helper()

	for name, value := range map[string]string{consts.FormParameterClientID: e.registered.ID, consts.FormParameterResponseType: "code", consts.FormParameterScope: "openid", consts.FormParameterRedirectURI: "https://client.example.com/cb"} {
		form.Set(name, value)
	}

	_, err = e.provider.NewAuthorizeRequest(t.Context(), &http.Request{Header: http.Header{}, Method: http.MethodGet, URL: &url.URL{RawQuery: form.Encode()}})

	return err
}

func (e *federationFetchEnv) authenticate(t *testing.T, form url.Values) (err error) {
	t.Helper()

	r := &http.Request{Header: http.Header{}, Method: http.MethodPost, PostForm: form, Form: form, TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{e.cert}}}

	_, _, err = (&DefaultClientAuthenticationStrategy{Store: &federationFetchStore{client: e.client}, Config: e.config}).AuthenticateClient(t.Context(), r, form, &TokenEndpointClientAuthStrategy{})

	return err
}

func federationFetchDebug(err error) (debug string) {
	return fmt.Sprintf("%v %v", err, ErrorToDebugRFC6749Error(err))
}

var federationFetchEncryptionKey = sync.OnceValue(gen.MustRSAKey)

type federationFetchTransport func(r *http.Request) (response *http.Response, err error)

func (f federationFetchTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	return f(r)
}

func newFederationFetchClient(kind, id string) (client Client) {
	registered := &federationFetchClient{DefaultRegisteredClient: &DefaultRegisteredClient{DefaultClient: &DefaultClient{
		ID: id, RedirectURIs: []string{"https://client.example.com/cb"}, ResponseTypes: []string{"code"}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
	}}}

	switch kind {
	case "":
		return registered
	case "document":
		return &federationFetchDocumentClient{federationFetchClient: registered}
	default:
		return &federationFetchRegisteredClient{federationFetchClient: registered, registration: kind}
	}
}

type federationFetchClient struct {
	*DefaultRegisteredClient
}

func (c *federationFetchClient) registered() (client *DefaultRegisteredClient) {
	return c.DefaultRegisteredClient
}

type federationFetchDocumentClient struct {
	*federationFetchClient
}

func (c *federationFetchDocumentClient) IsClientIDMetadataDocumentClient() (is bool) { return true }

type federationFetchRegisteredClient struct {
	*federationFetchClient

	registration string
}

func (c *federationFetchRegisteredClient) GetOpenIDFederationRegistrationType() (registration string) {
	return c.registration
}

type federationFetchResolver struct{}

func (r *federationFetchResolver) ResolveOpenIDFederationClient(context.Context, string) (client Client, err error) {
	return nil, ErrNotFound
}

type federationFetchStore struct {
	Storage

	client Client
}

func (s *federationFetchStore) GetClient(context.Context, string) (client Client, err error) {
	return s.client, nil
}

func (s *federationFetchStore) ClientAssertionJWTValid(context.Context, string, string) (err error) {
	return nil
}

func (s *federationFetchStore) SetClientAssertionJWT(context.Context, string, string, time.Time) (err error) {
	return nil
}

type federationFetchLogoutStrategy struct{}

func (s *federationFetchLogoutStrategy) GenerateBackChannelLogoutToken(context.Context, Client, time.Duration, string, string, []string, map[string]any) (token string, err error) {
	return "token", nil
}

type federationFetchValidator struct{}

func (federationFetchValidator) ValidateSSFEndpoint(context.Context, Client, *url.URL) (err error) {
	return nil
}
