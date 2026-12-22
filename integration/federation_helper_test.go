// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/oidfed"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

const (
	federationOP           = "https://op.example"
	federationAnchor       = "https://anchor.example"
	federationIntermediate = "https://intermediate.example"
	federationRP           = "https://rp.example"

	federationHostAnchor       = "anchor.example"
	federationHostIntermediate = "intermediate.example"
	federationHostRP           = "rp.example"

	federationCallback = federationRP + "/callback"
	federationSubject  = "peter"
	federationKeyID    = "rp"

	federationVerifier = "somechallengesomechallengesomechallengesomechallengesomechallengesomechallenge"

	// The names of the HTTP clients of the provider in what federationEnv.fetched returns.
	federationFetcherStatements   = "statements"
	federationFetcherRegistration = "registration"
	federationFetcherRequest      = "request"
	federationFetcherJWKS         = "jwks"
	federationFetcherOrdinary     = "ordinary"
)

type federationStore interface {
	oauth2.Storage
	oauth2.OpenIDFederationStorage
	oauth2.ClientIDMetadataDocumentStorage
}

func federationStores() map[string]func() federationStore {
	return map[string]func() federationStore{
		"MemoryStore":          func() federationStore { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() federationStore { return storage.NewHydratingMemoryStore() },
	}
}

func forEachFederationStore(t *testing.T, test func(t *testing.T, store func() federationStore)) {
	t.Helper()

	for name, store := range federationStores() {
		t.Run(name, func(t *testing.T) { test(t, store) })
	}
}

// federationEnv is a provider with Automatic Registration which is reached over TLS, and a federation of a Trust
// Anchor, an Intermediate Entity, the provider and a Relying Party. The federation, and with it the registrations of
// the provider, has the clock of federationtest. Every other time of the provider is that of the system.
type federationEnv struct {
	t *testing.T

	provider   *httptest.Server
	federation *federationtest.Federation
	rp         *federationtest.Entity
	rpKey      *jose.JSONWebKey

	store        federationStore
	config       *oauth2.Config
	server       oauth2.Provider
	anchor       *federationtest.Entity
	intermediate *federationtest.Entity
	agent        *http.Client

	sequence int

	mu       sync.Mutex
	requests map[string]int
}

type federationOption func(env *federationEnv, config *oauth2.Config, resolver *oidfed.Config)

func newFederationEnv(t *testing.T, store federationStore, options ...federationOption) (env *federationEnv) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	env = &federationEnv{
		t:          t,
		federation: federationtest.New(t),
		rpKey:      &jose.JSONWebKey{Key: private, KeyID: federationKeyID, Algorithm: string(jose.ES256), Use: consts.JSONWebTokenUseSignature},
		store:      store,
		requests:   map[string]int{},
	}

	env.anchor = env.federation.AddEntity(federationAnchor)
	env.intermediate = env.federation.AddEntity(federationIntermediate, federationAnchor)
	env.rp = env.federation.AddEntity(federationRP, federationIntermediate)
	env.setMetadata(nil)

	env.config = &oauth2.Config{
		Issuer:       federationOP,
		GlobalSecret: []byte("some-secret-thats-random-some-secret-thats-random-"),
		EnforcePKCE:  true,
		MTLSEnabled:  true,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization:              federationOP + "/auth",
			Token:                      federationOP + tokenRelativePath,
			JWKS:                       federationOP + "/jwks.json",
			PushedAuthorizationRequest: federationOP + "/par",
		},

		HTTPClient:          env.client(federationFetcherOrdinary),
		JWKSFetcherStrategy: oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(env.client(federationFetcherOrdinary))),

		OpenIDFederationClientRegistrationTypes: []string{oauth2.OpenIDFederationRegistrationTypeAutomatic},
		OpenIDFederationHTTPClient:              env.client(federationFetcherRequest),
		OpenIDFederationJWKSFetcherStrategy:     oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(env.client(federationFetcherJWKS))),
		OpenIDFederationReservedIdentifiers:     []string{federationAnchor, federationIntermediate},
	}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: env.client(federationFetcherStatements)},
		TrustAnchors: []federation.TrustAnchor{env.anchor.TrustAnchor()},
		Options:      env.federation.Options(),
	})
	require.NoError(t, err)

	resolver := oidfed.Config{
		Storage:         store,
		Chains:          chains,
		Issuer:          federationOP,
		HTTPClient:      env.client(federationFetcherRegistration),
		ValidatorConfig: env.config,
		Scopes:          []string{consts.ScopeOpenID, consts.ScopeOffline},
	}

	for _, option := range options {
		option(env, env.config, &resolver)
	}

	env.config.OpenIDFederationClientResolver, err = oidfed.NewResolver(resolver)
	require.NoError(t, err)

	env.serve()

	return env
}

func (e *federationEnv) serve() {
	e.t.Helper()

	strategy := &jwt.DefaultStrategy{Config: e.config, Issuer: jwt.NewDefaultIssuerRS256Unverified(defaultRSAKey)}

	e.server = compose.Compose(e.config, e.store,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2HMACStrategy(e.config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(func(context.Context) (any, error) { return defaultRSAKey, nil }, strategy, e.config),
			Strategy:                   strategy,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2PKCEFactory,
		compose.PushedAuthorizeHandlerFactory,
		compose.RFC8705Factory,
	)

	session := func() oauth2.Session { return newIDSession(&jwt.IDTokenClaims{Subject: federationSubject}) }

	router := http.NewServeMux()

	router.HandleFunc("/auth", func(rw http.ResponseWriter, r *http.Request) { authEndpointHandler(e.t, e.server, session())(rw, r) })
	router.HandleFunc("/par", func(rw http.ResponseWriter, r *http.Request) {
		pushedAuthorizeRequestHandler(e.t, e.server, session())(rw, r)
	})
	router.HandleFunc(tokenRelativePath, tokenEndpointSessionHandler(e.server, func() oauth2.Session { return newDefaultSession() }))

	// The resource owner is not signed in: the request is validated before the login page is shown, which has the form of
	// the request to go on with.
	router.HandleFunc("/login", func(rw http.ResponseWriter, r *http.Request) {
		requester, err := e.server.NewAuthorizeRequest(r.Context(), r)
		if err != nil {
			e.server.WriteAuthorizeError(r.Context(), rw, requester, err)

			return
		}

		_ = json.NewEncoder(rw).Encode(map[string]string{"form": requester.GetRequestForm().Encode()})
	})

	e.provider = httptest.NewUnstartedServer(router)
	e.provider.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	e.provider.StartTLS()
	e.t.Cleanup(e.provider.Close)

	e.agent = e.newAgent()
}

// publish adds the provider to the federation, with the Entity Configuration which it builds from its own metadata.
func (e *federationEnv) publish() (op *entity.Entity) {
	e.t.Helper()

	_, err := e.server.NewOpenIDConnectProviderMetadata(e.t.Context())
	require.NoError(e.t, err)

	op, err = entity.New(entity.Config{
		EntityID:       federationOP,
		Signer:         e.federation.AddEntity(federationOP, federationAnchor).Signer(),
		AuthorityHints: func(context.Context) ([]string, error) { return []string{federationAnchor}, nil },
		Metadata:       oidfed.EntityMetadata(e.server.NewOpenIDConnectProviderMetadata, map[string]any{"organization_name": "Example"}),
		Options:        e.federation.Options(),
	})
	require.NoError(e.t, err)

	router := http.NewServeMux()
	router.HandleFunc(federation.WellKnownPath, op.ServeEntityConfiguration)

	e.federation.Handle("op.example", router)

	return op
}

func (e *federationEnv) newAgent(certificates ...tls.Certificate) (agent *http.Client) {
	transport := e.provider.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = certificates

	e.t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// client returns an HTTP client of the federation whose requests fetched returns with the name of the fetcher.
func (e *federationEnv) client(fetcher string) (client *retryablehttp.Client) {
	client = e.federation.HTTPClient()

	next := client.HTTPClient.Transport

	client.HTTPClient.Transport = federationTransport(func(r *http.Request) (*http.Response, error) {
		e.mu.Lock()
		e.requests[fetcher+" "+r.URL.String()]++
		e.mu.Unlock()

		return next.RoundTrip(r)
	})

	return client
}

// fetched returns the number of requests for each fetcher and URL, and checks that the federation received no other.
func (e *federationEnv) fetched() (requests map[string]int) {
	e.t.Helper()

	e.mu.Lock()
	defer e.mu.Unlock()

	total := 0

	for _, count := range e.requests {
		total += count
	}

	require.Equal(e.t, total, e.federation.Requests(""))

	return maps.Clone(e.requests)
}

// resolutions returns what fetched returns after the number of discoveries of the Trust Chain of the Relying Party.
func (e *federationEnv) resolutions(count int) (requests map[string]int) {
	return map[string]int{
		federationFetcherStatements + " " + e.rp.ID() + federation.WellKnownPath:                                                            count,
		federationFetcherStatements + " " + federationIntermediate + federation.WellKnownPath:                                               count,
		federationFetcherStatements + " " + federationAnchor + federation.WellKnownPath:                                                     count,
		federationFetcherStatements + " " + federationIntermediate + federationtest.FetchPath + "?sub=" + url.QueryEscape(e.rp.ID()):        count,
		federationFetcherStatements + " " + federationAnchor + federationtest.FetchPath + "?sub=" + url.QueryEscape(federationIntermediate): count,
	}
}

// setMetadata sets the metadata of the Relying Party, with a nil value for a parameter which is absent.
func (e *federationEnv) setMetadata(parameters map[string]any) {
	metadata := map[string]any{
		"client_name":                "Example",
		"client_registration_types":  []string{oauth2.OpenIDFederationRegistrationTypeAutomatic},
		"redirect_uris":              []string{federationCallback},
		"grant_types":                []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		"response_types":             []string{consts.ResponseTypeAuthorizationCodeFlow},
		"token_endpoint_auth_method": consts.ClientAuthMethodPrivateKeyJWT,
		"scope":                      "openid offline",
		"jwks":                       e.jwks(),
	}

	e.rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: federationMembers(metadata, parameters)})
}

func (e *federationEnv) jwks() (jwks *jose.JSONWebKeySet) {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{e.rpKey.Public()}}
}

// parameters returns the parameters of an authorization request of the Relying Party.
func (e *federationEnv) parameters() (parameters url.Values) {
	challenge := sha256.Sum256([]byte(federationVerifier))

	return url.Values{
		consts.FormParameterClientID:            {e.rp.ID()},
		consts.FormParameterResponseType:        {consts.ResponseTypeAuthorizationCodeFlow},
		consts.FormParameterRedirectURI:         {federationCallback},
		consts.FormParameterScope:               {"openid offline"},
		consts.FormParameterState:               {testState},
		consts.FormParameterNonce:               {testState},
		consts.FormParameterCodeChallenge:       {base64.RawURLEncoding.EncodeToString(challenge[:])},
		consts.FormParameterCodeChallengeMethod: {"S256"},
	}
}

// requestObject returns a Request Object of the Relying Party. A nil claim or header parameter is absent.
func (e *federationEnv) requestObject(claims map[string]any, header map[string]any) (object string) {
	e.t.Helper()

	all := e.registeredClaims(federationOP)

	delete(all, consts.ClaimSubject)

	for name, values := range e.parameters() {
		all[name] = values[0]
	}

	return e.sign(federationMembers(all, claims), federationMembers(map[string]any{"typ": "oauth-authz-req+jwt"}, header))
}

// clientAssertion returns a new client assertion of the Relying Party.
func (e *federationEnv) clientAssertion(aud string) (assertion string) {
	e.t.Helper()

	return e.sign(e.registeredClaims(aud), map[string]any{"typ": "JWT"})
}

func (e *federationEnv) registeredClaims(aud string) (claims map[string]any) {
	e.sequence++

	now := time.Now()

	return map[string]any{
		consts.ClaimIssuer:         e.rp.ID(),
		consts.ClaimSubject:        e.rp.ID(),
		consts.ClaimAudience:       aud,
		consts.ClaimJWTID:          fmt.Sprintf("jti-%d", e.sequence),
		consts.ClaimIssuedAt:       now.Unix(),
		consts.ClaimExpirationTime: now.Add(time.Minute).Unix(),
	}
}

func (e *federationEnv) sign(claims, header map[string]any) (compact string) {
	e.t.Helper()

	options := &jose.SignerOptions{}

	for name, value := range header {
		options = options.WithHeader(jose.HeaderKey(name), value)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: e.rpKey.Key, KeyID: e.rpKey.KeyID}}, options)
	require.NoError(e.t, err)

	payload, err := json.Marshal(claims)
	require.NoError(e.t, err)

	signed, err := signer.Sign(payload)
	require.NoError(e.t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(e.t, err)

	return compact
}

// authenticated returns the form with a client assertion whose audience is the issuer.
func (e *federationEnv) authenticated(form url.Values) (out url.Values) {
	e.t.Helper()

	return e.asserted(form, e.clientAssertion(federationOP))
}

func (e *federationEnv) asserted(form url.Values, assertion string) (out url.Values) {
	out = maps.Clone(form)

	out.Set(consts.FormParameterClientAssertionType, consts.ClientAssertionTypeJWTBearer)
	out.Set(consts.FormParameterClientAssertion, assertion)

	return out
}

// federationResponse is a response of the provider, with the redirect URI of a redirection.
type federationResponse struct {
	status   int
	location string
	query    url.Values
	body     map[string]any
	raw      string
}

func (r *federationResponse) text(name string) (value string) {
	value, _ = r.body[name].(string)

	return value
}

func (e *federationEnv) get(path string, form url.Values) (response *federationResponse) {
	e.t.Helper()

	return e.send(http.MethodGet, path+"?"+form.Encode(), nil)
}

func (e *federationEnv) post(path string, form url.Values) (response *federationResponse) {
	e.t.Helper()

	return e.send(http.MethodPost, path, form)
}

func (e *federationEnv) send(method, path string, form url.Values) (response *federationResponse) {
	e.t.Helper()

	request, err := http.NewRequestWithContext(e.t.Context(), method, e.provider.URL+path, strings.NewReader(form.Encode()))
	require.NoError(e.t, err)

	if form != nil {
		request.Header.Set(consts.HeaderContentType, "application/x-www-form-urlencoded")
	}

	received, err := e.agent.Do(request)
	require.NoError(e.t, err)

	defer received.Body.Close()

	data, err := io.ReadAll(received.Body)
	require.NoError(e.t, err)

	response = &federationResponse{status: received.StatusCode, location: received.Header.Get(consts.HeaderLocation), raw: string(data)}

	if response.location != "" {
		location, err := url.Parse(response.location)
		require.NoError(e.t, err)

		response.location, _, _ = strings.Cut(response.location, "?")
		response.query = location.Query()

		return response
	}

	require.NoError(e.t, json.Unmarshal(data, &response.body), "Got body: %s", data)

	return response
}

// byValue returns the parameters of an authorization request with the Request Object.
func (e *federationEnv) byValue(object string) (form url.Values) {
	return url.Values{consts.FormParameterClientID: {e.rp.ID()}, consts.FormParameterRequest: {object}}
}

// pushed returns the parameters of an authorization request with the 'request_uri' of a pushed one.
func (e *federationEnv) pushed(form url.Values) (parameters url.Values) {
	e.t.Helper()

	response := e.post("/par", form)
	require.Equal(e.t, http.StatusCreated, response.status, response.raw)
	require.NotEmpty(e.t, response.text(consts.FormParameterRequestURI))

	return url.Values{consts.FormParameterClientID: {e.rp.ID()}, consts.FormParameterRequestURI: {response.text(consts.FormParameterRequestURI)}}
}

// login returns the form which the login page goes on with after the authorization request.
func (e *federationEnv) login(form url.Values) (request url.Values) {
	e.t.Helper()

	response := e.get("/login", form)
	require.Equal(e.t, http.StatusOK, response.status, response.raw)

	request, err := url.ParseQuery(response.text("form"))
	require.NoError(e.t, err)
	require.NotEmpty(e.t, request)

	return request
}

// code returns the authorization code of the response to the authorization request.
func (e *federationEnv) code(form url.Values) (code string) {
	e.t.Helper()

	response := e.get("/auth", form)

	require.Equal(e.t, http.StatusSeeOther, response.status, response.raw)
	require.Equal(e.t, federationCallback, response.location)
	require.NotEmpty(e.t, response.query.Get(consts.FormParameterAuthorizationCode), response.query)
	require.Equal(e.t, testState, response.query.Get(consts.FormParameterState))
	require.Equal(e.t, federationOP, response.query.Get(consts.FormParameterIssuer))

	return response.query.Get(consts.FormParameterAuthorizationCode)
}

func (e *federationEnv) exchange(code string) (form url.Values) {
	return url.Values{
		consts.FormParameterGrantType:         {consts.GrantTypeAuthorizationCode},
		consts.FormParameterClientID:          {e.rp.ID()},
		consts.FormParameterAuthorizationCode: {code},
		consts.FormParameterRedirectURI:       {federationCallback},
		consts.FormParameterCodeVerifier:      {federationVerifier},
	}
}

func (e *federationEnv) refresh(token string) (form url.Values) {
	return url.Values{
		consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
		consts.FormParameterClientID:     {e.rp.ID()},
		consts.FormParameterRefreshToken: {token},
	}
}

// tokens returns the successful response of the token endpoint to the form.
func (e *federationEnv) tokens(form url.Values) (response *federationResponse) {
	e.t.Helper()

	response = e.post(tokenRelativePath, form)
	require.Equal(e.t, http.StatusOK, response.status, response.raw)
	require.NotEmpty(e.t, response.text("access_token"))

	return response
}

type federationTransport func(r *http.Request) (response *http.Response, err error)

func (f federationTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	return f(r)
}

func federationMembers(members, changes map[string]any) (out map[string]any) {
	out = maps.Clone(members)

	maps.Copy(out, changes)
	maps.DeleteFunc(out, func(_ string, value any) bool { return value == nil })

	return out
}
