// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/par"
	"authelia.com/provider/oauth2/storage"
)

func TestAuthorizeRequestOfAutomaticRegistration(t *testing.T) {
	stores := map[string]func() oauth2.Storage{
		"MemoryStore":          func() oauth2.Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
	}

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			testAuthorizeRequestOfAutomaticRegistration(t, store)
		})
	}
}

func testAuthorizeRequestOfAutomaticRegistration(t *testing.T, store func() oauth2.Storage) {
	static := func(e *testEnv) { e.config.RequireTrustChain = true }

	t.Run("ShouldDiscoverTheClientAndIssueOneCodeAfterALogin", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store())
		object := e.object(t, nil, nil)

		requester, err := e.authorize(object)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testCallback, requester.GetRedirectURI().String())
		assert.Equal(t, testRP, requester.GetClient().GetID())

		requester, err = e.authorize(object)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		session := &oauth2.DefaultSession{Subject: "a"}

		responder, err := e.server.NewAuthorizeResponse(t.Context(), requester, session)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.NotEmpty(t, responder.GetCode())

		_, err = e.authorize(object)
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)

		responder, err = e.server.NewAuthorizeResponse(t.Context(), requester, session)
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Nil(t, responder)
	})

	t.Run("ShouldRegisterFromTheTrustChainOfTheHeader", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static)

		requester, err := e.authorize(e.object(t, nil, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		assert.Nil(t, requester.GetRedirectURI())

		_, err = e.authorize(e.object(t, map[string]any{"trust_chain": e.rp.Chain(testA), "peer_trust_chain": e.op.Chain(testA)}, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, 1, e.f.Requests(testHostRP))
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)
	})

	t.Run("ShouldRegisterFromTheTrustChainOfTheClaim", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static)

		_, err := e.authorize(e.object(t, nil, map[string]any{"trust_chain": e.rp.Chain(testA)}))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldRegisterAPushedRequestFromTheTrustChain", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static)

		_, err := e.push(t, e.object(t, nil, nil))
		require.Error(t, err)

		_, err = e.push(t, e.object(t, map[string]any{"trust_chain": e.rp.Chain(testA)}, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldRefuseAPeerTrustChainOfAnotherEntity", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store())

		requester, err := e.authorize(e.object(t, map[string]any{"peer_trust_chain": e.rp.Chain(testA)}, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)
		assert.Nil(t, requester.GetRedirectURI())
	})

	// The hint which could not be read is not ignored: the registration which is stored does not serve the request.
	t.Run("ShouldRefuseAPeerTrustChainWhichIsNotAnArrayOfStatements", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store())

		_, err := e.authorize(e.object(t, nil, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		for _, peer := range []any{"", e.op.Chain(testA)[0], []string{}, []any{e.op.Chain(testA)[0], 1}, map[string]any{}} {
			requester, err := e.authorize(e.object(t, map[string]any{"peer_trust_chain": peer}, nil))
			require.ErrorIs(t, err, oauth2.ErrInvalidClient)
			assert.Nil(t, requester.GetRedirectURI())

			_, err = e.push(t, e.object(t, map[string]any{"trust_chain": e.rp.Chain(testA), "peer_trust_chain": peer}, nil))
			require.ErrorIs(t, err, oauth2.ErrInvalidTrustChain)
		}

		_, err = e.authorize(e.object(t, map[string]any{"trust_chain": "not a chain"}, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})

	// Each statement is within the 65536 bytes which package federation accepts, and the header has two Trust Chains.
	t.Run("ShouldRegisterFromStatementsWhichAreLarge", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static, func(e *testEnv) {
			for _, entity := range []*federationtest.Entity{e.rp, e.op, e.a} {
				entity.SetClaim("large", strings.Repeat("a", 44<<10))
			}
		})

		e.provider.AuthorizeRequestMaxLength, e.provider.PushedAuthorizeRequestMaxLength, e.provider.RequestObjectMaxLength = 1<<20, 1<<20, 1<<20

		header := map[string]any{"trust_chain": e.rp.Chain(testA), "peer_trust_chain": e.op.Chain(testA)}

		for _, statement := range []string{e.rp.Chain(testA)[0], e.op.Chain(testA)[0], e.a.Configuration()} {
			require.Greater(t, len(statement), 56<<10)
			require.LessOrEqual(t, len(statement), 64<<10)
		}

		_, err := e.push(t, e.object(t, header, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)

		_, err = e.authorize(e.object(t, header, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})

	t.Run("ShouldRefuseAnObjectOfAStrangerWithTheTrustChain", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static)

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		e.private = key

		requester, err := e.authorize(e.object(t, map[string]any{"trust_chain": e.rp.Chain(testA)}, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Nil(t, requester.GetRedirectURI())
	})

	// The bound of the hint is the length of the longest Trust Chain which package federation accepts.
	t.Run("ShouldRegisterFromTheLongestTrustChain", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), static, func(e *testEnv) {
			superior := testA

			for i := range 10 {
				id := fmt.Sprintf("https://im%d.example", i)

				e.f.AddEntity(id, superior)

				superior = id
			}

			e.rp = e.f.AddEntity("https://deep.example", superior)

			config := federation.ChainResolverConfig{
				Fetcher:       &federation.HTTPFetcher{Client: e.f.HTTPClient()},
				Options:       e.f.Options(),
				TrustAnchors:  []federation.TrustAnchor{e.a.TrustAnchor()},
				MaxPathLength: 10,
			}

			var err error

			e.config.Chains, err = federation.NewChainResolver(config)
			require.NoError(t, err)
		})

		chain := e.rp.Chain(testA)
		require.Len(t, chain, 13)

		e.provider.AuthorizeRequestMaxLength = 32 << 10

		_, err := e.authorize(e.object(t, map[string]any{"trust_chain": chain}, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
	})
}

func TestClientAuthenticationOfAutomaticRegistration(t *testing.T) {
	stores := map[string]func() oauth2.Storage{
		"MemoryStore":          func() oauth2.Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
	}

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			testClientAuthenticationOfAutomaticRegistration(t, store)
		})
	}
}

func testClientAuthenticationOfAutomaticRegistration(t *testing.T, store func() oauth2.Storage) {
	t.Run("ShouldPushAndExchangeTheCodeWithPrivateKeyJWT", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store())
		e.provider.DisableClientAssertionIssuerAudience = true
		e.provider.EndpointURLs = oauth2.EndpointURLs{Token: testOP + "/token", PushedAuthorizationRequest: testOP + "/par"}
		e.provider.PushedAuthorizeEndpointHandlers = oauth2.PushedAuthorizeEndpointHandlers{&par.PushedAuthorizeHandler{Storage: e.server.Store, Config: e.provider}}
		e.provider.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{e.provider.AuthorizeEndpointHandlers[0].(oauth2.TokenEndpointHandler)}

		request := url.Values{"client_id": {testRP}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {testCallback}, "state": {"a-state-of-some-length"}}

		_, err := e.send(e.server.NewPushedAuthorizeRequest, e.authenticated(t, request, testOP+"/par"))
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		pushed, err := e.send(e.server.NewPushedAuthorizeRequest, e.authenticated(t, request, testOP))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testA, e.record(t, testRP).TrustAnchor)

		session := &oauth2.DefaultSession{Subject: "a"}

		stored, err := e.server.NewPushedAuthorizeResponse(t.Context(), pushed, session)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		requester, err := e.send(e.server.NewAuthorizeRequest, url.Values{"client_id": {testRP}, "request_uri": {stored.GetRequestURI()}})
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		requester.GrantScope("openid")

		responder, err := e.server.NewAuthorizeResponse(t.Context(), requester, session)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		exchange := url.Values{"client_id": {testRP}, "grant_type": {"authorization_code"}, "code": {responder.GetCode()}, "redirect_uri": {testCallback}}

		_, err = e.exchange(e.authenticated(t, exchange, testOP+"/token"))
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		_, err = e.exchange(exchange)
		require.ErrorIs(t, err, oauth2.ErrInvalidClient)

		access, err := e.exchange(e.authenticated(t, exchange, testOP))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testRP, access.GetClient().GetID())
		assert.Equal(t, "private_key_jwt", oauth2.GetClientAuthenticationMethod(access))

		tokens, err := e.server.NewAccessResponse(t.Context(), access)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.NotEmpty(t, tokens.GetAccessToken())
	})

	// Section 12.1.3.
	t.Run("ShouldAnswerTheReasonOnlyToAPushedRequest", func(t *testing.T) {
		testCases := []struct {
			name   string
			mutate func(e *testEnv)
			pushed *oauth2.RFC6749Error
			other  *oauth2.RFC6749Error
		}{
			{"UntrustedEntity", func(e *testEnv) { e.refuse = errors.New("refused at https://10.0.0.1") }, oauth2.ErrInvalidTrustChain, oauth2.ErrInvalidClient},
			{"MetadataWithASecret", func(e *testEnv) { e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"}) }, oauth2.ErrInvalidMetadata, oauth2.ErrInvalidClient},
			{"UnavailablePolicy", func(e *testEnv) { e.refuse = oauth2.ErrTemporarilyUnavailable.WithDebug("https://10.0.0.1") }, oauth2.ErrTemporarilyUnavailable, oauth2.ErrTemporarilyUnavailable},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e := newAuthorizeTestEnv(t, store())
				tc.mutate(e.testEnv)
				e.provider.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{e.provider.AuthorizeEndpointHandlers[0].(oauth2.TokenEndpointHandler)}

				requester, err := e.send(e.server.NewPushedAuthorizeRequest, e.authenticated(t, url.Values{"client_id": {testRP}}, testOP))
				require.ErrorIs(t, err, tc.pushed)

				rw := httptest.NewRecorder()
				e.server.WritePushedAuthorizeError(t.Context(), rw, requester, err)
				assert.Equal(t, tc.pushed.CodeField, rw.Code)
				assert.Contains(t, rw.Body.String(), tc.pushed.ErrorField)
				assert.NotContains(t, rw.Body.String(), "10.0.0.1")

				_, err = e.exchange(e.authenticated(t, url.Values{"client_id": {testRP}, "grant_type": {"authorization_code"}, "code": {"a"}}, testOP))
				assert.True(t, oauth2.IsOutermostError(err, tc.other), "%+v", err)
			})
		}
	})
}

type authorizeTestEnv struct {
	*testEnv

	private *ecdsa.PrivateKey
	server  *oauth2.Fosite
	objects int
}

func newAuthorizeTestEnv(t *testing.T, store oauth2.Storage, mutate ...func(e *testEnv)) (e *authorizeTestEnv) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	e = &authorizeTestEnv{testEnv: newTestEnv(t, mutate...), private: private}

	e.key = jose.JSONWebKey{Key: private.Public(), KeyID: "rp", Use: "sig"}
	e.setMetadata(nil)

	e.provider.OpenIDFederationClientResolver = e.resolver
	e.provider.GlobalSecret = []byte("a-secret-of-thirty-two-characters")
	e.server = &oauth2.Fosite{Store: store, Config: e.provider}

	strategy := hoauth2.NewHMACCoreStrategy(e.provider, "")

	e.provider.AuthorizeEndpointHandlers = oauth2.AuthorizeEndpointHandlers{&hoauth2.AuthorizeExplicitGrantHandler{
		AccessTokenStrategy:    strategy,
		RefreshTokenStrategy:   strategy,
		AuthorizeCodeStrategy:  strategy,
		CoreStorage:            store.(hoauth2.CoreStorage),
		TokenRevocationStorage: store.(hoauth2.TokenRevocationStorage),
		Config:                 e.provider,
	}}

	return e
}

func (e *authorizeTestEnv) sign(t *testing.T, header, claims map[string]any) (compact string) {
	t.Helper()

	options := &jose.SignerOptions{}

	for name, value := range header {
		options = options.WithHeader(jose.HeaderKey(name), value)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: e.private, KeyID: "rp"}}, options)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func (e *authorizeTestEnv) object(t *testing.T, header, claims map[string]any) (compact string) {
	t.Helper()

	e.objects++

	members := map[string]any{"typ": "oauth-authz-req+jwt"}

	for name, value := range header {
		members[name] = value
	}

	all := map[string]any{
		"iss":           e.rp.ID(),
		"client_id":     e.rp.ID(),
		"aud":           testOP,
		"jti":           fmt.Sprintf("object-%d", e.objects),
		"exp":           time.Now().Add(time.Minute).Unix(),
		"response_type": "code",
		"scope":         "openid",
		"redirect_uri":  testCallback,
		"state":         "a-state-of-some-length",
	}

	for name, value := range claims {
		all[name] = value
	}

	return e.sign(t, members, all)
}

func (e *authorizeTestEnv) authorize(object string) (requester oauth2.AuthorizeRequester, err error) {
	return e.send(e.server.NewAuthorizeRequest, url.Values{"client_id": {e.rp.ID()}, "request": {object}})
}

func (e *authorizeTestEnv) push(t *testing.T, object string) (requester oauth2.AuthorizeRequester, err error) {
	t.Helper()

	e.objects++

	assertion := e.sign(t, map[string]any{"typ": "JWT"}, map[string]any{
		"iss": e.rp.ID(),
		"sub": e.rp.ID(),
		"aud": testOP,
		"jti": fmt.Sprintf("assertion-%d", e.objects),
		"exp": time.Now().Add(time.Minute).Unix(),
	})

	return e.send(e.server.NewPushedAuthorizeRequest, url.Values{
		"client_id":             {e.rp.ID()},
		"request":               {object},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	})
}

func (e *authorizeTestEnv) authenticated(t *testing.T, form url.Values, audience string) (out url.Values) {
	t.Helper()

	e.objects++

	out = maps.Clone(form)

	out.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	out.Set("client_assertion", e.sign(t, map[string]any{"typ": "JWT"}, map[string]any{
		"iss": e.rp.ID(),
		"sub": e.rp.ID(),
		"aud": audience,
		"jti": fmt.Sprintf("assertion-%d", e.objects),
		"exp": time.Now().Add(time.Minute).Unix(),
	}))

	return out
}

func (e *authorizeTestEnv) exchange(form url.Values) (requester oauth2.AccessRequester, err error) {
	r := httptest.NewRequest(http.MethodPost, testOP+"/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return e.server.NewAccessRequest(r.Context(), r, &oauth2.DefaultSession{})
}

func (e *authorizeTestEnv) send(endpoint func(ctx context.Context, r *http.Request) (oauth2.AuthorizeRequester, error), form url.Values) (requester oauth2.AuthorizeRequester, err error) {
	r := httptest.NewRequest(http.MethodPost, testOP+"/endpoint", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return endpoint(r.Context(), r)
}
