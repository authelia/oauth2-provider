// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestMetadata(t *testing.T) {
	t.Run("ShouldDecodeFigure74", func(t *testing.T) {
		// See: https://openid.net/specs/openid-federation-1_0.html#section-a.3.2
		const id = "https://wiki.ligo.org"

		e := newTestEnv(t)

		rp := e.f.AddEntity(id, testA)

		rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {
			"application_type":                      "web",
			"client_name":                           "LIGO Wiki",
			"contacts":                              []string{"ops@ligo.org", "ops@edugain.geant.org", "ops@incommon.org"},
			"grant_types":                           []string{"refresh_token", "authorization_code"},
			"id_token_signing_alg_values_supported": []string{"ES256", "PS256", "RS256"},
			"signed_jwks_uri":                       id + "/jwks.jose",
			"redirect_uris":                         []string{id + "/openid/callback"},
			"response_types":                        []string{"code"},
			"subject_type":                          "public",
			"token_endpoint_auth_method":            "private_key_jwt",
		}})

		e.serveJWKS(t, rp, time.Hour, testKey(t, "ligo", "sig"))

		_, err := e.resolver.ResolveOpenIDFederationClient(t.Context(), id)
		require.NoError(t, err)

		metadata := e.record(t, id).Metadata

		assert.Equal(t, "web", metadata.ApplicationType)
		assert.Equal(t, "LIGO Wiki", metadata.ClientName)
		assert.Equal(t, []string{"ops@ligo.org", "ops@edugain.geant.org", "ops@incommon.org"}, metadata.Contacts)
		assert.Equal(t, []string{"refresh_token", "authorization_code"}, metadata.GrantTypes)
		assert.Equal(t, []any{"ES256", "PS256", "RS256"}, metadata.Extra["id_token_signing_alg_values_supported"])
		assert.Equal(t, []string{id + "/openid/callback"}, metadata.RedirectURIs)
		assert.Equal(t, []string{"code"}, metadata.ResponseTypes)
		assert.Equal(t, "public", metadata.SubjectType)
		assert.Equal(t, "private_key_jwt", metadata.TokenEndpointAuthMethod)
		assert.NotContains(t, metadata.Extra, "signed_jwks_uri")
		require.Len(t, metadata.JSONWebKeys.Keys, 1)
		assert.Equal(t, "ligo", metadata.JSONWebKeys.Keys[0].KeyID)
	})

	t.Run("ShouldKeepTypesAndDropResponseMembers", func(t *testing.T) {
		e := newTestEnv(t)

		e.setMetadata(map[string]any{
			"default_max_age": 3600, "require_auth_time": true,
			"client_id": testStranger, "client_secret": "secret", "client_secret_expires_at": 0, "client_id_issued_at": 1,
			"registration_access_token": "token", "registration_client_uri": testRP,
		})

		client, err := e.resolve(t)
		require.NoError(t, err)

		assert.Equal(t, testRP, client.GetID())
		assert.Nil(t, client.GetClientSecret())

		metadata := e.record(t, testRP).Metadata

		require.NotNil(t, metadata.DefaultMaxAge)
		assert.Equal(t, int64(3600), *metadata.DefaultMaxAge)
		assert.True(t, metadata.RequireAuthTime)

		for _, name := range []string{"client_id", "client_secret", "client_secret_expires_at", "client_id_issued_at", "registration_access_token", "registration_client_uri"} {
			assert.NotContains(t, metadata.Extra, name)
		}
	})

	testCases := []struct {
		name  string
		have  map[string]any
		setup func(t *testing.T, e *testEnv)
		err   *oauth2.RFC6749Error
		kids  []string
		uri   string
	}{
		{name: "ShouldUseJWKS", kids: []string{"rp"}},
		{name: "ShouldUseJWKSURI", have: map[string]any{"jwks": nil, "jwks_uri": testRP + "/jwks"}, uri: testRP + "/jwks"},
		{name: "ShouldUseJWKSInPlaceOfJWKSURI", have: map[string]any{"jwks_uri": testRP + "/jwks"}, kids: []string{"rp"}},
		{name: "ShouldUseSignedJWKSInPlaceOfTheOthers", have: map[string]any{"jwks_uri": testRP + "/jwks", "signed_jwks_uri": testSignedJWKS}, setup: func(t *testing.T, e *testEnv) {
			e.serveJWKS(t, e.rp, time.Hour, testKey(t, "signed", "sig"))
		}, kids: []string{"signed"}},
		{name: "ShouldRefuseMetadataWithoutKeys", have: map[string]any{"jwks": nil}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseJWKSWhichMixesUses", have: map[string]any{"jwks": map[string]any{"keys": []any{testKey(t, "a", ""), testKey(t, "b", "enc")}}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseJWKSWithoutAKey", have: map[string]any{"jwks": map[string]any{"keys": []any{}}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSymmetricKey", have: map[string]any{"jwks": map[string]any{"keys": []any{map[string]any{"kty": "oct", "kid": "a", "k": "AAAA"}}}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSignedJWKSOfAnotherKey", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(t *testing.T, e *testEnv) {
			compact := e.signJWKS(t, e.im, testRP, time.Hour, testKey(t, "signed", "sig"))

			e.serve(testHostRP, federation.MediaTypeJWKSet, compact)
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSignedJWKSOfAnotherEntity", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(t *testing.T, e *testEnv) {
			compact := e.signJWKS(t, e.rp, testStranger, time.Hour, testKey(t, "signed", "sig"))

			e.serve(testHostRP, federation.MediaTypeJWKSet, compact)
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSignedJWKSWithAnotherContentType", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(t *testing.T, e *testEnv) {
			compact := e.signJWKS(t, e.rp, testRP, time.Hour, testKey(t, "signed", "sig"))

			e.serve(testHostRP, "application/json", compact)
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldNotFollowARedirectOfSignedJWKS", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(t *testing.T, e *testEnv) {
			e.serveJWKS(t, e.rp, time.Hour, testKey(t, "signed", "sig"))

			statement := e.rp.Configuration()

			e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/jwks.jose" {
					http.Redirect(rw, r, "https://"+testStranger[8:]+"/jwks.jose", http.StatusFound)

					return
				}

				testWriteStatement(rw, statement)
			}))
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldReportSignedJWKSWhichIsUnavailableAsTemporary", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(_ *testing.T, e *testEnv) {
			e.f.FailEndpoint(testSignedJWKS, http.StatusServiceUnavailable)
		}, err: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldRefuseSignedJWKSWhichIsNotFound", have: map[string]any{"signed_jwks_uri": testSignedJWKS}, setup: func(_ *testing.T, e *testEnv) {
			e.f.FailEndpoint(testSignedJWKS, http.StatusNotFound)
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSignedJWKSURIWithoutTLS", have: map[string]any{"signed_jwks_uri": "http://rp.example/jwks.jose"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSignedJWKSURIWhichIsNotAString", have: map[string]any{"signed_jwks_uri": 1}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseJWKSURIWithoutTLS", have: map[string]any{"jwks": nil, "jwks_uri": "http://rp.example/jwks"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseCaseVariantOfAMember", have: map[string]any{"Redirect_uris": []string{testStranger}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseCaseVariantOfAMemberWhichIsDropped", have: map[string]any{"Client_Secret": "secret"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseMemberOfAnotherType", have: map[string]any{"redirect_uris": testCallback}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseRegistrationTypesOfAnotherType", have: map[string]any{"client_registration_types": "automatic"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSymmetricAlgorithm", have: map[string]any{"id_token_signed_response_alg": "HS256"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSecretKeyWrapAlgorithm", have: map[string]any{"userinfo_encrypted_response_alg": "dir"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseRequestObjectWithoutASignature", have: map[string]any{"request_object_signing_alg": "none"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseScriptInClientURI", have: map[string]any{"client_uri": "javascript:alert(1)"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseNotificationWithoutTLS", have: map[string]any{"backchannel_client_notification_endpoint": "http://127.0.0.1/"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseRedirectURIWithAFragment", have: map[string]any{"redirect_uris": []string{testCallback + "#a"}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseWithoutARedirectURI", have: map[string]any{"redirect_uris": nil}, err: oauth2.ErrInvalidMetadata},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)

			e.setMetadata(tc.have)

			if tc.setup != nil {
				tc.setup(t, e)
			}

			client, err := e.resolve(t)

			if tc.err != nil {
				requireRefused(t, err, tc.err)
				assert.Nil(t, client)
				assert.Nil(t, e.record(t, testRP))
				assert.Equal(t, 0, e.f.Requests("stranger.example"))

				return
			}

			require.NoError(t, err)

			metadata := e.record(t, testRP).Metadata

			assert.Equal(t, tc.uri, metadata.JSONWebKeysURI)

			var kids []string

			if metadata.JSONWebKeys != nil {
				for _, key := range metadata.JSONWebKeys.Keys {
					kids = append(kids, key.KeyID)
				}
			}

			assert.Equal(t, tc.kids, kids)
		})
	}

	t.Run("ShouldBoundRegistrationByTheExpiryOfTheKeys", func(t *testing.T) {
		e := newTestEnv(t)

		e.setMetadata(map[string]any{"signed_jwks_uri": testSignedJWKS})
		e.serveJWKS(t, e.rp, time.Minute, testKey(t, "signed", "sig"))

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).ExpiresAt.Equal(e.f.Now().Add(time.Minute)))

		e = newTestEnv(t)

		key := map[string]any{"kty": "EC", "kid": "rp", "crv": "P-256", "exp": e.f.Now().Add(time.Minute).Unix()}

		for name, value := range testMembers(t, e.key) {
			key[name] = value
		}

		e.setMetadata(map[string]any{"jwks": map[string]any{"keys": []any{key}}})

		_, err = e.resolve(t)
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).ExpiresAt.Equal(e.f.Now().Add(time.Minute)))
	})

	t.Run("ShouldRefuseSignedJWKSWithoutAnHTTPClient", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.HTTPClient = nil })

		e.setMetadata(map[string]any{"signed_jwks_uri": testSignedJWKS})
		e.serveJWKS(t, e.rp, time.Hour, testKey(t, "signed", "sig"))

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrServerError)
		assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "no HTTP client is configured")
	})

	t.Run("ShouldNotRequestSignedJWKSWithAnEmptyHTTPClient", func(t *testing.T) {
		var hits atomic.Int32

		server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			rw.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		transport := http.DefaultTransport
		http.DefaultTransport = server.Client().Transport

		defer func() { http.DefaultTransport = transport }()

		e := newTestEnv(t)

		e.resolver.config.HTTPClient = &resilient.Client{}

		e.setMetadata(map[string]any{"signed_jwks_uri": server.URL + "/jwks.jose"})

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrServerError)
		assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "no HTTP client is configured")
		assert.Zero(t, hits.Load())
	})

	t.Run("ShouldBoundTheSizeOfSignedJWKS", func(t *testing.T) {
		e := newTestEnv(t)

		e.setMetadata(map[string]any{"signed_jwks_uri": testSignedJWKS})
		e.serve(testHostRP, federation.MediaTypeJWKSet, strings.Repeat("a", maxSignedJWKSBytes+1))

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
		assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "is larger than 262144 bytes")
	})

	t.Run("ShouldNotReportSignedJWKSOverTheLimitOfTheClientAsTemporary", func(t *testing.T) {
		e := newTestEnv(t)

		e.resolver.config.HTTPClient = e.resolver.config.HTTPClient.Clone(resilient.WithMaxResponseBodySize(4))

		e.setMetadata(map[string]any{"signed_jwks_uri": testSignedJWKS})
		e.serve(testHostRP, federation.MediaTypeJWKSet, "a.b.c")

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
		assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "is larger than the HTTP client permits")
	})

	t.Run("ShouldReportSignedJWKSWhichEndAfterTheContextAsTemporary", func(t *testing.T) {
		e := newTestEnv(t)

		e.serveJWKS(t, e.rp, time.Hour, testKey(t, "signed", "sig"))

		chain, err := e.config.Chains.Resolve(t.Context(), testRP)
		require.NoError(t, err)

		jwks, _, err := e.resolver.fetchSignedJWKS(t.Context(), chain, testSignedJWKS)
		require.NoError(t, err)
		require.NotNil(t, jwks)

		ctx, cancel := context.WithCancel(t.Context())

		client := *e.config.HTTPClient.HTTPClient
		client.Transport = countingTransport(func(r *http.Request) (response *http.Response, err error) {
			if response, err = e.config.HTTPClient.HTTPClient.Transport.RoundTrip(r); err == nil {
				response.Body = &lateBody{ReadCloser: response.Body, end: cancel}
			}

			return response, err
		})

		config := e.config
		config.HTTPClient = &resilient.Client{HTTPClient: &client, CheckRetry: resilient.DefaultRetryPolicy}

		resolver, err := NewResolver(config)
		require.NoError(t, err)

		_, _, err = resolver.fetchSignedJWKS(ctx, chain, testSignedJWKS)
		requireRefused(t, err, oauth2.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldNotRequestSignedJWKSWithoutTLS", func(t *testing.T) {
		for _, location := range []string{"http://rp.example/jwks.jose", "https://user@rp.example/jwks.jose", testSignedJWKS + "#a"} {
			e := newTestEnv(t)

			e.setMetadata(map[string]any{"signed_jwks_uri": location})

			_, err := e.resolve(t)
			requireRefused(t, err, oauth2.ErrInvalidMetadata)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "is not an 'https' URL")
		}
	})

	t.Run("ShouldNotUseTheFederationEntityKeys", func(t *testing.T) {
		e := newTestEnv(t)

		client, err := e.resolve(t)
		require.NoError(t, err)

		federationKeys := e.rp.TrustAnchor().Keys.Keys

		require.Len(t, client.(*Client).JSONWebKeys.Keys, 1)
		assert.Equal(t, "rp", client.(*Client).JSONWebKeys.Keys[0].KeyID)
		assert.NotEqual(t, federationKeys[0].KeyID, client.(*Client).JSONWebKeys.Keys[0].KeyID)
	})
}

type lateBody struct {
	io.ReadCloser

	end func()
}

func (b *lateBody) Read(p []byte) (n int, err error) {
	if n, err = b.ReadCloser.Read(p); errors.Is(err, io.EOF) {
		b.end()
	}

	return n, err
}

func (e *testEnv) serve(host string, contentType, body string) {
	statement := e.f.Entity("https://" + host).Configuration()

	e.f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks.jose" {
			testWriteStatement(rw, statement)

			return
		}

		rw.Header().Set("Content-Type", contentType)

		_, _ = rw.Write([]byte(body))
	}))
}

func (e *testEnv) signJWKS(t *testing.T, signer *federationtest.Entity, issuer string, lifespan time.Duration, keys ...jose.JSONWebKey) (compact string) {
	t.Helper()

	compact, err := federation.SignJWKS(t.Context(), signer.Signer(), issuer, &jose.JSONWebKeySet{Keys: keys}, lifespan, e.f.Options())
	require.NoError(t, err)

	return compact
}

func (e *testEnv) serveJWKS(t *testing.T, entity *federationtest.Entity, lifespan time.Duration, keys ...jose.JSONWebKey) {
	t.Helper()

	e.serve(strings.TrimPrefix(entity.ID(), "https://"), federation.MediaTypeJWKSet, e.signJWKS(t, entity, entity.ID(), lifespan, keys...))
}
