// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

func TestClientAuthenticationOfAnUnknownKey(t *testing.T) {
	stores := map[string]func() oauth2.Storage{
		"MemoryStore":          func() oauth2.Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
	}

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			testClientAuthenticationOfAnUnknownKey(t, store)
		})
	}
}

func testClientAuthenticationOfAnUnknownKey(t *testing.T, store func() oauth2.Storage) {
	setup := func(t *testing.T) (e *authorizeTestEnv, first *testRotatedKey) {
		t.Helper()

		e = newAuthorizeTestEnv(t, store())
		e.provider.TokenEndpointHandlers = oauth2.TokenEndpointHandlers{e.provider.AuthorizeEndpointHandlers[0].(oauth2.TokenEndpointHandler)}

		first = &testRotatedKey{private: e.private, kid: "rp"}

		_, err := e.resolve(t)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		return e, first
	}

	// The client is authenticated when the code is what the request is refused for.
	exchange := func(t *testing.T, e *authorizeTestEnv, key *testRotatedKey) (err error) {
		t.Helper()

		_, err = e.exchange(url.Values{
			"grant_type":            {"authorization_code"},
			"code":                  {"a"},
			"redirect_uri":          {testCallback},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {key.assertion(t)},
		})

		return err
	}

	// Section 12.1.1.1.2.
	t.Run("ShouldAuthenticateWithARotatedKeyAfterOneResolutionAndRefuseTheRetiredOne", func(t *testing.T) {
		e, first := setup(t)

		require.ErrorIs(t, exchange(t, e, first), oauth2.ErrInvalidGrant)

		second := e.rotate(t)

		before := e.f.Requests(testHostRP)

		require.ErrorIs(t, exchange(t, e, second), oauth2.ErrInvalidGrant)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))

		require.ErrorIs(t, exchange(t, e, first), oauth2.ErrInvalidClient)
		require.ErrorIs(t, exchange(t, e, second), oauth2.ErrInvalidGrant)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
	})

	t.Run("ShouldAuthenticateWithTheMetadataOfTheNewRegistration", func(t *testing.T) {
		e, _ := setup(t)

		second := testNewRotatedKey(t, "rotated")

		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rotated"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

		der, err := x509.CreateCertificate(rand.Reader, template, template, second.private.Public(), second.private)
		require.NoError(t, err)

		certificate, err := x509.ParseCertificate(der)
		require.NoError(t, err)

		e.private, e.key = second.private, jose.JSONWebKey{Key: second.private.Public(), KeyID: "rotated", Use: "sig", Certificates: []*x509.Certificate{certificate}}
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "self_signed_tls_client_auth"})

		// The method of the registration which has the key is the one which is compared.
		require.ErrorIs(t, exchange(t, e, second), oauth2.ErrInvalidClient)
		assert.Equal(t, "self_signed_tls_client_auth", e.record(t, testRP).Metadata.TokenEndpointAuthMethod)
	})

	// Section 18.1.
	t.Run("ShouldResolveOnceForUnknownKeysWithinTheInterval", func(t *testing.T) {
		e, first := setup(t)

		before := e.f.Requests(testHostRP)

		require.ErrorIs(t, exchange(t, e, testNewRotatedKey(t, "random-1")), oauth2.ErrInvalidClient)
		require.ErrorIs(t, exchange(t, e, testNewRotatedKey(t, "random-2")), oauth2.ErrInvalidClient)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)

		require.ErrorIs(t, exchange(t, e, testNewRotatedKey(t, "rp")), oauth2.ErrInvalidClient)
		require.ErrorIs(t, exchange(t, e, first), oauth2.ErrInvalidGrant)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
	})

	// Section 12.1.1.2.
	t.Run("ShouldPushTheRequestObjectOfARotatedKeyWithoutClientAuthentication", func(t *testing.T) {
		e, first := setup(t)
		second := e.rotate(t)

		push := func(key *testRotatedKey) (requester oauth2.AuthorizeRequester, err error) {
			return e.send(e.server.NewPushedAuthorizeRequest, url.Values{"client_id": {testRP}, "request": {key.object(t, nil)}})
		}

		before := e.f.Requests(testHostRP)

		requester, err := push(second)
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testRP, requester.GetClient().GetID())
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))

		_, err = push(first)
		require.Error(t, err)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
	})
}

func (s *testRotatedKey) assertion(t *testing.T) (compact string) {
	t.Helper()

	return s.sign(t, map[string]any{"typ": "JWT"}, map[string]any{
		"iss": testRP,
		"sub": testRP,
		"aud": testOP,
		"jti": testIdentifier(t),
		"exp": time.Now().Add(time.Minute).Unix(),
	})
}
