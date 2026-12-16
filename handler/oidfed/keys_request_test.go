// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

var _ oauth2.OpenIDFederationClientKeysResolver = (*Resolver)(nil)

func TestRequestObjectOfAnUnknownKey(t *testing.T) {
	stores := map[string]func() oauth2.Storage{
		"MemoryStore":          func() oauth2.Storage { return storage.NewMemoryStore() },
		"HydratingMemoryStore": func() oauth2.Storage { return storage.NewHydratingMemoryStore() },
	}

	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			testRequestObjectOfAnUnknownKey(t, store)
		})
	}
}

func testRequestObjectOfAnUnknownKey(t *testing.T, store func() oauth2.Storage) {
	setup := func(t *testing.T) (e *authorizeTestEnv, first *testRotatedKey) {
		t.Helper()

		e = newAuthorizeTestEnv(t, store())
		first = &testRotatedKey{private: e.private, kid: "rp"}

		_, err := e.authorize(first.object(t, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		return e, first
	}

	// Section 12.1.1.1.2.
	t.Run("ShouldAcceptARotatedKeyAfterOneResolutionAndRefuseTheRetiredOne", func(t *testing.T) {
		e, first := setup(t)
		second := e.rotate(t)

		before := e.f.Requests(testHostRP)

		requester, err := e.authorize(second.object(t, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, testRP, requester.GetClient().GetID())
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))

		_, err = e.authorize(second.object(t, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		_, err = e.authorize(first.object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Equal(t, 1, e.f.Requests(testHostRP)-before)
	})

	t.Run("ShouldAcceptARotatedKeyWithATrustChainWhichIsRequired", func(t *testing.T) {
		e := newAuthorizeTestEnv(t, store(), func(e *testEnv) { e.config.RequireTrustChain = true })
		first := &testRotatedKey{private: e.private, kid: "rp"}

		_, err := e.authorize(first.object(t, map[string]any{"trust_chain": e.rp.Chain(testA)}))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		second := e.rotate(t)

		_, err = e.authorize(second.object(t, map[string]any{"trust_chain": e.rp.Chain(testA)}))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, []string{"rotated"}, testKeyIDs(e.record(t, testRP)))
	})

	// Section 18.1.
	t.Run("ShouldResolveOnceForUnknownKeysWithinTheInterval", func(t *testing.T) {
		e, first := setup(t)

		before, entity := e.f.Requests(""), e.f.Requests(testHostRP)

		_, err := e.authorize(testNewRotatedKey(t, "random-1").object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)

		resolved := e.f.Requests("") - before
		assert.Equal(t, 1, e.f.Requests(testHostRP)-entity)

		_, err = e.authorize(testNewRotatedKey(t, "random-2").object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Equal(t, resolved, e.f.Requests("")-before)

		_, err = e.authorize(first.object(t, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

		e.f.SetNow(e.f.Now().Add(unknownKeyInterval))

		_, err = e.authorize(testNewRotatedKey(t, "random-3").object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Equal(t, 2*resolved, e.f.Requests("")-before)
	})

	t.Run("ShouldKeepTheRegistrationWhenTheResolutionFails", func(t *testing.T) {
		testCases := []struct {
			name   string
			status int
		}{
			{"ShouldKeepItWhenTheEntityDoesNotAnswer", http.StatusServiceUnavailable},
			{"ShouldKeepItWhenTheEntityPublishesNothing", http.StatusNotFound},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e, first := setup(t)
				stored := e.record(t, testRP)
				second := e.rotate(t)

				e.f.Fail(testHostRP, tc.status)

				_, err := e.authorize(second.object(t, nil))
				require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
				assert.Equal(t, stored.RegisteredAt, e.record(t, testRP).RegisteredAt)
				assert.Equal(t, []string{"rp"}, testKeyIDs(e.record(t, testRP)))

				_, err = e.authorize(first.object(t, nil))
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
			})
		}
	})

	t.Run("ShouldNotResolveForAKeyWhichIsKnownAndDidNotSign", func(t *testing.T) {
		e, _ := setup(t)

		before := e.f.Requests("")

		_, err := e.authorize(testNewRotatedKey(t, "rp").object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)
		assert.Equal(t, 0, e.f.Requests("")-before)
	})

	t.Run("ShouldNotResolveWithoutAKeyIdentifier", func(t *testing.T) {
		e, first := setup(t)
		e.rotate(t)

		before := e.f.Requests("")

		_, err := e.authorize(testNewRotatedKey(t, "").object(t, nil))
		require.ErrorIs(t, err, oauth2.ErrInvalidRequestObject)

		// The only key of the registration is chosen without a 'kid'.
		_, err = e.authorize((&testRotatedKey{private: first.private}).object(t, nil))
		require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
		assert.Equal(t, 0, e.f.Requests("")-before)
	})
}

// testRotatedKey signs the Request Objects and client assertions of the RP with one key.
type testRotatedKey struct {
	private *ecdsa.PrivateKey
	kid     string
}

func testNewRotatedKey(t *testing.T, kid string) (s *testRotatedKey) {
	t.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return &testRotatedKey{private: private, kid: kid}
}

// rotate makes the RP publish a new key in place of the one it has.
func (e *authorizeTestEnv) rotate(t *testing.T) (s *testRotatedKey) {
	t.Helper()

	s = testNewRotatedKey(t, "rotated")

	e.private = s.private
	e.key = jose.JSONWebKey{Key: s.private.Public(), KeyID: s.kid, Use: "sig"}
	e.setMetadata(nil)

	return s
}

func (s *testRotatedKey) sign(t *testing.T, header, claims map[string]any) (compact string) {
	t.Helper()

	options := &jose.SignerOptions{}

	for name, value := range header {
		options = options.WithHeader(jose.HeaderKey(name), value)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.private, KeyID: s.kid}}, options)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func (s *testRotatedKey) object(t *testing.T, header map[string]any) (compact string) {
	t.Helper()

	members := map[string]any{"typ": "oauth-authz-req+jwt"}

	for name, value := range header {
		members[name] = value
	}

	return s.sign(t, members, map[string]any{
		"iss":           testRP,
		"client_id":     testRP,
		"aud":           testOP,
		"jti":           testIdentifier(t),
		"exp":           time.Now().Add(time.Minute).Unix(),
		"response_type": "code",
		"scope":         "openid",
		"redirect_uri":  testCallback,
		"state":         "a-state-of-some-length",
	})
}

func testIdentifier(t *testing.T) (id string) {
	t.Helper()

	random := make([]byte, 16)

	_, err := rand.Read(random)
	require.NoError(t, err)

	return fmt.Sprintf("%x", random)
}
