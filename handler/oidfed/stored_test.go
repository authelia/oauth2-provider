// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
)

// TestResolveStoredRegistration serves a registration which was stored under another configuration.
func TestResolveStoredRegistration(t *testing.T) {
	configured := func(t *testing.T, e *testEnv, mutate func(config *Config)) {
		t.Helper()

		config := e.config
		mutate(&config)

		var err error

		e.resolver, err = NewResolver(config)
		require.NoError(t, err)
	}

	t.Run("ShouldResolveAgainWhenTheBoundsNoLongerPermitTheRegistration", func(t *testing.T) {
		e := newTestEnv(t)

		e.key = testCertifiedKey(t, "rp")
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "self_signed_tls_client_auth", "token_endpoint_auth_methods_supported": []string{"self_signed_tls_client_auth", "private_key_jwt"}})

		_, err := e.resolve(t)
		require.NoError(t, err)
		require.Equal(t, "self_signed_tls_client_auth", e.record(t, testRP).Metadata.TokenEndpointAuthMethod)

		configured(t, e, func(config *Config) { config.TokenEndpointAuthMethods = []string{"private_key_jwt"} })

		client, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, "private_key_jwt", client.(*Client).GetTokenEndpointAuthMethod())
		assert.Equal(t, "private_key_jwt", e.record(t, testRP).Metadata.TokenEndpointAuthMethod)
	})

	t.Run("ShouldNotServeAnAutomaticRegistrationWithTheDigestOfASecret", func(t *testing.T) {
		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		registration := e.record(t, testRP)
		registration.ClientSecretDigest = "digest"
		require.NoError(t, e.store.SetOpenIDFederationRegistration(t.Context(), registration))
		require.Equal(t, "digest", e.record(t, testRP).ClientSecretDigest)

		client, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrServerError)
		assert.Contains(t, oauth2.ErrorToRFC6749Error(err).DebugField, "has a client secret")
		assert.Nil(t, client)
	})

	for _, tc := range []struct {
		name     string
		metadata *oauth2.ClientRegistrationMetadata
	}{
		{"ShouldResolveAgainWithEmptyMetadata", &oauth2.ClientRegistrationMetadata{}},
		{"ShouldResolveAgainWithoutMetadata", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)

			_, err := e.resolve(t)
			require.NoError(t, err)

			record := e.record(t, testRP)
			record.Metadata = tc.metadata
			require.NoError(t, e.put(t.Context(), record))

			client, err := e.resolve(t)
			require.NoError(t, err)
			assert.Equal(t, []string{testCallback}, client.GetRedirectURIs())
		})
	}

	t.Run("ShouldRefuseAnExplicitRegistrationWhichTheBoundsDoNotPermit", func(t *testing.T) {
		for _, metadata := range []*oauth2.ClientRegistrationMetadata{nil, {}, {GrantTypes: []string{"client_credentials"}}} {
			e := newTestEnv(t, func(e *testEnv) { e.types = []string{"explicit", "automatic"} })

			e.explicit(t)

			record := e.record(t, testRP)
			record.Metadata = metadata
			require.NoError(t, e.put(t.Context(), record))

			for _, chain := range [][]string{nil, e.rp.Chain(testA)} {
				_, err := e.resolveWith(t, chain)
				requireRefused(t, err, oauth2.ErrInvalidMetadata)
				assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
			}
		}
	})

	t.Run("ShouldApplyTheConfiguredMaxLifespan", func(t *testing.T) {
		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		stored := e.record(t, testRP)

		configured(t, e, func(config *Config) { config.MaxLifespan = time.Minute })

		e.f.SetNow(e.f.Now().Add(time.Minute - time.Second))

		_, err = e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, stored, e.record(t, testRP))

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = e.resolve(t)
		require.NoError(t, err)
		assert.True(t, e.record(t, testRP).RegisteredAt.Equal(e.f.Now()))
	})

	t.Run("ShouldKeepARegistrationWhichTheConfiguredMaxLifespanEnded", func(t *testing.T) {
		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		configured(t, e, func(config *Config) { config.MaxLifespan = time.Minute })

		e.f.SetNow(e.f.Now().Add(time.Minute))
		e.f.Fail(testHostRP, http.StatusNotFound)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidTrustChain)
		assert.NotNil(t, e.record(t, testRP))
	})

	t.Run("ShouldApplyTheConfiguredMaxLifespanToAnExplicitRegistration", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.types = []string{"explicit"} })

		e.explicit(t)

		configured(t, e, func(config *Config) { config.MaxLifespan = time.Minute })

		e.f.SetNow(e.f.Now().Add(time.Minute))

		_, err := e.resolve(t)
		requireUnregistered(t, err)
	})
}

func TestClientWithRotatedSecrets(t *testing.T) {
	e := newTestEnv(t, func(e *testEnv) { e.config.Strategy = rotatedStrategy{} })

	_, err := e.resolve(t)
	requireRefused(t, err, oauth2.ErrServerError)
	assert.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), "has a rotated client secret")
}

func TestUnexpiredKeys(t *testing.T) {
	now := time.Unix(1700000000, 0)

	a, b := testKey(t, "a", "sig"), testKey(t, "b", "sig")

	keys := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{a, b}}

	testCases := []struct {
		name     string
		raw      string
		expected []string
	}{
		{"ShouldKeepKeysWithoutAnExpiry", `{"keys":[{"kid":"a"},{"kid":"b"}]}`, []string{"a", "b"}},
		{"ShouldKeepAKeyWhichExpiresLater", `{"keys":[{"kid":"a"},{"kid":"b","exp":1700000001}]}`, []string{"a", "b"}},
		{"ShouldLeaveOutAKeyWithAnExpiryWhichIsNotANumber", `{"keys":[{"kid":"a"},{"kid":"b","exp":"invalid"}]}`, []string{"a"}},
		{"ShouldLeaveOutAKeyWithAnExpiryWhichIsOutOfRange", `{"keys":[{"kid":"a"},{"kid":"b","exp":1e999}]}`, []string{"a"}},
		{"ShouldLeaveOutAKeyWithAnExpiryWhichIsNull", `{"keys":[{"kid":"a"},{"kid":"b","exp":null}]}`, []string{"a"}},
		{"ShouldLeaveOutAKeyWhichExpiresNow", `{"keys":[{"kid":"a"},{"kid":"b","exp":1700000000}]}`, []string{"a"}},
		{"ShouldLeaveOutAKeyWhichExpired", `{"keys":[{"kid":"a","exp":1699999999},{"kid":"b","exp":"invalid"}]}`, []string{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			unexpired := unexpiredKeys(keys, json.RawMessage(tc.raw), now)

			require.NotNil(t, unexpired)

			kids := []string{}

			for _, key := range unexpired.Keys {
				kids = append(kids, key.KeyID)
			}

			assert.Equal(t, tc.expected, kids)
		})
	}

	t.Run("ShouldReturnNothingForKeysWhichAreNotAnObject", func(t *testing.T) {
		assert.Nil(t, unexpiredKeys(keys, json.RawMessage(`["a"]`), now))
	})
}

type rotatedStrategy struct{}

func (rotatedStrategy) NewClient(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error) {
	if client, err = (DefaultClientStrategy{}).NewClient(ctx, registration); err != nil {
		return nil, err
	}

	client.(*Client).RotatedClientSecrets = []oauth2.ClientSecret{oauth2.NewPlainTextClientSecret("secret")}

	return client, nil
}
