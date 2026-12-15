// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestDecodeOpenIDFederationClientJWT(t *testing.T) {
	const id = "https://rp.example.com"

	unknown := func() error {
		return errorsx.WithStack(&jwt.ValidationError{Errors: jwt.ValidationErrorUnverifiable, Inner: &jwt.JWKLookupError{Description: "The key was not found."}})
	}

	invalid := func() error {
		return errorsx.WithStack(&jwt.ValidationError{Errors: jwt.ValidationErrorSignatureInvalid, Inner: errors.New("the signature is not valid")})
	}

	automatic := func(kids ...string) *keysTestClient {
		return newKeysTestClient(id, OpenIDFederationRegistrationTypeAutomatic, kids...)
	}

	testCases := []struct {
		name     string
		client   Client
		types    []string
		plain    bool
		kid      string
		err      error
		resolved Client
		failure  error
		calls    int
		decodes  int
		used     bool
	}{
		{name: "ShouldDecodeWithTheClientOfTheNewRegistration", client: automatic("old"), kid: "new", err: unknown(), resolved: automatic("new"), calls: 1, decodes: 2, used: true},
		{name: "ShouldNotResolveAJWTWhichIsValid", client: automatic("old"), kid: "old", resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveWithoutTheOptionalInterface", client: automatic("old"), plain: true, kid: "new", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveWithoutAutomaticRegistration", client: automatic("old"), types: []string{OpenIDFederationRegistrationTypeExplicit}, kid: "new", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAClientOfExplicitRegistration", client: newKeysTestClient(id, OpenIDFederationRegistrationTypeExplicit, "old"), kid: "new", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAClientWhichIsNotOfOpenIDFederation", client: newKeysTestClient(id, "", "old"), kid: "new", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAClientWithAJWKSURI", client: automatic(), kid: "new", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAJWTWithoutAKeyIdentifier", client: automatic("old"), err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAKeyWhichIsKnownAndDidNotSign", client: automatic("old"), kid: "old", err: invalid(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAKeyWhichIsKnownAndIsNotUsable", client: automatic("old"), kid: "old", err: unknown(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldNotResolveAnErrorWhichIsNotOfTheKeyLookup", client: automatic("old"), kid: "new", err: invalid(), resolved: automatic("new"), decodes: 1},
		{name: "ShouldKeepTheClientWhenTheResolutionFails", client: automatic("old"), kid: "new", err: unknown(), failure: ErrTemporarilyUnavailable, calls: 1, decodes: 1},
		{name: "ShouldKeepTheClientWhenNoneIsReturned", client: automatic("old"), kid: "new", err: unknown(), calls: 1, decodes: 1},
		{name: "ShouldKeepTheClientWhenTheNewOneDoesNotHaveTheKey", client: automatic("old"), kid: "new", err: unknown(), resolved: automatic("other"), calls: 1, decodes: 1},
		{name: "ShouldKeepTheClientWhenTheNewOneHasAnotherIdentifier", client: automatic("old"), kid: "new", err: unknown(), resolved: newKeysTestClient("https://other.example.com", OpenIDFederationRegistrationTypeAutomatic, "new"), calls: 1, decodes: 1},
		{name: "ShouldKeepTheClientWhenTheNewOneIsOfExplicitRegistration", client: automatic("old"), kid: "new", err: unknown(), resolved: newKeysTestClient(id, OpenIDFederationRegistrationTypeExplicit, "new"), calls: 1, decodes: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &keysTestResolver{client: tc.resolved, err: tc.failure}

			config := &Config{Issuer: "https://op.example.com", OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic}, OpenIDFederationClientResolver: resolver}

			if tc.types != nil {
				config.OpenIDFederationClientRegistrationTypes = tc.types
			}

			if tc.plain {
				config.OpenIDFederationClientResolver = &keysTestPlainResolver{}
			}

			var decodes []Client

			token, used, replaced, err := decodeOpenIDFederationClientJWT(t.Context(), config, tc.client, func(client Client) (*jwt.Token, error) {
				decodes = append(decodes, client)

				if client == tc.client {
					return &jwt.Token{KeyID: tc.kid}, tc.err
				}

				return &jwt.Token{KeyID: "decoded-again"}, nil
			})

			require.Len(t, decodes, tc.decodes)
			assert.Equal(t, tc.calls, resolver.calls)

			if tc.calls != 0 {
				assert.Equal(t, id, resolver.id)
				assert.Equal(t, tc.kid, resolver.kid)
			}

			assert.Equal(t, tc.used, replaced)

			if tc.used {
				require.NoError(t, err)
				assert.Same(t, tc.resolved, used)
				assert.Same(t, tc.resolved, decodes[1])
				assert.Equal(t, "decoded-again", token.KeyID)

				return
			}

			assert.Same(t, tc.client, used)
			assert.Equal(t, tc.kid, token.KeyID)
			assert.Equal(t, tc.err, err)
		})
	}

	t.Run("ShouldAnswerWithTheSecondFailure", func(t *testing.T) {
		client, resolved := automatic("old"), automatic("new")

		config := &Config{Issuer: "https://op.example.com", OpenIDFederationClientRegistrationTypes: []string{OpenIDFederationRegistrationTypeAutomatic}, OpenIDFederationClientResolver: &keysTestResolver{client: resolved}}

		second := invalid()

		_, used, replaced, err := decodeOpenIDFederationClientJWT(t.Context(), config, Client(client), func(client Client) (*jwt.Token, error) {
			if client == resolved {
				return &jwt.Token{KeyID: "new"}, second
			}

			return &jwt.Token{KeyID: "new"}, unknown()
		})

		assert.Equal(t, second, err)
		assert.True(t, replaced)
		assert.Same(t, resolved, used)
	})

	t.Run("ShouldNotResolveWithoutOpenIDFederation", func(t *testing.T) {
		calls := 0

		_, _, _, err := decodeOpenIDFederationClientJWT(t.Context(), &Config{}, Client(automatic("old")), func(Client) (*jwt.Token, error) {
			calls++

			return &jwt.Token{KeyID: "new"}, unknown()
		})

		require.Error(t, err)
		assert.Equal(t, 1, calls)
	})
}

type keysTestClient struct {
	*DefaultClient

	registration string
	keys         *jose.JSONWebKeySet
}

func newKeysTestClient(id, registration string, kids ...string) (client *keysTestClient) {
	client = &keysTestClient{DefaultClient: &DefaultClient{ID: id}, registration: registration}

	if len(kids) != 0 {
		client.keys = &jose.JSONWebKeySet{}

		for _, kid := range kids {
			client.keys.Keys = append(client.keys.Keys, jose.JSONWebKey{KeyID: kid})
		}
	}

	return client
}

func (c *keysTestClient) GetOpenIDFederationRegistrationType() (registration string) {
	return c.registration
}

func (c *keysTestClient) GetJSONWebKeys() (keys *jose.JSONWebKeySet) {
	return c.keys
}

type keysTestPlainResolver struct{}

func (r *keysTestPlainResolver) ResolveOpenIDFederationClient(context.Context, string) (client Client, err error) {
	return nil, ErrNotFound
}

type keysTestResolver struct {
	keysTestPlainResolver

	client  Client
	err     error
	calls   int
	id, kid string
}

func (r *keysTestResolver) ResolveOpenIDFederationClientKeys(_ context.Context, id, kid string) (client Client, err error) {
	r.calls++
	r.id, r.kid = id, kid

	return r.client, r.err
}
