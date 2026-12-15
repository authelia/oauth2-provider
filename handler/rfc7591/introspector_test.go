// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/storage"
)

func TestClientRegistrationTokenIntrospectorReportsItsOwnTokenUse(t *testing.T) {
	introspector, _, _, _, token := newIntrospectionFixture(t)

	request := oauth2.NewAccessRequest(&oauth2.DefaultSession{})

	use, err := introspector.IntrospectToken(t.Context(), token, oauth2.AccessToken, request, nil)
	require.NoError(t, err)

	assert.Equal(t, oauth2.ClientRegistrationToken, use)
	assert.Equal(t, "onboarding", request.GetClient().GetID())
}

func TestClientRegistrationTokenIntrospectorIgnoresForeignTokens(t *testing.T) {
	introspector, config, store, _, _ := newIntrospectionFixture(t)

	strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	accessRequest := oauth2.NewRequest()
	accessRequest.Session = &oauth2.DefaultSession{}

	accessToken, signature, err := strategy.GenerateAccessToken(t.Context(), accessRequest)
	require.NoError(t, err)
	require.NoError(t, store.CreateAccessTokenSession(t.Context(), signature, accessRequest))

	_, err = introspector.IntrospectToken(t.Context(), accessToken, oauth2.AccessToken, oauth2.NewAccessRequest(&oauth2.DefaultSession{}), nil)
	assert.ErrorIs(t, err, oauth2.ErrUnknownRequest)
}

func TestComposedIntrospectionResolvesAClientRegistrationToken(t *testing.T) {
	ctx := t.Context()

	introspector, config, store, _, token := newIntrospectionFixture(t)

	strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	config.TokenIntrospectionHandlers = oauth2.TokenIntrospectionHandlers{
		&hoauth2.CoreValidator{CoreStrategy: strategy, CoreStorage: store, Config: config},
		introspector,
	}

	provider := &oauth2.Fosite{Store: store, Config: config}

	use, requester, err := provider.IntrospectToken(ctx, token, oauth2.AccessToken, &oauth2.DefaultSession{})
	require.NoError(t, err)

	assert.Equal(t, oauth2.ClientRegistrationToken, use)
	assert.Equal(t, "onboarding", requester.GetClient().GetID())
}

func TestComposedIntrospectionRejectsAnUnknownToken(t *testing.T) {
	ctx := t.Context()

	introspector, config, store, _, _ := newIntrospectionFixture(t)

	strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	config.TokenIntrospectionHandlers = oauth2.TokenIntrospectionHandlers{
		&hoauth2.CoreValidator{CoreStrategy: strategy, CoreStorage: store, Config: config},
		introspector,
	}

	provider := &oauth2.Fosite{Store: store, Config: config}

	_, _, err := provider.IntrospectToken(ctx, "authelia_cr_notreal.notreal", oauth2.AccessToken, &oauth2.DefaultSession{})
	assert.ErrorIs(t, err, oauth2.ErrRequestUnauthorized)
}

func newIntrospectionFixture(t *testing.T) (*ClientRegistrationTokenIntrospector, *oauth2.Config, *storage.MemoryStore, ClientRegistrationTokenStrategy, string) {
	t.Helper()

	config := &oauth2.Config{
		GlobalSecret:                          []byte(testGlobalSecret),
		RFC7591ClientRegistrationGlobalSecret: []byte(testRegistrationGlobalSecret),
		EndpointURLs:                          oauth2.EndpointURLs{Registration: testEndpoint},
		TokenEntropy:                          32,
	}

	store := storage.NewMemoryStore()
	strategy := hoauth2.NewHMACCoreStrategy(config, "authelia_%s_")

	token, err := NewClientManagementToken(t.Context(), strategy, store, config, &oauth2.DefaultClient{ID: "onboarding"}, oauth2.Arguments{"openid"}, nil, nil)
	require.NoError(t, err)

	return &ClientRegistrationTokenIntrospector{Store: store, Strategy: strategy, Config: config}, config, store, strategy, token
}
