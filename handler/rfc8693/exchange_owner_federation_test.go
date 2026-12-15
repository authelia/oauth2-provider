// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/oidfed"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

// TestExchangeOfATokenOfAFederationClient exchanges a token issued to a client registered through OpenID Federation,
// whose owner permits only the clients the operator lists for it.
func TestExchangeOfATokenOfAFederationClient(t *testing.T) {
	const (
		on       = "on"
		off      = "off"
		document = "document"
	)

	for _, id := range []string{"https://rp.example.com", "https://rp.example.com/app"} {
		registered := func(permitted ...string) *oauth2.DefaultRegisteredClient {
			return &oauth2.DefaultRegisteredClient{
				DefaultClient: &oauth2.DefaultClient{
					ID:         id,
					GrantTypes: []string{consts.GrantTypeAuthorizationCode},
					Scopes:     []string{consts.ScopeOpenID},
				},
				TokenExchangePermittedClientIDs: permitted,
			}
		}

		federated := func(permitted ...string) *oidfed.Client {
			return &oidfed.Client{DefaultRegisteredClient: registered(permitted...), RegistrationType: oauth2.OpenIDFederationRegistrationTypeAutomatic}
		}

		const permitted = "my-client"

		testCases := []struct {
			name     string
			owner    oauth2.Client
			stored   oauth2.Client
			resolved oauth2.Client
			err      error
			mode     string
			calls    int
			actor    bool
			expected error
			debug    string
		}{
			{name: "ShouldRefuseAClientPermittingNoClient", owner: federated(), expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldAllowAClientPermittingTheClient", owner: federated(permitted)},
			{name: "ShouldRefuseAClientPermittingAnotherClient", owner: federated("other"), expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldRefuseARebuiltClient", owner: registered().DefaultClient, resolved: federated(), calls: 1, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldRefuseARebuiltRegisteredClient", owner: registered(), resolved: federated(), calls: 1, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldAllowARebuiltClientPermittingTheClient", owner: registered().DefaultClient, resolved: federated(permitted), calls: 1},
			{name: "ShouldRefuseARebuiltClientWhenDocumentsAreEnabledToo", owner: registered().DefaultClient, resolved: federated(), mode: document, calls: 1, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldPreferARegisteredClient", owner: registered().DefaultClient, stored: registered()},
			{name: "ShouldRefuseAClientWhichCanNotBeResolved", owner: registered().DefaultClient, err: oauth2.ErrInvalidTrustChain, calls: 1, expected: oauth2.ErrInvalidRequest, debug: "could not be resolved"},
			{name: "ShouldRefuseAClientWhichIsNotFound", owner: registered().DefaultClient, err: oauth2.ErrNotFound, calls: 1, expected: oauth2.ErrInvalidRequest, debug: "could not be resolved"},
			{name: "ShouldReportATemporaryFailure", owner: registered().DefaultClient, err: oauth2.ErrTemporarilyUnavailable, calls: 1, expected: oauth2.ErrTemporarilyUnavailable},
			{name: "ShouldRefuseAWrapperWithOnlyTheMarker", owner: &markedClient{Client: federated(permitted)}, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldRefuseACustomClientWithoutARestriction", owner: &markedRegisteredClient{DefaultRegisteredClient: registered()}, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldAllowACustomClientPermittingTheClient", owner: &markedRegisteredClient{DefaultRegisteredClient: registered(permitted)}},
			{name: "ShouldRefuseAnActorTokenOfAClientPermittingNoClient", owner: federated(), actor: true, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldRefuseAnActorTokenOfARebuiltClient", owner: registered(permitted), resolved: federated(), calls: 1, actor: true, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldRefuseAnActorTokenOfAWrapperWithOnlyTheMarker", owner: &markedClient{Client: federated(permitted)}, actor: true, expected: oauth2.ErrInvalidRequest, debug: "not permitted to exchange"},
			{name: "ShouldAllowAnActorTokenOfARebuiltClientPermittingTheClient", owner: registered(), resolved: federated(permitted), calls: 1, actor: true},
			{name: "ShouldNotResolveWithoutFederation", owner: registered().DefaultClient, mode: off},
			{name: "ShouldNotResolveARegisteredClientWithoutFederation", owner: registered(), mode: off},
		}

		for _, tc := range testCases {
			t.Run(tc.name+"/"+id, func(t *testing.T) {
				cfg, store, strategy := newExchangeFixture(t)

				resolver := &federationResolver{client: tc.resolved, err: tc.err}

				if tc.mode != off {
					cfg.Issuer = "https://as.example.com"
					cfg.OpenIDFederationClientResolver = resolver
					cfg.OpenIDFederationClientRegistrationTypes = []string{oauth2.OpenIDFederationRegistrationTypeAutomatic}
				}

				if tc.mode == document {
					cfg.ClientIDMetadataDocumentResolver = &documentResolver{err: oauth2.ErrNotFound}
				}

				if tc.stored != nil {
					store.Clients[id] = tc.stored
				}

				form := url.Values{
					consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterSubjectToken:     {createAccessTokenOf(t, strategy, store, tc.owner, "alice", consts.ScopeOpenID)},
				}

				if tc.actor {
					form.Set(consts.FormParameterSubjectToken, createExchangeAccessToken(t, strategy, store, store.Clients["custom-lifespan-client"], "alice", consts.ScopeOpenID))
					form.Set(consts.FormParameterActorTokenType, consts.TokenTypeRFC8693AccessToken)
					form.Set(consts.FormParameterActorToken, createAccessTokenOf(t, strategy, store, tc.owner, "bob", consts.ScopeOpenID))
				}

				err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), newExchangeRequest(t, store.Clients[permitted], newSpecSession("alice"), form))

				assert.Equal(t, tc.calls, resolver.calls)

				if tc.expected == nil {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

					return
				}

				require.True(t, oauth2.IsOutermostError(err, tc.expected.(*oauth2.RFC6749Error)), "%v", oauth2.ErrorToDebugRFC6749Error(err))
				assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), tc.debug)
			})
		}
	}
}

func TestExchangeOfACustomJWTOfAFederationClient(t *testing.T) {
	const id = "https://rp.example.com"

	for _, tc := range []struct {
		name      string
		permitted []string
		wrap      bool
		expected  error
	}{
		{"ShouldRefuseAClientPermittingNoClient", nil, false, oauth2.ErrInvalidRequest},
		{"ShouldRefuseACustomClientWithoutARestriction", nil, true, oauth2.ErrInvalidRequest},
		{"ShouldAllowACustomClientPermittingTheClient", []string{"my-client"}, true, nil},
		{"ShouldAllowAClientPermittingTheClient", []string{"my-client"}, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, store, _ := newExchangeFixture(t)

			registered := &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: id}, TokenExchangePermittedClientIDs: tc.permitted}

			var owner oauth2.Client = &oidfed.Client{DefaultRegisteredClient: registered, RegistrationType: oauth2.OpenIDFederationRegistrationTypeAutomatic}

			if tc.wrap {
				owner = &markedRegisteredClient{DefaultRegisteredClient: registered}
			}

			config.Issuer = "https://op.example.com"
			config.OpenIDFederationClientResolver = &federationResolver{client: owner}
			config.OpenIDFederationClientRegistrationTypes = []string{oauth2.OpenIDFederationRegistrationTypeAutomatic}

			request := newExchangeRequest(t, store.Clients["my-client"], newSpecSession("peter"), url.Values{
				consts.FormParameterSubjectToken: {signCustomJWTWithKey(t, key, jwt.MapClaims{
					consts.ClaimIssuer:           "https://as.example.com",
					consts.ClaimSubject:          "peter",
					"subject":                    "peter",
					consts.ClaimExpirationTime:   time.Now().Add(time.Minute).Unix(),
					consts.ClaimIssuedAt:         time.Now().Unix(),
					consts.ClaimAudience:         []string{"my-client"},
					consts.ClaimClientIdentifier: id,
				})},
				consts.FormParameterSubjectTokenType:   {"urn:spec:jwt"},
				consts.FormParameterRequestedTokenType: {consts.TokenTypeRFC8693AccessToken},
			})

			handler := &CustomJWTTypeHandler{Config: config, Strategy: &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerRS256Unverified(key)}, Storage: store}

			err := handler.HandleTokenEndpointRequest(t.Context(), request)

			if tc.expected == nil {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			require.ErrorIs(t, err, tc.expected)
			assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "not permitted to exchange")
		})
	}
}

// createAccessTokenOf stores an access token with the client itself, where createExchangeAccessToken may wrap it.
func createAccessTokenOf(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, client oauth2.Client, subject string, scopes ...string) (token string) {
	t.Helper()

	request := newIssuedRequest(client, subject, scopes, oauth2.AccessToken)

	token, signature, err := strategy.GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)
	require.NoError(t, store.CreateAccessTokenSession(t.Context(), signature, request.Sanitize(nil)))

	return token
}

type federationResolver struct {
	client oauth2.Client
	err    error
	calls  int
}

func (r *federationResolver) ResolveOpenIDFederationClient(_ context.Context, _ string) (client oauth2.Client, err error) {
	r.calls++

	return r.client, r.err
}

// markedClient forwards only what oauth2.OpenIDFederationClient requires.
type markedClient struct {
	oauth2.Client
}

func (c *markedClient) GetOpenIDFederationRegistrationType() (registration string) {
	return oauth2.OpenIDFederationRegistrationTypeAutomatic
}

type markedRegisteredClient struct {
	*oauth2.DefaultRegisteredClient
}

func (c *markedRegisteredClient) GetOpenIDFederationRegistrationType() (registration string) {
	return oauth2.OpenIDFederationRegistrationTypeAutomatic
}
