// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/cimd"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	. "authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/hmac"
)

func TestSpec_2_1_ActorToken_AccessTokenIssuedToRequestingClientIsAccepted(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	client := store.Clients["my-client"]
	subjectClient := store.Clients["custom-lifespan-client"]

	session := newSpecSession("")
	req := newExchangeRequest(t, client, session, url.Values{
		consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterActorToken:       {createExchangeAccessToken(t, strategy, store, client, "bob")},
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, subjectClient, "alice")},
	})

	require.NoError(t, newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req))

	actor := session.GetActorToken()
	require.NotNil(t, actor)
	assert.Equal(t, client.GetID(), actor[consts.ClaimClientIdentifier])

	subject := session.GetSubjectToken()
	require.NotNil(t, subject)
	assert.Equal(t, subjectClient.GetID(), subject[consts.ClaimClientIdentifier])
}

func TestSpec_2_1_ActorToken_RefreshTokenIssuedToRequestingClientIsAccepted(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	client := store.Clients["my-client"]

	session := newSpecSession("alice")
	req := newExchangeRequest(t, client, session, url.Values{
		consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693RefreshToken},
		consts.FormParameterActorToken:       {createExchangeRefreshToken(t, strategy, store, client, "bob")},
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterSubjectToken:     {"opaque-subject-token"},
	})

	require.NoError(t, newRefreshTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req))

	actor := session.GetActorToken()
	require.NotNil(t, actor)
	assert.Equal(t, client.GetID(), actor[consts.ClaimClientIdentifier])
}

func TestSpec_2_1_SubjectToken_RefreshTokenOfTheRequestingClientRequiresOptIn(t *testing.T) {
	testCases := []struct {
		name    string
		optedIn bool
	}{
		{name: "ShouldRejectWithoutOptingIn"},
		{name: "ShouldAcceptWhenOptedIn", optedIn: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)

			client := store.Clients["my-client"]
			registerFixtureAudience(t, client)

			requester := client
			if tc.optedIn {
				requester = ownRefreshTokenClient(client)
			}

			req := newExchangeRequest(t, requester, newSpecSession("alice"), url.Values{
				consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693RefreshToken},
				consts.FormParameterSubjectToken:     {createExchangeRefreshToken(t, strategy, store, client, "alice")},
			})

			err := newRefreshTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)

			if tc.optedIn {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

				return
			}

			assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
			assert.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), "Clients are not allowed to perform a token exchange on their own refresh tokens.")
		})
	}
}

func TestSpec_2_1_SubjectToken_ClaimsCarryTheAudienceOfTheToken(t *testing.T) {
	testCases := []struct {
		name      string
		tokenType string
	}{
		{"ShouldUseTheAccessTokenAudience", consts.TokenTypeRFC8693AccessToken},
		{"ShouldUseTheRefreshTokenAudience", consts.TokenTypeRFC8693RefreshToken},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)
			owner := &oauth2.DefaultClient{ID: "owner", GrantTypes: []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken}, Scopes: []string{"openid"}}
			form := url.Values{consts.FormParameterSubjectTokenType: {tc.tokenType}}

			var (
				handler   oauth2.TokenEndpointHandler
				requester oauth2.Client = newConfidentialClient()
			)

			if tc.tokenType == consts.TokenTypeRFC8693AccessToken {
				handler = newAccessTokenTypeHandler(cfg, store, strategy)
				form.Set(consts.FormParameterSubjectToken, createExchangeAccessToken(t, strategy, store, owner, "alice", "openid"))
			} else {
				client := store.Clients["my-client"]
				registerFixtureAudience(t, client)

				requester = ownRefreshTokenClient(client)
				handler = newRefreshTokenTypeHandler(cfg, store, strategy)
				form.Set(consts.FormParameterSubjectToken, createExchangeRefreshToken(t, strategy, store, client, "alice", "openid"))
			}

			request := newExchangeRequest(t, requester, newSpecSession("alice"), form)

			if tc.tokenType == consts.TokenTypeRFC8693RefreshToken {
				request.SetRequestedAudience(oauth2.Arguments{"requester"})
			}

			require.NoError(t, oauth2.ErrorToDebugRFC6749Error(handler.HandleTokenEndpointRequest(t.Context(), request)))

			session, ok := request.GetSession().(Session)
			require.True(t, ok)

			assert.NotEqualValues(t, fixtureAudience, request.GetGrantedAudience())
			assert.EqualValues(t, fixtureAudience, session.GetSubjectToken()[consts.ClaimAudience])
		})
	}
}

func TestSpec_2_1_ActorToken_SelfIssuedSkipsExchangePolicy(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	client := &rfc8693Client{DefaultClient: newConfidentialClient(), exchangePermitted: false}

	session := newSpecSession("alice")
	req := newExchangeRequest(t, client, session, url.Values{
		consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterActorToken:       {createExchangeAccessToken(t, strategy, store, client, "bob")},
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693IDToken},
		consts.FormParameterSubjectToken:     {"opaque-subject-token"},
	})

	require.NoError(t, newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req))
	assert.Equal(t, client.GetID(), session.GetActorToken()[consts.ClaimClientIdentifier])
}

func TestSpec_2_1_ActorToken_ForeignTokenStillGatedByExchangePolicy(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	actorClient := &rfc8693Client{
		DefaultClient: &oauth2.DefaultClient{
			ID:         "actor-token-client",
			GrantTypes: []string{consts.GrantTypeOAuthTokenExchange},
			Scopes:     []string{consts.ScopeOpenID},
		},
		exchangePermitted: false,
	}

	req := newExchangeRequest(t, newConfidentialClient(), newSpecSession("alice"), url.Values{
		consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterActorToken:       {createExchangeAccessToken(t, strategy, store, actorClient, "bob")},
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693IDToken},
		consts.FormParameterSubjectToken:     {"opaque-subject-token"},
	})

	err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
	assert.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), "The OAuth 2.0 client is not permitted to exchange an actor token issued to client actor-token-client")
}

func TestSpec_2_1_SubjectToken_ForeignTokenStillGatedByExchangePolicy(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	subjectClient := &rfc8693Client{
		DefaultClient: &oauth2.DefaultClient{
			ID:         "subject-token-client",
			GrantTypes: []string{consts.GrantTypeOAuthTokenExchange},
			Scopes:     []string{consts.ScopeOpenID},
		},
		exchangePermitted: false,
	}

	req := newExchangeRequest(t, newConfidentialClient(), newSpecSession("alice"), url.Values{
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, subjectClient, "alice")},
	})

	err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
	assert.ErrorContains(t, oauth2.ErrorToDebugRFC6749Error(err), "The OAuth 2.0 client is not permitted to exchange a subject token issued to client subject-token-client")
}

func TestSpec_5_ForeignTokenOfADocumentClientIsGatedByItsPermittedClients(t *testing.T) {
	const id = "https://client.example.com/cimd.json"

	registered := func(permitted ...string) *oauth2.DefaultRegisteredClient {
		return &oauth2.DefaultRegisteredClient{
			DefaultClient: &oauth2.DefaultClient{
				ID:         id,
				GrantTypes: []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
				Scopes:     []string{consts.ScopeOpenID, consts.ScopeOffline},
			},
			TokenExchangePermittedClientIDs: permitted,
		}
	}

	originals := []struct {
		name     string
		original oauth2.Client
		subject  bool
		actor    bool
	}{
		{name: "ShouldRefuseADocumentClientPermittingNoClient", original: &cimd.Client{DefaultRegisteredClient: registered()}},
		{name: "ShouldRefuseADocumentClientPermittingAnotherClient", original: &cimd.Client{DefaultRegisteredClient: registered("other")}},
		{name: "ShouldAllowADocumentClientPermittingTheClient", original: &cimd.Client{DefaultRegisteredClient: registered("exchange-client")}, subject: true, actor: true},
		{name: "ShouldRefuseACustomDocumentClientPermittingNoClient", original: &documentRegisteredClient{DefaultRegisteredClient: registered()}},
		{name: "ShouldRefuseADocumentClientWhichCanNotListClients", original: &documentClient{DefaultClient: registered().DefaultClient}},
		{name: "ShouldRefuseADocumentClientListingTheClientWhosePolicyRefuses", original: &documentPolicyClient{rfc8693Client: &rfc8693Client{DefaultClient: registered().DefaultClient}, ids: []string{"exchange-client"}}},
		{name: "ShouldApplyTheOwnerRulesToADocumentClientListingTheClientWithoutAPolicy", original: &documentListingClient{DefaultClient: registered().DefaultClient, ids: []string{"exchange-client"}}, subject: true},
		{name: "ShouldApplyTheOwnerRulesToARegisteredClientPermittingAnyClient", original: registered(), subject: true},
		{name: "ShouldRefuseARegisteredClientPermittingAnotherClient", original: registered("other")},
	}

	paths := []struct {
		name  string
		role  string
		actor bool
		form  func(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, original oauth2.Client) url.Values
	}{
		{
			name: "AccessTokenSubject",
			role: "a subject token",
			form: func(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, original oauth2.Client) url.Values {
				return url.Values{
					consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterSubjectToken:     {createOwnedAccessToken(t, strategy, store, original, "alice", consts.ScopeOpenID)},
				}
			},
		},
		{
			name:  "AccessTokenActor",
			role:  "an actor token",
			actor: true,
			form: func(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, original oauth2.Client) url.Values {
				return url.Values{
					consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693AccessToken},
					consts.FormParameterActorToken:       {createOwnedAccessToken(t, strategy, store, original, "bob")},
					consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693IDToken},
					consts.FormParameterSubjectToken:     {"opaque-subject-token"},
				}
			},
		},
	}

	for _, path := range paths {
		for _, tc := range originals {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				cfg, store, strategy := newExchangeFixture(t)

				store.Clients[id] = tc.original

				req := newExchangeRequest(t, newConfidentialClient(), newSpecSession("alice"), path.form(t, strategy, store, tc.original))

				err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)

				if (path.actor && tc.actor) || (!path.actor && tc.subject) {
					require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))

					return
				}

				require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
				assert.Contains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "The OAuth 2.0 client is not permitted to exchange "+path.role+" issued to client "+id)
			})
		}
	}
}

func TestSpec_2_1_ActorToken_GrantedScopesDoNotConstrainRequestedScopes(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	client := store.Clients["my-client"]
	subjectClient := store.Clients["custom-lifespan-client"]

	req := newExchangeRequest(t, client, newSpecSession("alice"), url.Values{
		consts.FormParameterActorTokenType:   {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterActorToken:       {createExchangeAccessToken(t, strategy, store, client, "bob")},
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, subjectClient, "alice", "photos")},
	})

	req.RequestedScope = oauth2.Arguments{"photos"}

	require.NoError(t, newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req))
}

func TestSpec_2_4_Errors_SubjectTokenMissingRequestedScopeReturnsInvalidScope(t *testing.T) {
	cfg, store, strategy := newExchangeFixture(t)

	subjectClient := store.Clients["custom-lifespan-client"]

	req := newExchangeRequest(t, store.Clients["my-client"], newSpecSession("alice"), url.Values{
		consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
		consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, subjectClient, "alice", consts.ScopeOpenID)},
	})

	req.RequestedScope = oauth2.Arguments{"photos"}

	err := newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidScope)
}

func TestSpec_2_2_2_Errors_ExpiredTokenReturnsInvalidRequest(t *testing.T) {
	testCases := []struct {
		name      string
		tokenType string
		key       oauth2.TokenType
		param     string
	}{
		{"ShouldRejectExpiredAccessTokenSubject", consts.TokenTypeRFC8693AccessToken, oauth2.AccessToken, consts.FormParameterSubjectToken},
		{"ShouldRejectExpiredRefreshTokenSubject", consts.TokenTypeRFC8693RefreshToken, oauth2.RefreshToken, consts.FormParameterSubjectToken},
		{"ShouldRejectExpiredAccessTokenActor", consts.TokenTypeRFC8693AccessToken, oauth2.AccessToken, consts.FormParameterActorToken},
		{"ShouldRejectExpiredRefreshTokenActor", consts.TokenTypeRFC8693RefreshToken, oauth2.RefreshToken, consts.FormParameterActorToken},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)

			client := store.Clients["my-client"]
			subjectClient := store.Clients["custom-lifespan-client"]

			issued := newIssuedRequest(subjectClient, "alice", nil, tc.key)
			issued.GetSession().SetExpiresAt(tc.key, time.Now().UTC().Add(-time.Minute))

			var (
				token, signature string
				err              error
			)

			ctx := t.Context()

			if tc.key == oauth2.AccessToken {
				token, signature, err = strategy.GenerateAccessToken(ctx, issued)
				require.NoError(t, err)
				require.NoError(t, store.CreateAccessTokenSession(ctx, signature, issued.Sanitize(nil)))
			} else {
				token, signature, err = strategy.GenerateRefreshToken(ctx, issued)
				require.NoError(t, err)
				require.NoError(t, store.CreateRefreshTokenSession(ctx, signature, "", issued.Sanitize(nil)))
			}

			form := url.Values{
				consts.FormParameterSubjectTokenType: {consts.TokenTypeRFC8693AccessToken},
				consts.FormParameterSubjectToken:     {createExchangeAccessToken(t, strategy, store, subjectClient, "alice")},
			}

			if tc.param == consts.FormParameterSubjectToken {
				form.Set(consts.FormParameterSubjectTokenType, tc.tokenType)
				form.Set(consts.FormParameterSubjectToken, token)
			} else {
				form.Set(consts.FormParameterActorTokenType, tc.tokenType)
				form.Set(consts.FormParameterActorToken, token)
			}

			req := newExchangeRequest(t, client, newSpecSession("alice"), form)

			if tc.key == oauth2.AccessToken {
				err = newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(ctx, req)
			} else {
				err = newRefreshTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(ctx, req)
			}

			require.Error(t, err)
			assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
			assert.NotErrorIs(t, err, oauth2.ErrTokenExpired)
		})
	}
}

func TestExchange_ValidatorOperationalErrorIsNotInvalidRequest(t *testing.T) {
	testCases := []struct {
		name      string
		tokenType string
		key       oauth2.TokenType
	}{
		{"ShouldNotMaskAccessTokenValidatorError", consts.TokenTypeRFC8693AccessToken, oauth2.AccessToken},
		{"ShouldNotMaskRefreshTokenValidatorError", consts.TokenTypeRFC8693RefreshToken, oauth2.RefreshToken},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, store, strategy := newExchangeFixture(t)

			client := store.Clients["my-client"]
			subjectClient := store.Clients["custom-lifespan-client"]

			var token string

			if tc.key == oauth2.AccessToken {
				token = createExchangeAccessToken(t, strategy, store, subjectClient, "alice")
			} else {
				token = createExchangeRefreshToken(t, strategy, store, subjectClient, "alice")
			}

			cfg.GlobalSecret = []byte("short")
			cfg.RotatedGlobalSecretKeys = nil

			req := newExchangeRequest(t, client, newSpecSession("alice"), url.Values{
				consts.FormParameterSubjectTokenType: {tc.tokenType},
				consts.FormParameterSubjectToken:     {token},
			})

			var err error

			if tc.key == oauth2.AccessToken {
				err = newAccessTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)
			} else {
				err = newRefreshTokenTypeHandler(cfg, store, strategy).HandleTokenEndpointRequest(t.Context(), req)
			}

			require.Error(t, err)
			assert.NotErrorIs(t, err, oauth2.ErrInvalidRequest)
			assert.Equal(t, http.StatusInternalServerError, oauth2.ErrorToRFC6749Error(err).CodeField)
		})
	}
}

func newExchangeFixture(t *testing.T) (cfg *oauth2.Config, store *storage.MemoryStore, strategy hoauth2.CoreStrategy) {
	t.Helper()

	cfg = newSpecConfig(t)
	store = storage.NewExampleStore()

	return cfg, store, &hoauth2.HMACCoreStrategy{Enigma: &hmac.HMACStrategy{Config: cfg}, Config: cfg}
}

func newAccessTokenTypeHandler(cfg *oauth2.Config, store Storage, strategy hoauth2.CoreStrategy) *AccessTokenTypeHandler {
	return &AccessTokenTypeHandler{
		Config:               cfg,
		AccessTokenLifespan:  5 * time.Minute,
		RefreshTokenLifespan: 5 * time.Minute,
		CoreStrategy:         strategy,
		ScopeStrategy:        cfg.ScopeStrategy,
		Storage:              store,
	}
}

func newRefreshTokenTypeHandler(cfg *oauth2.Config, store Storage, strategy hoauth2.CoreStrategy) *RefreshTokenTypeHandler {
	return &RefreshTokenTypeHandler{
		Config:               cfg,
		RefreshTokenLifespan: 5 * time.Minute,
		CoreStrategy:         strategy,
		ScopeStrategy:        cfg.ScopeStrategy,
		Storage:              store,
	}
}

func newExchangeRequest(t *testing.T, client oauth2.Client, session *DefaultSession, form url.Values) *oauth2.AccessRequest {
	t.Helper()

	form.Set(consts.FormParameterGrantType, consts.GrantTypeOAuthTokenExchange)

	return &oauth2.AccessRequest{
		GrantTypes: oauth2.Arguments{consts.GrantTypeOAuthTokenExchange},
		Request: oauth2.Request{
			ID:      uuid.New().String(),
			Client:  client,
			Form:    form,
			Session: session,
		},
	}
}

func createExchangeAccessToken(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, client oauth2.Client, subject string, scopes ...string) string {
	t.Helper()

	return createOwnedAccessToken(t, strategy, store, permittingOwner(client), subject, scopes...)
}

func createExchangeRefreshToken(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, client oauth2.Client, subject string, scopes ...string) string {
	t.Helper()

	ctx := t.Context()
	request := newIssuedRequest(client, subject, scopes, oauth2.RefreshToken)

	token, signature, err := strategy.GenerateRefreshToken(ctx, request)
	require.NoError(t, err)
	require.NoError(t, store.CreateRefreshTokenSession(ctx, signature, "", request.Sanitize(nil)))

	return token
}

func createOwnedAccessToken(t *testing.T, strategy hoauth2.CoreStrategy, store *storage.MemoryStore, client oauth2.Client, subject string, scopes ...string) string {
	t.Helper()

	ctx := t.Context()
	request := newIssuedRequest(client, subject, scopes, oauth2.AccessToken)

	token, signature, err := strategy.GenerateAccessToken(ctx, request)
	require.NoError(t, err)
	require.NoError(t, store.CreateAccessTokenSession(ctx, signature, request.Sanitize(nil)))

	return token
}

func newIssuedRequest(client oauth2.Client, subject string, scopes []string, key oauth2.TokenType) *oauth2.AccessRequest {
	request := newUnaddressedRequest(client, subject, scopes, key)

	grantFixtureAudience(request)

	return request
}

func grantFixtureAudience(request *oauth2.AccessRequest) {
	for _, audience := range fixtureAudience {
		request.GrantAudience(audience)
	}
}

func registerFixtureAudience(t *testing.T, client oauth2.Client) {
	t.Helper()

	c, ok := client.(*oauth2.DefaultClient)
	require.True(t, ok)

	c.Audience = append(c.Audience, fixtureAudience...)
}

func newUnaddressedRequest(client oauth2.Client, subject string, scopes []string, key oauth2.TokenType) *oauth2.AccessRequest {
	return &oauth2.AccessRequest{
		GrantTypes: oauth2.Arguments{consts.GrantTypeAuthorizationCode},
		Request: oauth2.Request{
			ID:           uuid.New().String(),
			Client:       client,
			GrantedScope: scopes,
			Session: &oauth2.DefaultSession{
				Username: subject,
				Subject:  subject,
				ExpiresAt: map[oauth2.TokenType]time.Time{
					key: time.Now().UTC().Add(10 * time.Minute),
				},
			},
		},
	}
}

type documentPolicyClient struct {
	*rfc8693Client

	ids []string
}

func (c *documentPolicyClient) IsClientIDMetadataDocumentClient() bool { return true }

func (c *documentPolicyClient) GetTokenExchangePermittedClientIDs() []string { return c.ids }

type documentListingClient struct {
	*oauth2.DefaultClient

	ids []string
}

func (c *documentListingClient) IsClientIDMetadataDocumentClient() bool { return true }

func (c *documentListingClient) GetTokenExchangePermittedClientIDs() []string { return c.ids }

type documentRegisteredClient struct {
	*oauth2.DefaultRegisteredClient
}

func (c *documentRegisteredClient) IsClientIDMetadataDocumentClient() bool { return true }

type documentClient struct {
	*oauth2.DefaultClient
}

func (c *documentClient) IsClientIDMetadataDocumentClient() bool { return true }

var (
	_ TokenExchangePermittedClientsClient = (*oauth2.DefaultRegisteredClient)(nil)
	_ TokenExchangePermittedClientsClient = (*cimd.Client)(nil)
)
