// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestDPoPIsEnforcedOnRefreshTokenRequests(t *testing.T) {
	provider, _ := newRefreshProvider(t)

	key := newPARProofKey(t)
	jkt := thumbprintOf(t, key)

	code := authorizeForCode(t, provider, jkt)

	response, err := tokenRequest(t, provider, url.Values{
		consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
		consts.FormParameterAuthorizationCode: []string{code},
		consts.FormParameterRedirectURI:       []string{rtRedirectURI},
	}, signPARProof(t, key, "rt-1", testTokenEndpoint, nil))
	require.NoError(t, err)

	assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())

	refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
	require.NotEmpty(t, refreshToken)

	t.Run("ShouldRejectRefreshWithoutAProof", func(t *testing.T) {
		_, err := tokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{refreshToken},
		}, "")

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
	})

	t.Run("ShouldAcceptRefreshWithTheBoundKeyAndStayBound", func(t *testing.T) {
		refreshed, err := tokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{refreshToken},
		}, signPARProof(t, key, "rt-2", testTokenEndpoint, nil))

		require.NoError(t, err)

		assert.Equal(t, oauth2.DPoPAccessToken, refreshed.GetTokenType())

		rotated, _ := refreshed.ToMap()[consts.AccessResponseRefreshToken].(string)
		require.NotEmpty(t, rotated)

		_, err = tokenRequest(t, provider, url.Values{
			consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
			consts.FormParameterRefreshToken: []string{rotated},
		}, "")

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
	})
}

func TestDPoPRefreshRebindsAConfidentialClientToThePresentedKey(t *testing.T) {
	stores := []func() (store any, clients map[string]oauth2.Client){
		func() (any, map[string]oauth2.Client) {
			store := storage.NewMemoryStore()

			return store, store.Clients
		},
		func() (any, map[string]oauth2.Client) {
			store := storage.NewHydratingMemoryStore()

			return store, store.Clients
		},
	}

	for _, newStore := range stores {
		store, clients := newStore()

		t.Run(fmt.Sprintf("%T", store), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)

			provider := ComposeAllEnabled(&oauth2.Config{DPoPEnabled: true, GlobalSecret: []byte("some-cool-secret-that-is-32bytes"), RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}, store, key)

			clients[rtClientID] = &oauth2.DefaultClient{
				ID:            rtClientID,
				ClientSecret:  oauth2.NewPlainTextClientSecret(rtSecret),
				RedirectURIs:  []string{rtRedirectURI},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
				GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
				Scopes:        []string{consts.ScopeOffline},
			}

			original := newPARProofKey(t)

			response, err := tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{authorizeForCode(t, provider, thumbprintOf(t, original))},
				consts.FormParameterRedirectURI:       []string{rtRedirectURI},
			}, signPARProof(t, original, "rebind-1", testTokenEndpoint, nil))
			require.NoError(t, err)

			refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
			require.NotEmpty(t, refreshToken)

			rotated := newPARProofKey(t)

			response, err = tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, signPARProof(t, rotated, "rebind-2", testTokenEndpoint, nil))
			require.NoError(t, err)

			assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())

			_, requester, err := provider.IntrospectToken(t.Context(), response.GetAccessToken(), oauth2.AccessToken, &oauth2.DefaultSession{})
			require.NoError(t, err)

			session, ok := requester.GetSession().(oauth2.DPoPBoundSession)
			require.True(t, ok)

			assert.Equal(t, thumbprintOf(t, rotated), session.GetDPoPJWKThumbprint())

			refreshToken, _ = response.ToMap()[consts.AccessResponseRefreshToken].(string)
			require.NotEmpty(t, refreshToken)

			_, requester, err = provider.IntrospectToken(t.Context(), refreshToken, oauth2.RefreshToken, &oauth2.DefaultSession{})
			require.NoError(t, err)

			session, ok = requester.GetSession().(oauth2.DPoPBoundSession)
			require.True(t, ok)

			assert.Equal(t, thumbprintOf(t, rotated), session.GetDPoPJWKThumbprint())

			_, err = tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, "")

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
		})
	}
}

func TestDPoPRefreshWithoutRotationRebindsTheRefreshToken(t *testing.T) {
	stores := []func() (store any, clients map[string]oauth2.Client){
		func() (any, map[string]oauth2.Client) {
			store := storage.NewMemoryStore()

			return store, store.Clients
		},
		func() (any, map[string]oauth2.Client) {
			store := storage.NewHydratingMemoryStore()

			return store, store.Clients
		},
	}

	for _, newStore := range stores {
		store, clients := newStore()

		t.Run(fmt.Sprintf("%T", store), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)

			provider := ComposeAllEnabled(&oauth2.Config{DPoPEnabled: true, DisableRefreshTokenRotation: true, GlobalSecret: []byte("some-cool-secret-that-is-32bytes"), RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}, store, key)

			clients[rtClientID] = &oauth2.DefaultClient{
				ID:            rtClientID,
				ClientSecret:  oauth2.NewPlainTextClientSecret(rtSecret),
				RedirectURIs:  []string{rtRedirectURI},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
				GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
				Scopes:        []string{consts.ScopeOffline},
			}

			original := newPARProofKey(t)

			response, err := tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{authorizeForCode(t, provider, thumbprintOf(t, original))},
				consts.FormParameterRedirectURI:       []string{rtRedirectURI},
			}, signPARProof(t, original, "rebind-norotate-0", testTokenEndpoint, nil))
			require.NoError(t, err)

			refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
			require.NotEmpty(t, refreshToken)

			rotated := newPARProofKey(t)
			jkt := thumbprintOf(t, rotated)

			for i := range 2 {
				response, err = tokenRequest(t, provider, url.Values{
					consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: []string{refreshToken},
				}, signPARProof(t, rotated, fmt.Sprintf("rebind-norotate-%d", i+1), testTokenEndpoint, nil))
				require.NoError(t, err, "refresh %d", i)

				assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())
				assert.NotContains(t, response.ToMap(), consts.AccessResponseRefreshToken)

				for tokenType, token := range map[oauth2.TokenType]string{oauth2.AccessToken: response.GetAccessToken(), oauth2.RefreshToken: refreshToken} {
					_, requester, err := provider.IntrospectToken(t.Context(), token, tokenType, &oauth2.DefaultSession{})
					require.NoError(t, err)

					session, ok := requester.GetSession().(oauth2.DPoPBoundSession)
					require.True(t, ok)

					assert.Equal(t, jkt, session.GetDPoPJWKThumbprint(), "refresh %d %s", i, tokenType)
				}
			}

			_, err = tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, "")

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The request requires a DPoP proof but none was provided.")
		})
	}
}

func TestDPoPStrictRefreshTokenBindingRejectsAConfidentialClientWithAnotherKey(t *testing.T) {
	stores := []func() (store any, clients map[string]oauth2.Client){
		func() (any, map[string]oauth2.Client) {
			store := storage.NewMemoryStore()

			return store, store.Clients
		},
		func() (any, map[string]oauth2.Client) {
			store := storage.NewHydratingMemoryStore()

			return store, store.Clients
		},
	}

	for _, newStore := range stores {
		store, clients := newStore()

		t.Run(fmt.Sprintf("%T", store), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)

			provider := ComposeAllEnabled(&oauth2.Config{DPoPEnabled: true, DPoPStrictRefreshTokenBinding: true, GlobalSecret: []byte("some-cool-secret-that-is-32bytes"), RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}, store, key)

			clients[rtClientID] = &oauth2.DefaultClient{
				ID:            rtClientID,
				ClientSecret:  oauth2.NewPlainTextClientSecret(rtSecret),
				RedirectURIs:  []string{rtRedirectURI},
				ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
				GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
				Scopes:        []string{consts.ScopeOffline},
			}

			original := newPARProofKey(t)

			response, err := tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterAuthorizationCode: []string{authorizeForCode(t, provider, thumbprintOf(t, original))},
				consts.FormParameterRedirectURI:       []string{rtRedirectURI},
			}, signPARProof(t, original, "strict-1", testTokenEndpoint, nil))
			require.NoError(t, err)

			refreshToken, _ := response.ToMap()[consts.AccessResponseRefreshToken].(string)
			require.NotEmpty(t, refreshToken)

			_, err = tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, signPARProof(t, newPARProofKey(t), "strict-2", testTokenEndpoint, nil))

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "The DPoP proof is missing or invalid. The DPoP proof key does not match the key the grant is bound to.")

			response, err = tokenRequest(t, provider, url.Values{
				consts.FormParameterGrantType:    []string{consts.GrantTypeRefreshToken},
				consts.FormParameterRefreshToken: []string{refreshToken},
			}, signPARProof(t, original, "strict-3", testTokenEndpoint, nil))
			require.NoError(t, err)

			assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())
		})
	}
}

func TestTokenEndpointDPoPNonceRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	store := storage.NewMemoryStore()
	config := &oauth2.Config{DPoPEnabled: true, DPoPNonceRequired: true, GlobalSecret: []byte("some-cool-secret-that-is-32bytes"), RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}

	provider := ComposeAllEnabled(config, store, key)

	store.Clients[rtClientID] = &oauth2.DefaultClient{
		ID:            rtClientID,
		ClientSecret:  oauth2.NewPlainTextClientSecret(rtSecret),
		RedirectURIs:  []string{rtRedirectURI},
		ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:        []string{consts.ScopeOffline},
	}

	proofKey := newPARProofKey(t)
	code := authorizeForCode(t, provider, thumbprintOf(t, proofKey))

	ctx := t.Context()

	form := func() url.Values {
		return url.Values{
			consts.FormParameterGrantType:         []string{consts.GrantTypeAuthorizationCode},
			consts.FormParameterAuthorizationCode: []string{code},
			consts.FormParameterRedirectURI:       []string{rtRedirectURI},
		}
	}

	_, err = tokenRequest(t, provider, form(), signPARProof(t, proofKey, "nonce-1", testTokenEndpoint, nil))
	require.Error(t, err)

	assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), "Authorization server requires nonce in DPoP proof. The DPoP proof is missing the required 'nonce' claim.")

	rw := httptest.NewRecorder()
	provider.WriteAccessError(ctx, rw, nil, err)

	nonce := rw.Header().Get(consts.HeaderDPoPNonce)
	require.NotEmpty(t, nonce)

	response, err := tokenRequest(t, provider, form(),
		signPARProof(t, proofKey, "nonce-2", testTokenEndpoint, map[string]any{consts.ClaimNonce: nonce}))
	require.NoError(t, err)

	assert.Equal(t, oauth2.DPoPAccessToken, response.GetTokenType())

	rw = httptest.NewRecorder()

	requester := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
	requester.Session.(*oauth2.DefaultSession).SetDPoPJWKThumbprint(thumbprintOf(t, proofKey))

	provider.WriteAccessResponse(ctx, rw, requester, response)

	assert.NotEmpty(t, rw.Header().Get(consts.HeaderDPoPNonce))
}

func newRefreshProvider(t *testing.T) (oauth2.Provider, *storage.MemoryStore) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	store := storage.NewMemoryStore()
	config := &oauth2.Config{DPoPEnabled: true, GlobalSecret: []byte("some-cool-secret-that-is-32bytes"), RFC7591ClientRegistrationGlobalSecret: []byte("a-completely-different-secret-at-least-32b")}

	provider := ComposeAllEnabled(config, store, key)

	store.Clients[rtClientID] = &oauth2.DefaultClient{
		ID:            rtClientID,
		ClientSecret:  oauth2.NewPlainTextClientSecret(rtSecret),
		RedirectURIs:  []string{rtRedirectURI},
		ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow},
		GrantTypes:    []string{consts.GrantTypeAuthorizationCode, consts.GrantTypeRefreshToken},
		Scopes:        []string{consts.ScopeOffline},
	}

	return provider, store
}

func tokenRequest(t *testing.T, provider oauth2.Provider, form url.Values, proof string) (oauth2.AccessResponder, error) {
	t.Helper()

	form.Set(consts.FormParameterClientID, rtClientID)
	form.Set(consts.FormParameterClientSecret, rtSecret)

	response, _, err := testAccessResponse(t.Context(), provider, testTokenHTTPRequest(form, proof, nil))

	return response, err
}

func authorizeForCode(t *testing.T, provider oauth2.Provider, jkt string) string {
	t.Helper()

	return testAuthorizeForCode(t, provider, rtClientID, rtRedirectURI, url.Values{consts.FormParameterDPoPJKT: []string{jkt}})
}
