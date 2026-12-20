// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/internal/clone/clonetest"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestStoredTokenSessionRestoresTheGrantOfAnotherSessionType(t *testing.T) {
	types := map[string]func() oauth2.Session{
		"Default":  func() oauth2.Session { return &oauth2.DefaultSession{} },
		"OpenID":   func() oauth2.Session { return openid.NewDefaultSession() },
		"JWT":      func() oauth2.Session { return &hoauth2.JWTSession{} },
		"Exchange": func() oauth2.Session { return NewDefaultSession() },
	}

	permissions := &oauth2.GrantPermissions{Scopes: []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}}}}

	for from, stored := range types {
		for to, target := range types {
			t.Run(from+"To"+to, func(t *testing.T) {
				session := stored()
				session.(oauth2.GrantManagementSession).SetGrantID("grant-1")
				session.(oauth2.GrantManagementSession).SetGrantPermissions(permissions)

				data, err := json.Marshal(session)
				require.NoError(t, err)

				restored := target()
				require.NoError(t, json.Unmarshal(data, &storedTokenSession{Session: restored}))

				assert.Equal(t, "grant-1", restored.(oauth2.GrantManagementSession).GetGrantID())
				assert.Equal(t, permissions, restored.(oauth2.GrantManagementSession).GetGrantPermissions())
			})
		}
	}
}

func TestDefaultSessionSetClaimActor(t *testing.T) {
	act := map[string]any{consts.ClaimSubject: "actor"}

	testCases := []struct {
		name    string
		session *DefaultSession
	}{
		{
			name:    "ShouldNotPanicOnZeroValueSession",
			session: &DefaultSession{},
		},
		{
			name:    "ShouldNotPanicWithEmbeddedSessionButNilExtra",
			session: &DefaultSession{DefaultSession: openid.NewDefaultSession()},
		},
		{
			name:    "ShouldNotPanicOnConstructedSession",
			session: NewDefaultSession(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				tc.session.SetClaimActor(act)
			})

			assert.Equal(t, act, tc.session.Extra[consts.ClaimActor])
			assert.Equal(t, act, tc.session.AccessTokenClaimsMap()[consts.ClaimActor])
		})
	}
}

func TestDefaultSessionSetClaimActorNilRemovesTheClaim(t *testing.T) {
	session := NewDefaultSession()
	session.SetClaimActor(map[string]any{consts.ClaimSubject: "actor"})

	session.SetClaimActor(nil)

	assert.NotContains(t, session.Extra, consts.ClaimActor)
	assert.NotContains(t, session.Claims.Extra, consts.ClaimActor)
	assert.NotContains(t, session.AccessTokenClaimsMap(), consts.ClaimActor)
}

func TestDefaultSessionSetClaimActorAfterRoundTrip(t *testing.T) {
	data, err := json.Marshal(NewDefaultSession())
	require.NoError(t, err)

	members := map[string]json.RawMessage{}

	require.NoError(t, json.Unmarshal(data, &members))
	assert.NotContains(t, members, "extra", "omitempty is what makes the nil map reachable through storage")

	session := &DefaultSession{}

	require.NoError(t, json.Unmarshal(data, session))
	require.Nil(t, session.Extra, "the round trip must reproduce the nil map this guards against")

	act := map[string]any{consts.ClaimSubject: "actor"}

	require.NotPanics(t, func() {
		session.SetClaimActor(act)
	})

	assert.Equal(t, act, session.Extra[consts.ClaimActor])
}

func TestNewDefaultSession(t *testing.T) {
	session := NewDefaultSession()

	require.NotNil(t, session.Extra)
	require.NotNil(t, session.DefaultSession)
	require.NotNil(t, session.Claims)
	require.NotNil(t, session.Headers)
}

func TestDefaultSessionClone(t *testing.T) {
	t.Run("ShouldReturnNilForNilReceiver", func(t *testing.T) {
		var s *DefaultSession

		assert.Nil(t, s.Clone())
	})

	t.Run("ShouldDeepCopyEveryField", func(t *testing.T) {
		now := time.Unix(1700000000, 0).UTC()

		s := &DefaultSession{
			DefaultSession: &openid.DefaultSession{
				Claims: &jwt.IDTokenClaims{
					JTI:                                 "jti",
					Issuer:                              "https://auth.example.com",
					Subject:                             "peter",
					Audience:                            []string{"client"},
					ExpirationTime:                      jwt.NewNumericDate(now.Add(time.Hour)),
					IssuedAt:                            jwt.NewNumericDate(now),
					AuthTime:                            jwt.NewNumericDate(now),
					Nonce:                               "nonce",
					SessionID:                           "sid",
					AuthenticationContextClassReference: "acr",
					AuthenticationMethodsReferences:     []string{"pwd"},
					AuthorizedParty:                     "client",
					AccessTokenHash:                     "at_hash",
					CodeHash:                            "c_hash",
					StateHash:                           "s_hash",
					Confirmation:                        map[string]any{"jwk": map[string]any{"kty": "EC"}},
					Extra:                               map[string]any{consts.ClaimActor: map[string]any{consts.ClaimSubject: "actor"}},
				},
				Headers:                              &jwt.Headers{Extra: map[string]any{"typ": "JWT"}},
				ExpiresAt:                            map[oauth2.TokenType]time.Time{oauth2.IDToken: now.Add(time.Hour)},
				Username:                             "peter@example",
				Subject:                              "peter",
				JWKThumbprint:                        "jkt",
				ClientCertificateThumbprint:          "x5t",
				ClientAttestationJWKThumbprint:       "attestation-jkt",
				PublicKeyJWK:                         []byte(`{"kty":"EC"}`),
				RequestedJWKThumbprint:               "requested-jkt",
				KeyBindingGranted:                    true,
				RequestedAuthenticationContextClaims: []string{"acr"},
				ExpiryDeadline:                       time.Unix(1700003600, 0).UTC(),
				RefreshTokenMode:                     oauth2.RefreshTokenModeOnline,
				AccessTokenDigest:                    "digest",
				ApprovalID:                           "approval",
				UserCodeBindingSubject:               "peter",
				RequestedAt:                          now,
				GrantID:                              "grant-1",
				GrantManagementAction:                oauth2.GrantManagementActionMerge,
				GrantGeneration:                      3,
				GrantApprovedAt:                      time.Unix(1700000000, 0).UTC(),
				GrantPermissions: &oauth2.GrantPermissions{
					Scopes: []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}, Audience: []string{"https://rs1"}}},
					Claims: []string{"email"},
					AuthorizationDetails: oauth2.AuthorizationDetails{{
						Type:       "account_information",
						Locations:  []string{"https://rs1"},
						Actions:    []string{"read"},
						DataTypes:  []string{"balances"},
						Identifier: new("account-1"),
						Privileges: []string{"admin"},
						Extra:      map[string]any{"limit": map[string]any{"currency": "EUR"}},
					}},
				},
			},
			ActorToken:     map[string]any{consts.ClaimSubject: "actor"},
			SubjectToken:   map[string]any{consts.ClaimSubject: "peter"},
			Extra:          map[string]any{consts.ClaimActor: map[string]any{consts.ClaimSubject: "actor"}},
			ExpiryDeadline: now.Add(time.Hour),
		}

		cloned, ok := s.Clone().(*DefaultSession)
		require.True(t, ok)

		assert.Equal(t, s.ActorToken, cloned.ActorToken)
		assert.Equal(t, s.SubjectToken, cloned.SubjectToken)
		assert.Equal(t, s.Extra, cloned.Extra)
		assert.Equal(t, s.GetSubject(), cloned.GetSubject())

		clonetest.AssertDeepCopy(t, s, cloned)
	})
}
