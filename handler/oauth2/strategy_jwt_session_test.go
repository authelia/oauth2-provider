// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/clone/clonetest"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestJWTSessionGrantManagementJSON(t *testing.T) {
	var session *JWTSession

	assert.Empty(t, session.GetGrantID())
	assert.Empty(t, session.GetGrantManagementAction())
	assert.Nil(t, session.GetGrantPermissions())

	data, err := json.Marshal(&JWTSession{})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "grant_")

	permissions := &oauth2.GrantPermissions{
		Scopes:               []oauth2.GrantScope{{Scope: "read", Resource: []string{"https://rs1"}, Audience: []string{"https://rs1"}}},
		Claims:               []string{"email"},
		AuthorizationDetails: oauth2.AuthorizationDetails{{Type: "account_information", Actions: []string{"read"}}},
	}

	have := &JWTSession{}
	have.SetGrantID("grant-1")
	have.SetGrantManagementAction(oauth2.GrantManagementActionMerge)
	have.SetGrantPermissions(permissions)

	data, err = json.Marshal(have)
	require.NoError(t, err)

	session = &JWTSession{}
	require.NoError(t, json.Unmarshal(data, session))

	assert.Equal(t, "grant-1", session.GetGrantID())
	assert.Equal(t, oauth2.GrantManagementActionMerge, session.GetGrantManagementAction())
	assert.Equal(t, permissions, session.GetGrantPermissions())
}

func TestJWTSessionMTLSBinding(t *testing.T) {
	var session *JWTSession

	assert.Empty(t, session.GetClientCertificateSHA256Thumbprint())

	session = &JWTSession{}

	session.SetClientCertificateSHA256Thumbprint("test-x5t")

	assert.Equal(t, "test-x5t", session.GetClientCertificateSHA256Thumbprint())
}

func TestJWTSessionConfirmationRoundTrip(t *testing.T) {
	var source oauth2.MTLSBoundSession = &JWTSession{}

	source.SetClientCertificateSHA256Thumbprint("round-trip-value")

	claims := map[string]any{}

	oauth2.ApplyConfirmation(t.Context(), &oauth2.Config{DPoPEnabled: true, MTLSEnabled: true}, claims, source.(oauth2.Session))

	cnf, ok := claims[jwt.ClaimConfirmation].(map[string]any)
	require.True(t, ok, "expected cnf to be present and a map, got %#v", claims[jwt.ClaimConfirmation])
	assert.Equal(t, "round-trip-value", cnf[jwt.ClaimConfirmationX509SHA256Thumbprint])

	restored := &JWTSession{}

	oauth2.RestoreConfirmation(claims, restored)

	assert.Equal(t, "round-trip-value", restored.GetClientCertificateSHA256Thumbprint())
}

func TestJWTSessionClone(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldReturnNilForNilReceiver",
			check: func(t *testing.T) {
				var s *JWTSession

				assert.Nil(t, s.Clone())
			},
		},
		{
			name: "ShouldPreserveNilFields",
			check: func(t *testing.T) {
				assert.Equal(t, &JWTSession{}, (&JWTSession{}).Clone())
			},
		},
		{
			name: "ShouldDeepCopyEveryField",
			check: func(t *testing.T) {
				now := time.Unix(1700000000, 0).UTC()

				s := &JWTSession{
					JWTClaims: &jwt.JWTClaims{
						Subject:    "alice",
						Issuer:     "https://auth.example.com",
						Audience:   []string{"https://api.example.com"},
						JTI:        "jti",
						IssuedAt:   now,
						NotBefore:  now,
						ExpiresAt:  now.Add(time.Hour),
						Scope:      []string{"openid"},
						Extra:      map[string]any{"act": map[string]any{"sub": "bob"}},
						ScopeField: jwt.JWTScopeFieldList,
					},
					JWTHeader:                      &jwt.Headers{Extra: map[string]any{"typ": "at+jwt"}},
					ExpiresAt:                      map[oauth2.TokenType]time.Time{oauth2.AccessToken: now.Add(time.Hour)},
					Username:                       "alice@example",
					Subject:                        "alice",
					JWKThumbprint:                  "jkt",
					ClientCertificateThumbprint:    "x5t",
					ClientAttestationJWKThumbprint: "attestation-jkt",
					RequestedJWKThumbprint:         "requested-jkt",
					PublicKeyJWK:                   []byte(`{"kty":"EC"}`),
					KeyBindingGranted:              true,
					ExpiryDeadline:                 time.Unix(1700003600, 0).UTC(),
					RefreshTokenMode:               oauth2.RefreshTokenModeOnline,
					AccessTokenDigest:              "digest",
					UserCodeBindingSubject:         "peter",
					GrantID:                        "grant-1",
					GrantManagementAction:          oauth2.GrantManagementActionMerge,
					GrantGeneration:                3,
					GrantApprovedAt:                time.Unix(1700000000, 0).UTC(),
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
				}

				clonetest.AssertDeepCopy(t, s, s.Clone())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestJWTSessionGetJWTHeader(t *testing.T) {
	const customType = "custom+jwt"

	testCases := []struct {
		name     string
		session  func(t *testing.T) *JWTSession
		expected any
	}{
		{
			name:     "ShouldDefaultTheTypeWithoutAHeader",
			session:  func(t *testing.T) *JWTSession { return &JWTSession{} },
			expected: jwt.JSONWebTokenTypeAccessToken,
		},
		{
			name:     "ShouldDefaultTheTypeForAHeaderWithoutExtra",
			session:  func(t *testing.T) *JWTSession { return &JWTSession{JWTHeader: &jwt.Headers{}} },
			expected: jwt.JSONWebTokenTypeAccessToken,
		},
		{
			name: "ShouldDefaultTheTypeForAHeaderRestoredWithNullExtra",
			session: func(t *testing.T) *JWTSession {
				session := &JWTSession{}

				require.NoError(t, json.Unmarshal([]byte(`{"JWTHeader":{"extra":null}}`), session))
				require.NotNil(t, session.JWTHeader)
				require.Nil(t, session.JWTHeader.Extra)

				return session
			},
			expected: jwt.JSONWebTokenTypeAccessToken,
		},
		{
			name: "ShouldKeepAnExistingType",
			session: func(t *testing.T) *JWTSession {
				return &JWTSession{JWTHeader: &jwt.Headers{Extra: map[string]any{jwt.JSONWebTokenHeaderType: customType}}}
			},
			expected: customType,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := tc.session(t)

			require.NotPanics(t, func() { session.GetJWTHeader() })
			assert.Equal(t, tc.expected, session.GetJWTHeader().Get(jwt.JSONWebTokenHeaderType))
		})
	}
}

func TestJWTSessionOmitsEmptyBindingFields(t *testing.T) {
	bindings := []string{"JWKThumbprint", "ClientCertificateThumbprint", "ClientAttestationJWKThumbprint", "RequestedJWKThumbprint", "PublicKeyJWK", "KeyBindingGranted"}

	t.Run("ShouldOmitWhenUnbound", func(t *testing.T) {
		data, err := json.Marshal(&JWTSession{Subject: "peter"})
		require.NoError(t, err)

		var raw map[string]any

		require.NoError(t, json.Unmarshal(data, &raw))

		for _, key := range bindings {
			assert.NotContains(t, raw, key)
		}
	})

	t.Run("ShouldKeepTheFieldNamesWhenBound", func(t *testing.T) {
		data, err := json.Marshal(&JWTSession{
			JWKThumbprint:                  "jkt",
			ClientCertificateThumbprint:    "x5t",
			ClientAttestationJWKThumbprint: "attestation-jkt",
			RequestedJWKThumbprint:         "dpop_jkt",
			PublicKeyJWK:                   []byte(`{"kty":"EC"}`),
			KeyBindingGranted:              true,
		})
		require.NoError(t, err)

		var raw map[string]any

		require.NoError(t, json.Unmarshal(data, &raw))

		for _, key := range bindings {
			assert.Contains(t, raw, key)
		}
	})

	t.Run("ShouldNotClearABindingWhenHydratingAnUnboundSession", func(t *testing.T) {
		data, err := json.Marshal(&JWTSession{Subject: "peter"})
		require.NoError(t, err)

		session := &JWTSession{JWKThumbprint: "jkt", ClientCertificateThumbprint: "x5t"}

		require.NoError(t, json.Unmarshal(data, session))

		assert.Equal(t, "peter", session.Subject)
		assert.Equal(t, "jkt", session.JWKThumbprint)
		assert.Equal(t, "x5t", session.ClientCertificateThumbprint)
	})
}
