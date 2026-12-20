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

	"authelia.com/provider/oauth2/internal/clone/clonetest"
)

func TestDefaultSessionNil(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T, s *DefaultSession)
	}{
		{
			name: "ShouldReturnEmptySubjectForNilReceiver",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Empty(t, s.GetSubject())
			},
		},
		{
			name: "ShouldReturnEmptyUsernameForNilReceiver",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Empty(t, s.GetUsername())
			},
		},
		{
			name: "ShouldReturnNilCloneForNilReceiver",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Nil(t, s.Clone())
			},
		},
		{
			name: "ShouldReturnNilExtraClaimsForNilReceiver",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Nil(t, s.GetExtraClaims())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var s *DefaultSession
			tc.check(t, s)
		})
	}
}

func TestDefaultSessionZeroValue(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T, s *DefaultSession)
	}{
		{
			name: "ShouldReturnEmptySubject",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Empty(t, s.GetSubject())
			},
		},
		{
			name: "ShouldReturnEmptyUsername",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Empty(t, s.GetUsername())
			},
		},
		{
			name: "ShouldReturnEmptyClone",
			check: func(t *testing.T, s *DefaultSession) {
				assert.Empty(t, s.Clone())
			},
		},
		{
			name: "ShouldReturnZeroTimeForUnsetExpiresAt",
			check: func(t *testing.T, s *DefaultSession) {
				assert.True(t, s.GetExpiresAt(AccessToken).IsZero())
			},
		},
		{
			name: "ShouldReturnEmptyExtraClaimsMap",
			check: func(t *testing.T, s *DefaultSession) {
				actual := s.GetExtraClaims()
				require.NotNil(t, actual)
				assert.Empty(t, actual)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := new(DefaultSession)
			tc.check(t, s)
		})
	}
}

func TestDefaultSessionSetters(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldSetAndGetSubject",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				s.SetSubject("alice")
				assert.Equal(t, "alice", s.GetSubject())
			},
		},
		{
			name: "ShouldSetAndGetExpiresAt",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				expiry := time.Now().Add(time.Hour).Truncate(time.Second)
				s.SetExpiresAt(AccessToken, expiry)
				assert.Equal(t, expiry, s.GetExpiresAt(AccessToken))
			},
		},
		{
			name: "ShouldSetExpiresAtIndependentlyPerTokenType",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				accessExpiry := time.Now().Add(time.Hour).Truncate(time.Second)
				refreshExpiry := time.Now().Add(24 * time.Hour).Truncate(time.Second)

				s.SetExpiresAt(AccessToken, accessExpiry)
				s.SetExpiresAt(RefreshToken, refreshExpiry)
				assert.Equal(t, accessExpiry, s.GetExpiresAt(AccessToken))
				assert.Equal(t, refreshExpiry, s.GetExpiresAt(RefreshToken))
			},
		},
		{
			name: "ShouldInitializeExpiresAtMapLazilyOnGet",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				assert.Nil(t, s.ExpiresAt)
				assert.True(t, s.GetExpiresAt(AccessToken).IsZero())
				assert.NotNil(t, s.ExpiresAt)
			},
		},
		{
			name: "ShouldReturnUsername",
			check: func(t *testing.T) {
				s := &DefaultSession{Username: "bob"}
				assert.Equal(t, "bob", s.GetUsername())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestDefaultSessionGetExtraClaims(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldInitializeExtraClaimsLazily",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				assert.Nil(t, s.Extra)
				actual := s.GetExtraClaims()
				assert.NotNil(t, actual)
				assert.Empty(t, actual)
				assert.NotNil(t, s.Extra)
			},
		},
		{
			name: "ShouldReturnInPlaceMutableMap",
			check: func(t *testing.T) {
				s := &DefaultSession{}
				s.GetExtraClaims()["foo"] = "bar"
				assert.Equal(t, "bar", s.GetExtraClaims()["foo"])
				assert.Equal(t, "bar", s.Extra["foo"])
			},
		},
		{
			name: "ShouldReturnExistingExtra",
			check: func(t *testing.T) {
				s := &DefaultSession{Extra: map[string]any{"hello": "world"}}
				actual := s.GetExtraClaims()
				assert.Equal(t, "world", actual["hello"])
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestDefaultSession_DPoPPublicKeyJWK(t *testing.T) {
	var session *DefaultSession

	assert.Nil(t, session.GetDPoPPublicKeyJWK())

	session = &DefaultSession{}

	assert.Nil(t, session.GetDPoPPublicKeyJWK())

	session.SetDPoPPublicKeyJWK([]byte(`{"kty":"EC"}`))

	assert.Equal(t, []byte(`{"kty":"EC"}`), session.GetDPoPPublicKeyJWK())

	var _ DPoPBoundSession = session
}

func TestDefaultSession_RequestedDPoPJWKThumbprint(t *testing.T) {
	var session *DefaultSession

	assert.Empty(t, session.GetRequestedDPoPJWKThumbprint())

	session = &DefaultSession{}

	assert.Empty(t, session.GetRequestedDPoPJWKThumbprint())

	session.SetRequestedDPoPJWKThumbprint("requested-jkt")

	assert.Equal(t, "requested-jkt", session.GetRequestedDPoPJWKThumbprint())

	session.SetDPoPJWKThumbprint("bound-jkt")

	assert.Equal(t, "requested-jkt", session.GetRequestedDPoPJWKThumbprint())
	assert.Equal(t, "bound-jkt", session.GetDPoPJWKThumbprint())
}

func TestDefaultSessionClone(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldDeepCopyExpiresAt",
			check: func(t *testing.T) {
				expiry := time.Now().Add(time.Hour).Truncate(time.Second)
				s := &DefaultSession{Subject: "alice", Username: "alice@example"}
				s.SetExpiresAt(AccessToken, expiry)

				cloned := s.Clone().(*DefaultSession)
				assert.Equal(t, s.Subject, cloned.Subject)
				assert.Equal(t, s.Username, cloned.Username)
				assert.Equal(t, expiry, cloned.GetExpiresAt(AccessToken))

				newExpiry := time.Now().Add(48 * time.Hour).Truncate(time.Second)
				s.SetExpiresAt(AccessToken, newExpiry)
				assert.Equal(t, expiry, cloned.GetExpiresAt(AccessToken))
			},
		},
		{
			name: "ShouldDeepCopyEveryField",
			check: func(t *testing.T) {
				s := &DefaultSession{
					ExpiresAt:                      map[TokenType]time.Time{AccessToken: time.Unix(1700000000, 0).UTC()},
					Username:                       "alice@example",
					Subject:                        "alice",
					Extra:                          map[string]any{"act": map[string]any{"sub": "bob"}, "groups": []any{"admin"}},
					JWKThumbprint:                  "jkt",
					ClientCertificateThumbprint:    "x5t",
					ClientAttestationJWKThumbprint: "attestation-jkt",
					UserCodeBindingSubject:         "peter",
					PublicKeyJWK:                   []byte(`{"kty":"EC"}`),
					RequestedJWKThumbprint:         "requested-jkt",
					KeyBindingGranted:              true,
					ExpiryDeadline:                 time.Unix(1700003600, 0).UTC(),
					RefreshTokenMode:               RefreshTokenModeOnline,
					GrantID:                        "grant-1",
					GrantManagementAction:          GrantManagementActionMerge,
					GrantGeneration:                3,
					GrantApprovedAt:                time.Unix(1700000000, 0).UTC(),
					GrantPermissions: &GrantPermissions{
						Scopes: []GrantScope{{Scope: "read", Resource: []string{"https://rs1"}, Audience: []string{"https://rs1"}}},
						Claims: []string{"email"},
						AuthorizationDetails: AuthorizationDetails{{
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

func TestCapToExpiryDeadline(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	testCases := []struct {
		name     string
		session  Session
		expected time.Time
	}{
		{"ShouldKeepTheExpiryWithoutADeadlineSession", &DefaultSession{}, now.Add(time.Hour)},
		{"ShouldKeepTheExpiryWithoutASession", nil, now.Add(time.Hour)},
		{"ShouldKeepTheExpiryWithAZeroDeadline", &testDeadlineSession{DefaultSession: &DefaultSession{}}, now.Add(time.Hour)},
		{"ShouldKeepAnEarlierExpiry", &testDeadlineSession{DefaultSession: &DefaultSession{}, deadline: now.Add(2 * time.Hour)}, now.Add(time.Hour)},
		{"ShouldCapALaterExpiry", &testDeadlineSession{DefaultSession: &DefaultSession{}, deadline: now.Add(time.Minute)}, now.Add(time.Minute)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, CapToExpiryDeadline(tc.session, now.Add(time.Hour)))
		})
	}
}

func TestGetRefreshTokenMaximumLifespan(t *testing.T) {
	testCases := []struct {
		name     string
		config   RefreshTokenMaximumLifespanProvider
		client   Client
		expected time.Duration
	}{
		{"ShouldNotLimitByDefault", &Config{}, &DefaultClient{}, 0},
		{"ShouldNotLimitWithoutConfig", nil, &DefaultClient{}, 0},
		{"ShouldUseTheConfig", &Config{RefreshTokenMaximumLifespan: time.Hour}, &DefaultClient{}, time.Hour},
		{"ShouldUseTheConfigWhenTheClientHasNone", &Config{RefreshTokenMaximumLifespan: time.Hour}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}}, time.Hour},
		{"ShouldUseTheClient", &Config{RefreshTokenMaximumLifespan: time.Hour}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, RefreshTokenMaximumLifespan: time.Minute}, time.Minute},
		{"ShouldUseTheClientWithoutConfig", nil, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, RefreshTokenMaximumLifespan: time.Minute}, time.Minute},
		{"ShouldNotLimitWhenTheClientOptsOut", &Config{RefreshTokenMaximumLifespan: time.Hour}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, RefreshTokenMaximumLifespan: -1}, -1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, GetRefreshTokenMaximumLifespan(t.Context(), tc.config, tc.client))
		})
	}
}

func TestRecordRefreshTokenExpiryDeadline(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	config := &Config{RefreshTokenMaximumLifespan: time.Hour}

	testCases := []struct {
		name     string
		config   RefreshTokenMaximumLifespanProvider
		session  Session
		expected time.Time
	}{
		{"ShouldNotRecordWithoutAMaximumLifespan", &Config{}, &DefaultSession{}, time.Time{}},
		{"ShouldRecord", config, &DefaultSession{}, now.Add(time.Hour)},
		{"ShouldKeepAnEarlierDeadline", config, &DefaultSession{ExpiryDeadline: now.Add(time.Minute)}, now.Add(time.Minute)},
		{"ShouldReplaceALaterDeadline", config, &DefaultSession{ExpiryDeadline: now.Add(2 * time.Hour)}, now.Add(time.Hour)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, RecordRefreshTokenExpiryDeadline(t.Context(), tc.config, &DefaultClient{}, tc.session, now))

			if bounded, ok := tc.session.(ExpiryDeadlineSession); ok {
				assert.Equal(t, tc.expected, bounded.GetExpiryDeadline())
			}
		})
	}
}

func TestRecordRefreshTokenExpiryDeadline_FailClosed(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	testCases := []struct {
		name   string
		config *Config
		client Client
		err    bool
	}{
		{"ShouldFailWhenALifespanAppliesToASessionWithoutASetter", &Config{RefreshTokenMaximumLifespan: time.Hour * 24}, &DefaultClient{}, true},
		{"ShouldNotFailWithoutAMaximumLifespan", &Config{}, &DefaultClient{}, false},
		{"ShouldNotFailWhenTheClientOptsOut", &Config{RefreshTokenMaximumLifespan: time.Hour * 24}, &DefaultRegisteredClient{DefaultClient: &DefaultClient{}, RefreshTokenMaximumLifespan: -1}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := RecordRefreshTokenExpiryDeadline(t.Context(), tc.config, tc.client, &testSessionWithoutDeadline{Session: &DefaultSession{}}, now)

			if tc.err {
				require.ErrorIs(t, err, ErrServerError)
				assert.Equal(t, "The session does not implement ExpiryDeadlineSetterSession, which a refresh token maximum lifespan requires.", ErrorToRFC6749Error(err).DebugField)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestRefreshTokenExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	testCases := []struct {
		name     string
		session  Session
		lifespan time.Duration
		expected time.Time
	}{
		{"ShouldUseTheLifespan", &DefaultSession{}, time.Hour, now.Add(time.Hour)},
		{"ShouldUseTheLifespanBeforeTheDeadline", &DefaultSession{ExpiryDeadline: now.Add(2 * time.Hour)}, time.Hour, now.Add(time.Hour)},
		{"ShouldCapAtTheDeadline", &DefaultSession{ExpiryDeadline: now.Add(time.Minute)}, time.Hour, now.Add(time.Minute)},
		{"ShouldNotExpireWithoutALifespanOrDeadline", &DefaultSession{}, -1, time.Time{}},
		{"ShouldExpireAtTheDeadlineWithoutALifespan", &DefaultSession{ExpiryDeadline: now.Add(time.Minute)}, -1, now.Add(time.Minute)},
		{"ShouldNotExpireWithoutALifespanOrDeadlineSession", &testSessionWithoutDeadline{Session: &DefaultSession{}}, -1, time.Time{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, RefreshTokenExpiry(tc.session, tc.lifespan, now))
		})
	}
}

func TestDefaultSessionExpiryDeadlineJSON(t *testing.T) {
	deadline := time.Unix(1700000000, 0).UTC()

	data, err := json.Marshal(&DefaultSession{})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "expiry_deadline")

	data, err = json.Marshal(&DefaultSession{ExpiryDeadline: deadline})
	require.NoError(t, err)

	session := &DefaultSession{}
	require.NoError(t, json.Unmarshal(data, session))
	assert.Equal(t, deadline, session.GetExpiryDeadline())
}

type testSessionWithoutDeadline struct {
	Session
}

type testDeadlineSession struct {
	*DefaultSession

	deadline time.Time
}

func (s *testDeadlineSession) GetExpiryDeadline() time.Time {
	return s.deadline
}
