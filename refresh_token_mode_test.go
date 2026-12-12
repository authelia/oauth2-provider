// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRefreshTokenModeForScopes(t *testing.T) {
	testCases := []struct {
		name     string
		scopes   []string
		online   []string
		granted  Arguments
		expected RefreshTokenMode
	}{
		{"ShouldBeOfflineWithARefreshTokenScope", []string{"offline", "offline_access"}, nil, Arguments{"foo", "offline_access"}, RefreshTokenModeOffline},
		{"ShouldBeOfflineWithARefreshTokenScopeAndTheOnlineScope", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"offline_access", ScopeOnlineAccess}, RefreshTokenModeOffline},
		{"ShouldBeOnlineWithTheOnlineScope", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"foo", ScopeOnlineAccess}, RefreshTokenModeOnline},
		{"ShouldBeNoneWithoutARefreshTokenScopeOrTheOnlineScope", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"foo"}, RefreshTokenModeNone},
		{"ShouldBeNoneWhenTheOnlineScopeIsNotConfigured", []string{"offline", "offline_access"}, nil, Arguments{"foo", ScopeOnlineAccess}, RefreshTokenModeNone},
		{"ShouldBeNoneWithNothingGranted", []string{"offline_access"}, []string{ScopeOnlineAccess}, nil, RefreshTokenModeNone},
		{"ShouldBeOnlineWithAnyOfTheOnlineScopes", []string{"offline_access"}, []string{"online", ScopeOnlineAccess}, Arguments{"foo", ScopeOnlineAccess}, RefreshTokenModeOnline},
		{"ShouldBeOfflineWithoutRefreshTokenScopes", nil, []string{ScopeOnlineAccess}, Arguments{"foo"}, RefreshTokenModeOffline},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, GetRefreshTokenModeForScopes(tc.scopes, tc.online, tc.granted))
		})
	}
}

func TestValidateRefreshTokenModeScopes(t *testing.T) {
	testCases := []struct {
		name    string
		scopes  []string
		online  []string
		request Arguments
		hint    string
	}{
		{"ShouldAllowOfflineScopes", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"openid", "offline", "offline_access"}, ""},
		{"ShouldAllowAnOnlineScope", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"openid", ScopeOnlineAccess}, ""},
		{"ShouldAllowBothWhenOnlineIsNotConfigured", []string{"offline", "offline_access"}, nil, Arguments{"offline_access", ScopeOnlineAccess}, ""},
		{"ShouldAllowTheOnlineScopeWithoutRefreshTokenScopes", []string{}, []string{ScopeOnlineAccess}, Arguments{"offline_access", ScopeOnlineAccess}, ""},
		{"ShouldRejectBoth", []string{"offline", "offline_access"}, []string{ScopeOnlineAccess}, Arguments{"openid", "offline_access", ScopeOnlineAccess}, "The 'online_access' scopes cannot be requested together with the 'offline' or 'offline_access' scopes."},
		{"ShouldRejectAnyOfTheOnlineScopesWithAnyOfTheRefreshTokenScopes", []string{"offline", "offline_access"}, []string{"online", ScopeOnlineAccess}, Arguments{"offline", "online"}, "The 'online' or 'online_access' scopes cannot be requested together with the 'offline' or 'offline_access' scopes."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRefreshTokenModeScopes(t.Context(), &Config{RefreshTokenScopes: tc.scopes, RefreshTokenOnlineScopes: tc.online}, tc.request)

			if tc.hint == "" {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, ErrInvalidScope)

			var rfc *RFC6749Error

			require.ErrorAs(t, err, &rfc)
			assert.Equal(t, tc.hint, rfc.HintField)
		})
	}
}

func TestRecordRefreshTokenMode(t *testing.T) {
	t.Run("ShouldSetTheModeOnARefreshTokenModeSession", func(t *testing.T) {
		session := &DefaultSession{RefreshTokenMode: RefreshTokenModeOffline}

		RecordRefreshTokenMode(session, RefreshTokenModeOnline)
		assert.Equal(t, RefreshTokenModeOnline, session.GetRefreshTokenMode())

		RecordRefreshTokenMode(session, RefreshTokenModeNone)
		assert.Equal(t, RefreshTokenModeNone, session.GetRefreshTokenMode())
	})

	t.Run("ShouldIgnoreOtherSessions", func(t *testing.T) {
		assert.NotPanics(t, func() { RecordRefreshTokenMode(nil, RefreshTokenModeOnline) })
	})
}
