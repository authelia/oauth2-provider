// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"strings"

	"authelia.com/provider/oauth2/x/errorsx"
)

// RefreshTokenMode is the kind of refresh token a grant carries.
type RefreshTokenMode string

// ScopeOnlineAccess is the suggested value of Config.RefreshTokenOnlineScopes.
const ScopeOnlineAccess = "online_access"

const (
	// RefreshTokenModeNone is a grant without a refresh token.
	RefreshTokenModeNone RefreshTokenMode = ""

	// RefreshTokenModeOnline is a grant whose refresh token was issued with one of the refresh token online scopes and
	// without any of the refresh token scopes.
	RefreshTokenModeOnline RefreshTokenMode = "online"

	// RefreshTokenModeOffline is a grant whose refresh token was issued with one of the refresh token scopes, or while
	// no refresh token scopes are configured.
	RefreshTokenModeOffline RefreshTokenMode = "offline"
)

// RefreshTokenModeSession is a Session recording the RefreshTokenMode of its grant, which a token endpoint handler
// sets before the tokens of the grant are stored; see RecordRefreshTokenMode.
type RefreshTokenModeSession interface {
	// GetRefreshTokenMode returns the RefreshTokenMode of the grant.
	GetRefreshTokenMode() (mode RefreshTokenMode)

	// SetRefreshTokenMode sets the RefreshTokenMode of the grant.
	SetRefreshTokenMode(mode RefreshTokenMode)
}

// GetRefreshTokenModeForScopes returns RefreshTokenModeOffline when scopes is empty or granted has one of scopes,
// RefreshTokenModeOnline when granted has one of online, otherwise RefreshTokenModeNone.
func GetRefreshTokenModeForScopes(scopes, online []string, granted Arguments) (mode RefreshTokenMode) {
	switch {
	case len(scopes) == 0 || granted.HasOneOf(scopes...):
		return RefreshTokenModeOffline
	case granted.HasOneOf(online...):
		return RefreshTokenModeOnline
	default:
		return RefreshTokenModeNone
	}
}

// ValidateRefreshTokenModeScopes returns ErrInvalidScope when scopes has both one of the refresh token online scopes and
// one of the refresh token scopes, as a grant carries either an online or an offline refresh token.
func ValidateRefreshTokenModeScopes(ctx context.Context, config interface {
	RefreshTokenScopesProvider
	RefreshTokenOnlineScopesProvider
}, scopes Arguments) (err error) {
	online := config.GetRefreshTokenOnlineScopes(ctx)

	if !scopes.HasOneOf(online...) {
		return nil
	}

	if offline := config.GetRefreshTokenScopes(ctx); scopes.HasOneOf(offline...) {
		return errorsx.WithStack(ErrInvalidScope.WithHintf("The '%s' scopes cannot be requested together with the '%s' scopes.", strings.Join(online, "' or '"), strings.Join(offline, "' or '")))
	}

	return nil
}

// RecordRefreshTokenMode sets the mode on the session when it is a RefreshTokenModeSession.
func RecordRefreshTokenMode(session Session, mode RefreshTokenMode) {
	if s, ok := session.(RefreshTokenModeSession); ok {
		s.SetRefreshTokenMode(mode)
	}
}
