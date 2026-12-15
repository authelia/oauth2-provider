// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
)

// TokenRevocationStorage provides the storage implementation as specified in RFC 7009.
//
// The lifetime of the tokens issued is not tied to the user's login session, and no logout method of the provider
// revokes a token. When the user logs out, or the session ends for another reason such as a password change, the
// application revokes the grants issued during it with RevokeRefreshToken and RevokeAccessToken (RFC 9700 Section
// 4.14.2). Both take the request ID, which is the GetID of the authorization request and is kept by every token issued
// from it, rotated refresh tokens included, so the application records it against the session when the user grants
// consent. OpenID Connect Back-Channel Logout 1.0 Section 2.7 expects refresh tokens issued without 'offline_access' to
// be revoked at logout, and those issued with it normally to be kept. RFC 10017 Section 6.3.2.3 likewise recommends
// ending the refresh tokens of browser-based clients with the session.
//
// See: https://datatracker.ietf.org/doc/html/rfc7009
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
// See: https://openid.net/specs/openid-connect-backchannel-1_0.html#BCActions
// See: https://datatracker.ietf.org/doc/html/rfc10017#section-6.3.2.3
type TokenRevocationStorage interface {
	RefreshTokenStorage
	AccessTokenStorage

	// RevokeRefreshToken revokes a refresh token, and SHOULD also revoke all access tokens based on the same
	// authorization grant. It MUST revoke the active refresh token of the grant identified by the request ID, including
	// when the token presented for revocation was already deactivated by RotateRefreshToken and that active refresh token
	// replaced it. A refresh token issued by rotation has the same request ID as the one it replaced. A store which
	// implements RefreshTokenGracePeriodStorage MUST revoke every refresh token of the request ID, including each that
	// is within its grace period.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
	RevokeRefreshToken(ctx context.Context, requestID string) error

	// RevokeAccessToken revokes an access token as specified in:
	// https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
	// If the token passed to the request
	// is an access token, the server MAY revoke the respective refresh
	// token as well.
	//
	// It MUST revoke every access token issued for the request ID, including those issued by rotating a refresh token,
	// which have the same request ID as the refresh token they were rotated from.
	RevokeAccessToken(ctx context.Context, requestID string) error
}
