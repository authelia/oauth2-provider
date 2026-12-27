// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"errors"
)

// ErrClientAssertionReplayed is the error which ClientAuthenticationConfig.Replay returns, or wraps, for a client
// authentication JWT whose issuer and 'jti' Claim it has recorded before.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.8
var ErrClientAssertionReplayed = errors.New("entity: the client authentication JWT was used before")
