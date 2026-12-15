// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	defaultExpiryTime                  = time.Hour
	defaultBackChannelLogoutExpiryTime = 2 * time.Minute
)

var (
	// ErrInvalidSession is returned when a session is not the expected type.
	ErrInvalidSession = errors.New("Session type mismatch")
)

var cibaIDTokenParameters = []string{
	consts.FormParameterGrantType,
	consts.FormParameterMaximumAge,
	consts.FormParameterPrompt,
	consts.FormParameterAuthenticationContextClassReferenceValues,
	consts.FormParameterNonce,
}

var oidcParameters = []string{
	consts.FormParameterGrantType,
	consts.FormParameterMaximumAge,
	consts.FormParameterPrompt,
	consts.FormParameterAuthenticationContextClassReferenceValues,
	consts.FormParameterIDTokenHint,
	consts.FormParameterNonce,
}

// ErrNoSessionFound is returned when no OpenID Connect session is found.
var ErrNoSessionFound = oauth2.ErrNotFound
