// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"time"

	"authelia.com/provider/oauth2/internal/consts"
)

const (
	defaultExpiryTime                  = time.Hour
	defaultBackChannelLogoutExpiryTime = 2 * time.Minute

	// mldsaTokenHashSize is the number of bytes of the SHAKE256 output for an ID Token signed with ML-DSA.
	//
	// See: https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
	mldsaTokenHashSize = 64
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
