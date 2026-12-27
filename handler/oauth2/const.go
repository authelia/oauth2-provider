// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	tokenPrefixPartAuthorizeCode           = "ac"
	tokenPrefixPartAccessToken             = "at"
	tokenPrefixPartRefreshToken            = "rt"
	tokenPrefixPartDeviceCode              = "dc"
	tokenPrefixPartCIBAAuthRequestID       = "ar"
	tokenPrefixPartClientRegistrationToken = "cr"
)

// defaultCIBAAuthRequestLifespan applies when the configuration does not provide GetCIBAAuthRequestLifespan, which is
// deliberately not part of HMACCoreStrategyConfigurator so that existing implementers keep compiling.
// ASVS v5.0.0-6.5.5: an out-of-band request may last at most 10 minutes, and this fallback is 5.
const defaultCIBAAuthRequestLifespan = 5 * time.Minute

const rfc8628UserCodeCharset = "BCDFGHJKLMNPQRSTVWXZ"

var (
	// ContextKeySkipStatelessIntrospection is utilized to communicate skipping StatelessJWTValidator. It is an alias of
	// oauth2.SkipStatelessIntrospectionContextKey.
	ContextKeySkipStatelessIntrospection = oauth2.SkipStatelessIntrospectionContextKey
)

// validateAuthorizeCodeBinding checks that the token request comes from the client the authorization code was issued
// to and repeats the 'redirect_uri' from the authorization request, per RFC 6749 Section 4.1.3.
var pkceParameters = []string{consts.FormParameterCodeChallenge, consts.FormParameterCodeChallengeMethod}
