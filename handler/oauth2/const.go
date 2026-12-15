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

var errRefreshTokenRotationNotRecorded = oauth2.ErrServerError.
	WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
	WithDebug("The 'oauth2.AccessRequester' must be or embed an '*oauth2.AccessRequest' which 'HandleTokenEndpointRequest' has handled, as it records the refresh token rotation and grace period decisions.")
