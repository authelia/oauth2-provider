// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"authelia.com/provider/oauth2"
)

var errRefreshTokenRotationNotRecorded = oauth2.ErrServerError.
	WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
	WithDebug("The 'oauth2.AccessRequester' must be or embed an '*oauth2.AccessRequest' which 'HandleTokenEndpointRequest' has handled, as it records the refresh token rotation and grace period decisions.")
