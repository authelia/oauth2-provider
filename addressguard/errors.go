// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package addressguard

import (
	"authelia.com/provider/oauth2/internal/httpguard"
)

// ErrSpecialUseAddress is in the error of a request whose connection is refused, and in that of GuardHTTPClient.
var ErrSpecialUseAddress = httpguard.ErrSpecialUseAddress
