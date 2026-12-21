// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"authelia.com/provider/oauth2"
)

var (
	_ oauth2.AuthorizeEndpointHandler = (*AuthorizeHandler)(nil)
)
