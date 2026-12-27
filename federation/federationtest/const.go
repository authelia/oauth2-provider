// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationtest

import (
	"time"
)

// FetchPath is the path which follows the Entity Identifier of an Entity in its fetch endpoint.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
const FetchPath = "/federation_fetch"

// DefaultLifetime is the time between the 'iat' Claim and the 'exp' Claim of the Entity Statements of an Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
const DefaultLifetime = time.Hour
