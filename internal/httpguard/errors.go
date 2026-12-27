// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"github.com/go-resilient/resilient"
)

// ErrSpecialUseAddress is the error for a special-use address which is refused. It is that of the guard of the HTTP
// client, so that the error of a client which the application guarded itself is recognized as well.
var ErrSpecialUseAddress = resilient.ErrSSRFBlocked
