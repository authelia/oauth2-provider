// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package cimd

import (
	"errors"
)

var (
	errClientIDMismatch = errors.New("the client_id does not match the client identifier")
)
