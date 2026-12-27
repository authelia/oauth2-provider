// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwtgrant

import (
	"errors"
)

var errNoCandidateKey = errors.New("no candidate key matches the token header")
