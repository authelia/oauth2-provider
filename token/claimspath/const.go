// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

import (
	"regexp"
)

var reNonNegativeInteger = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
