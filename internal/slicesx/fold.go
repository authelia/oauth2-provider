// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package slicesx

import (
	"slices"
	"strings"
)

// ContainsFold returns true if v is in s under Unicode case-folding, see [strings.EqualFold].
func ContainsFold(s []string, v string) bool {
	return slices.ContainsFunc(s, func(e string) bool { return strings.EqualFold(e, v) })
}
