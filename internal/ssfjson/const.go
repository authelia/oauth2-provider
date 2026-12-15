// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfjson

import "time"

// MaxRetryAfter is the bound of the delay RetryAfter returns.
const MaxRetryAfter = 5 * time.Minute

const jsonNull = "null"
