// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8628

import "time"

const userCodeGenerationAttempts = 3

const slowDownIncrement = 5 * time.Second
