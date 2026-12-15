// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ciba

import "time"

const (
	slowDownIncrement   = 5 * time.Second
	longPollingInterval = 500 * time.Millisecond
)
