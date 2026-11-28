// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"time"
)

// SetClock sets the clock of the Receiver for a test of the external test package.
func (r *Receiver) SetClock(now func() time.Time) {
	r.metadata.now = now
}
