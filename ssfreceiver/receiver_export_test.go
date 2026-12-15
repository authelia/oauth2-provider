// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"time"
)

func (r *Receiver) SetClock(now func() time.Time) {
	r.metadata.now = now
}
