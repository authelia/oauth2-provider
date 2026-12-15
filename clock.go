// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"

	"authelia.com/provider/oauth2/clock"
)

// Clock returns the current time.
type Clock = clock.Clock

// RealClock is the Clock which returns the system time.
type RealClock = clock.Real

// ClockProvider returns the provider for configuring the Clock. The storage must decide the expiry of the records it
// keeps, such as replay markers, nonces and grant requests, with the same Clock.
type ClockProvider = clock.Provider

// GetClock returns the Clock of config, or RealClock when config does not implement ClockProvider or returns nil.
func GetClock(ctx context.Context, config any) Clock {
	return clock.GetClock(ctx, config)
}
