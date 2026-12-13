// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"time"
)

// Clock returns the current time.
type Clock interface {
	// Now returns the current time.
	Now() time.Time

	// NowUTC returns the current time in UTC.
	NowUTC() time.Time
}

// RealClock is the Clock which returns the system time.
type RealClock struct{}

// Now returns [time.Now].
func (RealClock) Now() time.Time {
	return time.Now()
}

// NowUTC returns [time.Now] in UTC.
func (RealClock) NowUTC() time.Time {
	return time.Now().UTC()
}

// ClockProvider returns the provider for configuring the Clock. The storage must decide the expiry of the records it
// keeps, such as replay markers, nonces and grant requests, with the same Clock.
type ClockProvider interface {
	// GetClock returns the Clock. A nil Clock selects RealClock.
	GetClock(ctx context.Context) (clock Clock)
}

// GetClock returns the Clock of config, or RealClock when config does not implement ClockProvider or returns nil.
func GetClock(ctx context.Context, config any) (clock Clock) {
	if provider, ok := config.(ClockProvider); ok && provider != nil {
		if clock = provider.GetClock(ctx); clock != nil {
			return clock
		}
	}

	return RealClock{}
}
