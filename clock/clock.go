// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package clock provides the Clock of the provider. It imports only the standard library, so that a package of this
// module which must not import the provider can share the Clock of an application.
package clock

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

// Real is the Clock which returns the system time.
type Real struct{}

// Now returns [time.Now].
func (Real) Now() time.Time {
	return time.Now()
}

// NowUTC returns [time.Now] in UTC.
func (Real) NowUTC() time.Time {
	return time.Now().UTC()
}

// Provider returns the provider for configuring the Clock. The storage must decide the expiry of the records it keeps,
// such as replay markers, nonces and grant requests, with the same Clock.
type Provider interface {
	// GetClock returns the Clock. A nil Clock selects Real.
	GetClock(ctx context.Context) (clock Clock)
}

// GetClock returns the Clock of config, or Real when config does not implement Provider or returns nil.
func GetClock(ctx context.Context, config any) (clock Clock) {
	if provider, ok := config.(Provider); ok && provider != nil {
		if clock = provider.GetClock(ctx); clock != nil {
			return clock
		}
	}

	return Real{}
}
