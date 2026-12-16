// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2/clock"
)

func TestFixedClock(t *testing.T) {
	at := time.Unix(1700000000, 0).In(time.FixedZone("", 3600))

	assert.Equal(t, at, fixedClock{now: at}.Now())
	assert.Equal(t, at.UTC(), fixedClock{now: at}.NowUTC())
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}

func (f testClockFunc) GetClock(_ context.Context) (c clock.Clock) {
	return f
}
