// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package clock_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/oauth2/clock"
)

func TestGetClock(t *testing.T) {
	fixed := testFixedClock{now: time.Unix(1700000000, 0)}

	testCases := []struct {
		name     string
		config   any
		expected clock.Clock
	}{
		{"ShouldReturnConfiguredClock", testClockProvider{clock: fixed}, fixed},
		{"ShouldReturnRealWhenProviderReturnsNil", testClockProvider{}, clock.Real{}},
		{"ShouldReturnRealWhenNotProvider", struct{}{}, clock.Real{}},
		{"ShouldReturnRealWhenConfigNil", nil, clock.Real{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, clock.GetClock(t.Context(), tc.config))
		})
	}
}

func TestReal_Now(t *testing.T) {
	before := time.Now()
	now := clock.Real{}.Now()

	assert.False(t, now.Before(before))
	assert.WithinDuration(t, time.Now(), now, time.Second)
}

func TestReal_NowUTC(t *testing.T) {
	now := clock.Real{}.NowUTC()

	assert.Equal(t, time.UTC, now.Location())
	assert.WithinDuration(t, time.Now(), now, time.Second)
}

type testFixedClock struct {
	now time.Time
}

func (c testFixedClock) Now() time.Time {
	return c.now
}

func (c testFixedClock) NowUTC() time.Time {
	return c.now.UTC()
}

type testClockProvider struct {
	clock clock.Clock
}

func (p testClockProvider) GetClock(_ context.Context) clock.Clock {
	return p.clock
}
