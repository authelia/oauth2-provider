// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestGetClock(t *testing.T) {
	fixed := testFixedClock{now: time.Unix(1700000000, 0)}

	testCases := []struct {
		name     string
		config   any
		expected Clock
	}{
		{"ShouldReturnConfiguredClock", &Config{Clock: fixed}, fixed},
		{"ShouldReturnRealClockWhenConfigClockNil", &Config{}, RealClock{}},
		{"ShouldReturnRealClockWhenProviderReturnsNil", testNilClockProvider{}, RealClock{}},
		{"ShouldReturnRealClockWhenNotProvider", struct{}{}, RealClock{}},
		{"ShouldReturnRealClockWhenConfigNil", nil, RealClock{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, GetClock(t.Context(), tc.config))
		})
	}
}

func TestRealClock_Now(t *testing.T) {
	before := time.Now()
	now := RealClock{}.Now()

	assert.False(t, now.Before(before))
	assert.WithinDuration(t, time.Now(), now, time.Second)
}

func TestRealClock_NowUTC(t *testing.T) {
	now := RealClock{}.NowUTC()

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

type testNilClockProvider struct{}

func (testNilClockProvider) GetClock(_ context.Context) Clock {
	return nil
}
