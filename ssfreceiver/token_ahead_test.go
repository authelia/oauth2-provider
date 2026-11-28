// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/token/jwt"
)

func TestReceiverValidateIssuedAtAhead(t *testing.T) {
	const day = 24 * time.Hour

	t.Run("ShouldRefuseIssuedAtPastTheBound", func(t *testing.T) {
		testCases := []struct {
			name     string
			ahead    time.Duration
			issued   time.Duration
			rejected bool
		}{
			{"ShouldAcceptAtDefaultBound", 0, 365 * day, false},
			{"ShouldRefusePastDefaultBound", 0, 365*day + time.Second, true},
			{"ShouldAcceptAtConfiguredBound", time.Hour, time.Hour, false},
			{"ShouldRefusePastConfiguredBound", time.Hour, time.Hour + time.Second, true},
			{"ShouldAcceptAtLongerConfiguredBound", 800 * day, 800 * day, false},
			{"ShouldRefusePastLongerConfiguredBound", 800 * day, 800*day + time.Second, true},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				x := newTestTransmitter(t)

				x.receiver.Config.MaxTokenAhead = tc.ahead

				claims := x.claims()
				claims["iat"] = x.now.Add(tc.issued).Unix()

				event, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
				require.NoError(t, err)

				if !tc.rejected {
					require.Nil(t, serr)
					require.NotNil(t, event)

					return
				}

				assert.Nil(t, event)
				assert.Equal(t, errSetTooFarAhead, serr)
				assert.NotSame(t, errSetTooFarAhead, serr)
			})
		}
	})

	t.Run("ShouldRefuseIssuedAtNoStoreCanKeep", func(t *testing.T) {
		x := newTestTransmitter(t)

		for name, issued := range map[string]any{
			"Integer":      int64(9000000000000000000),
			"Float":        1e300,
			"Milliseconds": x.now.UnixMilli(),
		} {
			t.Run(name, func(t *testing.T) {
				claims := x.claims()
				claims["iat"] = issued

				event, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
				require.NoError(t, err)
				require.NotNil(t, serr)

				assert.Nil(t, event)
				assert.Equal(t, SetErrorInvalidRequest, serr.Code)
				assert.Equal(t, errSetTooFarAhead.Description, serr.Description)
			})
		}
	})

	t.Run("ShouldReportIssuerAndAudienceFirst", func(t *testing.T) {
		for claim, expected := range map[string]*SetError{"iss": errSetIssuer, "aud": errSetAudience} {
			x := newTestTransmitter(t)

			claims := x.claims()
			claims["iat"] = x.now.Add(800 * day).Unix()
			claims[claim] = "https://other.example.com"

			_, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
			require.NoError(t, err)

			assert.Equal(t, expected, serr)
		}
	})

	t.Run("ShouldAcceptAnyIssuedAtAheadWhenAgeCheckDisabled", func(t *testing.T) {
		x := newTestTransmitter(t)

		x.receiver.Config.MaxTokenAge = -1

		for _, issued := range []int64{x.now.Add(800 * day).Unix(), x.now.UnixMilli(), 9000000000000000000} {
			claims := x.claims()
			claims["iat"] = issued

			event, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
			require.NoError(t, err)
			require.Nil(t, serr)
			require.NotNil(t, event)
		}
	})

	t.Run("ShouldAcceptAnyIssuedAtAheadWhenBoundDisabled", func(t *testing.T) {
		x := newTestTransmitter(t)

		x.receiver.Config.MaxTokenAhead = -1

		for _, issued := range []int64{x.now.Add(800 * day).Unix(), x.now.UnixMilli(), 9000000000000000000} {
			claims := x.claims()
			claims["iat"] = issued

			event, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
			require.NoError(t, err)
			require.Nil(t, serr)
			require.NotNil(t, event)
		}
	})

	t.Run("ShouldDefaultMaxTokenAhead", func(t *testing.T) {
		assert.Equal(t, 365*day, DefaultMaxTokenAhead)

		ahead, ok := (&Receiver{}).maxTokenAhead()

		assert.True(t, ok)
		assert.Equal(t, DefaultMaxTokenAhead, ahead)

		ahead, ok = (&Receiver{Config: Config{MaxTokenAhead: time.Hour}}).maxTokenAhead()

		assert.True(t, ok)
		assert.Equal(t, time.Hour, ahead)

		_, ok = (&Receiver{Config: Config{MaxTokenAhead: -1}}).maxTokenAhead()

		assert.False(t, ok)
	})
}

func TestReceiverMarkTokenReceivedIssuedAtAhead(t *testing.T) {
	const day = 24 * time.Hour

	farthest := time.Unix(1<<62, 0)

	testCases := []struct {
		name      string
		retention time.Duration
		maxAge    time.Duration
		ahead     time.Duration
		issued    func(now time.Time) time.Time
		expected  func(now time.Time) time.Time
	}{
		{
			"ShouldMarkUntilLargestAcceptedIssuedAtIsRefusedByAge", 0, 0, 0,
			func(now time.Time) time.Time { return now.Add(365 * day) },
			func(now time.Time) time.Time { return now.Add(395 * day) },
		},
		{
			"ShouldMarkUntilLargestAcceptedIssuedAtOfConfiguredBound", time.Hour, 3 * time.Hour, 2 * time.Hour,
			func(now time.Time) time.Time { return now.Add(2 * time.Hour) },
			func(now time.Time) time.Time { return now.Add(5 * time.Hour) },
		},
		{
			"ShouldClampIssuedAtPastDefaultBound", 0, 0, 0,
			func(time.Time) time.Time { return farthest },
			func(now time.Time) time.Time { return now.Add(395 * day) },
		},
		{
			"ShouldClampIssuedAtPastConfiguredBound", time.Hour, 3 * time.Hour, 2 * time.Hour,
			func(now time.Time) time.Time { return now.Add(2*time.Hour + time.Second) },
			func(now time.Time) time.Time { return now.Add(5 * time.Hour) },
		},
		{
			"ShouldClampMillisecondIssuedAt", 0, 0, 0,
			func(now time.Time) time.Time { return time.Unix(now.UnixMilli(), 0) },
			func(now time.Time) time.Time { return now.Add(395 * day) },
		},
		{
			"ShouldMarkForRetentionLongerThanTheClamp", 10 * day, time.Hour, time.Hour,
			func(time.Time) time.Time { return farthest },
			func(now time.Time) time.Time { return now.Add(10 * day) },
		},
		{
			"ShouldMarkForRetentionWhenAgeCheckDisabled", time.Hour, -1, 0,
			func(time.Time) time.Time { return farthest },
			func(now time.Time) time.Time { return now.Add(time.Hour) },
		},
		{
			"ShouldNotClampWhenBoundDisabled", 0, 0, -1,
			func(now time.Time) time.Time { return now.Add(800 * day) },
			func(now time.Time) time.Time { return now.Add(830 * day) },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			x := newTestTransmitter(t)
			store := x.store()

			x.receiver.Config.TokenRetention = tc.retention
			x.receiver.Config.MaxTokenAge = tc.maxAge
			x.receiver.Config.MaxTokenAhead = tc.ahead

			event := x.event(t, x.record, x.claims())

			event.Claims.IssuedAt = jwt.NewNumericDate(tc.issued(x.now))

			require.NoError(t, x.receiver.markTokenReceived(t.Context(), event))

			marked := store.marks[testTokenMark{x.server.URL, "s1", testJTI}]

			assert.Equal(t, tc.expected(x.now), marked.UTC())
			assert.LessOrEqual(t, marked.Year(), 9999)
		})
	}

	t.Run("ShouldMarkUntilRefusedByAgeWhenTheClockStepsBackAfterValidation", func(t *testing.T) {
		x := newTestTransmitter(t)
		store := x.store()

		issued := x.now.Add(DefaultMaxTokenAhead)

		claims := x.claims()
		claims["iat"] = issued.Unix()

		event, serr, err := x.receiver.validate(t.Context(), x.record, x.set().sign(t, claims))
		require.NoError(t, err)
		require.Nil(t, serr)

		x.now = x.now.Add(-10 * time.Second)

		_, err = x.receiver.deduplicate(t.Context(), event, func(context.Context) error { return nil })
		require.NoError(t, err)

		marked := store.marks[testTokenMark{x.server.URL, "s1", testJTI}]

		assert.Equal(t, issued.Add(DefaultTokenRetention), marked.UTC())
	})

	t.Run("ShouldMarkAcceptedSETWithinTheClamp", func(t *testing.T) {
		x := newTestTransmitter(t)
		store := x.store()

		claims := x.claims()
		claims["iat"] = x.now.Add(DefaultMaxTokenAhead).Unix()

		_, err := x.receiver.deduplicate(t.Context(), x.event(t, x.record, claims), func(context.Context) error { return nil })
		require.NoError(t, err)

		marked := store.marks[testTokenMark{x.server.URL, "s1", testJTI}]

		assert.Equal(t, x.now.Add(DefaultMaxTokenAhead+DefaultTokenRetention), marked.UTC())
		assert.LessOrEqual(t, marked.Year(), 9999)
	})
}
