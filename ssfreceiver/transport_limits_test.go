// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReceiverHTTPClient(t *testing.T) {
	slow := func(w http.ResponseWriter, _ *http.Request, _ int) {
		time.Sleep(300 * time.Millisecond)

		writeTestJSON(w, []byte(`{"sets":{}}`))
	}

	t.Run("ShouldHaveADefaultWithoutLimitsOfItsOwn", func(t *testing.T) {
		client := (&Receiver{}).baseHTTPClient()

		assert.Zero(t, client.AttemptTimeout)
		assert.Zero(t, client.Timeout)
		assert.Zero(t, client.MaxResponseBodySize)
	})

	t.Run("ShouldLongPollForLongerThanAnAttemptOfTheDefaultLasts", func(t *testing.T) {
		server := newTestManagementServer(t, slow)
		receiver := testTransmitterReceiver(server, &testAuthorizer{})

		_, err := receiver.requestPoll(t.Context(), testPollRecord(server), PollRequest{})

		require.NoError(t, err)
	})

	t.Run("ShouldUseTheTimeoutOfAConfiguredClient", func(t *testing.T) {
		server := newTestManagementServer(t, slow)
		receiver := testTransmitterReceiver(server, &testAuthorizer{})

		receiver.Config.HTTPClient.AttemptTimeout = 50 * time.Millisecond

		_, err := receiver.requestPoll(t.Context(), testPollRecord(server), PollRequest{})

		require.Error(t, err)
	})

	t.Run("ShouldUseTheBodyLimitOfAConfiguredClient", func(t *testing.T) {
		server := newTestManagementServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeTestJSON(w, []byte(`{"sets":{}}`))
		})
		receiver := testTransmitterReceiver(server, &testAuthorizer{})

		receiver.Config.HTTPClient.MaxResponseBodySize = 4

		_, err := receiver.requestPoll(t.Context(), testPollRecord(server), PollRequest{})

		require.Error(t, err)
	})

	t.Run("ShouldKeepTheAuthorizationFromTheLogHooksOfAConfiguredClient", func(t *testing.T) {
		server := newTestManagementServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeTestJSON(w, []byte(`{"sets":{}}`))
		})
		receiver := testTransmitterReceiver(server, &testAuthorizer{})

		var logged, attempts atomic.Int32

		receiver.Config.HTTPClient.Logger = slog.New(slog.DiscardHandler)
		receiver.Config.HTTPClient.RequestLogHook = func(*slog.Logger, *http.Request, int) { logged.Add(1) }
		receiver.Config.HTTPClient.ResponseLogHook = func(*slog.Logger, *http.Response) { logged.Add(1) }
		receiver.Config.HTTPClient.AttemptHook = func(context.Context, resilient.AttemptInfo) { attempts.Add(1) }

		_, err := receiver.requestPoll(t.Context(), testPollRecord(server), PollRequest{})

		require.NoError(t, err)
		assert.Zero(t, logged.Load())
		assert.Equal(t, int32(1), attempts.Load())
		assert.NotNil(t, receiver.Config.HTTPClient.RequestLogHook)
	})
}
