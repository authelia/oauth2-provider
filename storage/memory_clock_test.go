// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/storage"
)

func TestMemoryStoreUsesClock(t *testing.T) {
	now := time.Now().Add(-24 * time.Hour)
	exp := now.Add(time.Minute)

	store := storage.NewMemoryStore()
	store.Clock = func() time.Time { return now }

	t.Run("ShouldKeepDPoPNonceUntilClockExpiry", func(t *testing.T) {
		require.NoError(t, store.CreateDPoPNonce(t.Context(), "nonce", exp))

		valid, err := store.IsDPoPNonceValid(t.Context(), "nonce")

		require.NoError(t, err)
		assert.True(t, valid)
	})

	t.Run("ShouldRejectDPoPProofReplayUntilClockExpiry", func(t *testing.T) {
		used, err := store.CheckAndSetDPoPProofUsed(t.Context(), "jti", "", "", "POST", "https://example.com/token", exp)
		require.NoError(t, err)
		assert.False(t, used)

		used, err = store.CheckAndSetDPoPProofUsed(t.Context(), "jti", "", "", "POST", "https://example.com/token", exp)
		require.NoError(t, err)
		assert.True(t, used)
	})

	t.Run("ShouldRejectOpenIDConnectNonceReplayUntilClockExpiry", func(t *testing.T) {
		require.NoError(t, store.SetOpenIDConnectNonceUsed(t.Context(), "client", "nonce", exp))
		assert.Error(t, store.SetOpenIDConnectNonceUsed(t.Context(), "client", "nonce", exp))
	})
}
