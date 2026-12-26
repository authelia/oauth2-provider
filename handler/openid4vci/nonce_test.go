// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc9449"
	"authelia.com/provider/oauth2/storage"
)

func TestNonceRoundTrip(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	strategy := &DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	clock.now = clock.now.Add(5 * time.Minute)

	assert.Len(t, nonce, base64.RawURLEncoding.EncodedLen(statelessNonceLength))
	assert.NoError(t, strategy.ValidateCredentialNonce(t.Context(), nonce))
}

func TestNonceExpired(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	strategy := &DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	clock.now = clock.now.Add(5*time.Minute + time.Second)

	assert.ErrorIs(t, strategy.ValidateCredentialNonce(t.Context(), nonce), oauth2.ErrInvalidNonce)
}

func TestNonceFuture(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	strategy := &DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	clock.now = clock.now.Add(-10 * time.Second)

	require.NoError(t, strategy.ValidateCredentialNonce(t.Context(), nonce))

	clock.now = clock.now.Add(-time.Second)

	assert.ErrorIs(t, strategy.ValidateCredentialNonce(t.Context(), nonce), oauth2.ErrInvalidNonce)
}

func TestNonceTampered(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	strategy := &DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}

	nonce, err := strategy.NewCredentialNonce(t.Context())

	require.NoError(t, err)

	raw, err := base64.RawURLEncoding.DecodeString(nonce)

	require.NoError(t, err)

	flip := func(i int) string {
		tampered := append([]byte(nil), raw...)
		tampered[i] ^= 0x01

		return base64.RawURLEncoding.EncodeToString(tampered)
	}

	testCases := []struct {
		name string
		have string
	}{
		{"ShouldRejectAModifiedFirstByte", flip(0)},
		{"ShouldRejectAModifiedSecondByte", flip(1)},
		{"ShouldRejectAModifiedLastByte", flip(len(raw) - 1)},
		{"ShouldRejectAnEmptyValue", ""},
		{"ShouldRejectAnUndecodableValue", "!"},
		{"ShouldRejectATruncatedValue", nonce[:len(nonce)-1]},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, strategy.ValidateCredentialNonce(t.Context(), tc.have), oauth2.ErrInvalidNonce)
		})
	}
}

func TestNonceRotatedSecret(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}

	nonce, err := (&DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}).NewCredentialNonce(t.Context())

	require.NoError(t, err)

	rotated := newTestNonceConfig(clock, testNonceSecretB)
	rotated.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "previous", Secret: testNonceSecretA}}

	assert.NoError(t, (&DefaultStrategy{Config: rotated}).ValidateCredentialNonce(t.Context(), nonce))
	assert.ErrorIs(t, (&DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretB)}).ValidateCredentialNonce(t.Context(), nonce), oauth2.ErrInvalidNonce)
}

func TestNonceNotDPoPNonce(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestNonceConfig(clock, testNonceSecretA)
	config.DPoPNonceStateless = true

	nonce, err := rfc9449.NewDefaultStrategy(config, storage.NewMemoryStore()).NewDPoPNonce(t.Context())

	require.NoError(t, err)

	assert.Len(t, nonce, base64.RawURLEncoding.EncodedLen(statelessNonceLength))
	assert.ErrorIs(t, (&DefaultStrategy{Config: config}).ValidateCredentialNonce(t.Context(), nonce), oauth2.ErrInvalidNonce)
}

func TestNonceServerErrors(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}

	t.Run("ShouldFailWithAShortSecret", func(t *testing.T) {
		_, err := (&DefaultStrategy{Config: newTestNonceConfig(clock, []byte("short"))}).NewCredentialNonce(t.Context())

		assert.ErrorIs(t, err, oauth2.ErrServerError)
	})

	t.Run("ShouldFailWithoutTheCredentialIssuer", func(t *testing.T) {
		config := newTestNonceConfig(clock, testNonceSecretA)
		strategy := &DefaultStrategy{Config: config}

		nonce, err := strategy.NewCredentialNonce(t.Context())

		require.NoError(t, err)

		config.CredentialIssuer = nil

		assert.ErrorIs(t, strategy.ValidateCredentialNonce(t.Context(), nonce), oauth2.ErrServerError)
	})
}

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time {
	return c.now
}

func (c *testClock) NowUTC() time.Time {
	return c.now.UTC()
}

func newTestNonceConfig(clock oauth2.Clock, secret []byte) *oauth2.Config {
	config := newTestConfig()
	config.Clock = clock
	config.GlobalSecret = secret

	return config
}
