// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federationclient"
)

func TestMemoryStorage(t *testing.T) {
	t.Run("ShouldReturnErrNotRegisteredForUnknownKey", func(t *testing.T) {
		registration, err := federationclient.NewMemoryStorage().GetRegistration(t.Context(), "a")

		require.ErrorIs(t, err, federationclient.ErrNotRegistered)
		assert.NotErrorIs(t, err, federation.ErrNotFound)
		assert.Nil(t, registration)
	})

	t.Run("ShouldRemoveLeastRecentlyUsedRegistration", func(t *testing.T) {
		storage := federationclient.NewMemoryStorage()

		for i := range federationclient.MemoryStorageLimit {
			require.NoError(t, storage.SetRegistration(t.Context(), fmt.Sprintf("%d", i), testStoredRegistration("one")))
		}

		_, err := storage.GetRegistration(t.Context(), "0")
		require.NoError(t, err)

		require.NoError(t, storage.SetRegistration(t.Context(), "1", testStoredRegistration("two")))
		require.NoError(t, storage.SetRegistration(t.Context(), "a", testStoredRegistration("one")))

		_, err = storage.GetRegistration(t.Context(), "2")
		require.ErrorIs(t, err, federationclient.ErrNotRegistered)

		for _, key := range []string{"0", "1", "3", "a"} {
			_, err = storage.GetRegistration(t.Context(), key)
			assert.NoError(t, err, key)
		}
	})

	t.Run("ShouldKeepRegistrations", func(t *testing.T) {
		storage := federationclient.NewMemoryStorage()

		registration, err := storage.GetRegistration(t.Context(), "a")
		require.ErrorIs(t, err, federationclient.ErrNotRegistered)
		assert.Nil(t, registration)

		given := testStoredRegistration("one")
		require.NoError(t, storage.SetRegistration(t.Context(), "a", given))

		given.Metadata["list"].([]any)[0], given.TrustChain[0], given.ClientID = "evil", "evil", "evil"

		registration, err = storage.GetRegistration(t.Context(), "a")
		require.NoError(t, err)
		assert.Equal(t, testStoredRegistration("one"), registration)

		registration.Metadata["list"].([]any)[0], registration.TrustChain[0], registration.ClientID = "evil", "evil", "evil"

		registration, err = storage.GetRegistration(t.Context(), "a")
		require.NoError(t, err)
		assert.Equal(t, testStoredRegistration("one"), registration)

		require.NoError(t, storage.SetRegistration(t.Context(), "a", testStoredRegistration("two")))

		registration, err = storage.GetRegistration(t.Context(), "a")
		require.NoError(t, err)
		assert.Equal(t, testStoredRegistration("two"), registration)

		require.Error(t, storage.SetRegistration(t.Context(), "a", nil))
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		storage := federationclient.NewMemoryStorage()

		var wg sync.WaitGroup

		for range 16 {
			wg.Go(func() {
				for i := range 50 {
					key := fmt.Sprintf("%d", i%4)

					assert.NoError(t, storage.SetRegistration(t.Context(), key, testStoredRegistration(key)))

					registration, err := storage.GetRegistration(t.Context(), key)
					if assert.NoError(t, err) {
						registration.TrustChain[0], registration.Metadata["list"] = "evil", "evil"
					}
				}
			})
		}

		wg.Wait()
	})
}

// The names are those which a Storage has written, and do not change.
func TestStoredForm(t *testing.T) {
	expires := time.Unix(1767710984, 0).UTC()

	testCases := []struct {
		name     string
		value    any
		expected string
	}{
		{"ShouldEncodeProvider", &federationclient.Provider{
			EntityID: "a", EntityType: "b", TrustAnchor: "c", TrustChain: []string{"d"}, Metadata: map[string]any{"e": json.Number("1")}, ExpiresAt: expires,
		}, `{"entity_id":"a","entity_type":"b","trust_anchor":"c","trust_chain":["d"],"metadata":{"e":1},"expires_at":"2026-01-06T14:49:44Z"}`},
		{"ShouldEncodeRegistration", &federationclient.Registration{
			Provider: "a", TrustAnchor: "b", ClientID: "c", ClientSecret: "d", RegistrationAccessToken: "e", Metadata: map[string]any{"f": json.Number("1")}, ExpiresAt: expires, TrustChain: []string{"g"}, Response: "h",
		}, `{"provider":"a","trust_anchor":"b","client_id":"c","client_secret":"d","registration_access_token":"e","metadata":{"f":1},"expires_at":"2026-01-06T14:49:44Z","trust_chain":["g"],"response":"h"}`},
		{"ShouldOmitCredentialsWhichAreAbsent", &federationclient.Registration{
			Provider: "a", TrustAnchor: "b", ClientID: "c", ExpiresAt: expires, Response: "d",
		}, `{"provider":"a","trust_anchor":"b","client_id":"c","metadata":null,"expires_at":"2026-01-06T14:49:44Z","trust_chain":null,"response":"d"}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.value)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(raw))

			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()

			decoded := reflect.New(reflect.TypeOf(tc.value).Elem()).Interface()

			require.NoError(t, decoder.Decode(decoded))
			assert.Equal(t, tc.value, decoded)
		})
	}
}

func testStoredRegistration(id string) (registration *federationclient.Registration) {
	return &federationclient.Registration{
		Provider:   testProviderID,
		ClientID:   id,
		Metadata:   map[string]any{"list": []any{"one"}},
		TrustChain: []string{"a", "b", "c"},
		Response:   "response",
		ExpiresAt:  time.Unix(1767710984, 0),
	}
}

func testChangeProvider(provider *federationclient.Provider) {
	provider.EntityID = testEvilID
	provider.EntityType = "evil"
	provider.TrustAnchor = testEvilID
	provider.ExpiresAt = provider.ExpiresAt.Add(1000 * time.Hour)

	for i := range provider.TrustChain {
		provider.TrustChain[i] = "evil"
	}

	if list, ok := provider.Metadata["list"].([]any); ok {
		for i := range list {
			if object, ok := list[i].(map[string]any); ok {
				object["two"] = "evil"
			} else {
				list[i] = "evil"
			}
		}
	}

	provider.Metadata["issuer"] = testEvilID
}
