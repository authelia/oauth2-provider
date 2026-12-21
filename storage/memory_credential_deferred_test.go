// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
)

func TestMemoryStoreDeferredCredential(t *testing.T) {
	for _, sc := range testStoreCases[deferredCredentialTestStore]() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()

			t.Run("ShouldGetTheTransaction", func(t *testing.T) {
				store := sc.new()

				expected := newDeferredCredentialTestTransaction(t)

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, expected))

				actual, err := store.GetDeferredCredentialSession(ctx, "transaction-signature")
				require.NoError(t, err)

				assert.Equal(t, expected.Signature, actual.Signature)
				assert.Equal(t, expected.RequestID, actual.RequestID)
				assert.Equal(t, expected.Subject, actual.Subject)
				assert.Equal(t, expected.ConfigurationID, actual.ConfigurationID)
				assert.Equal(t, expected.CredentialIdentifier, actual.CredentialIdentifier)
				assert.Equal(t, expected.Interval, actual.Interval)
				assert.True(t, expected.ExpiresAt.Equal(actual.ExpiresAt))
				assert.Equal(t, []any{map[string]any{"path": []any{"given_name"}}}, actual.RequestedClaims)
				require.Len(t, actual.HolderKeys, 1)
				assert.Equal(t, deferredCredentialTestThumbprint(t, expected.HolderKeys[0]), deferredCredentialTestThumbprint(t, actual.HolderKeys[0]))
			})

			t.Run("ShouldReturnNotFoundForAnUnknownSignature", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, newDeferredCredentialTestTransaction(t)))

				_, errGet := store.GetDeferredCredentialSession(ctx, "other")
				errDelete := store.DeleteDeferredCredentialSession(ctx, "other")
				_, errEmpty := store.GetDeferredCredentialSession(ctx, "")

				assert.ErrorIs(t, errGet, oauth2.ErrNotFound)
				assert.ErrorIs(t, errDelete, oauth2.ErrNotFound)
				assert.ErrorIs(t, errEmpty, oauth2.ErrNotFound)
			})

			t.Run("ShouldRefuseADuplicateOrUnsignedTransaction", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, newDeferredCredentialTestTransaction(t)))

				unsigned := newDeferredCredentialTestTransaction(t)
				unsigned.Signature = ""

				errDuplicate := store.CreateDeferredCredentialSession(ctx, newDeferredCredentialTestTransaction(t))
				errUnsigned := store.CreateDeferredCredentialSession(ctx, unsigned)
				errNil := store.CreateDeferredCredentialSession(ctx, nil)

				assert.Error(t, errDuplicate)
				assert.Error(t, errUnsigned)
				assert.Error(t, errNil)
			})

			t.Run("ShouldDeleteTheTransactionOnce", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, newDeferredCredentialTestTransaction(t)))

				first := store.DeleteDeferredCredentialSession(ctx, "transaction-signature")
				second := store.DeleteDeferredCredentialSession(ctx, "transaction-signature")
				_, errGet := store.GetDeferredCredentialSession(ctx, "transaction-signature")

				assert.NoError(t, first)
				assert.ErrorIs(t, second, oauth2.ErrNotFound)
				assert.ErrorIs(t, errGet, oauth2.ErrNotFound)
			})

			t.Run("ShouldReturnAnExpiredTransactionUnchanged", func(t *testing.T) {
				store := sc.new()

				expired := newDeferredCredentialTestTransaction(t)
				expired.ExpiresAt = time.Unix(946684800, 0).UTC()

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, expired))

				actual, err := store.GetDeferredCredentialSession(ctx, "transaction-signature")
				require.NoError(t, err)

				assert.True(t, expired.ExpiresAt.Equal(actual.ExpiresAt))
			})

			t.Run("ShouldNotAliasTheStoredTransaction", func(t *testing.T) {
				store := sc.new()

				created := newDeferredCredentialTestTransaction(t)
				thumbprint := deferredCredentialTestThumbprint(t, created.HolderKeys[0])

				require.NoError(t, store.CreateDeferredCredentialSession(ctx, created))

				created.RequestID = "mutated"
				created.HolderKeys[0] = &jose.JSONWebKey{Key: &newDeferredCredentialTestKey(t).PublicKey}

				first, err := store.GetDeferredCredentialSession(ctx, "transaction-signature")
				require.NoError(t, err)

				first.Subject = "mutated"
				first.HolderKeys[0] = &jose.JSONWebKey{Key: &newDeferredCredentialTestKey(t).PublicKey}

				second, err := store.GetDeferredCredentialSession(ctx, "transaction-signature")
				require.NoError(t, err)

				assert.Equal(t, "request", second.RequestID)
				assert.Equal(t, "peter", second.Subject)
				assert.Equal(t, thumbprint, deferredCredentialTestThumbprint(t, second.HolderKeys[0]))
			})
		})
	}
}

func TestHydratingMemoryStoreDeferredCredentialHolderKeyCopy(t *testing.T) {
	store := NewHydratingMemoryStore()

	created := newDeferredCredentialTestTransaction(t)
	key := created.HolderKeys[0]
	thumbprint := deferredCredentialTestThumbprint(t, key)

	require.NoError(t, store.CreateDeferredCredentialSession(t.Context(), created))

	key.Key = &newDeferredCredentialTestKey(t).PublicKey

	first, err := store.GetDeferredCredentialSession(t.Context(), "transaction-signature")
	require.NoError(t, err)

	first.HolderKeys[0].Key = &newDeferredCredentialTestKey(t).PublicKey

	second, err := store.GetDeferredCredentialSession(t.Context(), "transaction-signature")
	require.NoError(t, err)

	assert.Equal(t, thumbprint, deferredCredentialTestThumbprint(t, second.HolderKeys[0]))
	assert.NotSame(t, first.HolderKeys[0], second.HolderKeys[0])
}

type deferredCredentialTestStore interface {
	oauth2.DeferredCredentialStorage
}

func newDeferredCredentialTestTransaction(t *testing.T) *oauth2.DeferredCredentialTransaction {
	t.Helper()

	return &oauth2.DeferredCredentialTransaction{
		Signature:            "transaction-signature",
		RequestID:            "request",
		Subject:              "peter",
		ConfigurationID:      "pid",
		CredentialIdentifier: "pid-1",
		RequestedClaims:      []any{map[string]any{"path": []any{"given_name"}}},
		HolderKeys:           []*jose.JSONWebKey{{Key: &newDeferredCredentialTestKey(t).PublicKey}},
		Interval:             5 * time.Second,
		ExpiresAt:            time.Unix(4102444800, 0).UTC(),
	}
}

func newDeferredCredentialTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func deferredCredentialTestThumbprint(t *testing.T, key *jose.JSONWebKey) string {
	t.Helper()

	thumbprint, err := key.Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return string(thumbprint)
}
