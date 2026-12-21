// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestMemoryStoreCredentialNotification(t *testing.T) {
	for _, sc := range testStoreCases[credentialNotificationTestStore]() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()

			t.Run("ShouldGetTheRecord", func(t *testing.T) {
				store := sc.new()

				expected := newCredentialNotificationTestRecord()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, expected))

				actual, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				assert.Equal(t, expected.Signature, actual.Signature)
				assert.Equal(t, expected.RequestID, actual.RequestID)
				assert.Equal(t, expected.Subject, actual.Subject)
				assert.Equal(t, expected.ConfigurationID, actual.ConfigurationID)
				assert.Equal(t, 0, actual.Count)
				assert.Equal(t, "", actual.LastEvent)
				assert.Equal(t, "", actual.LastDescription)
				assert.True(t, expected.ExpiresAt.Equal(actual.ExpiresAt))
			})

			t.Run("ShouldReturnNotFoundForAnUnknownSignature", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, newCredentialNotificationTestRecord()))

				_, errGet := store.GetCredentialNotificationSession(ctx, "other")
				errUpdate := store.UpdateCredentialNotificationSession(ctx, "other", "credential_accepted", "")
				_, errEmpty := store.GetCredentialNotificationSession(ctx, "")

				assert.ErrorIs(t, errGet, oauth2.ErrNotFound)
				assert.ErrorIs(t, errUpdate, oauth2.ErrNotFound)
				assert.ErrorIs(t, errEmpty, oauth2.ErrNotFound)
			})

			t.Run("ShouldRefuseADuplicateOrUnsignedRecord", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, newCredentialNotificationTestRecord()))

				unsigned := newCredentialNotificationTestRecord()
				unsigned.Signature = ""

				errDuplicate := store.CreateCredentialNotificationSession(ctx, newCredentialNotificationTestRecord())
				errUnsigned := store.CreateCredentialNotificationSession(ctx, unsigned)
				errNil := store.CreateCredentialNotificationSession(ctx, nil)

				assert.Error(t, errDuplicate)
				assert.Error(t, errUnsigned)
				assert.Error(t, errNil)
			})

			t.Run("ShouldRecordEachEvent", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, newCredentialNotificationTestRecord()))

				require.NoError(t, store.UpdateCredentialNotificationSession(ctx, "notification-signature", "credential_accepted", "Stored."))

				first, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				require.NoError(t, store.UpdateCredentialNotificationSession(ctx, "notification-signature", "credential_deleted", ""))

				second, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				assert.Equal(t, 1, first.Count)
				assert.Equal(t, "credential_accepted", first.LastEvent)
				assert.Equal(t, "Stored.", first.LastDescription)
				assert.Equal(t, 2, second.Count)
				assert.Equal(t, "credential_deleted", second.LastEvent)
				assert.Equal(t, "", second.LastDescription)
				assert.Equal(t, "request", second.RequestID)
			})

			t.Run("ShouldReturnAnExpiredRecordUnchanged", func(t *testing.T) {
				store := sc.new()

				expired := newCredentialNotificationTestRecord()
				expired.ExpiresAt = time.Unix(946684800, 0).UTC()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, expired))

				actual, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				assert.True(t, expired.ExpiresAt.Equal(actual.ExpiresAt))
			})

			t.Run("ShouldNotAliasTheStoredRecord", func(t *testing.T) {
				store := sc.new()

				created := newCredentialNotificationTestRecord()

				require.NoError(t, store.CreateCredentialNotificationSession(ctx, created))

				created.RequestID = "mutated"
				created.LastEvent = "mutated"

				first, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				first.Subject = "mutated"
				first.Count = 10

				second, err := store.GetCredentialNotificationSession(ctx, "notification-signature")
				require.NoError(t, err)

				assert.Equal(t, "request", second.RequestID)
				assert.Equal(t, "peter", second.Subject)
				assert.Equal(t, "", second.LastEvent)
				assert.Equal(t, 0, second.Count)
			})
		})
	}
}

type credentialNotificationTestStore interface {
	oauth2.CredentialNotificationStorage
}

func newCredentialNotificationTestRecord() *oauth2.CredentialNotificationRecord {
	return &oauth2.CredentialNotificationRecord{
		Signature:       "notification-signature",
		RequestID:       "request",
		Subject:         "peter",
		ConfigurationID: "pid",
		ExpiresAt:       time.Unix(4102444800, 0).UTC(),
	}
}
