// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestStore_CredentialStatusList(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()

			t.Run("ShouldGetTheCreatedList", func(t *testing.T) {
				store := sc.new()

				expected := newCredentialStatusTestList("list-a", 1, 16)

				require.NoError(t, store.CreateCredentialStatusList(ctx, expected))

				actual, err := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, err)

				assert.Equal(t, expected, actual)
			})

			t.Run("ShouldRefuseADuplicateList", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))

				err := store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 2, 16))

				assert.ErrorIs(t, err, oauth2.ErrCredentialStatusListConflict)
			})

			t.Run("ShouldRefuseAnInvalidList", func(t *testing.T) {
				store := sc.new()

				unnamed := newCredentialStatusTestList("", 1, 16)
				short := newCredentialStatusTestList("list-b", 1, 16)
				short.Allocated = short.Allocated[:1]

				errNil := store.CreateCredentialStatusList(ctx, nil)
				errUnnamed := store.CreateCredentialStatusList(ctx, unnamed)
				errShort := store.CreateCredentialStatusList(ctx, short)

				assert.Error(t, errNil)
				assert.Error(t, errUnnamed)
				assert.Error(t, errShort)
			})

			t.Run("ShouldReturnNotFoundForAnUnknownList", func(t *testing.T) {
				store := sc.new()

				_, err := store.GetCredentialStatusList(ctx, "unknown")

				assert.ErrorIs(t, err, oauth2.ErrNotFound)
			})

			t.Run("ShouldReturnTheOpenListsOfAWidth", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-b", 1, 16)))
				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))
				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-c", 2, 16)))

				closed := newCredentialStatusTestList("list-d", 1, 16)
				closed.Closed = true

				require.NoError(t, store.CreateCredentialStatusList(ctx, closed))

				lists, err := store.GetOpenCredentialStatusLists(ctx, 1)
				require.NoError(t, err)

				ids := make([]string, len(lists))

				for i, list := range lists {
					ids[i] = list.ID

					assert.Nil(t, list.Entries)
					assert.Nil(t, list.Allocated)
					assert.Equal(t, uint64(16), list.Size)
				}

				assert.Equal(t, []string{"list-a", "list-b"}, ids)
			})

			t.Run("ShouldReturnEveryListIdentifierSorted", func(t *testing.T) {
				store := sc.new()

				for _, id := range []string{"list-c", "list-a", "list-b"} {
					require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList(id, 1, 16)))
				}

				ids, err := store.GetCredentialStatusLists(ctx)
				require.NoError(t, err)

				assert.Equal(t, []string{"list-a", "list-b", "list-c"}, ids)
			})
		})
	}
}

func TestStore_AllocateCredentialStatus(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()
			at := credentialStatusTestNow.Add(time.Minute)

			t.Run("ShouldReserveTheIndex", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 2, 16)))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 9, "cred-1", 8, at))

				list, err := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, err)

				entries, err := store.GetCredentialStatus(ctx, "cred-1")
				require.NoError(t, err)

				assert.Equal(t, []byte{0x00, 0x02}, list.Allocated)
				assert.Equal(t, make([]byte, 4), list.Entries)
				assert.Equal(t, uint64(1), list.Count)
				assert.Equal(t, uint64(0), list.Version)
				assert.False(t, list.Closed)
				assert.Equal(t, at, list.UpdatedAt)
				assert.Equal(t, []*oauth2.CredentialStatusEntry{{StatusID: "cred-1", ListID: "list-a", Index: 9, Status: 0, AllocatedAt: at}}, entries)
			})

			t.Run("ShouldRecordTheStatusAtTheIndex", func(t *testing.T) {
				store := sc.new()

				values, err := statuslist.NewList(2, 16)
				require.NoError(t, err)
				require.NoError(t, values.Set(9, statuslist.StatusSuspended))

				list := newCredentialStatusTestList("list-a", 2, 16)
				list.Entries = values.Bytes()

				require.NoError(t, store.CreateCredentialStatusList(ctx, list))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 9, "cred-1", 8, at))

				stored, err := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, err)

				entries, err := store.GetCredentialStatus(ctx, "cred-1")
				require.NoError(t, err)

				assert.Equal(t, values.Bytes(), stored.Entries)
				assert.Equal(t, uint64(0), stored.Version)
				assert.Equal(t, []*oauth2.CredentialStatusEntry{{StatusID: "cred-1", ListID: "list-a", Index: 9, Status: statuslist.StatusSuspended, AllocatedAt: at}}, entries)
			})

			t.Run("ShouldRefuseATakenIndex", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 3, "cred-1", 8, at))

				err := store.AllocateCredentialStatus(ctx, "list-a", 3, "cred-2", 8, at)

				_, errOther := store.GetCredentialStatus(ctx, "cred-2")

				assert.ErrorIs(t, err, oauth2.ErrCredentialStatusIndexTaken)
				assert.ErrorIs(t, errOther, oauth2.ErrNotFound)
			})

			t.Run("ShouldRefuseAnIndexOutOfBounds", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))

				err := store.AllocateCredentialStatus(ctx, "list-a", 16, "cred-1", 8, at)

				assert.Error(t, err)
				assert.NotErrorIs(t, err, oauth2.ErrCredentialStatusIndexTaken)
			})

			t.Run("ShouldRefuseAnUnknownListOrEmptyIdentifier", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))

				errUnknown := store.AllocateCredentialStatus(ctx, "unknown", 1, "cred-1", 8, at)
				errEmpty := store.AllocateCredentialStatus(ctx, "list-a", 1, "", 8, at)

				assert.ErrorIs(t, errUnknown, oauth2.ErrNotFound)
				assert.Error(t, errEmpty)
			})

			t.Run("ShouldCloseTheListAtTheLimit", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))

				for i := range uint64(3) {
					require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", i, "cred-1", 3, at))
				}

				err := store.AllocateCredentialStatus(ctx, "list-a", 10, "cred-2", 3, at)

				list, errGet := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, errGet)

				open, errOpen := store.GetOpenCredentialStatusLists(ctx, 1)
				require.NoError(t, errOpen)

				entries, errEntries := store.GetCredentialStatus(ctx, "cred-1")
				require.NoError(t, errEntries)

				assert.ErrorIs(t, err, oauth2.ErrCredentialStatusListClosed)
				assert.True(t, list.Closed)
				assert.Equal(t, uint64(3), list.Count)
				assert.Empty(t, open)
				assert.Len(t, entries, 3)
			})
		})
	}
}

func TestStore_AllocateCredentialStatus_Concurrent(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()

			t.Run("ShouldReserveOneIndexOnce", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 128)))

				errs := make([]error, 64)

				var wg sync.WaitGroup

				for i := range errs {
					wg.Go(func() {
						errs[i] = store.AllocateCredentialStatus(ctx, "list-a", 7, fmt.Sprintf("cred-%d", i), 128, credentialStatusTestNow)
					})
				}

				wg.Wait()

				succeeded, taken := 0, 0

				for _, err := range errs {
					switch {
					case err == nil:
						succeeded++
					case assert.ErrorIs(t, err, oauth2.ErrCredentialStatusIndexTaken):
						taken++
					}
				}

				assert.Equal(t, 1, succeeded)
				assert.Equal(t, 63, taken)
			})

			t.Run("ShouldReserveDistinctIndexes", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 128)))

				errs := make([]error, 64)

				var wg sync.WaitGroup

				for i := range errs {
					wg.Go(func() {
						errs[i] = store.AllocateCredentialStatus(ctx, "list-a", uint64(i), fmt.Sprintf("cred-%d", i), 128, credentialStatusTestNow)
					})
				}

				wg.Wait()

				list, err := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, err)

				for _, err := range errs {
					assert.NoError(t, err)
				}

				assert.Equal(t, uint64(64), list.Count)
			})
		})
	}
}

func TestStore_SetCredentialStatus(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()
			at := credentialStatusTestNow.Add(time.Hour)

			t.Run("ShouldWriteEveryEntry", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 1, 16)))
				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-b", 2, 16)))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 0, "cred-1", 16, credentialStatusTestNow))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 9, "cred-1", 16, credentialStatusTestNow))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-b", 5, "cred-1", 16, credentialStatusTestNow))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 1, "cred-2", 16, credentialStatusTestNow))

				require.NoError(t, store.SetCredentialStatus(ctx, "cred-1", 0x01, at))

				a, err := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, err)

				b, err := store.GetCredentialStatusList(ctx, "list-b")
				require.NoError(t, err)

				entries, err := store.GetCredentialStatus(ctx, "cred-1")
				require.NoError(t, err)

				for _, entry := range entries {
					assert.Equal(t, uint8(0x01), entry.Status)
				}

				assert.Len(t, entries, 3)
				assert.Equal(t, []byte{0x01, 0x02}, a.Entries)
				assert.Equal(t, []byte{0x00, 0x04, 0x00, 0x00}, b.Entries)
				assert.Equal(t, uint64(1), a.Version)
				assert.Equal(t, uint64(1), b.Version)
				assert.Equal(t, at, a.UpdatedAt)
				assert.Equal(t, at, b.UpdatedAt)
			})

			t.Run("ShouldReturnNotFoundForAnUnknownIdentifier", func(t *testing.T) {
				store := sc.new()

				err := store.SetCredentialStatus(ctx, "unknown", 0x01, at)

				assert.ErrorIs(t, err, oauth2.ErrNotFound)
			})

			t.Run("ShouldChangeNothingForAValueTooWide", func(t *testing.T) {
				store := sc.new()

				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-a", 2, 16)))
				require.NoError(t, store.CreateCredentialStatusList(ctx, newCredentialStatusTestList("list-b", 1, 16)))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 0, "cred-1", 16, credentialStatusTestNow))
				require.NoError(t, store.AllocateCredentialStatus(ctx, "list-b", 0, "cred-1", 16, credentialStatusTestNow))

				err := store.SetCredentialStatus(ctx, "cred-1", 0x02, at)

				a, errA := store.GetCredentialStatusList(ctx, "list-a")
				require.NoError(t, errA)

				b, errB := store.GetCredentialStatusList(ctx, "list-b")
				require.NoError(t, errB)

				entries, errEntries := store.GetCredentialStatus(ctx, "cred-1")
				require.NoError(t, errEntries)

				assert.ErrorIs(t, err, oauth2.ErrCredentialStatusValue)
				assert.Equal(t, make([]byte, 4), a.Entries)
				assert.Equal(t, make([]byte, 2), b.Entries)
				assert.Equal(t, uint64(0), a.Version)
				assert.Equal(t, uint64(0), b.Version)
				assert.Equal(t, uint8(0), entries[0].Status)
				assert.Equal(t, uint8(0), entries[1].Status)
			})
		})
	}
}

func TestStore_CredentialStatus_CopyIsolation(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()
			store := sc.new()

			passed := newCredentialStatusTestList("list-a", 1, 16)

			require.NoError(t, store.CreateCredentialStatusList(ctx, passed))
			require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 2, "cred-1", 16, credentialStatusTestNow))

			passed.Entries[0] = 0xff
			passed.Allocated[1] = 0xff

			returned, err := store.GetCredentialStatusList(ctx, "list-a")
			require.NoError(t, err)

			returned.Entries[0] = 0xff
			returned.Allocated[0] = 0xff

			entries, err := store.GetCredentialStatus(ctx, "cred-1")
			require.NoError(t, err)

			entries[0].Status = 0x01
			entries[0].Index = 9

			actual, err := store.GetCredentialStatusList(ctx, "list-a")
			require.NoError(t, err)

			again, err := store.GetCredentialStatus(ctx, "cred-1")
			require.NoError(t, err)

			assert.Equal(t, []byte{0x00, 0x00}, actual.Entries)
			assert.Equal(t, []byte{0x04, 0x00}, actual.Allocated)
			assert.Equal(t, []*oauth2.CredentialStatusEntry{{StatusID: "cred-1", ListID: "list-a", Index: 2, AllocatedAt: credentialStatusTestNow}}, again)
		})
	}
}

func TestStore_CredentialStatus_JSONRoundTrip(t *testing.T) {
	for _, sc := range credentialStatusTestStores() {
		t.Run(sc.name, func(t *testing.T) {
			ctx := t.Context()
			store := sc.new()

			list := newCredentialStatusTestList("list-a", 4, 16)
			list.Entries[3] = 0x21
			list.Allocated[1] = 0x80
			list.Count, list.Version = 1, 7

			expected, err := json.Marshal(list)
			require.NoError(t, err)

			require.NoError(t, store.CreateCredentialStatusList(ctx, list))

			stored, err := store.GetCredentialStatusList(ctx, "list-a")
			require.NoError(t, err)

			actual, err := json.Marshal(stored)
			require.NoError(t, err)

			require.NoError(t, store.AllocateCredentialStatus(ctx, "list-a", 0, "cred-1", 16, credentialStatusTestNow))

			entries, err := store.GetCredentialStatus(ctx, "cred-1")
			require.NoError(t, err)

			entry, err := json.Marshal(entries[0])
			require.NoError(t, err)

			assert.JSONEq(t, string(expected), string(actual))
			assert.Equal(t, string(expected), string(actual))
			assert.JSONEq(t, `{"id":"list-a","bits":4,"size":16,"entries":"AAAAIQAAAAA=","allocated":"AIA=","count":1,"version":7,"closed":false,"created_at":"2026-12-20T00:00:00Z","updated_at":"2026-12-20T00:00:00Z"}`, string(actual))
			assert.JSONEq(t, `{"status_id":"cred-1","list_id":"list-a","index":0,"status":0,"allocated_at":"2026-12-20T00:00:00Z"}`, string(entry))
		})
	}
}

func credentialStatusTestStores() []struct {
	name string
	new  func() oauth2.CredentialStatusStorage
} {
	clock := func() time.Time { return credentialStatusTestNow }

	return []struct {
		name string
		new  func() oauth2.CredentialStatusStorage
	}{
		{"MemoryStore", func() oauth2.CredentialStatusStorage {
			store := storage.NewMemoryStore()
			store.Clock = clock

			return store
		}},
		{"HydratingMemoryStore", func() oauth2.CredentialStatusStorage {
			store := storage.NewHydratingMemoryStore()
			store.Clock = clock

			return store
		}},
	}
}

func newCredentialStatusTestList(id string, bits int, size uint64) *oauth2.CredentialStatusList {
	return &oauth2.CredentialStatusList{
		ID:        id,
		Bits:      bits,
		Size:      size,
		Entries:   make([]byte, (size*uint64(bits)+7)/8),
		Allocated: make([]byte, (size+7)/8),
		CreatedAt: credentialStatusTestNow,
		UpdatedAt: credentialStatusTestNow,
	}
}
