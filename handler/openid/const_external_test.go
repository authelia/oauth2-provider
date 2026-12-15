// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid_test

import "authelia.com/provider/oauth2/storage"

const (
	cibaTestClientID     = "ciba-client"
	cibaTestSubject      = "john"
	cibaTestScopeProfile = "profile"
	cibaTestNonce        = "nonce-value-0123456789"
)

var cibaOpenIDTestStores = []struct {
	name string
	new  func() (cibaOpenIDTestStore, *storage.MemoryStore)
}{
	{"MemoryStore", func() (cibaOpenIDTestStore, *storage.MemoryStore) {
		store := storage.NewMemoryStore()

		return store, store
	}},
	{"HydratingMemoryStore", func() (cibaOpenIDTestStore, *storage.MemoryStore) {
		store := storage.NewHydratingMemoryStore()

		return store, store.MemoryStore
	}},
}
