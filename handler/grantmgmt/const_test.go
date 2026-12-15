// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package grantmgmt

import (
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

var bindTestStores = []struct {
	name string
	new  func() oauth2.GrantManagementStorage
}{
	{"MemoryStore", func() oauth2.GrantManagementStorage { return storage.NewMemoryStore() }},
	{"HydratingMemoryStore", func() oauth2.GrantManagementStorage { return storage.NewHydratingMemoryStore() }},
}

var (
	bindTestDetailA = oauth2.AuthorizationDetail{Type: "account", Actions: []string{"read"}}
	bindTestDetailB = oauth2.AuthorizationDetail{Type: "payment", Actions: []string{"write"}, Extra: map[string]any{"amount": "10"}}
)

var tokenTestCreatedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
