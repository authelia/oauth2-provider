// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"time"
)

const (
	idjagTestIssuer  = "https://idp.example/"
	idjagTestClient  = "wiki"
	idjagTestSubject = "U1"
	idjagTestMutated = "mutated"
	idjagTestTenant  = "t1"
	idjagTestAlice   = "alice"
	idjagTestBob     = "bob"
	idjagTestEmail   = "peter@example.com"
)

const rfc7523TestIssuer = "https://as.a.example/grants"

var vpTestNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

var credentialStatusTestNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
