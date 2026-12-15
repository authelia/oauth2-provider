// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRegistrableDomain(t *testing.T) {
	for raw, expected := range map[string]string{
		"https://a.b.Example.com./x":    "example.com",
		"https://a.b.example.co.uk":     "example.co.uk",
		"https://localhost":             "localhost",
		"https://192.0.2.1:8443":        "192.0.2.1",
		"https://[::ffff:192.0.2.1]":    "192.0.2.1",
		"https://[2001:db8:1:2::3]/x":   "2001:db8:1::/48",
		"https://tenant.github.io/path": "tenant.github.io",
		"https://[":                     "",
	} {
		assert.Equal(t, expected, RegistrableDomain(raw), raw)
	}
}
