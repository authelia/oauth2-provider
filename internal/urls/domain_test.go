// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRegistrableDomain(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldNormalizeCaseAndTrailingDot", "https://a.b.Example.com./x", "example.com"},
		{"ShouldUseThePublicSuffix", "https://a.b.example.co.uk", "example.co.uk"},
		{"ShouldReturnAHostWithoutASuffix", "https://localhost", "localhost"},
		{"ShouldReturnAnIPv4Address", "https://192.0.2.1:8443", "192.0.2.1"},
		{"ShouldReturnAMappedIPv4Address", "https://[::ffff:192.0.2.1]", "192.0.2.1"},
		{"ShouldReturnAnIPv6Prefix", "https://[2001:db8:1:2::3]/x", "2001:db8:1::/48"},
		{"ShouldUseAPrivateSuffix", "https://tenant.github.io/path", "tenant.github.io"},
		{"ShouldReturnNothingForAMalformedURL", "https://[", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, RegistrableDomain(tc.have))
		})
	}
}
