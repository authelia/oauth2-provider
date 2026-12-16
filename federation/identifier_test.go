// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateEntityIdentifier(t *testing.T) {
	testCases := []struct {
		name string
		have string
		ok   bool
	}{
		{"ShouldAcceptHost", "https://rp.example", true},
		{"ShouldAcceptTrailingSlash", "https://rp.example/", true},
		{"ShouldAcceptPortAndPath", "https://rp.example:8443/a/b", true},
		{"ShouldAcceptFirstPort", "https://rp.example:1", true},
		{"ShouldAcceptLastPort", "https://rp.example:65535", true},
		{"ShouldAcceptDefaultPort", "https://rp.example:443", true},
		{"ShouldRefuseEmptyPort", "https://rp.example:", false},
		{"ShouldRefuseEmptyPortWithPath", "https://rp.example:/a", false},
		{"ShouldRefuseEmptyPortOfIPv6Host", "https://[2001:db8::1]:", false},
		{"ShouldRefusePortZero", "https://rp.example:0", false},
		{"ShouldRefusePortAboveLast", "https://rp.example:65536", false},
		{"ShouldRefusePortWhichOverflows", "https://rp.example:99999999999999999999", false},
		{"ShouldAcceptEscapedPath", "https://rp.example/a%20b", true},
		{"ShouldAcceptUppercaseHost", "https://RP.EXAMPLE", true},
		{"ShouldAcceptUnderscoreHost", "https://credential_issuer.example.org", true},
		{"ShouldAcceptPunycodeHost", "https://xn--bcher-kva.example", true},
		{"ShouldAcceptIPv6Host", "https://[2001:db8::1]:8443", true},
		{"ShouldRefusePercentEncodedHost", "https://east.example.com%E2%80%8B", false},
		{"ShouldRefusePercentEncodedHostWithPort", "https://east.example.com%E2%80%8B:8443/a", false},
		{"ShouldRefusePercentEncodedHostLetter", "https://b%C3%BCcher.example", false},
		{"ShouldRefusePercentEncodedFullStop", "https://east%E3%80%82example.com", false},
		{"ShouldRefuseNonASCIIHost", "https://b\u00fccher.example", false},
		{"ShouldRefuseZeroWidthSpaceHost", "https://east.example.com\u200b", false},
		{"ShouldRefuseIPv6Zone", "https://[fe80::1%25eth0]", false},
		{"ShouldRefusePercentEncodedASCIIHost", "https://rp%2Eexample", false},
		{"ShouldRefusePercentEncodedPercentHost", "https://rp%25.example", false},
		{"ShouldRefuseHTTPScheme", "http://rp.example", false},
		{"ShouldRefuseMissingHost", "https://", false},
		{"ShouldRefusePortWithoutHost", "https://:8443", false},
		{"ShouldRefuseOpaque", "https:rp.example", false},
		{"ShouldRefuseUserinfo", "https://user@rp.example", false},
		{"ShouldRefuseQuery", "https://rp.example?x=1", false},
		{"ShouldRefuseEmptyQuery", "https://rp.example?", false},
		{"ShouldRefuseFragment", "https://rp.example#f", false},
		{"ShouldRefuseEmptyFragment", "https://rp.example#", false},
		{"ShouldRefuseUnescapedSpace", "https://rp.example/a b", false},
		{"ShouldRefuseUppercaseScheme", "HTTPS://rp.example", false},
		{"ShouldRefuseMissingScheme", "rp.example", false},
		{"ShouldRefuseUnparsable", "https://rp.example/%zz", false},
		{"ShouldRefuseEmpty", "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateEntityIdentifier(tc.have)

			assert.Equal(t, tc.ok, IsEntityIdentifier(tc.have))

			if tc.ok {
				assert.NoError(t, err)

				return
			}

			var actual *Error

			require.ErrorAs(t, err, &actual)
			assert.ErrorIs(t, err, ErrInvalidRequest)
			assert.NotEmpty(t, actual.Description)
		})
	}
}

func TestConfigurationURL(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldAppendToHost", "https://entity.example", "https://entity.example/.well-known/openid-federation"},
		{"ShouldRemoveTrailingSlash", "https://entity.example/", "https://entity.example/.well-known/openid-federation"},
		{"ShouldKeepPath", "https://entity.example/a", "https://entity.example/a/.well-known/openid-federation"},
		{"ShouldRemoveTrailingSlashOfPath", "https://entity.example/a/", "https://entity.example/a/.well-known/openid-federation"},
		{"ShouldRemoveOneTrailingSlashOnly", "https://entity.example//", "https://entity.example//.well-known/openid-federation"},
		{"ShouldKeepPort", "https://entity.example:8443", "https://entity.example:8443/.well-known/openid-federation"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ConfigurationURL(tc.have)

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}

	t.Run("ShouldRefuseInvalidIdentifier", func(t *testing.T) {
		actual, err := ConfigurationURL("http://entity.example")

		assert.ErrorIs(t, err, ErrInvalidRequest)
		assert.Empty(t, actual)
	})
}
