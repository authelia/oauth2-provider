// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	testCases := []struct {
		name     string
		raw      string
		expected string
	}{
		{name: "ShouldKeepANormalizedURI", raw: "https://client.example.com/cb", expected: "https://client.example.com/cb"},
		{name: "ShouldLowercaseTheSchemeAndHost", raw: "HTTPS://Client.Example.COM/Cb", expected: "https://client.example.com/Cb"},
		{name: "ShouldRemoveTheDefaultHTTPSPort", raw: "https://client.example.com:443/cb", expected: "https://client.example.com/cb"},
		{name: "ShouldRemoveTheDefaultHTTPPort", raw: "http://client.example.com:80/cb", expected: "http://client.example.com/cb"},
		{name: "ShouldRemoveTheDefaultLDAPPort", raw: "ldap://ldap.example.com:389/dc=example", expected: "ldap://ldap.example.com/dc=example"},
		{name: "ShouldRemoveAnEmptyPort", raw: "https://client.example.com:/cb", expected: "https://client.example.com/cb"},
		{name: "ShouldKeepANonDefaultPort", raw: "http://client.example.com:443/cb", expected: "http://client.example.com:443/cb"},
		{name: "ShouldRemoveTheIPv6DefaultPort", raw: "https://[::1]:443/cb", expected: "https://[::1]/cb"},
		{name: "ShouldAddARootPathToHTTPS", raw: "https://client.example.com", expected: "https://client.example.com/"},
		{name: "ShouldNotAddARootPathToOtherSchemes", raw: "spiffe://example.org", expected: "spiffe://example.org"},
		{name: "ShouldDecodeUnreservedCharacters", raw: "https://client.example.com/%7Ecb%2d", expected: "https://client.example.com/~cb-"},
		{name: "ShouldUppercasePercentEncoding", raw: "https://client.example.com/a%2fb", expected: "https://client.example.com/a%2Fb"},
		{name: "ShouldKeepAnEncodedSlash", raw: "https://client.example.com/a%2Fb", expected: "https://client.example.com/a%2Fb"},
		{name: "ShouldKeepAnEncodedSlashBesideACharacterToEncode", raw: "https://client.example.com/a%2Fb{", expected: "https://client.example.com/a%2Fb%7B"},
		{name: "ShouldNotResolveDotSegmentsAcrossEncodedSlashes", raw: "https://client.example.com/cb%2F..%2Fadmin|", expected: "https://client.example.com/cb%2F..%2Fadmin%7C"},
		{name: "ShouldEncodeCharactersNotPermittedInAURI", raw: "https://client.example.com/café", expected: "https://client.example.com/caf%C3%A9"},
		{name: "ShouldRemoveDotSegments", raw: "https://client.example.com/a/./b/../cb", expected: "https://client.example.com/a/cb"},
		{name: "ShouldRemoveEncodedDotSegments", raw: "https://client.example.com/a/%2E%2E/cb", expected: "https://client.example.com/cb"},
		{name: "ShouldNormalizeTheQuery", raw: "https://client.example.com/cb?a=%7e&b=%2f?", expected: "https://client.example.com/cb?a=~&b=%2F?"},
		{name: "ShouldNotTurnAPathIntoAnAuthority", raw: "spiffe:/a/..//example.org/id", expected: "spiffe:/.//example.org/id"},
		{name: "ShouldNotTurnARelativePathIntoAnAuthority", raw: "/a/..//example.org/id", expected: "/.//example.org/id"},
		{name: "ShouldKeepAnEmptyQuery", raw: "https://client.example.com/cb?", expected: "https://client.example.com/cb?"},
		{name: "ShouldNormalizeTheFragment", raw: "https://client.example.com/cb#%7efrag", expected: "https://client.example.com/cb#~frag"},
		{name: "ShouldKeepAnEncodedSlashInTheFragmentBesideACharacterToEncode", raw: "https://client.example.com/cb#a%2Fb{", expected: "https://client.example.com/cb#a%2Fb%7B"},
		{name: "ShouldConvertAnInternationalizedHost", raw: "https://Bücher.example/cb", expected: "https://xn--bcher-kva.example/cb"},
		{name: "ShouldConvertAnInternationalizedHostWithAPort", raw: "https://bücher.example:8443/cb", expected: "https://xn--bcher-kva.example:8443/cb"},
		{name: "ShouldKeepAnACEHost", raw: "https://XN--BCHER-KVA.example/cb", expected: "https://xn--bcher-kva.example/cb"},
		{name: "ShouldKeepAnIPv6HostWithAPort", raw: "https://[2001:DB8::1]:8443/cb", expected: "https://[2001:db8::1]:8443/cb"},
		{name: "ShouldKeepTheUserInfo", raw: "https://user@client.example.com/cb", expected: "https://user@client.example.com/cb"},
		{name: "ShouldNormalizeAnOpaqueURI", raw: "URN:uuid:%7e123", expected: "urn:uuid:~123"},
		{name: "ShouldKeepAnEmptyAuthority", raw: "file:///etc/hosts", expected: "file:///etc/hosts"},
		{name: "ShouldKeepAnOmittedAuthority", raw: "file:/etc/hosts", expected: "file:/etc/hosts"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.raw)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, Normalize(u))
		})
	}
}

func TestOrigin(t *testing.T) {
	testCases := []struct {
		name     string
		raw      string
		expected string
		ok       bool
	}{
		{name: "ShouldSerializeAnOrigin", raw: "https://client.example.com/cb?a=b#c", expected: "https://client.example.com", ok: true},
		{name: "ShouldLowercaseTheSchemeAndHost", raw: "HTTPS://Client.Example.COM/cb", expected: "https://client.example.com", ok: true},
		{name: "ShouldOmitTheDefaultPort", raw: "https://client.example.com:443/cb", expected: "https://client.example.com", ok: true},
		{name: "ShouldOmitAnEmptyPort", raw: "https://client.example.com:/cb", expected: "https://client.example.com", ok: true},
		{name: "ShouldKeepANonDefaultPort", raw: "http://client.example.com:443/cb", expected: "http://client.example.com:443", ok: true},
		{name: "ShouldCompareThePortByValue", raw: "https://client.example.com:08443/cb", expected: "https://client.example.com:8443", ok: true},
		{name: "ShouldOmitADefaultPortWithLeadingZeros", raw: "https://client.example.com:0443/cb", expected: "https://client.example.com", ok: true},
		{name: "ShouldConvertAnInternationalizedHost", raw: "https://Bücher.example/cb", expected: "https://xn--bcher-kva.example", ok: true},
		{name: "ShouldKeepAnIPv6Host", raw: "https://[2001:DB8::1]:8443/cb", expected: "https://[2001:db8::1]:8443", ok: true},
		{name: "ShouldIgnoreTheUserInfo", raw: "https://user@client.example.com/cb", expected: "https://client.example.com", ok: true},
		{name: "ShouldKeepATrailingDot", raw: "https://client.example.com./cb", expected: "https://client.example.com.", ok: true},
		{name: "ShouldRejectAPortOutOfRange", raw: "https://client.example.com:65536/cb"},
		{name: "ShouldRejectAnOpaqueURI", raw: "https:client.example.com/cb"},
		{name: "ShouldRejectAURIWithoutAHost", raw: "com.example.app:/cb"},
		{name: "ShouldRejectARelativeURI", raw: "//client.example.com/cb"},
		{name: "ShouldRejectAnEmptyHostWithAPort", raw: "https://:443/cb"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.raw)
			require.NoError(t, err)

			origin, ok := Origin(u)

			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.expected, origin)
		})
	}

	t.Run("ShouldRejectANilURI", func(t *testing.T) {
		_, ok := Origin(nil)

		assert.False(t, ok)
	})
}

func TestRemoveDotSegments(t *testing.T) {
	testCases := []struct {
		path string
		want string
	}{
		{path: "/a/b/c/./../../g", want: "/a/g"},
		{path: "/a/b/c/../../../g", want: "/g"},
		{path: "/../a", want: "/a"},
		{path: "/a/..", want: "/"},
		{path: "/a/../..", want: "/"},
		{path: "/a/b/", want: "/a/b/"},
		{path: "/a/b/.", want: "/a/b/"},
		{path: "/a/b/..", want: "/a/"},
		{path: "/", want: "/"},
		{path: "//a", want: "//a"},
		{path: "/a//", want: "/a//"},
		{path: "/.", want: "/"},
		{path: "/..", want: "/"},
		{path: "", want: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, removeDotSegments(tc.path))
		})
	}
}

func TestNormalizePercentEncoding(t *testing.T) {
	testCases := []struct {
		name string
		path string
		want string
	}{
		{name: "Unchanged", path: "/token", want: "/token"},
		{name: "DecodesUnreserved", path: "/%7E%61%2D%2E%5F", want: "/~a-._"},
		{name: "UppercasesReserved", path: "/a%2fb%3fc", want: "/a%2Fb%3Fc"},
		{name: "KeepsReservedEncoded", path: "/a%2Fb", want: "/a%2Fb"},
		{name: "IgnoresTruncatedTriplet", path: "/a%2", want: "/a%2"},
		{name: "IgnoresNonHexTriplet", path: "/a%zzb", want: "/a%zzb"},
		{name: "EncodesCharactersNotPermitted", path: "/a{b}|c d", want: "/a%7Bb%7D%7Cc%20d"},
		{name: "KeepsPathDelimiters", path: "/a:b@c!$&'()*+,;=", want: "/a:b@c!$&'()*+,;="},
		{name: "Empty", path: "", want: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, normalizePercentEncoding(tc.path, ""))
		})
	}
}
