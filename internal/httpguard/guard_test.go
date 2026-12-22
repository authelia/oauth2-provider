// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrefixes(t *testing.T) {
	testCases := []struct {
		name     string
		have     *net.IPNet
		expected []netip.Prefix
	}{
		{"ShouldIgnoreNil", nil, nil},
		{"ShouldIgnoreInvalidAddress", &net.IPNet{IP: net.IP{10, 0}, Mask: net.CIDRMask(8, 32)}, nil},
		{"ShouldIgnoreEmptyMask", &net.IPNet{IP: net.IP{10, 0, 0, 0}}, nil},
		{"ShouldIgnoreMaskOfOneByte", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.IPMask{0}}, nil},
		{"ShouldIgnoreMaskOfTwoBytes", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.IPMask{0xff, 0}}, nil},
		{"ShouldIgnoreIPv4MaskOfIPv6Address", &net.IPNet{IP: net.ParseIP("fd00::"), Mask: net.CIDRMask(8, 32)}, nil},
		{"ShouldIgnoreIPv6MaskOfIPv4AddressWhichIsNotMapped", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(8, 128)}, nil},
		{"ShouldIgnoreMaskWhichIsNotContiguous", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.IPMask{0xff, 0, 0xff, 0}}, nil},
		{"ShouldAcceptIPv4", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(8, 32)}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		{"ShouldAcceptIPv4OfSixteenBytes", &net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		{"ShouldAcceptIPv4OfSixteenBytesWithMappedMask", &net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(104, 128)}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		{"ShouldAcceptIPv4WithMappedMask", &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(104, 128)}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		{"ShouldAcceptEveryIPv4Address", &net.IPNet{IP: net.IP{0, 0, 0, 0}, Mask: net.CIDRMask(0, 32)}, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		{"ShouldAcceptEveryIPv6Address", &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}, []netip.Prefix{netip.MustParsePrefix("::/0")}},
		{"ShouldAcceptIPv6", &net.IPNet{IP: net.ParseIP("fd00::"), Mask: net.CIDRMask(8, 128)}, []netip.Prefix{netip.MustParsePrefix("fd00::/8")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, Prefixes([]*net.IPNet{tc.have}))
		})
	}
}

func TestGuardHTTPClient(t *testing.T) {
	t.Run("ShouldFailWhenDialFunctionReturnsNeitherConnectionNorError", func(t *testing.T) {
		var dialed []string

		guard := &Guard{
			LookupNetIP: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")}, nil
			},
		}

		client, err := guard.GuardHTTPClient(&retryablehttp.Client{HTTPClient: &http.Client{Transport: &http.Transport{
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				dialed = append(dialed, address)

				return nil, nil
			},
		}}})
		require.NoError(t, err)

		conn, err := client.HTTPClient.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "op.example:443")

		require.ErrorContains(t, err, "neither a connection nor an error")
		assert.Nil(t, conn)
		assert.Equal(t, []string{"8.8.8.8:443", "8.8.4.4:443"}, dialed)
	})
}
