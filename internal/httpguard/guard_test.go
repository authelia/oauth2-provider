// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/go-resilient/resilient"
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
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	loopback := netip.MustParsePrefix("127.0.0.0/8")
	permitting := &Guard{Allowed: []netip.Prefix{loopback}}

	t.Run("ShouldKeepTheGuardOfTheApplication", func(t *testing.T) {
		base := resilient.New(resilient.WithSSRFGuard(resilient.WithSSRFAllow(loopback), resilient.WithSSRFDeny(netip.MustParsePrefix("127.0.0.1/32"))))

		client, err := permitting.GuardHTTPClient(base)
		require.NoError(t, err)

		_, err = client.Get(server.URL) //nolint:bodyclose
		require.ErrorIs(t, err, ErrSpecialUseAddress)
	})

	t.Run("ShouldKeepTheMiddlewareAndTheCache", func(t *testing.T) {
		var seen int

		base := resilient.New(
			resilient.WithETagCache(resilient.NewMemoryCache(1)),
			resilient.WithMiddleware(func(next http.RoundTripper) http.RoundTripper {
				return resilient.RoundTripFunc(func(r *http.Request) (*http.Response, error) {
					seen++

					return next.RoundTrip(r)
				})
			}),
		)

		client, err := permitting.GuardHTTPClient(base)
		require.NoError(t, err)

		response, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		assert.Equal(t, 1, seen)

		client, err = (&Guard{}).GuardHTTPClient(base)
		require.NoError(t, err)

		_, err = client.Get(server.URL) //nolint:bodyclose
		require.ErrorIs(t, err, ErrSpecialUseAddress)
	})

	t.Run("ShouldNotShareTheAllowedNetworks", func(t *testing.T) {
		allowed := make([]netip.Prefix, 1, 2)
		allowed[0] = netip.MustParsePrefix("10.0.0.0/8")

		(&Guard{Loopback: netip.MustParseAddr("127.0.0.1"), Allowed: allowed}).NewHTTPClient(nil)
		assert.Equal(t, netip.Prefix{}, allowed[:2][1])
	})
}

func TestSingleAttempt(t *testing.T) {
	var hits atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		rw.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)

	base := resilient.New(resilient.WithRetryNonIdempotent(true))
	base.HTTPClient.Jar = jar

	single := SingleAttempt(base)

	assert.Same(t, jar, base.HTTPClient.Jar)
	assert.Nil(t, single.HTTPClient.Jar)

	response, err := single.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
	assert.Equal(t, int32(1), hits.Load())
	assert.Nil(t, SingleAttempt(&resilient.Client{}).HTTPClient)
}

func TestUnlogged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	var logged, attempts atomic.Int32

	base := resilient.New(
		resilient.WithLogger(slog.New(slog.DiscardHandler)),
		resilient.WithRequestLogHook(func(*slog.Logger, *http.Request, int) { logged.Add(1) }),
		resilient.WithResponseLogHook(func(*slog.Logger, *http.Response) { logged.Add(1) }),
		resilient.WithAttemptHook(func(context.Context, resilient.AttemptInfo) { attempts.Add(1) }),
	)

	unlogged := Unlogged(base)

	assert.NotNil(t, base.Logger)
	assert.NotNil(t, base.RequestLogHook)
	assert.NotNil(t, base.ResponseLogHook)
	assert.Nil(t, unlogged.Logger)

	response, err := unlogged.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Zero(t, logged.Load())
	assert.Equal(t, int32(1), attempts.Load())

	response, err = base.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Equal(t, int32(2), logged.Load())
}
