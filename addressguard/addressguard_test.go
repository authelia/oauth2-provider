// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package addressguard_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/addressguard"
	"authelia.com/provider/oauth2/internal/httpguard"
)

func TestHTTPClient(t *testing.T) {
	server := httptest.NewServer(http.RedirectHandler("/other", http.StatusFound))
	defer server.Close()

	_, loopback, err := net.ParseCIDR("127.0.0.0/8")
	require.NoError(t, err)

	_, private, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	testCases := []struct {
		name    string
		opts    []addressguard.Option
		allowed bool
	}{
		{"ShouldRefuseLoopback", nil, false},
		{"ShouldIgnoreNilOption", []addressguard.Option{nil}, false},
		{"ShouldPermitLoopback", []addressguard.Option{addressguard.WithAllowLoopback(netip.MustParseAddr("::ffff:127.0.0.1"))}, true},
		{"ShouldRefuseOtherLoopback", []addressguard.Option{addressguard.WithAllowLoopback(netip.MustParseAddr("127.0.0.2"))}, false},
		{"ShouldPermitNetwork", []addressguard.Option{addressguard.WithAllowedNetworks(private), addressguard.WithAllowedNetworks(nil, loopback)}, true},
		{"ShouldRefuseOtherNetwork", []addressguard.Option{addressguard.WithAllowedNetworks(private)}, false},
		{"ShouldIgnoreNetworkWithMaskOfOtherLength", []addressguard.Option{addressguard.WithAllowedNetworks(&net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.IPMask{0}})}, false},
	}

	makers := map[string]func(t *testing.T, opts []addressguard.Option) (client *retryablehttp.Client){
		"NewHTTPClient": func(_ *testing.T, opts []addressguard.Option) (client *retryablehttp.Client) {
			return addressguard.NewHTTPClient(opts...)
		},
		"GuardHTTPClient": func(t *testing.T, opts []addressguard.Option) (client *retryablehttp.Client) {
			base := addressguard.NewHTTPClient()
			base.HTTPClient.Transport = nil

			client, err := addressguard.GuardHTTPClient(base, opts...)
			require.NoError(t, err)

			return client
		},
	}

	for name, maker := range makers {
		for _, tc := range testCases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				client := maker(t, tc.opts)

				require.NoError(t, httpguard.Validate(client))

				response, err := client.Get(server.URL)

				if !tc.allowed {
					require.ErrorIs(t, err, addressguard.ErrSpecialUseAddress)
					assert.ErrorIs(t, err, oauth2.ErrSpecialUseAddress)

					return
				}

				require.NoError(t, err)

				defer response.Body.Close()

				assert.Equal(t, http.StatusFound, response.StatusCode)
			})
		}
	}
}

func TestWithAllowLoopback(t *testing.T) {
	t.Run("ShouldBeUsableByConcurrentCalls", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()

		option := addressguard.WithAllowLoopback(netip.MustParseAddr("::ffff:127.0.0.1"))

		clients := make([]*retryablehttp.Client, 2)

		var group sync.WaitGroup

		for i := range clients {
			group.Go(func() {
				clients[i] = addressguard.NewHTTPClient(option)
			})
		}

		group.Wait()

		for _, client := range clients {
			response, err := client.Get(server.URL)
			require.NoError(t, err)

			assert.Equal(t, http.StatusNotFound, response.StatusCode)
			assert.NoError(t, response.Body.Close())
		}
	})
}

func TestErrSpecialUseAddress(t *testing.T) {
	t.Run("ShouldBeTheErrorOfTheRootPackage", func(t *testing.T) {
		_, err := oauth2.GuardHTTPClient(nil)
		require.ErrorIs(t, err, addressguard.ErrSpecialUseAddress)

		_, err = oauth2.NewSpecialUseAddressGuardedHTTPClient().Get("https://127.0.0.1") //nolint:bodyclose
		require.ErrorIs(t, err, addressguard.ErrSpecialUseAddress)
	})

	t.Run("ShouldRefuseClientWhichCanNotBeGuarded", func(t *testing.T) {
		client, err := addressguard.GuardHTTPClient(&retryablehttp.Client{HTTPClient: &http.Client{Transport: http.NewFileTransport(http.Dir("."))}})

		require.ErrorIs(t, err, oauth2.ErrSpecialUseAddress)
		assert.Nil(t, client)
	})
}
