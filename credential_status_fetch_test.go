// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/statuslist"
)

func TestNewStatusListHTTPFetcher(t *testing.T) {
	t.Run("ShouldApplyDefaults", func(t *testing.T) {
		fetcher := NewStatusListHTTPFetcher()

		require.NotNil(t, fetcher)
		assert.Equal(t, int64(statuslist.DefaultMaxFetchBytes), fetcher.MaxBytes)
		assert.Equal(t, statuslist.DefaultMaxRedirects, fetcher.MaxRedirects)

		client, ok := fetcher.Client.(*resilient.Client)

		require.True(t, ok)
		require.NotNil(t, client.RedirectPolicy)
		assert.Equal(t, 10*time.Second, client.Timeout)
		assert.ErrorIs(t, client.RedirectPolicy(nil, nil), http.ErrUseLastResponse)
	})

	t.Run("ShouldRefuseSpecialUseAddresses", func(t *testing.T) {
		fetcher := NewStatusListHTTPFetcher()

		for _, uri := range []string{"https://127.0.0.1/list", "https://[::1]/list"} {
			compact, err := fetcher.FetchStatusListToken(t.Context(), uri)

			assert.ErrorIs(t, err, statuslist.ErrFetch)
			assert.ErrorIs(t, err, ErrSpecialUseAddress)
			assert.Empty(t, compact)
		}
	})

	t.Run("ShouldFetchThroughOwnRedirectHandling", func(t *testing.T) {
		var requests atomic.Int32

		server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			requests.Add(1)

			switch r.URL.Path {
			case "/loop":
				http.Redirect(rw, r, "/loop", http.StatusFound)
			case "/moved":
				http.Redirect(rw, r, "/list", http.StatusFound)
			default:
				assert.Equal(t, statuslist.MediaType, r.Header.Get("Accept"))

				rw.Header().Set("Content-Type", statuslist.MediaType)
				_, _ = rw.Write([]byte("eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCJ9.e30.c2ln"))
			}
		}))

		defer server.Close()

		fetcher := NewStatusListHTTPFetcher(WithSpecialUseAddressGuardAllowLoopback(netip.MustParseAddr("127.0.0.1")))

		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())

		fetcher.Client = fetcher.Client.(*resilient.Client).Clone(resilient.WithTLSClientConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))

		compact, err := fetcher.FetchStatusListToken(t.Context(), server.URL+"/moved")

		require.NoError(t, err)
		assert.Equal(t, "eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCJ9.e30.c2ln", compact)
		assert.Equal(t, int32(2), requests.Load())

		requests.Store(0)

		compact, err = fetcher.FetchStatusListToken(t.Context(), server.URL+"/loop")

		assert.ErrorIs(t, err, statuslist.ErrFetch)
		assert.ErrorContains(t, err, "too many redirects")
		assert.Empty(t, compact)
		assert.Equal(t, int32(4), requests.Load())
	})
}
