// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
)

func TestOutboundFetches(t *testing.T) {
	testCases := []struct {
		name  string
		fetch func(ctx context.Context, t *testing.T, client *resilient.Client)
	}{
		{
			name: "ShouldBoundAJWKSFetch",
			fetch: func(ctx context.Context, _ *testing.T, client *resilient.Client) {
				_, _ = NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(client)).Resolve(ctx, outboundLocation, false)
			},
		},
		{
			name: "ShouldBoundARequestURIFetch",
			fetch: func(ctx context.Context, _ *testing.T, client *resilient.Client) {
				store := storage.NewMemoryStore()
				store.Clients["foo"] = &DefaultJARClient{
					DefaultClient:           &DefaultClient{ID: "foo", RedirectURIs: []string{"https://example.com/cb"}, ResponseTypes: []string{consts.ResponseTypeAuthorizationCodeFlow}, Scopes: []string{consts.ScopeOpenID}},
					RequestURIs:             []string{outboundLocation},
					JSONWebKeysURI:          outboundLocation,
					RequestObjectSigningAlg: "RS256",
				}

				form := url.Values{
					consts.FormParameterClientID:     {"foo"},
					consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow},
					consts.FormParameterScope:        {consts.ScopeOpenID},
					consts.FormParameterRedirectURI:  {"https://example.com/cb"},
					consts.FormParameterState:        {"0123456789abcdef"},
					consts.FormParameterRequestURI:   {outboundLocation},
				}

				r := httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+form.Encode(), nil).WithContext(ctx)

				provider := &Fosite{Store: store, Config: &Config{HTTPClient: client, DisableSpecialUseAddressGuard: true}}

				_, _ = provider.NewAuthorizeRequest(ctx, r)
			},
		},
		{
			name: "ShouldBoundABackChannelLogoutDelivery",
			fetch: func(ctx context.Context, t *testing.T, client *resilient.Client) {
				provider, _ := newBCLProvider(t)
				provider.Config.(*Config).HTTPClient = client

				_, _ = provider.SendBackChannelLogout(ctx, NewBackChannelLogoutRequest("alice", "", []Client{bclClient("rp", outboundLocation, false)}))
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ShouldApplyTheFetchTimeout", func(t *testing.T) {
				transport := &outboundTransport{status: http.StatusOK}

				tc.fetch(t.Context(), t, newOutboundClient(transport))

				require.NotEmpty(t, transport.remaining)

				for _, remaining := range transport.remaining {
					assert.Positive(t, remaining)
					assert.LessOrEqual(t, remaining, FetchTimeout)
				}
			})

			t.Run("ShouldKeepAShorterCallerDeadline", func(t *testing.T) {
				transport := &outboundTransport{status: http.StatusOK}

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()

				tc.fetch(ctx, t, newOutboundClient(transport))

				require.NotEmpty(t, transport.remaining)
				assert.LessOrEqual(t, transport.remaining[0], time.Second)
			})

			t.Run("ShouldNotWaitForAnUnboundedRetryAfter", func(t *testing.T) {
				transport := &outboundTransport{status: http.StatusServiceUnavailable, retryAfter: "86400"}

				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()

				start := time.Now()

				tc.fetch(ctx, t, newOutboundClient(transport))

				assert.Less(t, time.Since(start), 2*time.Second)
				assert.Len(t, transport.remaining, 1)
			})
		})
	}
}

func TestHTTPClientWithoutRedirects(t *testing.T) {
	var followed atomic.Bool

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/followed" {
			followed.Store(true)

			return
		}

		http.Redirect(rw, r, "/followed", http.StatusFound)
	}))
	defer server.Close()

	base := resilient.New()
	scoped := HTTPClientWithoutRedirects(base)

	assert.Same(t, base.HTTPClient.Transport, scoped.HTTPClient.Transport)
	assert.Nil(t, base.RedirectPolicy)

	response, err := scoped.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	assert.Equal(t, http.StatusFound, response.StatusCode)
	assert.False(t, followed.Load())
}

func TestConfigGetHTTPClientSharesTheDefaultClient(t *testing.T) {
	config := &Config{}

	assert.Same(t, config.GetHTTPClient(t.Context()), config.GetHTTPClient(t.Context()))
}

func newOutboundClient(transport http.RoundTripper) *resilient.Client {
	client := resilient.New()
	client.Logger = nil
	client.RetryMax = 1
	client.RetryWaitMin = time.Millisecond
	client.RetryWaitMax = 10 * time.Millisecond
	client.HTTPClient = &http.Client{Transport: transport}

	return client
}

type outboundTransport struct {
	status     int
	retryAfter string

	mu        sync.Mutex
	remaining []time.Duration
}

func (o *outboundTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	deadline, ok := r.Context().Deadline()

	o.mu.Lock()
	defer o.mu.Unlock()

	if ok {
		o.remaining = append(o.remaining, time.Until(deadline))
	} else {
		o.remaining = append(o.remaining, 0)
	}

	header := http.Header{}

	if o.retryAfter != "" {
		header.Set("Retry-After", o.retryAfter)
	}

	return &http.Response{StatusCode: o.status, Header: header, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
}
