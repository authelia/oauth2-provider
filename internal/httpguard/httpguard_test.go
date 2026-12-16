// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	dialer := &net.Dialer{}

	with := func(transport http.RoundTripper) *retryablehttp.Client {
		return &retryablehttp.Client{HTTPClient: &http.Client{Transport: transport}}
	}

	testCases := []struct {
		name string
		have *retryablehttp.Client
		err  string
	}{
		{"ShouldAcceptDialContext", with(&http.Transport{DialContext: dialer.DialContext}), ""},
		{"ShouldAcceptDialTLSContext", with(&http.Transport{DialTLSContext: dialer.DialContext}), ""},
		{"ShouldAcceptOtherTransport", with(testTransport{}), ""},
		{"ShouldRefuseNil", nil, "required"},
		{"ShouldRefuseEmpty", &retryablehttp.Client{}, "required"},
		{"ShouldRefuseDefaultClient", &retryablehttp.Client{HTTPClient: http.DefaultClient}, "no Transport"},
		{"ShouldRefuseTypedNilTransport", with((*http.Transport)(nil)), "no Transport"},
		{"ShouldRefuseDefaultTransport", with(http.DefaultTransport), "Proxy"},
		{"ShouldRefuseRetryableHTTPNewClient", retryablehttp.NewClient(), "Proxy"},
		{"ShouldRefuseProxy", with(&http.Transport{DialContext: dialer.DialContext, Proxy: func(_ *http.Request) (*url.URL, error) { return nil, nil }}), "Proxy"},
		{"ShouldRefuseNoDialContext", with(&http.Transport{}), "DialContext"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.have)

			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}

type testTransport struct{}

func (testTransport) RoundTrip(_ *http.Request) (response *http.Response, err error) {
	return nil, http.ErrNotSupported
}
