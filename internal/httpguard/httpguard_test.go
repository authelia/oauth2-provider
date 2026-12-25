// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	dialer := &net.Dialer{}

	with := func(transport http.RoundTripper) *resilient.Client {
		return &resilient.Client{HTTPClient: &http.Client{Transport: transport}}
	}

	testCases := []struct {
		name string
		have *resilient.Client
		err  string
	}{
		{"ShouldAcceptDialContext", with(&http.Transport{DialContext: dialer.DialContext}), ""},
		{"ShouldAcceptDialTLSContext", with(&http.Transport{DialTLSContext: dialer.DialContext}), ""},
		{"ShouldAcceptOtherTransport", with(testTransport{}), ""},
		{"ShouldRefuseNil", nil, "required"},
		{"ShouldRefuseEmpty", &resilient.Client{}, "required"},
		{"ShouldRefuseDefaultClient", &resilient.Client{HTTPClient: http.DefaultClient}, "no Transport"},
		{"ShouldRefuseTypedNilTransport", with((*http.Transport)(nil)), "no Transport"},
		{"ShouldRefuseDefaultTransport", with(http.DefaultTransport), "Proxy"},
		{"ShouldRefuseNewClient", resilient.New(), "Proxy"},
		{"ShouldRefuseProxy", with(&http.Transport{DialContext: dialer.DialContext, Proxy: func(_ *http.Request) (*url.URL, error) { return nil, nil }}), "Proxy"},
		{"ShouldRefuseNoDialContext", with(&http.Transport{}), "DialContext"},
		{"ShouldAcceptAGuard", resilient.New(resilient.WithSSRFGuard(resilient.WithSSRFNoProxy())), ""},
		{"ShouldAcceptAGuardBeneathACache", resilient.New(resilient.WithETagCache(resilient.NewMemoryCache(1)), resilient.WithSSRFGuard(resilient.WithSSRFNoProxy())), ""},
		{"ShouldRefuseAGuardWithAProxy", resilient.New(resilient.WithSSRFGuard()), "Proxy"},
		{"ShouldRefuseACacheWithoutAGuard", resilient.New(resilient.WithETagCache(resilient.NewMemoryCache(1))), "Proxy"},
		{"ShouldRefuseAClientWhichRefusesEveryRequest", resilient.New(resilient.WithHTTPClient(&http.Client{Transport: testTransport{}}), resilient.WithSSRFGuard()), "refuses every request"},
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
