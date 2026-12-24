// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc7591

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestSectorIdentifierValidator(t *testing.T) {
	ctx := t.Context()

	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write([]byte(`["https://example.com/cb","https://example.com/cb2"]`))
		case "/bad-json":
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write([]byte(`{"not":"an array"}`))
		case "/trailing":
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write([]byte(`["https://example.com/cb"] []`))
		case "/redirect":
			http.Redirect(rw, r, "/good", http.StatusFound)
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	}))

	t.Cleanup(server.Close)

	httpClient := retryablehttp.NewClient()
	httpClient.Logger = nil
	httpClient.RetryMax = 0

	httpClient.HTTPClient = server.Client()

	config := &oauth2.Config{HTTPClient: httpClient, DisableSpecialUseAddressGuard: true}
	validator := NewSectorIdentifierValidator(config)

	testCases := []struct {
		name        string
		sector      string
		redirectURI string
		err         string
	}{
		{"ShouldSkipWhenAbsent", "", "https://example.com/cb", ""},
		{"ShouldAcceptContainedRedirectURIs", server.URL + "/good", "https://example.com/cb", ""},
		{"ShouldRejectUncontainedRedirectURI", server.URL + "/good", "https://example.com/elsewhere", "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' document does not contain the 'redirect_uris' value 'https://example.com/elsewhere'."},
		{"ShouldRejectNonArrayDocument", server.URL + "/bad-json", "https://example.com/cb", fmt.Sprintf("The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value '%s/bad-json' did not return a JSON array of redirect URI strings. json: cannot unmarshal object into Go value of type []string", server.URL)},
		{"ShouldRejectTrailingData", server.URL + "/trailing", "https://example.com/cb", fmt.Sprintf("The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value '%s/trailing' did not return a JSON array of redirect URI strings. invalid character '[' after top-level value", server.URL)},
		{"ShouldRejectNonOKStatus", server.URL + "/missing", "https://example.com/cb", fmt.Sprintf("The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value '%s/missing' returned HTTP status code 404 instead of the expected 200.", server.URL)},
		{"ShouldRejectNonHTTPSSectorIdentifierURI", "ftp://example.com/sector", "https://example.com/cb", "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'ftp://example.com/sector' must use the 'https' scheme."},
		{"ShouldRejectPlainHTTPLoopbackSectorIdentifierURI", "http://127.0.0.1:8080/sector", "https://example.com/cb", "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'http://127.0.0.1:8080/sector' must use the 'https' scheme."},
		{"ShouldRejectUnparsableSectorIdentifierURI", "https://example.com:abc/sector", "https://example.com/cb", "The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value 'https://example.com:abc/sector' could not be parsed as a URI. parse 'https://example.com:abc/sector': invalid port ':abc' after host"},
		{"ShouldRejectRedirect", server.URL + "/redirect", "https://example.com/cb", fmt.Sprintf("The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value '%s/redirect' returned HTTP status code 302 instead of the expected 200.", server.URL)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateClientRegistrationMetadata(ctx, nil, &oauth2.ClientRegistrationMetadata{
				SectorIdentifierURI: tc.sector,
				RedirectURIs:        []string{tc.redirectURI},
			})

			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), tc.err)
		})
	}

	t.Run("ShouldRejectTransportFailure", func(t *testing.T) {
		closedServer := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {}))
		closedServer.Close()

		err := validator.ValidateClientRegistrationMetadata(ctx, nil, &oauth2.ClientRegistrationMetadata{
			SectorIdentifierURI: closedServer.URL + "/unreachable",
			RedirectURIs:        []string{"https://example.com/cb"},
		})

		require.Error(t, err)
		assert.EqualError(t, oauth2.ErrorToDebugRFC6749Error(err), fmt.Sprintf("The value of one of the client metadata fields is invalid and the server has rejected this request. The 'sector_identifier_uri' value '%[1]s/unreachable' could not be fetched. GET %[1]s/unreachable giving up after 1 attempt(s): Get '%[1]s/unreachable': dial tcp %[2]s: connect: connection refused", closedServer.URL, strings.TrimPrefix(closedServer.URL, "https://")))
	})
}

func TestSectorIdentifierValidatorSpecialUseAddressGuard(t *testing.T) {
	testCases := []struct {
		name    string
		disable bool
	}{
		{name: "ShouldFetchWhenDisabled", disable: true},
		{name: "ShouldRefuseByDefault"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int64

			server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				rw.Header().Set("Content-Type", "application/json")
				_, _ = rw.Write([]byte(`["https://example.com/cb"]`))
			}))

			t.Cleanup(server.Close)

			httpClient := retryablehttp.NewClient()
			httpClient.Logger = nil
			httpClient.RetryMax = 0

			httpClient.HTTPClient = server.Client()

			validator := NewSectorIdentifierValidator(&oauth2.Config{HTTPClient: httpClient, DisableSpecialUseAddressGuard: tc.disable})

			err := validator.ValidateClientRegistrationMetadata(t.Context(), nil, &oauth2.ClientRegistrationMetadata{
				SectorIdentifierURI: server.URL + "/good",
				RedirectURIs:        []string{"https://example.com/cb"},
			})

			if !tc.disable {
				assert.ErrorIs(t, err, oauth2.ErrSpecialUseAddress)
				assert.Zero(t, hits.Load())
			} else {
				require.NoError(t, oauth2.ErrorToDebugRFC6749Error(err))
				assert.Equal(t, int64(1), hits.Load())
			}
		})
	}
}
