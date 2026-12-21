// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"

	"authelia.com/provider/oauth2/token/statuslist"
)

// NewStatusListHTTPFetcher returns a statuslist.HTTPFetcher whose client refuses special-use addresses as
// NewSpecialUseAddressGuardedHTTPClient does and never follows a redirect itself, so that the fetcher applies the
// https and redirect limits to every hop. It times out after ten seconds and reads at most
// statuslist.DefaultMaxFetchBytes, following up to statuslist.DefaultMaxRedirects redirects.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-11.4
func NewStatusListHTTPFetcher(opts ...SpecialUseAddressGuardOption) (fetcher *statuslist.HTTPFetcher) {
	guarded := NewSpecialUseAddressGuardedHTTPClient(opts...)

	return &statuslist.HTTPFetcher{
		Client: &http.Client{
			Transport: guarded.HTTPClient.Transport,
			Timeout:   statusListFetchTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		MaxBytes:     statuslist.DefaultMaxFetchBytes,
		MaxRedirects: statuslist.DefaultMaxRedirects,
	}
}
