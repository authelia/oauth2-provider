// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"authelia.com/provider/oauth2/token/statuslist"
)

// NewStatusListHTTPFetcher returns a statuslist.HTTPFetcher whose client refuses special-use addresses as
// NewSpecialUseAddressGuardedHTTPClient does and never follows a redirect itself, so that the fetcher applies the
// https and redirect limits to every hop. It times out after ten seconds and reads at most
// statuslist.DefaultMaxFetchBytes, following up to statuslist.DefaultMaxRedirects redirects. The client has no cache,
// as the 'exp' and 'ttl' claims of a Status List Token decide for how long it is used and not the headers of its
// response, see statuslist.HTTPFetcher.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-11.4
func NewStatusListHTTPFetcher(opts ...SpecialUseAddressGuardOption) (fetcher *statuslist.HTTPFetcher) {
	client := NewSpecialUseAddressGuardedHTTPClient(opts...)
	client.Timeout = statusListFetchTimeout

	return &statuslist.HTTPFetcher{
		Client:       client,
		MaxBytes:     statuslist.DefaultMaxFetchBytes,
		MaxRedirects: statuslist.DefaultMaxRedirects,
	}
}
