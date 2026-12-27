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
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound requests must be protected against SSRF. The guarded client is used,
	// as the URI comes from the credential.
	client := NewSpecialUseAddressGuardedHTTPClient(opts...)
	// ASVS v5.0.0-13.2.6, v5.0.0-15.2.2: An outbound connection must have a timeout.
	client.Timeout = statusListFetchTimeout

	// ASVS v5.0.0-15.2.2: Costly work must be bounded. The size of the response is limited.
	// ASVS v5.0.0-15.3.2: Redirects must only be followed when intended. The specification permits them, so a few are
	// followed, each to an https URL through the guarded client.
	return &statuslist.HTTPFetcher{
		Client:       client,
		MaxBytes:     statuslist.DefaultMaxFetchBytes,
		MaxRedirects: statuslist.DefaultMaxRedirects,
	}
}
