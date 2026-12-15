// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
)

// ClientSecret is a service interface for client secret comparisons and functionality.
//
// The authorization server must protect every endpoint which accepts a client secret against brute force attacks, and
// no endpoint limits the rate of attempts. A secret is accepted with 'client_secret_basic', 'client_secret_post' or
// 'client_secret_jwt' by NewAccessRequest, NewIntrospectionRequest, NewRevocationRequest, NewPushedAuthorizeRequest,
// NewRFC862DeviceAuthorizeRequest and NewBackChannelAuthenticationRequest, each of which fails with 'invalid_client'
// when client authentication fails, except that NewAccessRequest returns 'invalid_request' for a grant type no handler
// supports, even when client authentication fails. BCryptClientSecret slows each guess but does not limit how many are
// made, so the application limits the failed attempts per client ID and per source address at these endpoints, such as
// by delaying or refusing further requests and raising an alert. A client is not locked out on failures alone, as
// anyone who knows its client ID could then deny it service.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-2.4.1
type ClientSecret interface {
	// Compare is the primary function of the interface which is used to compare this ClientSecret to the form input.
	// This function SHOULD return nil if the secret input matches the expected value, otherwise it should return an
	// error.
	Compare(ctx context.Context, secret []byte) (err error)

	// IsPlainText is a utility function to determine if this secret is in a plaintext format making it usable for the
	// client_secret_jwt authentication method.
	IsPlainText() (is bool)

	// GetPlainTextValue is a utility function to return the secret in the plaintext format making it usable for the
	// client_secret_jwt authentication method. If the client secret doesn't have a value that is plaintext it should
	// return oauth2.ErrClientSecretNotPlainText for the sake of deterministic error values.
	GetPlainTextValue() (secret []byte, err error)

	// Valid should return false if the secret is nil or otherwise invalid.
	Valid() (valid bool)
}
