// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package httpguard refuses the connections of an HTTP client to a special-use address, and finds a client which
// evidently does not refuse them. The root package and package addressguard export the guard.
package httpguard

import (
	"errors"
	"net/http"

	"github.com/hashicorp/go-retryablehttp"

	"authelia.com/provider/oauth2/internal/reflection"
)

// Validate returns an error for a client which connects to every address: one without an HTTPClient or a Transport, and
// one whose Transport is an [http.Transport] which has a Proxy, or neither a DialContext nor a DialTLSContext. It does
// not say that another client refuses an address, as a function which dials and a Transport of another type can not be
// inspected.
func Validate(client *retryablehttp.Client) (err error) {
	if client == nil || client.HTTPClient == nil {
		return errors.New("the HTTP client is required and must have an HTTPClient")
	}

	if reflection.IsNil(client.HTTPClient.Transport) {
		return errors.New("the HTTP client has no Transport and would connect to every address")
	}

	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	if !ok {
		return nil
	}

	if transport.Proxy != nil {
		return errors.New("the Transport of the HTTP client has a Proxy, which would connect to every address")
	}

	if transport.DialContext == nil && transport.DialTLSContext == nil {
		return errors.New("the Transport of the HTTP client has neither a DialContext nor a DialTLSContext and would connect to every address")
	}

	return nil
}
