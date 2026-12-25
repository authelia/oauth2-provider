// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package httpguard refuses the connections of an HTTP client to a special-use address, and finds a client which
// evidently does not refuse them. The root package and package addressguard export the guard.
package httpguard

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/reflection"
)

// Validate returns an error for a client which connects to every address: one without an HTTPClient or a Transport, one
// which may use a proxy, as that connects to the address, and one whose Transport is an [http.Transport] with neither a
// DialContext nor a DialTLSContext. It does not say that another client refuses an address, unless it has the guard of
// package resilient, as a function which dials and a Transport of another type can not be inspected.
func Validate(client *resilient.Client) (err error) {
	if client == nil || client.HTTPClient == nil {
		return errors.New("the HTTP client is required and must have an HTTPClient")
	}

	if err = client.Err(); err != nil {
		return fmt.Errorf("the HTTP client refuses every request: %w", err)
	}

	switch client.SSRFProtection() {
	case resilient.SSRFProtected:
		return nil
	case resilient.SSRFProtectedDirect:
		return errors.New("the guard of the HTTP client permits a Proxy, which would connect to every address")
	}

	base := client.Transport()

	if reflection.IsNil(base) {
		return errors.New("the HTTP client has no Transport and would connect to every address")
	}

	transport, ok := base.(*http.Transport)

	switch {
	case !ok:
		return nil
	case transport.Proxy != nil:
		return errors.New("the Transport of the HTTP client has a Proxy, which would connect to every address")
	case transport.DialContext == nil && transport.DialTLSContext == nil:
		return errors.New("the Transport of the HTTP client has neither a DialContext nor a DialTLSContext and would connect to every address")
	default:
		return nil
	}
}
