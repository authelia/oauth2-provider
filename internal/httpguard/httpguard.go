// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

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
	// ASVS v5.0.0-1.3.6, v5.0.0-16.5.3: SSRF protection fails closed. A client which is missing, or which would connect
	// to every address, is refused.
	if client == nil || client.HTTPClient == nil {
		return errors.New("the HTTP client is required and must have an HTTPClient")
	}

	if err = client.Err(); err != nil {
		return fmt.Errorf("the HTTP client refuses every request: %w", err)
	}

	// ASVS v5.0.0-1.3.6: SSRF protection. A client with the guard is accepted, unless a proxy may connect on its
	// behalf.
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

	// ASVS v5.0.0-1.3.6: SSRF protection. A standard transport must have its own dial function and no proxy. A custom
	// transport or dial function cannot be inspected, and guarding it is up to the application.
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
