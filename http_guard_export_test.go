// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"

	"github.com/go-resilient/resilient"
)

var errGuardTestDialed = errors.New("the address was dialed")

// control returns the error of a request to the address, or nil when the guard let it reach the dial function.
func (g *specialUseAddressGuard) control(address string) (err error) {
	client, err := g.guard().GuardHTTPClient(&resilient.Client{HTTPClient: &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errGuardTestDialed },
	}}})
	if err != nil {
		return err
	}

	request := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: address}, Header: http.Header{}}

	if _, err = client.Do(request); errors.Is(err, errGuardTestDialed) { //nolint:bodyclose
		return nil
	}

	return err
}
