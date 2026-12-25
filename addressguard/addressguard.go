// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package addressguard makes HTTP clients which refuse to connect to a special-use address, such as a loopback, private
// or link-local one. They are for a request to a URL which a user or another party chose: without the guard that party
// reaches the internal network of the application through it.
//
// The guard is that of the root package of this module, which exports it with other names and the same
// ErrSpecialUseAddress. This package imports no other public package of the module, so that an application which is not
// an authorization server does not import one for it.
//
//	client := addressguard.NewHTTPClient()
//
// See: https://www.rfc-editor.org/rfc/rfc6890
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
package addressguard

import (
	"net"
	"net/netip"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/httpguard"
)

// ErrSpecialUseAddress is in the error of a request whose connection is refused, and in that of GuardHTTPClient.
var ErrSpecialUseAddress = httpguard.ErrSpecialUseAddress

// Option is an option of NewHTTPClient and GuardHTTPClient.
type Option func(o *options)

type options struct {
	guard httpguard.Guard
}

// WithAllowLoopback permits the loopback address. No other one is permitted, and an address which is not a loopback
// address has no effect. It is for development and testing, and MUST NOT be used in production.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
func WithAllowLoopback(addr netip.Addr) (option Option) {
	addr = addr.Unmap().WithZone("")

	return func(o *options) {
		if addr.IsLoopback() {
			o.guard.Loopback = addr
		}
	}
}

// WithAllowedNetworks permits the addresses of the networks, such as those of a federation inside a private network. A
// network which is nil or not valid is ignored.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func WithAllowedNetworks(networks ...*net.IPNet) (option Option) {
	return func(o *options) {
		o.guard.Allowed = append(o.guard.Allowed, httpguard.Prefixes(networks)...)
	}
}

// NewHTTPClient returns a client which refuses to connect to a special-use address. The address is checked after name
// resolution, when the connection is made. The client ignores the proxy settings, follows no redirect, does not retry,
// times out after ten seconds and opens at most four connections to a host.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
func NewHTTPClient(opts ...Option) (client *resilient.Client) {
	return newGuard(opts).NewHTTPClient(nil)
}

// GuardHTTPClient returns a copy of base, such as one with the TLS settings of the application, which refuses to
// connect to a special-use address. Every address of a host is checked before the dial function of the transport is
// called, and that of the connection before a request is sent. The proxy of the transport is ignored, and redirects and
// retries are those of base, except that a refused connection is not tried again. Neither base nor its transport is
// changed.
//
// The transport is an *[http.Transport], or nil for [http.DefaultTransport]. Every other one is an ErrSpecialUseAddress,
// and so is one with a TLS dial function of its own, which connects before the address can be checked. A guard which base
// already has from package resilient still applies as well. A response which is in the cache base has from
// resilient.WithETagCache is returned without a check of its address, so base should not share a cache with a client
// which is not guarded.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func GuardHTTPClient(base *resilient.Client, opts ...Option) (client *resilient.Client, err error) {
	return newGuard(opts).GuardHTTPClient(base)
}

func newGuard(opts []Option) (guard *httpguard.Guard) {
	o := &options{}

	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	return &o.guard
}
