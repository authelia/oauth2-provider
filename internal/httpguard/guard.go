// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-resilient/resilient"
)

// ErrSpecialUseAddress is the error for a special-use address which is refused. It is that of the guard of the HTTP
// client, so that the error of a client which the application guarded itself is recognized as well.
var ErrSpecialUseAddress = resilient.ErrSSRFBlocked

// IsSpecialUseAddress reports whether addr is a special-use address.
func IsSpecialUseAddress(addr netip.Addr) (special bool) {
	return !resilient.IsPublicAddr(addr)
}

// Guard decides which addresses an HTTP client connects to. The zero value refuses every special-use address.
type Guard struct {
	// Loopback is the one loopback address which is permitted, if it is valid.
	Loopback netip.Addr

	// Allowed are the networks which are permitted although they have special-use addresses.
	Allowed []netip.Prefix

	// Resolver resolves a host name. The default is that of the dialer.
	Resolver resilient.SSRFResolver
}

// Prefixes returns the prefix of each of the networks, without those which are nil or invalid. A network is invalid
// when its mask does not have the length of its address, which for an IPv4 address is also that of an IPv4-mapped one.
func Prefixes(networks []*net.IPNet) (prefixes []netip.Prefix) {
	for _, network := range networks {
		if network == nil {
			continue
		}

		addr, ok := netip.AddrFromSlice(network.IP)
		if !ok {
			continue
		}

		ones, bits := network.Mask.Size()

		addr = addr.Unmap()

		switch {
		case bits == addr.BitLen():
		case addr.Is4() && bits == net.IPv6len*8 && ones >= 96:
			ones -= 96
		default:
			continue
		}

		if prefix, err := addr.Prefix(ones); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}

	return prefixes
}

func (g *Guard) option() (option resilient.Option) {
	allowed := g.Allowed

	if g.Loopback.IsValid() {
		allowed = append(allowed[:len(allowed):len(allowed)], netip.PrefixFrom(g.Loopback, g.Loopback.BitLen()))
	}

	opts := []resilient.SSRFOption{
		resilient.WithSSRFKeepGuard(),
		resilient.WithSSRFNoProxy(),
		resilient.WithSSRFTransportDial(),
		resilient.WithSSRFAllow(allowed...),
	}

	if g.Resolver != nil {
		opts = append(opts, resilient.WithSSRFResolver(g.Resolver))
	}

	return resilient.WithSSRFGuard(opts...)
}

// NewHTTPClient returns the client of NewBackChannelHTTPClient which connects only to what the guard permits.
func (g *Guard) NewHTTPClient(config *tls.Config) (client *resilient.Client) {
	return NewBackChannelHTTPClient(config, g.option())
}

// NewBackChannelHTTPClient returns an HTTP client which ignores proxy settings, does not follow redirects, does not
// retry, times out after ten seconds, and opens at most four connections to a host. It connects to every address unless
// an option guards it.
func NewBackChannelHTTPClient(config *tls.Config, opts ...resilient.Option) (client *resilient.Client) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	return resilient.New(append([]resilient.Option{
		resilient.WithHTTPClient(&http.Client{
			Transport: &http.Transport{
				DialContext:           dialer.DialContext,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          16,
				MaxConnsPerHost:       4,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
				TLSClientConfig:       config,
			},
		}),
		resilient.WithTimeout(10 * time.Second),
		resilient.WithRetryMax(0),
		resilient.WithErrorHandler(resilient.PassthroughErrorHandler),
		resilient.WithoutRedirects(),
	}, opts...)...)
}

// GuardHTTPClient returns a copy of base which connects to what the guard permits, and to nothing that a guard base
// already has refuses.
func (g *Guard) GuardHTTPClient(base *resilient.Client) (client *resilient.Client, err error) {
	if base == nil {
		return nil, fmt.Errorf("%w: the HTTP client is nil", ErrSpecialUseAddress)
	}

	client = base.Clone(g.option())

	if err = client.Err(); err != nil {
		return nil, fmt.Errorf("the HTTP client cannot be guarded: %w", err)
	}

	return client, nil
}

// SingleAttempt returns a copy of client which sends a request once, whatever the answer, returns a redirect instead of
// following it, and has no cookies.
func SingleAttempt(client *resilient.Client) (single *resilient.Client) {
	single = client.Clone(
		resilient.WithoutRedirects(),
		resilient.WithCheckRetry(func(context.Context, *http.Response, error) (retry bool, err error) { return false, nil }),
	)

	if single.HTTPClient != nil {
		single.HTTPClient.Jar = nil
	}

	return single
}

// Unlogged returns a copy of client for a request which has a credential: neither its logger nor its log hooks see the
// request. Its Middleware and its AttemptHook do, as they are what instruments a client. A cache which the client has
// from resilient.WithETagCache is kept, and logs the URL of a request, without its header, when the cache fails.
func Unlogged(client *resilient.Client) (unlogged *resilient.Client) {
	unlogged = client.Clone()
	unlogged.Logger, unlogged.RequestLogHook, unlogged.ResponseLogHook = nil, nil, nil

	return unlogged
}
