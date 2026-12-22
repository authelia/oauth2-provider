// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package httpguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"github.com/hashicorp/go-retryablehttp"
)

// ErrSpecialUseAddress is the error for a special-use address which is refused. The packages which have a guard export
// this value, so that the error of one is that of the other.
var ErrSpecialUseAddress = errors.New("the address is a special-use address")

var specialUsePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 791, this network.
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918, private use.
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598, shared address space.
	netip.MustParsePrefix("127.0.0.0/8"),     // RFC 1122, loopback.
	netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927, link local.
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918, private use.
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890, IETF protocol assignments.
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737, documentation.
	netip.MustParsePrefix("192.31.196.0/24"), // RFC 7535, AS112-v4.
	netip.MustParsePrefix("192.52.193.0/24"), // RFC 7450, AMT.
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526, deprecated 6to4 relay anycast.
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918, private use.
	netip.MustParsePrefix("192.175.48.0/24"), // RFC 7534, direct delegation AS112 service.
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544, benchmarking.
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737, documentation.
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737, documentation.
	netip.MustParsePrefix("224.0.0.0/4"),     // RFC 5771, multicast.
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112, reserved, and RFC 919, limited broadcast.

	netip.MustParsePrefix("::/128"),            // RFC 4291, unspecified.
	netip.MustParsePrefix("::1/128"),           // RFC 4291, loopback.
	netip.MustParsePrefix("::/96"),             // RFC 4291, deprecated IPv4-compatible.
	netip.MustParsePrefix("::ffff:0:0/96"),     // RFC 4291, IPv4-mapped.
	netip.MustParsePrefix("64:ff9b::/96"),      // RFC 6052, IPv4-IPv6 translation.
	netip.MustParsePrefix("64:ff9b:1::/48"),    // RFC 8215, IPv4-IPv6 translation.
	netip.MustParsePrefix("100::/64"),          // RFC 6666, discard only.
	netip.MustParsePrefix("100:0:0:1::/64"),    // RFC 9780, dummy IPv6 prefix.
	netip.MustParsePrefix("2001::/23"),         // RFC 2928, IETF protocol assignments.
	netip.MustParsePrefix("2001:db8::/32"),     // RFC 3849, documentation.
	netip.MustParsePrefix("2002::/16"),         // RFC 3056, 6to4.
	netip.MustParsePrefix("2620:4f:8000::/48"), // RFC 7534, direct delegation AS112 service.
	netip.MustParsePrefix("3fff::/20"),         // RFC 9637, documentation.
	netip.MustParsePrefix("5f00::/16"),         // RFC 9602, segment routing SIDs.
	netip.MustParsePrefix("fc00::/7"),          // RFC 4193, unique local.
	netip.MustParsePrefix("fe80::/10"),         // RFC 4291, link local.
	netip.MustParsePrefix("fec0::/10"),         // RFC 3879, deprecated site local.
	netip.MustParsePrefix("ff00::/8"),          // RFC 4291, multicast.
}

// IsSpecialUseAddress reports whether addr is a special-use address.
func IsSpecialUseAddress(addr netip.Addr) (special bool) {
	if !addr.IsValid() {
		return true
	}

	addr = addr.Unmap().WithZone("")

	for _, prefix := range specialUsePrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

// Guard decides which addresses an HTTP client connects to. The zero value refuses every special-use address.
type Guard struct {
	// Loopback is the one loopback address which is permitted, if it is valid.
	Loopback netip.Addr

	// Allowed are the networks which are permitted although they have special-use addresses.
	Allowed []netip.Prefix

	// LookupNetIP resolves a host name. The default is that of net.DefaultResolver.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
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

// NewHTTPClient returns a client which connects to what the guard permits.
func (g *Guard) NewHTTPClient() (client *retryablehttp.Client) {
	return NewBackChannelHTTPClient(g.Check, nil)
}

// NewBackChannelHTTPClient returns an HTTP client which ignores proxy settings, does not follow redirects, does not
// retry, times out after ten seconds, opens at most four connections to a host, and calls control for each
// connection before it is established.
func NewBackChannelHTTPClient(control func(network, address string, conn syscall.RawConn) error, config *tls.Config) (client *retryablehttp.Client) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   control,
	}

	return &retryablehttp.Client{
		HTTPClient: &http.Client{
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
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		RetryMax:     0,
		CheckRetry:   NoRetry(retryablehttp.DefaultRetryPolicy),
		Backoff:      retryablehttp.DefaultBackoff,
		ErrorHandler: retryablehttp.PassthroughErrorHandler,
	}
}

// Check is the Control function of a [net.Dialer]. It returns an ErrSpecialUseAddress for an address which is refused.
func (g *Guard) Check(network, address string, _ syscall.RawConn) (err error) {
	var ap netip.AddrPort

	if ap, err = netip.ParseAddrPort(address); err != nil {
		return fmt.Errorf("%w: '%s' could not be parsed", ErrSpecialUseAddress, address)
	}

	return g.checkAddr(ap.Addr())
}

func (g *Guard) checkAddr(addr netip.Addr) (err error) {
	addr = addr.Unmap()

	if g.Loopback.IsValid() && addr.WithZone("") == g.Loopback {
		return nil
	}

	for _, prefix := range g.Allowed {
		if prefix.Contains(addr.WithZone("")) {
			return nil
		}
	}

	if IsSpecialUseAddress(addr) {
		return fmt.Errorf("%w: '%s'", ErrSpecialUseAddress, addr)
	}

	return nil
}

func (g *Guard) checkConn(conn net.Conn) (err error) {
	if err = g.Check("", conn.RemoteAddr().String(), nil); err != nil {
		_ = conn.Close()
	}

	return err
}

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (g *Guard) dialContext(dial dialContextFunc) dialContextFunc {
	return func(ctx context.Context, network, address string) (conn net.Conn, err error) {
		var host, service string

		if host, service, err = net.SplitHostPort(address); err != nil {
			return nil, fmt.Errorf("%w: '%s' could not be parsed", ErrSpecialUseAddress, address)
		}

		var port int

		if port, err = net.DefaultResolver.LookupPort(ctx, network, service); err != nil {
			return nil, err
		}

		ipNetwork := "ip"

		switch network {
		case "tcp4", "udp4":
			ipNetwork = "ip4"
		case "tcp6", "udp6":
			ipNetwork = "ip6"
		}

		var addrs []netip.Addr

		lookup := g.LookupNetIP

		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}

		if addrs, err = lookup(ctx, ipNetwork, host); err != nil {
			return nil, err
		}

		for _, addr := range addrs {
			if err = g.checkAddr(addr); err != nil {
				return nil, err
			}
		}

		if len(addrs) == 0 {
			return nil, fmt.Errorf("the host '%s' did not resolve to an address", host)
		}

		targets := make([]string, len(addrs))

		for i, addr := range addrs {
			targets[i] = netip.AddrPortFrom(addr, uint16(port)).String() //nolint:gosec
		}

		return g.dialStaggered(ctx, dial, network, targets)
	}
}

// AddressDialDelay is the delay before the next address is attempted while an earlier attempt is still pending.
//
// See: https://www.rfc-editor.org/rfc/rfc8305#section-5
const AddressDialDelay = 250 * time.Millisecond

type dialResult struct {
	conn net.Conn
	err  error
}

// dialStaggered dials the targets in order, starting the next attempt when the previous one fails or has not
// connected within AddressDialDelay, so an address that does not answer cannot consume the time of the others. The
// first connection to pass checkConn is returned, and every other attempt is cancelled and its connection closed.
func (g *Guard) dialStaggered(ctx context.Context, dial dialContextFunc, network string, targets []string) (conn net.Conn, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan dialResult, len(targets))

	var (
		errs          []error
		next, pending int
	)

	defer func() {
		go closeDialResults(results, pending)
	}()

	timer := time.NewTimer(0)
	defer timer.Stop()

	for next < len(targets) || pending > 0 {
		var start <-chan time.Time

		if next < len(targets) {
			start = timer.C
		}

		select {
		case <-start:
			go func(target string) {
				c, e := dial(ctx, network, target)
				results <- dialResult{conn: c, err: e}
			}(targets[next])

			next++
			pending++

			timer.Reset(AddressDialDelay)
		case result := <-results:
			pending--

			if result.err == nil && result.conn == nil {
				result.err = errors.New("the dial function returned neither a connection nor an error")
			}

			if result.err != nil {
				errs = append(errs, result.err)

				timer.Reset(0)

				continue
			}

			if err = g.checkConn(result.conn); err != nil {
				return nil, err
			}

			return result.conn, nil
		case <-ctx.Done():
			return nil, errors.Join(append(errs, context.Cause(ctx))...)
		}
	}

	return nil, errors.Join(errs...)
}

func closeDialResults(results <-chan dialResult, pending int) {
	for range pending {
		if result := <-results; result.conn != nil {
			_ = result.conn.Close()
		}
	}
}

// GuardHTTPClient returns a copy of base which connects to what the guard permits.
func (g *Guard) GuardHTTPClient(base *retryablehttp.Client) (client *retryablehttp.Client, err error) {
	if base == nil {
		return nil, fmt.Errorf("%w: the HTTP client is nil", ErrSpecialUseAddress)
	}

	inner := &http.Client{}

	if base.HTTPClient != nil {
		copied := *base.HTTPClient
		inner = &copied
	}

	rt := inner.Transport

	if rt == nil {
		rt = http.DefaultTransport
	}

	transport, ok := rt.(*http.Transport)
	if !ok || transport == nil {
		return nil, fmt.Errorf("%w: the transport of type '%T' cannot be guarded", ErrSpecialUseAddress, rt)
	}

	if transport.DialTLSContext != nil || transport.DialTLS != nil { //nolint:staticcheck
		return nil, fmt.Errorf("%w: a transport with a custom TLS dial function cannot be guarded", ErrSpecialUseAddress)
	}

	transport = transport.Clone()
	transport.Proxy = nil

	dial := transport.DialContext

	switch {
	case dial != nil:
	case transport.Dial != nil: //nolint:staticcheck
		legacy := transport.Dial //nolint:staticcheck
		dial = func(_ context.Context, network, address string) (net.Conn, error) { return legacy(network, address) }
	default:
		dial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}

	transport.Dial = nil //nolint:staticcheck
	transport.DialContext = g.dialContext(dial)
	inner.Transport = transport

	return &retryablehttp.Client{
		HTTPClient:      inner,
		Logger:          base.Logger,
		RetryWaitMin:    base.RetryWaitMin,
		RetryWaitMax:    base.RetryWaitMax,
		RetryMax:        base.RetryMax,
		RequestLogHook:  base.RequestLogHook,
		ResponseLogHook: base.ResponseLogHook,
		CheckRetry:      NoRetry(base.CheckRetry),
		Backoff:         base.Backoff,
		ErrorHandler:    base.ErrorHandler,
		PrepareRetry:    base.PrepareRetry,
	}, nil
}

// NoRetry returns the check without a retry of a connection which a Guard refused.
func NoRetry(check retryablehttp.CheckRetry) retryablehttp.CheckRetry {
	if check == nil {
		check = retryablehttp.DefaultRetryPolicy
	}

	return func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		if errors.Is(err, ErrSpecialUseAddress) {
			return false, err
		}

		return check(ctx, resp, err)
	}
}
