// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"weak"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/httpguard"
)

// IsSpecialUseAddress reports whether addr is not an address of the public internet: it is within the IANA IPv4 or IPv6
// Special-Purpose Address Registries, is a multicast address, is an IPv6 address outside of the global unicast space, or
// is the platform endpoint of a cloud provider. An IPv4-mapped IPv6 address, and one of the well-known NAT64 prefix, is
// tested as its IPv4 address. An invalid address is special-use.
//
// See: https://www.rfc-editor.org/rfc/rfc6890
// See: https://www.iana.org/assignments/iana-ipv4-special-registry
// See: https://www.iana.org/assignments/iana-ipv6-special-registry
func IsSpecialUseAddress(addr netip.Addr) (special bool) {
	return httpguard.IsSpecialUseAddress(addr)
}

type specialUseAddressGuard struct {
	loopback netip.Addr
	allowed  []netip.Prefix

	resolver resilient.SSRFResolver
}

func newSpecialUseAddressGuard(opts ...SpecialUseAddressGuardOption) (guard *httpguard.Guard) {
	options := &specialUseAddressGuard{}

	for _, opt := range opts {
		if opt != nil {
			opt(options)
		}
	}

	return options.guard()
}

func (g *specialUseAddressGuard) guard() (guard *httpguard.Guard) {
	return &httpguard.Guard{Loopback: g.loopback, Allowed: g.allowed, Resolver: g.resolver}
}

// SpecialUseAddressGuardOption configures NewSpecialUseAddressGuardedHTTPClient and GuardHTTPClient.
type SpecialUseAddressGuardOption func(*specialUseAddressGuard)

// WithSpecialUseAddressGuardAllowLoopback permits connections to the given loopback address, which is the address the
// authorization server itself is running on. No other loopback address is permitted, and the option has no effect
// when the address is not a loopback address. It is for development and testing and MUST NOT be used in production.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
func WithSpecialUseAddressGuardAllowLoopback(server netip.Addr) SpecialUseAddressGuardOption {
	return func(guard *specialUseAddressGuard) {
		// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound destinations must be allowlisted. Only the one exact loopback
		// address given is opened, and any other address is ignored.
		if server = server.Unmap().WithZone(""); server.IsLoopback() {
			guard.loopback = server
		}
	}
}

// WithSpecialUseAddressGuardAllowedNetworks permits connections to an address within any of the given networks, even
// when it is a special-use address. A nil or invalid network is ignored.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func WithSpecialUseAddressGuardAllowedNetworks(networks ...*net.IPNet) SpecialUseAddressGuardOption {
	return func(guard *specialUseAddressGuard) {
		guard.allowed = append(guard.allowed, httpguard.Prefixes(networks)...)
	}
}

// NewSpecialUseAddressGuardedHTTPClient returns an HTTP client which refuses to connect to a special-use address. The
// address checked is the one being connected to, after name resolution. The client ignores proxy settings, does not
// follow redirects, does not retry, times out after ten seconds, and opens at most four connections to a host.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
func NewSpecialUseAddressGuardedHTTPClient(opts ...SpecialUseAddressGuardOption) (client *resilient.Client) {
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4, v5.0.0-15.3.2: Outbound requests must be protected against SSRF and not follow
	// redirects. The client refuses special-use addresses and does not follow redirects.
	return newSpecialUseAddressGuard(opts...).NewHTTPClient(nil)
}

// GuardHTTPClient returns a copy of base whose transport refuses to connect to a special-use address. A host name is
// resolved and every address it resolves to is checked before the transport's own dial function is called with each
// address in turn, the next attempt starting when the previous one fails or has not connected within 250 milliseconds,
// and the remote address of the established connection is checked again before any request is sent. The proxy of the
// transport is ignored. A guard which base already has from package resilient still applies, so an address must be
// permitted by both. The transport must be a non-nil *[http.Transport] without a custom TLS dial function, or nil for
// [http.DefaultTransport], since a custom TLS dial function connects before its address can be checked; the cache of
// resilient.WithETagCache is kept above the guard, and the middleware of base, such as one for tracing, still applies.
// A refused connection is not retried by resilient.DefaultRetryPolicy, as the same address would be refused again, and
// the retry policy of base decides every retry. Neither base nor its transport is mutated.
//
// A cache which base has from resilient.WithETagCache is kept. A response which is in it is returned without a
// connection, so without a check of its address, and base should not share a cache with a client which is not guarded.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func GuardHTTPClient(base *resilient.Client, opts ...SpecialUseAddressGuardOption) (client *resilient.Client, err error) {
	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Outbound requests must be protected against SSRF. The address is checked when
	// it is dialed, so a name which resolves to a special-use address is refused as well.
	return newSpecialUseAddressGuard(opts...).GuardHTTPClient(base)
}

// SpecialUseAddressGuardProvider returns the provider for disabling the special-use address guard.
type SpecialUseAddressGuardProvider interface {
	// GetDisableSpecialUseAddressGuard returns true if a fetch of, or delivery to, a location supplied by a client or
	// another party that is not trusted may connect to a special-use address. It is refused when this returns false.
	//
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
	GetDisableSpecialUseAddressGuard(ctx context.Context) (disable bool)

	// GetSpecialUseAddressGuardAllowedNetworks returns the networks the special-use address guard permits a
	// connection to, even when the address is a special-use address.
	GetSpecialUseAddressGuardAllowedNetworks(ctx context.Context) (networks []*net.IPNet)
}

// SpecialUseAddressGuardEnabled reports whether the special-use address guard applies to config, which it does unless
// config implements SpecialUseAddressGuardProvider and disables it.
func SpecialUseAddressGuardEnabled(ctx context.Context, config any) (enabled bool) {
	provider, ok := config.(SpecialUseAddressGuardProvider)

	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The SSRF guard applies unless DisableSpecialUseAddressGuard is set, which is
	// not the default.
	return !ok || !provider.GetDisableSpecialUseAddressGuard(ctx)
}

// SpecialUseAddressGuardAllowedNetworks returns the networks config permits the special-use address guard to connect
// to, or nil when config does not implement SpecialUseAddressGuardProvider.
func SpecialUseAddressGuardAllowedNetworks(ctx context.Context, config any) (networks []*net.IPNet) {
	if provider, ok := config.(SpecialUseAddressGuardProvider); ok {
		return provider.GetSpecialUseAddressGuardAllowedNetworks(ctx)
	}

	return nil
}

// SpecialUseAddressGuardHTTPClient returns the HTTP client to fetch, or deliver to, a location supplied by a client or
// another party that is not trusted: base when the special-use address guard is disabled, otherwise base guarded by
// GuardHTTPClient with the networks SpecialUseAddressGuardAllowedNetworks returns. The guarded copy of a given base is
// made once for each set of allowed networks and reused, so it keeps its own connection pool.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
func SpecialUseAddressGuardHTTPClient(ctx context.Context, config any, base *resilient.Client) (client *resilient.Client, err error) {
	if !SpecialUseAddressGuardEnabled(ctx, config) {
		return base, nil
	}

	return guardedHTTPClient(base, httpguard.Prefixes(SpecialUseAddressGuardAllowedNetworks(ctx, config)))
}

type guardedHTTPClientKey struct {
	base    weak.Pointer[resilient.Client]
	allowed string
}

func allowedNetworksKey(allowed []netip.Prefix) string {
	parts := make([]string, len(allowed))

	for i, prefix := range allowed {
		parts[i] = prefix.String()
	}

	return strings.Join(parts, ",")
}

func guardedHTTPClient(base *resilient.Client, allowed []netip.Prefix) (client *resilient.Client, err error) {
	opt := func(guard *specialUseAddressGuard) { guard.allowed = allowed }

	if base == nil {
		return GuardHTTPClient(base, opt)
	}

	key := guardedHTTPClientKey{base: weak.Make(base), allowed: allowedNetworksKey(allowed)}

	// ASVS v5.0.0-15.4.1: Objects shared between goroutines must be accessed safely. The guarded clients are kept in a
	// sync.Map.
	if value, ok := guardedHTTPClients.Load(key); ok {
		return value.(*resilient.Client), nil
	}

	if client, err = GuardHTTPClient(base, opt); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.4.1: Concurrent callers agree on one guarded client, as the load and the store are one atomic
	// operation.
	value, loaded := guardedHTTPClients.LoadOrStore(key, client)

	if !loaded {
		runtime.AddCleanup(base, func(key guardedHTTPClientKey) { guardedHTTPClients.Delete(key) }, key)
	}

	return value.(*resilient.Client), nil
}
