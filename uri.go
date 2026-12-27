// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/urls"
	"authelia.com/provider/oauth2/x/errorsx"
)

// IsValidRedirectURI reports whether the redirect_uri is an absolute URI with no fragment component.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2
// See: https://datatracker.ietf.org/doc/html/rfc3986#section-4.3
func IsValidRedirectURI(uri *url.URL) bool {
	// We need to explicitly check for a scheme.
	if !urls.IsRequestURL(uri.String()) {
		return false
	}

	if uri.Fragment != "" {
		// "The endpoint URI MUST NOT include a fragment component".
		return false
	}

	// RFC 9700 Section 4.11: the user agent must never be redirected to a URI which executes in the origin it is sent from.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.11
	// ASVS v5.0.0-1.2.2: only safe URL protocols may be permitted; a redirect URI with a scheme that executes content
	// is refused.
	return !IsExecutableURIScheme(uri.Scheme)
}

// IsExecutableURIScheme reports whether a URI of the scheme is executed by a user agent rather than navigated to, such
// as 'javascript', 'data' and 'vbscript', so it must never be a redirect target.
func IsExecutableURIScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	// ASVS v5.0.0-1.2.2: only safe URL protocols may be permitted; javascript, data and vbscript are the schemes
	// refused.
	case "javascript", "data", "vbscript":
		return true
	default:
		return false
	}
}

// IsRedirectURISecure reports whether the given URI is acceptable for use as a redirect target. The check is permissive:
// non-HTTP schemes and HTTP URIs that resolve to localhost are considered secure. Use IsRedirectURISecureStrict for
// stricter handling that rejects custom-scheme URIs.
func IsRedirectURISecure(ctx context.Context, uri *url.URL) bool {
	return uri.Scheme != consts.SchemeHTTP || IsLocalhost(uri)
}

// IsRedirectURISecureForClient reports whether the given URI is acceptable as a redirect target for the client. It
// applies IsRedirectURISecure and additionally permits the 'http' scheme only for a native client using loopback
// interface redirection. A client is native when it is an ApplicationTypeClient whose 'application_type' is 'native',
// or when it is not an ApplicationTypeClient and is public.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.6
// See: https://www.rfc-editor.org/rfc/rfc8252#section-7.3
func IsRedirectURISecureForClient(ctx context.Context, client Client, uri *url.URL) (secure bool) {
	if !IsRedirectURISecure(ctx, uri) {
		return false
	}

	// ASVS v5.0.0-12.2.1: TLS must be used for external connectivity; http is only accepted for a loopback redirect URI
	// of a native client, which does not leave the device.
	return uri.Scheme != consts.SchemeHTTP || (client != nil && isNativeLoopbackClient(client))
}

// ValidateRedirectURISecurity returns an invalid_request error when the redirect URI fails the configured
// RedirectSecureChecker, or IsRedirectURISecureForClient when none is configured. The check applies to every client,
// unless the client is public and AllowInsecureRedirectURIForPublicClients is enabled. When the client or the
// authorization server is held to the FAPI 2.0 Security Profile the redirect URI must pass IsRedirectURISecureForClient
// as well as the RedirectSecureChecker, AllowInsecureRedirectURIForPublicClients does not apply, and an 'http' redirect
// URI must have a loopback IP literal as its host rather than a name such as 'localhost'. When the client or the
// authorization server is held to a FAPI 1.0 profile the redirect URI must use the 'https' scheme.
//
// See: https://www.rfc-editor.org/rfc/rfc8252#section-7.3
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.6
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
func ValidateRedirectURISecurity(ctx context.Context, config RedirectURISecurityProvider, client Client, uri *url.URL) (err error) {
	if uri == nil {
		return nil
	}

	// ASVS v5.0.0-12.2.1: TLS must be used for external connectivity; a client held to a FAPI 1.0 profile may only use
	// an https redirect URI.
	if GetFAPI1SecurityProfile(ctx, config, client) != FAPI1SecurityProfileNone && uri.Scheme != consts.SchemeHTTPS {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("Redirect URL is using an insecure protocol, only https is allowed for this client."))
	}

	fapi2 := IsFAPI2SecurityProfile(ctx, config) || IsFAPI2SecurityProfileClient(client)

	// ASVS v5.0.0-12.2.1: TLS must be used for external connectivity; the check is only skipped for a public client
	// when AllowInsecureRedirectURIForPublicClients is set, which is not the default.
	if !fapi2 && isInsecureRedirectURIAllowed(ctx, config, client) {
		return nil
	}

	var secure bool

	if checker := config.GetRedirectSecureChecker(ctx); checker != nil {
		secure = checker(ctx, uri) && (!fapi2 || IsRedirectURISecureForClient(ctx, client, uri))
	} else {
		secure = IsRedirectURISecureForClient(ctx, client, uri)
	}

	// RFC 8252 Section 7.3: a loopback redirect URI is constructed with the loopback IP literal.
	// ASVS v5.0.0-12.2.1: TLS must be used for external connectivity; under FAPI 2.0 http also requires a loopback IP
	// literal, as a name such as localhost can resolve elsewhere.
	if fapi2 && uri.Scheme == consts.SchemeHTTP && !isLoopbackAddress(uri) {
		secure = false
	}

	if !secure {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("Redirect URL is using an insecure protocol, http is only allowed for native clients using a loopback redirect URI, for example: http://127.0.0.1:8080/callback."))
	}

	return nil
}

func isInsecureRedirectURIAllowed(ctx context.Context, config RedirectURISecurityProvider, client Client) bool {
	return client != nil && client.IsPublic() && config.GetAllowInsecureRedirectURIForPublicClients(ctx)
}

// IsPublicClientIdentityAssured reports whether the redirect URI of an authorization request assures the identity of a
// public client. Only a claimed 'https' redirect URI in a domain the app controls does, as a private-use URI scheme or a
// loopback or localhost redirect URI, over 'https' or not, can be claimed by any application on the device. See RFC
// 8252 Sections 7.2 and 8.6.
func IsPublicClientIdentityAssured(_ context.Context, request AuthorizeRequester) (assured bool) {
	uri := request.GetRedirectURI()

	// ASVS v5.0.0-10.7.1: consent must always be prompted for when the identity of the client cannot be assured; only a
	// claimed https redirect URI that is not on the local host assures that of a public client.
	return uri != nil && uri.Scheme == consts.SchemeHTTPS && !IsLocalhost(uri)
}

// IsRedirectURISecureStrict is stricter than IsRedirectURISecure and it does not allow custom-scheme
// URLs because they can be hijacked for native apps. Use claimed HTTPS redirects instead.
// See discussion in https://github.com/ory/fosite/pull/489.
func IsRedirectURISecureStrict(uri *url.URL) bool {
	return uri.Scheme == consts.SchemeHTTPS || (uri.Scheme == consts.SchemeHTTP && IsLocalhost(uri))
}

// IsLocalhost reports whether the given URI's hostname addresses the loopback interface. The check covers the name
// "localhost" and any name under ".localhost" compared case-insensitively (RFC 6761 Section 6.3), IPv6 loopback
// literals, and IPv4 loopback addresses in any form the WHATWG URL Standard host parser normalizes to 127.0.0.0/8, such
// as 127.1, 0x7f.0.0.1 and 2130706433. A trailing dot is ignored.
func IsLocalhost(uri *url.URL) bool {
	if uri == nil {
		return false
	}

	hostname := strings.ToLower(strings.TrimSuffix(uri.Hostname(), "."))

	if hostname == hostLocalhost || strings.HasSuffix(hostname, ".localhost") {
		return true
	}

	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsLoopback()
	}

	ipv4, ok := parseWHATWGIPv4(hostname)

	return ok && ipv4>>24 == 127
}

// MatchRedirectURIWithClientRedirectURIs if the given uri is a registered redirect uri. Does not perform
// uri validation, except that a redirect uri whose query component includes one of the AuthorizationResponseParameters
// is rejected. A native client may use a registered loopback redirect URI on any port. The client is native when it
// is an ApplicationTypeClient whose 'application_type' is 'native', or when it is not an ApplicationTypeClient and is
// public.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.3
// See: https://datatracker.ietf.org/doc/html/rfc8252#section-7.3
// See: https://datatracker.ietf.org/doc/html/rfc6819#section-4.4.1.7
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-2.3
func MatchRedirectURIWithClientRedirectURIs(raw string, client Client) (*url.URL, error) {
	strategy := GetClientRedirectURIComparisonStrategy(client)

	if raw == "" && len(client.GetRedirectURIs()) == 1 {
		// ASVS v5.0.0-10.4.1: redirect URIs must come from the pre-registered allowlist of the client; an omitted one
		// is only resolved when exactly one is registered.
		if redirectURIFromClient, err := url.Parse(client.GetRedirectURIs()[0]); err == nil && IsValidRedirectURI(redirectURIFromClient) {
			// If no redirect_uri was given and the client has exactly one valid redirect_uri registered, use that instead.
			return checkRedirectURIAuthorizationResponseParameters(redirectURIFromClient, client)
		}

		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'redirect_uri' parameter does not match any of the OAuth 2.0 Client's pre-registered 'redirect_uris'.").WithDebugf("The 'redirect_uris' registered with OAuth 2.0 Client with id '%s' did not match 'redirect_uri' value '%s' because the only registered 'redirect_uri' is not a valid value.", client.GetID(), raw))
	} else if redirectTo, ok := isMatchingRedirectURI(raw, client.GetRedirectURIs(), strategy, isNativeLoopbackClient(client)); raw != "" && ok {
		// If a redirect_uri was given and the clients knows it (simple string comparison!)
		// return it.
		if parsed, err := url.Parse(redirectTo); err == nil && IsValidRedirectURI(parsed) {
			return checkRedirectURIAuthorizationResponseParameters(parsed, client)
		}
	}

	return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'redirect_uri' parameter does not match any of the OAuth 2.0 Client's pre-registered 'redirect_uris'.").WithDebugf("The 'redirect_uris' registered with OAuth 2.0 Client with id '%s' did not match 'redirect_uri' value '%s'.", client.GetID(), raw))
}

func checkRedirectURIAuthorizationResponseParameters(uri *url.URL, client Client) (*url.URL, error) {
	// ASVS v5.0.0-15.3.7: defend against parameter pollution; a redirect URI whose query has a parameter of the
	// authorization response is refused.
	if name, found := GetRedirectURIAuthorizationResponseParameter(uri); found {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The 'redirect_uri' parameter must not include the '%s' query parameter as it is defined for use in the authorization response.", name).WithDebugf("The 'redirect_uri' value '%s' registered with OAuth 2.0 Client with id '%s' includes the authorization response parameter '%s'.", uri, client.GetID(), name))
	}

	return uri, nil
}

// AuthorizationResponseParameters returns the names of the parameters defined for use in the authorization response,
// none of which the query component of a redirect URI may include. They are the RFC 6749 Section 4.1.2, 4.1.2.1 and
// 4.2.2 parameters, 'iss' from RFC 9207, 'id_token' from OpenID Connect Core 1.0, 'session_state' from OpenID Connect
// Session Management 1.0, and 'response' from JARM.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-2.3
func AuthorizationResponseParameters() (names []string) {
	return []string{
		consts.FormParameterAccessToken,
		consts.FormParameterAuthorizationCode,
		consts.FormParameterError,
		consts.FormParameterErrorDescription,
		consts.FormParameterErrorURI,
		consts.AccessResponseExpiresIn,
		consts.AccessResponseIDToken,
		consts.FormParameterIssuer,
		consts.FormParameterResponse,
		consts.FormParameterScope,
		consts.FormParameterSessionState,
		consts.FormParameterState,
		consts.AccessResponseTokenType,
	}
}

// IsAuthorizationResponseParameter reports whether name is one of the AuthorizationResponseParameters. The comparison
// is exact and case-sensitive.
func IsAuthorizationResponseParameter(name string) bool {
	return slices.Contains(AuthorizationResponseParameters(), name)
}

// GetRedirectURIAuthorizationResponseParameter returns the first name in the query component of the redirect URI which
// is one of the AuthorizationResponseParameters. Names are compared after percent-decoding, and a name which cannot be
// decoded is compared as is.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-2.3
func GetRedirectURIAuthorizationResponseParameter(uri *url.URL) (name string, found bool) {
	if uri == nil {
		return "", false
	}

	for pair := range strings.SplitSeq(uri.RawQuery, "&") {
		key, _, _ := strings.Cut(pair, "=")

		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}

		if IsAuthorizationResponseParameter(key) {
			return key, true
		}
	}

	return "", false
}

// IsMatchingRedirectURI matches a requested redirect URI against a pool of registered client URIs using the given
// strategy. It does not apply the native app loopback port exemption, which MatchRedirectURIWithClientRedirectURIs
// applies to native clients only.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1
func IsMatchingRedirectURI(needle string, haystack []string, strategy URIComparisonStrategy) (uri string, ok bool) {
	return isMatchingRedirectURI(needle, haystack, strategy, false)
}

func isNativeLoopbackClient(client Client) bool {
	if _, ok := client.(ApplicationTypeClient); ok {
		return IsNativeClient(client)
	}

	return client.IsPublic()
}

func isMatchingRedirectURI(needle string, haystack []string, strategy URIComparisonStrategy, loopback bool) (uri string, ok bool) {
	var (
		requested, registered *url.URL
		err                   error
	)

	if requested, err = url.Parse(needle); err != nil {
		return "", false
	}

	if strategy.UseSimpleStringComparison() {
		for _, raw := range haystack {
			// ASVS v5.0.0-10.4.1: redirect URIs must be validated against the pre-registered allowlist of the client
			// using exact string comparison.
			if raw == needle {
				return needle, true
			} else if loopback && isMatchingLoopbackURI(requested, needle, raw) {
				// ASVS v5.0.0-10.4.1: redirect URIs must match a pre-registered one exactly; RFC 8252 Section 7.3
				// requires the exception made here, which is the port of a loopback redirect URI of a native client.
				return needle, true
			}
		}
	} else {
		for _, raw := range haystack {
			if registered, err = url.Parse(raw); err != nil {
				continue
			}

			if strategy.Compare(&uriPair{uri: requested, registeredURI: registered, raw: needle, registeredRaw: raw}) && (loopback || !isLoopbackPortMismatch(requested, registered)) {
				return needle, true
			} else if loopback && isMatchingLoopbackURI(requested, needle, raw) {
				return needle, true
			}
		}
	}

	return "", false
}

// RedirectURICustomComparisonClient is implemented by a client that selects its own redirect URI comparison strategy.
// Redirect URIs are otherwise compared by exact string, which RFC 9700 Section 2.1 requires; see
// OriginURIComparisonStrategy for one that does not meet it.
type RedirectURICustomComparisonClient interface {
	// GetRedirectURIComparisonStrategy returns the strategy which compares the redirect URIs of the client. A nil strategy
	// selects BestPracticeURIComparisonStrategy.
	GetRedirectURIComparisonStrategy() URIComparisonStrategy
}

// GetClientRedirectURIComparisonStrategy returns the URIComparisonStrategy configured for the given client, falling
// back to BestPracticeURIComparisonStrategy when the client does not implement RedirectURICustomComparisonClient or
// returns a nil strategy.
func GetClientRedirectURIComparisonStrategy(client Client) (strategy URIComparisonStrategy) {
	if ucsClient, ok := client.(RedirectURICustomComparisonClient); ok {
		strategy = ucsClient.GetRedirectURIComparisonStrategy()
	}

	if strategy == nil {
		// ASVS v5.0.0-10.4.1: redirect URIs must be compared as exact strings; that strategy is used unless the client
		// selects another through RedirectURICustomComparisonClient.
		return &BestPracticeURIComparisonStrategy{}
	}

	return strategy
}

type uriPair struct {
	uri           *url.URL
	registeredURI *url.URL
	raw           string
	registeredRaw string
}

// URIComparisonStrategy is used to compare URIs.
type URIComparisonStrategy interface {
	// Compare reports whether the requested URI of the pair matches the registered URI. It is not called when
	// UseSimpleStringComparison returns true.
	Compare(pair *uriPair) bool
	// UseSimpleStringComparison returns true if the registered URIs are matched as raw strings without being parsed.
	UseSimpleStringComparison() bool
}

// BestPracticeURIComparisonStrategy is used to compare URIs. This comparison strategy only matches based on exact
// simple string comparison.
type BestPracticeURIComparisonStrategy struct{}

// Compare returns true if the requested and registered URIs are equal using simple string comparison, except that the
// scheme is compared case-insensitively.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-6.2.1
func (BestPracticeURIComparisonStrategy) Compare(pair *uriPair) bool {
	return isURIStringEqual(pair.raw, pair.registeredRaw)
}

// UseSimpleStringComparison returns true as the registered URIs are matched as raw strings without being parsed.
func (BestPracticeURIComparisonStrategy) UseSimpleStringComparison() bool {
	return true
}

// OriginURIComparisonStrategy is used to compare URIs. When the registered URI is a Origin URI (only scheme and host),
// the comparison is truthy when the scheme and host parts are the same.
//
// This does not meet RFC 9700, which requires exact string matching of redirect URIs: a registered origin accepts any
// path and query on that origin, so an open redirector or attacker-controlled page anywhere on it can receive the
// authorization response. Use it only for clients that cannot register exact redirect URIs.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.1.3
type OriginURIComparisonStrategy struct{}

// Compare returns true if the requested URI matches the registered URI. When the registered URI is an Origin URI only
// the scheme and host are compared, and the port is ignored when both URIs are loopback addresses. Any other registered
// URI must be equal using simple string comparison, except that the scheme is compared case-insensitively.
//
// See: https://www.rfc-editor.org/rfc/rfc3986#section-6.2.1
func (OriginURIComparisonStrategy) Compare(pair *uriPair) bool {
	if !isBareOriginURI(pair.registeredURI) {
		return isURIStringEqual(pair.raw, pair.registeredRaw)
	}

	if isLoopbackAddress(pair.uri) && isLoopbackAddress(pair.registeredURI) {
		return pair.uri.Scheme == pair.registeredURI.Scheme && pair.uri.Hostname() == pair.registeredURI.Hostname()
	}

	// MISS ASVS v5.0.0-10.4.1: redirect URIs must be compared as exact strings; this strategy accepts any path and
	// query on a registered origin. It is only used by a client that selects it through
	// RedirectURICustomComparisonClient.
	return pair.uri.Scheme == pair.registeredURI.Scheme && pair.uri.Host == pair.registeredURI.Host
}

// UseSimpleStringComparison returns false as the URIs are parsed and matched with Compare.
func (OriginURIComparisonStrategy) UseSimpleStringComparison() bool {
	return false
}

func isBareOriginURI(uri *url.URL) bool {
	return uri.Scheme != "" && uri.Host != "" && uri.Path == "" && uri.RawQuery == "" && uri.RawFragment == "" && uri.Fragment == "" && uri.Opaque == "" && uri.User == nil
}

func isMatchingLoopbackURI(requested *url.URL, raw, registeredRaw string) bool {
	// Native app loopback redirect URIs use the 'http' scheme, a loopback IP literal or 'localhost', and any port. The
	// port is the only component that may differ from the registered URI, and the rest is compared using simple string
	// comparison except for the case of the scheme.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8252#section-7.3
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1
	// See: https://www.rfc-editor.org/rfc/rfc3986#section-6.2.1
	if requested == nil || requested.Scheme != consts.SchemeHTTP || !isNativeAppLoopbackHost(requested) {
		return false
	}

	registered, err := url.Parse(registeredRaw)
	if err != nil || registered.Scheme != consts.SchemeHTTP || !isNativeAppLoopbackHost(registered) {
		return false
	}

	// ASVS v5.0.0-10.4.1: redirect URIs must match a pre-registered one exactly; everything but the port, and the case
	// of the scheme, is compared as a string.
	return isURIStringEqual(withoutURIPort(raw), withoutURIPort(registeredRaw))
}

func isURIStringEqual(a, b string) bool {
	schemeA, restA, okA := cutURIScheme(a)
	schemeB, restB, okB := cutURIScheme(b)

	if !okA || !okB {
		return a == b
	}

	return strings.EqualFold(schemeA, schemeB) && restA == restB
}

func cutURIScheme(raw string) (scheme, rest string, ok bool) {
	scheme, rest, ok = strings.Cut(raw, ":")
	if !ok || scheme == "" {
		return "", raw, false
	}

	for i, c := range scheme {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return "", raw, false
		}
	}

	return scheme, rest, true
}

func withoutURIPort(raw string) string {
	scheme, rest, found := strings.Cut(raw, "://")
	if !found {
		return raw
	}

	end := len(rest)

	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		end = i
	}

	authority := rest[:end]

	i := strings.LastIndexByte(authority, ':')
	if i < 0 || i < strings.LastIndexByte(authority, ']') {
		return raw
	}

	for _, c := range authority[i+1:] {
		if c < '0' || c > '9' {
			return raw
		}
	}

	return scheme + "://" + authority[:i] + rest[end:]
}

func isLoopbackPortMismatch(requested, registered *url.URL) bool {
	return isLoopbackAddress(requested) && isLoopbackAddress(registered) && requested.Port() != registered.Port()
}

func isLoopbackAddress(uri *url.URL) bool {
	if uri == nil {
		return false
	}

	ip := net.ParseIP(uri.Hostname())

	return ip != nil && ip.IsLoopback()
}

func isNativeAppLoopbackHost(uri *url.URL) bool {
	return uri.Hostname() == hostLocalhost || isLoopbackAddress(uri)
}

func parseWHATWGIPv4(host string) (ipv4 uint64, ok bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}

	for i, part := range parts {
		n, ok := parseWHATWGIPv4Number(part)
		if !ok {
			return 0, false
		}

		if i < len(parts)-1 {
			if n > 255 {
				return 0, false
			}

			ipv4 += n << (8 * (3 - i))

			continue
		}

		if n >= 1<<(8*(5-len(parts))) {
			return 0, false
		}

		ipv4 += n
	}

	return ipv4, true
}

func parseWHATWGIPv4Number(part string) (n uint64, ok bool) {
	if part == "" {
		return 0, false
	}

	base := 10

	switch {
	case strings.HasPrefix(part, "0x"):
		part, base = part[2:], 16
	case len(part) > 1 && part[0] == '0':
		part, base = part[1:], 8
	}

	if part == "" {
		return 0, true
	}

	var err error

	if n, err = strconv.ParseUint(part, base, 64); err != nil {
		return 0, false
	}

	return n, true
}
