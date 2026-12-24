// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package oauth2 is an OAuth 2.0 and OpenID Connect 1.0 authorization server framework. It provides the request
// parsing, validation, client authentication, token issuance, and response writing for the authorization, token,
// introspection, revocation, and related endpoints, and leaves storage, user authentication, and consent to the
// implementer through a set of interfaces.
//
// # Security Considerations
//
// The package implements the protocol endpoints but not the pages that authenticate the user or ask for consent, and
// it does not control the HTTP server it runs in. The following requirements of RFC 9700 are therefore the
// responsibility of the application.
//
// Authenticate the user before redirecting (RFC 9700 Section 4.11.2). Once the client and redirect URI are valid, an
// authorization error is redirected to the redirect URI without any user interaction, unless the
// Config.AuthorizeErrorRedirectPolicy does not trust it, in which case the AuthorizeErrorFieldResponseStrategy writes
// it. Authenticate the user before calling NewAuthorizeResponse or WriteAuthorizeError for a request. Silent
// authentication ('prompt=none') only skips prompting for credentials: respond successfully only when the user already
// has a session. Neither authentication nor consent, declined consent included, makes an attacker-chosen redirect URI
// trustworthy, so redirect automatically, a 'login_required' or 'access_denied' error included, only to a redirect URI
// the application trusts, and otherwise inform the user and let them decide whether to continue. This matters most when
// anyone can register a client, through Dynamic Client Registration or Client ID Metadata Documents, as the redirect
// URI is then attacker-chosen.
//
// Prevent clickjacking (RFC 9700 Section 4.16). Send 'Content-Security-Policy: frame-ancestors', and 'X-Frame-Options'
// for older browsers, on the authorization endpoint, the device authorization verification page, and the login,
// consent and error pages.
//
// Suppress the Referer header (RFC 9700 Section 4.2.4). Send 'Referrer-Policy: no-referrer' on the authorization
// endpoint and the pages it leads to, and avoid third-party resources on them, so authorization codes and state values
// do not leak to other sites.
//
// Do not enable CORS at the authorization endpoint (RFC 9700 Section 2.6), as the client redirects the user agent to it
// rather than calling it. CORS may be enabled for the token, metadata, 'jwks_uri' and registration endpoints.
//
// Only trust forwarded headers from the application's own proxy (RFC 9700 Section 4.13). RequestURL and
// Config.MTLSClientCertificateHeader document the only forwarded headers read; Issuer and EndpointURLs are used as
// configured. Have the reverse proxy overwrite, not append to, those headers on every request, make the server
// unreachable except through it, and protect the connection between them with authenticated TLS or an equivalent, so
// it cannot be eavesdropped on, injected into, or replayed. Set EndpointURLs so audiences do not depend on the request.
// An application which itself applies 'Forwarded', 'X-Forwarded-Host' or similar headers to the request does so only
// for requests from proxies it trusts.
//
// Revoke tokens when the session ends (RFC 9700 Section 4.14.2). The lifetime of the tokens issued is not tied to the
// user's login session, and none of NewRPInitiatedLogoutRequest, SendBackChannelLogout and BuildFrontChannelLogout
// ends a session or revokes a token. See TokenRevocationStorage of the handler/oauth2 package.
//
// Protect client secrets and user codes against brute force (RFC 6749 Section 2.3.1). No endpoint limits the rate of
// attempts. See ClientSecret for the endpoints which accept a client secret, and RFC8628UserCodeRateLimiter for the
// device authorization verification page.
//
// Rate limit the authorization endpoint, and bound what is stored for it. Anyone who knows a client ID and a redirect URI
// of that client, neither of which is a secret, can send any number of valid authorization requests without
// authenticating. No endpoint limits the rate of requests, and NewAuthorizeRequest does not store the request, but an
// application which stores it while the user authenticates and consents writes a record for each one, of a size the
// sender chooses. Without a rate limit that fills the storage. An application MUST limit the rate of requests per source
// before it calls NewAuthorizeRequest, and SHOULD also:
//
//   - Store nothing for a request which NewAuthorizeRequest refuses.
//   - Expire a pending request after a short time, and delete the expired ones rather than only ignoring them.
//   - Limit how many requests are pending for each user agent or source.
//   - Keep Config.AuthorizeRequestMaxLength and Config.RequestObjectMaxLength as low as its clients allow. They limit the
//     size of one request and not how many are sent. The form of a request can be larger than AuthorizeRequestMaxLength,
//     as it includes the parameters of a pushed request or of a Request Object fetched from a 'request_uri'.
//
// Rate limit the other endpoints which store a record for a request. Where the sender does not have to authenticate, the
// application MUST limit the rate of requests per source, and otherwise SHOULD limit it per client:
//
//   - Pushed authorization requests are stored with their whole form through PARStorage. A public client does not
//     authenticate, so anyone can send them as one. See Config.PushedAuthorizeRequestMaxLength and
//     Config.PushedAuthorizeContextLifespan.
//   - Device authorization requests are stored with their whole form, and a public client does not authenticate, which is
//     the usual kind of client for this grant. Each one also holds a user code: the more of them are pending the more
//     likely a guessed code is to match one, and the harder it is to generate one which is not in use. The rate limit of
//     RFC8628UserCodeRateLimiter is for the page where the user enters the code and does not cover this. See
//     Config.DeviceAuthorizeRequestMaxLength, Config.RFC8628CodeLifespan and the Storage of the handler/rfc8628 package,
//     which describes how long a session is kept.
//   - Backchannel authentication requests always need an authenticated client, but each one is stored and can prompt a
//     user on their device. Limit them per user as well as per client, before the user is contacted.
//   - Client registration requests store a client which does not expire. The default strategy of the handler/rfc7591
//     package needs an access token, and a ClientRegistrationEndpointAuthStrategy which accepts a request without one lets
//     anyone store clients. Remove the clients which are not used.
//   - DPoP nonces are each stored until they expire, and are issued to senders which are not authenticated, such as with
//     the 'use_dpop_nonce' error. Set Config.DPoPNonceStateless to store none.
//   - A Client ID Metadata Document or an OpenID Federation registration is fetched and stored for a client ID which the
//     sender chooses, at any endpoint which looks up a client. The resolvers of the handler/cimd and handler/oidfed
//     packages limit how many are stored for each domain, but not in total, and one party can control many domains.
//
// # Browser-Based and Native Applications
//
// RFC 10017 and RFC 8252 add the following.
//
// Send CORS headers for browser-based clients (RFC 10017 Section 6.3.3.4). No CORS headers are sent. A browser-based
// client calls the token endpoint from its own origin, and may also call the revocation, introspection, registration,
// metadata and 'jwks_uri' endpoints, so each of these it uses needs a CORS policy. A preflight request carries no client
// ID, so it can only be checked against every allowed origin; check the 'Origin' header against the origins of the
// authenticated client on the actual request.
//
// Do not give browser-based or native apps a static secret (RFC 10017 Section 6.3.3.1, RFC 8252 Section 8.5). A secret
// shipped in an app's code is readable by every user of the app, so it does not authenticate the client. Register these
// clients as public clients, whose IsPublic returns true and whose token endpoint authentication method is 'none'. A
// native app may still register each installation through Dynamic Client Registration and receive a secret of its own.
// See ApplicationTypeClient for the loopback redirect URIs of a native client.
//
// Only skip consent when the client's identity is assured (RFC 10017 Section 6.3.3.2, RFC 8252 Section 8.6). Any app can
// send the client ID of a public client. Before approving a public client's authorization request without asking the
// user, a client the user approved before included, check that the function returned by
// Configurator.GetPublicClientIdentityChecker reports the identity as assured. See IsPublicClientIdentityAssured.
//
// # Hardening Options
//
// Several RFC 9700 measures are opt-in, or can be weakened, through Config. Each option documents what it protects
// against and whether it should stay at its default. The compose package applies and validates the FAPI 1.0, FAPI 2.0
// and OAuth 2.1 profiles as a whole.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700
// See: https://datatracker.ietf.org/doc/html/rfc10017
// See: https://datatracker.ietf.org/doc/html/rfc8252
package oauth2
