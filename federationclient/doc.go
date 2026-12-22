// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package federationclient implements the part of an OpenID Connect Relying Party which is specific to an OpenID
// Federation. It resolves an OpenID Provider through its Trust Chain, registers the Relying Party there with Explicit
// Registration, and signs the Request Objects and the client assertions for it. The examples have a whole login with
// each registration type.
//
// The package does not implement the OpenID Connect flow: the application sends the requests, checks the responses and
// the ID Token, and publishes its Entity Configuration. The package imports neither the OpenID Provider of this module
// nor its handlers, compose or storage, and none of them imports it.
//
// # Publishing the Relying Party
//
// The Relying Party publishes an Entity Configuration at its Entity Identifier with package federation/entity. Its
// Signer is that of the Config, its 'openid_relying_party' metadata has the public keys of Config.ProtocolKeys, and its
// 'authority_hints' name the superiors which have the Relying Party as a Subordinate. Entity.Refresh is called after
// each change of the metadata or the keys.
//
// # Trust Anchors
//
// The Trust Chains of the Relying Party and of the OpenID Provider end at the same Trust Anchor, Provider.TrustAnchor.
// A Relying Party in several federations has the Trust Anchors of all in Config.Chains. When its superiors do not lead
// to each of them, it calls Client.Provider with WithTrustAnchors and those to which they do. The
// RegistrationRequest.AuthorityHints are the superiors which lead to Provider.TrustAnchor, which can be fewer than are
// published. Client.CommonTrustAnchors returns the Trust Anchors which both may have in common.
//
// # Requests
//
// The OpenID Provider, and everyone who can name one, chooses the URLs of its metadata. Every request of the
// application to one of them, such as the 'token_endpoint', the 'userinfo_endpoint' or the 'jwks_uri', needs what the
// requests of this package need: the https scheme, a client which refuses to connect to a special-use address after
// name resolution, such as one of package addressguard, and no redirects.
//
// Before each interaction Client.Provider is called, and for Explicit Registration Client.Registration: neither result
// is kept. With Automatic Registration the Client ID is the Entity Identifier, and with Explicit Registration it is
// Registration.ClientID, and the options of Client.RequestObject and Client.ClientAssertion have the Registration.
//
// The Relying Party MUST only use a client authentication method which is mutually supported, see Section 12.1.4. The
// application calls Client.ClientAssertion only when the 'openid_relying_party' metadata which it publishes permits
// 'private_key_jwt': the Client checks the OpenID Provider and the Registration, and does not read that metadata.
//
// A Request Object with a Trust Chain is often larger than a URL is permitted to be. It is sent in a Pushed
// Authorization Request, which the Relying Party authenticates as a token request, or in a POST request to the
// authorization endpoint. An OpenID Provider may also accept a Pushed Authorization Request which has the Request
// Object alone, see Section 12.1.1.2.
//
// # Responses
//
// A Relying Party of a federation uses more than one OpenID Provider, and one of them can send the response which was
// asked of another. The application therefore does all of this:
//
//   - It keeps Provider.EntityID and the Client ID of the request with its 'state', bound to the browser of the user.
//   - It compares the 'iss' parameter of the response, also of an error response, with the EntityID as an exact string
//     before it uses another parameter than the 'state'. When 'authorization_response_iss_parameter_supported' was true
//     in Provider.Metadata at the time of the request, which it keeps with the 'state' too, a response without 'iss' is
//     refused.
//   - An OpenID Provider without that parameter gets a redirect URI which no other has, and a response at another
//     redirect URI is refused. This needs Explicit Registration, with that redirect URI alone in the request: the
//     metadata of Automatic Registration is the same for each OpenID Provider, and one without the parameter is not
//     used. This is for the code flow without an issuer elsewhere in the response: the 'iss' Claim of an ID Token from
//     the authorization endpoint, see Section 4.4.2.1 of RFC 9700, or of a JARM response, see Section 2.4 of RFC 9207,
//     gives the same protection when it is compared in the same way.
//   - It checks that the 'iss' Claim of the ID Token is the EntityID and the 'aud' Claim has the Client ID.
//
// The ID Token is signed with a key of the 'jwks', the 'jwks_uri' or the 'signed_jwks_uri' of Provider.Metadata, and
// not with one of the Trust Chain. federation.VerifySignedJWKS verifies what the last one has.
//
// An 'invalid_client' error counts only in the direct response of the token endpoint or of the Pushed Authorization
// Request endpoint. Anyone can send a user to the redirect URI with an 'error' parameter, for which nothing is
// registered or resolved again. An OpenID Provider which does not trust the Relying Party shows the error to the user
// and does not redirect: only a Pushed Authorization Request tells the Relying Party.
//
// # Explicit Registration
//
// When Client.Registration returns ErrNotRegistered, the application calls Client.Register.
//
//   - It does so inside a lock for the OpenID Provider which the instances with the same Storage share. Register reads
//     the Storage again there, and makes no request when another instance has registered.
//   - Client.Registration stores a Registration which could not be stored before, outside the lock. That can replace
//     what another instance stored since the Storage was read. The OpenID Provider refuses that Registration with an
//     'invalid_client', after which the application registers with it as the RegistrationRequest.Replaces.
//   - The context does not end with the request of the user, as with [context.WithoutCancel]: the OpenID Provider may
//     have registered the Relying Party already.
//   - The lease of the lock is longer than Register takes, which is at most 91 seconds and three times the
//     MaxDuration of Config.Chains: 136 seconds with the default, for which 3 minutes are enough.
//   - After an error it waits 30 seconds before it registers at that OpenID Provider again, and twice as long after
//     each further one, up to an hour.
//   - Some minutes before its ExpiresAt, and after an 'invalid_client', it registers with the Registration as the
//     RegistrationRequest.Replaces. When one which was just made is refused, another does not help: the cause is then
//     the authentication method, or a client_secret_basic whose parts are not form-urlencoded.
//   - It renews only when that gains time, as each registration ends the former one and its client secret. After a
//     registration it does not renew before half of the time is over which the Registration had left. When a renewal
//     in those minutes gave a Registration whose ExpiresAt is not later than that of the one which it replaced, it
//     registers next when that Registration is expired. An OpenID Provider whose registrations expire at a fixed time,
//     or sooner than those minutes, otherwise gets a registration with each run of the job which renews.
//   - One instance runs the job which renews. It keeps those times in memory, and each of several instances would
//     register on its own schedule.
//
// # Defaults and limits
//
// A Request Object is valid for 5 minutes and a client assertion for 1 minute, and neither for longer than the Trust
// Chain of the OpenID Provider. At most 16 OpenID Providers which are not known are resolved at once, and 4 of one
// registrable domain. The Options of Config.Chains accept an 'iat' of up to 10 s ahead unless their ClockSkew is set.
// The current time is that of Config.Clock for every decision, those of Config.Chains as well, and without it that of
// the Options of Config.Chains. A Config.Clock which returns a nil Clock selects clock.Real, and the StatementCache of
// federation.NewMemoryStatementCache expires a statement by the system time.
// The comment of package federation has the limits of one resolution, and how the keys of a Trust Anchor are obtained
// and replaced.
//
// # OpenID Federation 1.1
//
// The comments cite OpenID Federation 1.0. Sections 12.1, 12.2 and 12.3 have the same numbers in OpenID Federation for
// OpenID Connect 1.1, where Sections 5.1.3 and 5.1.4 are Sections 5.1.2 and 5.1.3.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
// See: https://www.rfc-editor.org/rfc/rfc9207#section-2.4
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.1
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.2
// See: https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
package federationclient
