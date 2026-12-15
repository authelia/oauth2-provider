// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package oidfed makes a Federation Entity a client of this authorization server. A Resolver resolves the Trust Chain
// of an Entity Identifier which is not a registered client, reduces the Resolved Metadata to what the deployment
// permits and stores the registration for no longer than the Trust Chain is valid. A RegistrationHandler is the
// endpoint of Explicit Registration. EntityMetadata returns what this authorization server publishes about itself.
//
// # What a deployment permits with it
//
// Everyone below a trusted Trust Anchor can become a client, without an action of the operator. The operator decides
// with Config which of them do, and what such a client may use: its domains, Trust Marks, Policy, scopes, grant types,
// response types and authentication methods. By default each of them does, with the 'openid' scope, the authorization
// code flow and refresh tokens.
//
// # Putting it together
//
// The example of this package has each step in this order:
//
//  1. The *oauth2.Config has the registration types, the two OpenIDFederation fields for outbound requests, the
//     superiors of this authorization server as OpenIDFederationReservedIdentifiers, and with Explicit Registration the
//     FederationRegistration of its EndpointURLs.
//  2. A federation.ChainResolver has the Trust Anchors. The Resolver has it as its Chains, and the *oauth2.Config as
//     its ValidatorConfig.
//  3. The OpenIDFederationClientResolver of the *oauth2.Config is the Resolver, before the first request is served.
//  4. The provider is composed as without OpenID Federation, which has no factory. It is asked for its metadata once,
//     as entity.New does not return that error.
//  5. An entity.Entity publishes the Entity Configuration with EntityMetadata, and NewRegistrationHandler returns the
//     endpoint of Explicit Registration. Both have the same federation.Signer.
//  6. The Entity Configuration is mounted at federation.WellKnownPath below the issuer, and the RegistrationHandler at
//     the path of FederationRegistration. It does not compare the path.
//
// The issuer, the Entity Identifier of the Entity and the Issuer of the Config are one value. The superiors are the
// AuthorityHints of the Entity as well. The root package compares the times of a Request Object and of a client
// assertion with the Clock of oauth2.GetClock for its configuration: a Config and an entity.Config whose Clock is the
// configuration of the provider use that clock for every time decision, those of the ChainResolver and of the
// TrustMarkValidator as well, and nothing else is set. Without a Clock, the Options of the ChainResolver and of the
// Entity have the same clock. A configuration which returns a nil Clock selects clock.Real, and the StatementCache of
// federation.NewMemoryStatementCache expires a statement by the system time.
//
// The application also does this:
//
//   - Its store implements oauth2.OpenIDFederationStorage, and records the 'jti' of client assertions and Request
//     Objects. A store of pushed authorization requests keeps the whole request form.
//   - Each HTTP client refuses a special-use address, as that of oauth2.NewSpecialUseAddressGuardedHTTPClient does:
//     that of the federation.HTTPFetcher, the HTTPClient of Config, where a nil one is noticed when an entity needs it,
//     the OpenIDFederationHTTPClient and that of the OpenIDFederationJWKSFetcherStrategy of the *oauth2.Config, and the
//     one of the Status of Config.TrustMarks when that is set. The guard settings of the *oauth2.Config do not apply to
//     them: for a federation in a private network each is made with oauth2.WithSpecialUseAddressGuardAllowedNetworks.
//   - It limits the rate of requests in front of every endpoint which accepts a 'client_id' or client authentication,
//     as an anonymous request which names an unknown identifier starts requests to other servers: the authorization,
//     pushed authorization, token, introspection, revocation, device authorization, backchannel authentication, end
//     session and federation registration endpoints. A request with a 'trust_chain' also calls Config.OnError with text
//     which the sender chose.
//   - It bounds the size of a request body at the authorization and pushed authorization endpoints, where the limit of
//     the rate matters most: the 'trust_chain' and the 'peer_trust_chain' of a Request Object are read and validated
//     before its signature is (Section 12.1.1.1.2). Both are read from a header of at most 1769472 bytes, which is two
//     Trust Chains of 13 statements of 65536 bytes, the default MaxStatementBytes of federation.Options: a larger
//     value which is configured does not raise it.
//   - Its sessions have the 'auth_time': a superior can set 'require_auth_time' or 'default_max_age' for a client,
//     which is answered with 'server_error' without it.
//
// # Requests of a client
//
// With Automatic Registration the 'client_id' is the Entity Identifier, and each authorization request proves the keys
// of the entity: it has a signed Request Object, or it is a Pushed Authorization Request with private_key_jwt or
// self_signed_tls_client_auth (Section 12.1.1). With Explicit Registration the entity registers first and is then a
// client as any other. An Entity Identifier is looked up in the store, then here, and then as a Client ID Metadata
// Document when those are resolved. One which is known to be a Federation Entity and is refused is not looked up
// further.
//
// # Who speaks for an Entity Identifier
//
// A Trust Chain proves that the superiors vouch for an Entity Identifier, and not that its sender controls that URL:
// every member of the federation which no superior constrains can make one for any identifier, with keys of its own.
// The entity is therefore asked for its Entity Configuration at its own URL, also when a request has a 'trust_chain'.
// The keys which the entity publishes there decide, and each Intermediate Entity of the 'trust_chain' is then asked to
// confirm its statement.
//
// With Automatic Registration an entity is registered only when it confirms its keys in this way, and never from a
// 'trust_chain' alone. One which publishes no Entity Configuration is not registered. One whose URL does not answer is
// neither registered nor registered again when its registration ended, except from a 'trust_chain' which a key of its
// stored registration signed. Section 9 lets a client publish none when its registration method gives the server its
// Entity Configuration, which arguably includes one that sends a 'trust_chain' with Automatic Registration: it is
// refused as well, as the server MAY use the received Trust Chain as a hint and need not (Section 12.1.1.1.2).
//
// With Explicit Registration an entity which publishes nothing, or whose URL does not answer, is registered from its
// request only when a Trust Anchor or one of the TrustedIntermediates of Config issued every Subordinate Statement of
// its Trust Chain. An operator whose clients publish nothing below Intermediate Entities lists those, and then relies
// on each of them for the keys of every such identifier. Such a request is registered also when it replaces a stored
// registration which has other keys, and a Trust Anchor has this power without an entry in the list. A Client
// Identifier URL is not registered in this way while Client ID Metadata Documents are resolved.
//
// RequireTrustChain does not spare these requests: a 'trust_chain' costs one request to the entity and one to each of
// its Intermediate Entities, and not none as the static Trust Chain of Section 18.1. No setting ends the requests which
// an Explicit Registration request without authentication starts, as the entity which it names is asked first: a limit
// of the rate in front of the endpoint does.
//
// What the specification provides against a member which acts as a superior is the 'naming_constraints' and the
// 'max_path_length' which the superiors set (Section 6.2). Neither AllowedDomainSuffixes nor Trust Marks replace them.
//
// # What is remembered, and how a client ends
//
// A registration is served without another request until its Trust Chain or its keys expire, and for at most the
// MaxLifespan of 24 hours. A change which a superior makes, such as the removal of a Subordinate, has no effect before
// that, unless the entity itself sends a later 'trust_chain' or registers again. An entity which is removed and has no
// stored registration can also use an earlier 'trust_chain' until that expires. A shorter MaxLifespan ends a client
// earlier, and costs more resolutions.
//
// The keys of a client of Automatic Registration are those of its 'jwks' or its 'signed_jwks_uri' when it was
// registered. A Request Object, a client assertion or a signed authentication request with a 'kid' which they do not
// have resolves the entity again, as one whose registration expired, and at most once in 60 seconds for an entity, as
// anyone can send such a JWT. A resolution which is refused before a request is sent, as one without the 'trust_chain'
// which RequireTrustChain needs, does not count. The registration which is made replaces the stored one, so that a key
// which the entity no longer publishes ends with it, and the request goes on with its client. The stored one is kept
// when the resolution fails, which Config.OnError is given, and the JWT is refused. A JWT without a 'kid', and one
// which a key with its 'kid' did not sign, resolve nothing. The 'jwks_uri' of a client is fetched again by the root
// package, and an entity with an explicit registration registers again (Section 12.1.1.1.2).
//
// A client is ended before that in this order:
//
//  1. The Policy refuses the entity, in every instance.
//  2. DeleteOpenIDFederationRegistration removes the registration. Without the first step the entity can register
//     again.
//  3. The ResolutionTimeout later it is removed once more, as a resolution which was in progress may have passed the
//     former Policy and stored it.
//
// The tokens which the client has are not revoked by this. The application revokes them in its store, which only an
// introspector that reads the store sees. A JWT access token which a StatelessJWTValidator or a resource server
// validates by itself is accepted until it expires, unless the Clients of the former refuse the client.
//
// The same holds when a registration expires: an access token stays active until it expires or is revoked, also
// after the registration of its client expired, and an operator who wants to end it earlier revokes it.
//
// An expired registration stays in the store for 24 hours, as old Trust Chains are recognized by it. The comment of
// Resolver has the times for which answers and failures are remembered: a repaired configuration can be refused for
// another 30 seconds, and an entity which published nothing is asked again after 1 minute.
//
// # Defaults and limits
//
// One resolution takes at most 15 seconds. At most 16 run at once and 4 for one registrable domain, for which 20 are
// started at once and then 10 a second. An entity without a stored registration has half of each, which is 8, 2 and 10.
// Explicit Registration requests are counted apart, see MaxConcurrentResolutions.
//
// Anyone can use up the share of unknown entities for one domain, by naming hosts below it which need not exist, also
// when AllowedDomainSuffixes permits only that domain. A new entity of the domain is then not registered, unless its
// request has a valid 'trust_chain', which has a larger share of 12, 3 and 15. A limit of the rate in front of the
// endpoints prevents that, and so does RequireTrustChain. An entity with a usable registration is served meanwhile.
//
// A registrable domain has at most 100 registrations, the expired ones included. Nothing bounds the entities of one
// superior. At most 10 Trust Marks of an entity are validated. A registration request has at most 262144 bytes, and the
// client secret methods are refused without RegistrationConfig.AllowClientSecret.
//
// # Left to the deployment
//
//   - The registration types and algorithms are those which the members of the federation agreed on (Sections 3 and
//     12).
//   - The superiors can impose metadata on this authorization server as well. Its operator compares the Resolved
//     Metadata with the configuration (Section 6.1.4.2).
//   - The keys of the 'jwks_uri', the 'jwks' and the 'signed_jwks_uri' of this authorization server are the same
//     (Section 5.2.1.1).
//   - Which Trust Marks an entity needs is the RequiredTrustMarks or the Policy (Section 17.5).
//   - A client has one authentication method, the first which both support, and not each of them (Section 12.1.4).
//
// # OpenID Federation 1.1
//
// The comments cite OpenID Federation 1.0. Section 12 with its subsections, Section 18.1 on registration and Appendix
// A have the same numbers in OpenID Federation for OpenID Connect 1.1, where Sections 5.1.3 and 5.1.4 are Sections
// 5.1.2 and 5.1.3. Every other section has the same number in OpenID Federation 1.1. The comment of package
// federation has the whole mapping.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
package oidfed
