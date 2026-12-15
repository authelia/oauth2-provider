// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package oidfed makes a Federation Entity a client of this authorization server. A Resolver resolves the Trust Chain
// of an Entity Identifier which is not a registered client, reduces the Resolved Metadata to what the deployment
// permits and stores the registration for no longer than the Trust Chain is valid.
//
// The Resolver reads the *oauth2.Config which it is part of, so they are made in this order: the *oauth2.Config, a
// federation.ChainResolver with the Trust Anchors, the Resolver with the former as its ValidatorConfig and the latter
// as its Chains, and last the OpenIDFederationClientResolver of the *oauth2.Config is set to the Resolver, before the
// first request is served.
//
// A RegistrationHandler is the endpoint of Explicit Registration, and is made after these with the same Resolver. It is
// mounted at the FederationRegistration of the EndpointURLs of the *oauth2.Config. The entity.Entity of package
// federation/entity publishes the Entity Configuration of this authorization server, with the metadata which
// EntityMetadata returns. One federation.Signer is given to both: an entity refuses a response which is signed with a
// key that is not a Federation Entity Key of this authorization server.
//
// Four HTTP clients request URLs which a Federation Entity chose, and each must refuse to connect to a special-use
// address, as that of oauth2.NewSpecialUseAddressGuardedHTTPClient does. The federation.HTTPFetcher of the
// ChainResolver requests the Entity Statements. The HTTPClient of Config requests what is needed to register an entity,
// which is its 'signed_jwks_uri' and 'sector_identifier_uri': a nil one is noticed when an entity has one of them. The
// OpenIDFederationHTTPClient of the *oauth2.Config requests the URLs of a client once it is registered, and the
// OpenIDFederationJWKSFetcherStrategy its 'jwks_uri'.
//
// # OpenID Federation 1.1
//
// The comments cite OpenID Federation 1.0. Section 12 with its subsections, Section 18.1 on registration and Appendix
// A have the same numbers in OpenID Federation for OpenID Connect 1.1, where Sections 5.1.3 and 5.1.4 are Sections
// 5.1.2 and 5.1.3. Every other section has the same number in OpenID Federation 1.1. The comment of package
// federation has the whole mapping.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
package oidfed
