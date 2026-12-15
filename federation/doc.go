// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package federation implements the parts of OpenID Federation 1.0 which do not depend on a protocol or a role, for
// the packages which implement an OpenID Provider, a Relying Party or a federation endpoint to share.
//
// It parses, signs and validates Entity Statements, Trust Chains, Trust Marks and the JWTs of the federation endpoints,
// resolves and applies metadata policies and constraints, and discovers the Trust Chains of an Entity with a
// ChainResolver. Package handler/oidfed uses it for an OpenID Provider, package federationclient for a Relying Party,
// and package federation/entity to publish what an Entity of any role signs. The package does not import the root
// package of this module, its handlers, compose or storage.
//
// A Trust Anchor which is trusted is trusted to name everyone below it. Any Entity below it which no superior
// constrains can act as an Intermediate Entity and sign a statement about any Entity Identifier, see Constraints. A
// valid Trust Chain therefore shows what the superiors state about an Entity Identifier, and not that the party at its
// URL agrees: the Entity Configuration which the Entity publishes at ConfigurationURL shows that.
//
// # Duties of the application
//
//   - It obtains the Entity Identifier and the keys of each Trust Anchor from the operator of the federation, over
//     another channel than the URL of the Trust Anchor, and compares them with a second source (Section 11.3). A
//     ChainResolver does not learn a new key from the Trust Anchor: an application which does not add the key before
//     the Trust Anchor signs with it refuses every Trust Chain (Section 11.2).
//   - It keeps the private Federation Entity Keys secret and the same in every instance, as a Signer. A key signs for
//     the federation alone: it is not a key of the metadata of an Entity Type (Section 5.2.1), and no other software
//     signs with it. How it is replaced is at the Signer of entity.Config.
//   - It gives every Fetcher and every EndpointClient an HTTP client which refuses to connect to a special-use address
//     after name resolution, as those of package addressguard do, since the Entities choose the hosts (Section 18.1).
//     For a federation in a private network addressguard.WithAllowedNetworks permits the networks of its Entities.
//     NewChainResolver refuses a client which evidently has no guard. When an egress proxy is the guard, its client
//     needs an [http.RoundTripper] of another type around the [http.Transport].
//   - It limits how often an anonymous request can start a ChainResolver, which limits one call and not their number.
//
// # Defaults and limits
//
// Options accept the algorithms RS256, PS256, ES256, ES384, ES512 and EdDSA, and a JWT which is issued up to 10 seconds
// in the future, and none which expired. One call of a ChainResolver makes at most 20
// requests in 15 seconds, follows 5 'authority_hints' of an Entity and accepts 5 Intermediate Entities, or up to 10
// when it is configured. An HTTPFetcher waits 5 seconds for a response and reads 65536 bytes of it. An Entity which
// names enough superiors can use these up, so that a valid Trust Chain is not found: the result is then an error and
// never a Trust Chain which is not valid.
//
// With a StatementCache a statement is used until its 'exp' Claim, also when its issuer has replaced it or no longer
// has the subject. OpenID Federation has no other revocation of a statement than its expiry (Section 11.4).
//
// # Left to the deployment
//
//   - The registration types, the algorithms and the Trust Marks which a federation requires are agreed by its members
//     (Sections 3, 12 and 17.5).
//   - The optional requests of Section 3.2 are not made: to the 'source_endpoint' of a statement, and to each Entity of
//     the 'authority_hints' for whether it has the subject. The 'logo_uri' of a Trust Mark is not fetched (Section
//     7.1).
//   - No profile which permits a Leaf Entity without a 'jwks' Claim is implemented (Section 3.1.1 of OpenID Federation
//     1.1).
//
// # OpenID Federation 1.1
//
// OpenID Federation 1.1 (F1.1) and OpenID Federation for OpenID Connect 1.1 (C1.1) together are equivalent to OpenID
// Federation 1.0 (Section 17.6). The comments of this package cite the sections of 1.0. A section which is not listed
// below has the same number in F1.1.
//
//	1.0                                                      1.1
//	3.1.4, 3.1.5 (explicit registration claims)              C1.1 3.1.1, 3.1.2
//	3.2 steps 26 and 27 ('aud', 'trust_anchor')              C1.1 3.2 steps 1 and 2
//	5.1.2 to 5.1.6 (OpenID Connect and OAuth Entity Types)   C1.1 5.1.1 to 5.1.5
//	12 and all of its subsections                            C1.1 12, same subsection numbers
//	15.8 (explicit registration response media type)         C1.1 15.1
//	17.6 (related specifications)                            absent
//	18.1 (registration half)                                 C1.1 18.1
//	Appendix A                                               C1.1 Appendix A
//
// See: https://openid.net/specs/openid-federation-1_0.html
// See: https://openid.net/specs/openid-federation-1_0.html#section-17.6
package federation
