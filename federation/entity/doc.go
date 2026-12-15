// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package entity hosts one Federation Entity of OpenID Federation 1.0: a Leaf Entity, an Intermediate Entity, a Trust
// Anchor or a Trust Mark Issuer. It builds, signs and serves the Entity Configuration of the Entity, and signs and
// serves the Subordinate Statements and the list of the Immediate Subordinates of a Trust Anchor and of an
// Intermediate Entity. It signs and serves the historical keys of the Entity and the signed JWK Set of the keys of
// a protocol Entity Type. It issues the Trust Marks of a Trust Mark Issuer and answers for their status and for the
// Entities which have them.
//
// An OpenID Provider and a Relying Party are Leaf Entities, which need the Entity Configuration alone: package
// handler/oidfed has an example for the one and package federationclient for the other. The package does not import the
// root package of this module, its handlers, compose or storage.
//
// # Routes
//
// The package has no routes. The application mounts each method at the path of the URL which it configured:
//
//	ServeEntityConfiguration    federation.ConfigurationURL of the Entity Identifier
//	ServeFetch, ServeList       Endpoints.Fetch, Endpoints.List
//	ServeResolve                Endpoints.Resolve
//	ServeTrustMark              Endpoints.TrustMark
//	ServeTrustMarkStatus        Endpoints.TrustMarkStatus
//	ServeTrustMarkList          Endpoints.TrustMarkList
//	ServeHistoricalKeys         Endpoints.HistoricalKeys
//	ServeSignedJWKS             the 'signed_jwks_uri' in the metadata of its Entity Type
//
// A Trust Anchor, an Intermediate Entity and every Entity with the Entity Type 'federation_entity' MUST publish the
// Entity Configuration. It and a signed JWK Set are never authenticated. Every other endpoint authenticates its clients
// as Config.ClientAuthentication says, and answers every client without it. ServeFetch, ServeHistoricalKeys,
// ServeTrustMark, ServeTrustMarkStatus, ServeResolve and the handler of ServeSignedJWKS sign for every request, which
// is slow with an RSA key or a remote Signer: the application limits the rate of the requests.
//
// # Keys
//
// The application generates the Federation Entity Keys, keeps them in a storage which its instances share, and replaces
// them in the order which Config.Signer describes: the superiors have a new key before it signs. A Trust Mark is
// verified with the keys which its issuer publishes now, so that the old key stays among the PublicKeys until the last
// Trust Mark it signed has expired, or they are issued again. Removing it ends all of them.
//
// A new key of the metadata of an Entity Type is published for at least the Lifespan before it signs, since the other
// Entities use the former Entity Configuration until it expires, and Refresh is called when it is added. The historical
// keys are for what was signed in the past: a consumer which uses one checks the 'iss' and the 'sub' of the document
// and when it was signed.
//
// # Subordinates
//
// SubordinateStorage has the Immediate Subordinates. The application decides who is one, and verifies that the keys
// belong to the party which controls the Entity Identifier. Its Constraints decide whether a Subordinate can name
// Entities of its own. A Subordinate which is removed is accepted until the statements about it expire, up to the
// Lifespan later.
//
// # The resolve endpoint
//
// ServeResolve sends requests to other Entities as ResolverConfig permits. By default an anonymous request is answered
// from the cache alone. With ResolverConfig.AllowDiscovery anyone makes the Entity send requests to hosts of their
// choice: the HTTP client of the Fetcher refuses a special-use address, and a limit of the rate is in front of it.
//
// One federation.ChainResolver serves as the Chains of ResolverConfig, of its TrustMarks and of
// ClientAuthenticationConfig. The Status of ResolverConfig.TrustMarks is a federation.EndpointTrustMarkStatusClient
// with a federation.EndpointClient, whose HTTP client refuses the addresses which the Fetcher of the Chains refuses.
//
// # Clocks and errors
//
// The Entity has one clock, which is the Clock that Config.Clock provides for the context of a call through
// clock.GetClock, without it the Clock of Config.Options, and without both clock.Real. A discovery which requests
// share has the values of the context of the request which started it, and a build of the Entity Configuration has a
// context which is made from [context.Background]. With Config.Clock, every call of the Chains of ResolverConfig and
// of ClientAuthenticationConfig and of the federation.TrustMarkValidator of ResolverConfig.TrustMarks validates at the
// time of that Clock, and the Clock of their Options is not used. Without it, the Clock of those Options and of the
// Options of that validator is the Clock of Config.Options. NewMemoryResolveCache and NewMemoryReplay are given the
// clock.Provider which is the Config.Clock, and take its Clock for the context of each call: an application with the
// Clock of Config.Options alone gives them a provider of that Clock. A Config.Clock which returns a nil Clock is
// clock.Real, and the StatementCache of federation.NewMemoryStatementCache expires a statement by the system time: a
// statement which it returns is validated at the time of the call.
//
// A request whose context ends before it is answered, by its deadline or as the client went away, is answered with the
// status code 500 and the error 'server_error' at every endpoint. Config.OnError receives one which reached its
// deadline and not one which was cancelled, and receives neither from ServeEntityConfiguration. A request whose context
// ends while it waits for a discovery, at the resolve endpoint and in the client authentication of every endpoint, is
// answered with the status code 503 and the error 'temporarily_unavailable'. A build of the Entity Configuration and a
// discovery do not end with a request, and a discovery uses the values of the context of the one which started it.
//
// New returns no error when the function of Config.Metadata or of Config.AuthorityHints fails, as it can be repaired
// later: the Entity Configuration is then a server error, and Config.OnError receives the cause.
//
// # Defaults and limits
//
// The Lifespan of the Entity Configuration and of a Subordinate Statement is 24 hours. The Entity Configuration is
// built again a tenth of it after the last build, and while that fails the last one is served until a fifth of it has
// passed. In a TrustMarkType a Lifespan of zero is no 'exp' Claim: the Trust Marks of that type do not expire, and end
// only by their status. A resolve response is answered from the cache for 1 hour. At most 10 discoveries run at once,
// each for at most 30 seconds, and one more is answered with the status code 503.
//
// # Left to the deployment
//
//   - A Trust Mark type identifier is collision-resistant and the 'logo_uri' is an image (Section 7.1): neither is
//     checked.
//   - The 'jwks', the 'jwks_uri' and the 'signed_jwks_uri' of an Entity Type have the same keys (Section 5.2.1.1).
//   - What a member of the federation has to do, and which Trust Marks say so (Section 17.5).
//
// # OpenID Federation 1.1
//
// The comments cite OpenID Federation 1.0, whose sections have the same numbers in OpenID Federation 1.1, except that
// Sections 5.1.3 and 5.1.4 are Sections 5.1.2 and 5.1.3 of OpenID Federation for OpenID Connect 1.1. The comment of
// package federation has the whole mapping.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-11
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
package entity
