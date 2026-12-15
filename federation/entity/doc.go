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
// The package has no routes. ServeEntityConfiguration is mounted by the integrator at the configuration endpoint of the
// Entity, the location which federation.ConfigurationURL returns for its Entity Identifier, where the Entity
// Configuration of a Trust Anchor, of an Intermediate Entity and of every Entity with the Entity Type
// 'federation_entity' MUST be published. ServeFetch and ServeList are mounted at Endpoints.Fetch and Endpoints.List.
// ServeHistoricalKeys is mounted at Endpoints.HistoricalKeys, and the handler of ServeSignedJWKS at the URL of the
// 'signed_jwks_uri' metadata parameter of its Entity Type. ServeTrustMark, ServeTrustMarkStatus and ServeTrustMarkList
// are mounted at Endpoints.TrustMark, Endpoints.TrustMarkStatus and Endpoints.TrustMarkList. ServeResolve is mounted at
// Endpoints.Resolve, and sends requests to other Entities as ResolverConfig permits. Each endpoint authenticates its
// clients as Config.ClientAuthentication says, and answers every client without it. The configuration endpoint and the
// endpoint of a signed JWK Set are never authenticated. ServeFetch, ServeHistoricalKeys, ServeTrustMark,
// ServeTrustMarkStatus, ServeResolve and the handler of ServeSignedJWKS sign for every request: the integrator limits
// the rate of the requests.
//
// A request whose context ends before it is answered, by its deadline or as the client went away, is answered with the
// status code 500 and the error 'server_error' at every endpoint. Config.OnError receives one which reached its
// deadline and not one which was cancelled, and receives neither from ServeEntityConfiguration. A request whose context
// ends while it waits for a discovery, at the resolve endpoint and in the client authentication of every endpoint, is
// answered with the status code 503 and the error 'temporarily_unavailable'. A build of the Entity Configuration and a
// discovery do not end with a request, and a discovery uses the values of the context of the one which started it.
//
// The Entity has one clock, which is the Clock that Config.Clock provides for the context of a call through
// clock.GetClock, without it the Clock of Config.Options, and without both clock.Real. With Config.Clock, every call of
// the Chains of ResolverConfig and of ClientAuthenticationConfig and of the federation.TrustMarkValidator of
// ResolverConfig.TrustMarks validates at the time of that Clock, and the Clock of their Options is not used. Without
// it, the Clock of those Options and of the Options of that validator is the Clock of Config.Options.
// NewMemoryResolveCache and NewMemoryReplay are given the clock.Provider which is the Config.Clock, and take its Clock
// for the context of each call: an application with the Clock of Config.Options alone gives them a provider of that
// Clock. A Config.Clock which returns a nil Clock is clock.Real, and the StatementCache of
// federation.NewMemoryStatementCache expires a statement by the system time: a statement which it returns is
// validated at the time of the call.
// One federation.ChainResolver serves as the Chains of ResolverConfig, of its TrustMarks and of
// ClientAuthenticationConfig. The Status of ResolverConfig.TrustMarks is a federation.EndpointTrustMarkStatusClient
// with a federation.EndpointClient, whose HTTP client refuses the addresses which the Fetcher of the Chains refuses.
//
// A Lifespan of zero is DefaultLifespan in the Config, and is no 'exp' Claim in a TrustMarkType: the Trust Marks of
// that type do not expire.
//
// The package does not import the root package of this module, its handlers, compose or storage.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
package entity
