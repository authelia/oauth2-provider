// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package federationtest is a federation for tests: Trust Anchors, Intermediate Entities and Leaf Entities with keys
// which are derived from their Entity Identifiers, which one TLS test server serves by host name while it counts the
// requests. The Entity Statements are signed when they are requested, with EdDSA, so that the same federation at the
// same time serves the same statements.
//
// The package is imported by tests only.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
package federationtest
