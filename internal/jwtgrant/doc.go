// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package jwtgrant verifies a JWT presented as an authorization grant. It holds the checks the RFC 7523 and Identity
// Assertion JWT Authorization Grant handlers have in common. The name every function takes is the noun used for the
// grant in error hints.
//
// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
package jwtgrant
