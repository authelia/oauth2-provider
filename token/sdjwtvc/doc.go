// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package sdjwtvc implements SD-JWT-based Verifiable Digital Credentials (SD-JWT VC) as defined in
// draft-ietf-oauth-sd-jwt-vc-28, with the SD-JWT VC rules of the OpenID4VC High Assurance Interoperability Profile
// 1.0 (HAIP) applied by default.
//
// The Issuer key is resolved from the x5c header and validated against trust anchors supplied by the application,
// or by an application resolver when the verifier policy selects one; the token never chooses the mechanism
// (Section 2.5). The iss claim is surfaced unauthenticated unless an IssuerBinder binds it.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html
package sdjwtvc
