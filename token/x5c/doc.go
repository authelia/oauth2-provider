// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package x5c extracts the X.509 certificate chain from the x5c JOSE header parameter (RFC 7515 Section 4.1.6) and
// validates it against trust anchors supplied by the application, applying the OpenID4VC High Assurance
// Interoperability Profile 1.0 Section 6.1.1 restrictions by default.
//
// The same validator serves every x5c use in OpenID for Verifiable Credentials: credential issuers, status list
// tokens, key and wallet attestations, and the x509_hash client identifier prefix.
package x5c
