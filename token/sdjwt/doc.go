// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package sdjwt implements Selective Disclosure for JSON Web Tokens (SD-JWT) as defined in RFC 9901: issuance with
// salted Disclosures and decoy digests, the compact serialization, verification and processing of SD-JWTs and
// SD-JWT+KBs, and Key Binding JWT creation and verification.
//
// Keys, the issuer key resolution policy and the Key Binding policy are supplied by the caller; this package never
// decides on its own whether Key Binding is required (RFC 9901 Section 7.3 step 1).
//
// See: https://www.rfc-editor.org/rfc/rfc9901.html
package sdjwt
