// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package dcql implements the Digital Credentials Query Language (DCQL) of OpenID for Verifiable Presentations 1.0
// Section 6: the query model, its validation, and the Verifier-side check that a verified credential meets a
// Credential Query (Section 8.6 step 2.b, Section 14.9) and that the accepted presentations satisfy the query
// (Section 6.4.2).
//
// The package is pure: it performs no I/O, holds no state and knows nothing of transport or of how a credential was
// verified. Formats plug in through Format; only the IETF SD-JWT VC format (Appendix B.3) is built in.
//
// Matching never relies on the Wallet. The values constraint is best effort toward the Wallet and must not be relied
// on for security (Section 6.4.1), so CredentialQuery.Match repeats the check itself. A trusted_authorities type
// with no AuthorityMatcher fails closed; the "aki" type (Section 6.1.1.1, required by HAIP 1.0 Section 5) is built in.
//
// The application keeps the following duties. A trusted_authorities match is not issuer trust: the credential's
// signature and certificate chain are validated against the application's own trust anchors before matching
// (Section 6.1). Queries that carry values constraints reveal what the Verifier expects about the End-User, so the
// application protects them at rest like any other personal data. An End-User identifying claim is only used together
// with the Issuer identifier of the credential it came from (Section 14.4). Transport security (Section 14.6) and the
// storage of keys are the concern of the packages that carry the query, not of this one.
//
// See: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-6
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5
package dcql
