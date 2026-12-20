// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package openid4vp implements the Verifier role of OpenID for Verifiable Presentations 1.0 under the OpenID4VC High
// Assurance Interoperability Profile 1.0 (HAIP): the Verifier's Client Identifier, the transaction which carries one
// Authorization Request to a Wallet, and the validation of the Verifiable Presentations the Wallet returns. Queries
// are expressed in DCQL through the dcql sub-package; IETF SD-JWT VC is the only Credential Format.
//
// The defaults follow HAIP and every non-HAIP behavior is an opt-in. Signed requests use the x509_hash Client
// Identifier Prefix (HAIP 1.0 Section 5); x509_san_dns and the unsigned redirect_uri prefix are available for
// deployments outside the profile. Before a request is built the Verifier checks its own identity for what a Wallet
// must refuse: a signing key that does not match the leaf certificate, a self-signed certificate such as a root in the
// chain, a chain out of order, a certificate outside its validity period, or a leaf whose key usage does not permit
// digital signatures. A trust anchor that is not self-signed cannot be told apart from an intermediate, so keeping it
// out of the chain stays with the application.
//
// The package validates; it does not decide trust in the End-User. The application keeps the following duties.
//
// # Keys and certificates
//
// The application supplies the Verifier's signing key and certificate chain through a ClientIdentityProvider, and the
// trust anchors for Credential Issuers. The x509_san_dns and x509_hash prefixes require the private key to be stored
// securely (OpenID4VP 1.0 Section 5.9.3). The chain is leaf first and excludes the trust anchor (HAIP 1.0 Section 5);
// the Verifier cannot know the Wallet's trust anchors, so it does not validate its own chain beyond the checks above.
//
// # Transport
//
// Serve every endpoint over TLS following BCP 195 (RFC 9325), with certificate validation on both sides (OpenID4VP 1.0
// Section 14.6).
//
// # Storage
//
// Transactions hold the request nonce, an ephemeral private decryption key until the response arrives, and the
// disclosed claims of the End-User once it has. Protect the storage at rest and keep records no longer than their
// expiry.
//
// # Use of the presented claims
//
// An End-User identifying claim is only used together with the Issuer identifier of the Credential it came from, so
// that one Issuer cannot assert a subject another Issuer vouches for (OpenID4VP 1.0 Section 14.4). The login decision
// belongs to the application.
//
// See: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html and
// https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5
package openid4vp
