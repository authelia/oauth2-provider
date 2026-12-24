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
// deployments outside the profile over the redirect flows. Before a request is built the Verifier checks its own
// identity for what a Wallet must refuse: a signing key that does not match the leaf certificate, a self-signed
// certificate such as a root in the chain, a chain out of order, a certificate outside its validity period, or a leaf
// whose key usage does not permit digital signatures. A trust anchor that is not self-signed cannot be told apart from
// an intermediate, so keeping it out of the chain stays with the application.
//
// The package validates; it does not decide trust in the End-User. The application keeps the following duties.
//
// # Flow
//
// The application follows the reference design of OpenID4VP 1.0 Section 13.3:
//
//  1. NewTransaction stores a transaction and returns its TransactionID and the AuthorizationURI. Keep the
//     TransactionID in the End-User's session and nowhere else, and send the browser to the AuthorizationURI.
//  2. Serve HandleRequestObject at Config.RequestURI with the request handle as the last path segment. The Wallet
//     fetches the signed Request Object there once.
//  3. Serve HandleResponse at Config.ResponseURI. The Wallet posts the encrypted response there; it is decrypted and
//     validated on receipt, and the Wallet is sent back to the RedirectURI of the transaction with a response_code
//     query parameter.
//  4. At the RedirectURI, call Complete with the TransactionID from the session and the response_code from the
//     request, then make the login decision on the Result. A redirect which arrives in a session without the
//     TransactionID has no transaction to complete, which is how presentations are rejected when the redirect does
//     not return to the session the request started in (HAIP 1.0 Section 5.1).
//
// A rejected response gives the Wallet 400 and no redirect, so the End-User never reaches the RedirectURI. A
// same-device frontend therefore also polls Status and, once it reports StatusResponded, calls Complete with the
// TransactionID and an empty response code: a rejection returns *RejectedError, while an accepted response returns
// ErrResponseCode and stays for the redirect.
//
// The cross-device flow is an opt-in: the Wallet is not sent back to the browser, the frontend polls Status and calls
// Complete without a response code, and nothing binds the response to the session, so session fixation is not
// prevented (OpenID4VP 1.0 Section 14.2). Use it only where the Verifier does not rely on session binding.
//
// Every handler returns the cause of a failure for the application to log; no response echoes a request value.
//
// # Digital Credentials API
//
// The Verifier's page can instead invoke the Wallet through the Digital Credentials API (OpenID4VP 1.0 Appendix A,
// HAIP 1.0 Section 5.2). Config.Origins lists the origins of the pages allowed to do so; Config.RequestURI and
// Config.ResponseURI are then not needed.
//
//  1. NewDCAPITransaction stores a FlowDCAPI transaction for the origin of the calling page and returns its
//     TransactionID, the protocol and the data of the request. Keep the TransactionID in the End-User's session and
//     nowhere else, and pass the protocol and data to navigator.credentials.get on that page.
//  2. Send the data member of the returned DigitalCredential from the page to the backend, and call CompleteDCAPI
//     with it and the TransactionID from the session. Call it only with the TransactionID of the End-User's own
//     session: the browser returns the response to the page which made the request, and that page's session is the
//     only binding the response has.
//
// The response is encrypted unless ResponseModeDCAPI is opted into, and the Key Binding JWT must name the origin
// prefixed with origin:, never the Client Identifier, so a presentation made for another origin is refused. A signed
// request requires the x509_hash Client Identifier Prefix (HAIP 1.0 Section 5) and names the origin in expected_origins
// for the Wallet to compare with the origin the platform reports; the Verifier cannot observe whether the Wallet made
// that check (OpenID4VP 1.0 Appendix A.2). The redirect endpoints refuse a FlowDCAPI transaction and CompleteDCAPI
// refuses a redirect one, without consuming either.
//
// # Keys and certificates
//
// The application supplies the Verifier's signing key and certificate chain through a ClientIdentityProvider, and the
// trust anchors for Credential Issuers. The x509_san_dns and x509_hash prefixes require the private key to be stored
// securely (OpenID4VP 1.0 Section 5.9.3). The chain is leaf first and excludes the trust anchor (HAIP 1.0 Section 5);
// the Verifier cannot know the Wallet's trust anchors, so it does not validate its own chain beyond the checks above.
//
// # OpenID Federation
//
// Config.AllowOpenIDFederation opts into the openid_federation Client Identifier Prefix (OpenID4VP 1.0 Section 5.9.3).
// The ClientIdentity then carries the Verifier's Entity Identifier, a signing key with a kid, and optionally a Trust
// Chain sent in the trust_chain header of the Request Object. The Wallet takes the Verifier metadata from the Trust
// Chain and ignores client_metadata, so none is sent, and the response is encrypted to a static key of the published
// jwks: the ClientIdentityProvider implements ResponseDecryptionKeyProvider, and the application publishes the
// output of Config.VerifierMetadata under its Entity Type, such as federation.EntityTypeOpenIDCredentialVerifier, in
// its Entity Configuration. A retired decryption key must outlive Config.TransactionLifespan.
//
// FederationAuthorityMatcher matches the openid_federation Trusted Authorities Query type (OpenID4VP 1.0 Section
// 6.1.1.3) through a federation.ChainResolver. The Entity Type names of the OpenID Federation for Wallet Architectures
// draft are not final, so the application names the ones it trusts.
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
// See: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5
package openid4vp
