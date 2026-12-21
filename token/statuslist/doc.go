// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package statuslist implements the Token Status List (draft-ietf-oauth-status-list-21) in its JWT form: the
// compressed Status List (Section 4), the status_list reference of a Referenced Token (Section 6.2), issuing and
// verifying Status List Tokens carrying an x5c chain (Section 5.1, HAIP 1.0 Section 6.1), and resolving a status
// through a Fetcher with a cache bounded by the exp and ttl claims (Section 8). Check applies the validation rules of
// Section 8.3 to the status claim of a Referenced Token, failing closed unless the caller opts in.
//
// The application owns the trust decisions. Verifier.Anchors returns the trust anchors permitted for
// x5c.PurposeStatusList; the AnchorRequest Subject is the status list URI, which is unauthenticated when the anchors
// are requested. The status signing extended key usage of Section 10 has no assigned OID in draft 21, so
// Policy.KeyUsages is left to the application.
//
// Fetching a Status List Token tells the Status Provider which lists a Relying Party checks and when (Section 12.3).
// A Resolver keeps the number of fetches down; an application that must hide its checks supplies its own Fetcher.
// HTTPFetcher fetches over https only, through a client the application supplies with its own address guard,
// timeouts and transport.
package statuslist
