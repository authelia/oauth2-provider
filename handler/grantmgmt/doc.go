// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package grantmgmt implements the handler of OpenID Grant Management for OAuth 2.0.
//
// Grant Management is disabled by default. Registering compose.GrantManagementFactory, before
// compose.CIBADecisionFactory, and setting oauth2.Config.GrantManagement enables it. The storage must implement
// oauth2.GrantManagementStorage and the sessions oauth2.GrantManagementSession.
//
// # Application Responsibilities
//
// Update grants conditionally. oauth2.GrantManagementStorage.UpdateGrant stores a grant only when its Version is still
// the stored one, as one atomic operation, or concurrent requests can lose permissions or leave tokens unrevoked.
// Change a grant through oauth2.ModifyGrant, which retries on a conflict, and remove permissions with
// oauth2.Grant.RemovePermissions, so an authorization approved before then cannot restore them.
//
// Serve the API. Route GET and DELETE on the grant resource URL to oauth2.GrantManagementProvider over TLS, and set
// oauth2.GrantManagementConfig.Endpoint to its base URL (Section 6.2). Permit the 'grant_management_query' and
// 'grant_management_revoke' scopes only to the clients which need them.
//
// Show what a merge grants. A merge adds the stored permissions of the grant to the authorization when it is approved,
// so tell the resource owner that the tokens carry those as well.
//
// Name the targets of a token. An access token only carries the scopes approved for every 'resource' and 'audience' it
// is issued for. After a merge of permissions for different ones, a client should name those it wants a token for. A
// token request naming none is for all of them, and is refused with 'invalid_target' when no scope was approved for all
// (RFC 8707 Section 2).
//
// Expire and remove grants. The library sets no oauth2.Grant.ExpiresAt and removes a grant only when it is revoked.
// Call oauth2.GrantManagementProvider.RevokeGrant to remove one, which also revokes its tokens (Section 5.6). Do so for
// a grant whose ClaimedAt is still zero a reasonable time after it was created, as its tokens were never issued
// (Section 5.6.1).
//
// Account for self-contained access tokens. A resource server which validates a JWT access token without introspection
// accepts it until it expires, even after its grant is replaced or revoked, so keep its lifespan short (Section 10).
//
// See: https://openid.net/specs/oauth-v2-grant-management.html
// See: https://datatracker.ietf.org/doc/html/rfc8707#section-2
package grantmgmt
