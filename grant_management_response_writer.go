// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/http"
	"time"

	"authelia.com/provider/oauth2/x/errorsx"
)

// NewGrantManagementResponse queries or revokes the grant of the request. A grant which is unknown or belongs to
// another client is not found. A grant which has expired is not found by a query and is revoked by a revocation.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.6
func (f *Fosite) NewGrantManagementResponse(ctx context.Context, requester GrantManagementRequester) (responder GrantManagementResponder, err error) {
	var (
		config  *GrantManagementConfig
		storage GrantManagementStorage
	)

	if config, storage, err = f.grantManagement(ctx); err != nil {
		return nil, err
	}

	if _, err = grantManagementMethodScope(config, requester.GetMethod()); err != nil {
		return nil, err
	}

	client := requester.GetClient()

	if client == nil || client.GetID() == "" || requester.GetGrantID() == "" {
		return nil, errorsx.WithStack(ErrNotFound.WithDebug("The request does not identify a client and a grant."))
	}

	var grant *Grant

	if grant, err = getGrant(ctx, storage, requester.GetGrantID()); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-8.2.2: A client can only access its own grants.
	if grant.ClientID != client.GetID() {
		return nil, errorsx.WithStack(ErrNotFound.WithDebug("The grant belongs to another client."))
	}

	clock := GetClock(ctx, f.Config)

	if requester.GetMethod() == http.MethodDelete {
		if err = revokeGrant(ctx, clock, storage, grant.ID); err != nil {
			return nil, err
		}

		return &GrantManagementResponse{StatusCode: http.StatusNoContent}, nil
	}

	// ASVS v5.0.0-7.4.1: A revoked or expired grant is answered as if it does not exist.
	if !grant.IsActive(clock.NowUTC()) {
		return nil, errorsx.WithStack(ErrNotFound.WithDebug("The grant has expired or is revoked."))
	}

	return &GrantManagementResponse{
		StatusCode: http.StatusOK,
		// ASVS v5.0.0-15.3.1: Only the members which the specification defines are returned, and not the stored grant.
		Body: &GrantManagementResponseBody{
			Scopes:               grantScopesWithoutAudience(grant.Permissions.Scopes),
			Claims:               grant.Permissions.Claims,
			AuthorizationDetails: grant.Permissions.AuthorizationDetails,
			CreatedAt:            unixOrZero(grant.CreatedAt),
			LastUpdatedAt:        unixOrZero(grant.UpdatedAt),
			ExpiresAt:            unixOrZero(grant.ExpiresAt),
			UpdatedBy:            grant.UpdatedBy,
		},
	}, nil
}

// RevokeGrant revokes the refresh tokens and access tokens issued under the grant and then deletes it, whether or
// not it has expired. It returns ErrNotFound when there is no such grant. The grant is marked as revoked first, so it
// is of no further use when a later step fails, and revoking it again resumes the revocation.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
func (f *Fosite) RevokeGrant(ctx context.Context, id string) (err error) {
	var storage GrantManagementStorage

	if _, storage, err = f.grantManagement(ctx); err != nil {
		return err
	}

	return revokeGrant(ctx, GetClock(ctx, f.Config), storage, id)
}

func getGrant(ctx context.Context, storage GrantManagementStorage, id string) (grant *Grant, err error) {
	if grant, err = storage.GetGrant(ctx, id); errors.Is(err, ErrNotFound) {
		return nil, errorsx.WithStack(ErrNotFound.WithWrap(err).WithDebug("The grant does not exist."))
	} else if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if grant == nil {
		return nil, errorsx.WithStack(ErrNotFound.WithDebug("The grant does not exist."))
	}

	return grant, nil
}

func revokeGrant(ctx context.Context, clock Clock, storage GrantManagementStorage, id string) (err error) {
	var grant *Grant

	// ASVS v5.0.0-10.4.9, v5.0.0-7.4.1: The grant is marked as revoked first, so it can not issue more tokens.
	if grant, err = markGrantRevoked(ctx, clock, storage, id); err != nil {
		return grantNotDeleted(err)
	}

	// ASVS v5.0.0-2.3.3: The revocation is completed when the caller cancels the request.
	ctx = context.WithoutCancel(ctx)

	// ASVS v5.0.0-10.4.9: The tokens of the grant are revoked with it.
	if err = revokeGrantRequests(ctx, storage, appendDistinct(grant.RequestIDs(), grant.PendingRequestIDs)); err != nil {
		return err
	}

	if err = storage.DeleteGrant(ctx, id); err != nil && !errors.Is(err, ErrNotFound) {
		return grantNotDeleted(err)
	}

	return nil
}

func markGrantRevoked(ctx context.Context, clock Clock, storage GrantManagementStorage, id string) (grant *Grant, err error) {
	grant, err = ModifyGrant(ctx, clock, storage, id, func(grant *Grant) (changed bool, err error) {
		grant.RevokedAt = clock.NowUTC()

		return true, nil
	})

	if !errors.Is(err, ErrNotFound) {
		return grant, err
	}

	// A revocation which failed part way is resumed from the grant it left.
	if revoked, gerr := storage.GetGrant(ctx, id); gerr != nil {
		return nil, gerr
	} else if revoked != nil && !revoked.RevokedAt.IsZero() {
		return revoked, nil
	}

	return nil, err
}

func revokeGrantRequests(ctx context.Context, storage GrantManagementStorage, requestIDs []string) (err error) {
	for _, requestID := range requestIDs {
		if err = grantTokensRevoked(storage.RevokeRefreshToken(ctx, requestID)); err != nil {
			return err
		}

		if err = grantTokensRevoked(storage.RevokeAccessToken(ctx, requestID)); err != nil {
			return err
		}
	}

	return nil
}

func grantNotDeleted(err error) error {
	if errors.Is(err, ErrNotFound) {
		return errorsx.WithStack(ErrNotFound.WithWrap(err).WithDebug("The grant does not exist."))
	}

	return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
}

func grantTokensRevoked(err error) error {
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInactiveToken) {
		return nil
	}

	return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
}

func grantScopesWithoutAudience(scopes []GrantScope) (bare []GrantScope) {
	for _, scope := range scopes {
		if scope.Scope != "" || len(scope.Resource) != 0 {
			bare = append(bare, GrantScope{Scope: scope.Scope, Resource: scope.Resource})
		}
	}

	return bare
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}

	return t.Unix()
}
