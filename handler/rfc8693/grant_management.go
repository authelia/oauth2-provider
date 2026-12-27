// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"
)

// propagateGrant records the request under the grant its subject token was issued under, which must still include the
// request of the subject token. The issued sessions record the grant, and the permissions the refresh tokens remain
// bound to.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
func propagateGrant(ctx context.Context, config, store any, request oauth2.AccessRequester, issued ...oauth2.Session) (err error) {
	subject := subjectTokenRequester(request)
	if subject == nil {
		return nil
	}

	id, storage := subjectGrant(ctx, config, store, subject.GetSession())
	if storage == nil {
		return nil
	}

	for _, session := range issued {
		if _, ok := session.(oauth2.GrantManagementSession); !ok {
			return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The subject token was issued under a grant but the session of the token exchange cannot record it."))
		}
	}

	refresh := isRefreshTokenSubject(request)
	clock := oauth2.GetClock(ctx, config)

	_, err = oauth2.ModifyGrant(ctx, clock, storage, id, func(grant *oauth2.Grant) (changed bool, err error) {
		if err = validateSubjectGrant(grant, subject.GetID(), refresh, clock.NowUTC()); err != nil {
			return false, err
		}

		if grant.HasRequest(request.GetID()) {
			return false, nil
		}

		// A refresh token is only issued for the request ID of a refresh token 'subject_token', which the grant includes,
		// so any other request is of no use to the grant once its access token expires.
		grant.AddRequest(oauth2.GrantRequest{ID: request.GetID(), ExpiresAt: request.GetSession().GetExpiresAt(oauth2.AccessToken)})

		return true, nil
	})

	if err = errSubjectGrant(err); err != nil {
		return err
	}

	for _, session := range issued {
		recordGrant(session, id, subject.GetSession())
	}

	return nil
}

// validateRefreshTokenGrant returns an error if the refresh token was issued under a grant which is gone, or which has
// since been merged or replaced by another authorization.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
func validateRefreshTokenGrant(ctx context.Context, config, store any, original oauth2.Requester) (err error) {
	id, storage := subjectGrant(ctx, config, store, original.GetSession())
	if storage == nil {
		return nil
	}

	var grant *oauth2.Grant

	if grant, err = storage.GetGrant(ctx, id); err != nil {
		return errSubjectGrant(err)
	}

	return validateSubjectGrant(grant, original.GetID(), true, oauth2.GetClock(ctx, config).NowUTC())
}

func validateSubjectGrant(grant *oauth2.Grant, requestID string, refresh bool, now time.Time) (err error) {
	switch {
	// ASVS v5.0.0-7.4.1: A terminated session can not be used again. A token of a grant which was revoked or has
	// expired is refused.
	case !grant.IsActive(now):
		return errGrantGone("The grant has expired or does not exist.")
	case !grant.HasRequest(requestID):
		return errGrantGone("The grant no longer includes the request the token was issued for.")
	case refresh && !grant.CanRefresh(requestID):
		return errGrantGone("The refresh tokens of the request were invalidated by a merge of the grant.")
	}

	return nil
}

func errSubjectGrant(err error) error {
	switch {
	case err == nil, errors.Is(err, oauth2.ErrInvalidRequest):
		return err
	case errors.Is(err, oauth2.ErrNotFound):
		return errGrantGone("The grant does not exist.")
	default:
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}
}

// validateRefreshTokenTargetScope returns an error if the request names a scope which was not approved for every
// audience and resource.
//
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
func validateRefreshTokenTargetScope(ctx context.Context, config oauth2.AudienceResourceStrategyProvider, request oauth2.AccessRequester, original oauth2.Requester, audience, resource oauth2.Arguments) (err error) {
	var scopes oauth2.Arguments

	if scopes, err = oauth2.RestrictScopesToTargets(ctx, config, request.GetClient(), original.GetSession(), request.GetRequestedScopes(), audience, resource); err != nil {
		return err
	}

	for _, scope := range request.GetRequestedScopes() {
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. A scope must have been approved for
		// every target requested.
		if !scopes.Has(scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The scope '%s' was not approved for every requested target.", scope))
		}
	}

	return nil
}

func subjectGrant(ctx context.Context, config, store any, subject oauth2.Session) (id string, storage oauth2.GrantManagementStorage) {
	source, ok := subject.(oauth2.GrantManagementSession)
	if !ok || source.GetGrantID() == "" {
		return "", nil
	}

	if storage, ok = store.(oauth2.GrantManagementStorage); !ok || !oauth2.IsGrantManagementEnabled(ctx, config) {
		return "", nil
	}

	return source.GetGrantID(), storage
}

func recordGrant(session oauth2.Session, id string, subject oauth2.Session) {
	target, ok := session.(oauth2.GrantManagementSession)
	if !ok {
		return
	}

	target.SetGrantID(id)
	target.SetGrantManagementAction("")
	target.SetGrantPermissions(nil)
	target.SetGrantGeneration(0)
	target.SetGrantApprovedAt(time.Time{})

	if source, ok := subject.(oauth2.GrantManagementSession); ok {
		target.SetGrantPermissions(source.GetGrantPermissions().Clone())
	}
}

func subjectTokenRequester(request oauth2.Requester) oauth2.Requester {
	session, ok := request.GetSession().(Session)
	if !ok {
		return nil
	}

	return session.GetSubjectRequester()
}

// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.2
func errGrantGone(debug string) error {
	return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The grant the token was issued under is no longer available.").WithDebug(debug))
}
