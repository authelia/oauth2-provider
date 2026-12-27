// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package grantmgmt

import (
	"context"
	"errors"
	"slices"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// BindAccessRequest checks the grant recorded on the session when an authorization code, an OpenID Connect CIBA
// authentication request or a refresh token is redeemed, and writes nothing. It is oauth2.ErrInvalidGrant when the
// grant the actions 'merge' and 'replace' apply to no longer exists, has expired, or is no longer one the resource
// owner consented to for the client, when the action 'merge' was authorized before permissions were removed from the
// grant, and when the grant a refresh token was issued under no longer exists, has expired, or was since merged or
// replaced by another authorization.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
func (h *Handler) BindAccessRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if request.GetGrantTypes().ExactOne(consts.GrantTypeRefreshToken) {
		return h.validateRefresh(ctx, request)
	}

	_, _, err = h.resolve(ctx, request)

	return err
}

// CommitAccessRequest writes the grant recorded on the session once the token request has passed every check before
// issuance. The action 'create' stores a new grant. The action 'merge' adds the permissions recorded on the session to
// those of the grant and the action 'replace' sets them, both revoke the refresh tokens issued under the grant, and
// the action 'replace' revokes the access tokens too. The grant is updated first, and keeps the requests whose tokens
// have yet to be revoked. A repeated request does not change the grant again, and finishes the revocation. The action
// 'merge' is refused when permissions were removed from the grant after the authorization, and the action 'replace' when
// the grant already reflects a later approval or removal.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.5
func (h *Handler) CommitAccessRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	var (
		session oauth2.GrantManagementSession
		grant   *oauth2.Grant
	)

	if session, grant, err = h.resolve(ctx, request); err != nil || session == nil {
		return err
	}

	switch {
	case grant == nil:
		return h.createGrant(ctx, request, session)
	case session.GetGrantManagementAction() == oauth2.GrantManagementActionReplace:
		return h.replaceGrant(ctx, request, grant.ID, session)
	default:
		return h.mergeGrant(ctx, request, grant.ID, session)
	}
}

func (h *Handler) validateRefresh(ctx context.Context, request oauth2.AccessRequester) (err error) {
	id := h.recordedGrantID(ctx, request)
	if id == "" {
		return nil
	}

	var grant *oauth2.Grant

	if grant, err = h.issuedUnder(ctx, id, request.GetID(), true); err != nil {
		return err
	}

	if grant == nil {
		return errGrantUnavailable("The grant does not exist, has expired, or its refresh tokens were invalidated.")
	}

	return nil
}

func (h *Handler) recordedGrantID(ctx context.Context, request oauth2.AccessRequester) (id string) {
	if h.config(ctx) == nil {
		return ""
	}

	session, ok := request.GetSession().(oauth2.GrantManagementSession)
	if !ok {
		return ""
	}

	return session.GetGrantID()
}

// issuedUnder returns the grant when it is active and includes the request ID, whose refresh tokens must
// be of use if refresh is true, and otherwise nil.
func (h *Handler) issuedUnder(ctx context.Context, id, requestID string, refresh bool) (grant *oauth2.Grant, err error) {
	if h.Storage == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The grant management handler has no storage."))
	}

	switch grant, err = h.Storage.GetGrant(ctx, id); {
	case errors.Is(err, oauth2.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	// ASVS v5.0.0-7.4.1, v5.0.0-8.3.2: revocation must take effect at once, so no token is issued from a grant which
	// was revoked, expired or no longer includes the request.
	case !grant.IsActive(oauth2.GetClock(ctx, h.Config).NowUTC()), !grant.HasRequest(requestID), refresh && !grant.CanRefresh(requestID):
		return nil, nil
	}

	return grant, nil
}

func (h *Handler) resolve(ctx context.Context, request oauth2.AccessRequester) (session oauth2.GrantManagementSession, grant *oauth2.Grant, err error) {
	if h.config(ctx) == nil {
		return nil, nil, nil
	}

	if types := request.GetGrantTypes(); !types.ExactOne(consts.GrantTypeAuthorizationCode) && !types.ExactOne(consts.GrantTypeOpenIDCIBA) {
		return nil, nil, nil
	}

	var ok bool

	if session, ok = request.GetSession().(oauth2.GrantManagementSession); !ok {
		return nil, nil, nil
	}

	action := session.GetGrantManagementAction()
	if action == "" {
		return nil, nil, nil
	}

	if h.Storage == nil {
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The grant management handler has no storage."))
	}

	if session.GetGrantID() == "" || session.GetGrantPermissions() == nil {
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session records a grant management action without the grant it applies to."))
	}

	switch action {
	case oauth2.GrantManagementActionCreate:
		if request.GetSession().GetSubject() == "" {
			return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session records no resource owner to create the grant for."))
		}

		return session, nil, nil
	case oauth2.GrantManagementActionMerge, oauth2.GrantManagementActionReplace:
	default:
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The session records the unknown grant management action '%s'.", action))
	}

	if grant, err = h.resolveExisting(ctx, request, session); err != nil {
		return nil, nil, err
	}

	return session, grant, nil
}

func (h *Handler) resolveExisting(ctx context.Context, request oauth2.AccessRequester, session oauth2.GrantManagementSession) (grant *oauth2.Grant, err error) {
	if grant, err = h.getGrant(ctx, request.GetClient(), session.GetGrantID()); err == nil {
		err = validateSubject(grant, request.GetSession())
	}

	switch {
	case errors.Is(err, oauth2.ErrInvalidGrantID):
		return nil, errGrantUnavailable(oauth2.ErrorToDebugRFC6749Error(err).Error())
	case err != nil:
		return nil, err
	}

	if err = validateCurrent(grant, request.GetID(), session, oauth2.GetClock(ctx, h.Config).NowUTC()); err != nil {
		return nil, err
	}

	return grant, nil
}

// validateCurrent returns an error if the grant has expired, or has since changed so the authorization no longer applies.
// A merge depends on the permissions it was approved to add to, so it is refused once any were removed. A replace does
// not depend on them, so only a later approval or RemovePermissions takes precedence over it, and not the permissions a
// merge dropped as the client may no longer request them. A request the grant already
// includes has been applied, and is not refused for what it changed itself.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
func validateCurrent(grant *oauth2.Grant, requestID string, session oauth2.GrantManagementSession, now time.Time) (err error) {
	switch {
	// ASVS v5.0.0-7.4.1, v5.0.0-8.3.2: revocation must take effect at once, so an authorization cannot be applied to a
	// grant which has since ended.
	case !grant.IsActive(now):
		return errGrantUnavailable("The grant has expired or is revoked.")
	case grant.HasRequest(requestID):
		return nil
	case session.GetGrantManagementAction() == oauth2.GrantManagementActionReplace:
		// ASVS v5.0.0-15.4.2: state must not change between check and use, so a replacement approved before the latest
		// change of the grant is refused.
		if !session.GetGrantApprovedAt().After(grant.ApprovedAt) {
			return errGrantUnavailable("The grant reflects an approval or removal of permissions later than the authorization to replace it.")
		}
	// ASVS v5.0.0-15.4.2: state must not change between check and use, so a merge is refused when permissions were
	// removed after it was approved.
	case grant.Generation != session.GetGrantGeneration():
		return errGrantUnavailable("Permissions were removed from the grant after the authorization to merge with it.")
	}

	return nil
}

// PopulateBoundTokenEndpointResponse adds the 'grant_id' recorded on the session to the token response of the
// authorization code, OpenID Connect CIBA and refresh token grants, when the session also records the action the
// grant was authorized with. The tokens of those grants and of the token exchange grant have been written by now, so
// when the grant was revoked or replaced while they were being issued, or was merged and a refresh token was issued,
// they are revoked and the request is refused with oauth2.ErrInvalidGrant, or with oauth2.ErrInvalidRequest for a
// token exchange. A new grant is recorded as claimed.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.5
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6.1
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
func (h *Handler) PopulateBoundTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	types := request.GetGrantTypes()

	exchange, refresh := types.ExactOne(consts.GrantTypeOAuthTokenExchange), types.ExactOne(consts.GrantTypeRefreshToken)

	approval := types.ExactOne(consts.GrantTypeAuthorizationCode) || types.ExactOne(consts.GrantTypeOpenIDCIBA)

	if !approval && !exchange && !refresh {
		return nil
	}

	id := h.recordedGrantID(ctx, request)
	if id == "" {
		return nil
	}

	var grant *oauth2.Grant

	refreshable := refresh || hasRefreshToken(response)

	if grant, err = h.issuedUnder(ctx, id, request.GetID(), refreshable); err != nil {
		return err
	}

	if approval && grant != nil && grant.ClaimedAt.IsZero() {
		if grant, err = h.claimGrant(ctx, id, request.GetID(), refreshable); err != nil {
			return err
		}
	}

	// ASVS v5.0.0-15.4.2: state must not change between check and use, so the grant is looked up again after issuance
	// and the new tokens are revoked when it has ended.
	if grant == nil {
		return h.refuseIssued(ctx, request, exchange)
	}

	if !exchange {
		setGrantID(request, response, id)
	}

	return nil
}

func setGrantID(request oauth2.AccessRequester, response oauth2.AccessResponder, id string) {
	if session, ok := request.GetSession().(oauth2.GrantManagementSession); ok && session.GetGrantManagementAction() != "" {
		response.SetExtra(consts.AccessResponseGrantID, id)
	}
}

func (h *Handler) refuseIssued(ctx context.Context, request oauth2.AccessRequester, exchange bool) (err error) {
	if err = h.revokeRequests(context.WithoutCancel(ctx), []string{request.GetID()}, true); err != nil {
		return err
	}

	const debug = "The grant was revoked, replaced or merged while the tokens were being issued."

	// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.2
	if exchange {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The grant the subject token was issued under is no longer available.").WithDebug(debug))
	}

	return errGrantUnavailable(debug)
}

func hasRefreshToken(response oauth2.AccessResponder) bool {
	if response.GetExtra(consts.FormParameterIssuedTokenType) == consts.TokenTypeRFC8693RefreshToken {
		return true
	}

	token, ok := response.GetExtra(consts.AccessResponseRefreshToken).(string)

	return ok && token != ""
}

// claimGrant records that the tokens of a new grant were issued, and returns nil if the grant is gone, or if refresh is
// true and a merge has invalidated the refresh tokens of the request.
func (h *Handler) claimGrant(ctx context.Context, id, requestID string, refresh bool) (grant *oauth2.Grant, err error) {
	grant, err = h.modifyGrant(ctx, id, func(grant *oauth2.Grant) (changed bool, err error) {
		if !grant.HasRequest(requestID) || (refresh && !grant.CanRefresh(requestID)) {
			return false, errGrantUnavailable("The grant no longer includes the request, or its refresh tokens were invalidated.")
		}

		if !grant.ClaimedAt.IsZero() {
			return false, nil
		}

		grant.ClaimedAt = oauth2.GetClock(ctx, h.Config).NowUTC()

		return true, nil
	})

	if errors.Is(err, oauth2.ErrInvalidGrant) {
		return nil, nil
	}

	return grant, err
}

func (h *Handler) createGrant(ctx context.Context, request oauth2.AccessRequester, session oauth2.GrantManagementSession) (err error) {
	id, now := session.GetGrantID(), oauth2.GetClock(ctx, h.Config).NowUTC()

	grant := &oauth2.Grant{
		ID:          id,
		ClientID:    request.GetClient().GetID(),
		Subject:     request.GetSession().GetSubject(),
		Permissions: *session.GetGrantPermissions().Clone(),
		ApprovedAt:  session.GetGrantApprovedAt(),
		CreatedAt:   now,
		UpdatedAt:   now,
		UpdatedBy:   oauth2.GrantUpdatedByClient,
		Requests:    []oauth2.GrantRequest{{ID: request.GetID(), Refreshable: true}},
	}

	if err = h.Storage.CreateGrant(ctx, grant); err == nil {
		return nil
	}

	if existing, gerr := h.Storage.GetGrant(ctx, id); gerr == nil && existing != nil && existing.ClientID == grant.ClientID && existing.Subject == grant.Subject && existing.RevokedAt.IsZero() && existing.HasRequest(request.GetID()) {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
}

func (h *Handler) mergeGrant(ctx context.Context, request oauth2.AccessRequester, id string, session oauth2.GrantManagementSession) (err error) {
	current := request.GetID()
	clock := oauth2.GetClock(ctx, h.Config)

	var grant *oauth2.Grant

	// ASVS v5.0.0-15.4.2, v5.0.0-2.3.4: a check and the change which depends on it must be atomic, so the grant is
	// validated and updated as one versioned write which is retried on conflict.
	if grant, err = h.modifyGrant(ctx, id, func(grant *oauth2.Grant) (changed bool, err error) {
		if err = validateCurrent(grant, current, session, clock.NowUTC()); err != nil || grant.HasRequest(current) {
			return false, err
		}

		allowed, removed := h.allowedPermissions(ctx, request.GetClient(), &grant.Permissions)

		if removed {
			grant.Generation++
		}

		grant.Permissions = *allowed.Merge(session.GetGrantPermissions())

		if at := session.GetGrantApprovedAt(); at.After(grant.ApprovedAt) {
			grant.ApprovedAt = at
		}

		// ASVS v5.0.0-8.3.2: authorization changes must apply at once, so earlier requests can no longer be refreshed
		// with the permissions they had.
		for i := range grant.Requests {
			grant.Requests[i].Refreshable = false
		}

		grant.AddRequest(oauth2.GrantRequest{ID: current, Refreshable: true})

		updatedByClient(grant, clock.NowUTC())

		return true, nil
	}); err != nil {
		return err
	}

	var merged []string

	for _, r := range grant.Requests {
		if !r.Refreshable {
			merged = append(merged, r.ID)
		}
	}

	if err = h.revokeRequests(context.WithoutCancel(ctx), merged, false); err != nil {
		return err
	}

	return h.revokePending(ctx, grant)
}

func (h *Handler) replaceGrant(ctx context.Context, request oauth2.AccessRequester, id string, session oauth2.GrantManagementSession) (err error) {
	current := request.GetID()
	clock := oauth2.GetClock(ctx, h.Config)

	var grant *oauth2.Grant

	// ASVS v5.0.0-15.4.2, v5.0.0-2.3.4: a check and the change which depends on it must be atomic, so the grant is
	// validated and replaced as one versioned write which is retried on conflict.
	if grant, err = h.modifyGrant(ctx, id, func(grant *oauth2.Grant) (changed bool, err error) {
		if err = validateCurrent(grant, current, session, clock.NowUTC()); err != nil || grant.HasRequest(current) {
			return false, err
		}

		for _, requestID := range grant.RequestIDs() {
			if !slices.Contains(grant.PendingRequestIDs, requestID) {
				grant.PendingRequestIDs = append(grant.PendingRequestIDs, requestID)
			}
		}

		grant.Requests = []oauth2.GrantRequest{{ID: current, Refreshable: true}}
		grant.Permissions = *session.GetGrantPermissions().Clone()
		grant.Generation++
		grant.ApprovedAt = session.GetGrantApprovedAt()

		updatedByClient(grant, clock.NowUTC())

		return true, nil
	}); err != nil {
		return err
	}

	return h.revokePending(ctx, grant)
}

// revokePending revokes every token of the requests a replace removed from the grant, including one which failed part
// way.
func (h *Handler) revokePending(ctx context.Context, grant *oauth2.Grant) (err error) {
	if len(grant.PendingRequestIDs) == 0 {
		return nil
	}

	ctx = context.WithoutCancel(ctx)

	prior := grant.PendingRequestIDs

	// ASVS v5.0.0-8.3.2: authorization changes must apply at once, so the tokens issued under the replaced permissions
	// are revoked.
	if err = h.revokeRequests(ctx, prior, true); err != nil {
		return err
	}

	_, err = h.modifyGrant(ctx, grant.ID, func(grant *oauth2.Grant) (changed bool, err error) {
		grant.PendingRequestIDs = without(grant.PendingRequestIDs, prior...)

		return true, nil
	})

	return err
}

func (h *Handler) modifyGrant(ctx context.Context, id string, modify func(grant *oauth2.Grant) (changed bool, err error)) (grant *oauth2.Grant, err error) {
	grant, err = oauth2.ModifyGrant(ctx, oauth2.GetClock(ctx, h.Config), h.Storage, id, modify)

	switch {
	case err == nil:
		return grant, nil
	case errors.Is(err, oauth2.ErrInvalidGrant):
		return nil, err
	case errors.Is(err, oauth2.ErrNotFound):
		return nil, errGrantUnavailable("The grant does not exist.")
	default:
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}
}

func (h *Handler) revokeRequests(ctx context.Context, ids []string, access bool) (err error) {
	for _, id := range ids {
		if err = revoked(h.Storage.RevokeRefreshToken(ctx, id)); err != nil {
			return err
		}

		if !access {
			continue
		}

		if err = revoked(h.Storage.RevokeAccessToken(ctx, id)); err != nil {
			return err
		}
	}

	return nil
}

func updatedByClient(grant *oauth2.Grant, now time.Time) {
	grant.UpdatedAt = now
	grant.UpdatedBy = oauth2.GrantUpdatedByClient
}

func without(ids []string, excluded ...string) (kept []string) {
	for _, id := range ids {
		if !slices.Contains(excluded, id) {
			kept = append(kept, id)
		}
	}

	return kept
}

func errGrantUnavailable(debug string) error {
	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The grant the authorization applies to is no longer available.").WithDebug(debug))
}

func revoked(err error) error {
	if err == nil || errors.Is(err, oauth2.ErrNotFound) || errors.Is(err, oauth2.ErrInactiveToken) {
		return nil
	}

	return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
}
