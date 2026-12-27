// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package grantmgmt

import (
	"context"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// BindAuthorizeRequest binds the authorization request to a grant. It applies the checks of ValidateAuthorizeRequest
// and requires a grant named by 'grant_id' to be one the resource owner of the session consented to. The action 'merge'
// grants the permissions of the grant on the request, so the refresh token is bound to the union and an access token is
// issued for the scopes of it which were approved for its targets. A scope, audience, resource or authorization details
// type the client is no longer allowed is dropped from the resulting grant. The scopes 'openid', when the request did
// not request it, and 'bound_key', when the request was not granted it, stay in the resulting grant but are not
// granted. The session records the 'grant_id', which is new for the action 'create', the action, and the
// permissions of the resulting grant.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.4
func (h *Handler) BindAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	responseTypes := request.GetResponseTypes()
	if responseTypes == nil {
		responseTypes = oauth2.Arguments{}
	}

	var (
		action oauth2.GrantManagementAction
		grant  *oauth2.Grant
	)

	if action, grant, err = h.validateRequest(ctx, request.GetClient(), request.GetRequestForm(), responseTypes); err != nil {
		return err
	}

	session, ok := request.GetSession().(oauth2.GrantManagementSession)

	if action == "" {
		if ok {
			clearGrant(session)
		}

		return nil
	}

	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session does not support grant management."))
	}

	// ASVS v5.0.0-8.2.2: access to a specific object must be authorized, so a grant can only be changed when it belongs
	// to the authenticated user.
	if err = validateSubject(grant, request.GetSession()); err != nil {
		return err
	}

	return h.applyGrant(ctx, request, session, action, grant)
}

func (h *Handler) applyGrant(ctx context.Context, request oauth2.Requester, session oauth2.GrantManagementSession, action oauth2.GrantManagementAction, grant *oauth2.Grant) (err error) {
	if action != oauth2.GrantManagementActionCreate && grant == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The grant management action '%s' requires a grant.", action))
	}

	snapshot := permissionsFromRequest(request)

	var id string

	switch action {
	case oauth2.GrantManagementActionCreate:
		if request.GetSession().GetSubject() == "" {
			return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session records no resource owner to create the grant for."))
		}

		// ASVS v5.0.0-11.5.1: non-guessable identifiers need 128 bits from a CSPRNG, which is how the grant ID is
		// generated.
		if id, err = oauth2.NewGrantID(); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}
	case oauth2.GrantManagementActionMerge:
		id = grant.ID

		permissions, _ := h.allowedPermissions(ctx, request.GetClient(), &grant.Permissions)

		grantPermissions(request, permissions)

		snapshot = permissions.Merge(snapshot)
	default:
		id = grant.ID
	}

	session.SetGrantID(id)
	session.SetGrantManagementAction(action)
	session.SetGrantPermissions(snapshot)
	session.SetGrantApprovedAt(oauth2.GrantApprovalTime(oauth2.GetClock(ctx, h.Config)))
	session.SetGrantGeneration(0)

	if grant != nil {
		session.SetGrantGeneration(grant.Generation)
	}

	return nil
}

func clearGrant(session oauth2.GrantManagementSession) {
	session.SetGrantID("")
	session.SetGrantManagementAction("")
	session.SetGrantPermissions(nil)
	session.SetGrantGeneration(0)
	session.SetGrantApprovedAt(time.Time{})
}

func validateSubject(grant *oauth2.Grant, session oauth2.Session) (err error) {
	if grant == nil {
		return nil
	}

	// ASVS v5.0.0-8.2.2: access to a specific object must be authorized, so the subject of the session must be the
	// owner of the grant.
	if subject := session.GetSubject(); subject == "" || subject != grant.Subject {
		return errorsx.WithStack(oauth2.ErrInvalidGrantID.WithDebug("The grant was not consented to by the resource owner of the request."))
	}

	return nil
}

// allowedPermissions returns the permissions the client may still request, and whether any of them were removed.
func (h *Handler) allowedPermissions(ctx context.Context, client oauth2.Client, permissions *oauth2.GrantPermissions) (allowed *oauth2.GrantPermissions, removed bool) {
	allowed = permissions.Clone()

	scopes, audience, resource := oauth2.GetScopeStrategy(ctx, h.Config, client), oauth2.GetAudienceStrategy(ctx, h.Config, client), oauth2.GetResourceStrategy(ctx, h.Config, client)

	// refused records that a value is removed when it is refused.
	refused := func(refuse bool) bool {
		removed = removed || refuse

		return refuse
	}

	allowed.Scopes = nil

	// ASVS v5.0.0-10.4.11, v5.0.0-8.3.2: a client must only hold the scopes it needs and changes must apply at once, so
	// stored permissions the client may no longer request are dropped.
	for _, entry := range permissions.Clone().Scopes {
		values := slices.DeleteFunc(strings.Fields(entry.Scope), func(value string) bool {
			return refused(!scopes(client.GetScopes(), value))
		})

		kept := oauth2.GrantScope{
			Scope: strings.Join(values, " "),
			Resource: grantedValues(slices.DeleteFunc(entry.Resource, func(value string) bool {
				return refused(resource(client.GetResource(), []string{value}) != nil)
			})),
			Audience: grantedValues(slices.DeleteFunc(entry.Audience, func(value string) bool {
				return refused(audience(client.GetAudience(), []string{value}) != nil)
			})),
		}

		// An entry which loses every target is dropped, as without one its scopes would not be limited to a target.
		if kept.HasTarget() != entry.HasTarget() || (len(values) == 0 && (strings.TrimSpace(entry.Scope) != "" || !kept.HasTarget())) {
			continue
		}

		allowed.Scopes = append(allowed.Scopes, kept)
	}

	allowed.AuthorizationDetails = slices.DeleteFunc(allowed.AuthorizationDetails, func(detail oauth2.AuthorizationDetail) bool {
		return refused(oauth2.ValidateAuthorizationDetailsTypes(ctx, h.Config, client, oauth2.AuthorizationDetails{detail}) != nil)
	})

	if len(allowed.AuthorizationDetails) == 0 {
		allowed.AuthorizationDetails = nil
	}

	return allowed, removed
}

func grantPermissions(request oauth2.Requester, permissions *oauth2.GrantPermissions) {
	for _, scope := range permissions.ScopeValues() {
		if scope == consts.ScopeOpenID && !request.GetRequestedScopes().Has(scope) {
			continue
		}

		// The session records whether ID Tokens are key bound from the scopes granted on the request itself.
		//
		// See: https://openid.net/specs/openid-connect-key-binding-1_0.html#section-3.1
		if scope == consts.ScopeBoundKey {
			continue
		}

		if !request.GetGrantedScopes().Has(scope) {
			request.GrantScope(scope)
		}
	}

	for _, audience := range permissions.AudienceValues() {
		if !request.GetGrantedAudience().Has(audience) {
			request.GrantAudience(audience)
		}
	}

	for _, resource := range permissions.ResourceValues() {
		if !request.GetGrantedResource().Has(resource) {
			request.GrantResource(resource)
		}
	}

	if len(permissions.AuthorizationDetails) == 0 {
		return
	}

	granted := &oauth2.GrantPermissions{AuthorizationDetails: request.GetGrantedAuthorizationDetails()}

	request.SetGrantedAuthorizationDetails(granted.Merge(&oauth2.GrantPermissions{AuthorizationDetails: permissions.AuthorizationDetails}).AuthorizationDetails)
}

func permissionsFromRequest(request oauth2.Requester) *oauth2.GrantPermissions {
	permissions := &oauth2.GrantPermissions{
		AuthorizationDetails: request.GetGrantedAuthorizationDetails().Clone(),
	}

	// An object of the 'scopes' member may contain either field, so a resource granted without a scope is recorded.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
	if entry := (oauth2.GrantScope{
		Scope:    strings.Join(request.GetGrantedScopes(), " "),
		Resource: grantedValues(request.GetGrantedResource()),
		Audience: grantedValues(request.GetGrantedAudience()),
	}); entry.Scope != "" || entry.HasTarget() {
		permissions.Scopes = []oauth2.GrantScope{entry}
	}

	if r, ok := request.(oauth2.ClaimsRequester); ok {
		if claims := r.GetClaims(); claims != nil {
			for name := range claims.UserInfo {
				permissions.Claims = append(permissions.Claims, name)
			}

			for name := range claims.IDToken {
				permissions.Claims = append(permissions.Claims, name)
			}

			slices.Sort(permissions.Claims)

			permissions.Claims = slices.Compact(permissions.Claims)
		}
	}

	return permissions
}

func grantedValues(granted oauth2.Arguments) []string {
	if len(granted) == 0 {
		return nil
	}

	return slices.Clone([]string(granted))
}
