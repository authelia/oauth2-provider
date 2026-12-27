// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"slices"

	"authelia.com/provider/oauth2/x/errorsx"
)

// GrantedRestorer is implemented by a Requester whose granted values can be replaced, which restores them when an
// approval fails after it granted the permissions of a grant it merges with. A requester which merges a grant must
// implement it.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
type GrantedRestorer interface {
	// RestoreGranted replaces the granted scopes, audience, resources and authorization details.
	RestoreGranted(scopes, audience, resources Arguments, details AuthorizationDetails)
}

type grantedValues struct {
	scopes, audience, resources Arguments
	details                     AuthorizationDetails
}

func newGrantedValues(request Requester) (granted grantedValues) {
	return grantedValues{
		scopes:    slices.Clone(request.GetGrantedScopes()),
		audience:  slices.Clone(request.GetGrantedAudience()),
		resources: slices.Clone(request.GetGrantedResource()),
		details:   request.GetGrantedAuthorizationDetails().Clone(),
	}
}

func (g grantedValues) restore(request Requester) {
	// ASVS v5.0.0-2.3.3: an operation must succeed entirely or be rolled back; the values granted before the failure
	// are put back.
	if r, ok := request.(GrantedRestorer); ok {
		r.RestoreGranted(g.scopes, g.audience, g.resources, g.details)
	}
}

// validateGrantMergeRestorable requires a request whose approval merges a grant, which grants more than was approved,
// to be able to undo that when the approval fails, as a retry would otherwise take all of it as approved.
func validateGrantMergeRestorable(request Requester, session Session) (err error) {
	s, ok := session.(GrantManagementSession)
	if !ok || s.GetGrantManagementAction() != GrantManagementActionMerge {
		return nil
	}

	// ASVS v5.0.0-16.5.3: fail securely; a request whose granted values could not be rolled back is refused.
	if _, ok = request.(GrantedRestorer); !ok {
		return errorsx.WithStack(ErrServerError.WithDebug("The request merges a grant but does not implement GrantedRestorer."))
	}

	return nil
}
