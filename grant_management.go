// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// GrantManagementAction is a 'grant_management_action' authorization request parameter value or a Grant Management
// API action.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
type GrantManagementAction string

const (
	// GrantManagementActionCreate requests a new grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionCreate GrantManagementAction = consts.GrantManagementActionCreate

	// GrantManagementActionMerge requests the consented permissions be added to an existing grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionMerge GrantManagementAction = consts.GrantManagementActionMerge

	// GrantManagementActionReplace requests the consented permissions replace those of an existing grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	GrantManagementActionReplace GrantManagementAction = consts.GrantManagementActionReplace

	// GrantManagementActionQuery is the Grant Management API action which queries the status of a grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
	GrantManagementActionQuery GrantManagementAction = consts.GrantManagementActionQuery

	// GrantManagementActionRevoke is the Grant Management API action which revokes a grant.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.5
	GrantManagementActionRevoke GrantManagementAction = consts.GrantManagementActionRevoke
)

const (
	// GrantUpdatedByClient is the Grant UpdatedBy value of a grant last updated by a request of the client.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
	GrantUpdatedByClient = consts.GrantUpdatedByClient

	// GrantUpdatedByAuthorizationServer is the Grant UpdatedBy value of a grant last updated by the authorization
	// server.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
	GrantUpdatedByAuthorizationServer = consts.GrantUpdatedByAuthorizationServer
)

// GrantManagementConfig is the grant management configuration of the authorization server.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
type GrantManagementConfig struct {
	// Actions is the supported actions, advertised as 'grant_management_actions_supported'.
	Actions []GrantManagementAction

	// Endpoint is the URL of the Grant Management API, advertised as 'grant_management_endpoint'.
	Endpoint string

	// ActionRequired is true if every authorization request must carry a 'grant_management_action', advertised as
	// 'grant_management_action_required'.
	ActionRequired bool

	// Audience is the audience an access token must carry at the Grant Management API. Empty means the issuer.
	Audience string
}

// Supports returns true if the action is one of the supported actions.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
func (c *GrantManagementConfig) Supports(action GrantManagementAction) bool {
	return c != nil && slices.Contains(c.Actions, action)
}

// GrantScope is a space delimited list of scope values of a grant, and the resources and audience they were approved
// for. The scope values are not limited to a target when it has neither. The audience is not part of the response of
// the Grant Management API.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
type GrantScope struct {
	Scope    string   `json:"scope,omitempty"`
	Resource []string `json:"resource,omitempty"`
	Audience []string `json:"audience,omitempty"`
}

// HasTarget returns true if the scope values were approved for a resource or an audience.
func (s GrantScope) HasTarget() bool {
	return len(s.Resource) != 0 || len(s.Audience) != 0
}

func (s GrantScope) clone() GrantScope {
	return GrantScope{Scope: s.Scope, Resource: slices.Clone(s.Resource), Audience: slices.Clone(s.Audience)}
}

// GrantPermissions is the consented permission set of a grant.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
type GrantPermissions struct {
	Scopes               []GrantScope         `json:"scopes,omitempty"`
	Claims               []string             `json:"claims,omitempty"`
	AuthorizationDetails AuthorizationDetails `json:"authorization_details,omitempty"`
}

// ScopeValues returns every scope value of the permissions, deduplicated. A scope of the permissions is a space
// delimited list of scope values.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
func (p *GrantPermissions) ScopeValues() (scopes Arguments) {
	if p == nil {
		return nil
	}

	for _, scope := range p.Scopes {
		scopes = appendDistinct(scopes, strings.Fields(scope.Scope))
	}

	return scopes
}

// ResourceValues returns every resource the scopes of the permissions apply to, deduplicated.
func (p *GrantPermissions) ResourceValues() (resources Arguments) {
	if p == nil {
		return nil
	}

	for _, scope := range p.Scopes {
		resources = appendDistinct(resources, scope.Resource)
	}

	return resources
}

// AudienceValues returns every audience the scopes of the permissions apply to, deduplicated.
func (p *GrantPermissions) AudienceValues() (audience Arguments) {
	if p == nil {
		return nil
	}

	for _, scope := range p.Scopes {
		audience = appendDistinct(audience, scope.Audience)
	}

	return audience
}

// Merge returns the union of the permissions and other as a new value which shares no memory with either. The targets
// of entries with the same scope are united, except that an entry which has no target is kept apart from one which
// does; authorization details objects which are equal as JSON are kept once.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
func (p *GrantPermissions) Merge(other *GrantPermissions) (merged *GrantPermissions) {
	if merged = p.Clone(); merged == nil {
		merged = &GrantPermissions{}
	}

	if other == nil {
		return merged
	}

	for _, scope := range other.Scopes {
		if i := slices.IndexFunc(merged.Scopes, func(s GrantScope) bool { return s.Scope == scope.Scope && s.HasTarget() == scope.HasTarget() }); i >= 0 {
			merged.Scopes[i].Resource = appendDistinct(merged.Scopes[i].Resource, scope.Resource)
			merged.Scopes[i].Audience = appendDistinct(merged.Scopes[i].Audience, scope.Audience)
		} else {
			merged.Scopes = append(merged.Scopes, scope.clone())
		}
	}

	merged.Claims = appendDistinct(merged.Claims, other.Claims)

	for _, detail := range other.AuthorizationDetails {
		if !slices.ContainsFunc(merged.AuthorizationDetails, func(d AuthorizationDetail) bool { return equalAuthorizationDetail(d, detail) }) {
			merged.AuthorizationDetails = append(merged.AuthorizationDetails, detail.Clone())
		}
	}

	return merged
}

// Clone returns a deep copy of the permissions, or nil when the receiver is nil.
func (p *GrantPermissions) Clone() (cloned *GrantPermissions) {
	if p == nil {
		return nil
	}

	cloned = &GrantPermissions{
		Claims:               slices.Clone(p.Claims),
		AuthorizationDetails: p.AuthorizationDetails.Clone(),
	}

	if p.Scopes != nil {
		cloned.Scopes = make([]GrantScope, len(p.Scopes))

		for i, scope := range p.Scopes {
			cloned.Scopes[i] = scope.clone()
		}
	}

	return cloned
}

// Grant is the record of the permissions a resource owner consented to for a client, and of the requests which issued
// tokens under it.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
type Grant struct {
	// ID is the 'grant_id'.
	ID string

	// ClientID is the identifier of the client the grant was issued to.
	ClientID string

	// Subject is the resource owner who consented to the grant.
	Subject string

	// Permissions is the consented permission set.
	Permissions GrantPermissions

	// CreatedAt is when the grant was created.
	CreatedAt time.Time

	// UpdatedAt is when the grant was last updated.
	UpdatedAt time.Time

	// ExpiresAt is when the grant expires, or the zero time when it does not.
	ExpiresAt time.Time

	// UpdatedBy is the party which last updated the grant, either 'client' or 'authorization_server'.
	UpdatedBy string

	// ClaimedAt is when the tokens of the authorization which created the grant were issued, or the zero time when they
	// have not been. The application should revoke a grant which is not claimed after a reasonable time.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6.1
	ClaimedAt time.Time

	// Requests is the requests which issued tokens under the grant. A token of any other request is not issued under
	// the grant.
	Requests []GrantRequest

	// PendingRequestIDs identifies the requests the action 'replace' removed from the grant whose tokens have yet to
	// be revoked.
	PendingRequestIDs []string

	// RevokedAt is when the revocation of the grant began, or the zero time when it has not. A revoked grant is only
	// kept until its tokens are revoked, and is otherwise treated as if it does not exist.
	RevokedAt time.Time

	// Generation changes whenever permissions are removed from the grant, as the action 'replace' does. An
	// authorization to merge with the permissions of another generation is refused at the token endpoint.
	Generation uint64

	// ApprovedAt is when the newest approval the grant reflects was given, or when RemovePermissions was last used if
	// that is later. An authorization to replace the grant which was not approved after it is
	// refused at the token endpoint. The store must keep it to the microsecond.
	ApprovedAt time.Time

	// Version is the version of the stored grant, which the store sets. See GrantManagementStorage.
	Version uint64
}

// GrantRequest is a request which issued tokens under a grant.
type GrantRequest struct {
	// ID is the request ID of the tokens.
	ID string

	// Refreshable is true while the refresh tokens of the request are of use. A merge of the grant ends it for every
	// other request.
	//
	// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.2
	Refreshable bool

	// ExpiresAt is when the last token of the request expires, or the zero time when that is not known. ModifyGrant
	// removes a request which has expired.
	ExpiresAt time.Time
}

// RequestIDs returns the IDs of the requests which issued tokens under the grant.
func (g *Grant) RequestIDs() (ids []string) {
	for _, request := range g.Requests {
		ids = append(ids, request.ID)
	}

	return ids
}

// HasRequest returns true if the request issued tokens under the grant.
func (g *Grant) HasRequest(id string) bool {
	return slices.ContainsFunc(g.Requests, func(r GrantRequest) bool { return r.ID == id })
}

// CanRefresh returns true if the refresh tokens of the request are of use.
func (g *Grant) CanRefresh(id string) bool {
	return slices.ContainsFunc(g.Requests, func(r GrantRequest) bool { return r.ID == id && r.Refreshable })
}

// AddRequest records a request which issues tokens under the grant. A request which is already recorded keeps whether
// it is refreshable, and expires no earlier than it did.
func (g *Grant) AddRequest(request GrantRequest) {
	i := slices.IndexFunc(g.Requests, func(r GrantRequest) bool { return r.ID == request.ID })
	if i < 0 {
		g.Requests = append(g.Requests, request)

		return
	}

	if existing := &g.Requests[i]; !existing.ExpiresAt.IsZero() && (request.ExpiresAt.IsZero() || request.ExpiresAt.After(existing.ExpiresAt)) {
		existing.ExpiresAt = request.ExpiresAt
	}
}

// RemovePermissions sets the permissions of the grant to those which remain once some are removed without an approval,
// such as by the resource owner at the authorization server, so an authorization approved before then is refused.
func (g *Grant) RemovePermissions(remaining GrantPermissions) {
	g.Permissions = remaining
	g.Generation++
	g.ApprovedAt = GrantApprovalTime()
}

// GrantApprovalTime returns the current time as the time of an approval, to the microsecond a store keeps.
func GrantApprovalTime() (at time.Time) {
	return time.Now().UTC().Truncate(time.Microsecond)
}

// IsActive returns true if the grant is neither revoked nor expired at the given time.
func (g *Grant) IsActive(now time.Time) bool {
	return g != nil && g.RevokedAt.IsZero() && (g.ExpiresAt.IsZero() || g.ExpiresAt.After(now))
}

// Clone returns a deep copy of the grant, or nil when the receiver is nil.
func (g *Grant) Clone() (cloned *Grant) {
	if g == nil {
		return nil
	}

	c := *g

	c.Permissions = *g.Permissions.Clone()
	c.Requests = slices.Clone(g.Requests)
	c.PendingRequestIDs = slices.Clone(g.PendingRequestIDs)

	return &c
}

// GrantManagementStorage persists grants and revokes the tokens issued under them. The grant methods must not alias
// the caller's grant: CreateGrant and UpdateGrant store a copy, and GetGrant returns one.
//
// UpdateGrant is a conditional write, so an update made from a grant which has since changed is never stored. An
// application which updates a grant itself should use ModifyGrant.
//
// The grant methods may be called within a transaction of the store. A refused UpdateGrant must then leave the
// transaction usable, as an UPDATE statement conditional on the version which matches no row does, and the next
// GetGrant must return the changed grant, which requires an isolation level no stricter than READ COMMITTED. Under a
// stricter one the request fails and is rolled back when the grant was changed concurrently.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6
type GrantManagementStorage interface {
	// CreateGrant stores a new grant. It must fail when a grant with the same ID exists.
	CreateGrant(ctx context.Context, grant *Grant) (err error)

	// GetGrant returns the grant with the given ID, including one which is expired or revoked, or ErrNotFound when
	// there is none.
	GetGrant(ctx context.Context, id string) (grant *Grant, err error)

	// UpdateGrant atomically replaces the stored grant and changes its Version, provided the stored Version is the
	// Version of the given grant. It returns ErrSerializationFailure when it is not, and ErrNotFound when there is no
	// such grant.
	UpdateGrant(ctx context.Context, grant *Grant) (err error)

	// DeleteGrant deletes the grant with the given ID. It returns ErrNotFound when the grant does not exist.
	DeleteGrant(ctx context.Context, id string) (err error)

	// RevokeRefreshToken revokes every refresh token issued for the request ID.
	RevokeRefreshToken(ctx context.Context, requestID string) (err error)

	// RevokeAccessToken revokes every access token issued for the request ID.
	RevokeAccessToken(ctx context.Context, requestID string) (err error)
}

// GrantManagementSession is implemented by a Session which records the grant its tokens are issued under.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.5
type GrantManagementSession interface {
	// GetGrantID returns the 'grant_id' of the grant, or an empty string when there is none.
	GetGrantID() (id string)

	// SetGrantID sets the 'grant_id' of the grant.
	SetGrantID(id string)

	// GetGrantManagementAction returns the 'grant_management_action' the grant was authorized with, or an empty
	// string when there is none.
	GetGrantManagementAction() (action GrantManagementAction)

	// SetGrantManagementAction sets the 'grant_management_action' the grant was authorized with.
	SetGrantManagementAction(action GrantManagementAction)

	// GetGrantPermissions returns the permission set of the grant resulting from the authorization, or nil when there
	// is none.
	GetGrantPermissions() (permissions *GrantPermissions)

	// SetGrantPermissions sets the permission set of the grant resulting from the authorization.
	SetGrantPermissions(permissions *GrantPermissions)

	// GetGrantGeneration returns the Generation of the grant the authorization merges with.
	GetGrantGeneration() (generation uint64)

	// SetGrantGeneration sets the Generation of the grant the authorization merges with.
	SetGrantGeneration(generation uint64)

	// GetGrantApprovedAt returns when the resource owner approved the authorization.
	GetGrantApprovedAt() (at time.Time)

	// SetGrantApprovedAt sets when the resource owner approved the authorization.
	SetGrantApprovedAt(at time.Time)
}

// GrantManagementHandler is implemented by the handler that implements OpenID Grant Management for OAuth 2.0.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
type GrantManagementHandler interface {
	// HandlesGrantManagement returns true if the handler is configured to process grant management requests.
	HandlesGrantManagement(ctx context.Context) (enabled bool)
}

const (
	grantUpdateAttempts = 16
	grantUpdateMaxDelay = 50 * time.Millisecond
)

// ModifyGrant reads the grant with the given ID, applies modify to it, and stores the result, again from the start
// after a short delay when the grant was changed meanwhile. It also removes the requests which have expired. The modify
// function returns false to leave the grant as it is, must not have side effects, and must use RemovePermissions to
// remove permissions. The error of modify is returned as it is, as are those of the store: ErrNotFound when the grant
// does not exist or is revoked, and ErrSerializationFailure when every attempt met a concurrent change.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.6.2
func ModifyGrant(ctx context.Context, storage GrantManagementStorage, id string, modify func(grant *Grant) (changed bool, err error)) (grant *Grant, err error) {
	for attempt := range grantUpdateAttempts {
		if grant, err = storage.GetGrant(ctx, id); err != nil {
			return nil, err
		}

		if grant == nil || !grant.RevokedAt.IsZero() {
			return nil, errorsx.WithStack(ErrNotFound.WithDebug("The grant does not exist or is revoked."))
		}

		var changed bool

		if changed, err = modify(grant); err != nil {
			return nil, err
		}

		if !changed {
			return grant, nil
		}

		now := time.Now().UTC()

		grant.Requests = slices.DeleteFunc(grant.Requests, func(r GrantRequest) bool {
			return !r.ExpiresAt.IsZero() && !r.ExpiresAt.After(now)
		})

		if err = storage.UpdateGrant(ctx, grant); err == nil {
			return grant, nil
		}

		if !errors.Is(err, ErrSerializationFailure) || !waitGrantUpdate(ctx, attempt) {
			return nil, err
		}
	}

	return nil, err
}

func waitGrantUpdate(ctx context.Context, attempt int) (again bool) {
	//nolint:gosec // The delay is jitter, not a secret.
	timer := time.NewTimer(mrand.N(min(time.Millisecond<<attempt, grantUpdateMaxDelay)))

	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// RestrictScopesToTargets returns the granted scopes which were approved for every audience and resource an access
// token is issued for, as its access rights are all of its scopes at all of its targets. The permissions recorded on
// the session decide, which differ by target once permissions have been merged; a scope or target they do not name is
// not limited, nor are 'openid', 'bound_key', 'offline_access' and 'offline', which are not used at a target. It returns
// ErrInvalidTarget when no scope remains, unless the targets were approved without a scope. The refresh token stays
// bound to everything granted.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-6.4
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
func RestrictScopesToTargets(ctx context.Context, config AudienceResourceStrategyProvider, client Client, session Session, granted, audience, resource Arguments) (scopes Arguments, err error) {
	s, ok := session.(GrantManagementSession)
	if !ok {
		return granted, nil
	}

	permissions := s.GetGrantPermissions()
	if permissions == nil || len(permissions.Scopes) == 0 {
		return granted, nil
	}

	targets := grantTargets(ctx, config, client, permissions.Scopes, audience, resource)

	named := permissions.ScopeValues()

	for _, scope := range granted {
		if scopesWithoutTarget.Has(scope) || !named.Has(scope) || isScopeApproved(permissions.Scopes, targets, scope) {
			scopes = append(scopes, scope)
		}
	}

	if len(scopes) != 0 || len(granted) == 0 {
		return scopes, nil
	}

	for i, entry := range permissions.Scopes {
		if strings.TrimSpace(entry.Scope) == "" && !slices.ContainsFunc(targets, func(covered []bool) bool { return !covered[i] }) {
			return nil, nil
		}
	}

	return nil, errorsx.WithStack(ErrInvalidTarget.WithHint("None of the scopes were approved for every target of the access token. Name the targets it is for with the 'resource' or 'audience' parameter, and only scopes approved for them."))
}

var scopesWithoutTarget = Arguments{consts.ScopeOpenID, consts.ScopeBoundKey, consts.ScopeOfflineAccess, consts.ScopeOffline}

// grantTargets returns, for each target named by at least one of the entries, whether each entry covers it.
func grantTargets(ctx context.Context, config AudienceResourceStrategyProvider, client Client, entries []GrantScope, audience, resource Arguments) (targets [][]bool) {
	add := func(values Arguments, strategy func(haystack, needle []string) error, approved func(entry GrantScope) []string) {
		for _, value := range values {
			var named bool

			covered := make([]bool, len(entries))

			for i, entry := range entries {
				match := strategy(approved(entry), []string{value}) == nil

				named = named || match
				covered[i] = match || !entry.HasTarget()
			}

			if named {
				targets = append(targets, covered)
			}
		}
	}

	add(audience, GetAudienceStrategy(ctx, config, client), func(entry GrantScope) []string { return entry.Audience })
	add(resource, GetResourceStrategy(ctx, config, client), func(entry GrantScope) []string { return entry.Resource })

	return targets
}

func isScopeApproved(entries []GrantScope, targets [][]bool, scope string) bool {
	for _, covered := range targets {
		approved := false

		for i, entry := range entries {
			approved = approved || (covered[i] && slices.Contains(strings.Fields(entry.Scope), scope))
		}

		if !approved {
			return false
		}
	}

	return true
}

// IsGrantManagementEnabled returns true if the configuration returns a grant management configuration and has a
// GrantManagementHandler registered.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-7.1
func IsGrantManagementEnabled(ctx context.Context, config any) (enabled bool) {
	if provider, ok := config.(GrantManagementConfigProvider); !ok || provider.GetGrantManagementConfig(ctx) == nil {
		return false
	}

	handlers, ok := config.(AuthorizeEndpointBindingHandlersProvider)
	if !ok {
		return false
	}

	for _, h := range handlers.GetAuthorizeEndpointBindingHandlers(ctx) {
		if handler, ok := h.(GrantManagementHandler); ok && handler.HandlesGrantManagement(ctx) {
			return true
		}
	}

	return false
}

// NewGrantID returns a new 'grant_id': 128 bits from the cryptographic random source, base64url encoded without
// padding.
//
// See: https://openid.net/specs/oauth-v2-grant-management.html#section-5.5
func NewGrantID() (id string, err error) {
	b := make([]byte, 16)

	if _, err = rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

func appendDistinct[S ~[]string](values S, add []string) S {
	for _, value := range add {
		if !slices.Contains(values, value) {
			values = append(values, value)
		}
	}

	return values
}

func equalAuthorizationDetail(a, b AuthorizationDetail) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}

	y, err := json.Marshal(b)
	if err != nil {
		return false
	}

	return bytes.Equal(x, y)
}
