// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// RefreshTokenGrantHandler handles access requests for the Refresh Token Flow.
type RefreshTokenGrantHandler struct {
	AccessTokenStrategy    AccessTokenStrategy
	RefreshTokenStrategy   RefreshTokenStrategy
	TokenRevocationStorage TokenRevocationStorage
	Config                 interface {
		oauth2.AccessTokenLifespanProvider
		oauth2.RefreshTokenLifespanProvider
		oauth2.RefreshTokenMaximumLifespanProvider
		oauth2.ScopeStrategyProvider
		oauth2.AudienceStrategyProvider
		oauth2.ResourceStrategyProvider
		oauth2.RefreshTokenScopesProvider
		oauth2.RefreshTokenOnlineScopesProvider
		oauth2.DisableRefreshTokenRotationProvider
		oauth2.RefreshTokenGracePeriodProvider
	}
}

// HandleTokenEndpointRequest implements RFC 6749 Section 6.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-6
//
//nolint:gocyclo
func (c *RefreshTokenGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the refresh token
	// grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'refresh_token'."))
	}

	refresh := request.GetRequestForm().Get(consts.FormParameterRefreshToken)
	signature := c.RefreshTokenStrategy.RefreshTokenSignature(ctx, refresh)
	orequest, err := c.TokenRevocationStorage.GetRefreshTokenSession(ctx, signature, request.GetSession())

	switch {
	case err == nil:
		// ASVS v5.0.0-9.1.1, v5.0.0-9.2.1: a token must be authentic and within its validity period, so the MAC and
		// expiry of the refresh token are verified.
		if err = c.RefreshTokenStrategy.ValidateRefreshToken(ctx, orequest, refresh); err != nil {
			if !IsTokenRejection(err) {
				return errorsx.WithStack(oauth2.ServerFailureError(err))
			}

			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugError(err))
		}
	case oauth2.IsOutermostError(err, oauth2.ErrInactiveToken):
		if orequest == nil {
			return errorsx.WithStack(oauth2.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug("GetRefreshTokenSession must return a value for 'oauth2.Requester' when returning 'ErrInactiveToken'."))
		}

		if verr := c.RefreshTokenStrategy.ValidateRefreshToken(ctx, orequest, refresh); !IsIntactToken(verr) {
			if !IsTokenRejection(verr) {
				return errorsx.WithStack(oauth2.ServerFailureError(verr))
			}

			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(verr).WithDebugError(verr))
		}

		if e := validateRefreshTokenClient(orequest, request); e != nil {
			return e
		}

		// ASVS v5.0.0-10.4.5: replay of a refresh token must be mitigated, so using one which was already rotated
		// revokes every token of the grant.
		if e := c.handleRefreshTokenReuse(ctx, signature, orequest); e != nil {
			return errorsx.WithStack(e)
		}

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugError(err))
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugf("The refresh token has not been found: %s", oauth2.ErrorToDebugRFC6749Error(err).Error()))
	default:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if getRefreshTokenModeForScopes(ctx, c.Config, orequest.GetGrantedScopes()) == oauth2.RefreshTokenModeNone {
		scopeNames := strings.Join(refreshTokenScopeNames(c.Config.GetRefreshTokenScopes(ctx), c.Config.GetRefreshTokenOnlineScopes(ctx)), " or ")
		hint := fmt.Sprintf("The OAuth 2.0 Client was not granted scope %s and may thus not perform the 'refresh_token' authorization grant.", scopeNames)

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(hint))
	}

	// ASVS v5.0.0-8.2.2: access to a specific object must be authorized, so a refresh token can only be used by the
	// client it was issued to.
	if err = validateRefreshTokenClient(orequest, request); err != nil {
		return err
	}

	request.SetID(orequest.GetID())
	request.SetSession(orequest.GetSession().Clone())

	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
	if requester, ok := orequest.(oauth2.ClaimsRequester); ok {
		request.SetClaims(requester.GetClaims())
	}

	// There are two key points in RFC 6749 Section 6 this addresses:
	//  1. If omitted the scope param should be treated as the same as the scope originally granted by the resource owner.
	//  2. The REQUESTED scope MUST NOT include any scope not originally granted.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-6

	scopes := orequest.GetGrantedScopes()
	oscopes := false

	// Addresses point 1 of the text in RFC 6749 Section 6.
	if len(request.GetRequestedScopes()) == 0 {
		request.SetRequestedScopes(scopes)

		oscopes = true
	}

	// RFC 8707 Section 2: a token request naming 'resource' or 'audience' restricts the token to exactly the values it
	// names, each a subset of those originally granted. When it names neither, the granted values apply.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
	if len(request.GetRequestedAudience()) == 0 && len(request.GetRequestedResource()) == 0 {
		request.SetRequestedAudience(orequest.GetGrantedAudience())
		request.SetRequestedResource(orequest.GetGrantedResource())
	}

	client := request.GetClient()
	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	var granted oauth2.Arguments

	for _, scope := range request.GetRequestedScopes() {
		// ASVS v5.0.0-8.2.1: access needs an explicit permission, so a refresh cannot request a scope which was not
		// granted.
		if !oscopes && !scopes.Has(scope) {
			if client, ok := client.(oauth2.RefreshFlowScopeClient); ok && client.GetRefreshFlowIgnoreOriginalGrantedScopes(ctx) {
				// Skips addressing point 2 of the text in RFC 6749 Section 6 and instead just prevents the scope
				// requested from being granted.
				continue
			}

			// Addresses point 2 of the text in RFC 6749 Section 6.
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The requested scope '%s' was not originally granted by the resource owner.", scope))
		}

		// ASVS v5.0.0-10.4.11, v5.0.0-8.3.2: a client must only hold the scopes it needs and changes must apply at
		// once, so a scope the client is no longer registered for is refused.
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}

		granted = append(granted, scope)
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only an audience the client is still registered
	// for can be requested.
	if err = oauth2.GetAudienceStrategy(ctx, c.Config, client)(client.GetAudience(), withoutCredentialIssuerAudience(ctx, c.Config, orequest, request.GetRequestedAudience())); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, which can only be one the user authorized.
	if err = oauth2.GetAudienceStrategy(ctx, c.Config, client)(orequest.GetGrantedAudience(), request.GetRequestedAudience()); err != nil {
		return err
	}

	for _, audience := range request.GetRequestedAudience() {
		request.GrantAudience(audience)
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only a resource the client is still registered
	// for can be requested.
	if err = oauth2.GetResourceStrategy(ctx, c.Config, client)(client.GetResource(), request.GetRequestedResource()); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only a resource the user authorized can be
	// requested.
	if err = oauth2.GetResourceStrategy(ctx, c.Config, client)(orequest.GetGrantedResource(), request.GetRequestedResource()); err != nil {
		return err
	}

	for _, resource := range request.GetRequestedResource() {
		request.GrantResource(resource)
	}

	if granted, err = oauth2.RestrictScopesToTargets(ctx, c.Config, client, orequest.GetSession(), granted, request.GetGrantedAudience(), request.GetGrantedResource()); err != nil {
		return err
	}

	for _, scope := range granted {
		request.GrantScope(scope)
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	var details oauth2.AuthorizationDetails

	if details, err = oauth2.AssignAuthorizationDetails(ctx, c.Config, request, orequest.GetGrantedAuthorizationDetails()); err != nil {
		return err
	}

	request.SetRequestedAuthorizationDetails(details)

	request.SetGrantedAuthorizationDetails(request.GetRequestedAuthorizationDetails())

	clock := oauth2.GetClock(ctx, c.Config)

	now := clock.NowUTC()

	// RFC 10017 Section 6.3.2.3: a grant issued without a deadline, such as before the maximum lifespan was set, is
	// limited from its first refresh.
	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration also when they slide, which is recorded when
	// RefreshTokenMaximumLifespan is set, which is not the default.
	if err = oauth2.RecordRefreshTokenExpiryDeadline(ctx, c.Config, client, request.GetSession(), now); err != nil {
		return err
	}

	// RFC 10017 Section 6.3.2.3: no token is issued once the grant's deadline has passed. An unrotated refresh token
	// keeps the expiry it was issued with, which the deadline may precede.
	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration also when they slide, so none is issued once the
	// recorded deadline of the grant has passed.
	if bounded, ok := request.GetSession().(oauth2.ExpiryDeadlineSession); ok {
		if deadline := bounded.GetExpiryDeadline(); !deadline.IsZero() && !deadline.After(now) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The refresh token has reached the maximum lifespan of the grant."))
		}
	}

	atLifespan := oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeRefreshToken, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	request.GetSession().SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(request.GetSession(), now.Add(atLifespan).Truncate(jwt.TimePrecision)))

	// Decided here, before the token endpoint binding handlers can bind the restored session, so the decision reflects
	// the presented refresh token. An unrotated refresh token keeps the expiry it was issued with.
	// ASVS v5.0.0-10.4.5: replay of a refresh token must be mitigated, so it is rotated on every use.
	// DisableRefreshTokenRotation turns this off, but never for a public client whose tokens are not
	// sender-constrained.
	rotate := !oauth2.IsRefreshTokenRotationDisabledForRequest(ctx, c.Config, request)

	// RFC 9700 Section 4.14.2: the grace period is likewise decided for the presented refresh token, and ends no later
	// than it expires.
	oauth2.GetRefreshTokenGraceDeadlineForRequest(ctx, c.Config, request, now)

	// Neither decision is made again once the binding handlers have run, so a request which cannot record them is
	// refused.
	// ASVS v5.0.0-16.5.3: errors must not cause a fail-open, so the request is refused when the rotation decision was
	// not recorded.
	if _, _, ok := recordedRefreshTokenRotation(request); !ok {
		return errorsx.WithStack(errRefreshTokenRotationNotRecorded)
	}

	rtLifespan := oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeRefreshToken, oauth2.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))

	// RFC 6749 Section 6: a refresh token keeps the scope originally granted, rotated or not, so its mode is that of
	// the grant and not of the scope this request asked for.
	oauth2.RecordRefreshTokenMode(request.GetSession(), getRefreshTokenModeForScopes(ctx, c.Config, orequest.GetGrantedScopes()))

	if !rotate {
		return nil
	}

	if expires := oauth2.RefreshTokenExpiry(request.GetSession(), rtLifespan, now); !expires.IsZero() {
		request.GetSession().SetExpiresAt(oauth2.RefreshToken, expires)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 6749 Section 6.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-6
//
//nolint:gocyclo
func (c *RefreshTokenGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// The rotation and grace period decisions are those HandleTokenEndpointRequest recorded for the presented refresh
	// token.
	disabled, deadline, ok := recordedRefreshTokenRotation(request)
	if !ok {
		return errorsx.WithStack(errRefreshTokenRotationNotRecorded)
	}

	var (
		accessToken, refreshToken         string
		accessSignature, refreshSignature string
	)

	if accessToken, accessSignature, err = c.AccessTokenStrategy.GenerateAccessToken(ctx, request); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if disabled {
		return c.populateTokenEndpointResponseWithoutRotation(ctx, request, response, accessToken, accessSignature)
	}

	if refreshToken, refreshSignature, err = c.RefreshTokenStrategy.GenerateRefreshToken(ctx, request); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	signature := c.RefreshTokenStrategy.RefreshTokenSignature(ctx, request.GetRequestForm().Get(consts.FormParameterRefreshToken))

	var replayed, revoked error

	parent := ctx

	// ASVS v5.0.0-2.3.3: a business operation must succeed or fail as a whole, so the old token is rotated and the new
	// ones stored in one transaction when the storage supports it.
	if ctx, err = storage.MaybeBeginTx(ctx, c.TokenRevocationStorage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	defer func() {
		failure := err

		err = c.handleRefreshTokenEndpointStorageError(ctx, err)

		// oauth2.ErrSerializationFailure does not show the refresh token was replayed, as a store may also return it for
		// lock contention, so the refresh token is read again once the transaction has rolled back.
		if replayed == nil && oauth2.IsOutermostError(failure, oauth2.ErrSerializationFailure) && !isServerFailure(err) {
			if _, e := c.TokenRevocationStorage.GetRefreshTokenSession(parent, signature, nil); oauth2.IsOutermostError(e, oauth2.ErrInactiveToken) {
				replayed = e
			} else if isServerFailure(e) && !oauth2.IsOutermostError(e, oauth2.ErrSerializationFailure) {
				err = errorsx.WithStack(oauth2.ServerFailureError(e))
			}
		}

		// RFC 9700 Section 4.14.2: a refresh token that another request already rotated is a replay, so the grant is
		// revoked once this request's transaction has been rolled back.
		if replayed != nil && !isServerFailure(err) {
			// ASVS v5.0.0-10.4.5: replay of a refresh token must be mitigated, so one found to be used during issuance
			// revokes every token of the grant.
			if e := c.handleRefreshTokenReuse(parent, signature, request); e != nil {
				err = errorsx.WithStack(e)
			} else {
				err = errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(replayed).WithDebugError(replayed))
			}
		}

		// RFC 6749 Section 5.2: a revoked refresh token is an 'invalid_grant', and revoking a family deletes the presented
		// refresh token.
		if revoked != nil && !isServerFailure(err) {
			err = errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The refresh token has been revoked.").WithWrap(revoked).WithDebugError(revoked))
		}
	}()

	// The original refresh token session restores the scope, audience, resources and authorization details originally
	// granted onto the rotated refresh token session, as narrowing the access token does not shrink the grant. It must
	// be read before rotation deactivates it. Rotation itself does not need it as HandleTokenEndpointRequest has already
	// copied the original request ID onto the requester.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-6
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
	var orequest oauth2.Requester

	if orequest, err = c.TokenRevocationStorage.GetRefreshTokenSession(ctx, signature, nil); oauth2.IsOutermostError(err, oauth2.ErrInactiveToken) {
		replayed = err

		return err
	} else if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		revoked = err

		return err
	} else if err != nil {
		return err
	}

	srtrequester := refreshTokenRequester(request, orequest)
	srtrequester.SetSession(request.GetSession().Clone())

	// ASVS v5.0.0-10.4.5, v5.0.0-15.4.2: a refresh token can only be used once, so rotating it is atomic and only one
	// of two concurrent requests succeeds.
	if err = c.rotateRefreshToken(ctx, request, signature, deadline); oauth2.IsOutermostError(err, oauth2.ErrInactiveToken) {
		replayed = err

		return err
	} else if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		revoked = err

		return err
	} else if err != nil {
		return err
	}

	if err = c.TokenRevocationStorage.CreateAccessTokenSession(ctx, accessSignature, request.Sanitize(nil)); err != nil {
		return err
	}

	if err = c.TokenRevocationStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, srtrequester); err != nil {
		return err
	}

	c.setAccessTokenResponse(ctx, request, response, accessToken)
	response.SetExtra(consts.AccessResponseRefreshToken, refreshToken)

	if err = storage.MaybeCommitTx(ctx, c.TokenRevocationStorage); err != nil {
		return err
	}

	return nil
}

// populateTokenEndpointResponseWithoutRotation issues an access token while the presented refresh token stays valid.
// Access tokens previously issued for the grant are revoked, and the response omits 'refresh_token' so the client
// keeps the one it has.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
func (c *RefreshTokenGrantHandler) populateTokenEndpointResponseWithoutRotation(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder, accessToken, accessSignature string) (err error) {
	var revoked error

	// ASVS v5.0.0-2.3.3: a business operation must succeed or fail as a whole, so the new access token is stored in one
	// transaction when the storage supports it.
	if ctx, err = storage.MaybeBeginTx(ctx, c.TokenRevocationStorage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	defer func() {
		err = c.handleRefreshTokenEndpointStorageError(ctx, err)

		if revoked != nil && !isServerFailure(err) {
			err = errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The refresh token has been revoked.").WithWrap(revoked).WithDebugError(revoked))
		}
	}()

	signature := c.RefreshTokenStrategy.RefreshTokenSignature(ctx, request.GetRequestForm().Get(consts.FormParameterRefreshToken))

	var orequest oauth2.Requester

	if orequest, err = c.TokenRevocationStorage.GetRefreshTokenSession(ctx, signature, nil); oauth2.IsOutermostError(err, oauth2.ErrInactiveToken) || oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		revoked = err

		return err
	} else if err != nil {
		return err
	}

	if err = c.TokenRevocationStorage.RevokeAccessToken(ctx, request.GetID()); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		return err
	}

	if err = c.TokenRevocationStorage.CreateAccessTokenSession(ctx, accessSignature, request.Sanitize(nil)); err != nil {
		return err
	}

	srtrequester := refreshTokenRequester(request, orequest)

	srtrequester.SetSession(request.GetSession().Clone())
	srtrequester.SetRequestedAt(orequest.GetRequestedAt())

	if err = c.TokenRevocationStorage.UpdateRefreshTokenSession(ctx, signature, srtrequester); err != nil {
		return err
	}

	c.setAccessTokenResponse(ctx, request, response, accessToken)

	if err = storage.MaybeCommitTx(ctx, c.TokenRevocationStorage); err != nil {
		return err
	}

	return nil
}

func (c *RefreshTokenGrantHandler) setAccessTokenResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder, accessToken string) {
	clock := oauth2.GetClock(ctx, c.Config)

	response.SetAccessToken(accessToken)
	response.SetTokenType(oauth2.BearerAccessToken)
	response.SetExpiresIn(getExpiresIn(request, oauth2.AccessToken, oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeRefreshToken, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx)), clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	setAuthorizationDetailsResponse(response, request)
}

func (c *RefreshTokenGrantHandler) rotateRefreshToken(ctx context.Context, request oauth2.AccessRequester, signature string, deadline time.Time) (err error) {
	// ASVS v5.0.0-10.4.5: replay of a refresh token must be mitigated, so a rotated token stays usable only for a
	// configured grace period, which is off by default.
	if !deadline.IsZero() {
		if store, ok := c.TokenRevocationStorage.(RefreshTokenGracePeriodStorage); ok {
			return store.RotateRefreshTokenWithGracePeriod(ctx, request.GetID(), signature, deadline)
		}
	}

	return c.TokenRevocationStorage.RotateRefreshToken(ctx, request.GetID(), signature)
}

// recordedRefreshTokenRotation returns the rotation and grace period decisions recorded on the request, which are made
// once for the presented refresh token.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func recordedRefreshTokenRotation(request oauth2.AccessRequester) (disabled bool, deadline time.Time, ok bool) {
	if disabled, ok = request.GetRefreshTokenRotationDisabled(); !ok {
		return false, time.Time{}, false
	}

	if deadline, ok = oauth2.GetRecordedRefreshTokenGraceDeadlineForRequest(request); !ok {
		return false, time.Time{}, false
	}

	return disabled, deadline, true
}

func validateRefreshTokenClient(orequest oauth2.Requester, request oauth2.AccessRequester) (err error) {
	if orequest.GetClient().GetID() != request.GetClient().GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the ID during the initial token issuance."))
	}

	return nil
}

func (c *RefreshTokenGrantHandler) handleRefreshTokenReuse(ctx context.Context, signature string, request oauth2.Requester) (err error) {
	return RevokeRefreshTokenFamily(ctx, c.TokenRevocationStorage, signature, request)
}

func (c *RefreshTokenGrantHandler) handleRefreshTokenEndpointStorageError(ctx context.Context, storageErr error) (err error) {
	return handleRefreshTokenStorageError(ctx, c.TokenRevocationStorage, storageErr)
}

// RevokeRefreshTokenFamily responds to the reuse of a rotated refresh token by revoking the refresh and access tokens of
// the grant the request belongs to. The revocation runs in a transaction when the store supports transactions. The
// session of the rotated refresh token is kept, as RotateRefreshToken relies on it to refuse a request which read the
// refresh token before it was rotated, and it keeps a later reuse detectable.
//
// See: https://datatracker.ietf.org/doc/html/rfc6819#section-5.2.2.3
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func RevokeRefreshTokenFamily(ctx context.Context, store TokenRevocationStorage, signature string, request oauth2.Requester) (err error) {
	// ASVS v5.0.0-2.3.3: a business operation must succeed or fail as a whole, so the family is revoked in one
	// transaction when the storage supports it.
	ctx, err = storage.MaybeBeginTx(ctx, store)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}
	defer func() {
		err = handleRefreshTokenStorageError(ctx, store, err)
	}()

	// ASVS v5.0.0-10.4.5: replay of a refresh token must be mitigated by revoking every token of the grant, which this
	// does for its refresh tokens.
	if err = store.RevokeRefreshToken(
		ctx, request.GetID(),
	); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		return err
	} else if err = store.RevokeAccessToken(
		ctx, request.GetID(),
	); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		return err
	}

	if err = storage.MaybeCommitTx(ctx, store); err != nil {
		return err
	}

	return nil
}

func handleRefreshTokenStorageError(ctx context.Context, store TokenRevocationStorage, storageErr error) (err error) {
	if storageErr == nil {
		return nil
	}

	defer func() {
		if rollBackTxnErr := storage.MaybeRollbackTx(ctx, store); rollBackTxnErr != nil {
			err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
		}
	}()

	if oauth2.IsOutermostError(storageErr, oauth2.ErrSerializationFailure) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.
			WithDebug(storageErr.Error()).
			WithHint("Failed to refresh token because of multiple concurrent requests using the same token which is not allowed."))
	}

	if oauth2.IsOutermostError(storageErr, oauth2.ErrNotFound) || oauth2.IsOutermostError(storageErr, oauth2.ErrInactiveToken) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.
			WithDebug(storageErr.Error()).
			WithHint("Failed to refresh token because of multiple concurrent requests using the same token which is not allowed."))
	}

	return errorsx.WithStack(oauth2.ServerFailureError(storageErr))
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler. The RFC 9396
// 'authorization_details' parameter is accepted and checked against the details granted by the resource owner.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
func (c *RefreshTokenGrantHandler) CanHandleAuthorizationDetails(_ context.Context, _ oauth2.AccessRequester) (handle bool) {
	return true
}

// CanSkipClientAuth always returns false, client authentication is never skipped for the refresh token grant.
func (c *RefreshTokenGrantHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: confidential clients must be authenticated for token requests, and this grant never waives
	// it.
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'refresh_token'.
func (c *RefreshTokenGrantHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) bool {
	// grant_type REQUIRED.
	// Value MUST be set to "refresh_token".
	return request.GetGrantTypes().ExactOne(consts.GrantTypeRefreshToken)
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *RefreshTokenGrantHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeRefreshToken}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *RefreshTokenGrantHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *RefreshTokenGrantHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *RefreshTokenGrantHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// withoutCredentialIssuerAudience removes the issuer identifier from the audience when the Credential Issuer is
// configured and the original grant carries it, as the issuer audience is granted by the library rather than the
// client. OpenID4VCI 1.0 Section 6.
func withoutCredentialIssuerAudience(ctx context.Context, config any, original oauth2.Requester, audience oauth2.Arguments) oauth2.Arguments {
	provider, ok := config.(interface {
		oauth2.CredentialIssuerConfigProvider
		oauth2.IssuerProvider
	})
	if !ok || provider.GetCredentialIssuerConfig(ctx) == nil {
		return audience
	}

	issuer := provider.GetIssuer(ctx)

	if !slices.Contains(original.GetGrantedAudience(), issuer) {
		return audience
	}

	return slices.DeleteFunc(slices.Clone(audience), func(value string) bool { return value == issuer })
}

var (
	_ oauth2.TokenEndpointHandler                     = (*RefreshTokenGrantHandler)(nil)
	_ oauth2.AuthorizationDetailsTokenEndpointHandler = (*RefreshTokenGrantHandler)(nil)
)
