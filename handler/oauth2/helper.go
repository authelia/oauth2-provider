// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// HandleHelperConfigProvider is the configuration HandleHelper requires.
type HandleHelperConfigProvider interface {
	oauth2.AccessTokenLifespanProvider
	oauth2.RefreshTokenLifespanProvider
}

// HandleHelper issues access and refresh tokens on behalf of the grant handlers.
type HandleHelper struct {
	AccessTokenStrategy AccessTokenStrategy
	AccessTokenStorage  AccessTokenStorage
	Config              HandleHelperConfigProvider
}

// IssueAccessToken generates an access token, persists its session, and populates the response. It returns the
// signature of the issued access token so callers can associate a refresh token with it.
func (h *HandleHelper) IssueAccessToken(ctx context.Context, defaultLifespan time.Duration, request oauth2.AccessRequester, response oauth2.AccessResponder) (signature string, err error) {
	var token string

	if token, signature, err = h.AccessTokenStrategy.GenerateAccessToken(ctx, request); err != nil {
		return "", errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if err = h.AccessTokenStorage.CreateAccessTokenSession(ctx, signature, request.Sanitize([]string{})); err != nil {
		return "", errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	clock := oauth2.GetClock(ctx, h.Config)

	response.SetAccessToken(token)
	response.SetTokenType(oauth2.BearerAccessToken)
	response.SetExpiresIn(getExpiresIn(request, oauth2.AccessToken, defaultLifespan, clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	setAuthorizationDetailsResponse(response, request)

	return signature, nil
}

//nolint:unparam
func getExpiresIn(r oauth2.Requester, key oauth2.TokenType, defaultLifespan time.Duration, now time.Time) time.Duration {
	if r.GetSession().GetExpiresAt(key).IsZero() {
		return defaultLifespan
	}

	return time.Duration(r.GetSession().GetExpiresAt(key).UnixNano() - now.UnixNano())
}

func setAuthorizationDetailsResponse(response oauth2.AccessResponder, request oauth2.Requester) {
	if details := request.GetGrantedAuthorizationDetails(); len(details) != 0 {
		response.SetExtra(consts.AccessResponseAuthorizationDetails, details)
	}
}

// IsIntactToken reports whether a token validation error leaves the token intact: it validated, or it failed only
// because it expired. A replayed token must be intact before the grant it belongs to is revoked. The outermost
// oauth2.RFC6749Error decides, so a failure of the server which wraps an expiry does not leave the token intact.
//
// See: https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2
func IsIntactToken(err error) bool {
	return err == nil || oauth2.IsOutermostError(err, oauth2.ErrTokenExpired) || oauth2.IsOutermostError(err, oauth2.ErrDeviceExpiredToken)
}

// IsTokenRejection reports whether a token validation error rejects the token presented by the client, as opposed to
// a failure of the server or a rate limit that must be answered as one, which is any error with a 5xx status such as
// oauth2.ErrServerError, oauth2.ErrTemporarilyUnavailable or oauth2.ErrMisconfiguration, or with the status 429 such
// as oauth2.ErrTooManyRequests. The outermost oauth2.RFC6749Error decides.
func IsTokenRejection(err error) bool {
	if rfc, ok := oauth2.AsRFC6749Error(err); ok {
		return rfc.CodeField < http.StatusInternalServerError && rfc.CodeField != http.StatusTooManyRequests
	}

	if _, ok := errors.AsType[base64.CorruptInputError](err); ok {
		return true
	}

	return false
}

func errCodeValidation(err error, rejection *oauth2.RFC6749Error) error {
	if !IsTokenRejection(err) {
		return oauth2.ServerFailureError(err)
	}

	return rejection.WithWrap(err).WithDebugError(err)
}

func isServerFailure(err error) bool {
	_, ok := oauth2.IntrospectionServerFailure(err)

	return ok
}

func restrictAudienceAndResource(ctx context.Context, config oauth2.AudienceResourceStrategyProvider, request oauth2.AccessRequester, grant oauth2.Requester) (err error) {
	if len(request.GetRequestedAudience()) == 0 && len(request.GetRequestedResource()) == 0 {
		request.SetRequestedAudience(grant.GetGrantedAudience())
		request.SetRequestedResource(grant.GetGrantedResource())

		return nil
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, which can only be narrowed from what was granted.
	if err = oauth2.GetAudienceStrategy(ctx, config, request.GetClient())(grant.GetGrantedAudience(), request.GetRequestedAudience()); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so the requested resources can only be narrowed
	// from those granted.
	return oauth2.GetResourceStrategy(ctx, config, request.GetClient())(grant.GetGrantedResource(), request.GetRequestedResource())
}

// grantedScopes returns the scopes granted by the resource owner which the access token of the request may carry for
// the audience and resources it requests.
//
// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
func grantedScopes(ctx context.Context, config oauth2.AudienceResourceStrategyProvider, request oauth2.AccessRequester, grant oauth2.Requester) (scopes oauth2.Arguments, err error) {
	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so the scopes are limited to those granted for the
	// requested audience and resource.
	return oauth2.RestrictScopesToTargets(ctx, config, request.GetClient(), grant.GetSession(), grant.GetGrantedScopes(), request.GetRequestedAudience(), request.GetRequestedResource())
}
