// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"net/http"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CoreValidatorConfigProvider is the configuration CoreValidator requires.
type CoreValidatorConfigProvider interface {
	oauth2.ScopeStrategyProvider
	oauth2.DisableRefreshTokenValidationProvider
}

// CoreValidator introspects opaque access tokens and refresh tokens using the core strategy and storage.
type CoreValidator struct {
	CoreStrategy
	CoreStorage
	Config CoreValidatorConfigProvider
}

// IntrospectToken resolves and validates the token as an access token or a refresh token, trying the kind named by the
// hint first and the other kind second, and returns the kind it was accepted as. Only the access token path is tried
// when refresh token validation is disabled. When both paths fail a definite rejection is returned in preference to
// oauth2.ErrUnknownRequest.
//
// A token no path can derive a signature for has a format this validator does not issue, so oauth2.ErrUnknownRequest
// lets the next oauth2.TokenIntrospector resolve it. A JWT which the access token path resolves by its signature and an
// encrypted JWT are rejected instead: a stored JWT without a session has been revoked, and neither may be accepted by a
// later oauth2.TokenIntrospector which does not consult storage. This holds when refresh token validation is disabled.
func (c *CoreValidator) IntrospectToken(ctx context.Context, token string, tokenUseHint oauth2.TokenUse, request oauth2.AccessRequester, scopes []string) (use oauth2.TokenUse, err error) {
	if len(token) == 0 {
		return "", oauth2.ErrRequestUnauthorized.WithDebugf("The request either had a malformed Authorization header or didn't include a bearer token.")
	}

	if c.Config.GetDisableRefreshTokenValidation(ctx) {
		if err = c.introspectAccessToken(ctx, token, request, scopes); err != nil {
			if oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest) {
				return "", c.errUnresolvedToken(ctx, token)
			}

			return "", err
		}

		return oauth2.AccessToken, nil
	}

	if tokenUseHint == oauth2.RefreshToken {
		if err = c.introspectRefreshToken(ctx, token, request, scopes); err == nil {
			return oauth2.RefreshToken, nil
		} else if accessErr := c.introspectAccessToken(ctx, token, request, scopes); accessErr == nil {
			// The token is an access token despite the refresh token hint.
			return oauth2.AccessToken, nil
		} else {
			// A definite rejection from either path wins over ErrUnknownRequest.
			err = preferDefiniteIntrospectionError(err, accessErr)
		}

		return "", c.errUnrecognizedToken(ctx, token, err)
	}

	if err = c.introspectAccessToken(ctx, token, request, scopes); err == nil {
		return oauth2.AccessToken, nil
	} else if refreshErr := c.introspectRefreshToken(ctx, token, request, scopes); refreshErr == nil {
		// The token is a refresh token despite the access token hint or default.
		return oauth2.RefreshToken, nil
	} else {
		// See the symmetric comment above: prefer whichever error is a definite rejection over ErrUnknownRequest.
		err = preferDefiniteIntrospectionError(err, refreshErr)
	}

	return "", c.errUnrecognizedToken(ctx, token, err)
}

// preferDefiniteIntrospectionError chooses which of two introspection failures IntrospectToken should return when
// neither path succeeded. A rejection of a token one path recognized is preferred, as it holds whatever the other path
// reports. Otherwise a failure of the server is preferred, as the path that failed could have been the one to accept
// the token, followed by primary.
func preferDefiniteIntrospectionError(primary, secondary error) error {
	switch {
	case !isUnrecognizedIntrospectionError(primary) && !isIntrospectionServerFailure(primary):
		return primary
	case !isUnrecognizedIntrospectionError(secondary) && !isIntrospectionServerFailure(secondary):
		return secondary
	case isIntrospectionServerFailure(primary):
		return primary
	case isIntrospectionServerFailure(secondary):
		return secondary
	default:
		return primary
	}
}

func isIntrospectionServerFailure(err error) bool {
	rfc, ok := oauth2.AsRFC6749Error(err)

	return ok && (rfc.CodeField >= http.StatusInternalServerError || rfc.CodeField == http.StatusTooManyRequests)
}

func isUnrecognizedIntrospectionError(err error) bool {
	return oauth2.IsOutermostError(err, oauth2.ErrUnknownRequest) || oauth2.IsOutermostError(err, oauth2.ErrNotFound)
}

// IntrospectionStorageError classifies an error from looking up a token session other than oauth2.ErrNotFound. An
// oauth2.RFC6749Error with a status below 500, other than 429, is the store's statement about the token, such as
// oauth2.ErrInactiveToken for a revoked token, and is reported as oauth2.ErrRequestUnauthorized. One with a 5xx status,
// such as oauth2.ErrTemporarilyUnavailable, or with the status 429, such as oauth2.ErrTooManyRequests, is a failure of
// the store and is returned as it is. Any other error is a failure of the store too, and is reported as
// oauth2.ErrServerError. A failure of the store says nothing about the token, so it is never reported as an inactive
// token.
//
// See: https://datatracker.ietf.org/doc/html/rfc7662#section-2.3
func IntrospectionStorageError(err error) *oauth2.RFC6749Error {
	rfc, ok := oauth2.AsRFC6749Error(err)

	switch {
	case !ok, rfc.ErrorField == oauth2.ErrUnknownRequest.ErrorField && rfc.CodeField >= http.StatusInternalServerError:
		// ASVS v5.0.0-16.5.3: errors must not cause a fail-open, so a storage failure is reported as one and not as an
		// unknown token.
		return oauth2.ErrServerError.WithWrap(err).WithDebugError(err)
	case rfc.CodeField >= http.StatusInternalServerError, rfc.CodeField == http.StatusTooManyRequests:
		return rfc
	default:
		return oauth2.ErrRequestUnauthorized.WithWrap(err).WithDebugError(err)
	}
}

func matchScopes(ss oauth2.ScopeStrategy, granted, scopes []string) error {
	for _, scope := range scopes {
		if scope == "" {
			continue
		}

		// ASVS v5.0.0-10.3.2: access decisions must follow the claims of the token, so a required scope which was not
		// granted is refused.
		if !ss(granted, scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The request scope '%s' has not been granted or is not allowed to be requested.", scope))
		}
	}

	return nil
}

func (c *CoreValidator) errUnrecognizedToken(ctx context.Context, token string, err error) error {
	if isUnrecognizedIntrospectionError(err) {
		return c.errUnresolvedToken(ctx, token)
	}

	return err
}

func (c *CoreValidator) errUnresolvedToken(ctx context.Context, token string) error {
	// ASVS v5.0.0-7.4.1: an ended session must not be usable, so a JWT this server issued but no longer stores is
	// refused rather than passed to a stateless introspector.
	if jwt.IsEncryptedJWT(token) || (jwt.IsSignedJWT(token) && len(c.AccessTokenSignature(ctx, token)) != 0) {
		return errorsx.WithStack(oauth2.ErrRequestUnauthorized.WithDebugError(oauth2.ErrNotFound))
	}

	return errorsx.WithStack(oauth2.ErrUnknownRequest)
}

// introspectAccessToken resolves and validates an access token for introspection.
//
// A session that is not found, or an empty signature on a token of a foreign format, returns oauth2.ErrUnknownRequest
// so Fosite.IntrospectToken continues to the next oauth2.TokenIntrospector, which aborts on any other error. Every other
// failure MUST NOT be downgraded to ErrUnknownRequest.
func (c *CoreValidator) introspectAccessToken(ctx context.Context, token string, request oauth2.AccessRequester, scopes []string) (err error) {
	return c.introspectStoredToken(ctx, c.AccessTokenSignature(ctx, token), request, scopes,
		func(signature string) (oauth2.Requester, error) {
			return c.GetAccessTokenSession(ctx, signature, request.GetSession())
		},
		func(original oauth2.Requester) error {
			return c.ValidateAccessToken(ctx, original, token)
		},
	)
}

// introspectRefreshToken resolves and validates a refresh token for introspection. See introspectAccessToken for why
// a not-found lookup, and an empty signature on a recognized client registration token, become
// oauth2.ErrUnknownRequest while every other failure keeps returning oauth2.ErrRequestUnauthorized; the same
// reasoning applies here. Both paths need the check: IntrospectToken calls each in turn and a definite rejection
// from either aborts the dispatch loop.
func (c *CoreValidator) introspectRefreshToken(ctx context.Context, token string, request oauth2.AccessRequester, scopes []string) (err error) {
	return c.introspectStoredToken(ctx, c.RefreshTokenSignature(ctx, token), request, scopes,
		func(signature string) (oauth2.Requester, error) {
			return c.GetRefreshTokenSession(ctx, signature, request.GetSession())
		},
		func(original oauth2.Requester) error {
			return c.ValidateRefreshToken(ctx, original, token)
		},
	)
}

func (c *CoreValidator) introspectStoredToken(ctx context.Context, signature string, request oauth2.AccessRequester, scopes []string, get func(signature string) (oauth2.Requester, error), validate func(original oauth2.Requester) error) (err error) {
	if len(signature) == 0 {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var original oauth2.Requester

	// ASVS v5.0.0-7.4.1: an ended session must not be usable, so the token is looked up in storage, where a revoked one
	// is gone.
	if original, err = get(signature); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
			return errorsx.WithStack(oauth2.ErrUnknownRequest)
		}

		return errorsx.WithStack(IntrospectionStorageError(err))
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.2.1: a token must be authentic and within its validity period, so both are verified
	// before its session is used.
	if err = validate(original); err != nil {
		return err
	}

	// ASVS v5.0.0-10.3.2: access decisions must follow the claims of the token, so the granted scopes must cover the
	// required ones.
	if err = matchScopes(oauth2.GetScopeStrategy(ctx, c.Config, original.GetClient()), original.GetGrantedScopes(), scopes); err != nil {
		return err
	}

	request.Merge(original)

	return nil
}

var (
	_ oauth2.TokenIntrospector = (*CoreValidator)(nil)
)
