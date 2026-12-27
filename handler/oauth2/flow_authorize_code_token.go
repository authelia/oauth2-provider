// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// revokeCodeGrant revokes the access and refresh tokens issued for the request a replayed code belongs to, and returns
// the error the token endpoint answers the replay with. Both the request validation phase and the response population
// phase can observe a replay, so both must call it. Both revocations are attempted, and one which fails is answered as a
// server failure, as the tokens may still be active.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
func revokeCodeGrant(ctx context.Context, store TokenRevocationStorage, requestID string) error {
	// ASVS v5.0.0-10.4.2: using an authorization code twice must revoke the tokens issued from it, so its access and
	// refresh tokens are all revoked.
	if err := RevokeRequestTokens(ctx, store, requestID); err != nil {
		return err
	}

	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The authorization code has already been used."))
}

// RevokeRequestTokens revokes the access and refresh tokens issued for the request identifier. Both revocations are
// attempted, and the error of either is returned as a server failure. A request without tokens is not a failure.
func RevokeRequestTokens(ctx context.Context, store TokenRevocationStorage, requestID string) (err error) {
	var failures []error

	if err = store.RevokeAccessToken(ctx, requestID); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		failures = append(failures, fmt.Errorf("error occurred revoking the access tokens: %w", err))
	}

	if err = store.RevokeRefreshToken(ctx, requestID); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
		failures = append(failures, fmt.Errorf("error occurred revoking the refresh tokens: %w", err))
	}

	if len(failures) == 0 {
		return nil
	}

	return errorsx.WithStack(oauth2.ServerFailureError(errors.Join(failures...)))
}

func validateReplayedAuthorizeCode(authorizeRequest oauth2.Requester, request oauth2.AccessRequester, pkce, optional bool) (err error) {
	if err = validateAuthorizeCodeBinding(authorizeRequest, request, optional); err != nil {
		return err
	}

	if !pkce {
		return nil
	}

	form := authorizeRequest.GetRequestForm()

	challenge := form.Get(consts.FormParameterCodeChallenge)
	if challenge == "" {
		return nil
	}

	// ASVS v5.0.0-10.4.6: the code verifier must match the challenge, and a replay without it is not treated as proof
	// that the client reused the code.
	if !oauth2.IsPKCECodeVerifierMatch(form.Get(consts.FormParameterCodeChallengeMethod), challenge, request.GetRequestForm().Get(consts.FormParameterCodeVerifier)) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code challenge did not match the code verifier."))
	}

	return nil
}

func validateAuthorizeCodeBinding(authorizeRequest oauth2.Requester, request oauth2.AccessRequester, optional bool) (err error) {
	// The code must have been issued to this client.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
	// ASVS v5.0.0-8.2.2: access to a specific object must be authorized, so a code can only be redeemed by the client
	// it was issued to.
	if authorizeRequest.GetClient().GetID() != request.GetClient().GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// The 'redirect_uri' must be identical to the one included in the authorization request.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
	// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-10.2
	redirectURI := authorizeRequest.GetRequestForm().Get(consts.FormParameterRedirectURI)

	// ASVS v5.0.0-10.4.1: redirect URIs must be compared as exact strings, so the one in the token request must equal
	// the one in the authorization request.
	switch redirectURI {
	case "":
		if authorizeRequest.GetRequestedScopes().Has(consts.ScopeOpenID) {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'redirect_uri' parameter is required when using OpenID Connect 1.0."))
		}
	case request.GetRequestForm().Get(consts.FormParameterRedirectURI):
		return nil
	default:
		if optional && !request.GetRequestForm().Has(consts.FormParameterRedirectURI) {
			return nil
		}

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'redirect_uri' from this request does not match the one from the authorize request.").WithDebugf("The 'redirect_uri' parameter value '%s' utilized in the Access Request does not match the original 'redirect_uri' parameter value '%s' requested in the Authorize Request which is not permitted.", request.GetRequestForm().Get(consts.FormParameterRedirectURI), redirectURI))
	}

	return nil
}

// HandleTokenEndpointRequest implements RFC 6749 Section 4.1.3.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
//
//nolint:gocyclo
func (c *AuthorizeExplicitGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(errorsx.WithStack(oauth2.ErrUnknownRequest))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the authorization
	// code grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeAuthorizationCode) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use authorization grant 'authorization_code'."))
	}

	code := request.GetRequestForm().Get(consts.FormParameterAuthorizationCode)
	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)
	authorizeRequest, err := c.CoreStorage.GetAuthorizeCodeSession(ctx, signature, request.GetSession())

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidatedAuthorizeCode):
		if authorizeRequest == nil {
			return oauth2.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug("GetAuthorizeCodeSession must return a value for 'oauth2.Requester' when returning 'ErrInvalidatedAuthorizeCode'.")
		}

		// ASVS v5.0.0-9.1.1: a token must be authenticated before it is acted on, so a forged code which only shares a
		// signature cannot revoke anything.
		if verr := c.AuthorizeCodeStrategy.ValidateAuthorizeCode(ctx, authorizeRequest, code); !IsIntactToken(verr) {
			// A replayed code which is not intact, or which could not be validated, does not revoke the grant.
			//
			// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-7.5.3
			return errorsx.WithStack(errCodeValidation(verr, oauth2.ErrInvalidGrant))
		}

		// A replayed code with invalid parameters, including a 'code_verifier' that does not match the 'code_challenge'
		// the code was issued for, does not revoke the grant.
		//
		// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-7.5.3
		if err = validateReplayedAuthorizeCode(authorizeRequest, request, c.isPKCEVerified(ctx), c.isTokenRequestRedirectURIOptional(ctx, authorizeRequest, request)); err != nil {
			return err
		}

		// ASVS v5.0.0-10.4.2: an authorization code can only be used once, so a replay is refused and revokes the
		// tokens already issued.
		return revokeCodeGrant(ctx, c.TokenRevocationStorage, authorizeRequest.GetID())
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugf("The authorization code session for the given authorization code was not found."))
	case err != nil:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	// The authorization server MUST verify that the authorization code is valid
	// This needs to happen after store retrieval for the session to be hydrated properly.
	// ASVS v5.0.0-10.4.3, v5.0.0-9.1.1: an authorization code must be short-lived and authentic, so its MAC and expiry
	// are both verified.
	if err = c.AuthorizeCodeStrategy.ValidateAuthorizeCode(ctx, request, code); err != nil {
		return errorsx.WithStack(errCodeValidation(err, oauth2.ErrInvalidGrant))
	}

	// Override scopes.
	request.SetRequestedScopes(authorizeRequest.GetRequestedScopes())

	// RFC 8707 Section 2: a token request naming 'resource' or 'audience' restricts the token to exactly the values it
	// names, each a subset of those granted at the authorize endpoint. When it names neither, the granted values apply.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, which can only be one the user authorized.
	if err = restrictAudienceAndResource(ctx, c.Config, request, authorizeRequest); err != nil {
		return err
	}

	if err = validateAuthorizeCodeBinding(authorizeRequest, request, c.isTokenRequestRedirectURIOptional(ctx, authorizeRequest, request)); err != nil {
		return err
	}

	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so only scopes which were granted are issued.
	if _, err = grantedScopes(ctx, c.Config, request, authorizeRequest); err != nil {
		return err
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	var details oauth2.AuthorizationDetails

	// ASVS v5.0.0-8.2.2: access to specific data needs an explicit permission, so only authorization details which were
	// granted are issued.
	if details, err = oauth2.AssignAuthorizationDetails(ctx, c.Config, request, authorizeRequest.GetGrantedAuthorizationDetails()); err != nil {
		return err
	}

	request.SetRequestedAuthorizationDetails(details)

	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
	if requester, ok := authorizeRequest.(oauth2.ClaimsRequester); ok {
		request.SetClaims(requester.GetClaims())
	}

	// The POST client_id is not checked as the client is already authenticated.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1
	request.SetSession(authorizeRequest.GetSession())
	request.SetID(authorizeRequest.GetID())

	clock := oauth2.GetClock(ctx, c.Config)

	now := clock.NowUTC()

	mode := getRefreshTokenMode(ctx, c.Config, authorizeRequest)

	oauth2.RecordRefreshTokenMode(request.GetSession(), mode)

	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, which is recorded for the grant when
	// RefreshTokenMaximumLifespan is set, which is not the default.
	if mode != oauth2.RefreshTokenModeNone {
		if err = oauth2.RecordRefreshTokenExpiryDeadline(ctx, c.Config, request.GetClient(), request.GetSession(), now); err != nil {
			return err
		}
	}

	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeAuthorizationCode, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	request.GetSession().SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(request.GetSession(), now.Add(atLifespan).Truncate(jwt.TimePrecision)))

	rtLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeAuthorizationCode, oauth2.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))

	if expires := oauth2.RefreshTokenExpiry(request.GetSession(), rtLifespan, now); !expires.IsZero() {
		request.GetSession().SetExpiresAt(oauth2.RefreshToken, expires)
	}

	return nil
}

func (c *AuthorizeExplicitGrantHandler) isTokenRequestRedirectURIOptional(ctx context.Context, authorizeRequest oauth2.Requester, request oauth2.AccessRequester) (optional bool) {
	if authorizeRequest.GetRequestedScopes().Has(consts.ScopeOpenID) {
		return false
	}

	if !c.isPKCEVerified(ctx) || authorizeRequest.GetRequestForm().Get(consts.FormParameterCodeChallenge) == "" {
		return false
	}

	if client, ok := request.GetClient().(oauth2.TokenRequestRedirectURIOptionalClient); ok {
		return client.GetTokenRequestRedirectURIOptional()
	}

	provider, ok := c.Config.(oauth2.TokenRequestRedirectURIOptionalProvider)

	return ok && provider.GetTokenRequestRedirectURIOptional(ctx)
}

type refreshTokenModeProvider interface {
	oauth2.RefreshTokenScopesProvider
	oauth2.RefreshTokenOnlineScopesProvider
}

func canIssueRefreshToken(ctx context.Context, config refreshTokenModeProvider, request oauth2.Requester) (issue bool) {
	return getRefreshTokenMode(ctx, config, request) != oauth2.RefreshTokenModeNone
}

func getRefreshTokenMode(ctx context.Context, config refreshTokenModeProvider, request oauth2.Requester) (mode oauth2.RefreshTokenMode) {
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return oauth2.RefreshTokenModeNone
	}

	return getRefreshTokenModeForScopes(ctx, config, request.GetGrantedScopes())
}

func getRefreshTokenModeForScopes(ctx context.Context, config refreshTokenModeProvider, granted oauth2.Arguments) (mode oauth2.RefreshTokenMode) {
	return oauth2.GetRefreshTokenModeForScopes(config.GetRefreshTokenScopes(ctx), config.GetRefreshTokenOnlineScopes(ctx), granted)
}

func refreshTokenScopeNames(scopes, online []string) (names []string) {
	return append(append(make([]string, 0, len(scopes)+len(online)), scopes...), online...)
}

// PopulateTokenEndpointResponse implements oauth2.TokenEndpointHandler.
//
// oauth2.ErrSerializationFailure does not show the code was replayed, as a store may also return it for lock contention,
// so the code is read again once the transaction has rolled back. A code another request has invalidated is a replay,
// and any other outcome is answered as a server error so the client can retry.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
//
//nolint:gocyclo
func (c *AuthorizeExplicitGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	code := request.GetRequestForm().Get(consts.FormParameterAuthorizationCode)
	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)

	var ar oauth2.Requester

	// A concurrent redemption of the same code can surface the replay here rather than in HandleTokenEndpointRequest,
	// so it is handled the same way.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
	if ar, err = c.CoreStorage.GetAuthorizeCodeSession(ctx, signature, request.GetSession().Clone()); err != nil {
		switch {
		case oauth2.IsOutermostError(err, oauth2.ErrInvalidatedAuthorizeCode):
			if ar == nil {
				return errorsx.WithStack(oauth2.ErrServerError.
					WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
					WithDebug("GetAuthorizeCodeSession must return a value for 'oauth2.Requester' when returning 'ErrInvalidatedAuthorizeCode'."))
			}

			// ASVS v5.0.0-10.4.2: an authorization code can only be used once, so one invalidated since it was
			// validated is refused and its tokens revoked.
			return revokeCodeGrant(ctx, c.TokenRevocationStorage, ar.GetID())
		case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugf("The authorization code session for the given authorization code was not found."))
		default:
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}
	} else if err = c.AuthorizeCodeStrategy.ValidateAuthorizeCode(ctx, request, code); err != nil {
		return errorsx.WithStack(errCodeValidation(err, oauth2.ErrInvalidGrant))
	}

	var scopes oauth2.Arguments

	if scopes, err = grantedScopes(ctx, c.Config, request, ar); err != nil {
		return err
	}

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	// Grant the audience and resource requested at the token endpoint. HandleTokenEndpointRequest has already ensured
	// these sets are subsets of the authorize request's granted values, or equal to them when the token request named
	// neither parameter.
	for _, audience := range request.GetRequestedAudience() {
		request.GrantAudience(audience)
	}

	for _, resource := range request.GetRequestedResource() {
		request.GrantResource(resource)
	}

	request.SetGrantedAuthorizationDetails(request.GetRequestedAuthorizationDetails())

	var access, accessSignature string

	if access, accessSignature, err = c.AccessTokenStrategy.GenerateAccessToken(ctx, request); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	var refresh, refreshSignature string

	if canIssueRefreshToken(ctx, c.Config, ar) {
		if refresh, refreshSignature, err = c.RefreshTokenStrategy.GenerateRefreshToken(ctx, request); err != nil {
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}
	}

	var replayed, contended bool

	parent := ctx

	storeFailure := func(e error) error {
		contended = oauth2.IsOutermostError(e, oauth2.ErrSerializationFailure)

		return errorsx.WithStack(oauth2.ServerFailureError(e))
	}

	// ASVS v5.0.0-2.3.3: a business operation must succeed or fail as a whole, so the code is invalidated and the
	// tokens stored in one transaction when the storage supports it.
	if ctx, err = storage.MaybeBeginTx(ctx, c.CoreStorage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	defer func() {
		if err != nil {
			if rollBackTxnErr := storage.MaybeRollbackTx(ctx, c.CoreStorage); rollBackTxnErr != nil {
				err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
			} else if replayed || (contended && c.isCodeInvalidated(parent, signature, request)) {
				// ASVS v5.0.0-10.4.2: a replay must revoke the issued tokens, which happens outside the failed
				// transaction so that the rollback does not undo it.
				err = revokeCodeGrant(parent, c.TokenRevocationStorage, ar.GetID())
			}
		}
	}()

	// ASVS v5.0.0-10.4.2, v5.0.0-15.4.2: an authorization code can only be used once, so invalidating it is atomic and
	// only one of two concurrent requests succeeds.
	if err = c.CoreStorage.InvalidateAuthorizeCodeSession(ctx, signature); oauth2.IsOutermostError(err, oauth2.ErrInvalidatedAuthorizeCode) {
		replayed = true

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithDebug("The authorization code has already been exchanged.").WithWrap(err))
	} else if err != nil {
		return storeFailure(err)
	} else if err = c.CoreStorage.CreateAccessTokenSession(ctx, accessSignature, request.Sanitize([]string{})); err != nil {
		return storeFailure(err)
	} else if refreshSignature != "" {
		// The refresh token keeps the audience, resources and authorization details granted at the authorize endpoint,
		// not the narrowed access token grant: narrowing the access token does not shrink the resource owner's
		// authorization.
		//
		// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
		// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
		rtrequester := refreshTokenRequester(request, ar)

		if err = c.CoreStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, rtrequester); err != nil {
			return storeFailure(err)
		}
	}

	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeAuthorizationCode, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	clock := oauth2.GetClock(ctx, c.Config)

	response.SetAccessToken(access)
	response.SetTokenType(oauth2.BearerAccessToken)
	response.SetExpiresIn(getExpiresIn(request, oauth2.AccessToken, atLifespan, clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	setAuthorizationDetailsResponse(response, request)

	if refresh != "" {
		response.SetExtra(consts.AccessResponseRefreshToken, refresh)
	}

	if err = storage.MaybeCommitTx(ctx, c.CoreStorage); err != nil {
		return storeFailure(err)
	}

	return nil
}

func (c *AuthorizeExplicitGrantHandler) isCodeInvalidated(ctx context.Context, signature string, request oauth2.AccessRequester) bool {
	_, err := c.CoreStorage.GetAuthorizeCodeSession(ctx, signature, request.GetSession().Clone())

	return oauth2.IsOutermostError(err, oauth2.ErrInvalidatedAuthorizeCode)
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler. The RFC 9396
// 'authorization_details' parameter is accepted and checked against the details granted by the resource owner.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
func (c *AuthorizeExplicitGrantHandler) CanHandleAuthorizationDetails(_ context.Context, _ oauth2.AccessRequester) (handle bool) {
	return true
}

// CanSkipClientAuth always returns false, client authentication is never skipped for the authorization code grant.
func (c *AuthorizeExplicitGrantHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) (skip bool) {
	// ASVS v5.0.0-10.4.10: confidential clients must be authenticated for token requests, and this grant never waives
	// it.
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'authorization_code'.
func (c *AuthorizeExplicitGrantHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (handle bool) {
	// The 'grant_type' parameter is REQUIRED and the value MUST be set to 'authorization_code'.
	return request.GetGrantTypes().ExactOne(consts.GrantTypeAuthorizationCode)
}
