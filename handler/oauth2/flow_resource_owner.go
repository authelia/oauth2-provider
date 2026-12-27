// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Deprecated: This handler is deprecated as a means to communicate that the ROPC grant type is widely discouraged and
// is at the time of this writing going to be omitted in the OAuth 2.1 spec. For more information on why this grant type
// is discouraged see: https://www.scottbrady91.com/oauth/why-the-resource-owner-password-credentials-grant-type-is-not-authentication-nor-suitable-for-modern-applications
type ResourceOwnerPasswordCredentialsGrantHandler struct {
	*HandleHelper
	// ResourceOwnerPasswordCredentialsGrantStorage is used to persist session data across requests.
	ResourceOwnerPasswordCredentialsGrantStorage ResourceOwnerPasswordCredentialsGrantStorage
	RefreshTokenStrategy                         RefreshTokenStrategy
	Config                                       interface {
		oauth2.ScopeStrategyProvider
		oauth2.AudienceStrategyProvider
		oauth2.ResourceStrategyProvider
		oauth2.RefreshTokenScopesProvider
		oauth2.RefreshTokenOnlineScopesProvider
		oauth2.RefreshTokenLifespanProvider
		oauth2.RefreshTokenMaximumLifespanProvider
		oauth2.AccessTokenLifespanProvider
	}
}

// HandleTokenEndpointRequest implements RFC 6749 Section 4.3.2.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.3.2
func (c *ResourceOwnerPasswordCredentialsGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the password grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeResourceOwnerPasswordCredentials) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The client is not allowed to use authorization grant 'password'."))
	}

	client := request.GetClient()

	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	// ASVS v5.0.0-10.4.4: the password grant must no longer be used, and is refused for a client held to FAPI 2.0.
	if oauth2.IsFAPI2SecurityProfileClient(client) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The client is not allowed to use authorization grant 'password'.").WithDebugf("The client with id '%s' is held to the FAPI 2.0 Security Profile, which does not permit the resource owner password credentials grant.", client.GetID()))
	}

	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
	// refused.
	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only an audience the client is registered for
	// can be requested.
	if err = oauth2.GetAudienceStrategy(ctx, c.Config, client)(client.GetAudience(), request.GetRequestedAudience()); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, so only a resource the client is registered for
	// can be requested.
	if err = oauth2.GetResourceStrategy(ctx, c.Config, client)(client.GetResource(), request.GetRequestedResource()); err != nil {
		return err
	}

	// MISS ASVS v5.0.0-10.4.4: the 'password' grant must no longer be used, and this handler implements it. It is
	// deprecated, exists for compatibility and only works when its factory is composed explicitly.
	var subject string

	username := request.GetRequestForm().Get(consts.FormParameterUsername)
	// ASVS v5.0.0-6.2.8: a password must be verified exactly as received, so it reaches the storage without truncation
	// or case changes.
	password := request.GetRequestForm().Get(consts.FormParameterPassword)

	if username == "" || password == "" {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Username or password are missing from the POST body."))
	} else if subject, err = c.ResourceOwnerPasswordCredentialsGrantStorage.Authenticate(ctx, username, password); errors.Is(err, oauth2.ErrNotFound) {
		// ASVS v5.0.0-6.3.8: valid users must not be deducible from a failed login, so an unknown user and a wrong
		// password get the same answer.
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Unable to authenticate the provided username and password credentials.").WithWrap(err).WithDebugError(err))
	} else if err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if session, ok := request.GetSession().(ResourceOwnerSession); ok {
		session.SetSubject(subject)
	}

	// Credentials must not be passed around, potentially leaking to the database!
	// ASVS v5.0.0-14.2.7: sensitive data must not be kept longer than needed, so the password is removed before the
	// request is stored.
	delete(request.GetRequestForm(), consts.FormParameterPassword)

	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypePassword, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	rtLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypePassword, oauth2.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))

	clock := oauth2.GetClock(ctx, c.Config)

	now := clock.NowUTC()

	request.GetSession().SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(request.GetSession(), now.Add(atLifespan).Truncate(jwt.TimePrecision)))

	if expires := oauth2.RefreshTokenExpiry(request.GetSession(), rtLifespan, now); !expires.IsZero() {
		request.GetSession().SetExpiresAt(oauth2.RefreshToken, expires)
	}

	return nil
}

// PopulateTokenEndpointResponse implements RFC 6749 Section 4.3.3.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.3.3
func (c *ResourceOwnerPasswordCredentialsGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	clock := oauth2.GetClock(ctx, c.Config)

	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var refresh, refreshSignature string

	mode := getRefreshTokenMode(ctx, c.Config, request)

	oauth2.RecordRefreshTokenMode(request.GetSession(), mode)

	if mode != oauth2.RefreshTokenModeNone {
		now := clock.NowUTC()

		// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, which is recorded for the grant when
		// RefreshTokenMaximumLifespan is set, which is not the default.
		if err = oauth2.RecordRefreshTokenExpiryDeadline(ctx, c.Config, request.GetClient(), request.GetSession(), now); err != nil {
			return err
		}

		request.GetSession().SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(request.GetSession(), request.GetSession().GetExpiresAt(oauth2.AccessToken)))

		rtLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypePassword, oauth2.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))

		if expires := oauth2.RefreshTokenExpiry(request.GetSession(), rtLifespan, now); !expires.IsZero() {
			request.GetSession().SetExpiresAt(oauth2.RefreshToken, expires)
		}

		if refresh, refreshSignature, err = c.RefreshTokenStrategy.GenerateRefreshToken(ctx, request); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}
	}

	// ASVS v5.0.0-2.3.3: a business operation must succeed or fail as a whole, so the tokens are stored in one
	// transaction when the storage supports it.
	if ctx, err = storage.MaybeBeginTx(ctx, c.ResourceOwnerPasswordCredentialsGrantStorage); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	defer func() {
		if err != nil {
			if rollBackTxnErr := storage.MaybeRollbackTx(ctx, c.ResourceOwnerPasswordCredentialsGrantStorage); rollBackTxnErr != nil {
				err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
			}
		}
	}()

	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypePassword, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	var accessSignature string

	if accessSignature, err = c.IssueAccessToken(ctx, atLifespan, request, response); err != nil {
		return err
	}

	if refreshSignature != "" {
		if err = c.ResourceOwnerPasswordCredentialsGrantStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, request.Sanitize([]string{})); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		}
	}

	if refresh != "" {
		response.SetExtra(consts.AccessResponseRefreshToken, refresh)
	}

	if err = storage.MaybeCommitTx(ctx, c.ResourceOwnerPasswordCredentialsGrantStorage); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}

// CanSkipClientAuth always returns false, client authentication is never skipped for the resource owner password
// credentials grant.
func (c *ResourceOwnerPasswordCredentialsGrantHandler) CanSkipClientAuth(ctx context.Context, _ oauth2.AccessRequester) (skip bool) {
	// ASVS v5.0.0-10.4.10: confidential clients must be authenticated for token requests, and this grant never waives
	// it.
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'password'.
func (c *ResourceOwnerPasswordCredentialsGrantHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (handle bool) {
	// grant_type REQUIRED.
	// Value MUST be set to "password".
	return request.GetGrantTypes().ExactOne(consts.GrantTypeResourceOwnerPasswordCredentials)
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *ResourceOwnerPasswordCredentialsGrantHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeResourceOwnerPasswordCredentials}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *ResourceOwnerPasswordCredentialsGrantHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *ResourceOwnerPasswordCredentialsGrantHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *ResourceOwnerPasswordCredentialsGrantHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

var (
	_ oauth2.TokenEndpointHandler = (*ResourceOwnerPasswordCredentialsGrantHandler)(nil)
)
