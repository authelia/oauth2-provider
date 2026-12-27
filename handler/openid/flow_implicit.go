// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"context"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// OpenIDConnectImplicitHandler handles the OpenID Connect implicit flow.
type OpenIDConnectImplicitHandler struct {
	*IDTokenHandleHelper

	AuthorizeImplicitGrantTypeHandler *hoauth2.AuthorizeImplicitGrantTypeHandler
	OpenIDConnectRequestValidator     *OpenIDConnectRequestValidator
	OpenIDConnectRequestStorage       OpenIDConnectRequestStorage
	RS256JWTStrategy                  *jwt.DefaultStrategy

	Config interface {
		oauth2.IDTokenLifespanProvider
		oauth2.MinParameterEntropyProvider
		oauth2.ScopeStrategyProvider
		oauth2.RedirectURISecurityProvider
	}
}

// HandleAuthorizeEndpointRequest implements oauth2.AuthorizeEndpointHandler.
//
//nolint:gocyclo
func (c *OpenIDConnectImplicitHandler) HandleAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.AuthorizeResponder) (err error) {
	if !request.GetGrantedScopes().Has(consts.ScopeOpenID) || (!request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken) && !request.GetResponseTypes().ExactOne(consts.ResponseTypeImplicitFlowIDToken)) {
		return nil
	} else if request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) {
		// hybrid flow.
		return nil
	}

	request.SetDefaultResponseMode(oauth2.ResponseModeFragment)

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the implicit grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	if err = c.OpenIDConnectRequestValidator.ValidateRedirectURIs(ctx, request); err != nil {
		return err
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL protocols may be used and connections must use TLS, so an
	// insecure redirect URI is refused.
	if err = oauth2.ValidateRedirectURISecurity(ctx, c.Config, request.GetClient(), request.GetRedirectURI()); err != nil {
		return err
	}

	var session Session

	if session, err = c.OpenIDConnectRequestValidator.ValidatePrompt(ctx, request); err != nil {
		return err
	}

	if err = c.OpenIDConnectRequestValidator.ValidateClaims(ctx, request); err != nil {
		return err
	}

	// ASVS v5.0.0-10.1.2: a response must be tied to the transaction of the client by an unguessable value, so a
	// 'nonce' of a minimum length is required.
	if nonce := request.GetRequestForm().Get(consts.FormParameterNonce); len(nonce) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Parameter 'nonce' must be set when using the OpenID Connect Implicit Flow."))
	} else if len(nonce) < c.Config.GetMinParameterEntropy(ctx) {
		return errorsx.WithStack(oauth2.ErrInsufficientEntropy.WithHintf("Parameter 'nonce' is set but does not satisfy the minimum entropy of %d characters.", c.Config.GetMinParameterEntropy(ctx)))
	}

	client := request.GetClient()
	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
	// refused.
	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}

	lifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypeImplicit, oauth2.IDToken, c.Config.GetIDTokenLifespan(ctx))

	idTokenExpiresAt := getIDTokenExpiresAt(session, lifespan, oauth2.GetClock(ctx, c.Config).NowUTC())

	if err = setNonceUsed(ctx, c.OpenIDConnectRequestStorage, request, idTokenExpiresAt); err != nil {
		return err
	}

	claims := session.IDTokenClaims()

	if request.GetResponseTypes().Has(consts.ResponseTypeImplicitFlowToken) {
		// MISS ASVS v5.0.0-10.4.4, v5.0.0-10.6.1: the 'token' response type must not be used, and 'id_token token'
		// issues an access token from the authorization endpoint. It only works when the implicit factory is composed
		// explicitly.
		if err = c.AuthorizeImplicitGrantTypeHandler.IssueImplicitAccessToken(ctx, request, response); err != nil {
			return errorsx.WithStack(err)
		}

		request.SetResponseTypeHandled(consts.ResponseTypeImplicitFlowToken)

		var hash string

		if hash, err = c.ComputeHash(ctx, request.GetClient(), response.GetParameters().Get(consts.AccessResponseAccessToken)); err != nil {
			return err
		}

		claims.AccessTokenHash = hash
	} else if state := request.GetState(); len(state) != 0 {
		response.AddParameter(consts.FormParameterState, state)
	}

	setIDTokenExpiresAt(session, idTokenExpiresAt)

	if err = c.IssueImplicitIDToken(ctx, lifespan, request, response); err != nil {
		return errorsx.WithStack(err)
	}

	request.SetResponseTypeHandled(consts.ResponseTypeImplicitFlowIDToken)

	return nil
}

// ValidateAuthorizeRequest validates the client's grant types and the 'redirect_uri', 'prompt', 'max_age', and 'nonce'
// parameters of an OpenID Connect 1.0 Implicit Flow authorize request which requests the 'openid' scope.
func (c *OpenIDConnectImplicitHandler) ValidateAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	types := request.GetResponseTypes()

	if (!types.Has(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeImplicitFlowIDToken) && !types.ExactOne(consts.ResponseTypeImplicitFlowIDToken)) || types.Has(consts.ResponseTypeAuthorizationCodeFlow) {
		return nil
	}

	// OpenID Connect Core 1.0 Section 3.2.2.1: the 'id_token' response type issues an ID Token, which needs the
	// 'openid' scope.
	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so an ID Token needs the 'openid' scope.
	if !request.GetRequestedScopes().Has(consts.ScopeOpenID) {
		return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The 'id_token' response type requires the 'openid' scope."))
	}

	// ASVS v5.0.0-10.4.4: a client may only use the grants it needs, so it must be registered for the implicit grant.
	if !request.GetClient().GetGrantTypes().Has(consts.GrantTypeImplicit) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client is not allowed to use the authorization grant 'implicit'."))
	}

	if err = c.OpenIDConnectRequestValidator.ValidateRedirectURIs(ctx, request); err != nil {
		return err
	}

	if err = c.OpenIDConnectRequestValidator.validatePromptParameters(ctx, request); err != nil {
		return err
	}

	// ASVS v5.0.0-10.1.2: a response must be tied to the transaction of the client, so a 'nonce' is required.
	if len(request.GetRequestForm().Get(consts.FormParameterNonce)) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Parameter 'nonce' must be set when using the OpenID Connect Implicit Flow."))
	}

	return nil
}

// ResponseTypesSupported returns the response types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *OpenIDConnectImplicitHandler) ResponseTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeImplicitFlowBoth}
}

// GrantTypesSupported returns the grant types this handler serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *OpenIDConnectImplicitHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return []string{consts.GrantTypeImplicit}
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *OpenIDConnectImplicitHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

var (
	_ oauth2.AuthorizeEndpointHandler  = (*OpenIDConnectImplicitHandler)(nil)
	_ oauth2.AuthorizeRequestValidator = (*OpenIDConnectImplicitHandler)(nil)
)
