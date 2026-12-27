// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package par

import (
	"context"
	"encoding/base64"
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/hmac"
	"authelia.com/provider/oauth2/x/errorsx"
)

// PushedAuthorizeHandler implements oauth2.PushedAuthorizeEndpointHandler, the RFC 9126 pushed authorization request
// endpoint. Storage must implement oauth2.PARStorage and Config must implement
// oauth2.PushedAuthorizeRequestConfigProvider.
type PushedAuthorizeHandler struct {
	Storage any
	Config  oauth2.Configurator
}

// HandlePushedAuthorizeEndpointRequest validates a pushed authorization request against the client, stores it, and
// sets the 'request_uri' and 'expires_in' values on the response. It returns nil without modifying the request or
// response when the response type is not one it is responsible for.
func (c *PushedAuthorizeHandler) HandlePushedAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.PushedAuthorizeResponder) (err error) {
	clock := oauth2.GetClock(ctx, c.Config)

	config, ok := c.Config.(oauth2.PushedAuthorizeRequestConfigProvider)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithHint(oauth2.ErrorPARNotSupported).WithDebug(oauth2.DebugPARConfigMissing))
	}

	storage, ok := c.Storage.(oauth2.PARStorage)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithHint(oauth2.ErrorPARNotSupported).WithDebug(oauth2.DebugPARStorageInvalid))
	}

	if !request.GetResponseTypes().HasOneOf(consts.ResponseTypeImplicitFlowToken, consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken, consts.ResponseTypeNone) {
		return nil
	}

	client := request.GetClient()

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL protocols may be used and connections must use TLS, so an
	// insecure redirect URI is refused.
	if err = oauth2.ValidateRedirectURISecurity(ctx, c.Config, client, request.GetRedirectURI()); err != nil {
		return err
	}

	strategy := oauth2.GetScopeStrategy(ctx, c.Config, client)

	// ASVS v5.0.0-10.4.11: a client must only be given the scopes it needs, so a scope it is not registered for is
	// refused.
	for _, scope := range request.GetRequestedScopes() {
		if !strategy(client.GetScopes(), scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the values of the 'scope' parameter.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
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

	expiresIn := oauth2.GetPushedAuthorizeContextLifespan(ctx, config, client)

	if request.GetSession() != nil {
		request.GetSession().SetExpiresAt(oauth2.PushedAuthorizeRequestContext, clock.NowUTC().Add(expiresIn))
	}

	// ASVS v5.0.0-11.5.1: non-guessable values need 128 bits from a CSPRNG, and the request URI has 256.
	stateKey, err := hmac.RandomBytes(defaultPARKeyLength)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInsufficientEntropy.WithHint("Unable to generate the random part of the request_uri.").WithWrap(err).WithDebugError(err))
	}

	requestURI := fmt.Sprintf("%s%s", config.GetPushedAuthorizeRequestURIPrefix(ctx), base64.RawURLEncoding.EncodeToString(stateKey))

	// ASVS v5.0.0-10.4.15, v5.0.0-10.4.12: authorization parameters must come from the client and not be altered by the
	// user, so the pushed request is stored here and only its reference passes through the browser.
	if err = storage.CreatePARSession(ctx, requestURI, request); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithHint("Unable to store the PAR session").WithWrap(err).WithDebugError(err))
	}

	response.SetRequestURI(requestURI)
	response.SetExpiresIn(int(expiresIn.Seconds()))

	return nil
}
