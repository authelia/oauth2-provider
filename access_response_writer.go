// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// NewAccessResponse dispatches the access request to each configured TokenEndpointHandler to populate the response. It
// returns ErrServerError if no handler issued an access token. Use WriteAccessResponse to send the result, or
// WriteAccessError if this method returns an error.
func (f *Fosite) NewAccessResponse(ctx context.Context, request AccessRequester) (AccessResponder, error) {
	var (
		err error
		tk  TokenEndpointHandler
	)

	response := NewAccessResponse()

	ctx = context.WithValue(ctx, AccessRequestContextKey, request)
	ctx = context.WithValue(ctx, AccessResponseContextKey, response)

	for _, tk = range f.Config.GetTokenEndpointHandlers(ctx) {
		if err = tk.PopulateTokenEndpointResponse(ctx, request, response); err == nil {
			// do nothing.
		} else if IsOutermostError(err, ErrUnknownRequest) {
			// do nothing.
		} else if err != nil {
			return nil, err
		}
	}

	// Binding handlers populate last so that an adjustment such as the RFC 9449 token type is applied on top of
	// whatever the grant handler set, and so the check below validates the final state of the response.
	for _, binding := range f.Config.GetTokenEndpointBindingHandlers(ctx) {
		if err = binding.PopulateBoundTokenEndpointResponse(ctx, request, response); err != nil {
			return nil, err
		}
	}

	if !f.Config.GetDisableRefreshTokenExpirationParameters(ctx) && carriesRefreshToken(request, response) {
		for name, value := range GetRefreshTokenExpirationParameters(request.GetSession(), GetClock(ctx, f.Config).NowUTC()) {
			response.SetExtra(name, value)
		}
	}

	// ASVS v5.0.0-16.5.3: A response which no handler completed is an error rather than a partial success.
	if response.GetAccessToken() == "" || response.GetTokenType() == "" {
		return nil, errorsx.WithStack(ErrServerError.
			WithHint("An internal server occurred while trying to complete the request.").
			WithDebug("Access token or token type not set by TokenEndpointHandlers.").
			WithLocalizer(f.Config.GetMessageCatalog(ctx), getLangFromRequester(request)))
	}

	return response, nil
}

func carriesRefreshToken(request AccessRequester, response AccessResponder) bool {
	if token, _ := response.GetExtra(consts.AccessResponseRefreshToken).(string); token != "" {
		return true
	}

	if issued, _ := response.GetExtra(consts.FormParameterIssuedTokenType).(string); issued == consts.TokenTypeRFC8693RefreshToken {
		return true
	}

	return request.GetGrantTypes().ExactOne(consts.GrantTypeRefreshToken)
}
