// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"time"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/issuance"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CodeTokenEndpointHandler is the grant specific behavior GenericCodeTokenEndpointHandler delegates to.
type CodeTokenEndpointHandler interface {
	// ValidateGrantTypes returns an error unless the client may use the grant type of the handler.
	ValidateGrantTypes(ctx context.Context, request oauth2.AccessRequester) (err error)
	// ValidateCodeAndSession validates the code against the stored request it was issued for.
	ValidateCodeAndSession(ctx context.Context, request oauth2.AccessRequester, authorizeRequest oauth2.Requester, code string) (err error)
	// GetCodeAndSession returns the code presented in the request, its signature and the stored request it was issued for.
	// An error which reports an invalidated code must be returned with the stored request, so the tokens issued from the
	// code can be revoked. An unknown code returns oauth2.ErrNotFound, which is answered with invalid_grant.
	GetCodeAndSession(ctx context.Context, request oauth2.AccessRequester) (code string, signature string, r oauth2.Requester, err error)
	// UpdateLastChecked records the time of the request as the last poll of the stored request. It is called when the
	// token request fails after the stored request was loaded.
	UpdateLastChecked(ctx context.Context, request oauth2.AccessRequester, authorizeRequest oauth2.Requester) (err error)
	// InvalidateSession invalidates the stored request with the given code signature, so the code cannot be redeemed
	// again.
	InvalidateSession(ctx context.Context, signature string, request oauth2.Requester) error
	// CanSkipClientAuth reports whether the request may be handled without client authentication.
	CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) bool
	// CanHandleTokenEndpointRequest reports whether the handler is responsible for the token endpoint request.
	CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) bool
	// DeviceCodeSignature returns the signature of the code.
	DeviceCodeSignature(ctx context.Context, code string) (signature string, err error)
}

// OverlapCodeTokenEndpointHandler is an optional CodeTokenEndpointHandler for a grant whose code may be presented by
// overlapping requests. PopulateTokenEndpointResponse only runs for a request whose HandleTokenEndpointRequest read the
// code as valid, so a code it finds invalidated was redeemed by another request while this one was being processed.
// Without this interface that is a replay which revokes the grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
type OverlapCodeTokenEndpointHandler interface {
	// CanOverlapRedemption reports whether a code redeemed by another request while this request was being processed
	// is answered with invalid_grant without revoking the grant.
	CanOverlapRedemption(ctx context.Context, request oauth2.AccessRequester) (overlap bool)
}

// GenericCodeTokenEndpointHandler handles token endpoint requests for grants that exchange a code for tokens.
type GenericCodeTokenEndpointHandler struct {
	CodeTokenEndpointHandler

	AccessTokenStrategy    AccessTokenStrategy
	RefreshTokenStrategy   RefreshTokenStrategy
	CoreStorage            CoreStorage
	TokenRevocationStorage TokenRevocationStorage
	Config                 interface {
		oauth2.AccessTokenLifespanProvider
		oauth2.RefreshTokenLifespanProvider
		oauth2.RefreshTokenMaximumLifespanProvider
		oauth2.RefreshTokenScopesProvider
		oauth2.RefreshTokenOnlineScopesProvider
		oauth2.AudienceStrategyProvider
		oauth2.ResourceStrategyProvider
	}
}

// HandleTokenEndpointRequest handles verifying the access request.
//
//nolint:gocyclo
func (c *GenericCodeTokenEndpointHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(errorsx.WithStack(oauth2.ErrUnknownRequest))
	}

	if err = c.ValidateGrantTypes(ctx, request); err != nil {
		return err
	}

	var (
		code            string
		deviceRequester oauth2.Requester
	)

	code, _, deviceRequester, err = c.GetCodeAndSession(ctx, request)

	switch {
	case isInvalidatedCode(err):
		if deviceRequester == nil {
			return oauth2.ErrServerError.
				WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
				WithDebug(`getCodeSession must return a value for "oauth2.Requester" when returning "ErrInvalidatedAuthorizeCode", "ErrInvalidatedDeviceCode" or "ErrInvalidatedCIBASession".`)
		}

		// ASVS v5.0.0-9.1.1: a token must be authenticated before it is acted on, so a forged code which only shares a
		// signature cannot revoke anything.
		if verr := c.ValidateCodeAndSession(ctx, request, deviceRequester, code); !IsIntactToken(verr) {
			// A replayed code which is not intact, or which could not be validated, does not revoke the grant.
			//
			// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-7.5.3
			return errorsx.WithStack(errCodeValidation(verr, oauth2.ErrInvalidGrant))
		}

		// A replayed code with invalid parameters does not revoke the grant.
		//
		// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-7.5.3
		// ASVS v5.0.0-6.6.2, v5.0.0-8.2.2: an out-of-band code must only be usable for the request it was made for, so
		// another client cannot use a replay to revoke the tokens.
		if deviceRequester.GetClient().GetID() != request.GetClient().GetID() {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
		}

		// ASVS v5.0.0-6.5.1: an out-of-band code must only be usable once, so a replay is refused and revokes the
		// tokens already issued.
		return revokeCodeGrant(ctx, c.TokenRevocationStorage, deviceRequester.GetID())
	case isPassThroughCodeError(err):
		return errorsx.WithStack(err)
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugError(err))
	case err != nil:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	// Update last checked if there is error validating / processing the request.
	defer func() {
		if err != nil && deviceRequester != nil {
			_ = c.UpdateLastChecked(ctx, request, deviceRequester)
		}
	}()

	// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
	// ASVS v5.0.0-6.5.5: an out-of-band code must have a defined lifetime, so the device code or authentication request
	// ID is refused once expired.
	if err = c.ValidateCodeAndSession(ctx, request, deviceRequester, code); err != nil {
		if isPassThroughCodeError(err) {
			return errorsx.WithStack(err)
		}

		return errorsx.WithStack(errCodeValidation(err, oauth2.ErrInvalidGrant))
	}

	request.SetRequestedScopes(deviceRequester.GetRequestedScopes())

	// RFC 8707 Section 2: a token request naming 'resource' or 'audience' restricts the token to exactly the values it
	// names, each a subset of those granted to the device code. When it names neither, the granted values apply.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2
	// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
	// ASVS v5.0.0-9.2.4: issued tokens must identify their audience, which can only be one the user authorized.
	if err = restrictAudienceAndResource(ctx, c.Config, request, deviceRequester); err != nil {
		return err
	}

	// The code must have been issued to this client.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
	// ASVS v5.0.0-6.6.2, v5.0.0-8.2.2: an out-of-band code must only be usable for the request it was made for, so only
	// the client which started it can redeem it.
	if deviceRequester.GetClient().GetID() != request.GetClient().GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The OAuth 2.0 Client ID from this request does not match the one from the authorize request."))
	}

	// ASVS v5.0.0-8.2.1: access needs an explicit permission, so only scopes which were granted are issued.
	if _, err = grantedScopes(ctx, c.Config, request, deviceRequester); err != nil {
		return err
	}

	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	var details oauth2.AuthorizationDetails

	if details, err = oauth2.AssignAuthorizationDetails(ctx, c.Config, request, deviceRequester.GetGrantedAuthorizationDetails()); err != nil {
		return err
	}

	request.SetRequestedAuthorizationDetails(details)

	// The 'redirect_uri' must be identical to the one included in the authorization request.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
	forcedRedirectURI := deviceRequester.GetRequestForm().Get(consts.FormParameterRedirectURI)
	// ASVS v5.0.0-10.4.1: redirect URIs must be compared as exact strings, so one bound to the request must be repeated
	// exactly.
	if forcedRedirectURI != "" && forcedRedirectURI != request.GetRequestForm().Get(consts.FormParameterRedirectURI) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'redirect_uri' from this request does not match the one from the authorize request."))
	}

	// The POST client_id is not checked as the client is already authenticated.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.2.1
	request.SetSession(deviceRequester.GetSession())
	request.SetID(deviceRequester.GetID())

	gt := oauth2.GrantTypeAuthorizationCode

	switch {
	case request.GetGrantTypes().ExactOne(string(oauth2.GrantTypeDeviceCode)):
		gt = oauth2.GrantTypeDeviceCode
	case request.GetGrantTypes().ExactOne(string(oauth2.GrantTypeCIBA)):
		gt = oauth2.GrantTypeCIBA
	}

	var lifespan time.Duration

	lifespan = oauth2.GetEffectiveLifespan(request.GetClient(), gt, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))

	atLifespan := lifespan

	lifespan = oauth2.GetEffectiveLifespan(request.GetClient(), gt, oauth2.RefreshToken, c.Config.GetRefreshTokenLifespan(ctx))

	clock := oauth2.GetClock(ctx, c.Config)

	now := clock.NowUTC()

	mode := getRefreshTokenMode(ctx, c.Config, deviceRequester)

	oauth2.RecordRefreshTokenMode(request.GetSession(), mode)

	// ASVS v5.0.0-10.4.8: refresh tokens need an absolute expiration, which is recorded for the grant when
	// RefreshTokenMaximumLifespan is set, which is not the default.
	if mode != oauth2.RefreshTokenModeNone {
		if err = oauth2.RecordRefreshTokenExpiryDeadline(ctx, c.Config, request.GetClient(), request.GetSession(), now); err != nil {
			return err
		}
	}

	request.GetSession().SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(request.GetSession(), now.Add(atLifespan).Truncate(jwt.TimePrecision)))

	if expires := oauth2.RefreshTokenExpiry(request.GetSession(), lifespan, now); !expires.IsZero() {
		request.GetSession().SetExpiresAt(oauth2.RefreshToken, expires)
	}

	return nil
}

func (c *GenericCodeTokenEndpointHandler) isCodeInvalidated(ctx context.Context, request oauth2.AccessRequester) bool {
	session := request.GetSession()

	request.SetSession(session.Clone())

	_, _, _, err := c.GetCodeAndSession(ctx, request)

	request.SetSession(session)

	return isInvalidatedCode(err)
}

func (c *GenericCodeTokenEndpointHandler) overlappedOrRevoke(ctx context.Context, request oauth2.AccessRequester, requestID string) (err error) {
	if handler, ok := c.CodeTokenEndpointHandler.(OverlapCodeTokenEndpointHandler); ok && handler.CanOverlapRedemption(ctx, request) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The grant has already been redeemed.").WithDebug("The grant was redeemed by another request while this request was being processed."))
	}

	return revokeCodeGrant(ctx, c.TokenRevocationStorage, requestID)
}

// isInvalidatedCode reports whether err shows the code was already redeemed.
func isInvalidatedCode(err error) bool {
	return oauth2.IsOutermostError(err, oauth2.ErrInvalidatedDeviceCode) || oauth2.IsOutermostError(err, oauth2.ErrInvalidatedAuthorizeCode) ||
		oauth2.IsOutermostError(err, oauth2.ErrInvalidatedCIBASession)
}

// isPassThroughCodeError reports whether err is an answer to the client which CodeTokenEndpointHandler.GetCodeAndSession
// returns as is, rather than a failure answered as a server error.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.11
func isPassThroughCodeError(err error) bool {
	return errors.Is(err, oauth2.ErrAuthorizationPending) || errors.Is(err, oauth2.ErrAccessDenied) ||
		errors.Is(err, oauth2.ErrDeviceExpiredToken) || errors.Is(err, oauth2.ErrSlowDown) ||
		errors.Is(err, oauth2.ErrInvalidGrant) || errors.Is(err, oauth2.ErrTransactionFailed) ||
		errors.Is(err, oauth2.ErrInvalidRequest) || errors.Is(err, oauth2.ErrUnauthorizedClient)
}

// PopulateTokenEndpointResponse handles populating the access response. A code another request redeemed while this
// request was being processed is a replay which revokes the grant, unless the CodeTokenEndpointHandler implements
// OverlapCodeTokenEndpointHandler and reports it as an overlap.
//
// oauth2.ErrSerializationFailure does not show the code was replayed, as a store may also return it for lock contention,
// so the code is read again once the transaction has rolled back. A code another request has invalidated is a replay,
// and any other outcome is answered as a server error so the client can retry.
//
// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
//
//nolint:gocyclo
func (c *GenericCodeTokenEndpointHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// A concurrent redemption of the same code can surface the replay here rather than in HandleTokenEndpointRequest,
	// so it is handled the same way.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2
	session := request.GetSession()

	request.SetSession(session.Clone())

	code, signature, ar, err := c.GetCodeAndSession(ctx, request)

	request.SetSession(session)

	if err != nil {
		switch {
		case isInvalidatedCode(err):
			if ar == nil {
				return errorsx.WithStack(oauth2.ErrServerError.
					WithHint("Misconfigured code lead to an error that prohibited the OAuth 2.0 Framework from processing this request.").
					WithDebug(`getCodeSession must return a value for "oauth2.Requester" when returning "ErrInvalidatedAuthorizeCode", "ErrInvalidatedDeviceCode" or "ErrInvalidatedCIBASession".`))
			}

			// ASVS v5.0.0-6.5.1: an out-of-band code must only be usable once, so one invalidated since it was
			// validated is refused and its tokens revoked.
			return c.overlappedOrRevoke(ctx, request, ar.GetID())
		case isPassThroughCodeError(err):
			return errorsx.WithStack(err)
		case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugError(err))
		default:
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}
	} else if err = c.ValidateCodeAndSession(ctx, request, ar, code); err != nil {
		// This needs to happen after store retrieval for the session to be hydrated properly.
		//
		// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
		// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
		if isPassThroughCodeError(err) {
			return errorsx.WithStack(err)
		}

		return errorsx.WithStack(errCodeValidation(err, oauth2.ErrInvalidGrant))
	}

	var scopes oauth2.Arguments

	if scopes, err = grantedScopes(ctx, c.Config, request, ar); err != nil {
		return err
	}

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	for _, audience := range request.GetRequestedAudience() {
		request.GrantAudience(audience)
	}

	for _, resource := range request.GetRequestedResource() {
		request.GrantResource(resource)
	}

	request.SetGrantedAuthorizationDetails(request.GetRequestedAuthorizationDetails())

	var (
		access, accessSignature   string
		refresh, refreshSignature string
	)

	if access, accessSignature, err = c.AccessTokenStrategy.GenerateAccessToken(ctx, request); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if canIssueRefreshToken(ctx, c.Config, ar) {
		if refresh, refreshSignature, err = c.RefreshTokenStrategy.GenerateRefreshToken(ctx, request); err != nil {
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}
	}

	var (
		replayed, contended, owned bool
	)

	parent := ctx

	storeFailure := func(e error) error {
		contended = oauth2.IsOutermostError(e, oauth2.ErrSerializationFailure)

		return errorsx.WithStack(oauth2.ServerFailureError(e))
	}

	// Only an internal issuance joins the transaction of its caller. A token endpoint request owns its transaction, so a
	// replayed code revokes the grant after the rollback rather than inside a transaction its caller rolls back.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
	if issuance.IsInternal(ctx) {
		ctx, owned, err = storage.JoinOrBeginTx(ctx, c.CoreStorage)
	} else {
		ctx, err = storage.MaybeBeginTx(ctx, c.CoreStorage)
		owned = true
	}

	if err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	// A joined transaction is finished by its owner, which rolls back on the returned error, so neither the rollback nor
	// the revocation of a replayed grant happens here.
	defer func() {
		if err != nil && owned {
			if rollBackTxnErr := storage.MaybeRollbackTx(ctx, c.CoreStorage); rollBackTxnErr != nil {
				err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollBackTxnErr))
			} else if replayed || (contended && c.isCodeInvalidated(parent, request)) {
				err = c.overlappedOrRevoke(parent, request, ar.GetID())
			}
		}
	}()

	// ASVS v5.0.0-6.5.1, v5.0.0-15.4.2: an out-of-band code must only be usable once, so invalidating it is atomic and
	// only one of two concurrent requests succeeds.
	if err = c.InvalidateSession(ctx, signature, ar); isInvalidatedCode(err) {
		replayed = true

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithWrap(err).WithDebugError(err))
	} else if err != nil {
		return storeFailure(err)
	}

	if err = c.CoreStorage.CreateAccessTokenSession(ctx, accessSignature, request.Sanitize([]string{})); err != nil {
		return storeFailure(err)
	} else if refreshSignature != "" {
		// The refresh token keeps the audience, resources and authorization details granted by the resource owner, not
		// the narrowed access token grant.
		//
		// See: https://www.rfc-editor.org/rfc/rfc8707#section-2.2
		// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
		rtrequester := refreshTokenRequester(request, ar)

		if err = c.CoreStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, rtrequester); err != nil {
			return storeFailure(err)
		}
	}

	gt := oauth2.GrantTypeAuthorizationCode

	switch {
	case request.GetGrantTypes().ExactOne(string(oauth2.GrantTypeDeviceCode)):
		gt = oauth2.GrantTypeDeviceCode
	case request.GetGrantTypes().ExactOne(string(oauth2.GrantTypeCIBA)):
		gt = oauth2.GrantTypeCIBA
	}

	response.SetAccessToken(access)
	response.SetTokenType(oauth2.BearerAccessToken)

	clock := oauth2.GetClock(ctx, c.Config)

	atLifespan := oauth2.GetEffectiveLifespan(request.GetClient(), gt, oauth2.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	response.SetExpiresIn(getExpiresIn(request, oauth2.AccessToken, atLifespan, clock.NowUTC()))
	response.SetScopes(request.GetGrantedScopes())
	setAuthorizationDetailsResponse(response, request)

	if refresh != "" {
		response.SetExtra(consts.AccessResponseRefreshToken, refresh)
	}

	if !owned {
		return nil
	}

	if err = storage.MaybeCommitTx(ctx, c.CoreStorage); err != nil {
		return storeFailure(err)
	}

	return nil
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler. The RFC 9396
// 'authorization_details' parameter is accepted and checked against the details granted by the resource owner.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
func (c *GenericCodeTokenEndpointHandler) CanHandleAuthorizationDetails(_ context.Context, _ oauth2.AccessRequester) (handle bool) {
	return true
}

// CanSkipClientAuth returns the result of the wrapped CodeTokenEndpointHandler.
func (c *GenericCodeTokenEndpointHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) (skip bool) {
	return c.CodeTokenEndpointHandler.CanSkipClientAuth(ctx, request)
}

// CanHandleTokenEndpointRequest returns the result of the wrapped CodeTokenEndpointHandler.
func (c *GenericCodeTokenEndpointHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (handle bool) {
	return c.CodeTokenEndpointHandler.CanHandleTokenEndpointRequest(ctx, request)
}

// GrantTypesSupported returns nil because a handler embedding GenericCodeTokenEndpointHandler reports the grant it
// serves.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *GenericCodeTokenEndpointHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *GenericCodeTokenEndpointHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *GenericCodeTokenEndpointHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *GenericCodeTokenEndpointHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

var (
	_ oauth2.TokenEndpointHandler                     = (*GenericCodeTokenEndpointHandler)(nil)
	_ oauth2.AuthorizationDetailsTokenEndpointHandler = (*GenericCodeTokenEndpointHandler)(nil)
	_ CodeTokenEndpointHandler                        = (*GenericCodeTokenEndpointHandler)(nil)
)
