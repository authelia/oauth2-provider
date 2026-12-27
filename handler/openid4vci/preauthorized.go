// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// PreAuthorizedCodeHandler is the token endpoint handler of the pre-authorized code grant. It redeems the
// pre-authorized code of a Credential Offer created with oauth2.Provider.NewCredentialOffer for an access token which
// covers the offered credential configurations, narrowed by the 'scope' and 'authorization_details' of the request,
// and which always carries 'authorization_details' with 'credential_identifiers'.
//
// It is inert unless Config implements oauth2.CredentialIssuerConfigProvider and
// oauth2.CredentialIssuerConfig.PreAuthorizedCode is on. A client must be registered for the grant type. A request
// which identifies no client is only accepted when oauth2.CredentialIssuerConfig.PreAuthorizedAnonymousAccess is on,
// for an offer which is not restricted to a client, and never gets a refresh token.
//
// The code is single use and expires with its offer. A code which has been redeemed and is presented again with the
// right parameters revokes the tokens issued from it; one with a 'tx_code' only within the offer lifetime. Every
// request which reaches the 'tx_code' check reserves an attempt before its value is compared, a wrong value keeps the
// reservation and a matching one releases it, at most oauth2.CredentialIssuerConfig.TxCodeMaxAttempts are held, and
// the code ends when the last one is wrong. The checks
// are made in this order: the grant type of the client, the code, the client the offer is restricted to, the presence
// of the 'tx_code', its value, and then the requested scope and authorization details.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.5
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
type PreAuthorizedCodeHandler struct {
	// Storage stores the Credential Offers. A request fails with oauth2.ErrServerError when it is nil.
	Storage oauth2.CredentialOfferStorage

	// TokenRevocationStorage revokes the tokens issued from a code which is presented again.
	TokenRevocationStorage hoauth2.TokenRevocationStorage

	AccessTokenStrategy  hoauth2.AccessTokenStrategy
	RefreshTokenStrategy hoauth2.RefreshTokenStrategy

	// CoreStorage stores the issued tokens. The code is redeemed in its transaction.
	CoreStorage hoauth2.CoreStorage

	Config oauth2.Configurator
}

// HandleTokenEndpointRequest implements oauth2.TokenEndpointHandler.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
func (h *PreAuthorizedCodeHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	config := h.credentialIssuerConfig(ctx)
	if config == nil || !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client := request.GetClient()

	// OpenID4VCI 1.0 Section 6.1.
	switch anonymous := isAnonymousClient(client); {
	// ASVS v5.0.0-10.4.10: a client must be authenticated, so a request without one is refused unless
	// PreAuthorizedAnonymousAccess is on, which is not the default.
	case anonymous && !config.PreAuthorizedAnonymousAccess:
		return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint("The pre-authorized code grant requires client authentication."))
	// ASVS v5.0.0-10.4.4: a client must only have the grants it needs, so it must be registered for this one.
	case !anonymous && !client.GetGrantTypes().Has(consts.GrantTypeOAuthPreAuthorizedCode):
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the pre-authorized code grant."))
	}

	var (
		state *oauth2.CredentialOfferState
		grant oauth2.Requester
	)

	if state, grant, err = h.offer(ctx, config, request); err != nil {
		return err
	}

	txCode := request.GetRequestForm().Get(consts.FormParameterTxCode)

	if state.PreAuthorizedCodeConsumed {
		return h.replayed(ctx, config, state, client, txCode)
	}

	// OpenID4VCI 1.0 Section 4.1.1: the code is short lived.
	// ASVS v5.0.0-6.5.5, v5.0.0-10.4.3: a code must be short lived, so one of an expired Credential Offer is refused.
	if !oauth2.GetClock(ctx, h.Config).NowUTC().Before(state.ExpiresAt) {
		return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The Credential Offer has expired."))
	}

	// ASVS v5.0.0-8.2.2: access to data must be restricted to its owner, so a code for one client is refused to
	// another.
	if !isOfferClient(state, client) {
		return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The Credential Offer is not for this client."))
	}

	if err = h.validateTxCode(ctx, config, state, client, txCode); err != nil {
		return err
	}

	return h.grant(ctx, config, state, grant, request)
}

// PopulateTokenEndpointResponse implements oauth2.TokenEndpointHandler. The tokens are stored before the code is
// redeemed, in one transaction, so a request which loses the code to another always finds the tokens the other request
// issued, and revokes them.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
//
//nolint:gocyclo
func (h *PreAuthorizedCodeHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	config := h.credentialIssuerConfig(ctx)
	if config == nil || !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	var state *oauth2.CredentialOfferState

	if state, _, err = h.offer(ctx, config, request); err != nil {
		return err
	}

	// ASVS v5.0.0-10.4.2: a code must only be usable once, and its second use must revoke the tokens which were issued.
	if state.PreAuthorizedCodeConsumed {
		return h.revoke(ctx, state.RequestID)
	}

	if state.RequestID != request.GetID() {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The request is not the request of the pre-authorized code."))
	}

	var (
		access, accessSignature   string
		refresh, refreshSignature string
	)

	if access, accessSignature, err = h.AccessTokenStrategy.GenerateAccessToken(ctx, request); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if h.refreshTokenMode(ctx, request) != oauth2.RefreshTokenModeNone {
		if refresh, refreshSignature, err = h.RefreshTokenStrategy.GenerateRefreshToken(ctx, request); err != nil {
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}
	}

	var replayed, contended bool

	parent := ctx

	storeFailure := func(e error) error {
		contended = oauth2.IsOutermostError(e, oauth2.ErrSerializationFailure)

		return errorsx.WithStack(oauth2.ServerFailureError(e))
	}

	// The handler owns its transaction, so a replayed code revokes the grant after the rollback rather than inside a
	// transaction its caller rolls back.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
	// ASVS v5.0.0-2.3.3: an operation must succeed in its entirety or be rolled back, so the tokens and the use of the
	// code are one transaction.
	if ctx, err = storage.MaybeBeginTx(ctx, h.CoreStorage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	defer func() {
		if err != nil {
			if rollbackErr := storage.MaybeRollbackTx(ctx, h.CoreStorage); rollbackErr != nil {
				err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollbackErr))
			} else if replayed || (contended && h.isCodeConsumed(parent, state)) {
				// ASVS v5.0.0-10.4.2: the second use of a code must revoke the tokens which were issued, also when two
				// requests race.
				err = h.revoke(parent, state.RequestID)
			}
		}
	}()

	if err = h.CoreStorage.CreateAccessTokenSession(ctx, accessSignature, request.Sanitize([]string{})); err != nil {
		return storeFailure(err)
	}

	if refreshSignature != "" {
		if err = h.CoreStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, request.Sanitize([]string{})); err != nil {
			return storeFailure(err)
		}
	}

	// OpenID4VCI 1.0 Section 4.1.1: the code is single use.
	// ASVS v5.0.0-10.4.2, v5.0.0-15.4.2: a code must only be usable once, so it is checked and consumed in one atomic
	// operation.
	if err = h.Storage.ConsumeCredentialOfferPreAuthorizedCode(ctx, state.ID); err != nil {
		if errors.Is(err, oauth2.ErrCredentialOfferConsumed) {
			replayed = true

			return errorsx.WithStack(errInvalidPreAuthorizedCode.WithWrap(err).WithDebug("The pre-authorized code has already been used."))
		}

		return storeFailure(err)
	}

	lifespan := oauth2.GetEffectiveLifespan(request.GetClient(), oauth2.GrantTypePreAuthorizedCode, oauth2.AccessToken, h.Config.GetAccessTokenLifespan(ctx))

	if expires := request.GetSession().GetExpiresAt(oauth2.AccessToken); !expires.IsZero() {
		lifespan = expires.Sub(oauth2.GetClock(ctx, h.Config).NowUTC())
	}

	response.SetAccessToken(access)
	response.SetTokenType(oauth2.BearerAccessToken)
	response.SetExpiresIn(lifespan)
	response.SetScopes(request.GetGrantedScopes())

	// OpenID4VCI 1.0 Section 6.2.
	response.SetExtra(consts.AccessResponseAuthorizationDetails, request.GetGrantedAuthorizationDetails())

	if refresh != "" {
		response.SetExtra(consts.AccessResponseRefreshToken, refresh)
	}

	if err = storage.MaybeCommitTx(ctx, h.CoreStorage); err != nil {
		return storeFailure(err)
	}

	return nil
}

// CanSkipClientAuth implements oauth2.TokenEndpointHandler. The client authentication is only skipped when anonymous
// access is on.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func (h *PreAuthorizedCodeHandler) CanSkipClientAuth(ctx context.Context, _ oauth2.AccessRequester) (skip bool) {
	config := h.credentialIssuerConfig(ctx)

	// ASVS v5.0.0-10.4.10: a client must be authenticated, so this is only skipped when anonymous access is on, which
	// is not the default.
	return config != nil && config.PreAuthorizedCode && config.PreAuthorizedAnonymousAccess
}

// CanHandleTokenEndpointRequest implements oauth2.TokenEndpointHandler.
func (h *PreAuthorizedCodeHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (handle bool) {
	if !request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthPreAuthorizedCode) {
		return false
	}

	config := h.credentialIssuerConfig(ctx)

	return config != nil && config.PreAuthorizedCode
}

// CanHandleAuthorizationDetails implements oauth2.AuthorizationDetailsTokenEndpointHandler.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1.1
func (h *PreAuthorizedCodeHandler) CanHandleAuthorizationDetails(_ context.Context, _ oauth2.AccessRequester) (handle bool) {
	return true
}

// ValidatesAuthorizationDetailsTypes implements oauth2.AuthorizationDetailsTypeValidatingHandler. The handler validates
// the types of the requested details itself, as the request may have no client.
func (h *PreAuthorizedCodeHandler) ValidatesAuthorizationDetailsTypes(_ context.Context, _ oauth2.AccessRequester) (validates bool) {
	return true
}

// GrantTypesSupported implements oauth2.TokenEndpointHandler.
func (h *PreAuthorizedCodeHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	if config := h.credentialIssuerConfig(ctx); config == nil || !config.PreAuthorizedCode {
		return nil
	}

	return []string{consts.GrantTypeOAuthPreAuthorizedCode}
}

// CodeChallengeMethodsSupported implements oauth2.TokenEndpointHandler.
func (h *PreAuthorizedCodeHandler) CodeChallengeMethodsSupported(_ context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported implements oauth2.TokenEndpointHandler.
func (h *PreAuthorizedCodeHandler) IDTokenSigningAlgValuesSupported(_ context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported implements oauth2.TokenEndpointHandler.
func (h *PreAuthorizedCodeHandler) RFC8693TokenTypesSupported(_ context.Context) (types []string) {
	return nil
}

// offer returns the Credential Offer of the pre-authorized code of the request, and the request of its grant with a
// copy of the session of the request hydrated.
func (h *PreAuthorizedCodeHandler) offer(ctx context.Context, config *oauth2.CredentialIssuerConfig, request oauth2.AccessRequester) (state *oauth2.CredentialOfferState, grant oauth2.Requester, err error) {
	code := request.GetRequestForm().Get(consts.FormParameterPreAuthorizedCode)

	// OpenID4VCI 1.0 Section 6.1.
	if code == "" {
		return nil, nil, errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The 'pre-authorized_code' parameter is required."))
	}

	if h.Storage == nil {
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The storage does not implement oauth2.CredentialOfferStorage."))
	}

	if config.Strategy == nil {
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	if signature, err = config.Strategy.CredentialOfferHandleSignature(ctx, code); err != nil {
		if errors.Is(err, oauth2.ErrNotFound) {
			return nil, nil, errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The pre-authorized code was not issued by the Credential Issuer."))
		}

		return nil, nil, strategyError(err)
	}

	var session oauth2.Session

	if session = request.GetSession(); session != nil {
		session = session.Clone()
	}

	if state, grant, err = h.Storage.GetCredentialOfferSessionByPreAuthorizedCode(ctx, signature, session); err != nil {
		if errors.Is(err, oauth2.ErrNotFound) {
			return nil, nil, errorsx.WithStack(errInvalidPreAuthorizedCode.WithWrap(err).WithDebug("The pre-authorized code does not belong to a Credential Offer."))
		}

		return nil, nil, errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	if grant == nil || grant.GetSession() == nil {
		return nil, nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Offer has no pre-authorized request or session."))
	}

	return state, grant, nil
}

// replayed answers a code which has been consumed. Presented with the parameters which redeem it, it revokes the tokens
// issued from it; presented with any other, it does not, so the code alone cannot revoke them. No 'tx_code' attempt is
// reserved, and a code which the 'tx_code' attempts ended has issued no tokens to revoke. A code with a 'tx_code' only
// revokes within the offer lifetime, which bounds the guesses of an attacker holding the code.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
func (h *PreAuthorizedCodeHandler) replayed(ctx context.Context, config *oauth2.CredentialIssuerConfig, state *oauth2.CredentialOfferState, client oauth2.Client, txCode string) (err error) {
	if !isOfferClient(state, client) || (state.TxCodeSignature != "") != (txCode != "") {
		return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The pre-authorized code has already been used."))
	}

	if state.TxCodeSignature != "" {
		// OpenID4VCI 1.0 Section 13.6: the uncapped comparison is bounded by the offer lifetime.
		// ASVS v5.0.0-6.6.3: an out-of-band code must be protected against brute force, so a used code is only compared
		// within the lifetime of the offer.
		if !oauth2.GetClock(ctx, h.Config).NowUTC().Before(state.ExpiresAt) {
			return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The pre-authorized code has already been used."))
		}

		var match bool

		if match, err = isTxCode(ctx, config, state, txCode); err != nil {
			return err
		}

		if !match {
			return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The pre-authorized code has already been used."))
		}
	}

	// ASVS v5.0.0-10.4.2: the second use of a code must revoke the tokens which were issued.
	return h.revoke(ctx, state.RequestID)
}

// isCodeConsumed reports whether the pre-authorized code of the offer has been consumed since it was read.
func (h *PreAuthorizedCodeHandler) isCodeConsumed(ctx context.Context, state *oauth2.CredentialOfferState) bool {
	current, err := h.Storage.GetCredentialOfferSession(ctx, state.ID)

	return err == nil && current != nil && current.PreAuthorizedCodeConsumed
}

// revoke revokes the access and refresh tokens of the request identifier and returns the error of a code which has
// been redeemed, or a server failure when the tokens may still be active.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
func (h *PreAuthorizedCodeHandler) revoke(ctx context.Context, requestID string) (err error) {
	if err = hoauth2.RevokeRequestTokens(ctx, h.TokenRevocationStorage, requestID); err != nil {
		return err
	}

	return errorsx.WithStack(errInvalidPreAuthorizedCode.WithDebug("The pre-authorized code has already been used."))
}

// validateTxCode checks the 'tx_code' of the request. The attempt is reserved before the value is compared, so
// concurrent requests never compare more values than the maximum attempts, and the code is ended by a wrong value on
// the last attempt and by any attempt after it. A matching value releases its reservation, so only wrong values count.
// A comparison which fails releases its reservation on a best effort basis. A failed release after a match counts as
// an attempt.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
func (h *PreAuthorizedCodeHandler) validateTxCode(ctx context.Context, config *oauth2.CredentialIssuerConfig, state *oauth2.CredentialOfferState, client oauth2.Client, txCode string) (err error) {
	// OpenID4VCI 1.0 Section 6.1.
	switch required := state.TxCodeSignature != ""; {
	// ASVS v5.0.0-6.6.2: an out-of-band code must be bound to its request, so an offer which has a tx_code is refused
	// without it.
	case required && txCode == "":
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The 'tx_code' parameter is required."))
	case !required && txCode != "":
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The 'tx_code' parameter must not be sent as the Credential Offer has none."))
	case !required:
		return nil
	}

	var attempts int

	// OpenID4VCI 1.0 Section 13.6.
	// ASVS v5.0.0-6.6.3, v5.0.0-15.4.2: an out-of-band code must be protected against brute force, so an attempt is
	// reserved atomically before the value is compared.
	switch attempts, err = h.Storage.ReserveCredentialOfferTxCodeAttempt(ctx, state.ID, config.TxCodeMaxAttempts); {
	case err == nil:
	case errors.Is(err, oauth2.ErrCredentialOfferTxCodeExhausted):
		return h.burn(ctx, state)
	case errors.Is(err, oauth2.ErrCredentialOfferConsumed):
		return h.replayed(ctx, config, state, client, txCode)
	case errors.Is(err, oauth2.ErrNotFound):
		return errorsx.WithStack(errInvalidPreAuthorizedCode.WithWrap(err).WithDebug("The Credential Offer no longer exists."))
	default:
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	var match bool

	if match, err = isTxCode(ctx, config, state, txCode); err != nil {
		_ = h.Storage.ReleaseCredentialOfferTxCodeAttempt(context.WithoutCancel(ctx), state.ID)

		return err
	}

	if match {
		if err = h.Storage.ReleaseCredentialOfferTxCodeAttempt(ctx, state.ID); err != nil {
			return errorsx.WithStack(oauth2.ServerFailureError(err))
		}

		return nil
	}

	// ASVS v5.0.0-6.6.3: an out-of-band code must be protected against brute force, so the last wrong attempt ends the
	// pre-authorized code.
	if attempts >= config.TxCodeMaxAttempts {
		return h.burn(ctx, state)
	}

	return errorsx.WithStack(errInvalidTxCode)
}

// burn ends a pre-authorized code which has no 'tx_code' attempt left and returns the error of a wrong 'tx_code'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.6
func (h *PreAuthorizedCodeHandler) burn(ctx context.Context, state *oauth2.CredentialOfferState) (err error) {
	if err = h.Storage.ConsumeCredentialOfferPreAuthorizedCode(ctx, state.ID); err != nil && !errors.Is(err, oauth2.ErrCredentialOfferConsumed) {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return errorsx.WithStack(errInvalidTxCode)
}

// grant grants the request the scopes, the Credential Issuer audience and the authorization details the offer covers,
// narrowed by the request, with the session and request identifier of the pre-authorized grant.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
//
//nolint:gocyclo
func (h *PreAuthorizedCodeHandler) grant(ctx context.Context, config *oauth2.CredentialIssuerConfig, state *oauth2.CredentialOfferState, grant oauth2.Requester, request oauth2.AccessRequester) (err error) {
	issuer := h.Config.GetIssuer(ctx)

	for _, target := range append(slices.Clone(request.GetRequestedAudience()), request.GetRequestedResource()...) {
		// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, so only the Credential Issuer can be
		// requested.
		if target != issuer {
			return errorsx.WithStack(oauth2.ErrInvalidTarget.WithHint("The pre-authorized code grant only issues access tokens for the Credential Issuer.").WithDebugf("The requested audience or resource '%s' is not the Credential Issuer.", target))
		}
	}

	requested, offered := request.GetRequestedScopes(), grant.GetRequestedScopes()

	// OpenID4VCI 1.0 Section 6.1: the request may narrow the offer, not exceed it.
	for _, scope := range requested {
		// ASVS v5.0.0-10.4.11: only the required scopes may be assigned, so the request can not exceed the Credential
		// Offer.
		if !slices.Contains(offered, scope) {
			return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The requested scope exceeds the Credential Offer.").WithDebugf("The scope '%s' is not offered.", scope))
		}
	}

	details := request.GetRequestedAuthorizationDetails()

	if err = oauth2.ValidateAuthorizationDetails(ctx, h.Config, request, details); err != nil {
		return err
	}

	for _, detail := range details {
		if detail.Type != oauth2.AuthorizationDetailsTypeOpenIDCredential {
			return errorsx.WithStack(oauth2.ErrInvalidAuthorizationDetails.WithHint("The pre-authorized code grant only grants authorization details of the type 'openid_credential'.").WithDebugf("The authorization details type '%s' is not granted.", detail.Type))
		}
	}

	named := oauth2.CredentialConfigurationIDs(details)

	// OpenID4VCI 1.0 Section 6.2: one detail per credential configuration.
	if len(named) != len(details) {
		return errorsx.WithStack(oauth2.ErrInvalidAuthorizationDetails.WithHint("A credential configuration must not be requested by more than one authorization details object."))
	}

	for _, id := range named {
		// ASVS v5.0.0-10.4.11: only the required permissions may be assigned, so the request can not exceed the
		// Credential Offer.
		if !slices.Contains(state.ConfigurationIDs, id) {
			return errorsx.WithStack(oauth2.ErrInvalidAuthorizationDetails.WithHint("The requested authorization details exceed the Credential Offer.").WithDebugf("The credential configuration '%s' is not offered.", id))
		}
	}

	var (
		all, scoped []string
		scopes      = slices.Clone(requested)
	)

	if len(requested) == 0 {
		scopes = slices.Clone(state.Scopes)
	}

	for _, id := range state.ConfigurationIDs {
		configuration := config.Configuration(id)
		if configuration == nil {
			continue
		}

		all = append(all, id)

		switch {
		case len(requested) != 0:
			if configuration.Scope != "" && slices.Contains(requested, configuration.Scope) {
				scoped = append(scoped, id)
			}
		case len(details) == 0:
			scoped = append(scoped, id)

			fallthrough
		case slices.Contains(named, id):
			if configuration.Scope != "" && !slices.Contains(scopes, configuration.Scope) {
				scopes = append(scopes, configuration.Scope)
			}
		}
	}

	if len(scoped) == 0 && len(named) == 0 {
		return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The request must cover at least one offered credential configuration."))
	}

	if client := request.GetClient(); !isAnonymousClient(client) {
		strategy := h.Config.GetScopeStrategy(ctx)

		for _, scope := range scopes {
			// ASVS v5.0.0-10.4.11: only the scopes assigned to a client may be granted.
			if !strategy(client.GetScopes(), scope) {
				return errorsx.WithStack(oauth2.ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the offered scopes.").WithDebugf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
			}
		}
	}

	var assigned oauth2.AuthorizationDetails

	// OpenID4VCI 1.0 Section 6.2: every covered configuration gets its 'credential_identifiers'. Only details the client
	// sent are limited by the types the client may request.
	if len(details) == 0 {
		assigned = withCredentialIdentifiers(config, nil, nil, scoped)
	} else {
		offered := withCredentialIdentifiers(config, nil, nil, all)

		// OpenID4VCI 1.0 Section 5.1.2: an offered configuration the client names is not derived from a scope.
		for _, detail := range offered {
			delete(detail.Extra, oauth2.CredentialMemberDerivedFromScope)
		}

		if assigned, err = oauth2.AssignAuthorizationDetails(ctx, h.Config, request, offered); err != nil {
			return err
		}

		assigned = withRequestedClaims(withCredentialIdentifiers(config, assigned, oauth2.CredentialConfigurationIDs(assigned), scoped), details)
	}

	session := grant.GetSession().Clone()

	request.SetID(state.RequestID)
	request.SetSession(session)
	request.SetRequestedScopes(scopes)

	for _, scope := range scopes {
		request.GrantScope(scope)
	}

	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, which is the Credential Issuer.
	request.GrantAudience(issuer)
	request.SetRequestedAuthorizationDetails(assigned)
	request.SetGrantedAuthorizationDetails(assigned)

	client := request.GetClient()
	now := oauth2.GetClock(ctx, h.Config).NowUTC()
	mode := h.refreshTokenMode(ctx, request)

	oauth2.RecordRefreshTokenMode(session, mode)

	if mode != oauth2.RefreshTokenModeNone {
		// ASVS v5.0.0-10.4.8: a refresh token must have an absolute expiry, whose deadline is recorded here when one is
		// configured.
		if err = oauth2.RecordRefreshTokenExpiryDeadline(ctx, h.Config, client, session, now); err != nil {
			return err
		}
	}

	lifespan := oauth2.GetEffectiveLifespan(client, oauth2.GrantTypePreAuthorizedCode, oauth2.AccessToken, h.Config.GetAccessTokenLifespan(ctx))

	session.SetExpiresAt(oauth2.AccessToken, oauth2.CapToExpiryDeadline(session, now.Add(lifespan).Truncate(jwt.TimePrecision)))

	lifespan = oauth2.GetEffectiveLifespan(client, oauth2.GrantTypePreAuthorizedCode, oauth2.RefreshToken, h.Config.GetRefreshTokenLifespan(ctx))

	if expires := oauth2.RefreshTokenExpiry(session, lifespan, now); !expires.IsZero() {
		session.SetExpiresAt(oauth2.RefreshToken, expires)
	}

	return nil
}

// withRequestedClaims sets the 'claims' member of each assigned 'openid_credential' detail to that of the requested
// detail naming the same credential configuration. The details are modified in place.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1.1
func withRequestedClaims(assigned, requested oauth2.AuthorizationDetails) oauth2.AuthorizationDetails {
	for _, detail := range requested {
		claims, ok := detail.Extra[oauth2.CredentialMemberClaims]
		if !ok {
			continue
		}

		id := detail.Extra[oauth2.CredentialMemberConfigurationID]

		for i := range assigned {
			if assigned[i].Type == oauth2.AuthorizationDetailsTypeOpenIDCredential && assigned[i].Extra[oauth2.CredentialMemberConfigurationID] == id {
				assigned[i].Extra[oauth2.CredentialMemberClaims] = claims
			}
		}
	}

	return assigned
}

// refreshTokenMode returns the mode of the refresh token the request is issued, which is none for an anonymous client
// as it cannot authenticate a refresh, and otherwise follows the policy of the client and the granted scopes.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
func (h *PreAuthorizedCodeHandler) refreshTokenMode(ctx context.Context, request oauth2.AccessRequester) oauth2.RefreshTokenMode {
	client := request.GetClient()

	// ASVS v5.0.0-10.4.4, v5.0.0-10.4.5: a refresh token must be bound to its client, so an anonymous client or one
	// without the grant gets none.
	if isAnonymousClient(client) || !client.GetGrantTypes().Has(consts.GrantTypeRefreshToken) {
		return oauth2.RefreshTokenModeNone
	}

	return oauth2.GetRefreshTokenModeForScopes(h.Config.GetRefreshTokenScopes(ctx), h.Config.GetRefreshTokenOnlineScopes(ctx), request.GetGrantedScopes())
}

// credentialIssuerConfig returns the Credential Issuer configuration, or nil when the handler is inert.
func (h *PreAuthorizedCodeHandler) credentialIssuerConfig(ctx context.Context) *oauth2.CredentialIssuerConfig {
	provider, ok := h.Config.(oauth2.CredentialIssuerConfigProvider)
	if !ok || h.Config.GetIssuer(ctx) == "" {
		return nil
	}

	return provider.GetCredentialIssuerConfig(ctx)
}

// isTxCode reports whether the 'tx_code' is the one of the offer, comparing its signatures in constant time.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func isTxCode(ctx context.Context, config *oauth2.CredentialIssuerConfig, state *oauth2.CredentialOfferState, txCode string) (match bool, err error) {
	strategy, ok := config.Strategy.(oauth2.CredentialOfferTxCodeStrategy)
	if !ok {
		return false, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer strategy does not implement oauth2.CredentialOfferTxCodeStrategy."))
	}

	var signatures []string

	if signatures, err = strategy.CredentialOfferTxCodeSignatures(ctx, state.PreAuthorizedCodeSignature, txCode); err != nil {
		return false, strategyError(err)
	}

	equal := 0

	for _, signature := range signatures {
		// ASVS v5.0.0-11.2.4: cryptographic comparisons must be constant time, and every candidate is compared.
		equal |= subtle.ConstantTimeCompare([]byte(signature), []byte(state.TxCodeSignature))
	}

	return equal == 1, nil
}

// isAnonymousClient reports whether the request identified no client.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1
func isAnonymousClient(client oauth2.Client) bool {
	return client == nil || client.GetID() == ""
}

// isOfferClient reports whether the client may redeem the offer, which an anonymous client may not when the offer is
// restricted to a client.
func isOfferClient(state *oauth2.CredentialOfferState, client oauth2.Client) bool {
	if state.ClientID == "" {
		return true
	}

	return !isAnonymousClient(client) && client.GetID() == state.ClientID
}
