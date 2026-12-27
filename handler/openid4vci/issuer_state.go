// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"errors"
	"slices"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ValidateAuthorizeRequest implements oauth2.AuthorizeRequestValidator. A request carrying 'issuer_state' must name a
// Credential Offer which is known, unexpired and unused, which is not restricted to another client, and which offers
// every credential configuration the request asks for by scope or 'openid_credential' authorization details. A request
// redeemed from a pushed authorization request is not checked for expiry, as it was when it was pushed.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
func (h *AuthorizeHandler) ValidateAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	value := request.GetRequestForm().Get(consts.FormParameterIssuerState)
	if value == "" {
		return nil
	}

	config := h.credentialIssuerConfig(ctx)
	if config == nil {
		return nil
	}

	var state *oauth2.CredentialOfferState

	if state, err = h.credentialOfferByIssuerState(ctx, config, value); err != nil {
		return err
	}

	// OpenID4VCI 1.0 Section 4.1.1: the offer is short lived.
	// ASVS v5.0.0-2.3.1: a flow must run in order, so an expired Credential Offer is refused. A pushed request was
	// checked when it was pushed.
	if !isPushedAuthorizeRequest(request) && !oauth2.GetClock(ctx, h.Config).NowUTC().Before(state.ExpiresAt) {
		return errorsx.WithStack(errInvalidIssuerState.WithDebug("The Credential Offer has expired."))
	}

	// ASVS v5.0.0-2.3.1: a flow must run in order and without replay, so an issuer_state which was used is refused.
	if state.IssuerStateConsumed {
		return errorsx.WithStack(errInvalidIssuerState.WithDebug("The 'issuer_state' has already been used."))
	}

	if err = validateIssuerStateClient(state, request); err != nil {
		return err
	}

	// OpenID4VCI 1.0 Section 5.1.3: the request must not exceed the offer.
	requested := scopedCredentialConfigurationIDs(config, request.GetRequestedScopes())
	requested = append(requested, oauth2.CredentialConfigurationIDs(request.GetRequestedAuthorizationDetails())...)

	for _, id := range requested {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so the request must not exceed the Credential Offer.
		if !slices.Contains(state.ConfigurationIDs, id) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The authorization request asks for a credential configuration the Credential Offer does not offer.").WithDebugf("The credential configuration '%s' is not offered.", id))
		}
	}

	return nil
}

// issuerStateOffer returns the Credential Offer of a request which carries 'issuer_state', or nil when it carries none.
// The offer must not be restricted to another client, and the authenticated subject must be the subject of the offer
// when it has one.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
func (h *AuthorizeHandler) issuerStateOffer(ctx context.Context, config *oauth2.CredentialIssuerConfig, request oauth2.AuthorizeRequester) (state *oauth2.CredentialOfferState, err error) {
	value := request.GetRequestForm().Get(consts.FormParameterIssuerState)
	if value == "" {
		return nil, nil
	}

	if state, err = h.credentialOfferByIssuerState(ctx, config, value); err != nil {
		return nil, err
	}

	if err = validateIssuerStateClient(state, request); err != nil {
		return nil, err
	}

	if state.Subject != "" {
		// ASVS v5.0.0-2.3.1, v5.0.0-8.2.2: access to data must be restricted to its owner, so only the subject of a
		// Credential Offer can use it.
		if session := request.GetSession(); session == nil || session.GetSubject() != state.Subject {
			return nil, errorsx.WithStack(oauth2.ErrAccessDenied.WithHint("The end user is not the subject of the Credential Offer."))
		}
	}

	return state, nil
}

// consumeIssuerState consumes the 'issuer_state' of the offer, which is nil when the request carries none, once the end
// user has authenticated and consented. Every granted credential configuration must be offered. The expiry is not
// checked again.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
func (h *AuthorizeHandler) consumeIssuerState(ctx context.Context, state *oauth2.CredentialOfferState, granted []string) (err error) {
	if state == nil {
		return nil
	}

	for _, id := range granted {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so what was granted must not exceed the Credential Offer.
		if !slices.Contains(state.ConfigurationIDs, id) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The authorization grants a credential configuration the Credential Offer does not offer.").WithDebugf("The credential configuration '%s' is not offered.", id))
		}
	}

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: a single use value must be checked and consumed in one atomic operation, which
	// the storage does.
	if err = h.Storage.ConsumeCredentialOfferIssuerState(ctx, state.ID); err != nil {
		if errors.Is(err, oauth2.ErrCredentialOfferConsumed) || errors.Is(err, oauth2.ErrNotFound) {
			return errorsx.WithStack(errInvalidIssuerState.WithWrap(err).WithDebug("The 'issuer_state' has already been used."))
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}

func (h *AuthorizeHandler) credentialOfferByIssuerState(ctx context.Context, config *oauth2.CredentialIssuerConfig, value string) (state *oauth2.CredentialOfferState, err error) {
	if h.Storage == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The storage does not implement oauth2.CredentialOfferStorage."))
	}

	if config.Strategy == nil {
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebug("The Credential Issuer has no strategy."))
	}

	var signature string

	if signature, err = config.Strategy.CredentialOfferHandleSignature(ctx, value); err != nil {
		if errors.Is(err, oauth2.ErrNotFound) {
			return nil, errorsx.WithStack(errInvalidIssuerState.WithDebug("The 'issuer_state' was not issued by the Credential Issuer."))
		}

		return nil, strategyError(err)
	}

	if state, err = h.Storage.GetCredentialOfferSessionByIssuerState(ctx, signature); err != nil {
		if errors.Is(err, oauth2.ErrNotFound) {
			return nil, errorsx.WithStack(errInvalidIssuerState.WithWrap(err).WithDebug("The 'issuer_state' does not belong to a Credential Offer."))
		}

		return nil, errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return state, nil
}

// credentialIssuerConfig returns the Credential Issuer configuration, or nil when the handler is inert.
func (h *AuthorizeHandler) credentialIssuerConfig(ctx context.Context) *oauth2.CredentialIssuerConfig {
	provider, ok := h.Config.(oauth2.CredentialIssuerConfigProvider)
	if !ok || h.Config.GetIssuer(ctx) == "" {
		return nil
	}

	return provider.GetCredentialIssuerConfig(ctx)
}

func validateIssuerStateClient(state *oauth2.CredentialOfferState, request oauth2.AuthorizeRequester) (err error) {
	if state.ClientID == "" {
		return nil
	}

	var id string

	if client := request.GetClient(); client != nil {
		id = client.GetID()
	}

	// ASVS v5.0.0-8.2.2: access to data must be restricted to its owner, so a Credential Offer for one client is
	// refused to another.
	if id != state.ClientID {
		return errorsx.WithStack(errInvalidIssuerState.WithDebugf("The Credential Offer is for the client '%s' but the request is from the client '%s'.", state.ClientID, id))
	}

	return nil
}

// isPushedAuthorizeRequest reports whether the request was redeemed from a pushed authorization request, whose session
// carries the expiry of the pushed request.
func isPushedAuthorizeRequest(request oauth2.AuthorizeRequester) bool {
	session := request.GetSession()

	return session != nil && !session.GetExpiresAt(oauth2.PushedAuthorizeRequestContext).IsZero()
}

// strategyError returns an error of the strategy which is not an *oauth2.RFC6749Error as oauth2.ErrServerError.
func strategyError(err error) error {
	if _, ok := oauth2.AsRFC6749Error(err); ok {
		return err
	}

	return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
}
