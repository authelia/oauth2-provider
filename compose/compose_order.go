// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"errors"
	"fmt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/ciba"
	"authelia.com/provider/oauth2/handler/grantmgmt"
	"authelia.com/provider/oauth2/handler/idjag"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/oidckb"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/openid4vci"
	"authelia.com/provider/oauth2/handler/pkce"
	"authelia.com/provider/oauth2/handler/rfc8628"
	"authelia.com/provider/oauth2/handler/rfc8693"
	"authelia.com/provider/oauth2/handler/rfc9449"
)

// ValidateHandlerOrder returns an error for every handler in config which is registered in an order it does not work
// in, each wrapping ErrHandlerOrder, or nil when there is none. Compose calls it and panics on an error, so a
// configuration built with Compose and the factories in this package is always checked. A configuration which sets
// the handler lists on oauth2.Config itself, or composes the factories in its own order, should call it once the
// handlers are registered.
//
// The rules are:
//
//   - Every openid.OpenIDConnectExplicitHandler must follow the hoauth2.AuthorizeExplicitGrantHandler, and every
//     pkce.Handler must follow the hoauth2.AuthorizeExplicitGrantHandler and the openid.OpenIDConnectHybridHandler, in
//     the authorize endpoint handlers. Each records a session keyed by the authorization code the handler it follows
//     issues, so registered first it finds no code and fails the request.
//   - Every openid4vci.AuthorizeHandler must precede the hoauth2.AuthorizeExplicitGrantHandler, the
//     hoauth2.AuthorizeImplicitGrantTypeHandler and the openid.OpenIDConnectHybridHandler in the authorize endpoint
//     handlers, as it grants the Credential Issuer audience and authorization details on the request each persists or
//     issues an access token for.
//   - Every pkce.Handler must follow the hoauth2.AuthorizeExplicitGrantHandler in the token endpoint handlers. The
//     PKCE request session is removed once the token request succeeds, so the authorization code must already be
//     invalidated; otherwise a request failing in between leaves the code redeemable without its PKCE binding.
//   - Every openid.OpenIDConnectExplicitHandler must follow the hoauth2.AuthorizeExplicitGrantHandler, every
//     openid.OpenIDConnectRefreshHandler must follow the hoauth2.RefreshTokenGrantHandler, and every
//     openid.OpenIDConnectDeviceAuthorizeHandler must follow the rfc8628.DeviceAuthorizeTokenEndpointHandler in the
//     token endpoint handlers. Each computes the ID Token 'at_hash' claim from the access token the OAuth 2.0 grant
//     handler adds to the response, so registered first it hashes an empty access token.
//   - Every oidckb.Handler and every idjag.RedeemHandler must follow the rfc9449.Handler in the token endpoint binding
//     handlers, as each consumes the DPoP proof rfc9449.Handler publishes.
//   - Every idjag.RedeemHandler registered in the token endpoint handlers must also be registered in the token
//     endpoint binding handlers, as it enforces the grant's 'cnf' claim there.
//   - A pkce.Handler registered in the authorize endpoint handlers or the token endpoint handlers must be registered
//     in both. At the authorize endpoint it validates and records the 'code_challenge', and at the token endpoint it
//     checks the 'code_verifier' against it, so registered in only one the code is not bound to the client, though
//     the discovery metadata and the 'redirect_uri' token request parameter policy rely on it (see RFC 7636 Section 4.6
//     and OAuth 2.1 Section 10.2).
//   - Every oidckb.UserAuthorizeHandler must precede the rfc8628.UserAuthorizeHandler in the RFC 8628 user authorize
//     endpoint handlers, as it records the granted key binding onto the session rfc8628.UserAuthorizeHandler persists.
//   - Every openid.OpenIDConnectDeviceAuthorizeHandler must precede the rfc8628.UserAuthorizeHandler in the RFC 8628
//     user authorize endpoint handlers, so an approval it rejects, such as one for a reused 'nonce', is not recorded
//     (see RFC 8628 Section 3.3), and must follow every oidckb.UserAuthorizeHandler, as it persists the session the
//     granted key binding is recorded onto.
//   - When any RFC 8693 handler is registered in the token endpoint handlers, an rfc8693.TokenExchangeGrantHandler
//     must precede every RFC 8693 token type handler and an rfc8693.ActorTokenValidationHandler must follow every
//     one, the order RFC8693TokenExchangeFactories declares. The grant handler validates the request and writes the
//     RFC 8693 Section 4.1 'act' claim the token type handlers issue, and the validation handler enforces the RFC
//     8693 Section 4.4 'may_act' claim on the tokens they validate.
//   - Every rfc8693.TxnTokenTypeHandler is an RFC 8693 token type handler for that rule, and no other RFC 8693 token
//     type handler may follow it, as it is the last to decline a request which is not for a Transaction Token (see
//     draft-ietf-oauth-transaction-tokens-11 Section 11.2).
//   - Every openid.OpenIDConnectCIBAHandler must precede the ciba.EndpointHandler in the backchannel authentication
//     endpoint handlers, so a reused 'nonce' is rejected before the request is persisted, and must follow the
//     ciba.DecisionHandler in the backchannel authentication decision handlers, so only the decision which was
//     recorded writes an OpenID Connect session.
//   - Every grantmgmt.Handler must precede the ciba.DecisionHandler in the backchannel authentication decision
//     handlers, so the permissions of a merged grant are granted on the request before the ciba.DecisionHandler
//     persists it.
//   - Every oidckb.Handler must follow the rfc9449.Handler in the backchannel authentication endpoint binding
//     handlers, as it reads the DPoP proof key rfc9449.Handler records on the session.
//   - Every openid.OpenIDConnectCIBAHandler must follow the ciba.TokenEndpointHandler in the token endpoint handlers,
//     as it requires the scopes the ciba.TokenEndpointHandler grants and computes the ID Token 'at_hash' claim from
//     the access token it issues.
//
// Except for the RFC 8693 rule, a rule only applies when both handlers are registered.
func ValidateHandlerOrder(config *oauth2.Config) (err error) {
	return errors.Join(
		validateAuthorizeEndpointHandlerOrder(config),
		validateTokenEndpointHandlerOrder(config),
		validateRFC8693HandlerOrder(config),
		validateTokenEndpointBindingHandlerOrder(config),
		validateIDJAGRedeemHandlerBinding(config),
		validatePKCEHandlerRegistration(config),
		validateRFC8628UserAuthorizeHandlerOrder(config),
		validateCIBAHandlerOrder(config),
		validateBackChannelAuthenticationBindingHandlerOrder(config),
	)
}

func validateBackChannelAuthenticationBindingHandlerOrder(config *oauth2.Config) (err error) {
	if handlerPrecedes[*oidckb.Handler, *rfc9449.Handler](config.BackChannelAuthenticationEndpointBindingHandlers) {
		return errHandlerOrder("the rfc9449.Handler (DPoPTokenFactory) must be registered before the oidckb.Handler (OpenIDConnectKeyBindingFactory) in the backchannel authentication endpoint binding handlers, as it reads the DPoP proof key the rfc9449.Handler records")
	}

	return nil
}

func validateAuthorizeEndpointHandlerOrder(config *oauth2.Config) (err error) {
	handlers := config.AuthorizeEndpointHandlers

	if handlerPrecedes[*openid.OpenIDConnectExplicitHandler, *hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectExplicitHandler (OpenIDConnectExplicitFactory) must be registered after the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory) in the authorize endpoint handlers, as it records the OpenID Connect session under the authorization code the hoauth2.AuthorizeExplicitGrantHandler issues"))
	}

	if handlerPrecedes[*pkce.Handler, *hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the pkce.Handler (OAuth2PKCEFactory) must be registered after the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory) in the authorize endpoint handlers, as it records the PKCE request session under the authorization code the hoauth2.AuthorizeExplicitGrantHandler issues"))
	}

	if handlerPrecedes[*pkce.Handler, *openid.OpenIDConnectHybridHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the pkce.Handler (OAuth2PKCEFactory) must be registered after the openid.OpenIDConnectHybridHandler (OpenIDConnectHybridFactory) in the authorize endpoint handlers, as it records the PKCE request session under the authorization code the openid.OpenIDConnectHybridHandler issues"))
	}

	if handlerFollows[*openid4vci.AuthorizeHandler, *hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeExplicitGrantHandler persists"))
	}

	if handlerFollows[*openid4vci.AuthorizeHandler, *hoauth2.AuthorizeImplicitGrantTypeHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the hoauth2.AuthorizeImplicitGrantTypeHandler (OAuth2AuthorizeImplicitFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the hoauth2.AuthorizeImplicitGrantTypeHandler issues an access token for"))
	}

	if handlerFollows[*openid4vci.AuthorizeHandler, *openid.OpenIDConnectHybridHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid4vci.AuthorizeHandler (OpenID4VCIFactory) must be registered before the openid.OpenIDConnectHybridHandler (OpenIDConnectHybridFactory) in the authorize endpoint handlers, as it grants the Credential Issuer audience and authorization details on the request the openid.OpenIDConnectHybridHandler persists"))
	}

	return err
}

func validateTokenEndpointHandlerOrder(config *oauth2.Config) (err error) {
	handlers := config.TokenEndpointHandlers

	// ASVS v5.0.0-2.3.1: a flow must be processed in its expected order, so the PKCE session is only removed after the
	// code is used.
	if handlerPrecedes[*pkce.Handler, *hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the pkce.Handler (OAuth2PKCEFactory) must be registered after the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory), as it removes the PKCE request session which must outlive the authorization code"))
	}

	if handlerPrecedes[*openid.OpenIDConnectExplicitHandler, *hoauth2.AuthorizeExplicitGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectExplicitHandler (OpenIDConnectExplicitFactory) must be registered after the hoauth2.AuthorizeExplicitGrantHandler (OAuth2AuthorizeExplicitFactory), as it computes the ID Token 'at_hash' claim from the access token the hoauth2.AuthorizeExplicitGrantHandler issues, and requires an OpenID Connect session for the 'openid' scope among the granted scopes the hoauth2.AuthorizeExplicitGrantHandler populates"))
	}

	if handlerPrecedes[*openid.OpenIDConnectRefreshHandler, *hoauth2.RefreshTokenGrantHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectRefreshHandler (OpenIDConnectRefreshFactory) must be registered after the hoauth2.RefreshTokenGrantHandler (OAuth2RefreshTokenGrantFactory), as it computes the ID Token 'at_hash' claim from the access token the hoauth2.RefreshTokenGrantHandler issues"))
	}

	if handlerPrecedes[*openid.OpenIDConnectDeviceAuthorizeHandler, *rfc8628.DeviceAuthorizeTokenEndpointHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectDeviceAuthorizeHandler (OpenIDConnectDeviceAuthorizeFactory) must be registered after the rfc8628.DeviceAuthorizeTokenEndpointHandler (RFC8628DeviceAuthorizeTokenFactory), as it computes the ID Token 'at_hash' claim from the access token the rfc8628.DeviceAuthorizeTokenEndpointHandler issues"))
	}

	if handlerPrecedes[*openid.OpenIDConnectCIBAHandler, *ciba.TokenEndpointHandler](handlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectCIBAHandler (OpenIDConnectCIBAFactory) must be registered after the ciba.TokenEndpointHandler (CIBATokenFactory), as it requires the scopes the ciba.TokenEndpointHandler grants and computes the ID Token 'at_hash' claim from the access token it issues"))
	}

	return err
}

func handlerPrecedes[Dependent, Dependency, Handler any](handlers []Handler) bool {
	var dependency, unordered bool

	for _, handler := range handlers {
		if _, ok := any(handler).(Dependency); ok {
			dependency = true
		} else if _, ok = any(handler).(Dependent); ok && !dependency {
			unordered = true
		}
	}

	return unordered && dependency
}

// handlerFollows reports whether any Later handler follows any Earlier handler.
func handlerFollows[Later, Earlier, Handler any](handlers []Handler) bool {
	var earlier bool

	for _, handler := range handlers {
		if _, ok := any(handler).(Earlier); ok {
			earlier = true
		} else if _, ok = any(handler).(Later); ok && earlier {
			return true
		}
	}

	return false
}

//nolint:gocyclo
func validateRFC8693HandlerOrder(config *oauth2.Config) (err error) {
	var grant, typed, validator, txn, grantUnordered, validatorUnordered, txnUnordered bool

	for _, handler := range config.TokenEndpointHandlers {
		switch handler.(type) {
		case *rfc8693.TokenExchangeGrantHandler:
			grant = true

			if typed {
				grantUnordered = true
			}
		case *rfc8693.AccessTokenTypeHandler, *rfc8693.RefreshTokenTypeHandler, *rfc8693.IDTokenTypeHandler, *rfc8693.CustomJWTTypeHandler, *idjag.IssueHandler, *rfc8693.TxnTokenTypeHandler:
			typed = true

			if validator {
				validatorUnordered = true
			}

			if _, ok := handler.(*rfc8693.TxnTokenTypeHandler); ok {
				txn = true
			} else if txn {
				txnUnordered = true
			}
		case *rfc8693.ActorTokenValidationHandler:
			validator = true
		}
	}

	if !grant && !typed && !validator {
		return nil
	}

	switch {
	case !grant:
		err = errors.Join(err, errHandlerOrder("the rfc8693.TokenExchangeGrantHandler (RFC8693TokenExchangeGrantFactory) must be registered with the other RFC 8693 handlers, as it validates the token exchange request and writes the 'act' claim"))
	case grantUnordered:
		err = errors.Join(err, errHandlerOrder("the rfc8693.TokenExchangeGrantHandler (RFC8693TokenExchangeGrantFactory) must be registered before every RFC 8693 token type handler, as it writes the 'act' claim onto the session they issue the token from"))
	}

	switch {
	// ASVS v5.0.0-8.2.1, v5.0.0-16.5.3: a control which can not work must not fail open, so a token exchange which
	// would not enforce 'may_act' is an error.
	case !validator:
		err = errors.Join(err, errHandlerOrder("the rfc8693.ActorTokenValidationHandler (RFC8693ActorTokenValidationFactory) must be registered with the other RFC 8693 handlers, as it requires a validated subject token and enforces the 'may_act' claim"))
	// ASVS v5.0.0-8.2.1, v5.0.0-16.5.3: a control which can not work must not fail open, so enforcing 'may_act' before
	// the token which has it is validated is an error.
	case validatorUnordered:
		err = errors.Join(err, errHandlerOrder("the rfc8693.ActorTokenValidationHandler (RFC8693ActorTokenValidationFactory) must be registered after every RFC 8693 token type handler, as it enforces the 'may_act' claim on the tokens they validate"))
	}

	if txnUnordered {
		err = errors.Join(err, errHandlerOrder("the rfc8693.TxnTokenTypeHandler (RFC8693TxnTokenTypeFactory) must be registered after every other RFC 8693 token type handler, as it is the last to decline a request which is not for a Transaction Token"))
	}

	return err
}

// validateTokenEndpointBindingHandlerOrder returns an error when an oidckb.Handler or idjag.RedeemHandler precedes the
// rfc9449.Handler in the token endpoint binding handlers, as each consumes the validated proof it publishes.
//
// Either consumer without any rfc9449.Handler is not an error: another handler may publish the proof via
// oauth2.PublishDPoPProof.
func validateTokenEndpointBindingHandlerOrder(config *oauth2.Config) (err error) {
	var dpop, keyBindingUnordered, idjagUnordered bool

	// Walked in order as Config.TokenEndpointBindingHandlers is exported and may hold more than one handler of each
	// type.
	for _, handler := range config.TokenEndpointBindingHandlers {
		switch handler.(type) {
		case *rfc9449.Handler:
			dpop = true
		case *oidckb.Handler:
			if !dpop {
				keyBindingUnordered = true
			}
		case *idjag.RedeemHandler:
			if !dpop {
				idjagUnordered = true
			}
		}
	}

	// A consumer with no rfc9449.Handler registered at all is the custom publisher configuration described above, not
	// an ordering fault.
	if !dpop {
		return nil
	}

	if keyBindingUnordered {
		err = errors.Join(err, errHandlerOrder("the rfc9449.Handler (DPoPTokenFactory) must be registered before the oidckb.Handler (OpenIDConnectKeyBindingFactory), as it consumes the DPoP proof the rfc9449.Handler publishes"))
	}

	if idjagUnordered {
		err = errors.Join(err, errHandlerOrder("the rfc9449.Handler (DPoPTokenFactory) must be registered before the idjag.RedeemHandler (IDJAGRedeemFactory), as it enforces the ID-JAG 'cnf' claim against the DPoP proof the rfc9449.Handler publishes"))
	}

	return err
}

func validatePKCEHandlerRegistration(config *oauth2.Config) (err error) {
	authorize := registered[*pkce.Handler](config.AuthorizeEndpointHandlers)
	token := registered[*pkce.Handler](config.TokenEndpointHandlers)

	// ASVS v5.0.0-10.4.6, v5.0.0-16.5.3: PKCE must be verified, so having its handler at only one of the two endpoints
	// is an error.
	switch {
	case authorize && !token:
		return errHandlerOrder("the pkce.Handler (OAuth2PKCEFactory) must also be registered in the token endpoint handlers, as it checks the 'code_verifier' there")
	case token && !authorize:
		return errHandlerOrder("the pkce.Handler (OAuth2PKCEFactory) must also be registered in the authorize endpoint handlers, as it validates and records the 'code_challenge' there")
	default:
		return nil
	}
}

func validateIDJAGRedeemHandlerBinding(config *oauth2.Config) (err error) {
	// ASVS v5.0.0-10.4.14, v5.0.0-16.5.3: a control which can not work must not fail open, so a redemption handler
	// which would not check the key the grant is bound to is an error.
	if registered[*idjag.RedeemHandler](config.TokenEndpointHandlers) && !registered[*idjag.RedeemHandler](config.TokenEndpointBindingHandlers) {
		return errHandlerOrder("the idjag.RedeemHandler (IDJAGRedeemFactory) must also be registered in the token endpoint binding handlers, as it enforces the ID-JAG 'cnf' claim there")
	}

	return nil
}

func errHandlerOrder(reason string) error {
	return fmt.Errorf("%w: %s", ErrHandlerOrder, reason)
}

// validateRFC8628UserAuthorizeHandlerOrder returns an error when an oidckb.UserAuthorizeHandler or an
// openid.OpenIDConnectDeviceAuthorizeHandler is registered after rfc8628.UserAuthorizeHandler, which persists the
// device code session with the decision, or an oidckb.UserAuthorizeHandler is registered after an
// openid.OpenIDConnectDeviceAuthorizeHandler, which persists the OpenID Connect session.
func validateRFC8628UserAuthorizeHandlerOrder(config *oauth2.Config) (err error) {
	var device, connect, bindingUnordered, connectUnordered, connectBindingUnordered bool

	// Walked in order for the reason validateTokenEndpointBindingHandlerOrder is: neither handler may follow an
	// rfc8628.UserAuthorizeHandler, which one index per type cannot express for a list carrying more than one of
	// either.
	for _, handler := range config.RFC8628UserAuthorizeEndpointHandlers {
		switch handler.(type) {
		case *rfc8628.UserAuthorizeHandler:
			device = true
		case *oidckb.UserAuthorizeHandler:
			if device {
				bindingUnordered = true
			}

			if connect {
				connectBindingUnordered = true
			}
		case *openid.OpenIDConnectDeviceAuthorizeHandler:
			connect = true

			if device {
				connectUnordered = true
			}
		}
	}

	if bindingUnordered {
		err = errors.Join(err, errHandlerOrder("the oidckb.UserAuthorizeHandler (OpenIDConnectKeyBindingUserAuthorizeFactory) must be registered before the rfc8628.UserAuthorizeHandler (RFC8628UserAuthorizeFactory), as it records the granted key binding onto the device code session the rfc8628.UserAuthorizeHandler persists"))
	}

	if connectUnordered {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectDeviceAuthorizeHandler (OpenIDConnectDeviceAuthorizeFactory) must be registered before the rfc8628.UserAuthorizeHandler (RFC8628UserAuthorizeFactory), as an approval it rejects must not be recorded by the rfc8628.UserAuthorizeHandler"))
	}

	if connectBindingUnordered {
		err = errors.Join(err, errHandlerOrder("the oidckb.UserAuthorizeHandler (OpenIDConnectKeyBindingUserAuthorizeFactory) must be registered before the openid.OpenIDConnectDeviceAuthorizeHandler (OpenIDConnectDeviceAuthorizeFactory), as it records the granted key binding onto the session the openid.OpenIDConnectDeviceAuthorizeHandler persists"))
	}

	return err
}

// validateCIBAHandlerOrder returns an error when an openid.OpenIDConnectCIBAHandler follows the ciba.EndpointHandler
// in the backchannel authentication endpoint handlers, or precedes the ciba.DecisionHandler in the backchannel
// authentication decision handlers, or when a grantmgmt.Handler follows the ciba.DecisionHandler in them.
func validateCIBAHandlerOrder(config *oauth2.Config) (err error) {
	if handlerFollows[*openid.OpenIDConnectCIBAHandler, *ciba.EndpointHandler](config.BackChannelAuthenticationEndpointHandlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectCIBAHandler (OpenIDConnectCIBAFactory) must be registered before the ciba.EndpointHandler (CIBAEndpointFactory) in the backchannel authentication endpoint handlers, as it rejects a reused 'nonce' before the ciba.EndpointHandler persists the request"))
	}

	if handlerPrecedes[*openid.OpenIDConnectCIBAHandler, *ciba.DecisionHandler](config.BackChannelAuthenticationDecisionHandlers) {
		err = errors.Join(err, errHandlerOrder("the openid.OpenIDConnectCIBAHandler (OpenIDConnectCIBAFactory) must be registered after the ciba.DecisionHandler (CIBADecisionFactory) in the backchannel authentication decision handlers, as it writes the OpenID Connect session only for the decision the ciba.DecisionHandler records"))
	}

	if handlerFollows[*grantmgmt.Handler, *ciba.DecisionHandler](config.BackChannelAuthenticationDecisionHandlers) {
		err = errors.Join(err, errHandlerOrder("the grantmgmt.Handler (GrantManagementFactory) must be registered before the ciba.DecisionHandler (CIBADecisionFactory) in the backchannel authentication decision handlers, as it grants the permissions of a merged grant on the request the ciba.DecisionHandler persists"))
	}

	return err
}
