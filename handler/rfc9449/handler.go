// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import (
	"context"
	"strings"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Handler implements RFC 9449 DPoP at the token endpoint. The authorize endpoint is handled by AuthorizeHandler.
//
// DPoP augments a grant another handler owns rather than owning one itself, so it is dispatched in the token binding
// phase: oauth2.(*Fosite).NewAccessRequest runs it only once a grant handler has accepted the request and restored
// the session, and oauth2.(*Fosite).NewAccessResponse runs its populate after every grant handler has set a token
// type. A binding handler that consumes the published proof, such as oidckb.Handler or idjag.RedeemHandler, must be
// registered after it.
//
// A proof is required for every token request of a client registered with 'dpop_bound_access_tokens', as RFC 9449
// Section 5.2 requires, and for every token request when DPoPEnforce is set. That includes a token exchange for an
// ID-JAG, which draft-ietf-oauth-identity-assertion-authz-grant-06 Section 9.11.1.1 would otherwise issue without a
// 'cnf' claim.
type Handler struct {
	Config interface {
		oauth2.DPoPConfigProvider
		oauth2.DPoPStrictRefreshTokenBindingProvider
		oauth2.EndpointURLsProvider
	}
	Strategy oauth2.DPoPStrategy
}

// BindAccessRequest validates the DPoP proof presented with this request, records its key thumbprint on the session,
// and enforces any thumbprint the session already carries. It returns nil when there is nothing to bind.
//
// A refresh by a confidential client is re-bound to the key of the presented proof rather than held to the key the
// grant is bound to, because RFC 9449 Section 5 does not bind the refresh tokens of confidential clients to the proof
// key. A proof is still required. A grant whose ID Tokens are key bound keeps its key, as OpenID Connect Key Binding
// 1.0 Section 5 requires, and so does the grant of a client for which oauth2.DPoPStrictRefreshTokenBindingProvider or
// oauth2.DPoPStrictRefreshTokenBindingClient requires strict binding.
//
//nolint:gocyclo
func (h *Handler) BindAccessRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !h.Config.GetDPoPEnabled(ctx) {
		return nil
	}

	session, _ := request.GetSession().(oauth2.DPoPBoundSession)

	var bound string

	if session != nil {
		if bound = session.GetDPoPJWKThumbprint(); bound == "" {
			bound = session.GetRequestedDPoPJWKThumbprint()
		}
	}

	// An existing binding makes a proof mandatory regardless of policy.
	// ASVS v5.0.0-10.4.14: access tokens must be sender-constrained, so a proof is required by policy or once a grant
	// is bound to a key. DPoP is off by default.
	required := h.required(ctx, request.GetClient()) || bound != ""

	// An internally issued request presents no proof, so the key recorded on the session when the grant was
	// requested is the binding.
	//
	// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.5
	if oauth2.IsInternalIssuance(ctx) {
		if required && (session == nil || session.GetDPoPJWKThumbprint() == "") {
			return errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The request requires a DPoP bound access token but no DPoP key was recorded for the grant."))
		}

		return nil
	}

	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		// Resolved before the header is read so that a binding which must be enforced is never silently skipped
		// because the request needed to enforce it is absent.
		// ASVS v5.0.0-16.5.3: errors must not cause a fail-open, so the request is refused when a required proof cannot
		// be read.
		if required {
			return errorsx.WithStack(oauth2.ErrServerError.WithHint("The request requires a DPoP proof but the HTTP request needed to verify it is not available."))
		}

		return nil
	}

	header, err := singleDPoPHeader(r)
	if err != nil {
		return err
	}

	if header == "" {
		// ASVS v5.0.0-10.4.14: access tokens must be sender-constrained, so no token is issued when a required proof is
		// missing.
		if required {
			return errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The request requires a DPoP proof but none was provided."))
		}

		return nil
	}

	if session == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithHint("The session does not support DPoP binding."))
	}

	urls := h.Config.GetEndpointURLs(ctx)

	proof, err := h.Strategy.ValidateDPoPProof(oauth2.NewDPoPProofClientContext(ctx, request.GetClient()), r.Method, oauth2.RequestURL(r), header, h.Config.GetDPoPNonceRequired(ctx), urls.URLs(oauth2.EndpointToken)...)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-10.4.14: a bound grant can only be used by the holder of its key, so the key of the proof must match
	// the recorded one.
	if bound != "" && bound != proof.Thumbprint && !h.rebindable(ctx, request, session) {
		return errorsx.WithStack(oauth2.ErrInvalidDPoPProof.WithHint("The DPoP proof key does not match the key the grant is bound to."))
	}

	// Published only here, and only once every check above has passed, so a consumer may rely on a published proof
	// having satisfied RFC 9449 Section 5 and matched any binding the grant already carried.
	oauth2.PublishDPoPProof(ctx, proof)

	// ASVS v5.0.0-10.4.14: access tokens must be sender-constrained, so the key thumbprint is recorded for the 'cnf'
	// claim.
	session.SetDPoPJWKThumbprint(proof.Thumbprint)

	return nil
}

// PopulateBoundTokenEndpointResponse overrides a bearer token type set by the grant handler, because RFC 9449 Section 7.1
// requires a DPoP bound access token to be presented under the DPoP scheme rather than as a bearer token. Any other
// token type is kept, such as the 'N_A' token type RFC 8693 Section 2.2.1 requires for an issued token that is not an
// access token.
func (h *Handler) PopulateBoundTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !h.Config.GetDPoPEnabled(ctx) {
		return nil
	}

	session, _ := request.GetSession().(oauth2.DPoPBoundSession)
	if session == nil || session.GetDPoPJWKThumbprint() == "" {
		return nil
	}

	if tokenType := response.GetTokenType(); tokenType != "" && !strings.EqualFold(tokenType, oauth2.BearerAccessToken) {
		return nil
	}

	response.SetTokenType(oauth2.DPoPAccessToken)

	return nil
}

func (h *Handler) rebindable(ctx context.Context, request oauth2.AccessRequester, session oauth2.DPoPBoundSession) bool {
	if !request.GetGrantTypes().ExactOne(consts.GrantTypeRefreshToken) || session.GetOIDCKeyBindingGranted() || h.Config.GetDPoPStrictRefreshTokenBinding(ctx) {
		return false
	}

	client := request.GetClient()
	if client == nil || client.IsPublic() {
		return false
	}

	if c, ok := client.(oauth2.DPoPStrictRefreshTokenBindingClient); ok && c.GetDPoPStrictRefreshTokenBinding() {
		return false
	}

	return true
}

func (h *Handler) required(ctx context.Context, client oauth2.Client) bool {
	// ASVS v5.0.0-10.4.14: only sender-constrained access tokens should be issued, which is required of every client
	// when DPoPEnforce is set, which is not the default.
	if h.Config.GetDPoPEnforce(ctx) {
		return true
	}

	if c, ok := client.(oauth2.DPoPClient); ok {
		return c.GetEnableDPoPBoundAccessTokens()
	}

	return false
}

// IsRFC9449DPoPHandler marks this handler as the RFC 9449 token endpoint DPoP handler.
//
// See: https://datatracker.ietf.org/doc/html/rfc9449#section-5.1
func (h *Handler) IsRFC9449DPoPHandler() {}

var (
	_ oauth2.TokenEndpointBindingHandler                     = (*Handler)(nil)
	_ oauth2.BackChannelAuthenticationEndpointBindingHandler = (*Handler)(nil)
)
