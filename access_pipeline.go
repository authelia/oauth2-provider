// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/issuance"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// IsInternalIssuance returns true when ctx belongs to a token request issued internally for a stored grant rather than
// received at the token endpoint. Such a request has no [*http.Request]: RequestContextKey holds none, and no DPoP proof
// or client certificate was presented, so a binding handler binds from the key material recorded on the session.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.3
func IsInternalIssuance(ctx context.Context) bool {
	return issuance.IsInternal(ctx)
}

func isClientAuthenticationErrorReturned(clientErr error, identified bool, skippable func() bool) bool {
	return clientErr != nil && (identified || isServerFailure(clientErr) || !skippable())
}

// handleAccessRequest runs the grant handlers, binding handlers and sender-constraint check on a parsed requester.
// r is nil for an internally issued request; handlers then see no RequestContextKey and binding handlers bind from the
// session. It returns a nil requester when no grant handler accepted the request.
func (f *Fosite) handleAccessRequest(ctx context.Context, r *http.Request, requester *AccessRequest, clientErr error, identified bool) (ar AccessRequester, err error) {
	var found = false

	for _, loader := range f.Config.GetTokenEndpointHandlers(ctx) {
		if !loader.CanHandleTokenEndpointRequest(ctx, requester) {
			continue
		}

		// A failure of the server to authenticate the client is never discarded, and a rejection is only discarded for
		// a grant which permits an unauthenticated client when the request identifies no client at all.
		//
		// See: https://www.rfc-editor.org/rfc/rfc7523#section-3.1
		// See: https://www.rfc-editor.org/rfc/rfc7521#section-4.1
		// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
		// ASVS v5.0.0-10.4.10, v5.0.0-16.5.3: A failed client authentication ends the request unless the grant handler
		// explicitly does not need the client to be authenticated.
		if isClientAuthenticationErrorReturned(clientErr, identified, func() bool { return loader.CanSkipClientAuth(ctx, requester) }) {
			return requester, clientErr
		}

		if err = loader.HandleTokenEndpointRequest(ctx, requester); err == nil {
			found = true
		} else if IsOutermostError(err, ErrUnknownRequest) {
			// This is a duplicate because it should already have been handled by
			// `loader.CanHandleTokenEndpointRequest` but let's keep it for sanity.
			continue
		} else if err != nil {
			return requester, err
		}
	}

	if !found {
		// ASVS v5.0.0-10.4.4: A grant type which no handler accepts for this client is refused.
		return nil, errorsx.WithStack(ErrUnsupportedGrantType.WithDebugf("The client with id '%s' requested grant type '%s' which is invalid, unknown, not supported, or not configured to be handled.", accessRequestClientID(requester), strings.Join(requester.GetGrantTypes(), " ")))
	}

	// ASVS v5.0.0-16.5.3: A grant bound to a sender constraint method which is now disabled is refused rather than
	// downgraded to a bearer token, unless AcceptBoundTokensWhenBindingDisabled is set, which is not the default.
	if method := disabledBinding(ctx, f.Config, requester.GetSession()); method != nil {
		return requester, errorsx.WithStack(ErrInvalidGrant.WithHintf("The grant is bound to %s but %s is not enabled.", method.binding, method.method))
	}

	// Created here rather than by a handler because context values do not propagate between the handlers in this
	// loop: the container must exist before the first handler runs for a later one to observe what an earlier one
	// published.
	ctx = context.WithValue(ctx, DPoPProofContextKey, &DPoPProofHolder{})

	// Binding handlers run only once a grant handler has accepted the request, so a binding handler needs neither a
	// grant type claim nor a client authentication policy of its own: by this point the accepting grant handler has
	// enforced whatever authentication it requires, or legitimately waived it.
	handlers := f.Config.GetTokenEndpointBindingHandlers(ctx)

	for _, binding := range handlers {
		if err = binding.BindAccessRequest(ctx, requester); err != nil {
			return requester, err
		}
	}

	if err = bindClientAttestation(ctx, requester); err != nil {
		return requester, err
	}

	// ASVS v5.0.0-10.4.14: Access tokens must be sender-constrained when EnforceSenderConstrainedAccessTokens is set or
	// the client requires it, which is not the default.
	if err = f.enforceSenderConstraint(ctx, r, requester); err != nil {
		return requester, err
	}

	return requester, commitAccessRequest(ctx, handlers, requester)
}

func commitAccessRequest(ctx context.Context, handlers TokenEndpointBindingHandlers, requester AccessRequester) (err error) {
	// ASVS v5.0.0-15.4.2: Single use values are consumed only after every check has passed, and a value consumed by a
	// concurrent request fails this one.
	for _, binding := range handlers {
		if commit, ok := binding.(TokenEndpointBindingCommitHandler); ok {
			if err = commit.CommitAccessRequest(ctx, requester); err != nil {
				return err
			}
		}
	}

	return nil
}

// issueInternalAccessResponse issues the token response for a stored grant without an HTTP token request. requester
// is a synthetic access request built from the stored grant; it runs through the same grant handlers, binding handlers
// and sender-constraint check as a token endpoint request, then NewAccessResponse.
func (f *Fosite) issueInternalAccessResponse(ctx context.Context, requester *AccessRequest) (AccessResponder, error) {
	// ASVS v5.0.0-16.5.3: A request without a session is refused rather than issued a token.
	if requester == nil || requester.GetSession() == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("The internally issued access request has no session."))
	}

	ctx = issuance.WithInternal(ctx)
	ctx = context.WithValue(ctx, RequestContextKey, (*http.Request)(nil))
	ctx = context.WithValue(ctx, AccessRequestContextKey, requester)

	if _, err := f.handleAccessRequest(ctx, nil, requester, nil, false); err != nil {
		return nil, err
	}

	return f.NewAccessResponse(ctx, requester)
}

// accessRequestClientID returns the 'client_id' parameter of the request, or the ID of its client when the request has
// none, as an internally issued request has no form client.
func accessRequestClientID(requester AccessRequester) (id string) {
	if id = requester.GetRequestForm().Get(consts.FormParameterClientID); id == "" && !reflection.IsNil(requester.GetClient()) {
		id = requester.GetClient().GetID()
	}

	return id
}

// enforceSenderConstraint requires the request to prove possession of the binding of its session when the access token
// must be sender-constrained.
//
// FAPI 2.0 Security Profile Section 5.3.2.1: only sender-constrained access tokens may be issued, and the request
// must prove possession of the key or certificate the session is bound to. An internally issued request presents
// no proof, so the binding recorded on the session when the grant was requested stands in for it.
//
// RFC 10027 Section 6.1.12: the same is required of a cross-device grant when the configuration or the client
// requires it.
//
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.3
// See: https://www.rfc-editor.org/rfc/rfc10027#section-6.1.12
func (f *Fosite) enforceSenderConstraint(ctx context.Context, r *http.Request, requester AccessRequester) (err error) {
	if !f.isSenderConstraintEnforced(ctx, requester) {
		return nil
	}

	var constrained bool

	client := requester.GetClient()

	if IsInternalIssuance(ctx) {
		constrained = f.isSenderConstrainedBySession(ctx, client, requester.GetSession())
	} else {
		constrained = f.isSenderConstrainedByRequest(ctx, r, client, requester.GetSession())
	}

	switch {
	case constrained:
		return nil
	case IsHAIPProfileClient(client):
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The request requires a DPoP-bound access token, but no DPoP proof was presented to bind it to."))
	default:
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The request requires a sender-constrained access token, but neither a DPoP proof nor a mutual-TLS client certificate was presented to bind it to."))
	}
}

func (f *Fosite) isSenderConstrainedByRequest(ctx context.Context, r *http.Request, client Client, session Session) bool {
	if s, ok := session.(DPoPBoundSession); ok && s.GetDPoPJWKThumbprint() != "" && f.Config.GetDPoPEnabled(ctx) {
		// ASVS v5.0.0-11.2.4, v5.0.0-10.4.14: The key of the DPoP proof is compared in constant time with the key the
		// token is bound to.
		if proof := GetDPoPProof(ctx); proof != nil && subtle.ConstantTimeCompare([]byte(proof.Thumbprint), []byte(s.GetDPoPJWKThumbprint())) == 1 {
			return true
		}
	}

	// HAIP 1.0 Section 4.
	if IsHAIPProfileClient(client) {
		return false
	}

	if s, ok := session.(MTLSBoundSession); ok && s.GetClientCertificateSHA256Thumbprint() != "" && f.Config.GetMTLSEnabled(ctx) {
		// ASVS v5.0.0-10.4.14: A certificate-bound token requires that the request presents the same client
		// certificate.
		if _, err := ValidateClientCertificateBinding(r, f.Config.GetMTLSClientCertificateHeader(ctx), s.GetClientCertificateSHA256Thumbprint()); err == nil {
			return true
		}
	}

	return false
}

func (f *Fosite) isSenderConstraintEnforced(ctx context.Context, requester AccessRequester) (enforce bool) {
	if IsSenderConstrainedAccessTokenEnforced(ctx, f.Config, requester.GetClient()) {
		return true
	}

	for _, grantType := range []GrantType{GrantTypeDeviceCode, GrantTypeCIBA} {
		if requester.GetGrantTypes().ExactOne(string(grantType)) {
			return IsCrossDeviceSenderConstrainedAccessTokenEnforced(ctx, f.Config, requester.GetClient(), grantType)
		}
	}

	return false
}

// isSenderConstrainedBySession returns true when the session carries a DPoP JWK thumbprint or an mTLS certificate
// thumbprint whose mechanism is enabled, only the former for a HAIPProfileClient.
func (f *Fosite) isSenderConstrainedBySession(ctx context.Context, client Client, session Session) bool {
	// HAIP 1.0 Section 4.
	if IsHAIPProfileClient(client) {
		s, ok := session.(DPoPBoundSession)

		return ok && s.GetDPoPJWKThumbprint() != "" && f.Config.GetDPoPEnabled(ctx)
	}

	return isSenderConstrained(ctx, f.Config, session)
}

// hasClientAttestation reports whether r carries a Client Attestation the authorization server would read, which
// identifies the client as a 'client_id' does. Draft 12 Section 7.5.
func hasClientAttestation(ctx context.Context, config any, r *http.Request) bool {
	return r != nil && getClientAttestationConfig(ctx, config) != nil && len(r.Header.Values(consts.HeaderOAuthClientAttestation)) != 0
}

// bindClientAttestation binds the session to the Client Instance Key of the Client Attestation that authenticated the
// request, and requires a session already bound to present the same key. A bound session stays bound whatever the
// configuration or the client's authentication method later becomes. An internally issued request presents no
// attestation and is not checked. Draft 12 Section 10.3; OpenID4VCI 1.0 Section 15.4.4.
func bindClientAttestation(ctx context.Context, requester AccessRequester) (err error) {
	if IsInternalIssuance(ctx) {
		return nil
	}

	attestation := GetClientAttestation(ctx)

	session, ok := requester.GetSession().(ClientAttestationBoundSession)
	if !ok {
		if attestation != nil {
			return errorsx.WithStack(ErrServerError.WithDebug("The session does not implement ClientAttestationBoundSession, so it cannot be bound to the Client Instance Key of the client attestation."))
		}

		return nil
	}

	bound := session.GetClientAttestationJWKThumbprint()

	switch {
	case bound == "" && attestation == nil:
		return nil
	case bound == "":
		session.SetClientAttestationJWKThumbprint(attestation.Thumbprint)

		return nil
	// ASVS v5.0.0-10.4.5: A grant bound to a client instance key can not be redeemed without an attestation for that
	// key.
	case attestation == nil:
		return errorsx.WithStack(ErrInvalidGrant.WithHint("The grant is bound to a client instance key but the request was not authenticated with a client attestation for it."))
	// ASVS v5.0.0-10.4.5, v5.0.0-11.2.4: The grant is bound to the client instance key, which is compared in constant
	// time.
	case subtle.ConstantTimeCompare([]byte(bound), []byte(attestation.Thumbprint)) != 1:
		return errorsx.WithStack(ErrInvalidGrant.WithHint("The grant is bound to a different client instance key than the client attestation presented."))
	default:
		return nil
	}
}
