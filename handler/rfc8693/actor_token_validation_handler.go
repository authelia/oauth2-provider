// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693

import (
	"context"
	"reflect"

	"github.com/pkg/errors"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// ActorTokenValidationHandler validates the actor of RFC 8693 delegation requests.
type ActorTokenValidationHandler struct{}

// HandleTokenEndpointRequest enforces RFC 8693 Section 4.4 'may_act' authorization for delegation requests.
//
// The validation matrix:
//
//   - No subject token claims recorded → no token type handler claimed the 'subject_token_type', so the
//     'subject_token' was never validated. Rejected.
//   - No actor_token and no may_act → impersonation; nothing to validate at this layer.
//   - may_act present without an actor_token → rejected, as the subject token authorizes delegation and the request
//     names no actor, so the issued token would not record who is acting.
//   - may_act present with an actor_token → the actor MUST match every constraint in may_act.
//   - actor_token present but no may_act → the subject token carries no in-token authorization for delegation.
//     The request is rejected with invalid_request unless the client implements Client and opts
//     into externally-gated authorization via GetAllowActorTokenWithoutMayAct.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-4.4
//
//nolint:gocyclo
func (c *ActorTokenValidationHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client := request.GetClient()

	var (
		session Session
		ok      bool
	)

	if session, err = exchangeSession(request); err != nil {
		return err
	}

	subjectTokenObject := session.GetSubjectToken()
	actorTokenObject := session.GetActorToken()

	// This handler runs after every token type handler, so an absent subject token record means none of them
	// validated the 'subject_token'.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
	if err = requireSubjectToken(request); err != nil {
		return err
	}

	// RFC 8693 Section 2.2.2 requires 'invalid_request' for an 'actor_token' that is invalid for any reason, which
	// includes one no token type handler validated.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.2
	if err = requireActorToken(request); err != nil {
		return err
	}

	mayAct, present, err := authorizedActor(subjectTokenObject)
	if err != nil {
		return err
	}

	switch {
	case actorTokenObject == nil && !present:
		// Impersonation. No authorization check required at this layer.
		return nil
	case present:
		if actorTokenObject == nil {
			return errors.WithStack(oauth2.ErrInvalidRequest.WithHintf("The subject token has a 'may_act' claim so an '%s' is required.", consts.FormParameterActorToken))
		}

		// may_act constraint present. Enforce that the actor satisfies every may_act member.
		for k, v := range mayAct {
			if isUnusedAuthorizedActorClaim(k) {
				continue
			}

			// reflect.DeepEqual handles non-comparable dynamic types (slices, maps, nested objects) which
			// interface == would panic on per Go spec; may_act values are not constrained to scalars.
			// ASVS v5.0.0-8.2.1: Access is restricted to those with permission. The actor must match every constraint
			// the 'may_act' claim of the subject token has.
			if value, ok := actorTokenObject[k]; !ok || !reflect.DeepEqual(value, v) {
				return errors.WithStack(oauth2.ErrInvalidRequest.WithHint("The actor is not authorized to act on behalf of the subject."))
			}
		}

		return nil
	default:
		// actor_token supplied without may_act on the subject token. Reject unless the client has explicitly opted
		// into externally-gated authorization.
		var x Client

		// ASVS v5.0.0-8.2.1: Access is restricted to those with permission. A subject token which does not authorize an
		// actor is refused, unless the client is configured to permit it.
		if x, ok = client.(Client); ok && x.GetAllowActorTokenWithoutMayAct() {
			return nil
		}

		return errors.WithStack(oauth2.ErrInvalidRequest.
			WithHint("The subject token does not authorize delegation: no 'may_act' claim is present.").
			WithDebug("The OAuth 2.0 client supplied an 'actor_token' but the subject token does not contain a 'may_act' claim authorizing the actor to act on behalf of the subject. Either set the 'may_act' claim on the subject token, or configure the client to use an out-of-band authorization policy by implementing the ActorTokenPolicyClient interface."))
	}
}

// PopulateTokenEndpointResponse implements RFC 8693 Section 2.2.1.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1
func (c *ActorTokenValidationHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	return nil
}

// CanSkipClientAuth indicates if client auth can be skipped.
func (c *ActorTokenValidationHandler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A token exchange is never made without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest indicates if the token endpoint request can be handled.
func (c *ActorTokenValidationHandler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) bool {
	// The parameter 'grant_type' is REQUIRED. Value MUST be set to "urn:ietf:params:oauth:grant-type:token-exchange".
	return request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthTokenExchange)
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *ActorTokenValidationHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *ActorTokenValidationHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *ActorTokenValidationHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler only augments the token exchange grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *ActorTokenValidationHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

func authorizedActor(subject map[string]any) (mayAct map[string]any, present bool, err error) {
	var value any

	if value, present = subject[consts.ClaimAuthorizedActor]; !present {
		return nil, false, nil
	}

	switch v := value.(type) {
	case map[string]any:
		mayAct = v
	case jwt.MapClaims:
		mayAct = v
	}

	var identifying bool

	for k, v := range mayAct {
		if isUnusedAuthorizedActorClaim(k) {
			continue
		}

		if v == nil {
			identifying = false

			break
		}

		identifying = true
	}

	if identifying {
		return mayAct, true, nil
	}

	return nil, true, errorsx.WithStack(oauth2.ErrInvalidRequest.
		WithHint("The subject token's 'may_act' claim does not identify the party authorized to act on behalf of the subject.").
		WithDebug("The 'may_act' claim must be a JSON object with at least one member identifying the authorized actor, and no identifying member may be null."))
}

func isUnusedAuthorizedActorClaim(claim string) bool {
	switch claim {
	case consts.ClaimExpirationTime, consts.ClaimNotBefore, consts.ClaimAudience:
		return true
	default:
		return false
	}
}

var (
	_ oauth2.TokenEndpointHandler = (*ActorTokenValidationHandler)(nil)
)
