// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
)

// AuthorizeEndpointHandler handles authorization endpoint requests and responses.
type AuthorizeEndpointHandler interface {
	// HandleAuthorizeEndpointRequest handles an authorize endpoint request. A handler that is not responsible for the
	// request must return nil and must not modify the session, responder or requester.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.1
	HandleAuthorizeEndpointRequest(ctx context.Context, request AuthorizeRequester, response AuthorizeResponder) (err error)

	// ResponseTypesSupported returns the 'response_type' values this handler serves. It returns nil when the handler
	// only augments another flow.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
	ResponseTypesSupported(ctx context.Context) (types []string)

	// GrantTypesSupported returns the 'grant_type' values this handler serves. It returns nil when the handler only
	// augments another flow.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
	GrantTypesSupported(ctx context.Context) (types []string)

	// CodeChallengeMethodsSupported returns the 'code_challenge_method' values this handler accepts. It returns nil
	// when the handler does not enforce PKCE.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
	CodeChallengeMethodsSupported(ctx context.Context) (methods []string)

	// IDTokenSigningAlgValuesSupported returns the JWS algorithms this handler can sign an ID Token with. It returns
	// nil when the handler does not issue ID Tokens.
	//
	// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
	IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string)
}

// TokenEndpointHandler handles token endpoint requests and responses.
type TokenEndpointHandler interface {
	// PopulateTokenEndpointResponse is responsible for setting return values and should only be executed if
	// the handler's HandleTokenEndpointRequest did not return ErrUnknownRequest.
	PopulateTokenEndpointResponse(ctx context.Context, request AccessRequester, response AccessResponder) (err error)

	// HandleTokenEndpointRequest handles an authorize request. If the handler is not responsible for handling
	// the request, this method should return ErrUnknownRequest and otherwise handle the request.
	HandleTokenEndpointRequest(ctx context.Context, request AccessRequester) (err error)

	// CanSkipClientAuth indicates if client authentication can be skipped. By default it MUST be false, unless you are
	// implementing extension grant type, which allows unauthenticated client. CanSkipClientAuth must be called
	// before HandleTokenEndpointRequest to decide, if AccessRequester will contain authenticated client.
	CanSkipClientAuth(ctx context.Context, request AccessRequester) (skip bool)

	// CanHandleTokenEndpointRequest indicates, if TokenEndpointHandler can handle this request or not. If true,
	// HandleTokenEndpointRequest can be called.
	CanHandleTokenEndpointRequest(ctx context.Context, request AccessRequester) (handle bool)

	// GrantTypesSupported returns the 'grant_type' values this handler serves. It returns nil when the handler only
	// augments another grant.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
	GrantTypesSupported(ctx context.Context) (types []string)

	// CodeChallengeMethodsSupported returns the 'code_challenge_method' values this handler accepts. It returns nil
	// when the handler does not enforce PKCE.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
	CodeChallengeMethodsSupported(ctx context.Context) (methods []string)

	// IDTokenSigningAlgValuesSupported returns the JWS algorithms this handler can sign an ID Token with. It returns
	// nil when the handler does not issue ID Tokens.
	//
	// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
	IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string)

	// RFC8693TokenTypesSupported returns the configured token type identifiers this handler issues. It returns nil when
	// the handler does not issue RFC 8693 tokens, including the token exchange grant handler itself.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
	RFC8693TokenTypesSupported(ctx context.Context) (types []string)
}

// AuthorizationDetailsTokenEndpointHandler is implemented by a TokenEndpointHandler which processes the RFC 9396
// 'authorization_details' token request parameter. The parameter is rejected unless a handler which can handle the
// request implements this interface and accepts it. The token endpoint only parses the parameter and checks the types
// of the details. The accepting handler is responsible for the rest: a handler which issues against a grant assigns
// the details with AssignAuthorizationDetails, a handler with no underlying grant validates them with
// ValidateAuthorizationDetails, and either grants the result.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
type AuthorizationDetailsTokenEndpointHandler interface {
	// CanHandleAuthorizationDetails returns true when the handler processes the 'authorization_details' parameter of
	// the request. It is called before client authentication.
	CanHandleAuthorizationDetails(ctx context.Context, request AccessRequester) (handle bool)
}

// AuthorizationDetailsTypeValidatingHandler is an AuthorizationDetailsTokenEndpointHandler which validates the types of
// the requested authorization details itself, because whether a type is acceptable depends on what the handler
// resolves from the request. NewAccessRequest then parses the details without ValidateAuthorizationDetailsTypes.
type AuthorizationDetailsTypeValidatingHandler interface {
	// ValidatesAuthorizationDetailsTypes returns true when the handler validates the types of the requested
	// authorization details of the request. It is called after client authentication.
	ValidatesAuthorizationDetailsTypes(ctx context.Context, request AccessRequester) (validates bool)
}

// AuthorizeEndpointBindingHandler records a proof-of-possession binding onto the session of an authorize request
// before any handler persists that session.
//
// A binding handler augments a flow another handler owns; it never satisfies a request by itself. Handlers in a
// binding list write disjoint session fields, so their order within the list is not significant.
type AuthorizeEndpointBindingHandler interface {
	// BindAuthorizeRequest records any binding the request asserts. It returns nil both when it records one and
	// when there is nothing to record; any error rejects the request.
	BindAuthorizeRequest(ctx context.Context, request AuthorizeRequester) (err error)
}

// AuthorizeRequestValidator is implemented by an AuthorizeEndpointHandler or AuthorizeEndpointBindingHandler which can
// check an authorization request without the user's session. NewAuthorizeRequest runs these checks so that an invalid
// request is refused before the resource owner is authenticated, and the pushed authorization request endpoint runs
// them so that it refuses a request the authorization endpoint would refuse. A check may run more than once for the
// same request.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-4.1.1 and
// https://www.rfc-editor.org/rfc/rfc9126#section-2.1
type AuthorizeRequestValidator interface {
	// ValidateAuthorizeRequest returns the error the handler would return for the request at the authorization endpoint
	// for a reason which does not depend on the user's session. It must not store anything or modify the request, and
	// returns nil when the handler is not responsible for the request.
	ValidateAuthorizeRequest(ctx context.Context, request AuthorizeRequester) (err error)
}

// TokenEndpointBindingHandler records and enforces a proof-of-possession binding on an access request that a grant
// handler has already accepted.
//
// A binding handler augments a grant another handler owns; it never satisfies one by itself. It is dispatched only
// for a request some TokenEndpointHandler accepted, so it needs neither a grant type claim nor a client
// authentication policy of its own. Handlers in a binding list write disjoint session fields, so their order within
// the list is not significant, with one exception: oidckb.Handler CONSUMES the validated *DPoPProof that
// rfc9449.Handler PUBLISHES via PublishDPoPProof, so it must be registered after it, or a grant that asked to be key
// bound fails with a server error on every token request. A handler added to this list that consumes what another
// one publishes must state its own ordering requirement the same way.
type TokenEndpointBindingHandler interface {
	// BindAccessRequest records the binding presented with this request and enforces any binding the session
	// already carries. It returns nil both when it records one and when there is nothing to record; any error
	// rejects the request.
	BindAccessRequest(ctx context.Context, request AccessRequester) (err error)

	// PopulateBoundTokenEndpointResponse adjusts the response to reflect the binding. It runs after every
	// TokenEndpointHandler has populated the response. Where two binding handlers write the same response field,
	// list order applies and the last write wins.
	PopulateBoundTokenEndpointResponse(ctx context.Context, request AccessRequester, response AccessResponder) (err error)
}

// TokenEndpointBindingCommitHandler is optionally implemented by a TokenEndpointBindingHandler which writes state that
// must only change once the access request has passed every check before issuance.
type TokenEndpointBindingCommitHandler interface {
	// CommitAccessRequest writes the state. It runs in list order once every TokenEndpointBindingHandler has bound the
	// request and the sender-constraint check has passed, and not at all when any of them rejected the request; any
	// error rejects the request. It runs before NewAccessResponse and is not rolled back if issuance or a later commit
	// handler fails, so implementations must be repeat-safe.
	CommitAccessRequest(ctx context.Context, requester AccessRequester) (err error)
}

// RFC8628DeviceAuthorizeEndpointBindingHandler records a proof-of-possession binding onto the session of a device
// authorization request before any handler persists that session.
//
// It is a distinct interface from AuthorizeEndpointBindingHandler because DeviceAuthorizeRequester embeds Requester
// rather than AuthorizeRequester. Handlers in a binding list write disjoint session fields, so their order within the
// list is not significant.
type RFC8628DeviceAuthorizeEndpointBindingHandler interface {
	// BindRFC8628DeviceAuthorizeRequest records any binding the request asserts. It returns nil both when it
	// records one and when there is nothing to record; any error rejects the request.
	BindRFC8628DeviceAuthorizeRequest(ctx context.Context, request DeviceAuthorizeRequester) (err error)
}

// RFC8628DeviceAuthorizeRequestValidator is implemented by a RFC8628DeviceAuthorizeEndpointHandler,
// RFC8628DeviceAuthorizeEndpointBindingHandler or RFC8628UserAuthorizeEndpointHandler which can check a device
// authorization request without the user's session. NewRFC862DeviceAuthorizeRequest runs these checks so that an
// invalid request is refused before a device code is issued.
//
// See: https://datatracker.ietf.org/doc/html/rfc8628#section-3.1
type RFC8628DeviceAuthorizeRequestValidator interface {
	// ValidateRFC8628DeviceAuthorizeRequest returns the error the handler would later return for the request for a
	// reason which does not depend on the user's session. It must not store anything or modify the request, and returns
	// nil when the handler is not responsible for the request.
	ValidateRFC8628DeviceAuthorizeRequest(ctx context.Context, request DeviceAuthorizeRequester) (err error)
}

// RevocationHandler is the interface that allows token revocation for an OAuth2.0 provider. RevokeToken is invoked
// after a new token revocation request is parsed.
//
// See: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
type RevocationHandler interface {
	// RevokeToken handles access and refresh token revocation.
	RevokeToken(ctx context.Context, token string, tokenType TokenType, client Client) (err error)
}

// PushedAuthorizeEndpointHandler is the interface that handles PAR (https://datatracker.ietf.org/doc/html/rfc9126)
type PushedAuthorizeEndpointHandler interface {
	// HandlePushedAuthorizeEndpointRequest handles a pushed authorize endpoint request. To extend the handler's capabilities, the http request
	// is passed along, if further information retrieval is required. If the handler feels that he is not responsible for
	// the pushed authorize request, he must return nil and NOT modify session nor responder neither requester.
	HandlePushedAuthorizeEndpointRequest(ctx context.Context, request AuthorizeRequester, response PushedAuthorizeResponder) (err error)
}

// RFC8628DeviceAuthorizeEndpointHandler handles RFC 8628 device authorization endpoint requests.
type RFC8628DeviceAuthorizeEndpointHandler interface {
	// HandleRFC8628DeviceAuthorizeEndpointRequest handles a device authorize endpoint request. To extend the handler's capabilities, the http request
	// is passed along, if further information retrieval is required. If the handler feels that he is not responsible for
	// the device authorize request, he must return nil and NOT modify session nor responder neither requester.
	//
	// The following spec is a good example of what HandleDeviceAuthorizeRequest should do.
	// * https://www.rfc-editor.org/rfc/rfc8628#section-3.2
	HandleRFC8628DeviceAuthorizeEndpointRequest(ctx context.Context, request DeviceAuthorizeRequester, response DeviceAuthorizeResponder) (err error)
}

// BackChannelAuthenticationEndpointHandler issues and persists the 'auth_req_id' of an OpenID Connect CIBA
// authentication request.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.3
type BackChannelAuthenticationEndpointHandler interface {
	// HandleBackChannelAuthenticationEndpointRequest populates the response and persists the request.
	HandleBackChannelAuthenticationEndpointRequest(ctx context.Context, request BackChannelAuthenticationRequester, response BackChannelAuthenticationResponder) (err error)
}

// BackChannelAuthenticationDecisionHandler records the end user's decision on an OpenID Connect CIBA authentication
// request.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
type BackChannelAuthenticationDecisionHandler interface {
	// HandleBackChannelAuthenticationDecision handles the decision recorded on the request by its status.
	HandleBackChannelAuthenticationDecision(ctx context.Context, request BackChannelAuthenticationRequester, result *BackChannelAuthenticationDecisionResult) (err error)
}

// BackChannelAuthenticationApprovalValidator is implemented by a BackChannelAuthenticationDecisionHandler which can
// refuse the approval of an OpenID Connect CIBA authentication request. ApproveBackChannelAuthentication runs these
// checks with the approval session set on the request and before any decision handler runs, so a refused approval is
// not recorded in any token delivery mode and the request can be approved again.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.8
type BackChannelAuthenticationApprovalValidator interface {
	// ValidateBackChannelAuthenticationApproval returns the error which refuses the approval of the request. It must
	// not store anything or modify the request, and returns nil when the handler is not responsible for the request.
	ValidateBackChannelAuthenticationApproval(ctx context.Context, request BackChannelAuthenticationRequester) (err error)
}

// BackChannelAuthenticationEndpointBindingHandler records a proof-of-possession binding onto the session of a CIBA
// authentication request before any handler persists that session. Handlers run in registration order, and a handler
// that reads what another records must be registered after it.
type BackChannelAuthenticationEndpointBindingHandler interface {
	// BindBackChannelAuthenticationRequest records any binding the request asserts. It returns nil both when it
	// records one and when there is nothing to record; any error rejects the request.
	BindBackChannelAuthenticationRequest(ctx context.Context, request BackChannelAuthenticationRequester) (err error)
}

// RFC8628UserAuthorizeEndpointHandler handles RFC 8628 user authorization (user code verification) requests.
type RFC8628UserAuthorizeEndpointHandler interface {
	// HandleRFC8628UserAuthorizeEndpointRequest validates the request with the given user code.
	//
	// The following spec is a good example of what PopulateRFC8628UserAuthorizeEndpointResponse should do.
	// * https://www.rfc-editor.org/rfc/rfc8628#section-3.3
	HandleRFC8628UserAuthorizeEndpointRequest(ctx context.Context, request DeviceAuthorizeRequester) (err error)

	// PopulateRFC8628UserAuthorizeEndpointResponse populates the response object as an outcome of user authorization during
	// the device authorization grant flow.
	//
	PopulateRFC8628UserAuthorizeEndpointResponse(ctx context.Context, request DeviceAuthorizeRequester, response DeviceUserAuthorizeResponder) (err error)
}

// RFC7591ClientRegistrationEndpointHandler is the interface that handles the client registration endpoint.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3 and
// https://openid.net/specs/openid-connect-registration-1_0.html#ClientRegistration.
type RFC7591ClientRegistrationEndpointHandler interface {
	// HandleRFC7591ClientRegistrationEndpointRequest handles a client registration endpoint request. If the handler
	// is not responsible for the request it must return nil and modify neither the requester nor the responder.
	HandleRFC7591ClientRegistrationEndpointRequest(ctx context.Context, requester ClientRegistrationRequester, responder ClientRegistrationResponder) (err error)
}

// RFC7592ClientConfigurationEndpointHandler is the interface that handles the client configuration endpoint.
//
// See: https://datatracker.ietf.org/doc/html/rfc7592#section-2.
type RFC7592ClientConfigurationEndpointHandler interface {
	// HandleRFC7592ClientConfigurationEndpointRequest handles a read, update, or delete request at the client
	// configuration endpoint, dispatching on the requester's method.
	HandleRFC7592ClientConfigurationEndpointRequest(ctx context.Context, requester ClientConfigurationRequester, responder ClientConfigurationResponder) (err error)
}
