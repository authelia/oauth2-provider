// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package pkce

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/x/errorsx"
)

// Handler implements RFC 7636 Proof Key for Code Exchange for the authorization and token endpoints.
type Handler struct {
	AuthorizeCodeStrategy hoauth2.AuthorizeCodeStrategy
	Storage               Storage
	Config                interface {
		oauth2.EnforcePKCEProvider
		oauth2.AllowPublicClientsWithoutPKCEProvider
		oauth2.EnablePKCEPlainChallengeMethodProvider
		oauth2.PKCEMissingVerifierInvalidRequestProvider
		oauth2.AuthorizeCodeLifespanProvider
	}
}

// HandleAuthorizeEndpointRequest handles an authorize request whose 'response_type' includes 'code'. It validates the
// 'code_challenge' and 'code_challenge_method' parameters against the configuration and the client, and when a
// challenge is present persists it under the signature of the authorization code, which must already have been issued.
// A challenge the client already used while the authorization code issued for it could still be redeemed is rejected.
func (c *Handler) HandleAuthorizeEndpointRequest(ctx context.Context, request oauth2.AuthorizeRequester, response oauth2.AuthorizeResponder) (err error) {
	if !request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) {
		return nil
	}

	if err = c.ValidateAuthorizeRequest(ctx, request); err != nil {
		return err
	}

	challenge := request.GetRequestForm().Get(consts.FormParameterCodeChallenge)

	if len(challenge) == 0 {
		return nil
	}

	client := request.GetClient()

	code := response.GetCode()

	if len(code) == 0 {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The PKCE handler must be loaded after the authorize code handler."))
	}

	// The authorization server makes a reasonable effort at detecting and preventing the use of a constant PKCE challenge.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
	// ASVS v5.0.0-10.1.2, v5.0.0-15.4.2: a code challenge must be specific to one transaction, so its use is recorded
	// atomically and a second use is refused.
	if err = c.Storage.SetPKCEChallengeUsed(ctx, client.GetID(), challenge, c.getChallengeExpiresAt(ctx, request)); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrPKCEChallengeReused) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHint("The PKCE code challenge was already used by this client, a new code challenge must be generated for every authorization request.").
				WithDebugf("The client with id '%s' used a 'code_challenge' value which it used in an earlier authorization request.", client.GetID()))
		}

		if _, ok := oauth2.AsRFC6749Error(err); ok {
			if failure, failed := oauth2.IntrospectionServerFailure(err); failed {
				return errorsx.WithStack(failure)
			}
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("Error occurred attempting to record the PKCE code challenge: %s.", err.Error()))
	}

	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)

	// ASVS v5.0.0-10.4.6: the code must be bound to its challenge, so the challenge and method are stored with it for
	// the token request.
	if err = c.Storage.CreatePKCERequestSession(ctx, signature, request.Sanitize([]string{
		consts.FormParameterCodeChallenge,
		consts.FormParameterCodeChallengeMethod,
	})); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("Error occurred attempting create PKCE request session: %s.", err.Error()))
	}

	return nil
}

// ValidateAuthorizeRequest validates the 'code_challenge' and 'code_challenge_method' parameters of an authorize request
// whose 'response_type' includes 'code' against the configuration and the client.
//
// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.4.1
func (c *Handler) ValidateAuthorizeRequest(ctx context.Context, request oauth2.AuthorizeRequester) (err error) {
	if !request.GetResponseTypes().Has(consts.ResponseTypeAuthorizationCodeFlow) {
		return nil
	}

	challenge := request.GetRequestForm().Get(consts.FormParameterCodeChallenge)
	method := request.GetRequestForm().Get(consts.FormParameterCodeChallengeMethod)

	if err = c.validate(ctx, challenge, method, request.GetClient()); err != nil {
		return err
	}

	if len(challenge) == 0 {
		// ASVS v5.0.0-10.4.6: a valid 'code_challenge' must be required, so a method without one is refused.
		if len(method) != 0 {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithDebug("The client requested PKCE but no challenge was provided in the authorize request."))
		}

		return nil
	}

	return validateChallengeSyntax(challenge, method)
}

func (c *Handler) getChallengeExpiresAt(ctx context.Context, request oauth2.AuthorizeRequester) (expiresAt time.Time) {
	if session := request.GetSession(); !reflection.IsNil(session) {
		if expiresAt = session.GetExpiresAt(oauth2.AuthorizeCode); !expiresAt.IsZero() {
			return expiresAt
		}
	}

	clock := oauth2.GetClock(ctx, c.Config)

	return clock.NowUTC().Add(oauth2.GetAuthorizeCodeLifespan(ctx, c.Config, request.GetClient()))
}

func validateChallengeSyntax(challenge, method string) (err error) {
	// ASVS v5.0.0-10.4.6: a valid 'code_challenge' must be required, so its length and characters are checked.
	switch n := len(challenge); {
	case n < 43:
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code challenge must be at least 43 characters."))
	case n > 128:
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code challenge must be no more than 128 characters."))
	case verifierWrongFormat.MatchString(challenge):
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code challenge must only contain [a-Z], [0-9], '-', '.', '_', '~'."))
	}

	// ASVS v5.0.0-10.4.6: a valid 'code_challenge' must be required, so an 'S256' one must be a SHA-256 hash.
	if method == consts.PKCEChallengeMethodSHA256 {
		if digest, err := base64.RawURLEncoding.Strict().DecodeString(challenge); err != nil || len(digest) != sha256.Size {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code challenge for method 'S256' must be the base64url encoding of a SHA-256 hash without padding."))
		}
	}

	return nil
}

func (c *Handler) validate(ctx context.Context, challenge, method string, client oauth2.Client) (err error) {
	if len(challenge) == 0 {
		// A missing 'code_challenge' is 'invalid_request' when PKCE is required.
		//
		// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.4.1
		return c.validateNoPKCE(ctx, consts.FormParameterCodeChallenge, client)
	}

	// An unsupported transformation is 'invalid_request'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.4.1
	switch method {
	case consts.PKCEChallengeMethodSHA256:
		break
	case "":
		fallthrough
	case consts.PKCEChallengeMethodPlain:
		// ASVS v5.0.0-10.4.6: the 'plain' method must not be accepted, and is not unless EnablePKCEPlainChallengeMethod
		// is set, which is not the default.
		if !c.Config.GetEnablePKCEPlainChallengeMethod(ctx) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHint("Authorization was requested with 'code_challenge_method' value 'plain', but the authorization server policy does not allow method 'plain' and requires method 'S256'.").
				WithDebug("The authorization server is configured in a way that enforces the 'S256' PKCE 'code_challenge_method' for all clients."))
		}
	// ASVS v5.0.0-10.4.6: a valid challenge method must be required, so an unknown one is refused.
	default:
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("Authorization was requested with a 'code_challenge_method' value the authorization server doesn't know how to handle, try 'S256' instead.").WithDebugf("Authorization was requested with 'code_challenge_method' value '%s'.", method))
	}

	// FAPI 2.0 Security Profile Section 5.3.2.2 and FAPI 1.0 Baseline Section 5.2.2: PKCE with the S256 code challenge
	// method.
	// ASVS v5.0.0-10.4.6: the 'plain' method must not be accepted, so a security profile requires 'S256' whatever is
	// configured.
	if profile := c.securityProfile(ctx, client); method != consts.PKCEChallengeMethodSHA256 && profile != "" {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.
			WithHintf("Authorization was requested with 'code_challenge_method' value '%s', but the authorization server policy does not allow method '%s' and requires method 'S256'.", method, method).
			WithDebugf("The client with id '%s' is held to the %s, which requires the 'S256' 'code_challenge_method'.", client.GetID(), profile))
	}

	if pkce, ok := client.(oauth2.ProofKeyCodeExchangeClient); ok {
		// ASVS v5.0.0-10.4.6: PKCE must be enforced, so the method the client is registered for is required when it
		// registers one.
		if pkce.GetEnforcePKCEChallengeMethod() && method != pkce.GetPKCEChallengeMethod() {
			switch cmethod := pkce.GetPKCEChallengeMethod(); {
			case method == cmethod, method == "" && cmethod == consts.PKCEChallengeMethodPlain:
				break
			default:
				return errorsx.WithStack(oauth2.ErrInvalidRequest.
					WithHintf("Authorization was requested with 'code_challenge_method' value '%s', but the authorization server policy does not allow method '%s' and requires method '%s'.", method, method, pkce.GetPKCEChallengeMethod()).
					WithDebugf("The registered client with id '%s' is configured in a way that enforces the use of 'code_challenge_method' with a value of '%s' but the authorization request included method '%s'.", client.GetID(), cmethod, method))
			}
		}
	}

	return nil
}

// HandleTokenEndpointRequest implements oauth2.TokenEndpointHandler.
func (c *Handler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	// The method bound to the authorization code when it was issued verifies the 'code_verifier'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.5
	verifier := request.GetRequestForm().Get(consts.FormParameterCodeVerifier)

	nv := len(verifier)

	code := request.GetRequestForm().Get(consts.FormParameterAuthorizationCode)
	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, code)

	var requesterPKCE oauth2.Requester

	if requesterPKCE, err = c.Storage.GetPKCERequestSession(ctx, signature, sessionCopy(request)); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
			if nv == 0 {
				return c.validateNoPKCE(ctx, consts.FormParameterCodeVerifier, request.GetClient())
			}

			// A 'code_verifier' without a 'code_challenge' in the authorization request is 'invalid_request'.
			//
			// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-3.2.4
			// ASVS v5.0.0-10.4.6: the verifier must be checked against a challenge, so one without a challenge is
			// refused, which stops a PKCE downgrade.
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code verifier was provided but the code challenge was absent from the authorization request."))
		}

		if _, ok := oauth2.AsRFC6749Error(err); ok {
			if failure, failed := oauth2.IntrospectionServerFailure(err); failed {
				return errorsx.WithStack(failure)
			}
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("Error occurred attempting to get the PKCE request session: %s.", oauth2.ErrorToDebugRFC6749Error(err)))
	}

	challenge := requesterPKCE.GetRequestForm().Get(consts.FormParameterCodeChallenge)
	method := requesterPKCE.GetRequestForm().Get(consts.FormParameterCodeChallengeMethod)

	if err = c.validate(ctx, challenge, method, request.GetClient()); err != nil {
		return err
	}

	if err = c.validate(ctx, challenge, method, requesterPKCE.GetClient()); err != nil {
		return err
	}

	nc := len(challenge)

	if !c.Config.GetEnforcePKCE(ctx) && nc == 0 && nv == 0 {
		return nil
	}

	// The code verifier must have enough entropy to make it impractical to guess.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.1

	if err = validateVerifier(verifier, challenge, c.Config.GetPKCEMissingVerifierInvalidRequest(ctx)); err != nil {
		return err
	}

	// Verify the 'code_verifier' against the stored 'code_challenge' using the stored method; a mismatch is
	// 'invalid_grant'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.6
	// ASVS v5.0.0-10.4.6, v5.0.0-11.2.4: the 'code_verifier' must be verified in the token request, and this is
	// compared in constant time.
	if !oauth2.IsPKCECodeVerifierMatch(method, challenge, verifier) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code challenge did not match the code verifier."))
	}

	return nil
}

// PopulateTokenEndpointResponse implements oauth2.TokenEndpointHandler. The PKCE request session is removed only once
// the request has been accepted, as removing it while the authorization code is still redeemable would let the code
// be redeemed without the 'code_verifier' RFC 7636 Section 4.6 requires.
//
// This handler must be registered after the authorization code grant handler, as compose.ComposeAllEnabled does, so
// the authorization code is invalidated before the PKCE request session is removed. A configuration which supplies
// its own token endpoint handlers or factory order must preserve this order. As the authorization code is already
// invalidated, a failure to remove the PKCE request session does not fail the request.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.6
func (c *Handler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	signature := c.AuthorizeCodeStrategy.AuthorizeCodeSignature(ctx, request.GetRequestForm().Get(consts.FormParameterAuthorizationCode))

	_ = c.Storage.DeletePKCERequestSession(ctx, signature)

	return nil
}

// securityProfile returns the name of the security profile which requires PKCE with S256 of the client, or an empty
// string when none does.
func (c *Handler) securityProfile(ctx context.Context, client oauth2.Client) string {
	switch {
	case oauth2.IsFAPI2SecurityProfile(ctx, c.Config) || oauth2.IsFAPI2SecurityProfileClient(client):
		return "FAPI 2.0 Security Profile"
	case oauth2.GetFAPI1SecurityProfile(ctx, c.Config, client) == oauth2.FAPI1SecurityProfileBaseline:
		return oauth2.FAPI1SecurityProfileBaseline.String()
	default:
		return ""
	}
}

// CanSkipClientAuth always returns false, client authentication is never skipped by this handler.
func (c *Handler) CanSkipClientAuth(ctx context.Context, request oauth2.AccessRequester) (skip bool) {
	return false
}

// CanHandleTokenEndpointRequest reports whether the 'grant_type' is exactly 'authorization_code'.
func (c *Handler) CanHandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (handle bool) {
	return request.GetGrantTypes().ExactOne(consts.GrantTypeAuthorizationCode)
}

func (c *Handler) validateNoPKCE(ctx context.Context, parameter string, client oauth2.Client) (err error) {
	// ASVS v5.0.0-10.4.6: PKCE must be required for the code grant, and is for every client when EnforcePKCE is set,
	// which is not the default.
	if c.Config.GetEnforcePKCE(ctx) {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.
			WithHintf("Clients must include a '%s' when performing the authorize code flow, but it is missing.", parameter).
			WithDebug("The authorization server is configured in a way that enforces PKCE for all clients."))
	}

	// Public clients MUST use PKCE, and native clients SHOULD be rejected without it whether or not they authenticate.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1
	// See: https://www.rfc-editor.org/rfc/rfc8252#section-8.1
	if !c.Config.GetAllowPublicClientsWithoutPKCE(ctx) {
		if client == nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The client for the request wasn't properly loaded."))
		}

		// ASVS v5.0.0-10.4.6: PKCE must be required for the code grant, and is for public clients unless
		// AllowPublicClientsWithoutPKCE is set.
		if client.IsPublic() {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHintf("Clients must include a '%s' when performing the authorize code flow, but it is missing.", parameter).
				WithDebugf("The authorization server is configured in a way that enforces PKCE for all public client type clients and the '%s' client is using the public client type.", client.GetID()))
		}

		// ASVS v5.0.0-10.4.6: PKCE must be required for the code grant, and is for native clients unless
		// AllowPublicClientsWithoutPKCE is set.
		if oauth2.IsNativeClient(client) {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHintf("Clients must include a '%s' when performing the authorize code flow, but it is missing.", parameter).
				WithDebugf("The authorization server is configured in a way that enforces PKCE for all native application clients and the '%s' client has the 'native' application type.", client.GetID()))
		}
	}

	// ASVS v5.0.0-10.4.6: PKCE must be required for the code grant, and is for a client held to a security profile.
	if profile := c.securityProfile(ctx, client); profile != "" {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.
			WithHintf("Clients must include a '%s' when performing the authorize code flow, but it is missing.", parameter).
			WithDebugf("The client with id '%s' is held to the %s, which requires PKCE.", client.GetID(), profile))
	}

	if pkce, ok := client.(oauth2.ProofKeyCodeExchangeClient); ok {
		// ASVS v5.0.0-10.4.6: PKCE must be required for the code grant, and is for a client registered to require it.
		if pkce.GetEnforcePKCE() {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.
				WithHintf("Clients must include a '%s' when performing the authorize code flow, but it is missing.", parameter).
				WithDebugf("The client with id '%s' is registered in a way that enforces PKCE.", client.GetID()))
		}
	}

	return nil
}

// ResponseTypesSupported returns nil because the handler only augments another flow.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *Handler) ResponseTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// GrantTypesSupported returns nil because the handler only augments another grant.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *Handler) GrantTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// CodeChallengeMethodsSupported returns 'S256' and, when enabled, 'plain'.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.2
func (c *Handler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	methods = []string{consts.PKCEChallengeMethodSHA256}

	if c.Config.GetEnablePKCEPlainChallengeMethod(ctx) {
		methods = append(methods, consts.PKCEChallengeMethodPlain)
	}

	return methods
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *Handler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *Handler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// sessionCopy returns a copy of the session of the request, as the stored PKCE request is only read and hydrating it
// into the session of the token request would overwrite what the token request recorded.
func sessionCopy(request oauth2.Requester) oauth2.Session {
	if session := request.GetSession(); session != nil {
		return session.Clone()
	}

	return nil
}

// validateVerifier checks the 'code_verifier' is present if and only if the authorization request included a
// 'code_challenge', and that it has the syntax RFC 7636 Section 4.1 defines. A 'code_verifier' without a
// 'code_challenge' is 'invalid_request'. A missing 'code_verifier' is 'invalid_grant' as RFC 7636 Section 4.6 does, or
// 'invalid_request' when missingInvalidRequest is true.
//
// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.1
// See: https://www.rfc-editor.org/rfc/rfc7636#section-4.6
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-3.2.4
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18#section-4.1.3
func validateVerifier(verifier, challenge string, missingInvalidRequest bool) (err error) {
	nv, nc := len(verifier), len(challenge)

	// ASVS v5.0.0-10.4.6, v5.0.0-10.1.2: the 'code_verifier' must be present and not guessable, so its length and
	// characters are checked.
	switch {
	case nv == 0 && nc != 0:
		if missingInvalidRequest {
			return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code verifier is missing, but the authorization request included a code challenge."))
		}

		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code verifier is missing, but the authorization request included a code challenge."))
	case nv < 43:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code verifier must be at least 43 characters."))
	case nv > 128:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code verifier must be no more than 128 characters."))
	case nc == 0:
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The PKCE code verifier was provided but the code challenge was absent from the authorization request."))
	case verifierWrongFormat.MatchString(verifier):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The PKCE code verifier must only contain [a-Z], [0-9], '-', '.', '_', '~'."))
	default:
		return nil
	}
}

var (
	_ oauth2.AuthorizeRequestValidator = (*Handler)(nil)
	_ oauth2.AuthorizeEndpointHandler  = (*Handler)(nil)
	_ oauth2.TokenEndpointHandler      = (*Handler)(nil)
)
