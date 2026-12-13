// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// FAPI1SecurityProfile is a profile of the FAPI 1.0 Security Profile an authorization server or a client is held to.
// The Advanced profile includes the authorization server provisions of the Baseline profile, other than requiring PKCE
// for an authorization request which is not pushed.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html
type FAPI1SecurityProfile int

const (
	// FAPI1SecurityProfileNone holds the authorization server or client to neither FAPI 1.0 profile.
	FAPI1SecurityProfileNone FAPI1SecurityProfile = iota

	// FAPI1SecurityProfileBaseline holds the authorization server or client to FAPI 1.0 Part 1: Baseline.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	FAPI1SecurityProfileBaseline

	// FAPI1SecurityProfileAdvanced holds the authorization server or client to FAPI 1.0 Part 2: Advanced.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1SecurityProfileAdvanced
)

// String returns the name of the profile.
func (p FAPI1SecurityProfile) String() string {
	switch p {
	case FAPI1SecurityProfileNone:
		return "none"
	case FAPI1SecurityProfileBaseline:
		return "FAPI 1.0 Baseline"
	case FAPI1SecurityProfileAdvanced:
		return "FAPI 1.0 Advanced"
	default:
		return fmt.Sprintf("FAPI1SecurityProfile(%d)", int(p))
	}
}

const (
	// FAPI1AdvancedMaximumRequestObjectLifetime is the longest a request object may be valid for, from its 'nbf' claim to
	// its 'exp' claim, and the furthest in the past its 'nbf' claim may be, under FAPI 1.0 Advanced.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1AdvancedMaximumRequestObjectLifetime = 60 * time.Minute
)

var (
	// FAPI1AdvancedSigningAlgValues are the JWS algorithms FAPI 1.0 Advanced permits: PS256 and ES256.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-8.6
	FAPI1AdvancedSigningAlgValues = []string{string(jose.PS256), string(jose.ES256)}

	// FAPI1BaselineClientAuthMethods are the methods FAPI 1.0 Baseline permits a confidential client to authenticate
	// with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
	FAPI1BaselineClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodClientSecretJWT, consts.ClientAuthMethodPrivateKeyJWT}

	// FAPI1AdvancedClientAuthMethods are the methods FAPI 1.0 Advanced permits a client to authenticate with.
	//
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	FAPI1AdvancedClientAuthMethods = []string{consts.ClientAuthMethodTLSClientAuth, consts.ClientAuthMethodSelfSignedTLSClientAuth, consts.ClientAuthMethodPrivateKeyJWT}
)

// FAPI1SecurityProfileClient is a client held to a FAPI 1.0 profile at every request it makes, whatever the
// provider-wide options.
//
// Under FAPI 1.0 Baseline its authorization requests must carry a 'redirect_uri' using the 'https' scheme, the 'code'
// or 'code id_token' response type, PKCE with S256, and a 'nonce' when they request the 'openid' scope or a 'state'
// otherwise. It must authenticate with mutual-TLS, client_secret_jwt or private_key_jwt unless it is a public client.
//
// Under FAPI 1.0 Advanced it must be a confidential client which authenticates with mutual-TLS or private_key_jwt. Its
// authorization requests must carry a 'redirect_uri' using the 'https' scheme and a signed request object holding
// every parameter, with an 'aud' claim holding the issuer and 'nbf' and 'exp' claims at most 60 minutes apart, the
// 'nbf' no more than 60 minutes in the past. They must use the 'code id_token' response type, or the 'code' response
// type with the 'jwt' response mode, a 'nonce' when they request the 'openid' scope or a 'state' otherwise, and its
// pushed authorization requests must use PKCE with S256. Its access tokens are sender-constrained, and the JWTs it
// sends and is issued must be signed with PS256 or ES256.
//
// What the handlers registered determine, such as mutual-TLS certificate-bound access tokens, is left to the
// configuration, which compose.ValidateFAPI1SecurityProfile checks.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
type FAPI1SecurityProfileClient interface {
	// GetFAPI1SecurityProfile returns the FAPI 1.0 profile this client is held to.
	GetFAPI1SecurityProfile() (profile FAPI1SecurityProfile)

	Client
}

// GetFAPI1SecurityProfile returns the FAPI 1.0 profile which applies to a request of the client: the stricter of the one
// config holds the whole authorization server to, through a FAPI1SecurityProfileProvider or a context the authorization
// server passes to a strategy it calls while held to a profile, and the one a FAPI1SecurityProfileClient is held to.
func GetFAPI1SecurityProfile(ctx context.Context, config any, client Client) (profile FAPI1SecurityProfile) {
	if held, ok := ctx.Value(fapi1SecurityProfileContextKey).(FAPI1SecurityProfile); ok {
		profile = held
	}

	if p, ok := config.(FAPI1SecurityProfileProvider); ok {
		profile = max(profile, p.GetFAPI1SecurityProfile(ctx))
	}

	if c, ok := client.(FAPI1SecurityProfileClient); ok {
		profile = max(profile, c.GetFAPI1SecurityProfile())
	}

	return profile
}

const fapi1SecurityProfileContextKey = ContextKey("fapi1SecurityProfile")

// newSecurityProfileContext returns a context which carries the security profiles config holds the whole authorization
// server to, so a strategy the authorization server calls can apply them with a nil config.
func newSecurityProfileContext(ctx context.Context, config any) context.Context {
	if IsFAPI2SecurityProfile(ctx, config) {
		ctx = context.WithValue(ctx, fapi2SecurityProfileContextKey, true)
	}

	if profile := GetFAPI1SecurityProfile(ctx, config, nil); profile != FAPI1SecurityProfileNone {
		ctx = context.WithValue(ctx, fapi1SecurityProfileContextKey, profile)
	}

	return ctx
}

// validateFAPI1AuthorizeRequest applies the FAPI 1.0 authorization request provisions to a request whose parameters,
// including those of a request object, and response mode are resolved.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func validateFAPI1AuthorizeRequest(ctx context.Context, config any, request *AuthorizeRequest, isPARRequest bool) (err error) {
	client := request.GetClient()

	profile := GetFAPI1SecurityProfile(ctx, config, client)
	if profile == FAPI1SecurityProfileNone {
		return nil
	}

	if profile == FAPI1SecurityProfileAdvanced && client.IsPublic() {
		return errorsx.WithStack(ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client must be a confidential client.").WithDebugf("The client with id '%s' is held to %s, which does not permit public clients.", client.GetID(), profile))
	}

	if request.GetRequestForm().Get(consts.FormParameterRedirectURI) == "" {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'redirect_uri' parameter is required.").WithDebugf("The client with id '%s' is held to %s, which requires the 'redirect_uri' parameter in every authorization request.", client.GetID(), profile))
	}

	if err = validateFAPI1ResponseType(client, profile, request.ResponseTypes, request.GetRequestForm().Get(consts.FormParameterResponseMode)); err != nil {
		return err
	}

	if err = validateFAPI1NonceAndState(client, profile, request); err != nil {
		return err
	}

	if profile == FAPI1SecurityProfileAdvanced && isPARRequest {
		return validateFAPI1AdvancedPushedPKCE(client, request.GetRequestForm().Get(consts.FormParameterCodeChallenge), request.GetRequestForm().Get(consts.FormParameterCodeChallengeMethod))
	}

	return nil
}

// validateFAPI1ResponseType applies the response types FAPI 1.0 Baseline, as corrected by errata set 1, and FAPI 1.0
// Advanced permit.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func validateFAPI1ResponseType(client Client, profile FAPI1SecurityProfile, responseTypes Arguments, responseMode string) (err error) {
	hybrid := responseTypes.Matches(consts.ResponseTypeAuthorizationCodeFlow, consts.ResponseTypeImplicitFlowIDToken)
	code := responseTypes.ExactOne(consts.ResponseTypeAuthorizationCodeFlow)

	switch {
	case hybrid:
		return nil
	case code && profile == FAPI1SecurityProfileBaseline:
		return nil
	case code && responseMode == consts.ResponseModeJWT:
		return nil
	case code:
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'code' response type requires the 'jwt' response mode.").WithDebugf("The client with id '%s' is held to %s, which permits the 'code' response type only in conjunction with the 'jwt' response mode.", client.GetID(), profile))
	default:
		return errorsx.WithStack(ErrUnsupportedResponseType.WithHint("The OAuth 2.0 Client is not allowed to request the value of the 'response_type' parameter.").WithDebugf("The client with id '%s' is held to %s, which permits only the 'code' and 'code id_token' response types.", client.GetID(), profile))
	}
}

// validateFAPI1NonceAndState applies the Baseline 'nonce' and 'state' provisions, which Advanced includes, to every
// response type and response mode.
//
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2.2
// See: https://openid.net/specs/openid-financial-api-part-1-1_0.html#section-5.2.2.3
// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func validateFAPI1NonceAndState(client Client, profile FAPI1SecurityProfile, request *AuthorizeRequest) (err error) {
	if request.GetRequestedScopes().Has(consts.ScopeOpenID) {
		if request.GetRequestForm().Get(consts.FormParameterNonce) == "" {
			return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'nonce' parameter is required when requesting the 'openid' scope.").WithDebugf("The client with id '%s' is held to %s, which requires the 'nonce' parameter when the 'openid' scope is requested.", client.GetID(), profile))
		}

		return nil
	}

	if request.GetState() == "" {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("The 'state' parameter is required when not requesting the 'openid' scope.").WithDebugf("The client with id '%s' is held to %s, which requires the 'state' parameter when the 'openid' scope is not requested.", client.GetID(), profile))
	}

	return nil
}

// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
func validateFAPI1AdvancedPushedPKCE(client Client, challenge, method string) (err error) {
	if challenge == "" || method != consts.PKCEChallengeMethodSHA256 {
		return errorsx.WithStack(ErrInvalidRequest.WithHint("Pushed authorization requests must use PKCE with the 'S256' code challenge method.").WithDebugf("The client with id '%s' is held to %s, which requires PKCE with 'S256' for pushed authorization requests.", client.GetID(), FAPI1SecurityProfileAdvanced))
	}

	return nil
}

// fapi1ClientAuthMethods returns the client authentication methods the FAPI 1.0 profile permits, or nil when it permits
// any.
func fapi1ClientAuthMethods(profile FAPI1SecurityProfile) []string {
	switch profile {
	case FAPI1SecurityProfileBaseline:
		return FAPI1BaselineClientAuthMethods
	case FAPI1SecurityProfileAdvanced:
		return FAPI1AdvancedClientAuthMethods
	default:
		return nil
	}
}

func fapi1ClientAuthMethodError(client Client, profile FAPI1SecurityProfile, method string) error {
	return errorsx.WithStack(ErrInvalidClient.WithHint(fmt.Sprintf("The client authentication method '%s' is not permitted for this client.", method)).WithDebugf("The client with id '%s' is held to %s, which permits only the client authentication methods '%s'.", client.GetID(), profile, strings.Join(fapi1ClientAuthMethods(profile), "', '")))
}
