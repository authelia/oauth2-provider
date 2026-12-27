// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package idjag

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"
	josejwt "authelia.com/provider/jose/jwt"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7523"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/jwtgrant"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// RedeemHandler redeems an Identity Assertion JWT Authorization Grant whose JOSE 'typ' header is 'oauth-id-jag+jwt',
// presented as an RFC 7523 'jwt-bearer' assertion or, when the grant is bound to a DPoP key, with the 'jwt-dpop' grant
// type, which requires a DPoP proof for that key. A DPoP-bound grant presented as 'jwt-bearer' is refused, whether or
// not it has a proof. A grant bound to an X.509 certificate uses 'jwt-bearer' and the certificate of the request MUST
// match; the certificate is taken as validated by the TLS handshake, as for a certificate-bound access token. The
// client MUST be registered for the grant type it uses. Every other assertion is left to rfc7523.Handler. It is also a
// token endpoint binding handler, which enforces the grant's 'cnf' claim and MUST follow rfc9449.Handler. A malformed,
// expired or replayed proof answers invalid_dpop_proof per RFC 9449 and a missing nonce use_dpop_nonce. A missing proof
// answers invalid_grant per Section 9.11.1.2.2, where draft-parecki-oauth-jwt-dpop-grant-02 Section 5 has
// invalid_dpop_proof. The client MUST authenticate: Section 4.4 also permits a sender-constrained grant in place of
// client authentication, which this handler does not offer. A grant it issued itself is always refused, as Section 9.4
// permits only by explicit configuration. A resource of the grant this server does not govern is refused. A requested
// resource or scope within the grant that the client is not permitted is dropped rather than refused, unless no resource
// of the grant remains, which answers access_denied.
// With RFC 9396 enabled it grants the grant's authorization details that the client may use and the type handlers
// accept. With RFC 9396 disabled it rejects a grant carrying them. A client whose authorization details types are
// unrestricted accepts every configured type any trusted issuer grants, so restrict the types of clients that redeem
// grants carrying authorization details.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-9.11.1.2.1
// See: https://datatracker.ietf.org/doc/html/draft-parecki-oauth-jwt-dpop-grant-02#section-4.1
type RedeemHandler struct {
	Config  RedeemConfig
	Storage RedeemStorage

	*hoauth2.HandleHelper
}

// HandleTokenEndpointRequest validates the grant. A 'jwt-dpop' grant MUST carry a 'cnf' claim and a DPoP proof. A
// request that requires a DPoP proof, because of the 'jwt-dpop' grant type, because the grant carries a 'cnf' claim
// or because DPoP bound access tokens are required, and carries no DPoP header is rejected here with invalid_grant,
// before rfc9449.Handler would answer invalid_dpop_proof. The proof itself is validated by rfc9449.Handler.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-9.11.1.2.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-9.11.1.2.4
//
//nolint:gocyclo
func (h *RedeemHandler) HandleTokenEndpointRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	assertion := request.GetRequestForm().Get(consts.FormParameterAssertion)

	client := request.GetClient()

	if client == nil || client.GetID() == "" {
		return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint("An Identity Assertion JWT Authorization Grant requires client authentication."))
	}

	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. A public client, which does not authenticate,
	// may not redeem the grant.
	if client.IsPublic() {
		return errorsx.WithStack(oauth2.ErrInvalidClient.WithHint("An Identity Assertion JWT Authorization Grant requires client authentication."))
	}

	grantType := request.GetGrantTypes()[0]

	// ASVS v5.0.0-10.4.4: A client may only use the grants it needs. It must be registered for the grant type.
	if !client.GetGrantTypes().Has(grantType) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use authorization grant '%s'.", grantType))
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. The grant is parsed with those configured, and
	// never with 'none' or an HMAC algorithm.
	token, issuer, err := jwtgrant.Parse(grantName, h.algorithms(ctx, client), assertion)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.3: Keys are from trusted sources. The issuer must be one the storage trusts, and only its keys
	// are used.
	trusted, err := h.trust(ctx, issuer)
	if err != nil {
		return err
	}

	claims, raw, _, err := jwtgrant.Verify(ctx, grantName, token, jwtgrant.Keys{Issuer: trusted.Issuer, JSONWebKeys: trusted.JSONWebKeys, JSONWebKeysURI: trusted.JSONWebKeysURI, SigningAlgs: trusted.SigningAlgs}, h.Config.GetJWKSFetcherStrategy)
	if err != nil {
		return err
	}

	if err = h.validate(ctx, client, claims, raw); err != nil {
		return err
	}

	if err = h.validateTenant(ctx, trusted, raw); err != nil {
		return err
	}

	if err = h.unused(ctx, claims); err != nil {
		return err
	}

	// ASVS v5.0.0-8.2.1: Access is restricted to those with permission. When the trusted issuer lists clients, only
	// those may present its grants.
	if len(trusted.Clients) != 0 && !slices.Contains(trusted.Clients, client.GetID()) {
		return errorsx.WithStack(oauth2.ErrAccessDenied.WithHintf("The OAuth 2.0 Client is not permitted to present grants from the issuer '%s'.", issuer))
	}

	subject, err := h.Storage.ResolveIDJAGSubject(ctx, client, raw)

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithDebug("The subject of the Identity Assertion JWT Authorization Grant could not be resolved."))
	case err != nil:
		if _, ok := errors.AsType[*oauth2.RFC6749Error](err); ok {
			return errorsx.WithStack(err)
		}

		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	}

	if err = h.grant(ctx, request, client, raw); err != nil {
		return err
	}

	return h.finish(ctx, request, client, subject, claims.Expiry.Time(), raw)
}

// PopulateTokenEndpointResponse issues the access token. The access token expires no later than the grant plus the configured allowance. No refresh token is
// issued. A single-use grant is consumed here, after the binding phase and in the same transaction as the access token,
// so a request that fails any check or whose access token is not issued does not consume it.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.4
// See: https://datatracker.ietf.org/doc/html/draft-parecki-oauth-jwt-dpop-grant-02#section-5.1
func (h *RedeemHandler) PopulateTokenEndpointResponse(ctx context.Context, request oauth2.AccessRequester, response oauth2.AccessResponder) (err error) {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	if !h.Config.GetIDJAGSingleUse(ctx) {
		_, err = h.IssueAccessToken(ctx, h.lifespan(ctx, request.GetClient()), request, response)

		return err
	}

	// ASVS v5.0.0-2.3.3: A business operation succeeds as a whole or is rolled back. The grant is consumed in the same
	// transaction as the access token is stored in, when the storage supports transactions.
	if ctx, err = storage.MaybeBeginTx(ctx, h.Storage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	defer func() {
		if err != nil {
			if rollback := storage.MaybeRollbackTx(ctx, h.Storage); rollback != nil {
				err = errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugf("error: %s; rollback error: %s", err, rollback))
			}
		}
	}()

	// ASVS v5.0.0-2.3.4: A limited resource can not be used twice. When IDJAGSingleUse is set, which is not the
	// default, the grant is consumed before the access token is issued.
	if err = h.consume(ctx, request.GetClient(), request.GetRequestForm().Get(consts.FormParameterAssertion)); err != nil {
		return err
	}

	if _, err = h.IssueAccessToken(ctx, h.lifespan(ctx, request.GetClient()), request, response); err != nil {
		return err
	}

	if err = storage.MaybeCommitTx(ctx, h.Storage); err != nil {
		return errorsx.WithStack(oauth2.ServerFailureError(err))
	}

	return nil
}

// CanSkipClientAuth implements oauth2.TokenEndpointHandler. The client MUST authenticate, see RedeemHandler.
func (h *RedeemHandler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	// ASVS v5.0.0-10.4.10: Clients are authenticated for token requests. This grant is never redeemed without client
	// authentication.
	return false
}

// CanHandleTokenEndpointRequest implements oauth2.TokenEndpointHandler. It claims only a request whose assertion is an
// Identity Assertion JWT Authorization Grant, so the client authentication policy of every other 'jwt-bearer' request
// stays with rfc7523.Handler.
func (h *RedeemHandler) CanHandleTokenEndpointRequest(_ context.Context, request oauth2.AccessRequester) bool {
	if !request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthJWTBearer) && !request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthJWTDPoP) {
		return false
	}

	return rfc7523.IsIDJAGAssertion(request.GetRequestForm().Get(consts.FormParameterAssertion))
}

// BindAccessRequest enforces the 'cnf' claim of an Identity Assertion JWT Authorization Grant against the DPoP proof
// rfc9449.Handler published for this request, so it MUST be registered after rfc9449.Handler in the token endpoint
// binding handlers. A malformed proof is rejected by rfc9449.Handler before this runs. rfc9449.Handler also binds the
// session to the proof key, so the issued access token is bound to the key the grant names.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-9.11.1.2
func (h *RedeemHandler) BindAccessRequest(ctx context.Context, request oauth2.AccessRequester) (err error) {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return nil
	}

	jkt, err := confirmationJWKThumbprint(h.algorithms(ctx, request.GetClient()), request.GetRequestForm().Get(consts.FormParameterAssertion))

	switch {
	case err != nil:
		return err
	// ASVS v5.0.0-10.4.14: Tokens are sender-constrained. The 'jwt-dpop' grant type is refused for a grant which is not
	// bound to a key.
	case jkt == "" && request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthJWTDPoP):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' authorization grant requires a 'cnf' claim.", consts.GrantTypeOAuthJWTDPoP))
	case jkt == "":
		return nil
	}

	proof := oauth2.GetDPoPProof(ctx)

	switch {
	// ASVS v5.0.0-10.4.14: Tokens are sender-constrained. A grant bound to a DPoP key is refused without a proof of
	// that key.
	case proof == nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Proof of possession is required for this authorization grant."))
	// ASVS v5.0.0-10.4.14, v5.0.0-11.2.4: The proof must be of the key the grant is bound to, compared in constant
	// time.
	case subtle.ConstantTimeCompare([]byte(proof.Thumbprint), []byte(jkt)) != 1:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The DPoP proof key does not match the key the authorization grant is bound to."))
	}

	return nil
}

// PopulateBoundTokenEndpointResponse implements oauth2.TokenEndpointBindingHandler. rfc9449.Handler sets the token
// type of a bound access token.
func (h *RedeemHandler) PopulateBoundTokenEndpointResponse(_ context.Context, _ oauth2.AccessRequester, _ oauth2.AccessResponder) (err error) {
	return nil
}

func (h *RedeemHandler) finish(ctx context.Context, request oauth2.AccessRequester, client oauth2.Client, subject string, expiry time.Time, raw map[string]any) (err error) {
	session, ok := request.GetSession().(interface {
		rfc7523.Session
		oauth2.Session
	})

	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The session must implement rfc7523.Session but got type: %T", request.GetSession()))
	}

	if err = h.confirm(ctx, request, session, raw); err != nil {
		return err
	}

	if err = h.requireProof(ctx, request, client, raw); err != nil {
		return err
	}

	if err = h.requireCertificate(ctx, client, session); err != nil {
		return err
	}

	session.SetSubject(subject)

	expires := oauth2.GetClock(ctx, h.Config).NowUTC().Add(h.lifespan(ctx, client)).Round(time.Second)

	// RFC 7521 Section 4.1: the access token SHOULD NOT outlive the assertion by a significant period.
	if allowance := h.Config.GetIDJAGAccessTokenAllowance(ctx); allowance >= 0 {
		expires = jwtgrant.CapExpiry(expires, expiry, allowance)
	}

	session.SetExpiresAt(oauth2.AccessToken, expires)

	if s, ok := session.(RedeemSession); ok {
		s.SetIDJAGClaims(raw)
	}

	return nil
}

func (h *RedeemHandler) lifespan(ctx context.Context, client oauth2.Client) time.Duration {
	return oauth2.GetEffectiveLifespan(client, oauth2.GrantTypeJWTBearer, oauth2.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
}

func (h *RedeemHandler) unused(ctx context.Context, claims josejwt.Claims) (err error) {
	if !h.Config.GetIDJAGSingleUse(ctx) {
		return nil
	}

	return jwtgrant.CheckUnused(ctx, grantName, func(ctx context.Context) (bool, error) {
		return h.Storage.IsIDJAGUsed(ctx, claims.Issuer, claims.ID)
	})
}

// algorithms returns the JWS algorithms an ID-JAG may be signed with. 'none' and the HMAC algorithms are never
// accepted, whether listed or not, as the keys of the issuer are public. For a client held to the FAPI 2.0 Security
// Profile only the algorithms it permits are accepted.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-4.4.1
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1
func (h *RedeemHandler) algorithms(ctx context.Context, client oauth2.Client) []jose.SignatureAlgorithm {
	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. Symmetric algorithms and 'none' are removed
	// even when configured, which prevents key confusion.
	return jwt.ToAsymmetricSignatureAlgorithms(oauth2.FilterSecurityProfileSigningAlgValues(ctx, h.Config, client, h.Config.GetIDJAGRedeemSigningAlgValues(ctx)))
}

func (h *RedeemHandler) consume(ctx context.Context, client oauth2.Client, assertion string) (err error) {
	claims, _, err := jwtgrant.UnverifiedClaims(grantName, h.algorithms(ctx, client), assertion)
	if err != nil {
		return err
	}

	if claims.Expiry == nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain an 'exp' claim."))
	}

	return jwtgrant.Consume(ctx, grantName, func(ctx context.Context) error {
		return h.Storage.MarkIDJAGUsed(ctx, claims.Issuer, claims.ID, claims.Expiry.Time())
	})
}

func (h *RedeemHandler) trust(ctx context.Context, issuer string) (trusted *oauth2.IDJAGTrustedIssuer, err error) {
	trusted, err = h.Storage.GetIDJAGTrustedIssuer(ctx, issuer)

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return nil, errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The issuer '%s' is not trusted.", issuer))
	case err != nil:
		return nil, errorsx.WithStack(oauth2.ServerFailureError(err))
	case trusted == nil:
		return nil, errorsx.WithStack(oauth2.ErrServerError.WithDebugf("The trusted issuer '%s' is nil.", issuer))
	}

	return trusted, nil
}

func (h *RedeemHandler) validate(ctx context.Context, client oauth2.Client, claims josejwt.Claims, raw map[string]any) (err error) {
	expected := h.Config.GetIssuer(ctx)
	if expected == "" {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The authorization server issuer identifier is not configured."))
	}

	// ASVS v5.0.0-9.2.3, v5.0.0-11.2.4: A token must be intended for the service. The only audience must be the issuer
	// identifier of this server, compared in constant time.
	if len(claims.Audience) != 1 || subtle.ConstantTimeCompare([]byte(claims.Audience[0]), []byte(expected)) != 1 {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The 'aud' claim must contain exactly the issuer identifier '%s'.", expected))
	}

	if claims.Issuer == expected {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant was issued by this authorization server, and it must cross a trust domain (Section 9.4)."))
	}

	if err = requireClaims(client, claims, raw); err != nil {
		return err
	}

	if isTransientSubjectIdentifier(raw) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'sub_id' claim must not use a transient SAML NameID Format."))
	}

	if _, ok := raw[consts.ClaimAuthorizationDetails]; ok && !oauth2.IsAuthorizationDetailsEnabled(ctx, h.Config) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' claim is not supported.", consts.ClaimAuthorizationDetails))
	}

	// ASVS v5.0.0-9.2.1: A token is only accepted within its validity time span, which has a maximum.
	return jwtgrant.ValidateTime(grantName, claims, jwtgrant.TimeOptions{Skew: oauth2.GetJWTClockSkew(ctx, h.Config, client), MaxDuration: h.Config.GetJWTMaxDuration(ctx), Now: oauth2.GetClock(ctx, h.Config).NowUTC()})
}

func (h *RedeemHandler) validateTenant(ctx context.Context, trusted *oauth2.IDJAGTrustedIssuer, raw map[string]any) (err error) {
	if !trusted.MultiTenant {
		return nil
	}

	if tenant, _ := raw[consts.ClaimTenant].(string); tenant == "" {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain a 'tenant' claim."))
	}

	// ASVS v5.0.0-8.4.1: One tenant can not affect another. For a multi-tenant issuer, its 'tenant' must be trusted for
	// the recipient tenant.
	ok, err := h.Storage.IsIDJAGTenantTrusted(ctx, raw)

	switch {
	case err != nil:
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
	case !ok:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'iss' and 'tenant' claims are not trusted for the recipient tenant."))
	}

	return nil
}

func authorizationDetailsClaim(assertion string) (claim []byte, err error) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return nil, errors.New("the assertion is not a compact serialized JWS")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}

	var claims struct {
		AuthorizationDetails json.RawMessage `json:"authorization_details"`
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: Untrusted data is deserialized safely and parsed consistently. Repeated members
	// are refused.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}

	return claims.AuthorizationDetails, nil
}

func confirmationJWKThumbprint(algs []jose.SignatureAlgorithm, assertion string) (jkt string, err error) {
	_, raw, err := jwtgrant.UnverifiedClaims(grantName, algs, assertion)
	if err != nil {
		return "", err
	}

	cnf, _ := raw[consts.ClaimConfirmation].(map[string]any)
	jkt, _ = cnf[consts.ClaimConfirmationJWKThumbprint].(string)

	return jkt, nil
}

func requireClaims(client oauth2.Client, claims josejwt.Claims, raw map[string]any) (err error) {
	clientID, _ := raw[consts.ClaimClientIdentifier].(string)

	switch {
	case claims.Subject == "":
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain a 'sub' claim."))
	case claims.ID == "":
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain a 'jti' claim."))
	case claims.IssuedAt == nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain an 'iat' claim."))
	case claims.Expiry == nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain an 'exp' claim."))
	case clientID == "":
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant must contain a 'client_id' claim."))
	// ASVS v5.0.0-2.2.3: Related data must be consistent. The grant must have been issued to the client which
	// authenticated.
	case clientID != client.GetID():
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'client_id' claim does not identify the authenticated client."))
	}

	return nil
}

func (h *RedeemHandler) grant(ctx context.Context, request oauth2.AccessRequester, client oauth2.Client, raw map[string]any) (err error) {
	var granted []string

	// ASVS v5.0.0-15.3.5: Types are checked explicitly. A 'scope' claim which is not a string is refused.
	switch scope := raw[consts.ClaimScope].(type) {
	case nil:
	case string:
		granted = strings.Fields(scope)
	default:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'scope' claim must be a string."))
	}

	candidates := granted

	if requested := request.GetRequestedScopes(); len(requested) != 0 {
		for _, scope := range requested {
			// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. A requested scope which is not in
			// the grant is refused.
			if !slices.Contains(granted, scope) {
				return errorsx.WithStack(oauth2.ErrInvalidScope.WithHintf("The scope '%s' is not granted by the Identity Assertion JWT Authorization Grant.", scope))
			}
		}

		candidates = requested
	}

	scopeStrategy := oauth2.GetScopeStrategy(ctx, h.Config, client)

	for _, scope := range candidates {
		// ASVS v5.0.0-10.4.11: A client is only assigned the scopes it requires. A scope the client is not registered
		// for is not granted.
		if scopeStrategy(client.GetScopes(), scope) {
			request.GrantScope(scope)
		}
	}

	return h.grantResources(ctx, request, client, raw)
}

func resourceClaim(raw map[string]any) (resources []string, err error) {
	errMalformed := errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'resource' claim must be a string or a non-empty array of unique strings."))

	value, ok := raw[consts.ClaimResource]
	if !ok {
		return nil, nil
	}

	// ASVS v5.0.0-15.3.5: Types are checked explicitly. A 'resource' claim which is not a string or an array of strings
	// is refused.
	switch resource := value.(type) {
	case string:
		resources = []string{resource}
	case []any:
		if len(resource) == 0 {
			return nil, errMalformed
		}

		for _, item := range resource {
			s, ok := item.(string)
			if !ok || slices.Contains(resources, s) {
				return nil, errMalformed
			}

			resources = append(resources, s)
		}
	default:
		return nil, errMalformed
	}

	if slices.Contains(resources, "") {
		return nil, errMalformed
	}

	return resources, nil
}

func (h *RedeemHandler) grantResources(ctx context.Context, request oauth2.AccessRequester, client oauth2.Client, raw map[string]any) (err error) {
	resources, err := resourceClaim(raw)
	if err != nil {
		return err
	}

	for _, resource := range resources {
		var governed bool

		// ASVS v5.0.0-9.2.4: A dynamically provided audience is validated. Each resource of the grant must be one this
		// server governs.
		if governed, err = h.Storage.IsIDJAGResourceGoverned(ctx, raw, resource); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err).WithDebugError(err))
		} else if !governed {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The resource '%s' of the Identity Assertion JWT Authorization Grant is not governed by this authorization server.", resource))
		}
	}

	if requested := request.GetRequestedResource(); len(requested) != 0 {
		for _, resource := range requested {
			// ASVS v5.0.0-9.2.4: A dynamically provided audience is validated. A requested resource which is not in the
			// grant is refused.
			if !slices.Contains(resources, resource) {
				return errorsx.WithStack(oauth2.ErrInvalidTarget.WithHintf("The resource '%s' is not granted by the Identity Assertion JWT Authorization Grant.", resource))
			}
		}

		resources = requested
	}

	resourceStrategy := oauth2.GetResourceStrategy(ctx, h.Config, client)

	// A resource the client is not permitted is dropped, as a scope is.
	for _, resource := range resources {
		// ASVS v5.0.0-9.2.4: Tokens are restricted to their intended audience. A resource the client is not permitted
		// is not granted.
		if resourceStrategy(client.GetResource(), []string{resource}) == nil {
			request.GrantResource(resource)
		}
	}

	// Section 4.4.1 restricts the access token to the resources of the grant, so a grant whose resources are all dropped
	// would issue an access token without that restriction.
	// ASVS v5.0.0-9.2.4, v5.0.0-16.5.3: When no resource of the grant is permitted the request is refused, rather than
	// issuing a token without that restriction.
	if len(resources) != 0 && len(request.GetGrantedResource()) == 0 {
		return errorsx.WithStack(oauth2.ErrAccessDenied.WithHint("No resource of the Identity Assertion JWT Authorization Grant is permitted for the OAuth 2.0 Client."))
	}

	return h.grantAuthorizationDetails(ctx, request, raw)
}

func (h *RedeemHandler) grantAuthorizationDetails(ctx context.Context, request oauth2.AccessRequester, raw map[string]any) (err error) {
	if _, ok := raw[consts.ClaimAuthorizationDetails]; !ok {
		return nil
	}

	encoded, err := authorizationDetailsClaim(request.GetRequestForm().Get(consts.FormParameterAssertion))
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' claim is malformed.", consts.ClaimAuthorizationDetails).WithWrap(err).WithDebugError(err))
	}

	details, err := oauth2.ParseAuthorizationDetails(string(encoded))
	if err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' claim is malformed.", consts.ClaimAuthorizationDetails).WithWrap(err).WithDebugError(err))
	}

	// ASVS v5.0.0-15.2.2: Resource demanding input is limited. The number of authorization details of the grant has a
	// maximum.
	if err = oauth2.CheckAuthorizationDetailsMaxObjects(ctx, h.Config, details); err != nil {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' claim contains too many authorization details objects.", consts.ClaimAuthorizationDetails).WithWrap(err).WithDebugError(err))
	}

	var granted oauth2.AuthorizationDetails

	for _, detail := range details {
		// ASVS v5.0.0-10.4.11: A client is only assigned what it requires. Authorization details the client may not
		// request are not granted.
		err = oauth2.ValidateAuthorizationDetails(ctx, h.Config, request, oauth2.AuthorizationDetails{detail})

		switch {
		case err == nil:
			granted = append(granted, detail)
		case !errors.Is(err, oauth2.ErrInvalidAuthorizationDetails):
			return err
		}
	}

	request.SetRequestedAuthorizationDetails(granted)
	request.SetGrantedAuthorizationDetails(granted)

	return nil
}

func (h *RedeemHandler) confirm(ctx context.Context, request oauth2.AccessRequester, session oauth2.Session, raw map[string]any) (err error) {
	value, ok := raw[consts.ClaimConfirmation]
	if !ok {
		return nil
	}

	cnf, _ := value.(map[string]any)
	jkt, _ := cnf[consts.ClaimConfirmationJWKThumbprint].(string)
	x5t, _ := cnf[consts.ClaimConfirmationX509SHA256Thumbprint].(string)

	switch {
	// ASVS v5.0.0-10.4.14, v5.0.0-16.5.3: Tokens are sender-constrained. A 'cnf' claim which is not understood is
	// refused rather than ignored.
	case len(cnf) != 1 || (jkt == "" && x5t == ""):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'cnf' claim must contain only a 'jkt' or an 'x5t#S256' member."))
	case x5t != "":
		return h.confirmCertificate(ctx, session, x5t)
	// ASVS v5.0.0-10.4.14: Tokens are sender-constrained. A grant bound to a DPoP key is not accepted as a bearer
	// grant.
	case !request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthJWTDPoP):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("An Identity Assertion JWT Authorization Grant bound to a DPoP key requires the '%s' authorization grant.", consts.GrantTypeOAuthJWTDPoP))
	case !h.Config.GetDPoPEnabled(ctx):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant requires proof of possession, which is not enabled."))
	case !oauth2.IsValidDPoPJWKThumbprint(jkt):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The 'jkt' member of the 'cnf' claim is not a valid JWK SHA-256 Thumbprint."))
	}

	if _, ok = session.(oauth2.DPoPBoundSession); !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session does not support DPoP binding."))
	}

	return nil
}

func (h *RedeemHandler) confirmCertificate(ctx context.Context, session oauth2.Session, x5t string) (err error) {
	if !h.Config.GetMTLSEnabled(ctx) {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The Identity Assertion JWT Authorization Grant requires proof of possession, which is not enabled."))
	}

	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The HTTP request needed to read the client certificate is not available."))
	}

	cert, err := oauth2.ClientCertificateFromRequest(r, h.Config.GetMTLSClientCertificateHeader(ctx))

	switch {
	case err != nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The client certificate could not be read.").WithWrap(err).WithDebugError(err))
	case cert == nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Proof of possession is required for this authorization grant."))
	// ASVS v5.0.0-10.4.14, v5.0.0-11.2.4: The certificate must be the one the grant is bound to, compared in constant
	// time.
	case subtle.ConstantTimeCompare([]byte(oauth2.X509CertificateSHA256Thumbprint(cert)), []byte(x5t)) != 1:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The client certificate does not match the certificate the authorization grant is bound to."))
	}

	bound, ok := session.(oauth2.MTLSBoundSession)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session does not support mutual-TLS certificate binding."))
	}

	bound.SetClientCertificateSHA256Thumbprint(x5t)

	return nil
}

// requireCertificate records the certificate of a request for which a certificate-bound access token is required, so
// the token is bound whether or not rfc8705.Handler is composed.
func (h *RedeemHandler) requireCertificate(ctx context.Context, client oauth2.Client, session oauth2.Session) (err error) {
	if !h.Config.GetMTLSEnabled(ctx) {
		return nil
	}

	// ASVS v5.0.0-10.4.14: Only sender-constrained access tokens are issued when MTLSEnforce is set or the client
	// requires it, neither of which is the default.
	required := h.Config.GetMTLSEnforce(ctx)

	if c, ok := client.(oauth2.MTLSClient); ok && c.GetEnableTLSClientAuthBoundAccessTokens() {
		required = true
	}

	if !required {
		return nil
	}

	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The HTTP request needed to read the client certificate is not available."))
	}

	// Section 9.11.2.2: a required sender constraint that cannot be met fails with invalid_grant.
	cert, err := oauth2.ClientCertificateFromRequest(r, h.Config.GetMTLSClientCertificateHeader(ctx))

	switch {
	case err != nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The client certificate could not be read.").WithWrap(err).WithDebugError(err))
	case cert == nil:
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("A sender-constrained access token is required, and the request has no client certificate."))
	}

	bound, ok := session.(oauth2.MTLSBoundSession)
	if !ok {
		return errorsx.WithStack(oauth2.ErrServerError.WithDebug("The session does not support mutual-TLS certificate binding."))
	}

	x5t := oauth2.X509CertificateSHA256Thumbprint(cert)

	// ASVS v5.0.0-10.4.14, v5.0.0-11.2.4: The certificate must be the one the grant is bound to, compared in constant
	// time.
	if existing := bound.GetClientCertificateSHA256Thumbprint(); existing != "" && subtle.ConstantTimeCompare([]byte(existing), []byte(x5t)) != 1 {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("The client certificate does not match the certificate the authorization grant is bound to."))
	}

	bound.SetClientCertificateSHA256Thumbprint(x5t)

	return nil
}

func (h *RedeemHandler) requireProof(ctx context.Context, request oauth2.AccessRequester, client oauth2.Client, raw map[string]any) (err error) {
	cnf, _ := raw[consts.ClaimConfirmation].(map[string]any)
	_, bound := cnf[consts.ClaimConfirmationJWKThumbprint]

	if request.GetGrantTypes().ExactOne(consts.GrantTypeOAuthJWTDPoP) {
		if !bound {
			return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHintf("The '%s' authorization grant requires a 'cnf' claim.", consts.GrantTypeOAuthJWTDPoP))
		}
	} else if !h.Config.GetDPoPEnabled(ctx) || (!bound && !h.constrained(ctx, client)) {
		return nil
	}

	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		return nil
	}

	// A single empty value is no proof, as rfc9449.Handler reads it; several values are left to it to reject.
	if values := r.Header.Values(consts.HeaderDPoP); len(values) > 1 || (len(values) == 1 && values[0] != "") {
		return nil
	}

	// ASVS v5.0.0-10.4.14: Tokens are sender-constrained. A grant bound to a DPoP key is refused without a proof.
	if bound {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("Proof of possession is required for this authorization grant."))
	}

	// ASVS v5.0.0-10.4.14: Only sender-constrained access tokens are issued when DPoPEnforce is set or the client
	// requires it, neither of which is the default.
	return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint("A sender-constrained access token is required, and the request has no DPoP proof."))
}

func (h *RedeemHandler) constrained(ctx context.Context, client oauth2.Client) bool {
	if h.Config.GetDPoPEnforce(ctx) {
		return true
	}

	if c, ok := client.(oauth2.DPoPClient); ok {
		return c.GetEnableDPoPBoundAccessTokens()
	}

	return false
}

// GrantTypesSupported returns the grant types this handler serves. The DPoP bound JWT authorization grant is only
// served when DPoP is enabled.
//
// See: https://datatracker.ietf.org/doc/html/rfc8414#section-2
func (c *RedeemHandler) GrantTypesSupported(ctx context.Context) (types []string) {
	types = []string{consts.GrantTypeOAuthJWTBearer}

	if c.Config != nil && c.Config.GetDPoPEnabled(ctx) {
		types = append(types, consts.GrantTypeOAuthJWTDPoP)
	}

	return types
}

// CodeChallengeMethodsSupported returns nil because the handler does not enforce PKCE.
//
// See: https://datatracker.ietf.org/doc/html/rfc7636#section-4.3
func (c *RedeemHandler) CodeChallengeMethodsSupported(ctx context.Context) (methods []string) {
	return nil
}

// IDTokenSigningAlgValuesSupported returns nil because the handler does not issue ID Tokens.
//
// See: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
func (c *RedeemHandler) IDTokenSigningAlgValuesSupported(ctx context.Context) (algs []string) {
	return nil
}

// RFC8693TokenTypesSupported returns nil because the handler does not issue RFC 8693 tokens.
//
// See: https://datatracker.ietf.org/doc/html/rfc8693#section-3
func (c *RedeemHandler) RFC8693TokenTypesSupported(ctx context.Context) (types []string) {
	return nil
}

// IsIDJAGRedeemHandler marks this handler as the Identity Assertion JWT Authorization Grant redeem handler.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06#section-7.2
func (c *RedeemHandler) IsIDJAGRedeemHandler() {}

var (
	_ oauth2.TokenEndpointHandler        = (*RedeemHandler)(nil)
	_ oauth2.TokenEndpointBindingHandler = (*RedeemHandler)(nil)
)
