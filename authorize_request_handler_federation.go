// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

func openIDFederationTrustChainHint(ctx context.Context, config any, form url.Values) context.Context {
	if !isOpenIDFederationAutomaticRegistrationEnabled(ctx, config) {
		return ctx
	}

	if id := form.Get(consts.FormParameterClientID); id != "" && !IsOpenIDFederationEntityIdentifier(id) {
		return ctx
	}

	object := form.Get(consts.FormParameterRequest)

	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; an unverified request object over the maximum
	// length is not inspected for a trust chain.
	if object == "" || len(object) > openIDFederationHintMaximumObjectBytes || form.Get(consts.FormParameterRequestURI) != "" {
		return ctx
	}

	parts := strings.SplitN(object, ".", 4)
	if len(parts) != 3 {
		return ctx
	}

	header := openIDFederationHintMembers(parts[0])
	if header == nil {
		return ctx
	}

	// The 'trust_chain' claim is retained for historical reasons, and there is no 'peer_trust_chain' claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	raw, ok := header[openIDFederationHintTrustChain]
	if !ok {
		raw = openIDFederationHintMembers(parts[1])[openIDFederationHintTrustChain]
	}

	chain, peer := openIDFederationHintStatements(raw), openIDFederationHintStatements(header[openIDFederationHintPeerTrustChain])

	// A 'trust_chain' which is not usable is ignored, and a 'peer_trust_chain' which is not usable refuses the request
	// as one which is not valid does: the resolver is given a Trust Chain which none accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	if _, ok = header[openIDFederationHintPeerTrustChain]; ok && peer == nil {
		peer = []string{""}
	}

	if chain == nil && peer == nil {
		return ctx
	}

	return WithOpenIDFederationTrustChain(ctx, chain, peer)
}

func openIDFederationHintMembers(part string) (members map[string]json.RawMessage) {
	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; an oversized part of an unverified JWT is not
	// decoded.
	if len(part) > base64.RawURLEncoding.EncodedLen(openIDFederationHintMaximumPartBytes) {
		return nil
	}

	data, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return nil
	}

	// The decoder is case-sensitive and refuses a duplicate member.
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted JSON is parsed by one strict decoder that refuses duplicate members
	// and matches names case-sensitively.
	if err = strictjson.Unmarshal(data, &members); err != nil {
		return nil
	}

	return members
}

func openIDFederationHintStatements(raw json.RawMessage) (statements []string) {
	if len(raw) == 0 {
		return nil
	}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3, v5.0.0-15.2.2: untrusted JSON is parsed by one strict decoder that refuses
	// duplicate members and matches names case-sensitively, and the number of trust chain statements is limited.
	if err := strictjson.Unmarshal(raw, &statements); err != nil || len(statements) == 0 || len(statements) > openIDFederationHintMaximumStatements || slices.Contains(statements, "") {
		return nil
	}

	return statements
}

func isOpenIDFederationAutomaticRegistrationEnabled(ctx context.Context, config any) (enabled bool) {
	provider, ok := config.(OpenIDFederationConfigProvider)

	return ok && slices.Contains(provider.GetOpenIDFederationClientRegistrationTypes(ctx), OpenIDFederationRegistrationTypeAutomatic) && !reflection.IsNil(provider.GetOpenIDFederationClientResolver(ctx))
}

func isOpenIDFederationAutomaticClient(client Client) (is bool) {
	return jwt.OpenIDFederationRegistrationType(client) == OpenIDFederationRegistrationTypeAutomatic
}

func (f *Fosite) validateOpenIDFederationRequestObject(ctx context.Context, client Client, token *jwt.Token, issuer string) (err error) {
	claims := token.Claims.ToMapClaims()

	iss, _ := claims[consts.ClaimIssuer].(string)
	jti, _ := claims[consts.ClaimJWTID].(string)
	_, hasSubject := claims[consts.ClaimSubject]

	exp, _ := claims.GetExpirationTime()
	now := GetClock(ctx, f.Config).Now().Unix()

	var reason string

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	switch {
	// ASVS v5.0.0-9.1.2: only allowlisted algorithms may be used, ideally only asymmetric ones; a request object with a
	// MAC is refused.
	case jwt.IsSignedJWTClientSecretAlg(token.SignatureAlgorithm):
		reason = "its 'alg' header value is not an asymmetric algorithm"
	// ASVS v5.0.0-2.2.1: input must match its expected structure; the iss claim must be the entity identifier of the
	// client.
	case iss != client.GetID():
		reason = "its 'iss' claim is not the Entity Identifier of the client"
	// ASVS v5.0.0-9.2.3: a token must be accepted only by its intended audience; the issuer of this server must be the
	// only aud value.
	case !isOpenIDFederationSoleAudience(claims[consts.ClaimAudience], issuer):
		reason = "its 'aud' claim is not the issuer of this authorization server alone"
	// ASVS v5.0.0-9.2.2: a token must be meant for the purpose it is used for; a sub claim is refused so that a client
	// assertion is not usable as a request object, or the reverse.
	case hasSubject:
		reason = "it has a 'sub' claim"
	case jti == "":
		reason = "it has no 'jti' claim which is a string"
	// ASVS v5.0.0-9.2.1: a token must be accepted only within its validity period; exp is mandatory and must be in the
	// future.
	case exp == nil || exp.Unix() <= now:
		reason = "it has no 'exp' claim which is in the future"
	// ASVS v5.0.0-2.3.2: documented limits must be enforced; a request object with a longer lifetime than permitted is
	// refused.
	case isOpenIDFederationLifetimeExceeded(ctx, f.Config, client, exp.Time):
		reason = "its 'exp' claim is more than 24 hours in the future"
	default:
		return nil
	}

	return errorsx.WithStack(ErrInvalidRequestObject.WithHint(hintOpenIDFederationRequestObject).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object which is refused as %s.", client.GetID(), reason))
}

func isOpenIDFederationLifetimeExceeded(ctx context.Context, config JWTClockSkewProvider, client Client, exp time.Time) (exceeded bool) {
	return exp.Unix()-GetClock(ctx, config).Now().Unix() > int64((openIDFederationMaximumLifetime+max(GetJWTClockSkew(ctx, config, client), 0))/time.Second)
}

func isOpenIDFederationSoleAudience(aud any, issuer string) (sole bool) {
	if values, ok := aud.([]any); ok {
		if len(values) != 1 {
			return false
		}

		aud = values[0]
	}

	value, ok := aud.(string)

	return ok && value == issuer
}

func setOpenIDFederationRequestObject(request *AuthorizeRequest, claims jwt.MapClaims) {
	jti, _ := claims[consts.ClaimJWTID].(string)
	exp, _ := claims.GetExpirationTime()

	// The parameter is only written by this server: it is removed from what a client sends, as a parameter and as a claim
	// of a Request Object.
	request.Form.Set(openIDFederationRequestObjectParameter, strconv.FormatInt(exp.Unix(), 10)+" "+jti)
}

func parseOpenIDFederationRequestObject(value string) (jti string, exp time.Time, ok bool) {
	seconds, jti, _ := strings.Cut(value, " ")

	unix, err := strconv.ParseInt(seconds, 10, 64)

	return jti, time.Unix(unix, 0), err == nil && jti != ""
}

func (f *Fosite) checkOpenIDFederationRequestObject(ctx context.Context, request Requester) (err error) {
	// NewAuthorizeResponse does not use up a Request Object when automatic registration is not enabled.
	// ASVS v5.0.0-16.5.3: fail securely; a request of an automatically registered client is refused while automatic
	// registration, which uses up its request object, is not enabled.
	if client := request.GetClient(); isOpenIDFederationAutomaticClient(client) && !isOpenIDFederationAutomaticRegistrationEnabled(ctx, f.Config) {
		return errorsx.WithStack(ErrServerError.WithDebugf("The OAuth 2.0 client with id '%s' is a client of OpenID Federation automatic registration, which is not enabled.", client.GetID()))
	}

	return f.redeemOpenIDFederationRequestObject(ctx, request, false)
}

func (f *Fosite) useOpenIDFederationRequestObjectOfAuthorizeRequest(ctx context.Context, request AuthorizeRequester) (err error) {
	if !isOpenIDFederationAutomaticRegistrationEnabled(ctx, f.Config) {
		return nil
	}

	return f.useOpenIDFederationRequestObject(ctx, request)
}

func (f *Fosite) useOpenIDFederationRequestObject(ctx context.Context, request Requester) (err error) {
	return f.redeemOpenIDFederationRequestObject(ctx, request, true)
}

func (f *Fosite) redeemOpenIDFederationRequestObject(ctx context.Context, request Requester, use bool) (err error) {
	client := request.GetClient()

	value := request.GetRequestForm().Get(openIDFederationRequestObjectParameter)

	switch {
	case value == openIDFederationRequestObjectPushed:
		return nil
	case value == "" && !isOpenIDFederationAutomaticClient(client):
		return nil
	}

	id := client.GetID()

	name, exp, ok := parseOpenIDFederationRequestObject(value)
	if !ok {
		return errorsx.WithStack(ErrServerError.WithDebugf("The authorization request of the OAuth 2.0 client with id '%s' does not have the record of its request object which NewAuthorizeRequest adds to the request form.", id))
	}

	jti := openIDFederationRequestObjectJTIPrefix + name

	// A failure of the store to check or record the 'jti' says nothing about the Request Object, so it is not answered
	// as a replay.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	if err = f.Store.ClientAssertionJWTValid(ctx, id, jti); err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errOpenIDFederationRequestObjectUsed(id, err)
	}

	if !use {
		return nil
	}

	// ASVS v5.0.0-15.4.2: a state check and the action relying on it must be atomic; the storage records the jti and
	// reports a known one in one operation, so a request object is used once.
	if err = f.Store.SetClientAssertionJWT(ctx, id, jti, exp); IsOutermostError(err, ErrJTIKnown) {
		return errOpenIDFederationRequestObjectUsed(id, err)
	} else if err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	// A Request Object which expired before the response is refused, as one which expired before the request is. The
	// store keeps a 'jti' until the expiration and accepts it again afterwards, so that a record only proves the first
	// use when it was made before: nothing else holds an object which expired to one use.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	// ASVS v5.0.0-9.2.1: a token must be accepted only within its validity period; exp is checked again when the
	// request object is used up.
	if !GetClock(ctx, f.Config).Now().Before(exp) {
		return errorsx.WithStack(ErrInvalidRequestObject.WithHint(hintOpenIDFederationRequestObject).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object which expired before the request was completed.", id))
	}

	return nil
}

func errOpenIDFederationRequestObjectUsed(id string, err error) error {
	return errorsx.WithStack(ErrInvalidRequestObject.WithHint("The request object must only be used once.").WithWrap(err).WithDebugf("The OAuth 2.0 client with id '%s' provided a request object with a 'jti' claim which was already used.", id))
}

func checkOpenIDFederationPushedRequest(client Client, form url.Values) (err error) {
	// The client of a stored request can be the current registration and not the one which pushed the request.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	// ASVS v5.0.0-10.4.10: a client must be authenticated for backchannel requests; a pushed request of an
	// automatically registered client needs a proved request object.
	if !isOpenIDFederationAutomaticClient(client) || form.Get(openIDFederationRequestObjectParameter) == openIDFederationRequestObjectProved {
		return nil
	}

	return errorsx.WithStack(ErrInvalidRequestURI.WithHint("The 'request_uri' provided is invalid, expired, or otherwise incorrect.").WithDebugf("The OAuth 2.0 client with id '%s' is a client of OpenID Federation automatic registration but the pushed request does not have the record that it was held to the requirements of automatic registration.", client.GetID()))
}

func setOpenIDFederationPushedRequest(client Client, form url.Values) {
	if !isOpenIDFederationAutomaticClient(client) {
		form.Del(openIDFederationRequestObjectParameter)

		return
	}

	// The Request Object of a pushed request is used up by the push.
	form.Set(openIDFederationRequestObjectParameter, openIDFederationRequestObjectPushed)
}

func (f *Fosite) completeOpenIDFederationPushedAuthorizeRequest(ctx context.Context, request *AuthorizeRequest) (err error) {
	if !isOpenIDFederationAutomaticClient(request.GetClient()) {
		return nil
	}

	form := request.GetRequestForm()

	if form.Has(openIDFederationRequestObjectParameter) {
		if err = f.useOpenIDFederationRequestObject(ctx, request); err != nil {
			return err
		}
	}

	form.Set(openIDFederationRequestObjectParameter, openIDFederationRequestObjectProved)

	return nil
}

func (f *Fosite) openIDFederationRequestObjectPushClient(ctx context.Context, r *http.Request, strategy EndpointClientAuthStrategy) (client Client, proved bool, err error) {
	if !isOpenIDFederationRequestObjectPush(ctx, f.Config, r) {
		return nil, false, nil
	}

	id := r.PostForm.Get(consts.FormParameterClientID)

	// Client authentication answers for a client which is not found, and for every client which has to authenticate.
	// It looks the client up a second time, which the caches of the resolvers bound.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.3
	if client, err = GetClient(openIDFederationTrustChainHint(ctx, f.Config, r.Form), f.Config, f.Store, id); err != nil || !f.isOpenIDFederationRequestObjectPushClient(ctx, r, client, strategy) {
		return nil, false, nil
	}

	// The Request Object proves possession of a key of the client, so it has every parameter of the request.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	// See: https://www.rfc-editor.org/rfc/rfc9126#section-3
	// ASVS v5.0.0-10.4.15: request parameters must come from the client backend untampered; a pushed request
	// authenticated by its request object may have no parameter outside it.
	for name := range r.Form {
		if name != consts.FormParameterClientID && name != consts.FormParameterRequest {
			return nil, false, errorsx.WithStack(ErrInvalidRequest.WithHint("A pushed authorization request without client authentication must have the 'client_id' and 'request' parameters alone.").WithDebugf("The OAuth 2.0 client with id '%s' did not authenticate and sent the parameter '%s' outside of the request object.", id, name))
		}
	}

	return client, true, nil
}

func isOpenIDFederationRequestObjectPush(ctx context.Context, config any, r *http.Request) (is bool) {
	// FAPI 2.0 Security Profile Section 5.3.2.1: the client authenticates.
	if !isOpenIDFederationAutomaticRegistrationEnabled(ctx, config) || IsFAPI2SecurityProfile(ctx, config) {
		return false
	}

	// A credential which is present is decided by client authentication.
	if len(r.Header.Values(consts.HeaderAuthorization)) != 0 || r.Form.Has(consts.FormParameterClientSecret) || r.Form.Has(consts.FormParameterClientAssertion) || r.Form.Has(consts.FormParameterClientAssertionType) {
		return false
	}

	// See: https://www.rfc-editor.org/rfc/rfc9126#section-2.1
	return IsOpenIDFederationEntityIdentifier(r.PostForm.Get(consts.FormParameterClientID)) && r.PostForm.Get(consts.FormParameterRequest) != "" && !r.Form.Has(consts.FormParameterRequestURI)
}

func (f *Fosite) isOpenIDFederationRequestObjectPushClient(ctx context.Context, r *http.Request, client Client, strategy EndpointClientAuthStrategy) (is bool) {
	// FAPI 2.0 Security Profile Section 5.3.2.1, FAPI 1.0 Baseline Section 5.2.2 and FAPI 1.0 Advanced Section 5.2.2:
	// the client authenticates.
	if !isOpenIDFederationAutomaticClient(client) || IsFAPI2SecurityProfileClient(client) || GetFAPI1SecurityProfile(ctx, f.Config, client) != FAPI1SecurityProfileNone {
		return false
	}

	if !f.Config.GetMTLSEnabled(ctx) || !isMTLSAuthMethod(client, strategy) {
		return true
	}

	// A certificate is a credential only for a client registered to use mutual TLS.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8705#section-2
	cert, _, err := clientCertificateFromRequest(ctx, f.Config, r)

	return err == nil && cert == nil
}

func checkOpenIDFederationPushedAuthorizeRequest(authenticated, client Client, form url.Values) (err error) {
	// ASVS v5.0.0-10.4.10: a client must be authenticated for backchannel requests; the credential of another
	// registration is not accepted for an automatically registered client.
	if !isOpenIDFederationAutomaticClient(client) || isOpenIDFederationAutomaticClient(authenticated) || form.Get(consts.FormParameterRequest) != "" {
		return nil
	}

	// The credential of the client which authenticated proves nothing about the keys of the registration which is used.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	return errorsx.WithStack(ErrInvalidClient.WithHint(hintOpenIDFederationClientAuthMethod).WithDebugf("The client with id '%s' was not a client of OpenID Federation automatic registration when it authenticated.", client.GetID()))
}

func checkOpenIDFederationClientAuthMethod(client Client, method string) (err error) {
	if !isOpenIDFederationAutomaticClient(client) {
		return nil
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	switch method {
	// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: a client must use strong authentication based on public-key cryptography;
	// only private_key_jwt and self_signed_tls_client_auth are accepted for an automatically registered client.
	case consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodSelfSignedTLSClientAuth:
		return nil
	default:
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintOpenIDFederationClientAuthMethod).WithDebugf("The OAuth 2.0 client with id '%s' used the client authentication method '%s' which does not prove possession of one of its keys.", client.GetID(), method))
	}
}

type openIDFederationLookupError struct {
	error
}

func (e *openIDFederationLookupError) Unwrap() (err error) {
	return e.error
}

// Format keeps the stack trace of the error it has.
func (e *openIDFederationLookupError) Format(state fmt.State, verb rune) {
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), e.error)
}

func openIDFederationLookupFailure(err error) (failure error) {
	if !isOpenIDFederationTrustCode(err) && !IsOutermostError(err, ErrInvalidClient) {
		return err
	}

	return &openIDFederationLookupError{error: err}
}

func withOpenIDFederationLookupHint(err error, refusal *RFC6749Error) (out *RFC6749Error) {
	lookup, ok := err.(*openIDFederationLookupError) //nolint:errorlint
	if !ok || !IsOutermostError(lookup.error, ErrInvalidClient) {
		return refusal
	}

	found := ErrorToRFC6749Error(lookup.error)
	if found.HintField == "" {
		return refusal
	}

	hinted := *refusal
	hinted.HintField, hinted.hintIDField, hinted.hintArgs = found.HintField, found.hintIDField, found.hintArgs

	return &hinted
}

func openIDFederationTrustFailure(ctx context.Context, config any, err error) (failure error, ok bool) {
	provider, ok := config.(OpenIDFederationConfigProvider)
	if !ok || len(provider.GetOpenIDFederationClientRegistrationTypes(ctx)) == 0 || reflection.IsNil(provider.GetOpenIDFederationClientResolver(ctx)) {
		return nil, false
	}

	// Client authentication answers a client it does not find as 'invalid_client', which has the reason as its cause.
	// Only the lookup of the client establishes trust in it, so the same code from anything else is not the reason.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.3
	lookup, ok := errors.AsType[*openIDFederationLookupError](err)
	if !ok || !isOpenIDFederationTrustCode(lookup.error) || (!IsOutermostError(err, ErrInvalidClient) && !isOpenIDFederationTrustCode(err)) {
		return nil, false
	}

	return lookup.error, true
}

func isOpenIDFederationTrustCode(err error) (is bool) {
	return IsOutermostError(err, ErrInvalidTrustChain) || IsOutermostError(err, ErrInvalidTrustAnchor) || IsOutermostError(err, ErrInvalidMetadata)
}
