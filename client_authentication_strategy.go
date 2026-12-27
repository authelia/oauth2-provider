// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// DefaultClientAuthenticationStrategy is the default implementation of ClientAuthenticationStrategy.
type DefaultClientAuthenticationStrategy struct {
	Store interface {
		ClientManager
	}
	Config interface {
		JWTStrategyProvider
		JWKSFetcherStrategyProvider
		ClientJWKSFetcherStrategyProvider
		IssuerProvider
		EndpointURLsProvider
		AllowedJWTAssertionAudiencesProvider
		ClientAssertionClientSecretEncryptionDisabledProvider
		JWTClockSkewProvider
		MTLSConfigProvider
		ClientAssertionAlgorithmsProvider
		ClientAuthMethodsProvider
	}
}

// AuthenticateClient authenticates the client making the request using the credentials presented in the 'Authorization'
// header, the form, a client assertion, and when mutual TLS is enabled the client certificate. It returns the client
// and the authentication method used.
//
//nolint:gocyclo
func (s *DefaultClientAuthenticationStrategy) AuthenticateClient(ctx context.Context, r *http.Request, form url.Values, strategy EndpointClientAuthStrategy) (client Client, method string, err error) {
	var (
		id, secretPost string

		idBasic, secretBasic string

		assertionValue, assertionType string

		hasPost, hasBasic, hasAssertion bool
	)

	idBasic, secretBasic, hasBasic, err = getClientCredentialsSecretBasic(r)
	if err != nil {
		return nil, "", err
	}

	id, secretPost, hasPost = s.getClientCredentialsSecretPost(form)

	// The 'client_secret' is VSCHAR whichever method carries it.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.2
	// ASVS v5.0.0-2.2.1: The client secret may only have the characters which the specification permits.
	if hasPost && !RegexSpecificationVSCHAR.MatchString(secretPost) {
		return nil, "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client secret in the HTTP request had an invalid character."))
	}

	assertionValue, assertionType, hasAssertion = getClientCredentialsClientAssertion(form)

	var assertion *ClientAssertion

	if hasAssertion {
		if assertion, err = s.newClientAssertion(ctx, id, assertionValue, assertionType, strategy); err != nil {
			// A request which names two clients is refused as such, whatever the lookup of one of them gave.
			if len(assertion.ID) != 0 {
				if _, mismatch := getClientCredentialsClientIDValid(id, idBasic, assertion); mismatch != nil {
					return nil, "", mismatch
				}
			}

			return nil, "", err
		}
	}

	attestation := s.newClientAttestationRequest(ctx, r, form)

	id, identifiedByAttestation := attestation.identify(id, idBasic, assertion)

	if id, err = getClientCredentialsClientIDValid(id, idBasic, assertion); err != nil {
		return nil, "", err
	}

	var (
		cert   *x509.Certificate
		verify func() error
	)

	if s.Config.GetMTLSEnabled(ctx) && r != nil {
		if cert, verify, err = clientCertificateFromRequest(ctx, s.Config, r); err != nil {
			return nil, "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugError(err))
		}
	}

	hasNone := !hasPost && !hasBasic && assertion == nil && len(id) != 0 && !identifiedByAttestation

	return s.authenticate(ctx, id, secretBasic, secretPost, assertion, attestation, cert, verify, hasBasic, hasPost, hasNone, strategy)
}

//nolint:gocyclo
func (s *DefaultClientAuthenticationStrategy) authenticate(ctx context.Context, id, secretBasic, secretPost string, assertion *ClientAssertion, attestation *clientAttestationRequest, cert *x509.Certificate, verify func() error, hasBasic, hasPost, hasNone bool, strategy EndpointClientAuthStrategy) (client Client, method string, err error) {
	if assertion != nil && assertion.Client != nil {
		client = assertion.Client
	}

	if client == nil {
		if client, err = GetClient(ctx, s.Config, s.Store, id); err != nil {
			return nil, "", errClientLookup(err, ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugError(err))
		}
	}

	// A certificate is an authentication method only for a client registered to use mutual TLS. For any other client
	// it is ignored here and serves only to bind tokens.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8705#section-2
	isMTLS := isMTLSAuthMethod(client, strategy)
	hasMTLS := cert != nil && isMTLS

	// The attestation headers are an authentication method only for a client registered to use
	// 'attest_jwt_client_auth', as a certificate is for mutual TLS.
	isAttestation := isAttestationAuthMethod(client, strategy)
	hasAttestation := attestation != nil && isAttestation

	// Only 'attest_jwt_client_auth' identifies the client by the Client Attestation; every other method still needs
	// the 'client_id' or credentials which identify it. RFC 6749 Section 2.3.1; RFC 8705 Section 2.
	// ASVS v5.0.0-10.4.10: An attestation only identifies a client which is registered to authenticate with one.
	if attestation != nil && attestation.identified && !isAttestation {
		return nil, "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client was identified only by the client attestation, but it is not registered to use the 'attest_jwt_client_auth' client authentication method."))
	}

	// A client registered to use mutual TLS or 'attest_jwt_client_auth' never uses the 'none' method, whether or not
	// it presented its credentials, as it still sends the 'client_id' which would otherwise be read as 'none'.
	hasNone = hasNone && !isMTLS && !isAttestation

	var methods []string

	if hasBasic {
		methods = append(methods, consts.ClientAuthMethodClientSecretBasic)
	}

	if hasPost {
		methods = append(methods, consts.ClientAuthMethodClientSecretPost)
	}

	if hasNone {
		methods = append(methods, consts.ClientAuthMethodNone)
	}

	if hasMTLS {
		methods = append(methods, strategy.GetAuthMethod(client.(AuthenticationMethodClient)))
	}

	if hasAttestation {
		methods = append(methods, consts.ClientAuthMethodAttestJWTClientAuth)
	}

	if assertion != nil {
		methods = append(methods, fmt.Sprintf("%s (i.e. %s or %s)", consts.ClientAssertionTypeJWTBearer, consts.ClientAuthMethodPrivateKeyJWT, consts.ClientAuthMethodClientSecretJWT))
	}

	switch len(methods) {
	case 0:
		// The 0 case means no authentication information at all exists even if the client is a public client. This
		// likely only occurs on requests where the client_id is not known.
		// ASVS v5.0.0-16.5.3: A request without a known authentication method is refused.
		return nil, "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("Client Authentication failed with no known authentication method."))
	case 1:
		// Proper authentication has occurred.
		break
	default:
		// The default case handles the situation where a client has leveraged multiple client authentication methods
		// within a request. Per RFC 6749 Section 2.3 clients MUST NOT use more than one, however some bad clients use a
		// shotgun approach to authentication. This allows developing a personal policy around these bad clients on a
		// per-client basis.
		if capc, ok := client.(ClientAuthenticationPolicyClient); ok && capc.GetAllowMultipleAuthenticationMethods() {
			break
		}

		// RFC 7521 Section 4.2.1 requires 'invalid_client' when a client assertion is one of the methods, and RFC 6749
		// Section 5.2 'invalid_request' otherwise.
		if assertion != nil {
			return nil, "", errorsx.WithStack(ErrInvalidClient.WithHint("The request uses more than one client authentication method.").WithDebugf("Client Authentication failed with more than one known authentication method included in the request, one of which is a client assertion. The registered client with id '%s' and the authorization server policy does not permit this. The `%s_endpoint_auth_method` methods determined to be used were '%s'.", client.GetID(), endpointClientAuthMetadataName(strategy), strings.Join(methods, "', '")))
		}

		// ASVS v5.0.0-10.4.10, v5.0.0-15.3.7: A request which uses more than one authentication method is refused.
		return nil, "", errorsx.WithStack(ErrInvalidRequest.WithHint("The request uses more than one client authentication method.").WithDebugf("Client Authentication failed with more than one known authentication method included in the request which is not permitted. The registered client with id '%s' and the authorization server policy does not permit this malformed request. The `%s_endpoint_auth_method` methods determined to be used were '%s'.", client.GetID(), endpointClientAuthMetadataName(strategy), strings.Join(methods, "', '")))
	}

	switch {
	case hasMTLS:
		method, err = s.doAuthenticateMTLS(ctx, client, cert, verify, strategy)
	case hasAttestation:
		method, err = s.doAuthenticateAttestation(ctx, client, attestation)
	case assertion != nil:
		if method, err = s.doAuthenticateAssertionJWTBearer(ctx, client, assertion, strategy); assertion.Client != nil {
			client = assertion.Client
		}
	case hasBasic, hasPost:
		secret := secretBasic

		method = consts.ClientAuthMethodClientSecretBasic

		if hasPost && (!hasBasic || isClientSecretPostAuthMethod(client, strategy)) {
			method, secret = consts.ClientAuthMethodClientSecretPost, secretPost
		}

		err = s.doAuthenticateClientSecret(ctx, client, secret, method, strategy)
	default:
		method, err = s.doAuthenticateNone(ctx, client, strategy)
	}

	if err != nil {
		return nil, "", err
	}

	return client, method, nil
}

// NewClientAssertion converts a raw assertion string into a *ClientAssertion. A client assertion encrypted with a key
// derived from the client secret, per OpenID Connect Core 1.0 Section 10.2, is rejected, as the client it identifies
// through the 'iss' and 'sub' claims per RFC 7523 Section 3 is only known after decryption. The
// DefaultClientAuthenticationStrategy accepts such an assertion by resolving the client from the 'client_id'
// parameter first. See ClientAssertionClientSecretEncryptionDisabledProvider.
func NewClientAssertion(ctx context.Context, strategyJWT jwt.Strategy, store ClientManager, assertion, assertionType string, strategy EndpointClientAuthStrategy) (a *ClientAssertion, err error) {
	return newClientAssertionWithConfig(ctx, nil, strategyJWT, store, assertion, assertionType)
}

func newClientAssertionWithConfig(ctx context.Context, config any, strategyJWT jwt.Strategy, store ClientManager, assertion, assertionType string) (a *ClientAssertion, err error) {
	var token *jwt.Token

	switch assertionType {
	case consts.ClientAssertionTypeJWTBearer:
		if len(assertion) == 0 {
			return &ClientAssertion{Assertion: assertion, Type: assertionType}, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request parameter 'client_assertion' must be set when using 'client_assertion_type' of '%s'.", consts.ClientAssertionTypeJWTBearer))
		}
	default:
		return &ClientAssertion{Assertion: assertion, Type: assertionType}, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("Unknown client_assertion_type '%s'.", assertionType))
	}

	if alg, ok := getClientSecretEncryptedJWTAlg(ctx, config, assertion); ok {
		return &ClientAssertion{Assertion: assertion, Type: assertionType}, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion was encrypted with the 'alg' header value '%s' which derives the key from the client secret, but the client cannot be identified until the client assertion is decrypted.", alg))
	}

	if token, err = strategyJWT.Decode(ctx, assertion, append(clientAssertionJWEOptions(ctx, config), jwt.WithAllowUnverified(), jwt.WithSigAlgorithm(slices.Concat(jwt.SignatureAlgorithmsNone, jwt.MLDSASignatureAlgorithms)...))...); err != nil {
		return &ClientAssertion{Assertion: assertion, Type: assertionType}, resolveJWTErrorToRFCError(err)
	}

	return newClientAssertionFromToken(ctx, config, store, token, assertion, assertionType)
}

func (s *DefaultClientAuthenticationStrategy) newClientAssertion(ctx context.Context, id, assertion, assertionType string, strategy EndpointClientAuthStrategy) (a *ClientAssertion, err error) {
	alg, ok := getClientSecretEncryptedJWTAlg(ctx, s.Config, assertion)

	if !ok || assertionType != consts.ClientAssertionTypeJWTBearer {
		return newClientAssertionWithConfig(ctx, s.Config, s.Config.GetJWTStrategy(ctx), s.Store, assertion, assertionType)
	}

	a = &ClientAssertion{Assertion: assertion, Type: assertionType}

	if s.Config.GetClientAssertionClientSecretEncryptionDisabled(ctx) {
		return a, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion was encrypted with the 'alg' header value '%s' which derives the key from the client secret, but the authorization server does not permit client assertions encrypted this way.", alg))
	}

	if len(id) == 0 {
		return a, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion was encrypted with the 'alg' header value '%s' which derives the key from the client secret, but the request did not include the 'client_id' parameter which is required to identify the client before the client assertion is decrypted.", alg))
	}

	var (
		client Client
		token  *jwt.Token
	)

	if client, err = GetClient(ctx, s.Config, s.Store, id); err != nil {
		return a, errClientLookup(err, ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("The client with id '%s' from the 'client_id' parameter could not be found.", id))
	}

	c, ok := client.(AuthenticationMethodClient)
	if !ok {
		return a, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The registered client does not support OAuth 2.0 JWT Profile Client Authentication RFC7523 or OpenID Connect 1.0 specific authentication methods."))
	}

	if token, err = s.Config.GetJWTStrategy(ctx).Decode(ctx, assertion, append(clientAssertionJWEOptions(ctx, s.Config), jwt.WithClient(&EndpointClientAuthJWTClient{client: c, strategy: strategy}), jwt.WithSigAlgorithm(jwt.ToSignatureAlgorithms(FilterSecurityProfileSigningAlgValues(ctx, s.Config, client, s.clientAssertionSigningAlgValues(ctx, strategy)))...))...); err != nil {
		return a, resolveJWTErrorToRFCError(err)
	}

	return newClientAssertionFromToken(ctx, s.Config, s.Store, token, assertion, assertionType)
}

func newClientAssertionFromToken(ctx context.Context, config any, store ClientManager, token *jwt.Token, assertion, assertionType string) (a *ClientAssertion, err error) {
	var (
		id, method string
		client     Client
	)

	if id, err = token.Claims.GetSubject(); err != nil || len(id) == 0 {
		if id, err = token.Claims.GetIssuer(); err != nil || len(id) == 0 {
			return &ClientAssertion{Assertion: assertion, Type: assertionType}, nil
		}
	}

	var federation bool

	if client, federation, err = lookupClient(ctx, config, store, id); err != nil {
		a = &ClientAssertion{Assertion: assertion, Type: assertionType, ID: id}

		// Another lookup would start another resolution.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
		if federation {
			return a, errClientLookup(err, ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugError(err))
		}

		return a, nil
	}

	method = consts.ClientAuthMethodPrivateKeyJWT

	if jwt.IsSignedJWTClientSecretAlg(token.SignatureAlgorithm) {
		method = consts.ClientAuthMethodClientSecretJWT
	}

	return &ClientAssertion{
		Assertion: assertion,
		Type:      assertionType,
		Parsed:    true,
		ID:        id,
		Method:    method,
		Algorithm: string(token.SignatureAlgorithm),
		Client:    client,
	}, nil
}

func clientAssertionJWEOptions(ctx context.Context, config any) (opts []jwt.StrategyOpt) {
	if provider, ok := config.(ClientAssertionAlgorithmsProvider); ok {
		opts = append(opts, jwt.WithKeyAlgorithm(jwt.ToKeyAlgorithms(provider.GetClientAssertionEncryptionAlgValues(ctx))...), jwt.WithContentEncryption(jwt.ToContentEncryptions(provider.GetClientAssertionEncryptionEncValues(ctx))...))
	}

	return opts
}

func getClientSecretEncryptedJWTAlg(ctx context.Context, config any, assertion string) (alg string, ok bool) {
	if !jwt.IsEncryptedJWT(assertion) {
		return "", false
	}

	keyAlgs, encs := jwt.GetEncryptionKeyAlgorithms(ctx, config), jwt.ContentEncryptionAlgorithms

	if provider, has := config.(ClientAssertionAlgorithmsProvider); has {
		keyAlgs, encs = jwt.ToKeyAlgorithms(provider.GetClientAssertionEncryptionAlgValues(ctx)), jwt.ToContentEncryptions(provider.GetClientAssertionEncryptionEncValues(ctx))
	}

	jwe, err := jose.ParseEncryptedCompact(assertion, keyAlgs, encs)
	if err != nil {
		return "", false
	}

	return jwe.Header.Algorithm, jwt.IsEncryptedJWTClientSecretAlgStr(jwe.Header.Algorithm)
}

// ClientAssertion represents a client assertion.
type ClientAssertion struct {
	Assertion, Type       string
	Parsed                bool
	ID, Method, Algorithm string
	Client                Client
}

func (s *DefaultClientAuthenticationStrategy) doAuthenticateNone(_ context.Context, client Client, strategy EndpointClientAuthStrategy) (method string, err error) {
	if c, ok := client.(AuthenticationMethodClient); ok {
		// ASVS v5.0.0-10.4.10: A client registered with an authentication method must use it.
		if method = strategy.GetAuthMethod(c); method != consts.ClientAuthMethodNone {
			return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The registered client with id '%s' is configured to only support '%s_endpoint_auth_method' method '%s', but the method '%s' was determined to be used. Either the Authorization Server client registration will need to have the '%s_endpoint_auth_method' updated to '%s' or the Relying Party will need to be configured to use '%s'.", client.GetID(), endpointClientAuthMetadataName(strategy), method, consts.ClientAuthMethodNone, endpointClientAuthMetadataName(strategy), consts.ClientAuthMethodNone, method))
		}
	}

	// ASVS v5.0.0-10.4.10: A confidential client can not be used without credentials.
	if !client.IsPublic() {
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The '%s_endpoint_auth_method' method 'none' was determined to be used, but the registered client with id '%s' is configured with a confidential client type but only client registrations with a public client type can use this '%s_endpoint_auth_method'.", endpointClientAuthMetadataName(strategy), client.GetID(), endpointClientAuthMetadataName(strategy)))
	}

	// ASVS v5.0.0-10.4.10: A public client is refused at an endpoint which requires client authentication.
	if !strategy.AllowMethodNone() {
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The '%s_endpoint_auth_method' method 'none' was determined to be used, but the %s endpoint does not permit clients to authenticate using this method.", endpointClientAuthMetadataName(strategy), strategy.Name()))
	}

	return consts.ClientAuthMethodNone, nil
}

func (s *DefaultClientAuthenticationStrategy) doAuthenticateClientSecret(ctx context.Context, client Client, rawSecret, method string, strategy EndpointClientAuthStrategy) (err error) {
	if c, ok := client.(AuthenticationMethodClient); ok {
		switch cmethod := strategy.GetAuthMethod(c); {
		case cmethod == "" && strategy.AllowAuthMethodAny():
			break
		// ASVS v5.0.0-10.4.10: The client must use the method which it registered.
		case cmethod != method:
			return errorsx.WithStack(
				ErrInvalidClient.
					WithHint(hintClientCredentialsInvalid).
					WithDebugf("The request was determined to be using '%s_endpoint_auth_method' method '%s', however the registered client with id '%s' is configured to only support '%s_endpoint_auth_method' method '%s'. Either the Authorization Server client registration will need to have the '%s_endpoint_auth_method' updated to '%s' or the Relying Party will need to be configured to use '%s'.", endpointClientAuthMetadataName(strategy), method, client.GetID(), endpointClientAuthMetadataName(strategy), cmethod, endpointClientAuthMetadataName(strategy), method, cmethod))
		}
	}

	// ASVS v5.0.0-10.4.10: The client secret is verified.
	switch err = CompareClientSecret(ctx, client, []byte(rawSecret)); {
	case err == nil:
		return nil
	case errors.Is(err, ErrClientSecretNotRegistered):
		return errorsx.WithStack(
			ErrInvalidClient.
				WithHint(hintClientCredentialsInvalid).
				WithDebugf("The request was determined to be using '%s_endpoint_auth_method' method '%s', however the registered client with id '%s' has no 'client_secret' which is required to process this method.", endpointClientAuthMetadataName(strategy), method, client.GetID()),
		)
	default:
		return errorsx.WithStack(ErrInvalidClient.WithWrap(err).WithDebugError(err))
	}
}

func isClientSecretPostAuthMethod(client Client, strategy EndpointClientAuthStrategy) bool {
	c, ok := client.(AuthenticationMethodClient)

	return ok && strategy.GetAuthMethod(c) == consts.ClientAuthMethodClientSecretPost
}

func (s *DefaultClientAuthenticationStrategy) doAuthenticateAssertionJWTBearer(ctx context.Context, client Client, assertion *ClientAssertion, strategy EndpointClientAuthStrategy) (method string, err error) {
	var (
		token *jwt.Token
		c     AuthenticationMethodClient
		ok    bool
	)

	if c, ok = client.(AuthenticationMethodClient); !ok {
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The registered client does not support OAuth 2.0 JWT Profile Client Authentication RFC7523 or OpenID Connect 1.0 specific authentication methods."))
	}

	if method, _, _, token, err = s.doAuthenticateAssertionParseAssertionJWTBearer(ctx, c, assertion, strategy); err != nil {
		return "", err
	}

	client, c = verifiedClientAssertionClient(assertion, client, c)

	if token == nil || !assertion.Parsed {
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client assertion did not result in a parsed token."))
	}

	clientID := []byte(client.GetID())

	claims := &jwt.JWTClaims{}

	claims.FromMapClaims(token.Claims.ToMapClaims())

	// ASVS v5.0.0-10.4.10, v5.0.0-11.2.4: The issuer and the subject of the assertion must be the client, and are
	// compared in constant time.
	issOK := subtle.ConstantTimeCompare([]byte(claims.Issuer), clientID) == 1
	subOK := subtle.ConstantTimeCompare([]byte(claims.Subject), clientID) == 1

	switch {
	case !issOK:
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client assertion had invalid claims. Claim 'iss' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client."))
	case !subOK:
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client assertion had invalid claims. Claim 'sub' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client."))
	// ASVS v5.0.0-10.4.16: A unique identifier is required so that a replay is detected.
	case claims.JTI == "":
		return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client assertion had invalid claims. Claim 'jti' from 'client_assertion' must be set but is not."))
	default:
		switch cmethod := strategy.GetAuthMethod(c); {
		case cmethod == "" && strategy.AllowAuthMethodAny():
			break
		// ASVS v5.0.0-10.4.10: The client must use the method which it registered.
		case cmethod != method:
			return "", errorsx.WithStack(
				ErrInvalidClient.
					WithHint(hintClientCredentialsInvalid).
					WithDebugf("The request was determined to be using '%s_endpoint_auth_method' method '%s', however the registered client with id '%s' is configured to only support '%s_endpoint_auth_method' method '%s'. Either the Authorization Server client registration will need to have the '%s_endpoint_auth_method' updated to '%s' or the Relying Party will need to be configured to use '%s'.", endpointClientAuthMetadataName(strategy), method, client.GetID(), endpointClientAuthMetadataName(strategy), cmethod, endpointClientAuthMetadataName(strategy), method, cmethod))
		}

		if !assertion.Parsed {
			return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client assertion was not able to be parsed."))
		}

		// An assertion with an 'exp' claim which is unreasonably far in the future may be refused.
		//
		// See: https://www.rfc-editor.org/rfc/rfc7523#section-3
		// ASVS v5.0.0-9.2.1: The lifetime of the assertion of an automatically registered OpenID Federation client is
		// limited.
		if isOpenIDFederationAutomaticClient(client) && isOpenIDFederationLifetimeExceeded(ctx, s.Config, client, claims.ExpiresAt) {
			return "", errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' has an 'exp' claim which is more than 24 hours in the future.", client.GetID()))
		}

		if err = s.recordClientAssertion(ctx, client, claims); err != nil {
			return "", err
		}

		return method, nil
	}
}

func verifiedClientAssertionClient(assertion *ClientAssertion, client Client, method AuthenticationMethodClient) (Client, AuthenticationMethodClient) {
	if verified, ok := assertion.Client.(AuthenticationMethodClient); ok {
		return verified, verified
	}

	return client, method
}

func (s *DefaultClientAuthenticationStrategy) recordClientAssertion(ctx context.Context, client Client, claims *jwt.JWTClaims) (err error) {
	// A failure of the store to check or record the 'jti' says nothing about the client assertion, so it is not
	// answered as a replay.
	//
	// See: https://www.rfc-editor.org/rfc/rfc7523#section-3
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
	// ASVS v5.0.0-10.4.16: An assertion can only be used once.
	if err = s.Store.ClientAssertionJWTValid(ctx, client.GetID(), claims.JTI); err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("Claim 'jti' from 'client_assertion' MUST only be used once.").WithWrap(err))
	}

	// ASVS v5.0.0-10.4.16, v5.0.0-15.4.2: Recording the assertion fails when a concurrent request already used it.
	if err = s.Store.SetClientAssertionJWT(ctx, client.GetID(), claims.JTI, time.Unix(claims.ExpiresAt.Unix(), 0)); IsOutermostError(err, ErrJTIKnown) {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("Claim 'jti' from 'client_assertion' MUST only be used once.").WithWrap(err))
	} else if err != nil {
		if failure, ok := IntrospectionServerFailure(err); ok {
			return errorsx.WithStack(failure)
		}

		return errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	}

	return nil
}

func errClientAssertionDecode(token *jwt.Token, client AuthenticationMethodClient, strategy EndpointClientAuthStrategy, audience []string, err error) error {
	// A transient failure to fetch the 'jwks_uri' of the client says nothing about the client assertion.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
	if failure, ok := decodeKeySourceFailure(err); ok {
		return errorsx.WithStack(failure)
	}

	return errorsx.WithStack(fmtClientAssertionDecodeError(token, client, strategy, audience, err))
}

func (s *DefaultClientAuthenticationStrategy) doAuthenticateAssertionParseAssertionJWTBearer(ctx context.Context, client AuthenticationMethodClient, assertion *ClientAssertion, strategy EndpointClientAuthStrategy) (method, kid, alg string, token *jwt.Token, err error) {
	audience, enforceIssuerAudience, fapi1Audience, err := s.clientAssertionAudiences(ctx, client, strategy)
	if err != nil {
		return "", "", "", nil, err
	}

	// ASVS v5.0.0-9.2.3, v5.0.0-16.5.3: The assertion is refused when no audience of this server is known.
	if len(audience) == 0 {
		return "", "", "", nil, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The authorization server does not support OAuth 2.0 JWT Profile Client Authentication RFC7523 or OpenID Connect 1.0 specific authentication methods as it could not determine any safe value for it's audience but it's required to validate the RFC7523 client assertions."))
	}

	// An unsigned client assertion is never acceptable, irrespective of the client's registered
	// '<endpoint>_endpoint_auth_signing_alg' value and of any configured signing algorithm list which contains 'none'.
	//
	// See: https://datatracker.ietf.org/doc/html/rfc7523#section-3
	// ASVS v5.0.0-9.1.2: The 'none' algorithm is refused.
	if assertion.Algorithm == consts.JSONWebTokenAlgNone {
		return "", "", "", nil, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.", client.GetID()))
	}

	// The keys of a client of OpenID Federation automatic registration are resolved again for a 'kid' it does not have,
	// and the client of the new registration is the one which is authenticated.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
	if token, client, _, err = decodeOpenIDFederationClientJWT(ctx, s.Config, client, func(client AuthenticationMethodClient) (*jwt.Token, error) {
		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.2, v5.0.0-9.1.3: The signature is verified with the registered key or secret of
		// the client and the algorithms which this endpoint permits.
		return s.Config.GetJWTStrategy(ctx).Decode(ctx, assertion.Assertion, append(clientAssertionJWEOptions(ctx, s.Config), jwt.WithClient(&EndpointClientAuthJWTClient{client: client, strategy: strategy}), jwt.WithSigAlgorithm(jwt.ToSignatureAlgorithms(FilterSecurityProfileSigningAlgValues(ctx, s.Config, client, s.clientAssertionSigningAlgValues(ctx, strategy)))...))...)
	}); err != nil {
		return "", "", "", nil, errClientAssertionDecode(token, client, strategy, audience, err)
	}

	assertion.Client = client

	// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: The assertion must be within its validity period and be intended for this
	// server.
	optsClaims := []jwt.ClaimValidationOption{
		jwt.ValidateAudienceAny(audience...), // Satisfies RFC7523 Section 3 Point 3.
		jwt.ValidateRequireExpiresAt(),       // Satisfies RFC7523 Section 3 Point 4.
		jwt.ValidateTimeFunc(GetClock(ctx, s.Config).NowUTC),
		jwt.ValidateClockSkew(GetJWTClockSkew(ctx, s.Config, client)),
	}

	if err = token.Claims.Valid(optsClaims...); err != nil {
		return "", "", "", nil, errClientAssertionDecode(token, client, strategy, audience, err)
	}

	if !fapi1Audience {
		// ASVS v5.0.0-9.2.3: An assertion with another audience as well is refused. The audience must be the issuer
		// unless DisableClientAssertionIssuerAudience is set, which is not the default.
		if err = s.validateSoleAudience(ctx, client, token, audience, enforceIssuerAudience); err != nil {
			return "", "", "", nil, err
		}
	}

	// RFC 8725 Section 3.12 and RFC 9101 Section 10.8: a Request Object or a CIBA signed authentication request, each of
	// which carries one of these parameters, is not a client assertion.
	claims := token.Claims.ToMapClaims()

	for _, parameter := range []string{consts.FormParameterResponseType, consts.FormParameterLoginHint, consts.FormParameterLoginHintToken, consts.FormParameterIDTokenHint} {
		// ASVS v5.0.0-9.2.2: A signed request of another kind can not be used as a client assertion.
		if _, present := claims[parameter]; present {
			return "", "", "", nil, errorsx.WithStack(ErrInvalidClient.WithHint("The client assertion is not valid.").WithDebugf("The client assertion of the OAuth 2.0 Client with id '%s' has the '%s' claim of an authorization request, so it is not a client assertion.", client.GetID(), parameter))
		}
	}

	var (
		allowEmptyType bool
		types          []string
	)

	if vclient, ok := client.(ClientAssertionJWTValidationOptionsClient); ok {
		allowEmptyType = vclient.GetClientAssertionJWTValidationHeaderAllowEmptyType()
		types = vclient.GetClientAssertionJWTValidationHeaderAllowTypes()

		if len(types) == 0 {
			types = []string{jwt.JSONWebTokenTypeClientAuthentication, jwt.JSONWebTokenTypeJWT}
		}
	} else {
		allowEmptyType = true
		types = []string{jwt.JSONWebTokenTypeClientAuthentication, jwt.JSONWebTokenTypeJWT}
	}

	// ASVS v5.0.0-9.2.2, v5.0.0-9.1.2: The type, the key and the algorithm must match the registration of the client.
	// An assertion without a type is accepted by default for interoperability.
	optsHeader := []jwt.HeaderValidationOption{
		jwt.ValidateTypes(types...),
		jwt.ValidateAllowEmptyType(allowEmptyType),
		jwt.ValidateKeyID(strategy.GetAuthSigningKeyID(client)),
		jwt.ValidateAlgorithm(strategy.GetAuthSigningAlg(client)),
		jwt.ValidateEncryptionKeyID(strategy.GetAuthEncryptionKeyID(client)),
		jwt.ValidateKeyAlgorithm(strategy.GetAuthEncryptionAlg(client)),
		jwt.ValidateContentEncryption(strategy.GetAuthEncryptionEnc(client)),
	}

	if err = token.Valid(optsHeader...); err != nil {
		return "", "", "", nil, errClientAssertionDecode(token, client, strategy, audience, err)
	}

	if raw, ok := token.Header[consts.JSONWebTokenHeaderKeyIdentifier]; ok {
		kid, _ = raw.(string)
	}

	if raw, ok := token.Header[consts.JSONWebTokenHeaderAlgorithm]; ok {
		alg, _ = raw.(string)
	}

	assertion.Parsed = true

	return assertion.Method, kid, alg, token, nil
}

// clientAssertionAudiences returns the 'aud' values accepted in a client assertion from the client at the endpoint of
// strategy, whether the issuer must be the sole value, and whether the FAPI 1.0 audience rule applies.
func (s *DefaultClientAuthenticationStrategy) clientAssertionAudiences(ctx context.Context, client Client, strategy EndpointClientAuthStrategy) (audience []string, enforceIssuerAudience, fapi1Audience bool, err error) {
	// For client authentication the 'aud' claim must be solely the issuer identifier and never the token endpoint URL.
	// This differs from the authorization grant handled in handler/rfc7523, which may use either. With
	// DisableClientAssertionIssuerAudience set, the URL of the endpoint the assertion is presented to is also accepted,
	// but still as the sole value, except from a client held to the FAPI 2.0 Security Profile or registered through
	// OpenID Federation automatic registration. Under FAPI 1.0, which defers to OpenID Connect, the issuer or the
	// endpoint URL is accepted alone or within an array, except from a client of automatic registration.
	//
	// See: https://www.rfc-editor.org/rfc/rfc10070#section-4
	// See: https://www.rfc-editor.org/rfc/rfc10070#section-5
	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	// See: https://openid.net/specs/openid-financial-api-part-2-1_0.html#section-5.2.2
	// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	enforceIssuerAudience = s.enforceIssuerAudience(ctx, client, strategy)
	fapi1Audience = s.fapi1Audience(ctx, client, strategy) && !isOpenIDFederationAutomaticClient(client)

	switch {
	case fapi1Audience:
		enforceIssuerAudience = false
		audience = clientAssertionFAPI1Audiences(ctx, s.Config, clientAssertionAudienceEndpoint(strategy))
	case enforceIssuerAudience:
		issuer := s.Config.GetIssuer(ctx)

		if issuer == "" {
			return nil, false, false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The authorization server requires the issuer identifier as the sole audience of a client assertion but has no issuer identifier configured, which RFC 10070 requires of an authorization server using this method."))
		}

		audience = []string{issuer}
	default:
		audience = clientAssertionLegacyAudiences(ctx, s.Config, clientAssertionAudienceEndpoint(strategy))
	}

	return audience, enforceIssuerAudience, fapi1Audience, nil
}

// enforceIssuerAudience returns true if a client assertion from the client at the endpoint of strategy must have the
// issuer as its sole audience, which is when DisableClientAssertionIssuerAudience is not set, when the client is held
// to the FAPI 2.0 Security Profile or the configuration holds the authorization server to it, when the client was
// registered through OpenID Federation automatic registration, or, at the backchannel authentication endpoint, when
// CIBARequireSingleAudienceAssertion is set.
//
// See: https://www.rfc-editor.org/rfc/rfc10070#section-4
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
func (s *DefaultClientAuthenticationStrategy) enforceIssuerAudience(ctx context.Context, client Client, strategy EndpointClientAuthStrategy) bool {
	if !s.Config.GetDisableClientAssertionIssuerAudience(ctx) || IsFAPI2SecurityProfile(ctx, s.Config) || IsFAPI2SecurityProfileClient(client) || isOpenIDFederationAutomaticClient(client) {
		return true
	}

	return s.requireSingleBackChannelAudience(ctx, strategy)
}

func (s *DefaultClientAuthenticationStrategy) requireSingleBackChannelAudience(ctx context.Context, strategy EndpointClientAuthStrategy) bool {
	if ClientAuthEndpoint(strategy.Name()) != ClientAuthEndpointBackChannelAuthentication {
		return false
	}

	p, ok := s.Config.(interface {
		GetCIBARequireSingleAudienceAssertion(ctx context.Context) (require bool)
	})

	return ok && p.GetCIBARequireSingleAudienceAssertion(ctx)
}

// fapi1Audience returns true if a client assertion from the client at the endpoint of strategy is held to the FAPI 1.0
// audience rule, which is when a FAPI 1.0 profile applies and neither the FAPI 2.0 Security Profile nor
// CIBARequireSingleAudienceAssertion does.
func (s *DefaultClientAuthenticationStrategy) fapi1Audience(ctx context.Context, client Client, strategy EndpointClientAuthStrategy) bool {
	if IsFAPI2SecurityProfile(ctx, s.Config) || IsFAPI2SecurityProfileClient(client) || s.requireSingleBackChannelAudience(ctx, strategy) {
		return false
	}

	return GetFAPI1SecurityProfile(ctx, s.Config, client) != FAPI1SecurityProfileNone
}

func (s *DefaultClientAuthenticationStrategy) validateSoleAudience(ctx context.Context, client Client, token *jwt.Token, audience []string, enforceIssuerAudience bool) (err error) {
	// Checked separately because ValidateAudienceAny is satisfied by any one entry matching, which cannot express
	// the sole value requirement.
	var aud jwt.ClaimStrings

	if aud, err = token.Claims.GetAudience(); err != nil {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' had an 'aud' claim which could not be read: %s.", client.GetID(), err.Error()))
	}

	if len(aud) != 1 {
		if enforceIssuerAudience {
			return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' carries %d audience values but the issuer identifier must be its sole audience value.", client.GetID(), len(aud)))
		}

		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' carries %d audience values but must carry exactly one of '%s'.", client.GetID(), len(aud), strings.Join(audience, "', '")))
	}

	if !enforceIssuerAudience || !s.requireStringAudience(ctx, client) {
		return nil
	}

	// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1
	if _, ok := token.Claims.ToMapClaims()[consts.ClaimAudience].(string); !ok {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The client assertion for the client with id '%s' carries the 'aud' claim as an array but the issuer identifier must be carried as a string.", client.GetID()))
	}

	return nil
}

func (s *DefaultClientAuthenticationStrategy) requireStringAudience(ctx context.Context, client Client) bool {
	if IsFAPI2SecurityProfileClient(client) {
		return true
	}

	p, ok := s.Config.(RequireStringClientAssertionAudienceProvider)

	return ok && p.GetRequireStringClientAssertionAudience(ctx)
}

func (s *DefaultClientAuthenticationStrategy) getClientCredentialsSecretPost(form url.Values) (id, secret string, ok bool) {
	id, secret = form.Get(consts.FormParameterClientID), form.Get(consts.FormParameterClientSecret)

	return id, secret, len(secret) != 0
}

func resolveJWTErrorToRFCError(err error) (rfc error) {
	if e, ok := errors.AsType[*RFC6749Error](err); ok {
		return errorsx.WithStack(e)
	}

	if failure, ok := decodeKeySourceFailure(err); ok {
		return errorsx.WithStack(failure)
	}

	errJWTValidation, ok := errors.AsType[*jwt.ValidationError](err)
	if !ok {
		return errorsx.WithStack(ServerFailureError(err))
	}

	var e *RFC6749Error

	switch {
	case errJWTValidation.Has(jwt.ValidationErrorMalformed):
		e = ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithWrap(err).
			WithDebugf("OAuth 2.0 client provided a client assertion that was malformed. %s.", strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
	case errJWTValidation.Has(jwt.ValidationErrorMalformedNotCompactSerialized):
		e = ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithWrap(err).
			WithDebugf("OAuth 2.0 client provided a client assertion that was malformed. The client assertion does not appear to be a JWE or JWS compact serialized JWT.")
	case errJWTValidation.Has(jwt.ValidationErrorUnverifiable):
		e = ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithWrap(err).
			WithDebugf("OAuth 2.0 client provided a client assertion that was not able to be verified. %s.", strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
	default:
		e = ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithWrap(err).
			WithDebugf("Unknown error occurred handling the client assertion.")
	}

	return errorsx.WithStack(e)
}

//nolint:gocyclo
func fmtClientAssertionDecodeError(token *jwt.Token, client AuthenticationMethodClient, strategy EndpointClientAuthStrategy, audience []string, inner error) (outer *RFC6749Error) {
	outer = ErrInvalidClient.WithWrap(inner).WithHint(hintClientCredentialsInvalid)

	if token == nil {
		token = &jwt.Token{Claims: jwt.MapClaims{}}
	}

	if errJWTValidation, ok := errors.AsType[*jwt.ValidationError](inner); ok {
		switch {
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyIDInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be signed with the 'kid' header value '%s' but the client assertion was signed with the 'kid' header value '%s'.", client.GetID(), strategy.GetAuthSigningKeyID(client), token.KeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderAlgorithmInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be signed with the 'alg' header value '%s' due to the client registration '%s_endpoint_auth_signing_alg' value but the client assertion was signed with the 'alg' header value '%s'.", client.GetID(), strategy.GetAuthSigningAlg(client), endpointClientAuthMetadataName(strategy), token.SignatureAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderTypeInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be signed with the 'typ' header value '%s' or '%s' but the client assertion was signed with the 'typ' header value '%s'.", client.GetID(), jwt.JSONWebTokenTypeClientAuthentication, jwt.JSONWebTokenTypeJWT, fmtHeaderValue(token.Header, jwt.JSONWebTokenHeaderType))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionTypeInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be encrypted without a 'typ' header or with the 'typ' header value '%s' or that of the signed client assertion but the client assertion was encrypted with the 'typ' header value '%s'.", client.GetID(), jwt.JSONWebTokenTypeJWT, fmtHeaderValue(token.HeaderJWE, jwt.JSONWebTokenHeaderType))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentTypeInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be encrypted with the 'cty' header value '%s' but the client assertion was encrypted with the 'cty' header value '%s'.", client.GetID(), jwt.JSONWebTokenTypeJWT, fmtHeaderValue(token.HeaderJWE, jwt.JSONWebTokenHeaderContentType))
		case errJWTValidation.Has(jwt.ValidationErrorHeaderEncryptionKeyIDInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be encrypted with the 'kid' header value '%s' but the client assertion was encrypted with the 'kid' header value '%s'.", client.GetID(), strategy.GetAuthEncryptionKeyID(client), token.EncryptionKeyID)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderKeyAlgorithmInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be encrypted with the 'alg' header value '%s' but the client assertion was encrypted with the 'alg' header value '%s'.", client.GetID(), strategy.GetAuthEncryptionAlg(client), token.KeyAlgorithm)
		case errJWTValidation.Has(jwt.ValidationErrorHeaderContentEncryptionInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' expects client assertions to be encrypted with the 'enc' header value '%s' but the client assertion was encrypted with the 'enc' header value '%s'.", client.GetID(), strategy.GetAuthEncryptionEnc(client), token.ContentEncryption)
		case errJWTValidation.Has(jwt.ValidationErrorMalformedNotCompactSerialized):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was malformed. The client assertion does not appear to be a JWE or JWS compact serialized JWT.", client.GetID())
		case errJWTValidation.Has(jwt.ValidationErrorMalformed):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was malformed. %s.", client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorUnverifiable):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was not able to be verified. %s.", client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorSignatureInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that has an invalid signature. %s.", client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		case errJWTValidation.Has(jwt.ValidationErrorExpired):
			exp, err := token.Claims.GetExpirationTime()
			if err == nil && exp != nil {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was expired. The client assertion expired at %d.", client.GetID(), exp.Int64())
			} else {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was expired. The client assertion does not have an 'exp' claim or it has an invalid type.", client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuedAt):
			iat, err := token.Claims.GetIssuedAt()
			if err == nil && iat != nil {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was issued in the future. The client assertion was issued at %d.", client.GetID(), iat.Int64())
			} else {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was issued in the future. The client assertion does not have an 'iat' claim or it has an invalid type.", client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorNotValidYet):
			nbf, err := token.Claims.GetNotBefore()
			if err == nil && nbf != nil {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was issued in the future. The client assertion is not valid before %d.", client.GetID(), nbf.Int64())
			} else {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that was issued in the future. The client assertion does not have an 'nbf' claim or it has an invalid type.", client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorIssuer):
			iss, err := token.Claims.GetIssuer()
			if err == nil {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that has an invalid issuer. The client assertion was expected to have an 'iss' claim which matches the value '%s' but the 'iss' claim had the value '%s'.", client.GetID(), client.GetID(), iss)
			} else {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that has an invalid issuer. The client assertion does not have an 'iss' claim or it has an invalid type.", client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorAudience):
			aud, err := token.Claims.GetAudience()
			if err == nil {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that has an invalid audience. The client assertion was expected to have an 'aud' claim which matches one of the values '%s' but the 'aud' claim had the values '%s'.", client.GetID(), strings.Join(audience, "', '"), strings.Join(aud, "', '"))
			} else {
				return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that has an invalid audience. The client assertion does not have an 'aud' claim or it has an invalid type.", client.GetID())
			}
		case errJWTValidation.Has(jwt.ValidationErrorClaimsInvalid):
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that had one or more invalid claims. Error occurred trying to validate the client assertions claims: %s", client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		default:
			return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that could not be validated. Error occurred trying to validate the client assertion: %s", client.GetID(), strings.TrimPrefix(errJWTValidation.Error(), "go-jose/go-jose: "))
		}
	} else if errJWKLookup, ok := errors.AsType[*jwt.JWKLookupError](inner); ok {
		return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that could not be validated due to a key lookup error. %s.", client.GetID(), errJWKLookup.Description)
	} else {
		return outer.WithDebugf("OAuth 2.0 client with id '%s' provided a client assertion that could not be validated. %s.", client.GetID(), ErrorToDebugRFC6749Error(inner).Error())
	}
}

func fmtHeaderValue(header map[string]any, key string) string {
	switch v := header[key].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprintf("%v", v)
	}
}

func errClientLookup(err error, fallback *RFC6749Error) error {
	if failure, ok := IntrospectionServerFailure(err); ok {
		return errorsx.WithStack(failure)
	}

	return errorsx.WithStack(withOpenIDFederationLookupHint(err, fallback))
}

// AuthMethodsSupported returns the client authentication methods the strategy can authenticate, including the mutual
// TLS methods when RFC 8705 handling is enabled and 'attest_jwt_client_auth' when the Config implements
// ClientAttestationConfigProvider and returns a configuration.
//
// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
func (s *DefaultClientAuthenticationStrategy) AuthMethodsSupported(ctx context.Context) (methods []string) {
	// DEFAULT MISS ASVS v5.0.0-10.4.16: Level 3 requires confidential clients which use mutual TLS or
	// 'private_key_jwt'. The shared secret methods and 'none' are also available unless the methods of the endpoints
	// are configured or a security profile is used.
	methods = []string{
		consts.ClientAuthMethodClientSecretBasic,
		consts.ClientAuthMethodClientSecretPost,
		consts.ClientAuthMethodClientSecretJWT,
		consts.ClientAuthMethodPrivateKeyJWT,
		consts.ClientAuthMethodNone,
	}

	if s.Config.GetMTLSEnabled(ctx) {
		// A forwarded certificate only satisfies 'tls_client_auth' when it validates against the configured roots.
		if s.Config.GetMTLSClientCertificateHeader(ctx) == "" || s.Config.GetMTLSClientCertificateRoots(ctx) != nil {
			methods = append(methods, consts.ClientAuthMethodTLSClientAuth)
		}

		methods = append(methods, consts.ClientAuthMethodSelfSignedTLSClientAuth)
	}

	if getClientAttestationConfig(ctx, s.Config) != nil {
		methods = append(methods, consts.ClientAuthMethodAttestJWTClientAuth)
	}

	return methods
}

func (s *DefaultClientAuthenticationStrategy) clientAssertionSigningAlgValues(ctx context.Context, strategy EndpointClientAuthStrategy) []string {
	return SupportedEndpointAuthSigningAlgValues(ctx, s.Config, ClientAuthEndpoint(strategy.Name()))
}
