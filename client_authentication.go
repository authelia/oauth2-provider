// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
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

// ClientAuthenticationStrategy describes a client authentication strategy implementation.
type ClientAuthenticationStrategy interface {
	// AuthMethodsSupported returns the client authentication methods the strategy can authenticate.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
	AuthMethodsSupported(ctx context.Context) (methods []string)

	// AuthenticateClient authenticates the client from the credentials presented in the request and form, as the strategy
	// of the endpoint permits. It returns the client and the authentication method used.
	AuthenticateClient(ctx context.Context, r *http.Request, form url.Values, strategy EndpointClientAuthStrategy) (client Client, method string, err error)
}

// AuthenticateClient authenticates client requests using the configured strategy returned by the oauth2.Configurator
// function GetClientAuthenticationStrategy, if nil it uses `oauth2.DefaultClientAuthenticationStrategy`.
func (f *Fosite) AuthenticateClient(ctx context.Context, r *http.Request, form url.Values) (client Client, method string, err error) {
	return f.AuthenticateClientWithAuthHandler(ctx, r, form, f.Config.GetTokenEndpointClientAuthStrategy(ctx))
}

// AuthenticateClientWithAuthHandler authenticates a client at the endpoint represented by handler using the configured
// ClientAuthenticationStrategy, falling back to DefaultClientAuthenticationStrategy if none is configured. Use this in
// preference to AuthenticateClient when the request is not destined for the token endpoint.
//
// A client registered through OpenID Federation automatic registration which authenticated with a method other than
// private_key_jwt or self_signed_tls_client_auth is refused with ErrInvalidClient, whichever strategy is configured.
//
// An invalid_client error for a request carrying an 'Authorization' header records the 'Basic' challenge, with the
// realm from GetClientAuthenticationRealm, that the error writers send in the 'WWW-Authenticate' header, per RFC 6749
// Section 5.2.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
func (f *Fosite) AuthenticateClientWithAuthHandler(ctx context.Context, r *http.Request, form url.Values, strategyECA EndpointClientAuthStrategy) (client Client, method string, err error) {
	var strategy ClientAuthenticationStrategy

	if strategy = f.Config.GetClientAuthenticationStrategy(ctx); strategy == nil {
		strategy = &DefaultClientAuthenticationStrategy{Store: f.Store, Config: f.Config}
	}

	if client, method, err = strategy.AuthenticateClient(ctx, r, form, strategyECA); err != nil {
		return client, method, withClientAuthenticationChallenge(r, err, f.Config.GetClientAuthenticationRealm(ctx))
	}

	if err = f.checkEndpointAuthMethod(ctx, client, method, strategyECA); err != nil {
		return nil, "", withClientAuthenticationChallenge(r, err, f.Config.GetClientAuthenticationRealm(ctx))
	}

	return client, method, nil
}

func (f *Fosite) checkEndpointAuthMethod(ctx context.Context, client Client, method string, strategy EndpointClientAuthStrategy) (err error) {
	// FAPI 2.0 Security Profile Section 5.3.2.1: private_key_jwt or mutual-TLS client authentication. HAIP 1.0
	// Section 4: Wallet Attestation as well.
	if IsFAPI2SecurityProfileClient(client) {
		// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: A FAPI 2.0 client can only use the strong authentication methods which
		// the profile permits.
		if permitted, profile := endpointAuthMethodsForProfile(client); !slices.Contains(permitted, method) {
			return errorsx.WithStack(ErrInvalidClient.WithHint(fmt.Sprintf("The client authentication method '%s' is not permitted for this client.", method)).WithDebugf("The client with id '%s' is held to %s, which permits only the client authentication methods '%s'.", client.GetID(), profile, strings.Join(permitted, "', '")))
		}
	}

	// FAPI 1.0 Baseline Section 5.2.2 and FAPI 1.0 Advanced Section 5.2.2.
	// ASVS v5.0.0-10.4.10, v5.0.0-10.4.16: A FAPI 1.0 client can only use the authentication methods which the profile
	// permits.
	if profile := GetFAPI1SecurityProfile(ctx, f.Config, client); profile != FAPI1SecurityProfileNone && !slices.Contains(fapi1ClientAuthMethods(profile), method) {
		if profile != FAPI1SecurityProfileBaseline || !client.IsPublic() || method != consts.ClientAuthMethodNone {
			return fapi1ClientAuthMethodError(client, profile, method)
		}
	}

	if err = checkOpenIDFederationClientAuthMethod(client, method); err != nil {
		return err
	}

	methods := configuredEndpointAuthMethods(ctx, f.Config, ClientAuthEndpoint(strategy.Name()))
	// ASVS v5.0.0-10.4.10: The authentication method must be one which the endpoint permits. No method is excluded
	// unless the methods of the endpoint are configured.
	if len(methods) == 0 || slices.Contains(methods, method) {
		return nil
	}

	return errorsx.WithStack(ErrInvalidClient.WithHint(fmt.Sprintf("The %s endpoint does not permit the client authentication method '%s'.", strategy.Name(), method)).WithDebugf("The client with id '%s' authenticated using '%s' but the %s endpoint is configured to accept only '%s'.", client.GetID(), method, strategy.Name(), strings.Join(methods, "', '")))
}

// checkReplacedClientAuthMethod checks the client of a registration which replaced the one that authenticated as the
// former one was: the method is permitted for it at the endpoint, and is the one it registered.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
func (f *Fosite) checkReplacedClientAuthMethod(ctx context.Context, client Client, method string, strategy EndpointClientAuthStrategy) (err error) {
	if err = f.checkEndpointAuthMethod(ctx, client, method, strategy); err != nil {
		return err
	}

	c, ok := client.(AuthenticationMethodClient)
	if !ok {
		return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The registered client with id '%s' does not have a '%s_endpoint_auth_method'.", client.GetID(), endpointClientAuthMetadataName(strategy)))
	}

	registered := strategy.GetAuthMethod(c)
	if registered == method || (registered == "" && strategy.AllowAuthMethodAny()) {
		return nil
	}

	return errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The request was authenticated with the '%s_endpoint_auth_method' method '%s', however the registration of the client with id '%s' which replaced the one that authenticated has the method '%s'.", endpointClientAuthMetadataName(strategy), method, client.GetID(), registered))
}

// clientAuthenticationEndpointError answers an error authenticating the client at the introspection, pushed
// authorization request, device authorization and backchannel authentication endpoints as RFC 6749 Section 5.2 does. An 'invalid_client' or 'invalid_request' error is answered as it is, and so
// are the 'use_attestation_challenge' and 'use_fresh_attestation' errors and a failure of the server, with an error which is not an RFC6749Error answered as 'server_error'. Any other error is
// answered as 'invalid_client', with a 'WWW-Authenticate' challenge when the client used the Authorization header.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
func (f *Fosite) clientAuthenticationEndpointError(ctx context.Context, r *http.Request, err error) error {
	if errors.Is(err, ErrInvalidClient) {
		return err
	}

	// Attestation-Based Client Authentication draft 12 Section 7.4.
	if rfc, ok := AsRFC6749Error(err); ok && clientAttestationResponseErrors[rfc.ErrorField] != nil {
		return err
	}

	if failure, ok := requestServerFailure(err); ok {
		return failure
	}

	if rfc := ErrorToRFC6749Error(err); rfc.ErrorField == errInvalidRequestName {
		return err
	}

	// ASVS v5.0.0-16.5.1: The answer is generic, and the cause is only in the debug information.
	return withClientAuthenticationChallenge(r, errorsx.WithStack(ErrInvalidClient.WithHint("The request either did not include a known client authentication method, or contained invalid authentication details.").WithWrap(err).WithDebugError(err)), f.Config.GetClientAuthenticationRealm(ctx))
}

func withClientAuthenticationChallenge(r *http.Request, err error, realm string) error {
	if r == nil || len(r.Header.Values(consts.HeaderAuthorization)) == 0 {
		return err
	}

	rfc, ok := errors.AsType[*RFC6749Error](err)
	if !ok || rfc.ErrorField != errInvalidClientName || rfc.CodeField != http.StatusUnauthorized {
		return err
	}

	challenged := *rfc
	challenged.challenge = clientAuthenticationBasicChallenge(realm)
	challenged.cause = err

	return errorsx.WithStack(&challenged)
}

// withClientAuthenticationStatus sets the 'WWW-Authenticate' header of a 401 error which records a challenge, and
// returns the error to write. A 401 response must carry a challenge, so an 'invalid_client' error recording none, as
// for a client which did not use the Authorization header, is answered with 400, which RFC 6749 Section 5.2 permits.
//
// See: https://www.rfc-editor.org/rfc/rfc9110#section-11.6.1
// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
func withClientAuthenticationStatus(rw http.ResponseWriter, rfc *RFC6749Error) *RFC6749Error {
	if rfc == nil || rfc.CodeField != http.StatusUnauthorized {
		return rfc
	}

	if len(rfc.challenge) != 0 {
		rw.Header().Set(consts.HeaderWWWAuthenticate, rfc.challenge)

		return rfc
	}

	if rfc.ErrorField == errInvalidClientName {
		return rfc.WithCode(http.StatusBadRequest)
	}

	return rfc
}

func clientAuthenticationBasicChallenge(realm string) string {
	if len(realm) == 0 {
		realm = defaultClientAuthenticationRealm
	}

	// ASVS v5.0.0-1.2.1: The realm is escaped for the context of a header field.
	return "Basic realm=" + challengeQuotedString(realm)
}

// CompareClientSecret compares a raw secret input from a client to the registered client secret. If the secret is valid
// it returns nil, otherwise it returns an error. The ErrClientSecretNotRegistered error indicates the ClientSecret
// is nil, all other errors are returned directly from the ClientSecret.Compare function.
func CompareClientSecret(ctx context.Context, client Client, rawSecret []byte) (err error) {
	secret := client.GetClientSecret()

	// ASVS v5.0.0-16.5.3: A client without a usable secret can not authenticate with one.
	if secret == nil || !secret.Valid() {
		return ErrClientSecretNotRegistered
	}

	// RFC 7591 Section 3.2.1 defines 'client_secret_expires_at' as the time at which the secret will expire, with 0
	// meaning it does not. A registration response states that time to the client, so the secret must stop
	// authenticating once it passes.
	if expiring, ok := client.(ExpiringClientSecretClient); ok {
		// ASVS v5.0.0-13.3.4: An expired client secret is refused.
		if expires := expiring.GetClientSecretExpiresAt(); !expires.IsZero() && !expires.After(time.Now()) {
			return ErrClientSecretExpired
		}
	}

	if err = secret.Compare(ctx, rawSecret); err == nil {
		return nil
	}

	var (
		rotated RotatedClientSecretsClient
		ok      bool
	)

	if rotated, ok = client.(RotatedClientSecretsClient); !ok {
		return err
	}

	// ASVS v5.0.0-13.3.4: Rotated secrets are accepted too, so a client secret can be replaced without an outage.
	for _, secret = range rotated.GetRotatedClientSecrets() {
		if secret == nil {
			continue
		}

		if secret.Compare(ctx, rawSecret) == nil {
			return nil
		}
	}

	return err
}

func getClientCredentialsSecretBasic(r *http.Request) (id, secret string, ok bool, err error) {
	auth := r.Header.Get(consts.HeaderAuthorization)

	if auth == "" {
		return "", "", false, nil
	}

	scheme, value, ok := strings.Cut(auth, " ")

	if !ok {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebug("The header value is either missing a scheme, value, or the separator between them."))
	}

	// See: https://www.rfc-editor.org/rfc/rfc9110#section-11.4
	value = strings.TrimLeft(value, " ")

	if !strings.EqualFold(scheme, "Basic") {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebugf("The scheme '%s' is not known for client authentication.", scheme))
	}

	c, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithWrap(err).WithDebugf("Error occurred performing a base64 decode: %+v.", err))
	}

	cs := string(c)

	id, secret, ok = strings.Cut(cs, ":")
	if !ok {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The basic scheme value was not separated by a colon."))
	}

	if id, err = url.QueryUnescape(id); err != nil {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client id in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.").WithWrap(err))
	}

	if secret, err = url.QueryUnescape(secret); err != nil {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client secret in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.").WithWrap(err))
	}

	// ASVS v5.0.0-2.2.1: The client identifier may only have the characters which the specification permits.
	if len(id) != 0 && !RegexSpecificationVSCHAR.MatchString(id) {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client id in the HTTP request had an invalid character."))
	}

	// ASVS v5.0.0-2.2.1: The client secret may only have the characters which the specification permits.
	if len(secret) != 0 && !RegexSpecificationVSCHAR.MatchString(secret) {
		return "", "", false, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client secret in the HTTP request had an invalid character."))
	}

	return id, secret, secret != "", nil
}

func getClientCredentialsClientAssertion(form url.Values) (assertion, assertionType string, hasAssertion bool) {
	assertionType, assertion = form.Get(consts.FormParameterClientAssertionType), form.Get(consts.FormParameterClientAssertion)

	return assertion, assertionType, len(assertion) != 0 || len(assertionType) != 0
}

func getClientCredentialsClientIDValid(post, header string, assertion *ClientAssertion) (id string, err error) {
	// ASVS v5.0.0-15.3.7, v5.0.0-10.4.10: The body and the header must not identify different clients.
	if len(post) != 0 && len(header) != 0 && post != header {
		return "", errorsx.WithStack(ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithDebugf("The HTTP Basic Authorization header specified the 'client_id' value '%s' but the request body specified the 'client_id' value '%s'. Per RFC 6749 Section 2.3 a client MUST NOT use more than one authentication method.", header, post))
	}

	if len(post) != 0 {
		id = post
	} else if len(header) != 0 {
		id = header
	}

	// RFC 7521 Section 4.2: if present, the 'client_id' parameter MUST identify the same client as the client assertion.
	// ASVS v5.0.0-15.3.7, v5.0.0-10.4.10: The 'client_id' parameter and the client assertion must not identify
	// different clients.
	if len(id) != 0 && assertion != nil && len(assertion.ID) != 0 && id != assertion.ID {
		return "", errorsx.WithStack(ErrInvalidClient.
			WithHint(hintClientCredentialsInvalid).
			WithDebugf("The request specified the 'client_id' value '%s' but the client assertion identifies the client '%s'. Per RFC 7521 Section 4.2 the 'client_id' parameter MUST identify the same client as the client assertion.", id, assertion.ID))
	}

	if len(id) == 0 {
		if assertion != nil {
			return assertion.ID, nil
		}

		return id, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The Client ID was missing from the request but it is required when there is no client assertion."))
	}

	// ASVS v5.0.0-2.2.1: The client identifier may only have the characters which the specification permits.
	if !RegexSpecificationVSCHAR.MatchString(id) {
		return id, errorsx.WithStack(ErrInvalidClient.WithHint(hintClientCredentialsInvalid).WithDebug("The client id in the request had an invalid character."))
	}

	return id, nil
}

// EndpointClientAuthStrategy resolves the client authentication metadata and policy for the endpoint it represents
// (i.e. the token, introspection, or revocation endpoint), so that a single ClientAuthenticationStrategy can
// authenticate clients across them.
type EndpointClientAuthStrategy interface {
	// GetAuthMethod returns the registered client authentication method configured for this endpoint (for example the
	// value of the client's 'token_endpoint_auth_method').
	GetAuthMethod(client AuthenticationMethodClient) string

	// GetAuthSigningKeyID returns the registered signing key id used to verify client assertions at this endpoint.
	GetAuthSigningKeyID(client AuthenticationMethodClient) string

	// GetAuthSigningAlg returns the registered signing algorithm used to verify client assertions at this endpoint.
	GetAuthSigningAlg(client AuthenticationMethodClient) string

	// GetAuthEncryptionKeyID returns the registered encryption key id used for client assertions at this endpoint.
	GetAuthEncryptionKeyID(client AuthenticationMethodClient) string

	// GetAuthEncryptionAlg returns the registered encryption key algorithm used for client assertions at this endpoint.
	GetAuthEncryptionAlg(client AuthenticationMethodClient) string

	// GetAuthEncryptionEnc returns the registered content encryption algorithm used for client assertions at this
	// endpoint.
	GetAuthEncryptionEnc(client AuthenticationMethodClient) string

	// Name returns the name of the endpoint this strategy represents, used when building error and log messages (for
	// example 'token', 'introspection', or 'revocation').
	Name() string

	// AllowAuthMethodAny returns true if this endpoint permits any client authentication method when the client has not
	// registered a specific method for the endpoint.
	AllowAuthMethodAny() bool

	// AllowMethodNone returns true if this endpoint permits clients to authenticate using the 'none' method.
	// When false, a client using the 'none' method is rejected even if it is otherwise correctly configured.
	AllowMethodNone() bool
}

// EndpointClientAuthJWTClient adapts an AuthenticationMethodClient and its EndpointClientAuthStrategy into a jwt.Client.
// It is passed to the jwt.Strategy when decoding a client assertion (i.e. the 'private_key_jwt' or 'client_secret_jwt'
// method) so the assertion is verified using the keys and algorithms configured for the endpoint the strategy
// represents.
type EndpointClientAuthJWTClient struct {
	client   AuthenticationMethodClient
	strategy EndpointClientAuthStrategy
}

// GetID returns the underlying client's ID.
func (c *EndpointClientAuthJWTClient) GetID() string {
	return c.client.GetID()
}

// IsPublic returns true if the underlying client is a public client.
func (c *EndpointClientAuthJWTClient) IsPublic() bool {
	return c.client.IsPublic()
}

// IsClientIDMetadataDocumentClient returns true when the underlying client was resolved from a Client ID Metadata
// Document.
func (c *EndpointClientAuthJWTClient) IsClientIDMetadataDocumentClient() (is bool) {
	return jwt.IsClientIDMetadataDocumentClient(c.client)
}

// GetOpenIDFederationRegistrationType returns the OpenID Federation client registration type of the underlying client,
// or an empty string when it was not registered through OpenID Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
func (c *EndpointClientAuthJWTClient) GetOpenIDFederationRegistrationType() (registration string) {
	return jwt.OpenIDFederationRegistrationType(c.client)
}

// GetClientSecretPlainText returns the underlying client's plaintext secret, used to verify 'client_secret_jwt'
// assertions. See jwt.BaseClient for the semantics of the return values.
func (c *EndpointClientAuthJWTClient) GetClientSecretPlainText() (secret []byte, ok bool, err error) {
	return c.client.GetClientSecretPlainText()
}

// GetClientSecretExpiresAt returns the time the underlying client's secret expires, or the zero time when it does not
// or the client does not record an expiry. See jwt.ExpiringClientSecretClient.
func (c *EndpointClientAuthJWTClient) GetClientSecretExpiresAt() (expires time.Time) {
	if expiring, ok := c.client.(ExpiringClientSecretClient); ok {
		return expiring.GetClientSecretExpiresAt()
	}

	return time.Time{}
}

// GetJSONWebKeys returns the underlying client's registered JSON Web Key Set used to verify 'private_key_jwt'
// assertions.
func (c *EndpointClientAuthJWTClient) GetJSONWebKeys() (jwks *jose.JSONWebKeySet) {
	return c.client.GetJSONWebKeys()
}

// GetJSONWebKeysURI returns the underlying client's registered JSON Web Key Set URI used to verify 'private_key_jwt'
// assertions.
func (c *EndpointClientAuthJWTClient) GetJSONWebKeysURI() (uri string) {
	return c.client.GetJSONWebKeysURI()
}

// GetSigningKeyID returns an empty key id as the key is resolved from the client's JSON Web Key Set rather than a fixed
// key id.
func (c *EndpointClientAuthJWTClient) GetSigningKeyID() (kid string) {
	return ""
}

// GetSigningAlg returns the signing algorithm configured for the endpoint, resolved via the strategy (for example the
// client's 'token_endpoint_auth_signing_alg').
func (c *EndpointClientAuthJWTClient) GetSigningAlg() (alg string) {
	return c.strategy.GetAuthSigningAlg(c.client)
}

// GetEncryptionKeyID returns an empty key id as client assertions are verified, not encrypted, by this client.
func (c *EndpointClientAuthJWTClient) GetEncryptionKeyID() (kid string) {
	return ""
}

// GetEncryptionAlg returns the key management algorithm registered for client assertions at the endpoint, resolved via
// the strategy. A password based algorithm is only accepted when it is the registered one.
func (c *EndpointClientAuthJWTClient) GetEncryptionAlg() (alg string) {
	return c.strategy.GetAuthEncryptionAlg(c.client)
}

// GetEncryptionEnc returns an empty content encryption algorithm as client assertions are verified, not encrypted, by
// this client.
func (c *EndpointClientAuthJWTClient) GetEncryptionEnc() (enc string) {
	return ""
}

// IsClientSigned returns true as a client assertion is always signed by the client.
func (c *EndpointClientAuthJWTClient) IsClientSigned() (is bool) {
	return true
}

// TokenEndpointClientAuthStrategy is the EndpointClientAuthStrategy for the token endpoint. It resolves client
// authentication configuration from the client's 'token_endpoint_auth_method' metadata and permits public clients to
// authenticate using the 'none' method.
type TokenEndpointClientAuthStrategy struct{}

// AudienceEndpointClientAuthStrategy authenticates clients as the wrapped EndpointClientAuthStrategy does, except that
// the URL of AudienceEndpoint is the endpoint URL accepted as a client assertion audience. The pushed authorization
// request and device authorization endpoints wrap the token endpoint strategy with it.
//
// See: https://www.rfc-editor.org/rfc/rfc10070#section-4
type AudienceEndpointClientAuthStrategy struct {
	EndpointClientAuthStrategy

	AudienceEndpoint EndpointName
}

// GetClientAssertionAudienceEndpoint returns AudienceEndpoint.
func (s *AudienceEndpointClientAuthStrategy) GetClientAssertionAudienceEndpoint() (endpoint EndpointName) {
	return s.AudienceEndpoint
}

// GetAuthMethod returns the client's registered 'token_endpoint_auth_method'.
func (s *TokenEndpointClientAuthStrategy) GetAuthMethod(client AuthenticationMethodClient) string {
	return client.GetTokenEndpointAuthMethod()
}

// GetAuthSigningKeyID returns the signing key id used to verify client assertions at the token endpoint.
func (s *TokenEndpointClientAuthStrategy) GetAuthSigningKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthSigningAlg returns the client's registered 'token_endpoint_auth_signing_alg'.
func (s *TokenEndpointClientAuthStrategy) GetAuthSigningAlg(client AuthenticationMethodClient) string {
	return client.GetTokenEndpointAuthSigningAlg()
}

// GetAuthEncryptionKeyID returns the encryption key id used for client assertions at the token endpoint.
func (s *TokenEndpointClientAuthStrategy) GetAuthEncryptionKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionAlg returns the encryption key algorithm used for client assertions at the token endpoint.
func (s *TokenEndpointClientAuthStrategy) GetAuthEncryptionAlg(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionEnc returns the content encryption algorithm used for client assertions at the token endpoint.
func (s *TokenEndpointClientAuthStrategy) GetAuthEncryptionEnc(client AuthenticationMethodClient) string {
	return ""
}

// Name returns 'token', the name of the endpoint this strategy represents.
func (s *TokenEndpointClientAuthStrategy) Name() string {
	return "token"
}

// AllowAuthMethodAny returns false as the token endpoint requires a client to use its registered authentication method.
func (s *TokenEndpointClientAuthStrategy) AllowAuthMethodAny() bool {
	return false
}

// AllowMethodNone returns true as the token endpoint permits clients to authenticate using the 'none' method.
func (s *TokenEndpointClientAuthStrategy) AllowMethodNone() bool {
	return true
}

// BackChannelAuthenticationEndpointClientAuthStrategy is the EndpointClientAuthStrategy for the CIBA backchannel
// authentication endpoint. It authenticates clients as the token endpoint does, using the client's
// 'token_endpoint_auth_method' metadata, except that it does not permit the 'none' method, and names the endpoint so
// that its URLs are accepted as client assertion audiences there and only there.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
type BackChannelAuthenticationEndpointClientAuthStrategy struct {
	TokenEndpointClientAuthStrategy
}

// Name returns 'backchannel_authentication', the name of the endpoint this strategy represents.
func (s *BackChannelAuthenticationEndpointClientAuthStrategy) Name() string {
	return string(ClientAuthEndpointBackChannelAuthentication)
}

// AllowMethodNone returns false as the backchannel authentication endpoint requires client authentication.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1
func (s *BackChannelAuthenticationEndpointClientAuthStrategy) AllowMethodNone() bool {
	// ASVS v5.0.0-10.4.10: The backchannel authentication endpoint does not accept a client without credentials.
	return false
}

// MetadataName returns 'token', as the backchannel authentication endpoint uses the 'token_endpoint_auth_method' and
// 'token_endpoint_auth_signing_alg' client metadata.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.4
func (s *BackChannelAuthenticationEndpointClientAuthStrategy) MetadataName() string {
	return string(ClientAuthEndpointToken)
}

// endpointClientAuthMetadataNamer is an EndpointClientAuthStrategy whose client metadata prefix differs from its
// endpoint name.
type endpointClientAuthMetadataNamer interface {
	MetadataName() string
}

// endpointClientAuthMetadataName returns the client metadata prefix of the strategy, i.e. the '<prefix>' of
// '<prefix>_endpoint_auth_method'.
func endpointClientAuthMetadataName(strategy EndpointClientAuthStrategy) string {
	if namer, ok := strategy.(endpointClientAuthMetadataNamer); ok {
		return namer.MetadataName()
	}

	return strategy.Name()
}

// IntrospectionEndpointClientAuthStrategy is the EndpointClientAuthStrategy for the introspection endpoint. It resolves
// client authentication configuration from the client's 'introspection_endpoint_auth_method' metadata and does not
// permit public clients to authenticate using the 'none' method.
type IntrospectionEndpointClientAuthStrategy struct{}

// GetAuthMethod returns the client's registered 'introspection_endpoint_auth_method', or its 'token_endpoint_auth_method'
// when that is not set, as the latter is the method registered for direct requests to the authorization server.
//
// See: https://www.rfc-editor.org/rfc/rfc9126#section-2
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthMethod(client AuthenticationMethodClient) string {
	if method := client.GetIntrospectionEndpointAuthMethod(); method != "" {
		return method
	}

	return client.GetTokenEndpointAuthMethod()
}

// GetAuthSigningKeyID returns the signing key id used to verify client assertions at the introspection endpoint.
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthSigningKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthSigningAlg returns the client's registered 'introspection_endpoint_auth_signing_alg', or its
// 'token_endpoint_auth_signing_alg' when neither that nor the 'introspection_endpoint_auth_method' is set.
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthSigningAlg(client AuthenticationMethodClient) string {
	if alg := client.GetIntrospectionEndpointAuthSigningAlg(); alg != "" || client.GetIntrospectionEndpointAuthMethod() != "" {
		return alg
	}

	return client.GetTokenEndpointAuthSigningAlg()
}

// GetAuthEncryptionKeyID returns the encryption key id used for client assertions at the introspection endpoint.
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthEncryptionKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionAlg returns the encryption key algorithm used for client assertions at the introspection endpoint.
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthEncryptionAlg(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionEnc returns the content encryption algorithm used for client assertions at the introspection
// endpoint.
func (s *IntrospectionEndpointClientAuthStrategy) GetAuthEncryptionEnc(client AuthenticationMethodClient) string {
	return ""
}

// Name returns 'introspection', the name of the endpoint this strategy represents.
func (s *IntrospectionEndpointClientAuthStrategy) Name() string {
	return "introspection"
}

// AllowAuthMethodAny returns true as the introspection endpoint permits any authentication method when the client has
// registered neither an 'introspection_endpoint_auth_method' nor a 'token_endpoint_auth_method'.
func (s *IntrospectionEndpointClientAuthStrategy) AllowAuthMethodAny() bool {
	return true
}

// AllowMethodNone returns false as the introspection endpoint does not permit clients to authenticate using
// the 'none' method.
func (s *IntrospectionEndpointClientAuthStrategy) AllowMethodNone() bool {
	// ASVS v5.0.0-10.4.10: The introspection endpoint does not accept a client without credentials.
	return false
}

// RevocationEndpointClientAuthStrategy is the EndpointClientAuthStrategy for the revocation endpoint. It resolves client
// authentication configuration from the client's 'revocation_endpoint_auth_method' metadata and permits public clients
// to authenticate using the 'none' method.
type RevocationEndpointClientAuthStrategy struct{}

// GetAuthMethod returns the client's registered 'revocation_endpoint_auth_method', or its 'token_endpoint_auth_method'
// when that is not set, as the latter is the method registered for direct requests to the authorization server.
//
// See: https://www.rfc-editor.org/rfc/rfc9126#section-2
func (s *RevocationEndpointClientAuthStrategy) GetAuthMethod(client AuthenticationMethodClient) string {
	if method := client.GetRevocationEndpointAuthMethod(); method != "" {
		return method
	}

	return client.GetTokenEndpointAuthMethod()
}

// GetAuthSigningKeyID returns the signing key id used to verify client assertions at the revocation endpoint.
func (s *RevocationEndpointClientAuthStrategy) GetAuthSigningKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthSigningAlg returns the client's registered 'revocation_endpoint_auth_signing_alg', or its
// 'token_endpoint_auth_signing_alg' when neither that nor the 'revocation_endpoint_auth_method' is set.
func (s *RevocationEndpointClientAuthStrategy) GetAuthSigningAlg(client AuthenticationMethodClient) string {
	if alg := client.GetRevocationEndpointAuthSigningAlg(); alg != "" || client.GetRevocationEndpointAuthMethod() != "" {
		return alg
	}

	return client.GetTokenEndpointAuthSigningAlg()
}

// GetAuthEncryptionKeyID returns the encryption key id used for client assertions at the revocation endpoint.
func (s *RevocationEndpointClientAuthStrategy) GetAuthEncryptionKeyID(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionAlg returns the encryption key algorithm used for client assertions at the revocation endpoint.
func (s *RevocationEndpointClientAuthStrategy) GetAuthEncryptionAlg(client AuthenticationMethodClient) string {
	return ""
}

// GetAuthEncryptionEnc returns the content encryption algorithm used for client assertions at the revocation endpoint.
func (s *RevocationEndpointClientAuthStrategy) GetAuthEncryptionEnc(client AuthenticationMethodClient) string {
	return ""
}

// Name returns 'revocation', the name of the endpoint this strategy represents.
func (s *RevocationEndpointClientAuthStrategy) Name() string {
	return "revocation"
}

// AllowAuthMethodAny returns true as the revocation endpoint permits any authentication method when the client has
// registered neither a 'revocation_endpoint_auth_method' nor a 'token_endpoint_auth_method'.
func (s *RevocationEndpointClientAuthStrategy) AllowAuthMethodAny() bool {
	return true
}

// AllowMethodNone returns true as the revocation endpoint permits public clients to authenticate using the 'none'
// method.
func (s *RevocationEndpointClientAuthStrategy) AllowMethodNone() bool {
	return true
}

// PrivateKey properly describes [crypto.PrivateKey].
type PrivateKey interface {
	// Public returns the public key corresponding to the private key.
	Public() crypto.PublicKey
	// Equal reports whether x is the same key as the private key.
	Equal(x crypto.PrivateKey) bool
}

func withoutClientCredentials(form url.Values) url.Values {
	form = maps.Clone(form)

	// ASVS v5.0.0-14.2.4: The client secret is removed from the form so that it is not stored with the request.
	delete(form, consts.FormParameterClientSecret)
	delete(form, consts.FormParameterClientAssertion)
	delete(form, consts.FormParameterClientAssertionType)

	return form
}
