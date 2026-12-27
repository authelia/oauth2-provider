// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/jwkset"
	"authelia.com/provider/oauth2/internal/slicesx"
)

// RequestObjectOptions are the content of a Request Object. The zero value is a Request Object without a parameter of
// the Authentication Request and without a Trust Chain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
type RequestObjectOptions struct {
	// Claims are the parameters of the Authentication Request, such as 'response_type', 'redirect_uri', 'scope', 'state'
	// and 'nonce', each with its JSON value: 'scope' is one string with spaces and not an array, 'max_age' is a number of
	// seconds, and 'claims' and 'authorization_details' are an object and an array, not their text. They are not
	// changed. A value which can not be encoded, one which is encoded as null, and a [time.Duration] or a [time.Time],
	// whose JSON values are nanoseconds and a text, are refused, and no other is validated.
	//
	// The Client sets 'iss', 'aud', 'client_id', 'jti', 'iat' and 'exp'. Of these only 'client_id' is permitted here, as
	// the Client ID of the Relying Party. The names 'sub', 'trust_chain', 'request', 'request_uri',
	// 'client_secret', 'client_assertion' and 'client_assertion_type' are refused, and so is a name which differs from a
	// refused one in its case alone. The 'nbf' Claim is absent unless it is given here, as a NumericDate, which FAPI 2.0
	// Message Signing requires.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
	Claims map[string]any

	// TrustChain is the value of the 'trust_chain' header parameter, which is absent when this is empty. It is a Trust
	// Chain of the Relying Party to one of the Trust Anchors of Config.Chains, such as the one which Client.TrustChain
	// returns. The Relying Party MUST select a Trust Anchor which it has in common with the OpenID Provider when there
	// is one, which Provider.TrustAnchor is when the Relying Party has a Trust Chain to it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.1
	TrustChain []string

	// PeerTrustChain adds the TrustChain of the Provider as the 'peer_trust_chain' header parameter. It requires a
	// TrustChain which ends at the Trust Anchor of the Provider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.1
	PeerTrustChain bool

	// Registration is the one which Client.Registration or Client.Register returned for the OpenID Provider. It is nil
	// with Automatic Registration, whose Client ID is the Entity Identifier of the Relying Party. With Explicit
	// Registration the OpenID Provider is permitted to assign another one, which only the Registration tells.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Registration *Registration
}

// ClientAssertionOptions are the options of a client assertion. The zero value is a client assertion of a Relying Party
// whose Client ID is its Entity Identifier, as with Automatic Registration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
type ClientAssertionOptions struct {
	// Registration is the one which Client.Registration or Client.Register returned for the OpenID Provider, as that of
	// RequestObjectOptions is.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Registration *Registration
}

// RequestObject returns a signed Request Object for one Authentication Request to the OpenID Provider, which is the
// value of the 'request' parameter at its Pushed Authorization Request endpoint or its authorization endpoint. It MUST
// NOT be sent twice. The 'client_id' parameter is sent beside it, and the 'response_type' and 'scope' parameters as
// well at the authorization endpoint of an OpenID Provider which follows OpenID Connect Core alone. The Relying Party
// authenticates a Pushed Authorization Request as a token request, such as with ClientAssertion. An OpenID Provider
// may also accept one which has the Request Object alone, see Section 12.1.1.2.
//
// The 'iss' and 'client_id' Claims are the Client ID, which is that of the options Registration, or the Entity
// Identifier of the Relying Party without one. 'aud' is the Entity Identifier of the OpenID Provider as a string, 'jti'
// is random, 'iat' is the current time, and 'exp' is Config.RequestObjectLifespan later, or the expiration time of the
// provider or of the Registration when that is earlier. The 'typ' header parameter is 'oauth-authz-req+jwt'. It is
// signed with the key of Config.ProtocolKeys.
//
// The provider is one which Client.Provider returned. Its TrustChain is validated again without a request, and what is
// used is that of the TrustChain: a change of another field has no effect, except that the EntityID is the subject of
// the TrustChain. The options TrustChain is validated in the same way, and of the options Registration only its
// Response and its TrustChain are used, as Client.Registration validates them. Whether the OpenID Provider supports
// Automatic Registration is not checked, as the Relying Party can be registered already.
//
// The error is an ErrInvalidTrustChain when a Trust Chain or the Registration is refused, is expired or is that of
// another Entity, an ErrInvalidTrustAnchor when one does not end at a Trust Anchor of Config.Chains or a PeerTrustChain
// not at that of the TrustChain, an ErrInvalidMetadata when the 'request_object_signing_alg_values_supported' of the
// OpenID Provider is not an array of strings, and an ErrServerError with the cause for a provider which is nil, Claims
// or a key which are refused, a PeerTrustChain without a TrustChain, and an algorithm which is not in that array.
//
// The text of the Error method is for a log, and MUST NOT be shown to a user. It has what Config.ProtocolKeys, the
// Signer or the encoding of a Claim returned, which can be personal data such as a 'login_hint'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
// See: https://www.rfc-editor.org/rfc/rfc9101#section-4
// See: https://www.rfc-editor.org/rfc/rfc9126#section-2
func (c *Client) RequestObject(ctx context.Context, provider *Provider, opts RequestObjectOptions) (request string, err error) {
	if provider, err = c.current(ctx, provider); err != nil {
		return "", err
	}

	header, expires, err := c.requestHeader(ctx, provider, opts)
	if err != nil {
		return "", err
	}

	as, err := c.identity(ctx, provider, opts.Registration)
	if err != nil {
		return "", err
	}

	claims := make(map[string]any, len(opts.Claims)+6)

	for name, value := range opts.Claims {
		if claims[name], err = as.parameter(name, value); err != nil {
			return "", err
		}
	}

	claims[consts.FormParameterClientID] = as.id

	return c.sign(ctx, provider, &token{
		client:    as,
		typ:       consts.JSONWebTokenTypeJWTSecuredAuthorizationRequest,
		header:    header,
		claims:    claims,
		lifespan:  c.config.RequestObjectLifespan,
		chain:     expires,
		purpose:   ProtocolKeyPurposeRequestObject,
		supported: consts.DiscoveryRequestObjectSigningAlgValuesSupported,
	})
}

// ClientAssertion returns the JWT of the private_key_jwt client authentication method for one request to the OpenID
// Provider, such as a token request or a Pushed Authorization Request: the value of the 'client_assertion' parameter,
// whose 'client_assertion_type' is 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'. It is a credential, and
// MUST NOT be sent twice, to another party or through the User Agent.
//
// The 'iss' and 'sub' Claims are the Client ID, as for RequestObject. 'aud' is the Entity Identifier of the OpenID
// Provider as a string, whatever the endpoint is, 'jti' is random, 'iat' is the current time, and 'exp' is one minute
// later, or the expiration time of the provider or of the Registration when that is earlier. The 'typ' header parameter
// is 'JWT'. It is signed with the key of Config.ProtocolKeys.
//
// The provider and the Registration are treated and the errors are those of RequestObject, with the metadata parameter
// 'token_endpoint_auth_signing_alg_values_supported'.
//
// The Relying Party MUST only use a method which is mutually supported. With a Registration the method is, when its
// 'token_endpoint_auth_method' is 'private_key_jwt', whatever the OpenID Provider lists. Without one it is, when the
// 'token_endpoint_auth_methods_supported' of the OpenID Provider has 'private_key_jwt'. Every other case is an
// ErrServerError: a list which is absent, whose default is 'client_secret_basic', one without the method, and a
// Registration whose 'token_endpoint_auth_method' is another method, such as one which uses its ClientSecret, or is
// absent, whose default is 'client_secret_basic' as well. The metadata which the Relying Party publishes is not read:
// the application calls this only when its own 'openid_relying_party' metadata permits 'private_key_jwt'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.4
// See: https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
func (c *Client) ClientAssertion(ctx context.Context, provider *Provider, opts ClientAssertionOptions) (assertion string, err error) {
	if provider, err = c.current(ctx, provider); err != nil {
		return "", err
	}

	as, err := c.identity(ctx, provider, opts.Registration)

	switch {
	case err != nil:
		return "", err
	case opts.Registration != nil && as.method != consts.ClientAuthMethodPrivateKeyJWT:
		return "", errServer(fmt.Errorf("federationclient: the Relying Party is registered at the provider %q with the 'token_endpoint_auth_method' %q", provider.EntityID, as.method))
	}

	methods, _, err := supportedValues(provider, consts.DiscoveryTokenEndpointAuthMethodsSupported)

	// The method is mutually supported when the OpenID Provider registered it or lists it. The default of a list which
	// is omitted is client_secret_basic.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.4
	// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
	switch {
	case err != nil:
		return "", err
	case as.method != consts.ClientAuthMethodPrivateKeyJWT && !slices.Contains(methods, consts.ClientAuthMethodPrivateKeyJWT):
		return "", errNotSupported(provider, consts.DiscoveryTokenEndpointAuthMethodsSupported, consts.ClientAuthMethodPrivateKeyJWT)
	}

	return c.sign(ctx, provider, &token{
		client:    as,
		typ:       consts.JSONWebTokenTypeJWT,
		claims:    map[string]any{consts.ClaimSubject: as.id},
		lifespan:  clientAssertionLifespan,
		purpose:   ProtocolKeyPurposeClientAssertion,
		supported: consts.DiscoveryTokenEndpointAuthSigningAlgValuesSupported,
	})
}

// TrustChain returns the Trust Chain of the Relying Party itself to the Trust Anchor, such as Provider.TrustAnchor, for
// RequestObjectOptions.TrustChain. The application calls it for each Request Object and does not keep the result.
//
// The Trust Chain is optional: an OpenID Provider resolves the Relying Party by itself without it, unless it requires
// one. With it an OpenID Provider which still has the former protocol key of the Relying Party gets the new one.
//
// The Trust Chain is resolved from what is published, without the StatementCache, and is returned for 30 seconds
// without a request: a change of the Entity Configuration is in it after that time. When it can not be resolved again,
// or not within 2 seconds, the last one is returned until it expires, and Config.OnError gets the failure. A failure
// which is final, such as that of a superior which no longer knows the Relying Party, is returned in its place.
// Concurrent calls for one Trust Anchor share one resolution, which does not end with the context of a caller.
//
// The Fetcher of Config.Chains requests the Entity Configuration of the Relying Party as that of every other Entity,
// which fails where the Relying Party reaches its own Entity Identifier not at all or at a special-use address. Such a
// Relying Party gives what it publishes to the Resolve method of its ChainResolver with
// federation.WithEntityConfiguration, and uses the Raw of the result.
//
// The error is an ErrInvalidTrustAnchor when the Trust Anchor is not one of Config.Chains, that of
// ChainResolver.Resolve, or that of the context when it ends. Its text is for a log, and MUST NOT be shown to a user.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.5
func (c *Client) TrustChain(ctx context.Context, anchor string) (chain []string, err error) {
	if c == nil || c.config.Chains == nil {
		return nil, errServer(errNotMade)
	}

	// No key of an OpenID Provider has the separator.
	t := &target{id: c.config.EntityID, key: "own\x00" + anchor, own: true}

	if t.anchors, err = c.anchors(&providerOptions{anchors: []string{anchor}, restricted: true}); err != nil {
		return nil, err
	}

	resolved, err := c.share(ctx, t)
	if err != nil {
		return nil, err
	}

	return slices.Clone(resolved.TrustChain), nil
}

func (c *Client) resolveOwn(ctx context.Context, t *target) (resolved *Provider, err error) {
	chain, err := c.resolveChain(ctx, t.id, federation.WithFreshStatements(), federation.WithTrustAnchors(t.anchors...))
	if err != nil {
		return nil, err
	}

	if c.expired(ctx, chain.ExpiresAt) {
		return nil, errOwnExpired()
	}

	return &Provider{TrustAnchor: chain.TrustAnchor, TrustChain: chain.Raw(), ExpiresAt: chain.ExpiresAt}, nil
}

func (c *Client) current(ctx context.Context, provider *Provider) (current *Provider, err error) {
	switch {
	case c == nil || c.config.Chains == nil:
		return nil, errServer(errNotMade)
	case provider == nil:
		return nil, errServer(errNoProvider)
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified before the content of a token is trusted, so the
	// chain of the provider given is validated again.
	chain, err := c.chain(ctx, &target{id: provider.EntityID, anchors: c.config.Chains.TrustAnchors()}, provider.TrustChain)
	if err != nil {
		return nil, err
	}

	return c.provider(ctx, chain)
}

func (c *Client) requestHeader(ctx context.Context, provider *Provider, opts RequestObjectOptions) (header map[string]any, expires time.Time, err error) {
	if len(opts.TrustChain) == 0 {
		if opts.PeerTrustChain {
			return nil, time.Time{}, errServer(errors.New("federationclient: the PeerTrustChain requires a TrustChain"))
		}

		return nil, time.Time{}, nil
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the own Trust Chain is
	// validated to a configured Trust Anchor.
	chain, err := c.config.Chains.ValidateTrustChain(opts.TrustChain, federation.WithClock(c.provided(ctx)))

	switch {
	case err != nil:
		return nil, time.Time{}, federation.ErrInvalidTrustChain.WithDescription("The Trust Chain of the Relying Party is not valid.").WithCause(err)
	case chain.Subject != c.config.EntityID:
		return nil, time.Time{}, federation.ErrInvalidTrustChain.WithDescription("The Trust Chain is not the Trust Chain of the Relying Party.")
	// ASVS v5.0.0-9.2.1: a token is only used within its validity period.
	case c.expired(ctx, chain.ExpiresAt):
		return nil, time.Time{}, errOwnExpired()
	}

	header = map[string]any{parameterTrustChain: chain.Raw()}

	if opts.PeerTrustChain {
		if chain.TrustAnchor != provider.TrustAnchor {
			return nil, time.Time{}, federation.ErrInvalidTrustAnchor.WithDescription("The Trust Chains of the Relying Party and the provider do not end at the same Trust Anchor.")
		}

		header[parameterPeerTrustChain] = provider.TrustChain
	}

	return header, chain.ExpiresAt, nil
}

type identity struct {
	id      string
	method  string
	expires time.Time
}

func (c *Client) identity(ctx context.Context, provider *Provider, registration *Registration) (as *identity, err error) {
	if registration == nil {
		return &identity{id: c.config.EntityID, expires: provider.ExpiresAt}, nil
	}

	if registration, _, err = c.read(ctx, provider.EntityID, registration.TrustChain, registration.Response); err != nil {
		return nil, err
	}

	as = &identity{id: registration.ClientID, expires: earliest(provider.ExpiresAt, registration.ExpiresAt)}

	// The default of a registration without the method is client_secret_basic.
	//
	// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
	if method, ok := registration.Metadata[consts.ClientMetadataTokenEndpointAuthMethod]; ok {
		as.method, _ = method.(string)
	} else {
		as.method = consts.ClientAuthMethodClientSecretBasic
	}

	return as, nil
}

func (as *identity) parameter(name string, value any) (raw json.RawMessage, err error) {
	switch {
	case name == consts.FormParameterClientID:
		if value != any(as.id) {
			return nil, errServer(errors.New("federationclient: the Claim 'client_id' is not the Client ID of the Relying Party"))
		}
	// ASVS v5.0.0-15.3.3: only permitted fields may be set, so the application can not replace the Claims which the
	// client sets.
	case slicesx.ContainsFold(refusedParameters, name):
		return nil, errServer(fmt.Errorf("federationclient: the Claim %q is not permitted in the Claims of a Request Object", name))
	}

	pointed := reflect.ValueOf(value)

	for pointed.Kind() == reflect.Pointer && !pointed.IsNil() {
		pointed = pointed.Elem()
	}

	if pointed.IsValid() && slices.Contains(refusedTypes, pointed.Type()) {
		return nil, errServer(fmt.Errorf("federationclient: the Claim %q is a %s, which is not encoded as a number of seconds", name, pointed.Type()))
	}

	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)

	encoder.SetEscapeHTML(false)

	if err = encoder.Encode(value); err != nil {
		return nil, errServer(fmt.Errorf("federationclient: the Claim %q could not be encoded: %w", name, err))
	}

	// What was inspected is what is signed, as a value which encodes itself can do so differently each time.
	if raw = bytes.TrimSpace(buffer.Bytes()); string(raw) == "null" {
		return nil, errServer(fmt.Errorf("federationclient: the Claim %q has no value", name))
	}

	return raw, nil
}

type token struct {
	client    *identity
	typ       string
	header    map[string]any
	claims    map[string]any
	lifespan  time.Duration
	chain     time.Time
	purpose   ProtocolKeyPurpose
	supported string
}

func (c *Client) sign(ctx context.Context, provider *Provider, t *token) (compact string, err error) {
	id := make([]byte, tokenIDBytes)

	// ASVS v5.0.0-11.5.1: a value which must not be guessed needs at least 128 bits of entropy from a CSPRNG; the
	// identifier has 256.
	if _, err = rand.Read(id); err != nil {
		return "", errServer(fmt.Errorf("federationclient: the random bytes of the Claim 'jti' could not be read: %w", err))
	}

	// No default algorithms are implied when the list is omitted: every algorithm is then permitted.
	//
	// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
	algorithms, listed, err := supportedValues(provider, t.supported)

	switch {
	case err != nil:
		return "", err
	case listed && len(algorithms) == 0:
		return "", errServer(fmt.Errorf("federationclient: the provider %q lists no algorithm in its metadata parameter '%s'", provider.EntityID, t.supported))
	}

	key, err := c.protocolKey(ctx, ProtocolKeyRequest{Provider: provider.EntityID, Purpose: t.purpose, Algorithms: slices.Clone(algorithms)})
	if err != nil {
		return "", err
	}

	now := c.now(ctx)

	// The key can take time to obtain.
	// ASVS v5.0.0-9.2.1: a token is only used within its validity period, so the Trust Chains are checked again after
	// the key was obtained.
	switch {
	case !now.Before(provider.ExpiresAt):
		return "", errExpired()
	case !t.chain.IsZero() && !now.Before(t.chain):
		return "", errOwnExpired()
	case !now.Before(t.client.expires):
		return "", errRegistrationExpired()
	}

	t.claims[consts.ClaimIssuer] = t.client.id
	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, which is the one provider.
	t.claims[consts.ClaimAudience] = provider.EntityID
	t.claims[consts.ClaimJWTID] = base64.RawURLEncoding.EncodeToString(id)
	t.claims[consts.ClaimIssuedAt] = now.Unix()
	t.claims[consts.ClaimExpirationTime] = min(now.Unix()+int64(t.lifespan/time.Second), t.client.expires.Unix())

	if compact, err = federation.Sign(ctx, protocolSigner{key: key}, t.typ, t.claims, t.header); err != nil {
		return "", err
	}

	alg, err := signatureAlgorithm(compact)
	if err != nil {
		return "", err
	}

	// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may sign a token, which is the list the provider publishes.
	if listed && !slices.Contains(algorithms, alg) {
		return "", errNotSupported(provider, t.supported, alg)
	}

	return compact, nil
}

func (c *Client) protocolKey(ctx context.Context, request ProtocolKeyRequest) (key *jose.JSONWebKey, err error) {
	key, err = c.config.ProtocolKeys(ctx, request)

	switch {
	case err != nil:
		return nil, errServer(fmt.Errorf("federationclient: the protocol key could not be obtained: %w", err))
	case key == nil || !key.Valid() || key.IsPublic():
		return nil, errServer(errors.New("federationclient: the protocol key is not a private key"))
	case key.Use != "" && key.Use != consts.JSONWebTokenUseSignature:
		return nil, errServer(errors.New("federationclient: the 'use' of the protocol key is not 'sig'"))
	case key.KeyOps != nil && !slices.Contains(key.KeyOps, keyOperationSign):
		return nil, errServer(errors.New("federationclient: the 'key_ops' of the protocol key does not have 'sign'"))
	}

	// MISS ASVS v5.0.0-11.2.3: a cryptographic primitive must have at least 128 bits of security. An RSA key of 2048
	// bits, which has about 112, is accepted as RFC 7518 permits it, and the minimum is not configurable.
	if err = jwkset.ValidateRSAKeySize(key); err != nil {
		return nil, errServer(fmt.Errorf("federationclient: the protocol key is not usable: %w", err))
	}

	keys, err := c.federationKeys(ctx)
	if err != nil {
		return nil, err
	}

	public, ok := key.Public().Key.(interface {
		Equal(other crypto.PublicKey) (equal bool)
	})

	if ok && slices.ContainsFunc(keys.Keys, func(other jose.JSONWebKey) bool { return public.Equal(other.Public().Key) }) {
		return nil, errServer(errors.New("federationclient: the protocol key is a Federation Entity Key"))
	}

	return key, nil
}

func (c *Client) federationKeys(ctx context.Context) (keys *jose.JSONWebKeySet, err error) {
	ctx, cancel := context.WithTimeout(ctx, signerTimeout)
	defer cancel()

	keys, err = c.config.Signer.PublicKeys(ctx)

	switch {
	case err != nil:
		return nil, errServer(fmt.Errorf("federationclient: the Federation Entity Keys could not be obtained: %w", err))
	case keys == nil:
		return nil, errServer(errors.New("federationclient: the Signer returned neither its public keys nor an error"))
	}

	return keys, nil
}

type protocolSigner struct {
	key *jose.JSONWebKey
}

func (s protocolSigner) SigningKey(_ context.Context) (key *jose.JSONWebKey, err error) {
	return s.key, nil
}

func (s protocolSigner) PublicKeys(_ context.Context) (keys *jose.JSONWebKeySet, err error) {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{s.key.Public()}}, nil
}

func signatureAlgorithm(compact string) (alg string, err error) {
	segment, _, _ := strings.Cut(compact, ".")

	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return "", errServer(fmt.Errorf("federationclient: the header of the JWT could not be decoded: %w", err))
	}

	var header struct {
		Algorithm string `json:"alg"`
	}

	if err = json.Unmarshal(raw, &header); err != nil {
		return "", errServer(fmt.Errorf("federationclient: the header of the JWT could not be decoded: %w", err))
	}

	return header.Algorithm, nil
}

func supportedValues(provider *Provider, parameter string) (values []string, listed bool, err error) {
	raw, listed := provider.Metadata[parameter]
	if !listed {
		return nil, false, nil
	}

	elements, ok := raw.([]any)

	for _, element := range elements {
		var value string

		if value, ok = element.(string); !ok {
			break
		}

		values = append(values, value)
	}

	if !ok {
		return nil, true, federation.ErrInvalidMetadata.WithDescription("The metadata parameter '%s' of the provider is not an array of strings.", parameter)
	}

	return values, true, nil
}

func errNotSupported(provider *Provider, parameter, value string) (err error) {
	return errServer(fmt.Errorf("federationclient: the provider %q does not have %q in its metadata parameter '%s'", provider.EntityID, value, parameter))
}

func errOwnExpired() (err error) {
	return federation.ErrInvalidTrustChain.WithDescription("The Trust Chain of the Relying Party is expired.").WithCause(errChainExpired)
}
