// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
)

// RegistrationRequest is what a Relying Party registers with. The zero value is refused, as it has no AuthorityHints.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
type RegistrationRequest struct {
	// Metadata is the 'openid_relying_party' metadata, each parameter with its JSON value. It is not changed. The Relying
	// Party SHOULD select it to comply with the Metadata of the Provider.
	//
	// The 'client_registration_types' are always sent as 'explicit' alone, whatever the value is here. The
	// 'token_endpoint_auth_method' is always sent, and is 'private_key_jwt', the method of ClientAssertion, when it is
	// absent here: without it an OpenID Provider registers 'client_secret_basic'. The parameters which the OpenID
	// Provider assigns are refused, which are 'client_id', 'client_secret', 'client_id_issued_at',
	// 'client_secret_expires_at', 'registration_access_token' and 'registration_client_uri', and so are a name which
	// differs from one of these eight in its case alone, and a 'jwks' with a private or symmetric key.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	Metadata map[string]any

	// Replaces is the Registration which this one replaces, as Register or Registration returned it: to renew it, to
	// change its Metadata, or because the OpenID Provider refused it with 'invalid_client'. When the Client has another
	// one which is valid by now, that is returned and no request is made. Without Replaces every valid one is returned.
	//
	// The Response identifies the Registration. One without it, or at another OpenID Provider, is refused: an application
	// which persists a Registration itself keeps all of it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
	Replaces *Registration

	// AuthorityHints are the Entity Identifiers of Immediate Superiors of the Relying Party, at least one. Each MUST lead
	// to the TrustAnchor of the Provider. More of them than the MaxAuthorityHints of Config.Chains, without the Trust
	// Anchor itself, are not followed and are refused.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	AuthorityHints []string

	// TrustMarks are the Trust Marks of the Relying Party, for an OpenID Provider which requires some. It is optional.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	TrustMarks []federation.TrustMarkEntry

	// EntityConfiguration is the Entity Configuration which the Relying Party publishes, in the JWS Compact
	// Serialization. It is the first statement of the 'trust_chain' header parameter. When it is empty it is requested
	// with the Fetcher of Config.Chains, which fails where the Relying Party does not reach its own Entity Identifier,
	// or reaches it at a special-use address which the HTTP client refuses.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	EntityConfiguration string

	// PeerTrustChain adds the TrustChain of the Provider as the 'peer_trust_chain' header parameter. It requires the
	// 'trust_chain' header parameter, without which no request is made.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	PeerTrustChain bool
}

// Register registers the Relying Party at the OpenID Provider with Explicit Registration and returns the Registration,
// which ends the one it has there with its client secret. The application calls it when Registration returns
// ErrNotRegistered, and with the former one as RegistrationRequest.Replaces to renew or change it or after an
// 'invalid_client'. It calls it inside a lock, with a context which does not end with the request of a user, and not
// for each login after an error: see the documentation of the package, which has the times.
//
// When there is a valid Registration which is not the one to replace it is returned and no request is made, whatever
// the Metadata is, unless the last call which would have replaced it was ErrMayBeRegistered.
//
// The provider is treated as that of RequestObject. Its TrustAnchor is the one which the Relying Party selects, and
// each of the AuthorityHints leads to it. Its 'client_registration_types_supported' MUST have 'explicit'.
//
// # Errors
//
// An error which is ErrMayBeRegistered says that the OpenID Provider may have registered the Relying Party, and every
// other one that this call did not. An error response has a federation.EndpointError with its status code and error
// code:
//
//   - 'invalid_client_metadata', 'invalid_redirect_uri' and 'invalid_metadata' are an ErrInvalidMetadata, and
//     'invalid_trust_chain' and 'invalid_trust_anchor' are the Error of that code.
//   - Every other one is an ErrTemporarilyUnavailable, also when it is final, and so are no answer and a superior which
//     does not answer.
//   - A response which is refused is an ErrInvalidTrustChain, an ErrInvalidTrustAnchor or an ErrInvalidMetadata.
//   - A RegistrationRequest which is not valid, and a Storage which can not be read, are an ErrServerError.
//   - A provider which is expired is an ErrInvalidTrustChain, as for Registration, and not ErrNotRegistered.
//   - An OpenID Provider which is not resolved is the error of ChainResolver.Resolve, and a context which ends its own.
//
// No error has the client secret. The text of the Error method has what the OpenID Provider sent and tells about the
// network of the Relying Party. It is for a log, and MUST NOT be shown to a user.
//
// # Request
//
// Before the request the OpenID Provider is resolved again to the TrustAnchor, and the Relying Party through each of
// its AuthorityHints, both without the StatementCache. No request is made when one of them does not lead there or the
// superiors do not permit the metadata. The Client keeps the Provider it has.
//
// The request is an Entity Configuration which the Config.Signer signs for the OpenID Provider. It expires with the
// Trust Chain of the OpenID Provider or after 24 hours, whichever is earlier, and the registration with it. Its
// 'trust_chain' header parameter has the Entity Configuration which the Relying Party publishes. That is optional: when
// it can not be had or names none of the AuthorityHints, the request is sent without and Config.OnError gets the
// reason.
//
// It is one HTTP POST request, without a redirect or a retry, of at most 30 seconds. The hooks and the Transport of
// Config.HTTPClient get the response with the client secret, and MUST NOT record its body.
//
// # Response
//
// The response is refused unless it passes every check of Section 12.2.5. It is signed with a key which the superior of
// the OpenID Provider publishes, and is not that of the former Registration. It has the TrustAnchor of the provider
// when the request had a 'trust_chain', and one of Config.Chains otherwise. Its 'iat' is in the future by no more than
// the ClockSkew of Config.Chains. A 'jwks' Claim which is not that of the request is accepted, and Config.OnError is
// told.
//
// The metadata policies of the superiors of the Relying Party are applied to its metadata: a value which a policy
// refuses or changes is an ErrInvalidMetadata which names the metadata parameter. An OpenID Provider is permitted to
// change the metadata, and these are accepted although a policy alone would refuse some of them:
//
//   - A metadata parameter which the response does not have, also when it is 'essential'.
//   - An array or a 'scope' which lacks values of the metadata which the policies resulted in.
//   - The default value of a metadata parameter which that metadata does not have.
//
// # Concurrent calls
//
// Calls for one OpenID Provider do not run at once in one Client. A call with the same RegistrationRequest and Trust
// Anchor as the one in progress shares its result, and another one follows it, with another 'iat' Claim, for which it
// waits up to a second. A registration goes on and is stored when the context of the caller ends.
//
// Instances which share a Storage do not know of each other, so that they need the lock: each reads the Storage again
// inside it. A Registration which can not be stored is returned, and is kept in memory, at most 1024 of them, until it
// is stored, which one call of Registration or Register in 30 seconds tries. Meanwhile each instance ends the one of
// the other. Registration is called outside the lock, so that what it stores can replace the Registration which
// another instance stored since it read the Storage: the OpenID Provider refuses that one with an 'invalid_client',
// and the application registers with it as the RegistrationRequest.Replaces.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (c *Client) Register(ctx context.Context, provider *Provider, request RegistrationRequest) (registration *Registration, err error) {
	if provider, err = c.current(ctx, provider); err != nil {
		return nil, err
	}

	e, err := c.enrollment(provider, request)
	if err != nil {
		return nil, err
	}

	for {
		if ctx.Err() != nil {
			return nil, errContext(ctx)
		}

		shared := c.enlist(ctx, e)

		if err = c.await(ctx, shared, e); err != nil {
			return nil, err
		}

		switch {
		case shared.identity != e.identity:
			continue
		case shared.err != nil:
			return nil, shared.err
		default:
			return shared.registration.clone(), nil
		}
	}
}

type enrollment struct {
	provider      *Provider
	configuration string
	peer          bool
	identity      string
	replaces      string
	restoring     bool

	former    *Registration
	endpoint  string
	request   *federation.EntityStatement
	jwks      json.RawMessage
	chains    []*federation.TrustChain
	unchained string
	chained   bool

	waiting      int
	done         chan struct{}
	registration *Registration
	err          error
	lost         []error
}

func (c *Client) enlist(ctx context.Context, e *enrollment) (shared *enrollment) {
	// ASVS v5.0.0-15.4.1: state shared between threads must be accessed under a lock.
	c.mu.Lock()
	defer c.mu.Unlock()

	shared, ok := c.enrolling[e.provider.EntityID]
	if !ok {
		shared = e

		c.enrolling[e.provider.EntityID] = e

		go c.enroll(context.WithoutCancel(ctx), e)
	}

	if shared.identity == e.identity && !e.restoring {
		shared.waiting++
	}

	return shared
}

func (c *Client) await(ctx context.Context, shared, e *enrollment) (err error) {
	select {
	case <-shared.done:
		return nil
	case <-ctx.Done():
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	select {
	case <-shared.done:
		return nil
	default:
	}

	if shared.identity == e.identity {
		shared.waiting--
	}

	if shared.restoring {
		return errContext(ctx)
	}

	return mayBeRegistered(errContext(ctx))
}

func (c *Client) enrollment(provider *Provider, request RegistrationRequest) (e *enrollment, err error) {
	if len(request.AuthorityHints) == 0 {
		return nil, errServer(errors.New("federationclient: the registration request has no AuthorityHints"))
	}

	e = &enrollment{
		provider:      provider,
		configuration: request.EntityConfiguration,
		peer:          request.PeerTrustChain,
		done:          make(chan struct{}),
	}

	if replaced := request.Replaces; replaced != nil {
		if replaced.Response == "" || replaced.Provider != provider.EntityID {
			return nil, errServer(errors.New("federationclient: the Replaces of the registration request has no Response or is not a registration at the provider"))
		}

		e.replaces = replaced.Response
	}

	metadata, err := registrationMetadata(request.Metadata)
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, so the request names the one provider it
	// is for.
	e.request = &federation.EntityStatement{
		Issuer:         c.config.EntityID,
		Subject:        c.config.EntityID,
		Audience:       []string{provider.EntityID},
		AuthorityHints: slices.Clone(request.AuthorityHints),
		TrustMarks:     slices.Clone(request.TrustMarks),
		Metadata:       federation.Metadata{federation.EntityTypeOpenIDRelyingParty: metadata},
	}

	identity, err := json.Marshal([]any{provider.TrustAnchor, metadata, e.request.AuthorityHints, e.request.TrustMarks, e.configuration, e.peer, e.replaces})
	if err != nil {
		return nil, errServer(fmt.Errorf("federationclient: the registration request could not be encoded: %w", err))
	}

	e.identity = string(identity)

	return e, nil
}

func registrationEndpoint(provider *Provider) (endpoint string, err error) {
	types, _, err := supportedValues(provider, consts.DiscoveryClientRegistrationTypesSupported)

	switch {
	case err != nil:
		return "", err
	case !slices.Contains(types, registrationTypeExplicit):
		return "", errNotSupported(provider, consts.DiscoveryClientRegistrationTypesSupported, registrationTypeExplicit)
	}

	endpoint, _ = provider.Metadata[consts.DiscoveryFederationRegistrationEndpoint].(string)

	u, err := url.Parse(endpoint)
	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL schemes are permitted and TLS must be used, so the endpoint must
	// be an https URL without userinfo or a fragment.
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
		return "", federation.ErrInvalidMetadata.WithDescription("The provider has no valid '%s'.", consts.DiscoveryFederationRegistrationEndpoint)
	}

	return endpoint, nil
}

func registrationMetadata(given map[string]any) (metadata map[string]any, err error) {
	raw, err := json.Marshal(given)
	if err != nil {
		return nil, errServer(fmt.Errorf("federationclient: the metadata of the registration request could not be encoded: %w", err))
	}

	decoded, err := decodeJSON(raw)
	if err != nil {
		return nil, errServer(fmt.Errorf("federationclient: the metadata of the registration request could not be encoded: %w", err))
	}

	if metadata, _ = decoded.(map[string]any); metadata == nil {
		metadata = map[string]any{}
	}

	set := []string{parameterRegistrationTypes, consts.ClientMetadataTokenEndpointAuthMethod}

	for name := range metadata {
		same := func(other string) bool { return strings.EqualFold(other, name) }

		// ASVS v5.0.0-15.3.3: only permitted fields may be set, so parameters which the provider assigns, and case
		// variants of the known ones, are refused.
		if slices.ContainsFunc(assignedParameters, same) || (!slices.Contains(set, name) && slices.ContainsFunc(set, same)) {
			return nil, errServer(fmt.Errorf("federationclient: the metadata parameter %q is not permitted in a registration request", name))
		}
	}

	// ASVS v5.0.0-14.2.3: sensitive data must not be sent to other parties, so a jwks with a private or symmetric key
	// is never sent.
	if hasSecretKey(metadata[consts.ClientMetadataJSONWebKeys]) {
		return nil, errServer(errors.New("federationclient: the 'jwks' of the metadata of the registration request has a private or symmetric key"))
	}

	metadata[parameterRegistrationTypes] = []any{registrationTypeExplicit}

	if _, ok := metadata[consts.ClientMetadataTokenEndpointAuthMethod]; !ok {
		metadata[consts.ClientMetadataTokenEndpointAuthMethod] = consts.ClientAuthMethodPrivateKeyJWT
	}

	return metadata, nil
}

func hasSecretKey(jwks any) (has bool) {
	set, _ := jwks.(map[string]any)
	keys, _ := set["keys"].([]any)

	return slices.ContainsFunc(keys, func(key any) bool {
		members, _ := key.(map[string]any)

		return slices.ContainsFunc(secretKeyMembers, func(name string) bool {
			_, ok := members[name]

			return ok
		})
	})
}

func (c *Client) enroll(ctx context.Context, e *enrollment) {
	defer func() {
		// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic of supplied code becomes an
		// error.
		if recovered := recover(); recovered != nil {
			e.registration, e.err = nil, mayBeRegistered(errServer(fmt.Errorf("federationclient: the registration panicked: %v", recovered)))
		}

		c.finish(e)

		for _, err := range e.lost {
			c.report(ctx, err)
		}
	}()

	e.registration, e.err = c.register(ctx, e)
}

func (c *Client) finish(e *enrollment) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.enrolling, e.provider.EntityID)

	if e.former != nil && errors.Is(e.err, ErrMayBeRegistered) {
		c.doubt(e.former)
	}

	if e.err != nil && e.waiting == 0 {
		e.lost = append(e.lost, e.err)
	}

	close(e.done)
}

func (c *Client) register(ctx context.Context, e *enrollment) (registration *Registration, err error) {
	s, err := c.standing(ctx, e.provider.EntityID)
	if err != nil {
		return nil, err
	}

	if e.former = s.registration; e.restoring || (e.former != nil && !s.doubtful && e.former.Response != e.replaces) {
		switch {
		case !s.unstored || s.resting:
		case s.unread != nil:
			c.retry(ctx, e.former)

			e.lost = append(e.lost, s.unread)
		default:
			c.retry(ctx, e.former)
			c.store(ctx, e, e.former)
		}

		return e.former, nil
	}

	if s.unread != nil {
		return nil, s.unread
	}

	request, err := recovered("registration request", func() (string, error) {
		if err := c.refresh(ctx, e); err != nil {
			return "", err
		}

		return c.prepare(ctx, e)
	})
	if err != nil {
		return nil, err
	}

	response, err := c.post(ctx, e, request)
	if err != nil {
		return nil, err
	}

	if registration, err = c.accept(ctx, e, response); err != nil {
		return nil, mayBeRegistered(err)
	}

	c.keep(ctx, registration, s.stored)
	c.store(ctx, e, registration)

	return registration, nil
}

// refresh resolves the OpenID Provider again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
func (c *Client) refresh(ctx context.Context, e *enrollment) (err error) {
	chain, err := c.config.Chains.Resolve(ctx, e.provider.EntityID, federation.WithFreshStatements(), federation.WithTrustAnchors(e.provider.TrustAnchor), federation.WithClock(c.provided(ctx)))
	if err != nil {
		return fmt.Errorf("federationclient: the provider was not resolved again to the Trust Anchor %q: %w", e.provider.TrustAnchor, err)
	}

	provider, err := c.provider(ctx, chain)
	if err != nil {
		return err
	}

	e.provider = provider
	e.endpoint, err = registrationEndpoint(provider)

	return err
}

func (c *Client) store(ctx context.Context, e *enrollment, registration *Registration) {
	ctx, cancel := context.WithTimeout(ctx, storageTimeout)
	defer cancel()

	if _, err := recovered("storage", func() (any, error) {
		return nil, c.config.Storage.SetRegistration(ctx, c.registrationKey(registration.Provider), registration.clone())
	}); err != nil {
		e.lost = append(e.lost, errServer(fmt.Errorf("federationclient: the registration at the provider %q could not be stored: %w", registration.Provider, err)))

		return
	}

	c.release(registration)
}

// prepare returns the request, after every check which can be made before it is sent.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
func (c *Client) prepare(ctx context.Context, e *enrollment) (request string, err error) {
	if e.request.JWKS, err = c.federationKeys(ctx); err != nil {
		return "", err
	}

	issued := c.issue(ctx, e.provider.EntityID)

	e.request.IssuedAt = issued.Unix()
	e.request.ExpiresAt = earliest(issued.Add(registrationLifespan), e.provider.ExpiresAt).Unix()

	if e.unchained, err = c.signRequest(ctx, e.request, nil); err != nil {
		return "", err
	}

	if e.chains, err = c.config.Chains.ResolveAll(ctx, c.config.EntityID, federation.WithRegistrationRequest(e.unchained), federation.WithFreshStatements(), federation.WithTrustAnchors(e.provider.TrustAnchor), federation.WithClock(c.provided(ctx))); err != nil {
		return "", fmt.Errorf("federationclient: the Relying Party was not resolved to the Trust Anchor %q: %w", e.provider.TrustAnchor, err)
	}

	for _, hint := range e.request.AuthorityHints {
		if !slices.ContainsFunc(e.chains, func(chain *federation.TrustChain) bool { return superiorOf(chain) == hint }) {
			return "", c.misled(ctx, e, hint)
		}
	}

	if _, ok := e.chains[0].Metadata[federation.EntityTypeOpenIDRelyingParty]; !ok {
		return "", federation.ErrInvalidMetadata.WithDescription("The superiors of the Relying Party do not allow the Entity Type '%s'.", federation.EntityTypeOpenIDRelyingParty)
	}

	e.jwks, _ = e.chains[0].Statements[0].RawClaim(consts.ClientMetadataJSONWebKeys)

	own, err := c.ownChain(ctx, e)

	switch {
	case err == nil:
		parts := &federation.StatementSigning{TrustChain: own}

		if e.peer {
			parts.PeerTrustChain = e.provider.TrustChain
		}

		if request, err = c.signRequest(ctx, e.request, parts); err != nil {
			return "", err
		}

		e.chained = true
	case e.peer:
		return "", fmt.Errorf("federationclient: the PeerTrustChain requires a Trust Chain of the Relying Party: %w", err)
	default:
		request = e.unchained
		e.lost = append(e.lost, fmt.Errorf("federationclient: the registration request for the provider %q has no Trust Chain of the Relying Party: %w", e.provider.EntityID, err))
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period, so no request is made with an expired
	// Trust Chain.
	if c.expired(ctx, e.provider.ExpiresAt) {
		return "", errExpired()
	}

	return request, nil
}

// issue returns the time of a request, which is another second than that of the last one for the OpenID Provider.
func (c *Client) issue(ctx context.Context, provider string) (issued time.Time) {
	c.mu.Lock()
	last := c.issued[provider]
	c.mu.Unlock()

	if wait := time.Unix(last+1, 0).Sub(c.now(ctx)); wait > 0 && wait <= time.Second {
		time.Sleep(wait)
	}

	issued = c.now(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()

	maps.DeleteFunc(c.issued, func(_ string, at int64) bool { return at < issued.Unix()-1 })

	c.issued[provider] = issued.Unix()

	return issued
}

func (c *Client) misled(ctx context.Context, e *enrollment, hint string) (err error) {
	statement := *e.request
	statement.AuthorityHints = []string{hint}

	request, err := c.signRequest(ctx, &statement, nil)
	if err != nil {
		return err
	}

	refusal := federation.ErrInvalidTrustChain

	if _, err = c.config.Chains.Resolve(ctx, c.config.EntityID, federation.WithRegistrationRequest(request), federation.WithFreshStatements(), federation.WithTrustAnchors(e.provider.TrustAnchor), federation.WithClock(c.provided(ctx))); err != nil && !isFinal(err) {
		refusal = federation.ErrTemporarilyUnavailable
	}

	cause := fmt.Errorf("federationclient: there is no valid Trust Chain through %q to %q", hint, e.provider.TrustAnchor)

	if err != nil {
		cause = fmt.Errorf("%w: %w", cause, err)
	}

	return refusal.WithDescription("An authority hint of the registration request was not found to lead to the Trust Anchor of the provider.").WithCause(cause)
}

func (c *Client) signRequest(ctx context.Context, statement *federation.EntityStatement, parts *federation.StatementSigning) (request string, err error) {
	ctx, cancel := context.WithTimeout(ctx, signerTimeout)
	defer cancel()

	return federation.SignEntityStatement(ctx, c.config.Signer, statement, federation.KindExplicitRegistrationRequest, parts, c.options(ctx))
}

// ownChain returns a Trust Chain which begins with the Entity Configuration that the Relying Party publishes, as the
// 'trust_chain' header parameter does not have the request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (c *Client) ownChain(ctx context.Context, e *enrollment) (raw []string, err error) {
	configuration := e.configuration

	if configuration == "" {
		within, cancel := context.WithTimeout(ctx, configurationTimeout)
		defer cancel()

		if configuration, err = c.config.Chains.EntityConfiguration(within, c.config.EntityID); err != nil {
			return nil, err
		}
	}

	for _, chain := range e.chains {
		raw = append([]string{configuration}, chain.Raw()[1:]...)

		own, refusal := c.config.Chains.ValidateTrustChain(raw, federation.WithTrustAnchors(e.provider.TrustAnchor), federation.WithClock(c.provided(ctx)))

		switch {
		case refusal == nil && !c.expired(ctx, own.ExpiresAt):
			return raw, nil
		case refusal == nil:
			refusal = federation.ErrInvalidTrustChain.WithDescription("The Entity Configuration of the Relying Party is expired.")
		}

		err = failureOf(err, refusal)
	}

	return nil, err
}

func (c *Client) post(ctx context.Context, e *enrollment, body string) (compact string, err error) {
	// ASVS v5.0.0-15.2.2: a slow dependency must not exhaust resources, so the request has a timeout.
	ctx, cancel := context.WithTimeout(ctx, registrationTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, strings.NewReader(body))
	if err != nil {
		return "", federation.ErrInvalidMetadata.WithDescription("The provider has no valid '%s'.", consts.DiscoveryFederationRegistrationEndpoint).WithCause(err)
	}

	request.Header.Set(consts.HeaderContentType, federation.MediaTypeEntityStatement)
	request.Header.Set(consts.HeaderAccept, federation.MediaTypeExplicitRegistrationResponse)

	// ASVS v5.0.0-15.3.2: a backend call must not follow redirects unless that is intended, so the request is sent once
	// and follows none.
	response, err := httpguard.SingleAttempt(c.config.HTTPClient).Do(request)
	if response != nil {
		defer response.Body.Close()
	}

	// The provider answered, with more than the HTTP client permits.
	if errors.Is(err, resilient.ErrBodyTooLarge) {
		return "", mayBeRegistered(errResponse("The response is larger than is permitted.").WithCause(err))
	}

	if err != nil {
		return "", errNoAnswer(err)
	}

	if response.StatusCode != http.StatusOK {
		return "", registrationRefusal(response)
	}

	// ASVS v5.0.0-9.2.2: a token must be of the expected type, so another content type than that of a registration
	// response is refused.
	if mediaType, _, _ := mime.ParseMediaType(response.Header.Get(consts.HeaderContentType)); mediaType != federation.MediaTypeExplicitRegistrationResponse {
		return "", mayBeRegistered(errResponse("The response does not have the content type of an Explicit Registration response."))
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most 1 MiB of the response is read.
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxRegistrationResponseBytes+1))

	switch {
	case errors.Is(err, resilient.ErrBodyTooLarge):
		return "", mayBeRegistered(errResponse("The response is larger than is permitted.").WithCause(err))
	case err != nil:
		return "", errNoAnswer(err)
	case len(raw) > maxRegistrationResponseBytes:
		return "", mayBeRegistered(errResponse("The response is larger than is permitted."))
	}

	return string(raw), nil
}

// registrationRefusal returns the error for an error response, which is not signed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.4
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.2
func registrationRefusal(response *http.Response) (err error) {
	code, description := readRefusal(response)

	var cause error = &federation.EndpointError{Code: code, Status: response.StatusCode}

	local := federation.ErrTemporarilyUnavailable.WithDescription("The provider did not register the Relying Party.")

	if description != "" {
		cause = fmt.Errorf("%w: %s", cause, description)
	}

	uncertain := response.StatusCode < http.StatusMultipleChoices || response.StatusCode >= http.StatusInternalServerError

	switch code {
	case "invalid_client_metadata", "invalid_redirect_uri", federation.ErrInvalidMetadata.Code:
		local = federation.ErrInvalidMetadata.WithDescription("The provider did not accept the metadata of the Relying Party.")
	case federation.ErrInvalidTrustChain.Code:
		local = federation.ErrInvalidTrustChain.WithDescription("The provider did not accept the Trust Chain of the Relying Party.")
	case federation.ErrInvalidTrustAnchor.Code:
		local = federation.ErrInvalidTrustAnchor.WithDescription("The provider did not accept the Trust Anchor of the Relying Party.")
	}

	if uncertain {
		return mayBeRegistered(federation.ErrTemporarilyUnavailable.WithDescription("The provider was not able to answer the registration request.").WithCause(cause))
	}

	return local.WithCause(cause)
}

func readRefusal(response *http.Response) (code, description string) {
	if mediaType, _, _ := mime.ParseMediaType(response.Header.Get(consts.HeaderContentType)); mediaType != mediaTypeJSON {
		return "", ""
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most 4096 bytes of an error response are read.
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxRegistrationErrorBytes+1))
	if err != nil || len(raw) > maxRegistrationErrorBytes {
		return "", ""
	}

	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}

	if json.Unmarshal(raw, &body) != nil {
		return "", ""
	}

	// See: https://www.rfc-editor.org/rfc/rfc6749#section-5.2
	// ASVS v5.0.0-1.3.3, v5.0.0-16.4.1: untrusted text must be limited to safe characters and trimmed before it reaches
	// an error or a log, so only a short visible ASCII code is kept.
	if isVisible(body.Error) && len(body.Error) <= maxErrorCodeBytes && !strings.ContainsAny(body.Error, `"\`) {
		code = body.Error
	}

	if body.Description != "" {
		// ASVS v5.0.0-1.3.3, v5.0.0-16.4.1: data which can be logged must be encoded to prevent log injection, so the
		// description is cut and quoted as ASCII.
		description = strconv.QuoteToASCII(body.Description[:min(len(body.Description), maxErrorDescriptionBytes)])
	}

	return code, description
}

func errNoAnswer(cause error) (err error) {
	return mayBeRegistered(federation.ErrTemporarilyUnavailable.WithDescription("The provider did not answer the registration request.").WithCause(cause))
}

func mayBeRegistered(err error) (marked error) {
	e, ok := errors.AsType[*federation.Error](err)
	if !ok {
		return fmt.Errorf("%w: %w", ErrMayBeRegistered, err)
	}

	if cause := e.Unwrap(); cause != nil {
		return e.WithCause(fmt.Errorf("%w: %w", ErrMayBeRegistered, cause))
	}

	return e.WithCause(ErrMayBeRegistered)
}

func decodeJSON(raw []byte) (value any, err error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(&value); err != nil {
		return nil, err
	}

	return value, nil
}
