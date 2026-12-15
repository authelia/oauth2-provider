// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/clone"
	"authelia.com/provider/oauth2/internal/consts"
)

// Registration is the client registration which an OpenID Provider made for the Relying Party with Explicit
// Registration. The caller owns it: a change of it changes nothing which the Client keeps.
//
// The ClientSecret, the RegistrationAccessToken and the Response are credentials. The fmt package and a handler of
// log/slog print none of them for a Registration or a pointer to one. Every other encoding, such as that of
// encoding/json, has them, also when log/slog encodes another value which contains a Registration. The fmt package
// calls no method of a value in an unexported field: an application which prints its own type with a Registration in
// such a field prints the credentials.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
type Registration struct {
	// Provider is the Entity Identifier of the OpenID Provider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	Provider string `json:"provider"`

	// TrustAnchor is the Entity Identifier of the Trust Anchor which the OpenID Provider selected.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	TrustAnchor string `json:"trust_anchor"`

	// ClientID is the Client ID which the OpenID Provider assigned. It is permitted to be another one than the Entity
	// Identifier of the Relying Party, and is the 'client_id' of every request to the OpenID Provider.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	ClientID string `json:"client_id"`

	// ClientSecret is the client secret, and is empty when the OpenID Provider assigned none. The client_secret_basic
	// method encodes the ClientID and the ClientSecret as application/x-www-form-urlencoded before it joins them with a
	// colon, without which the colon of an Entity Identifier ends the Client ID.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	// See: https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
	ClientSecret string `json:"client_secret,omitempty"`

	// RegistrationAccessToken is the 'registration_access_token', and is empty when the OpenID Provider assigned none,
	// as it SHOULD NOT.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`

	// Metadata is the 'openid_relying_party' metadata which the OpenID Provider registered, without the 'client_secret'
	// and the 'registration_access_token'. The OpenID Provider is permitted to change what was requested and to omit
	// what it does not understand: the Relying Party checks that it can work with the result. A number is a
	// [json.Number].
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Metadata map[string]any `json:"metadata"`

	// ExpiresAt is the earliest of the expiration time of the Response, that of the TrustChain and the
	// 'client_secret_expires_at'. The Registration MUST NOT be used at or after this time. The OpenID Provider is
	// permitted to end it earlier.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	ExpiresAt time.Time `json:"expires_at"`

	// TrustChain is the Trust Chain of the OpenID Provider which was used for the registration.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
	TrustChain []string `json:"trust_chain"`

	// Response is the Explicit Registration response in the JWS Compact Serialization, as the OpenID Provider signed it.
	// It has the credentials. The Client reads a Registration which it is given from this and the TrustChain alone.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	Response string `json:"response"`
}

// Format implements [fmt.Formatter], without the credentials for every verb.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
func (r Registration) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "federationclient.Registration{Provider:%q ClientID:%q TrustAnchor:%q ExpiresAt:%s [redacted]}", r.Provider, r.ClientID, r.TrustAnchor, r.ExpiresAt.Format(time.RFC3339))
}

// LogValue implements [slog.LogValuer], without the credentials.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
func (r Registration) LogValue() (value slog.Value) {
	return slog.GroupValue(
		slog.String("provider", r.Provider),
		slog.String("client_id", r.ClientID),
		slog.String("trust_anchor", r.TrustAnchor),
		slog.Time("expires_at", r.ExpiresAt),
	)
}

// Registration returns the Registration which Register made last for the OpenID Provider, or ErrNotRegistered when
// there is none or it is expired: the application then calls Register. It calls this before each interaction with the
// OpenID Provider and does not keep the result, as another instance can replace it. No request is made.
//
// There is one for each OpenID Provider, whichever Trust Anchor the provider was resolved to. It can be one which the
// OpenID Provider no longer has, such as after an ErrMayBeRegistered, and which it then refuses with 'invalid_client'.
//
// The provider is treated as that of RequestObject: one which is expired is an ErrInvalidTrustChain and not
// ErrNotRegistered. What the Storage returns is validated again, the metadata policies excepted, and is
// ErrNotRegistered when it is refused, such as with a Trust Anchor which is no longer of Config.Chains. One which
// Register could not store is returned from the memory of the Client, unless another instance has stored one since,
// and one call in 30 seconds stores it again after it returned. The error is an ErrServerError when the Storage can
// not be read.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (c *Client) Registration(ctx context.Context, provider *Provider) (registration *Registration, err error) {
	if provider, err = c.current(ctx, provider); err != nil {
		return nil, err
	}

	s, err := c.standing(ctx, provider.EntityID)

	switch {
	case ctx.Err() != nil:
		return nil, errContext(ctx)
	case err != nil:
		return nil, err
	case s.registration == nil:
		return nil, ErrNotRegistered
	case s.unstored && !s.resting:
		c.enlist(ctx, &enrollment{provider: provider, identity: "restore", restoring: true, done: make(chan struct{})})
	}

	return s.registration, nil
}

type standing struct {
	registration *Registration
	doubtful     bool
	unstored     bool
	resting      bool
	stored       string
	unread       error
}

type retained struct {
	unstored *Registration
	tried    time.Time
	over     string
	doubtful string
}

func (r *retained) clone() (cloned *retained) {
	c := *r

	return &c
}

func (c *Client) standing(ctx context.Context, id string) (s *standing, err error) {
	// What is retained is read first, as it is released after the registration was stored.
	kept, ok := c.retained.get(id)
	if !ok {
		kept = &retained{}
	}

	registration, err := c.storedRegistration(ctx, id)

	s = &standing{registration: registration}

	if registration != nil {
		s.stored = registration.Response
	}

	if unstored := kept.unstored; unstored != nil {
		switch {
		case c.expired(ctx, unstored.ExpiresAt) || (registration != nil && s.stored != kept.over):
			c.release(unstored)
		default:
			s.registration, s.unstored, s.resting = unstored.clone(), true, isResting(kept.tried, c.now(ctx))
		}
	}

	if err != nil && !errors.Is(err, ErrNotRegistered) {
		if !s.unstored {
			return nil, err
		}

		s.unread = err
	}

	s.doubtful = s.registration != nil && s.registration.Response == kept.doubtful

	return s, nil
}

// The callers of keep hold the enrollment of the OpenID Provider, so that only release runs at the same time.
func (c *Client) keep(ctx context.Context, registration *Registration, over string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.retained.set(registration.Provider, &retained{unstored: registration.clone(), tried: c.now(ctx), over: over})
}

// retry begins the rest after which what is retained is stored again.
func (c *Client) retry(ctx context.Context, registration *Registration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	kept, ok := c.retained.get(registration.Provider)
	if !ok || kept.unstored == nil || kept.unstored.Response != registration.Response {
		return
	}

	kept.tried = c.now(ctx)

	c.retained.set(registration.Provider, kept)
}

func (c *Client) release(registration *Registration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	kept, ok := c.retained.get(registration.Provider)
	if !ok || kept.unstored == nil || kept.unstored.Response != registration.Response {
		return
	}

	if kept.unstored, kept.tried, kept.over = nil, (time.Time{}), ""; kept.doubtful == "" {
		c.retained.remove(registration.Provider)
	} else {
		c.retained.set(registration.Provider, kept)
	}
}

// The caller of doubt holds c.mu.
func (c *Client) doubt(former *Registration) {
	kept, ok := c.retained.get(former.Provider)
	if !ok {
		kept = &retained{}
	}

	kept.doubtful = former.Response

	c.retained.set(former.Provider, kept)
}

func (c *Client) storedRegistration(ctx context.Context, id string) (registration *Registration, err error) {
	ctx, cancel := context.WithTimeout(ctx, storageTimeout)
	defer cancel()

	entry, err := recovered("storage", func() (*Registration, error) { return c.config.Storage.GetRegistration(ctx, c.registrationKey(id)) })

	switch {
	case errors.Is(err, ErrNotRegistered):
		return nil, ErrNotRegistered
	case err != nil:
		return nil, errServer(fmt.Errorf("federationclient: the registration could not be read from the storage: %w", err))
	case entry == nil:
		return nil, errServer(errors.New("federationclient: the storage returned neither a registration nor an error"))
	}

	if registration, _, err = c.read(ctx, id, entry.TrustChain, entry.Response); err != nil {
		return nil, ErrNotRegistered
	}

	return registration, nil
}

func (c *Client) registrationKey(id string) (key string) {
	return hashKey("registration", c.config.EntityID, id)
}

// read validates what needs neither a request nor what was requested.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
func (c *Client) read(ctx context.Context, id string, trustChain []string, response string) (registration *Registration, statement *federation.EntityStatement, err error) {
	anchors := c.config.Chains.TrustAnchors()

	chain, err := c.chain(ctx, &target{id: id, anchors: anchors}, trustChain)
	if err != nil {
		return nil, nil, err
	}

	// The expiration time is compared without the ClockSkew below.
	if statement, err = federation.ParseEntityStatement(response, federation.KindExplicitRegistrationResponse, c.options(ctx)); err != nil {
		return nil, nil, err
	}

	// Step 1.
	if statement.Issuer != id {
		return nil, nil, errResponse("The Claim 'iss' of the response is not the Entity Identifier of the provider.")
	}

	if err = c.vouched(statement, chain); err != nil {
		return nil, nil, errResponse("The response is not signed with a key which the superior of the provider published in the Trust Chain of the provider.").WithCause(err)
	}

	// Step 2. The Claims 'aud' and 'sub' are the same.
	if statement.Audience[0] != c.config.EntityID {
		return nil, nil, errResponse("The Claim 'aud' of the response is not the Entity Identifier of the Relying Party.")
	}

	// Step 3.
	if !slices.Contains(anchors, statement.TrustAnchor) {
		return nil, nil, federation.ErrInvalidTrustAnchor.WithDescription("The Claim 'trust_anchor' of the response is not a Trust Anchor of the Relying Party.")
	}

	registration = &Registration{
		Provider:    id,
		TrustAnchor: statement.TrustAnchor,
		Metadata:    clone.Map(statement.Metadata[federation.EntityTypeOpenIDRelyingParty]),
		ExpiresAt:   earliest(time.Unix(statement.ExpiresAt, 0), chain.ExpiresAt),
		TrustChain:  chain.Raw(),
		Response:    response,
	}

	if err = registration.credentials(); err != nil {
		return nil, nil, err
	}

	if c.expired(ctx, registration.ExpiresAt) {
		return nil, nil, errRegistrationExpired()
	}

	return registration, statement, nil
}

// vouched verifies the response with the Federation Entity Keys of the OpenID Provider which its superior published.
// An OpenID Provider which is a Trust Anchor has no superior: the key is one which it publishes and which is
// configured for it, as for an Entity Statement which a Trust Anchor issued.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
func (c *Client) vouched(statement *federation.EntityStatement, chain *federation.TrustChain) (err error) {
	if len(chain.Statements) > 1 {
		return statement.VerifySignature(chain.Statements[1].JWKS)
	}

	if err = statement.VerifySignature(chain.Statements[0].JWKS); err != nil {
		return err
	}

	return statement.VerifySignature(c.config.Chains.TrustAnchorKeys(chain.TrustAnchor))
}

func (r *Registration) credentials() (err error) {
	for _, credential := range []struct {
		name     string
		value    *string
		required bool
		kept     bool
	}{
		{consts.ClientRegistrationResponseClientID, &r.ClientID, true, true},
		{consts.ClientRegistrationResponseClientSecret, &r.ClientSecret, false, false},
		{consts.ClientRegistrationResponseRegistrationAccessToken, &r.RegistrationAccessToken, false, false},
	} {
		raw, ok := r.Metadata[credential.name]
		if !ok && !credential.required {
			continue
		}

		if *credential.value, ok = raw.(string); !ok || !isVisible(*credential.value) {
			return federation.ErrInvalidMetadata.WithDescription("The response has no valid '%s' in its '%s' metadata.", credential.name, federation.EntityTypeOpenIDRelyingParty)
		}

		if !credential.kept {
			delete(r.Metadata, credential.name)
		}
	}

	raw, ok := r.Metadata[consts.ClientRegistrationResponseClientSecretExpiresAt]
	if !ok || r.ClientSecret == "" {
		return nil
	}

	number, _ := raw.(json.Number)

	seconds, err := number.Int64()
	if err != nil || seconds < 0 {
		return federation.ErrInvalidMetadata.WithDescription("The '%s' of the response is not a number of seconds.", consts.ClientRegistrationResponseClientSecretExpiresAt)
	}

	// The value 0 is a secret which does not expire.
	if seconds != 0 {
		r.ExpiresAt = earliest(r.ExpiresAt, time.Unix(seconds, 0))
	}

	return nil
}

// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.1
func isVisible(value string) (visible bool) {
	return value != "" && !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' })
}

func (r *Registration) clone() (cloned *Registration) {
	c := *r

	c.TrustChain = slices.Clone(r.TrustChain)
	c.Metadata = clone.Map(r.Metadata)

	return &c
}

// accept validates the response to the request which was sent.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
func (c *Client) accept(ctx context.Context, e *enrollment, response string) (registration *Registration, err error) {
	registration, statement, err := c.read(ctx, e.provider.EntityID, e.provider.TrustChain, response)
	if err != nil {
		return nil, err
	}

	// Step 3.
	if e.chained && statement.TrustAnchor != e.provider.TrustAnchor {
		return nil, federation.ErrInvalidTrustAnchor.WithDescription("The Claim 'trust_anchor' of the response is not the Trust Anchor of the Trust Chain of the request.")
	}

	if e.former != nil && response == e.former.Response {
		return nil, errResponse("The response is that of an earlier registration.")
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	if raw, ok := statement.RawClaim(consts.ClientMetadataJSONWebKeys); ok && !isSameJSON(raw, e.jwks) {
		e.lost = append(e.lost, fmt.Errorf("federationclient: the Claim 'jwks' of the response of the provider %q is not that of the request", e.provider.EntityID))
	}

	// Step 4.
	hint := statement.AuthorityHints[0]

	if !slices.Contains(e.request.AuthorityHints, hint) {
		return nil, errResponse("The Claim 'authority_hints' of the response is not one of the request.")
	}

	chains := e.chains

	if statement.TrustAnchor != e.provider.TrustAnchor {
		if chains, err = c.config.Chains.ResolveAll(ctx, c.config.EntityID, federation.WithRegistrationRequest(e.unchained), federation.WithFreshStatements(), federation.WithTrustAnchors(statement.TrustAnchor), federation.WithClock(c.provided(ctx))); err != nil {
			return nil, federation.ErrInvalidTrustChain.WithDescription("The authority hints of the request were not found to lead to the Trust Anchor of the response.").WithCause(err)
		}
	}

	chains = slices.DeleteFunc(slices.Clone(chains), func(chain *federation.TrustChain) bool { return superiorOf(chain) != hint })

	if len(chains) == 0 {
		return nil, errResponse("The authority hint of the response was not found to lead to the Trust Anchor of the response.")
	}

	// Step 5.
	if !slices.Equal(slices.Sorted(maps.Keys(statement.Metadata)), slices.Sorted(maps.Keys(e.request.Metadata))) {
		return nil, federation.ErrInvalidMetadata.WithDescription("The response does not have the Entity Types of the request.")
	}

	if err = c.complyAny(ctx, statement.Metadata[federation.EntityTypeOpenIDRelyingParty], chains); err != nil {
		return nil, err
	}

	return registration, nil
}

// More than one Trust Chain can go through the superior, and the response does not tell which one was used.
func (c *Client) complyAny(ctx context.Context, registered map[string]any, chains []*federation.TrustChain) (err error) {
	for i, chain := range chains {
		refusal := c.comply(ctx, registered, chain)
		if refusal == nil {
			return nil
		}

		if i == 0 {
			err = refusal
		}
	}

	return err
}

// comply applies the metadata policies to the metadata which was registered. An OpenID Provider is permitted to remove
// what it does not support and to tell a default value, which no policy had the opportunity to refuse.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.2
func (c *Client) comply(ctx context.Context, registered map[string]any, chain *federation.TrustChain) (err error) {
	const entityType = federation.EntityTypeOpenIDRelyingParty

	opts := c.options(ctx)

	policy, err := federation.ResolveMetadataPolicy(chain.Statements, opts)
	if err != nil {
		return err
	}

	resolved := chain.Metadata[entityType]

	for _, name := range slices.Sorted(maps.Keys(policy[entityType])) {
		value, ok := registered[name]
		if !ok || slices.Contains(assignedParameters, name) {
			continue
		}

		if requested, ok := resolved[name]; ok && isWithin(name, value, requested) {
			continue
		} else if fallback, known := registrationDefaults[name]; !ok && known && reflect.DeepEqual(value, fallback) {
			continue
		}

		applied, err := federation.ApplyMetadataPolicy(federation.Metadata{entityType: {name: value}}, federation.MetadataPolicy{entityType: {name: policy[entityType][name]}}, opts)

		if err != nil || !isWithin(name, value, applied[entityType][name]) {
			return federation.ErrInvalidMetadata.WithDescription("The metadata parameter '%s' of the response does not comply with the metadata policies of the superiors of the Relying Party.", name).WithCause(err)
		}
	}

	return nil
}

func isWithin(name string, value, other any) (within bool) {
	if name == consts.ClientMetadataScope {
		value, other = scopeValues(value), scopeValues(other)
	}

	values, ok := value.([]any)
	others, both := other.([]any)

	if !ok || !both {
		return reflect.DeepEqual(value, other)
	}

	return !slices.ContainsFunc(values, func(v any) bool {
		return !slices.ContainsFunc(others, func(o any) bool { return reflect.DeepEqual(v, o) })
	})
}

func scopeValues(value any) (values any) {
	scope, ok := value.(string)
	if !ok {
		return value
	}

	split := []any{}

	for _, v := range strings.Fields(scope) {
		split = append(split, v)
	}

	return split
}

func superiorOf(chain *federation.TrustChain) (id string) {
	if len(chain.Statements) < 2 {
		return ""
	}

	return chain.Statements[1].Issuer
}

func isSameJSON(a, b json.RawMessage) (same bool) {
	x, errX := decodeJSON(a)
	y, errY := decodeJSON(b)

	return errX == nil && errY == nil && reflect.DeepEqual(x, y)
}

func earliest(a, b time.Time) (first time.Time) {
	if b.Before(a) {
		return b
	}

	return a
}

// assignedParameters are the parameters of a registration which only an OpenID Provider assigns.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1
// See: https://www.rfc-editor.org/rfc/rfc7592#section-3
var assignedParameters = []string{
	consts.ClientRegistrationResponseClientID,
	consts.ClientRegistrationResponseClientSecret,
	consts.ClientRegistrationResponseClientIDIssuedAt,
	consts.ClientRegistrationResponseClientSecretExpiresAt,
	consts.ClientRegistrationResponseRegistrationAccessToken,
	consts.ClientRegistrationResponseRegistrationClientURI,
}

// registrationDefaults are the values which a metadata parameter that is absent has by its specification.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
var registrationDefaults = map[string]any{
	consts.ClientMetadataGrantTypes:                        []any{consts.GrantTypeAuthorizationCode},
	consts.ClientMetadataResponseTypes:                     []any{consts.ResponseTypeAuthorizationCodeFlow},
	consts.ClientMetadataApplicationType:                   consts.ApplicationTypeWeb,
	consts.ClientMetadataTokenEndpointAuthMethod:           consts.ClientAuthMethodClientSecretBasic,
	consts.ClientMetadataIDTokenSignedResponseAlg:          string(jose.RS256),
	consts.ClientMetadataAuthorizationSignedResponseAlg:    string(jose.RS256),
	consts.ClientMetadataIntrospectionSignedResponseAlg:    string(jose.RS256),
	consts.ClientMetadataIDTokenEncryptedResponseEnc:       string(jose.A128CBC_HS256),
	consts.ClientMetadataUserinfoEncryptedResponseEnc:      string(jose.A128CBC_HS256),
	consts.ClientMetadataRequestObjectEncryptionEnc:        string(jose.A128CBC_HS256),
	consts.ClientMetadataAuthorizationEncryptedResponseEnc: string(jose.A128CBC_HS256),
	consts.ClientMetadataIntrospectionEncryptedResponseEnc: string(jose.A128CBC_HS256),
	consts.ClientMetadataAccessTokenEncryptedResponseEnc:   string(jose.A128CBC_HS256),
	"require_auth_time":                                    false,
	"require_signed_request_object":                        false,
	"require_pushed_authorization_requests":                false,
	"tls_client_certificate_bound_access_tokens":           false,
	"dpop_bound_access_tokens":                             false,
	"backchannel_logout_session_required":                  false,
	"frontchannel_logout_session_required":                 false,
	consts.ClientMetadataBackChannelUserCodeParameter:      false,
}

func errResponse(description string) (err *federation.Error) {
	return federation.ErrInvalidTrustChain.WithDescription("%s", description)
}

var errExpiredRegistration = errors.New("federationclient: the registration is expired")

func errRegistrationExpired() (err error) {
	return federation.ErrInvalidTrustChain.WithDescription("The registration of the Relying Party is expired.").WithCause(errExpiredRegistration)
}
