// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
)

// Provider is an OpenID Provider which a Client resolved through its Trust Chain. The caller owns it: a change of it
// changes nothing which the Client keeps.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
type Provider struct {
	// EntityID is the Entity Identifier of the OpenID Provider, which is also its 'issuer'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	EntityID string `json:"entity_id"`

	// EntityType is the Entity Type Identifier of the Metadata: federation.EntityTypeOpenIDProvider when the Entity
	// Configuration of the Entity has metadata for it, and otherwise federation.EntityTypeOAuthAuthorizationServer. An
	// OpenID Provider whose superiors do not allow it to be one is therefore refused, also when it is allowed to be an
	// authorization server.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.4
	EntityType string `json:"entity_type"`

	// TrustAnchor is the Entity Identifier of the Trust Anchor at which the TrustChain ends.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.1
	TrustAnchor string `json:"trust_anchor"`

	// TrustChain is the Trust Chain of the OpenID Provider, from its Entity Configuration to that of the TrustAnchor, in
	// the JWS Compact Serialization.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4
	TrustChain []string `json:"trust_chain"`

	// Metadata is the Resolved Metadata of the EntityType. Its 'issuer' is the EntityID, and no other metadata parameter
	// is validated. A number is a [json.Number].
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.2
	Metadata map[string]any `json:"metadata"`

	// ExpiresAt is the expiration time of the TrustChain. The Provider, and a registration which was made with it, MUST
	// NOT be used at or after this time.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	ExpiresAt time.Time `json:"expires_at"`
}

// ProviderOption is an option of one call of Client.Provider.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
type ProviderOption func(o *providerOptions)

type providerOptions struct {
	anchors    []string
	restricted bool
	refresh    bool
}

// WithTrustAnchors is the ProviderOption which resolves the OpenID Provider to one of the Trust Anchors with these
// Entity Identifiers and to no other, such as those which the Relying Party has a Trust Chain to as well. Each is one
// of Config.Chains, and there is at least one. Those of every WithTrustAnchors of a call count, in any order.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
func WithTrustAnchors(ids ...string) (option ProviderOption) {
	return func(o *providerOptions) {
		o.anchors, o.restricted = append(o.anchors, ids...), true
	}
}

// WithRefresh is the ProviderOption which resolves the OpenID Provider again although its Trust Chain is valid, such as
// after a token was signed with a key which its metadata does not have. What was resolved in the last 30 seconds is
// not resolved again, so that a response which a third party caused is permitted to cause this.
//
// The former Provider, while it is valid, is returned without an error when the resolution fails, of which
// Config.OnError gets the failure, or takes longer than 2 seconds, after which it goes on for a later call. The result
// is new when its TrustChain is not the former one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func WithRefresh() (option ProviderOption) {
	return func(o *providerOptions) { o.refresh = true }
}

// Provider returns the OpenID Provider with the Entity Identifier. The application calls it before each interaction
// with the OpenID Provider and does not keep the result. When there is an error it MUST NOT interact with the OpenID
// Provider.
//
// The application decides beforehand whether it accepts an identifier which a user or a third party chose, and limits
// how often they cause a call: each new identifier makes a request to a host which that party chose. The text of the
// Error method tells about the network of the Relying Party. It is for a log, and the Description of a federation.Error
// is what a user is permitted to see.
//
// # Trust Anchors
//
// The OpenID Provider is resolved to one of the Trust Anchors of WithTrustAnchors, and without it of Config.Chains.
// Those which its 'trust_anchor_hints' name go first, and another is used when their failure is final. When their
// failure can pass, as with a superior which does not answer, a usable Trust Chain to another is used meanwhile, for 30
// seconds, and Config.OnError gets the failure: the TrustAnchor of the next result can be another one. An OpenID
// Provider which is kept with a Trust Chain to yet another Trust Anchor is returned in its place while it is not
// expired. One which is kept with a Trust Chain to the same Trust Anchor is replaced, and is no longer kept.
//
// # Renewal
//
// An OpenID Provider which the Client resolved is kept in memory and returned without a request until less than
// Config.RequestObjectLifespan is left of its Trust Chain. It is then resolved again, without the StatementCache. A
// call waits at most 2 seconds for that and returns the former one when it takes longer or fails, and Config.OnError
// gets the failure. There is no grace for a Trust Chain which is expired: a call waits for the resolution, and fails
// with it. Nothing is kept past the process: a new Client resolves every OpenID Provider again.
//
// Whatever its result is, a resolution is not repeated for 30 seconds while there is something to return. A failure
// without a usable Trust Chain is returned for 30 seconds without a request.
//
// A Trust Chain which has less than Config.RequestObjectLifespan left when it is resolved, as one whose expiration
// time does not move or whose lifetime is shorter, is not resolved again before half of what is left of it is over, and
// not before 30 seconds. WithRefresh resolves it again after 30 seconds, and a failure of that does not end the time.
//
// # Errors
//
// The error is that of ChainResolver.Resolve, such as a federation.ErrNotFound for an Entity which publishes no Entity
// Configuration, an ErrInvalidRequest for an identifier which is not valid or is longer than 2048 bytes, an
// ErrInvalidTrustAnchor when WithTrustAnchors names none or one which is not of Config.Chains, an ErrInvalidMetadata
// for an Entity which is no provider or whose 'issuer' is not its Entity Identifier, an ErrTemporarilyUnavailable when
// a limit of the Config is reached. A context which ends is returned as its own error.
//
// # Limits
//
// Concurrent calls for one OpenID Provider and the same Trust Anchors share one resolution, which does not end with the
// context of a caller and has the values of that of the first. One call resolves at most four times, each within the
// MaxFetches and the MaxDuration of Config.Chains, with one Trust Chain for each Trust Anchor. At most
// MaxKeptProviders OpenID Providers are kept, of which the one which was used least recently is removed and resolved
// again when it is used, and at most 1024 failures and Trust Chains which are used meanwhile.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (c *Client) Provider(ctx context.Context, id string, opts ...ProviderOption) (provider *Provider, err error) {
	if c == nil || c.config.Chains == nil {
		return nil, errServer(errNotMade)
	}

	// ASVS v5.0.0-15.2.2: resource demanding work must be bounded, so an identifier of more than 2048 bytes is not
	// resolved.
	if len(id) > maxEntityIDBytes {
		return nil, federation.ErrInvalidRequest.WithDescription("The Entity Identifier is longer than %d bytes.", maxEntityIDBytes)
	}

	// ASVS v5.0.0-1.3.6, v5.0.0-2.2.1: an untrusted value must be validated before it is used to call another service,
	// so it must be a valid Entity Identifier before any request.
	if err = federation.ValidateEntityIdentifier(id); err != nil {
		return nil, err
	}

	t := &target{id: id}

	o := &providerOptions{}

	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}

	if t.anchors, err = c.anchors(o); err != nil {
		return nil, err
	}

	t.key, t.refresh = c.key(t), o.refresh

	if provider, err = c.share(ctx, t); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period, so the metadata of an expired Trust Chain
	// is not returned.
	if c.expired(ctx, provider.ExpiresAt) {
		return nil, errExpired()
	}

	return provider.clone(), nil
}

// CommonTrustAnchors returns the Trust Anchors which the Relying Party may have in common with the OpenID Provider,
// such as for WithTrustAnchors: those of Config.Chains, and only the ones which the 'trust_anchor_hints' of the OpenID
// Provider name when it has that Claim. That of the provider is the first when it is among them. The result is empty
// without an error when the hints name none. That the OpenID Provider has a Trust Chain to another one is proven only
// by Provider with WithTrustAnchors. No request is made.
//
// The TrustChain of the provider is validated again. A provider which is nil is an ErrServerError, one which is expired
// or has the TrustChain of another Entity is an ErrInvalidTrustChain, and every other one which is refused is the error
// of ChainResolver.ValidateTrustChain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (c *Client) CommonTrustAnchors(ctx context.Context, provider *Provider) (anchors []string, err error) {
	if c == nil || c.config.Chains == nil {
		return nil, errServer(errNotMade)
	}

	if provider == nil {
		return nil, errServer(errNoProvider)
	}

	configured := c.config.Chains.TrustAnchors()

	chain, err := c.chain(ctx, &target{id: provider.EntityID, anchors: configured}, provider.TrustChain)
	if err != nil {
		return nil, err
	}

	hints := chain.Statements[0].TrustAnchorHints

	for _, anchor := range configured {
		switch {
		case len(hints) != 0 && !slices.Contains(hints, anchor):
		case anchor == chain.TrustAnchor:
			anchors = slices.Insert(anchors, 0, anchor)
		default:
			anchors = append(anchors, anchor)
		}
	}

	return anchors, nil
}

type target struct {
	id      string
	anchors []string
	key     string
	own     bool
	refresh bool
}

func (c *Client) anchors(o *providerOptions) (anchors []string, err error) {
	anchors = c.config.Chains.TrustAnchors()

	if !o.restricted {
		return anchors, nil
	}

	if len(o.anchors) == 0 {
		return nil, federation.ErrInvalidTrustAnchor.WithDescription("No Trust Anchor was requested.")
	}

	for _, id := range o.anchors {
		// ASVS v5.0.0-9.1.3: key material must come from a pre-configured trusted source, so a requested Trust Anchor
		// must be a configured one.
		if !slices.Contains(anchors, id) {
			return nil, federation.ErrInvalidTrustAnchor.WithDescription("A Trust Anchor which was requested is not trusted.").WithCause(fmt.Errorf("federationclient: the Trust Anchor %q is not one of the Chains", id))
		}
	}

	return intersection(anchors, o.anchors), nil
}

func (c *Client) key(t *target) (key string) {
	// No Entity Identifier has the separator, which url.Parse refuses.
	return hashKey(append([]string{c.config.EntityID, t.id}, slices.Sorted(slices.Values(t.anchors))...)...)
}

func hashKey(parts ...string) (key string) {
	// ASVS v5.0.0-11.4.3: a hash used for integrity must be collision resistant with at least 256 bits of output, which
	// SHA-256 is.
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))

	return hex.EncodeToString(sum[:])
}

func (c *Client) chain(ctx context.Context, t *target, raw []string) (chain *federation.TrustChain, err error) {
	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature of a self-contained token must be verified with a key from a
	// trusted source, so every statement of the chain is verified up to a configured Trust Anchor.
	if chain, err = c.config.Chains.ValidateTrustChain(raw, federation.WithTrustAnchors(t.anchors...), federation.WithClock(c.provided(ctx))); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-10.5.3: the client must reject metadata of an authorization server which is not the expected one, so
	// the subject of the chain must be the provider which was asked for.
	if chain.Subject != t.id {
		return nil, federation.ErrInvalidTrustChain.WithDescription("The Trust Chain is not the Trust Chain of the provider.")
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period.
	if c.expired(ctx, chain.ExpiresAt) {
		return nil, errExpired()
	}

	return chain, nil
}

func (c *Client) provider(ctx context.Context, chain *federation.TrustChain) (provider *Provider, err error) {
	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period.
	if c.expired(ctx, chain.ExpiresAt) {
		return nil, errExpired()
	}

	entityType, err := providerEntityType(chain)
	if err != nil {
		return nil, err
	}

	metadata, ok := chain.Metadata[entityType]
	if !ok {
		return nil, federation.ErrInvalidMetadata.WithDescription("The superiors of the Entity do not allow the Entity Type '%s'.", entityType)
	}

	// ASVS v5.0.0-10.5.3: the issuer in the metadata of an authorization server must exactly match the expected issuer,
	// which is the Entity Identifier.
	if issuer, ok := metadata[consts.DiscoveryIssuer].(string); !ok || issuer != chain.Subject {
		return nil, federation.ErrInvalidMetadata.WithDescription("The 'issuer' of the '%s' metadata is not the Entity Identifier.", entityType)
	}

	return &Provider{
		EntityID:    chain.Subject,
		EntityType:  entityType,
		TrustAnchor: chain.TrustAnchor,
		TrustChain:  chain.Raw(),
		Metadata:    metadata,
		ExpiresAt:   chain.ExpiresAt,
	}, nil
}

func providerEntityType(chain *federation.TrustChain) (entityType string, err error) {
	declared := chain.Statements[0].Metadata

	for _, entityType = range []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeOAuthAuthorizationServer} {
		if _, ok := declared[entityType]; ok {
			return entityType, nil
		}
	}

	return "", federation.ErrInvalidMetadata.WithDescription("The Entity has neither '%s' nor '%s' metadata.", federation.EntityTypeOpenIDProvider, federation.EntityTypeOAuthAuthorizationServer)
}

func (c *Client) expired(ctx context.Context, at time.Time) (expired bool) {
	return !c.now(ctx).Before(at)
}

func intersection(ids, with []string) (common []string) {
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !slices.Contains(with, id) })
}

func errExpired() (err error) {
	return federation.ErrInvalidTrustChain.WithDescription("The Trust Chain of the provider is expired.").WithCause(errChainExpired)
}

func errContext(ctx context.Context) (err error) {
	return fmt.Errorf("federationclient: the context ended before the resolution did: %w", ctx.Err())
}
