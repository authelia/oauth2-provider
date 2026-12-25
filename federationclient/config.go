// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/reflection"
)

const (
	// DefaultMaxConcurrentResolutions is the default value of Config.MaxConcurrentResolutions.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutions = 16

	// DefaultMaxConcurrentResolutionsPerDomain is the default value of Config.MaxConcurrentResolutionsPerDomain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	DefaultMaxConcurrentResolutionsPerDomain = 4

	// DefaultRequestObjectLifespan is the default value of Config.RequestObjectLifespan.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	DefaultRequestObjectLifespan = 5 * time.Minute

	// MaxKeptProviders is the number of OpenID Providers which a Client keeps in memory at most. When one more is
	// resolved, the one which was used least recently is removed, and is resolved again when it is used.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxKeptProviders = 1024

	// MaxRequestObjectLifespan is the largest value of Config.RequestObjectLifespan.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	MaxRequestObjectLifespan = time.Hour
)

// Config is the configuration of a Client. Every field is required unless its comment has a default.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type Config struct {
	// EntityID is the Entity Identifier of the Relying Party, which federation.ValidateEntityIdentifier accepts.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
	EntityID string

	// Signer has the Federation Entity Keys of the Relying Party, those of its Entity Configuration. They sign Entity
	// Statements, and no request of the OpenID Connect protocol. Every call has a context which ends, at the latest after
	// 10 seconds, after which it returns.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Signer federation.Signer

	// ProtocolKeys returns the private key which signs the requests of the OpenID Connect protocol: one of the
	// 'openid_relying_party' metadata of the Relying Party, with its 'kid', and not a Federation Entity Key. It is safe
	// for concurrent use, and is called once for each JWT which is signed, with what is signed.
	//
	// The key is an RSA key of at least 2048 bits, an ECDSA key or an Ed25519 key. Its 'alg' is the algorithm which
	// signs, and a key without one signs with RS256, the ES algorithm of its curve or EdDSA. A Relying Party with keys
	// for several algorithms returns one whose algorithm is among the Algorithms of the request when there are any, and
	// a key whose algorithm is not signs nothing: an RSA key for an OpenID Provider which accepts PS256 alone needs the
	// 'alg'. A key which is published by the Signer as well, has a 'use' other than 'sig' or has a 'key_ops' without
	// 'sign' signs nothing.
	//
	// A new key is published in the metadata of the Relying Party before it signs, for at least as long as a Trust Chain
	// of the Relying Party is valid, and the former key stays published meanwhile: an OpenID Provider is permitted to keep
	// the registration with the former keys until that Trust Chain expires.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	ProtocolKeys func(ctx context.Context, request ProtocolKeyRequest) (key *jose.JSONWebKey, err error)

	// Chains resolves the Trust Chains, and has the Trust Anchors which the Relying Party trusts. A Relying Party which
	// does not have a Trust Chain to every one of them itself uses WithTrustAnchors.
	//
	// Its Fetcher makes the requests for Entity Statements, and must return when its context ends. Its HTTP client MUST
	// refuse to connect to a special-use address after name resolution: federation.NewChainResolver refuses an
	// HTTPFetcher as New refuses the HTTPClient, and a Fetcher of another type is not inspected.
	//
	// The ClockSkew of its Options is the leeway for the clocks of the OpenID Provider and of the superiors. The default
	// is federation.DefaultClockSkew for a time in the future and none for one in the past, and a negative value is none,
	// with which an OpenID Provider whose clock is a second ahead is refused at times. It does not extend the time for
	// which the Client uses a Trust Chain or a Registration. The Clock of its Options is, without a Clock of the
	// Config, the time of the Client and of its own validation, and dates the JWTs which the Client signs.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	Chains *federation.ChainResolver

	// Clock provides the Clock of every time decision, through clock.GetClock; for an OpenID Provider, the
	// configuration of the provider. When nil, the Clock of Chains.Options() is used, and clock.Real when that is nil.
	// When set, its Clock is also the current time of every call of Chains, with federation.WithClock: the Clock of
	// their Options is not used. A Clock which it returns as nil is clock.Real, and not the Clock of Chains.Options().
	// The StatementCache of Chains expires a statement by the system time.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	Clock clock.Provider

	// HTTPClient makes the registration requests. The requests of the application to a URL of Provider.Metadata need the
	// same: the OpenID Provider chooses the host, so that the client MUST refuse to connect to a special-use address
	// after name resolution, as those of package addressguard do, and only an https URL is requested, without redirects.
	//
	// Its timeouts count for a registration, before which an OpenID Provider resolves the Relying Party: the 5 seconds
	// for the header of a response of addressguard.NewHTTPClient can be too few, and addressguard.GuardHTTPClient takes a
	// client with 30 seconds.
	//
	// New refuses a client which evidently connects to every address: one without an HTTPClient or a Transport, such as
	// the zero value, and one whose Transport is an [http.Transport] which has a Proxy, or neither a DialContext nor a
	// DialTLSContext. The client of resilient.New is therefore refused, unless it has resilient.WithSSRFGuard with
	// resilient.WithSSRFNoProxy. A client which is accepted is not proven to refuse an address. One whose guard is the
	// older Dial field of the [http.Transport], or a proxy which filters, needs an [http.RoundTripper] of another type
	// around its Transport.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	HTTPClient *resilient.Client

	// Storage keeps the registrations with their client secrets, see NewMemoryStorage.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
	Storage Storage

	// MaxConcurrentResolutions is the number of resolutions which are in progress at once for OpenID Providers which are
	// not known, and MaxConcurrentResolutionsPerDomain is that for one registrable domain of the Entity Identifiers. An
	// IPv4 address is its own domain, and an IPv6 address belongs to the domain of its /48 prefix. One more is an
	// ErrTemporarilyUnavailable, makes no request and is not remembered. What the Client resolved before, expired or
	// not, is known. The value 0 is DefaultMaxConcurrentResolutions and DefaultMaxConcurrentResolutionsPerDomain.
	//
	// A party which has enough domains can take every place, so that no new OpenID Provider is resolved, which only a
	// limit of the application on the identifiers or the callers prevents.
	//
	// A Fetcher which does not return when its context ends keeps its place until the process ends. One which does has it
	// for 15 seconds at most for an Entity without a valid Trust Chain and 60 for another, with the default MaxDuration
	// of 15 seconds: one and four of these.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxConcurrentResolutions          int
	MaxConcurrentResolutionsPerDomain int

	// RequestObjectLifespan is the time between the 'iat' Claim and the 'exp' Claim of a Request Object, in whole
	// seconds, of at least one second and at most MaxRequestObjectLifespan. The value 0 is DefaultRequestObjectLifespan.
	// It also is the time before its expiration from which Client.Provider renews an OpenID Provider, as a Request
	// Object does not outlive the Trust Chain.
	//
	// A Relying Party which does not use Pushed Authorization Requests sets this to the time which its users need to
	// sign in: an OpenID Provider is permitted to check the Request Object again after that, and shows its error to the
	// End-User and not to the Relying Party. One which is pushed is used at once, so that a short time is enough.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	RequestObjectLifespan time.Duration

	// OnError gets the errors which are not returned, for a log: what it gets did not fail the call, and something is to
	// be repaired before it does. It is optional, and the errors are dropped when it is nil. They are:
	//
	//   - A Registration could not be stored, or not be read while one is in memory.
	//   - An OpenID Provider or the Trust Chain of the Relying Party could not be resolved again, and the last is used.
	//   - An OpenID Provider was not resolved to one of its 'trust_anchor_hints', and another Trust Anchor is used.
	//   - A registration request has no Trust Chain, or its response has another 'jwks'.
	//   - A registration failed after the callers were gone.
	//
	// It is called once for each error, however many calls share it, after those calls are answered. It is safe for
	// concurrent use, and its context has the values of the first caller and a deadline of 10 seconds. One which does not
	// return delays no call and keeps its goroutine, and a panic of it is recovered.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	OnError func(ctx context.Context, err error)
}

// ProtocolKeyPurpose is what a key of Config.ProtocolKeys signs.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
type ProtocolKeyPurpose string

const (
	// ProtocolKeyPurposeRequestObject is the purpose of a key which signs a Request Object. The algorithm is the one of
	// the 'request_object_signing_alg' metadata of the Relying Party when it has that.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1
	ProtocolKeyPurposeRequestObject ProtocolKeyPurpose = "request_object"

	// ProtocolKeyPurposeClientAssertion is the purpose of a key which signs a client assertion. The algorithm is the one
	// of the 'token_endpoint_auth_signing_alg' metadata of the Relying Party when it has that.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.2
	ProtocolKeyPurposeClientAssertion ProtocolKeyPurpose = "client_assertion"
)

// ProtocolKeyRequest is what a key of Config.ProtocolKeys is asked for. A later version of this package is permitted to
// add a field, and a Purpose which the function does not know is an error of it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
type ProtocolKeyRequest struct {
	// Provider is the Entity Identifier of the OpenID Provider which the JWT is for.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
	Provider string

	// Purpose is what the key signs.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
	Purpose ProtocolKeyPurpose

	// Algorithms are the values of the 'alg' header parameter which the OpenID Provider lists for the Purpose in its
	// Resolved Metadata, in its order. It is empty when the OpenID Provider does not say which it accepts. A value is
	// permitted to be one which this package does not sign with, such as 'none'.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
	Algorithms []string
}

// Client is the federation part of a Relying Party. It is safe for concurrent use.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
type Client struct {
	config Config
	clock  clock.Clock

	mu        sync.Mutex
	joined    func()
	inflight  map[string]*resolution
	active    int
	domains   map[string]int
	memory    *memory
	providers *recent[*Provider]

	enrolling map[string]*enrollment
	issued    map[string]int64
	retained  *recent[*retained]
}

// New returns a Client, or an ErrServerError when a required field of the Config is absent or a field is not valid. It
// makes no request and calls no function of the Config.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12
func New(config Config) (client *Client, err error) {
	if err = federation.ValidateEntityIdentifier(config.EntityID); err != nil {
		return nil, errConfig("the EntityID is not an Entity Identifier: %s", err.Error())
	}

	if reflection.IsNil(config.Signer) {
		return nil, errConfig("the Signer is required")
	}

	if config.ProtocolKeys == nil {
		return nil, errConfig("the ProtocolKeys are required")
	}

	if len(config.Chains.TrustAnchors()) == 0 {
		return nil, errConfig("the Chains are required and must be made by federation.NewChainResolver")
	}

	if err = httpguard.Validate(config.HTTPClient); err != nil {
		return nil, errConfig("the HTTPClient is refused: %w", err)
	}

	if reflection.IsNil(config.Storage) {
		return nil, errConfig("the Storage is required")
	}

	if err = applyLimitDefaults(&config); err != nil {
		return nil, err
	}

	fallback := config.Chains.Options().Clock

	if fallback == nil {
		fallback = clock.Real{}
	}

	return &Client{config: config, clock: fallback, inflight: map[string]*resolution{}, domains: map[string]int{}, memory: newMemory(), providers: newRecent[*Provider](MaxKeptProviders), enrolling: map[string]*enrollment{}, issued: map[string]int64{}, retained: newRecent[*retained](MemoryStorageLimit)}, nil
}

func (c *Client) clockOf(ctx context.Context) (provided clock.Clock) {
	if c.config.Clock != nil {
		return clock.GetClock(ctx, c.config.Clock)
	}

	return c.clock
}

func (c *Client) provided(ctx context.Context) (provided clock.Clock) {
	if c.config.Clock == nil {
		return nil
	}

	return clock.GetClock(ctx, c.config.Clock)
}

func (c *Client) now(ctx context.Context) (now time.Time) {
	return c.clockOf(ctx).Now()
}

func (c *Client) options(ctx context.Context) (opts *federation.Options) {
	opts = c.config.Chains.Options()

	opts.Clock = c.clockOf(ctx)

	return opts
}

func applyLimitDefaults(config *Config) (err error) {
	if config.MaxConcurrentResolutions < 0 || config.MaxConcurrentResolutionsPerDomain < 0 {
		return errConfig("the MaxConcurrentResolutions or the MaxConcurrentResolutionsPerDomain is negative")
	}

	if config.MaxConcurrentResolutions == 0 {
		config.MaxConcurrentResolutions = DefaultMaxConcurrentResolutions
	}

	if config.MaxConcurrentResolutionsPerDomain == 0 {
		config.MaxConcurrentResolutionsPerDomain = DefaultMaxConcurrentResolutionsPerDomain
	}

	if config.RequestObjectLifespan == 0 {
		config.RequestObjectLifespan = DefaultRequestObjectLifespan
	}

	if config.RequestObjectLifespan < time.Second || config.RequestObjectLifespan > MaxRequestObjectLifespan {
		return errConfig("the RequestObjectLifespan is less than a second or more than %s", MaxRequestObjectLifespan)
	}

	return nil
}

func errConfig(format string, args ...any) (err error) {
	return errServer(fmt.Errorf("federationclient: "+format, args...))
}

func errServer(cause error) (err error) {
	return federation.ErrServerError.WithCause(cause)
}

var errNotMade = errors.New("federationclient: the client was not made by New")
