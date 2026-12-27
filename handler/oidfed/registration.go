// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/randx"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/x/errorsx"
)

// RegistrationConfig configures a RegistrationHandler.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2
type RegistrationConfig struct {
	// Resolver registers the entities, with the Config it was made with, and serves the clients. Required. It must be the
	// OpenIDFederationClientResolver of the configuration which is given to oauth2.GetClient, whose registration types
	// must include oauth2.OpenIDFederationRegistrationTypeExplicit, or every request is refused.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Resolver *Resolver

	// Signer has the Federation Entity Keys of this authorization server, and signs the response with the one it signs
	// with. Required. It must be the Signer of the entity.Config which publishes the Entity Configuration of this
	// authorization server, which describes the order in which a key is replaced.
	//
	// A key which is not among the PublicKeys of the Signer is refused with 'server_error', and nothing is registered.
	// Nothing tells this handler which keys the published Entity Configuration and the statements of the superiors
	// about this authorization server have. An entity refuses a response which is signed with a key that the latter do
	// not have yet, although it is registered, and its former client secret is then no longer valid: it has to send a
	// later request once they have the key.
	//
	// It must return when the context ends, as a request keeps its place in the limits of the Resolver until it does.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
	Signer federation.Signer

	// Clients returns the ordinary registered clients, and is the store which is given to oauth2.GetClient. Required. An
	// entity with the identifier of one is refused, as oauth2.GetClient returns that client and never the registration.
	// It must not call oauth2.GetClient itself: every entity which is already registered would then be refused, and the
	// lookup of any other could register it automatically.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Clients oauth2.ClientGetter

	// MaxBodyBytes is the largest body of a request. Defaults to DefaultMaxBodyBytes.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxBodyBytes int64

	// AllowClientSecret permits the authentication methods client_secret_basic and client_secret_post, as far as the
	// ValidatorConfig of the Resolver supports them, beside its TokenEndpointAuthMethods. An entity which omits
	// 'token_endpoint_auth_method' has client_secret_basic, and is refused when this is false. The client_secret_jwt
	// method and an algorithm which uses the client secret as a key are never permitted, as only its digest is stored.
	// The metadata of the authorization server does not tell this: it can still list these methods, which other clients
	// may use, and an entity which reads them there and omits its method is refused.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2
	AllowClientSecret bool

	// SecretStrategy returns a new client secret and its digest, for each registration of a client which authenticates
	// with one. The request is refused with 'server_error' when one of the two is empty, or is not as
	// GeneratedClientSecret describes. It must return when the context ends, and its error must not have the secret.
	// Defaults to a random value of 256 bits and its bcrypt digest, with the GetBCryptCost of the ValidatorConfig of the
	// Resolver when it has one.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	SecretStrategy func(ctx context.Context) (secret GeneratedClientSecret, err error)
}

// GeneratedClientSecret is the client secret which a SecretStrategy made. Neither value is in what fmt, encoding/json
// or log/slog make of it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
type GeneratedClientSecret struct {
	// Digest is what is stored as the ClientSecretDigest of the registration, and is not the Plain. The ClientStrategy of
	// the Resolver must know its form: DefaultClientStrategy reads that of bcrypt.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
	Digest string

	// Plain is the client secret itself, which the entity is told once and which is not stored. It has only the
	// characters which RFC 6749 permits, %x20-7E.
	//
	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.2
	Plain string
}

// Format implements [fmt.Formatter], redacting both values for every verb.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (s GeneratedClientSecret) Format(f fmt.State, _ rune) {
	// ASVS v5.0.0-16.2.5: credentials must not be logged, so formatting the secret redacts it.
	_, _ = io.WriteString(f, redactedClientSecret)
}

// MarshalJSON implements [json.Marshaler], redacting both values.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (s GeneratedClientSecret) MarshalJSON() (data []byte, err error) {
	// ASVS v5.0.0-16.2.5: credentials must not be logged, so encoding the secret as JSON redacts it.
	return json.Marshal(redactedClientSecret)
}

// LogValue implements [slog.LogValuer], redacting both values.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (s GeneratedClientSecret) LogValue() (value slog.Value) {
	// ASVS v5.0.0-16.2.5: credentials must not be logged, so the structured log value redacts the secret.
	return slog.StringValue(redactedClientSecret)
}

// RegistrationHandler is the federation registration endpoint. It is safe for concurrent use.
//
// It is mounted at the FederationRegistration of the oauth2.EndpointURLs of the configuration, which the metadata of
// this authorization server tells the entities. While explicit registration is supported and that URL is empty, every
// request is 'server_error' and nothing is registered, when the RegistrationTypes of the Config of the Resolver is an
// oauth2.EndpointURLsProvider, as *oauth2.Config is. It is not compared with the URL of the request.
//
// A request needs no authentication, and the limits of the Config of the Resolver count the resolutions of a domain and
// not the requests of a sender, so a limit of the rate of the requests of one sender belongs in front of the endpoint.
//
// A request is an Entity Configuration for this authorization server, alone or as the first statement of a Trust Chain.
// The client has the metadata of that Entity Configuration, after the policies of the superiors and the restrictions of
// the Config of the Resolver, and has the Entity Identifier as its client identifier.
//
// The request names the superiors itself, and any entity of the federation whose superiors do not constrain it can be
// one for any identifier. The entity is therefore asked at its own location: the key which signed the request must be
// one which it publishes. A request which a key of the stored registration signed is accepted also when the entity
// does not answer or publishes what is not valid, until the key expires or 24 hours after the registration did.
//
// An entity which publishes nothing, which Section 9 permits, or does not answer is registered from another request
// only when a Trust Anchor of the Chains of the Config or one of its TrustedIntermediates issued every Subordinate
// Statement of the Trust Chain which is used. Otherwise the request is 'invalid_trust_chain' when the entity publishes
// nothing, as for a key which it does not publish, and 'temporarily_unavailable' when the location does not answer, so
// that no outage lets another party register the entity. A Trust Chain of such a request which has a superior that is
// not trusted is refused in the same way, also where a Trust Chain would otherwise be discovered: the sender can omit
// it, or send one through trusted superiors. For an identifier which oauth2.GetClient may resolve as a Client ID
// Metadata Document every request is refused while the entity publishes nothing, and no key of a stored registration
// is accepted while it does not answer.
//
// A Trust Chain of the request is used as it is for an entity without a registration, once each Intermediate Entity
// confirmed its part, and with Config.RequireTrustChain. In every other case the Trust Chain is discovered from the
// 'authority_hints' of the request, without the StatementCache, and ends at the Trust Anchor of the one of the request.
// A 'peer_trust_chain' only selects the Trust Anchor: its metadata is not used, and no request is made for it.
//
// A request is accepted once: one which was not issued later than the last which registered the entity is refused, also
// after an automatic registration replaced that one, and so is one which was issued 24 hours ago, as a registration
// which expired is kept that long. The Entity Configuration of an automatic registration is not compared, as anyone can
// have it renewed. A storage which loses a registration earlier lets the request be sent again for the rest of that
// time. An entity whose clock went back keeps its registration and can not replace it before its clock passes the time
// of that request.
//
// The response is complete and signed before the registration is stored: when it can not be signed, or not before
// ResolutionTimeout, nothing is stored and an earlier registration stays as it is. An entity which did not receive the
// response after that, as the connection was lost, is registered, and an earlier client secret is no longer valid. The
// response can not be obtained again and the same request is refused: the entity sends a new one with a later 'iat'.
// The same holds when the Storage writes the registration and then returns an error, or returns after
// ResolutionTimeout: the entity is answered with an error although it is registered, and a new request replaces that
// registration.
//
// The response tells the metadata which this authorization server registered, with the default values of what is
// absent, the Entity Identifier as the 'client_id', and the client secret when one was made. The 'exp' Claim, the
// 'client_secret_expires_at' and the ExpiresAt of the registration are the same second. There is no
// 'registration_access_token'.
//
// It also tells what the entity needs for the checks of Section 12.2.5, with the values which the policies of the
// superiors left and not those of the Extra of the stored metadata: the 'client_registration_types', the
// 'signed_jwks_uri', the informational parameters of Section 5.2.2, the forms of the human-readable parameters which
// have a language tag, and the metadata of every other Entity Type which the request has and the superiors permit. Only
// the metadata of the 'openid_relying_party' is registered, and the other Entity Types have no effect here. The keys of
// the 'signed_jwks_uri' are told as 'jwks' beside it: these are the registered ones, and it is not read again before
// the 'exp' of the response, so that an entity which replaces a key there has to register again. A Filter which removes
// one of these parameters has no effect on the response.
//
// Any other parameter which this authorization server does not understand is left out, which RFC 7591 requires to be
// ignored, as is every other member of the Extra, and so is a 'jwks_uri' when the registered keys are those of the
// 'jwks' or the 'signed_jwks_uri'. The response can therefore fail a policy of the superiors when the entity applies it
// to the response, although the registration is valid:
//
//   - 'essential' for a parameter which is left out.
//   - 'one_of' for a parameter which the entity omits, without a 'default' in the policy, when the default value which
//     the response tells is not one of those.
//   - 'superset_of' for a parameter of which this authorization server removed a value that it does not support or
//     permit, such as one of the 'grant_types'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
type RegistrationHandler struct {
	config RegistrationConfig
}

// NewRegistrationHandler returns a new *RegistrationHandler, or an error when the config is incomplete.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2
func NewRegistrationHandler(config RegistrationConfig) (handler *RegistrationHandler, err error) {
	switch {
	case config.Resolver == nil || config.Resolver.clock == nil:
		return nil, errors.New("oidfed: the resolver is required and must be made by NewResolver")
	case reflection.IsNil(config.Signer):
		return nil, errors.New("oidfed: the signer is required")
	case reflection.IsNil(config.Clients):
		return nil, errors.New("oidfed: the clients are required")
	case config.MaxBodyBytes < 0:
		return nil, errors.New("oidfed: the MaxBodyBytes is negative")
	case config.MaxBodyBytes == 0:
		config.MaxBodyBytes = DefaultMaxBodyBytes
	}

	return &RegistrationHandler{config: config}, nil
}

// ServeHTTP registers the entity which sent the request, and answers with the status code 200, the content type
// 'application/explicit-registration-response+jwt' and the signed response, or with an error as JSON. Only the HTTP
// POST method is accepted, and no response may be stored by a cache.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.4
func (h *RegistrationHandler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	// ASVS v5.0.0-3.5.3, v5.0.0-4.1.4: sensitive functions must use an unsafe method and unused methods must be
	// blocked, so only POST is accepted.
	if r.Method != http.MethodPost {
		rw.Header().Set(headerAllow, http.MethodPost)

		h.refuse(rw, r, withStatus(http.StatusMethodNotAllowed, errRequest(nil, "The Explicit Registration request is sent with the HTTP POST method.")))

		return
	}

	contentType := r.Header.Get(consts.HeaderContentType)

	if _, err := h.accepts(r.Context(), contentType); err != nil {
		h.refuse(rw, r, err)

		return
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so no more than the limit of the body is read.
	body, err := io.ReadAll(io.LimitReader(r.Body, h.config.MaxBodyBytes+1))
	if err != nil {
		h.refuse(rw, r, errRequest(err, "The body of the request could not be read."))

		return
	}

	response, err := h.process(r.Context(), contentType, body)
	if err != nil {
		h.refuse(rw, r, err)

		return
	}

	writeResponse(rw, response)
}

func (h *RegistrationHandler) refuse(rw http.ResponseWriter, r *http.Request, err error) {
	e, ok := errors.AsType[*federation.Error](err)
	if !ok || e.Code == federation.ErrServerError.Code {
		h.config.Resolver.report(context.WithoutCancel(r.Context()), err)
	}

	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached.
	rw.Header().Set(headerCacheControl, cacheControlNoStore)

	// ASVS v5.0.0-16.5.1: the consumer must get a generic message without internal data, so only the code and a safe
	// description are written.
	federation.WriteError(rw, err)
}

type enrollment struct {
	request  *federation.EntityStatement
	chain    *federation.TrustChain
	anchor   string
	lost     []error
	response string
}

// process registers the entity which made the request and returns the signed response. The error is a *federation.Error.
func (h *RegistrationHandler) process(ctx context.Context, contentType string, body []byte) (response string, err error) {
	var e *enrollment

	if e, err = h.prepare(ctx, contentType, body); err != nil {
		return "", toFederation(err)
	}

	if err = h.enroll(ctx, e); err != nil {
		return "", toFederation(err)
	}

	return e.response, nil
}

func (h *RegistrationHandler) accepts(ctx context.Context, contentType string) (mediaType string, err error) {
	if !slices.Contains(h.config.Resolver.types(ctx), oauth2.OpenIDFederationRegistrationTypeExplicit) {
		return "", errRequest(nil, "Explicit Registration is not supported.")
	}

	if provider, ok := h.config.Resolver.config.RegistrationTypes.(oauth2.EndpointURLsProvider); ok && provider.GetEndpointURLs(ctx).FederationRegistration == "" {
		return "", toFederation(errServer("Explicit Registration is supported but the URL of the federation registration endpoint is not configured."))
	}

	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so only the two defined content types are
	// accepted.
	if mediaType, _, err = mime.ParseMediaType(contentType); err != nil || (mediaType != federation.MediaTypeEntityStatement && mediaType != federation.MediaTypeTrustChain) {
		return "", errRequest(nil, "The content type of the request is not '%s' or '%s'.", federation.MediaTypeEntityStatement, federation.MediaTypeTrustChain)
	}

	return mediaType, nil
}

// prepare validates what needs neither a request nor the storage.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (h *RegistrationHandler) prepare(ctx context.Context, contentType string, body []byte) (e *enrollment, err error) {
	var mediaType string

	if mediaType, err = h.accepts(ctx, contentType); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a body larger than MaxBodyBytes is refused.
	if int64(len(body)) > h.config.MaxBodyBytes {
		return nil, withStatus(http.StatusRequestEntityTooLarge, errRequest(nil, "The body of the request is larger than %d bytes.", h.config.MaxBodyBytes))
	}

	compact, chain := string(body), []string(nil)

	if mediaType == federation.MediaTypeTrustChain {
		// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so the JSON
		// is decoded strictly as an array of strings.
		if err = strictjson.Unmarshal(body, &chain); err != nil || len(chain) == 0 {
			return nil, errRequest(err, "The body of the request is not an array of Entity Statements.")
		}

		compact = chain[0]
	}

	r := h.config.Resolver

	e = &enrollment{}

	// ASVS v5.0.0-9.2.1, v5.0.0-9.2.2: a token must be within its validity period and of the expected type.
	if e.request, err = federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationRequest, r.options(ctx)); err == nil {
		// ASVS v5.0.0-9.1.1: the signature must be verified. This proves possession of the key only, whose trust is
		// established by the Trust Chain.
		err = e.request.VerifySignature(e.request.JWKS)
	}

	if err != nil {
		return nil, errStatement(err)
	}

	// ASVS v5.0.0-9.2.3: a service must only accept tokens for its own audience, which is this authorization server.
	if e.request.Audience[0] != r.config.Issuer {
		return nil, errRequest(nil, "The Claim 'aud' is not the Entity Identifier of this authorization server.")
	}

	// A registration is kept for this long after it expired, so that no older request is recognized.
	// ASVS v5.0.0-9.2.1: a token is only accepted within a limited time, so a request issued more than 24 hours ago is
	// refused.
	if !r.now(ctx).Before(time.Unix(e.request.IssuedAt, 0).Add(evidenceLifespan)) {
		return nil, errRequest(nil, "The request was issued more than 24 hours ago.")
	}

	if err = r.checkIdentifier(ctx, e.request.Subject); err != nil {
		return nil, err
	}

	if err = r.prepareChains(ctx, e, chain); err != nil {
		return nil, err
	}

	return e, nil
}

func (r *Resolver) checkIdentifier(ctx context.Context, id string) (err error) {
	// The configuration of the registration types may have no issuer.
	if id == r.config.Issuer {
		return errClient("The entity is this authorization server.")
	}

	// ASVS v5.0.0-13.2.4: outbound communication should be limited by an allowlist, which this enforces when
	// AllowedDomainSuffixes is set, which is not the default.
	if !isDomainAllowed(id, r.config.AllowedDomainSuffixes) {
		return errClient("The host of the Entity Identifier is not permitted.")
	}

	return oauth2.ValidateOpenIDFederationClientIdentifier(ctx, r.config.RegistrationTypes, r, id)
}

// prepareChains validates the Trust Chains of the request and selects the Trust Anchor.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
func (r *Resolver) prepareChains(ctx context.Context, e *enrollment, body []string) (err error) {
	chain, peer := e.request.TrustChainHeader(), e.request.PeerTrustChainHeader()

	if body != nil {
		if chain != nil || peer != nil {
			return errRequest(nil, "The header parameters 'trust_chain' and 'peer_trust_chain' are not permitted when the body of the request is a Trust Chain.")
		}

		chain = body
	}

	if len(chain) != 0 {
		if err = r.prepareChain(ctx, e, chain, body == nil); err != nil {
			return err
		}
	} else if r.config.RequireTrustChain {
		return errRefusedChain(nil, "A Trust Chain is required in the request.")
	}

	if len(peer) == 0 {
		return nil
	}

	var own *federation.TrustChain

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the peer chain is validated
	// to a configured Trust Anchor.
	if own, err = r.config.Chains.ValidateTrustChain(peer, federation.WithClock(r.provided(ctx))); err != nil {
		return errRefusedChain(toRFC6749(err), "The 'peer_trust_chain' is not valid.")
	}

	// ASVS v5.0.0-9.2.3: a token must be intended for this service, so the peer chain must begin at this authorization
	// server.
	if own.Subject != r.config.Issuer {
		return errRefusedChain(nil, "The 'peer_trust_chain' does not begin at this authorization server.")
	}

	if e.anchor != "" && e.anchor != own.TrustAnchor {
		return errRefusedChain(nil, "The 'peer_trust_chain' and the 'trust_chain' end at different Trust Anchors.")
	}

	e.anchor = own.TrustAnchor

	return nil
}

func (r *Resolver) prepareChain(ctx context.Context, e *enrollment, chain []string, header bool) (err error) {
	id := e.request.Subject

	if header {
		err = r.checkFirstEntry(ctx, id, chain[0])
	}

	if err == nil {
		// Only the path is that of the 'trust_chain', and the metadata is that of the request.
		raw := append([]string{e.request.Compact()}, chain[1:]...)

		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, so the chain is validated
		// to a configured Trust Anchor.
		if e.chain, err = r.config.Chains.ValidateTrustChain(raw, federation.WithRegistrationRequest(e.request.Compact()), federation.WithClock(r.provided(ctx))); err == nil {
			e.anchor = e.chain.TrustAnchor

			return nil
		}
	}

	if errors.Is(err, federation.ErrServerError) {
		return toRFC6749(err)
	}

	// The response must have the Trust Anchor which the entity selected.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	// ASVS v5.0.0-9.1.3: key material must come from a pre-configured trusted source, so another Trust Anchor is
	// refused.
	if e.anchor = rootOf(chain); e.anchor != "" && !slices.Contains(r.config.Chains.TrustAnchors(), e.anchor) {
		return errorsx.WithStack(oauth2.ErrInvalidTrustAnchor.WithDebugf("The Trust Chain of the request of the Federation Entity %q ends at %q.", id, e.anchor))
	}

	if r.config.RequireTrustChain {
		return errRefusedChain(toRFC6749(err), "The Trust Chain of the request is not valid.")
	}

	e.lost = append(e.lost, errIgnored(id, quote(err)))

	return nil
}

// checkFirstEntry returns an error unless the first entry of a 'trust_chain' is an Entity Configuration of the entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
func (r *Resolver) checkFirstEntry(ctx context.Context, id, compact string) (err error) {
	var statement *federation.EntityStatement

	if statement, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, r.options(ctx)); err != nil {
		return err
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so the first statement must be the Entity Configuration of
	// the entity.
	if statement.Issuer != id || statement.Subject != id {
		return federation.ErrInvalidTrustChain.WithDescription("The first entry of the 'trust_chain' is not an Entity Configuration of the entity.")
	}

	// ASVS v5.0.0-9.1.1: the signature must be verified before the content of a token is used.
	return statement.VerifySignature(statement.JWKS)
}

// rootOf returns who issued the last statement of a Trust Chain which is not valid, or the empty string. It is what the
// sender wrote, and is only used to refuse the request or to limit discovery to a configured Trust Anchor, so it is read
// from a statement with a repeated member too.
func rootOf(raw []string) (id string) {
	parts := strings.Split(raw[len(raw)-1], ".")

	if len(parts) != 3 {
		return ""
	}

	var claims map[string]json.RawMessage

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil || json.Unmarshal(claims[consts.ClaimIssuer], &id) != nil {
		return ""
	}

	return id
}

func (h *RegistrationHandler) enroll(ctx context.Context, e *enrollment) (err error) {
	r, id := h.config.Resolver, e.request.Subject

	r.prune(ctx)

	var current *oauth2.OpenIDFederationRegistration

	if current, err = r.load(ctx, id); err != nil {
		return err
	}

	t := tierExplicit

	switch {
	case current != nil && r.isSignedByStoredKey(ctx, e.request, current):
		// Only the entity itself is told at once that it is registered.
		if err = checkReplay(e.request, current); err != nil {
			return err
		}

		t = tierStored
	case e.chain != nil:
		t = tierChain
	}

	limits, domain := r.limiter(t), registrableDomain(id)

	// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: excessive calls to costly functions must be limited, so resolutions are limited
	// for each domain and in total.
	if reached := limits.acquire(domain, t, r.now(ctx)); reached != "" {
		return errLimit(id, reached)
	}

	var (
		done   = make(chan struct{})
		result = &resolution{}
	)

	go h.run(ctx, e, current, result, done, func() { limits.release(domain) })

	timer := time.NewTimer(r.config.ResolutionTimeout + waitGrace)
	defer timer.Stop()

	select {
	case <-done:
		return result.err
	case <-ctx.Done():
		return errTemporary("The request ended before the Federation Entity %q was registered.", id)
	case <-timer.C:
		return errTemporary("The Federation Entity %q was not registered in time.", id)
	}
}

func (h *RegistrationHandler) run(ctx context.Context, e *enrollment, current *oauth2.OpenIDFederationRegistration, result *resolution, done chan struct{}, release func()) {
	r := h.config.Resolver

	defer func() {
		// ASVS v5.0.0-16.5.4: a last resort handler must catch unhandled errors, so a panic becomes an error.
		if recovered := recover(); recovered != nil {
			result.registration, result.err = nil, errServer("The Federation Entity %q could not be registered as a panic occurred: %q.", e.request.Subject, fmt.Sprint(recovered))
		}

		if result.registration == nil && result.err == nil {
			result.err = errServer("The Federation Entity %q could not be registered as the registration ended without a result.", e.request.Subject)
		}

		lost := e.lost

		release()

		close(done)

		for _, err := range lost {
			r.report(context.WithoutCancel(ctx), err)
		}
	}()

	// ASVS v5.0.0-15.2.2: a slow dependency must not exhaust resources, so the resolution has a timeout.
	within, cancel := context.WithTimeout(ctx, r.config.ResolutionTimeout)
	defer cancel()

	result.registration, result.err = h.admit(within, e, current)
}

func (h *RegistrationHandler) admit(ctx context.Context, e *enrollment, current *oauth2.OpenIDFederationRegistration) (registration *oauth2.OpenIDFederationRegistration, err error) {
	r, id := h.config.Resolver, e.request.Subject

	if current == nil {
		if err = r.checkDomainLimit(ctx, id); err != nil {
			return nil, err
		}
	}

	// ASVS v5.0.0-10.4.7: the risk of a malicious registration must be mitigated, so the key of the request must be
	// confirmed by what the entity publishes itself.
	published, err := r.vouch(ctx, e.request, current)

	unconfirmed, ok := errors.AsType[*unconfirmedError](err)
	if err != nil && !ok {
		return nil, err
	}

	// The superiors of a Trust Chain of the request are asked nothing unless they are trusted.
	if err = r.checkSuperiors(unconfirmed, e.chain); err != nil {
		return nil, err
	}

	a := &admission{registrationType: oauth2.OpenIDFederationRegistrationTypeExplicit, methods: r.permittedAuthMethods(ctx, h.config.AllowClientSecret), lost: &e.lost}

	if a.chain, err = r.obtainRequested(ctx, e, current); err != nil {
		return nil, err
	}

	// See: https://openid.net/specs/openid-federation-1_0.html#section-9
	if err = r.checkSuperiors(unconfirmed, a.chain); err != nil {
		return nil, err
	}

	if err = h.checkClients(ctx, id); err != nil {
		return nil, err
	}

	var secret GeneratedClientSecret

	if h.config.AllowClientSecret {
		a.secret = func(ctx context.Context) (digest string, err error) {
			secret, err = h.newSecret(ctx, id)

			return secret.Digest, err
		}
	}

	var response string

	a.respond = func(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (err error) {
		response, err = h.respond(ctx, e, a.chain, registration, secret.Plain)

		return err
	}

	// ASVS v5.0.0-15.4.2: a check and the action which depends on it must be atomic, so the replay check runs again
	// when the registration is stored.
	a.check = func(stored *oauth2.OpenIDFederationRegistration) (err error) {
		if err = checkReplay(e.request, stored); err != nil || published || versionOf(stored) == versionOf(current) {
			return err
		}

		// What decided about the key is no longer what is stored, and a key of what is stored decides the same.
		if r.isSignedByStoredKey(ctx, e.request, stored) {
			return nil
		}

		return errTemporaryCause(errChanged, "The Federation Entity %q was registered by another request.", id)
	}

	if registration, err = r.register(ctx, a); err != nil {
		return nil, errRegistration(err, e.request, a.chain)
	}

	e.response = response

	return registration, nil
}

// vouch returns an error unless the entity vouches for the key which signed the request, and whether it did so at its
// own location. Anyone can make a request which names an entity and a superior of its choice. The error is an
// unconfirmedError for an entity which publishes nothing, or does not answer.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func (r *Resolver) vouch(ctx context.Context, request *federation.EntityStatement, current *oauth2.OpenIDFederationRegistration) (published bool, err error) {
	id := request.Subject

	statement, err := r.published(ctx, id)
	if err == nil {
		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, which are those the entity
		// publishes at its own location.
		if err = request.VerifySignature(statement.JWKS); err != nil {
			return false, errUnconfirmed(err, id, "its Entity Configuration does not have the key")
		}

		r.remember(ctx, id)

		return true, nil
	}

	final := oauth2.IsOutermostError(err, oauth2.ErrNotFound)

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustChain):
		if r.isSignedByStoredKey(ctx, request, current) {
			return false, nil
		}

		return false, errUnconfirmed(err, id, "its Entity Configuration is not valid")
	case !final && !oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable):
		return false, err
	case r.hasDocument(ctx, id):
		if final {
			return false, errUnconfirmed(err, id, "it may be that of a Client ID Metadata Document and publishes no Entity Configuration")
		}

		return false, err
	case final:
		return false, &unconfirmedError{cause: errUnconfirmed(err, id, "it publishes no Entity Configuration and a superior of its Trust Chain is not trusted")}
	case r.isSignedByStoredKey(ctx, request, current):
		return false, nil
	default:
		return false, &unconfirmedError{cause: err}
	}
}

// unconfirmedError is the refusal of an entity which gives no Entity Configuration, unless its superiors are trusted.
type unconfirmedError struct {
	cause error
}

func (e *unconfirmedError) Error() (message string) {
	return e.cause.Error()
}

func (r *Resolver) checkSuperiors(unconfirmed *unconfirmedError, chain *federation.TrustChain) (err error) {
	if unconfirmed == nil || chain == nil || r.hasTrustedSuperiors(chain) {
		return nil
	}

	return unconfirmed.cause
}

// hasTrustedSuperiors returns whether a Trust Anchor of Config.Chains or one of Config.TrustedIntermediates issued
// every Subordinate Statement of the Trust Chain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (r *Resolver) hasTrustedSuperiors(chain *federation.TrustChain) (trusted bool) {
	anchors := r.config.Chains.TrustAnchors()

	for _, statement := range chain.Statements[1:] {
		// ASVS v5.0.0-9.1.3: key material must come from a pre-configured trusted source, so each issuer must be a
		// Trust Anchor or a trusted Intermediate Entity.
		if !slices.Contains(anchors, statement.Issuer) && !slices.Contains(r.config.TrustedIntermediates, statement.Issuer) {
			return false
		}
	}

	return len(chain.Statements) > 1
}

func (r *Resolver) isSignedByStoredKey(ctx context.Context, request *federation.EntityStatement, current *oauth2.OpenIDFederationRegistration) (signed bool) {
	if current == nil {
		return false
	}

	keys := r.storedKeys(ctx, current)

	return keys != nil && request.VerifySignature(keys) == nil
}

// obtainRequested returns the Trust Chain of the request, whose first statement is the request.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func (r *Resolver) obtainRequested(ctx context.Context, e *enrollment, current *oauth2.OpenIDFederationRegistration) (chain *federation.TrustChain, err error) {
	id := e.request.Subject

	if e.chain != nil && (current == nil || r.config.RequireTrustChain) {
		if chain, err = r.confirmChain(ctx, e.chain, e.chain.Statements[0]); err == nil || r.config.RequireTrustChain {
			return chain, err
		}

		e.lost = append(e.lost, errIgnored(id, quote(err)))
	}

	opts := []federation.ResolveOption{federation.WithRegistrationRequest(e.request.Compact()), federation.WithFreshStatements()}

	if e.anchor != "" {
		opts = append(opts, federation.WithTrustAnchors(e.anchor))
	}

	if chain, err = r.config.Chains.Resolve(ctx, id, append(opts, federation.WithClock(r.provided(ctx)))...); err != nil {
		return nil, refused(id, err)
	}

	return chain, nil
}

func (h *RegistrationHandler) checkClients(ctx context.Context, id string) (err error) {
	switch _, err = h.config.Clients.GetClient(ctx, id); {
	// ASVS v5.0.0-10.4.7: the risk of a malicious registration must be mitigated, so the identifier of an existing
	// client can not be taken over.
	case err == nil:
		return errClient("The Entity Identifier is that of a client which is not registered through OpenID Federation.")
	case oauth2.IsOutermostError(err, oauth2.ErrNotFound):
		return nil
	case ctx.Err() != nil:
		return errTemporary("The client %q could not be read in time: %s.", id, quote(err))
	default:
		return errServer("The client %q could not be read: %s.", id, quote(err))
	}
}

func (h *RegistrationHandler) newSecret(ctx context.Context, id string) (secret GeneratedClientSecret, err error) {
	strategy := h.config.SecretStrategy

	if strategy == nil {
		strategy = h.bcryptSecret
	}

	if secret, err = strategy(ctx); err != nil {
		return GeneratedClientSecret{}, errServer("The client secret of the Federation Entity %q could not be made: %s.", id, quote(err))
	}

	// ASVS v5.0.0-11.4.2: a secret must be stored as a digest, so a strategy which returns the plain value as the
	// digest is refused.
	if secret.Digest == "" || secret.Plain == "" || secret.Digest == secret.Plain {
		return GeneratedClientSecret{}, errServer("The secret strategy returned no client secret or no digest for the Federation Entity %q.", id)
	}

	// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.2
	for i := range len(secret.Plain) {
		if secret.Plain[i] < 0x20 || secret.Plain[i] > 0x7e {
			return GeneratedClientSecret{}, errServer("The secret strategy returned a client secret with a character which is not permitted for the Federation Entity %q.", id)
		}
	}

	return secret, nil
}

func (h *RegistrationHandler) bcryptSecret(ctx context.Context) (secret GeneratedClientSecret, err error) {
	cost := oauth2.DefaultBCryptWorkFactor

	if provider, ok := h.config.Resolver.config.ValidatorConfig.(interface {
		GetBCryptCost(ctx context.Context) int
	}); ok {
		cost = provider.GetBCryptCost(ctx)
	}

	var sequence []rune

	// ASVS v5.0.0-11.5.1: a secret needs at least 128 bits of entropy from a CSPRNG; 43 alphanumeric characters have
	// about 256.
	if sequence, err = randx.RuneSequence(secretLength, randx.AlphaNum); err != nil {
		return GeneratedClientSecret{}, err
	}

	plain := string(sequence)

	// ASVS v5.0.0-11.4.2: a secret must be stored with an approved password hash, which is bcrypt.
	digest, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return GeneratedClientSecret{}, err
	}

	return GeneratedClientSecret{Digest: string(digest), Plain: plain}, nil
}

// checkReplay returns an error when the request was not issued later than the last one which registered the entity.
// The IssuedAt of an explicit registration is the time of its request, also in a storage which lost the RequestedAt.
// That of an automatic registration is not compared, as anyone can have its Entity Configuration renewed.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func checkReplay(request *federation.EntityStatement, current *oauth2.OpenIDFederationRegistration) (err error) {
	if current == nil {
		return nil
	}

	issued := time.Unix(request.IssuedAt, 0)

	later := current.RegistrationType == oauth2.OpenIDFederationRegistrationTypeAutomatic || current.IssuedAt.Before(issued)

	// ASVS v5.0.0-2.3.1: a flow must run in order and without replay, so a request which is not newer than the last one
	// is refused.
	if later && current.RequestedAt.Before(issued) {
		return nil
	}

	return errRequest(nil, "The request was not issued later than the registration of the entity.")
}

func versionOf(registration *oauth2.OpenIDFederationRegistration) (version uint64) {
	if registration == nil {
		return 0
	}

	return registration.Version
}

// errRegistration returns the error for metadata which is refused. It is one of the entity only when no superior
// changed what is refused.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2
func errRegistration(err error, request *federation.EntityStatement, chain *federation.TrustChain) error {
	if !oauth2.IsOutermostError(err, oauth2.ErrInvalidMetadata) {
		return err
	}

	sent, resolved := request.Metadata[federation.EntityTypeOpenIDRelyingParty], chain.Metadata[federation.EntityTypeOpenIDRelyingParty]

	var refusal *federation.Error

	switch {
	case errors.Is(err, oauth2.ErrInvalidRedirectURI):
		if isSame(sent[consts.ClientMetadataRedirectURIs], resolved[consts.ClientMetadataRedirectURIs]) {
			refusal = errInvalidRedirectURI
		}
	case isSame(sent, resolved):
		refusal = errInvalidClientMetadata
	}

	if refusal == nil {
		refusal = federation.ErrInvalidMetadata.WithDescription("The metadata which results from the metadata policies of the superiors is not accepted by this authorization server.")
	}

	if reason := reasonOf(err); reason != "" {
		refusal = refusal.WithDescription("%s %s", refusal.Description, reason)
	}

	return refusal.WithCause(&quotedError{cause: err})
}

// reasonOf returns what the entity may read about its metadata.
func reasonOf(err error) (reason string) {
	if detail, ok := errors.AsType[*detailError](err); ok {
		return strings.ReplaceAll(detail.text, "\"", "'")
	}

	for e := err; e != nil; e = errors.Unwrap(e) {
		// ASVS v5.0.0-16.5.1: internal details must not reach the consumer, so what another server answered is
		// withheld.
		if _, withheld := e.(*withheldError); withheld { //nolint:errorlint
			return ""
		}

		rfc, ok := e.(*oauth2.RFC6749Error) //nolint:errorlint
		if ok && (rfc.ErrorField == oauth2.ErrInvalidRedirectURI.ErrorField || rfc.ErrorField == oauth2.ErrInvalidClientMetadata.ErrorField) {
			return rfc.HintField
		}
	}

	return ""
}

func isSame(a, b any) (same bool) {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)

	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// toFederation returns the *federation.Error of an error of the Resolver.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func toFederation(err error) error {
	// The cause of one may be an error of the Resolver.
	if e, ok := err.(*federation.Error); ok { //nolint:errorlint
		return e
	}

	var refusal *federation.Error

	switch {
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustChain):
		refusal = federation.ErrInvalidTrustChain
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidTrustAnchor):
		refusal = federation.ErrInvalidTrustAnchor
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidMetadata):
		refusal = federation.ErrInvalidMetadata
	case oauth2.IsOutermostError(err, oauth2.ErrInvalidClient):
		refusal = federation.ErrInvalidClient
	case oauth2.IsOutermostError(err, oauth2.ErrTemporarilyUnavailable):
		refusal = federation.ErrTemporarilyUnavailable
	default:
		refusal = federation.ErrServerError
	}

	// ASVS v5.0.0-16.5.1: internal details must not reach the consumer, so a server error has no detail.
	if detail, ok := errors.AsType[*detailError](err); ok && refusal.Status < http.StatusInternalServerError {
		refusal = refusal.WithDescription("%s", detail.text)
	}

	return refusal.WithCause(&quotedError{cause: err})
}

// errStatement returns the error for a request which is not a valid Entity Configuration.
func errStatement(err error) error {
	e, ok := errors.AsType[*federation.Error](err)
	if !ok || e.Code != federation.ErrInvalidTrustChain.Code {
		return toRFC6749(err)
	}

	return errRequest(err, "%s", e.Description)
}

func errRequest(cause error, description string, args ...any) error {
	e := federation.ErrInvalidRequest.WithDescription(description, args...)

	if cause != nil {
		e = e.WithCause(&quotedError{cause: cause})
	}

	return e
}

func withStatus(status int, err error) error {
	e, ok := errors.AsType[*federation.Error](err)
	if !ok {
		return err
	}

	c := *e
	c.Status = status

	return &c
}

func errClient(text string) error {
	return errorsx.WithStack(oauth2.ErrInvalidClient.WithWrap(&detailError{text: text}).WithDebug(text))
}

// errRefusedChain returns ErrInvalidTrustChain with the text, or the cause when it has another meaning.
func errRefusedChain(cause error, text string) error {
	if _, ok := oauth2.AsRFC6749Error(cause); ok && !oauth2.IsOutermostError(cause, oauth2.ErrInvalidTrustChain) {
		return cause
	}

	debug := text

	if cause != nil {
		debug += " " + quote(cause)
	}

	return errorsx.WithStack(oauth2.ErrInvalidTrustChain.WithWrap(&detailError{text: text}).WithDebug(debug))
}

// errUnconfirmed has one text for every reason, as another party must not learn what is stored or published.
func errUnconfirmed(cause error, id, reason string) error {
	// ASVS v5.0.0-16.5.1: a security sensitive error must have a generic message, so every reason has the same text.
	return errRefusedChain(errChain(id, "The key which signed the request is not confirmed, as %s: %s.", reason, quote(cause)), "The entity does not confirm the key which signed the request.")
}

var (
	_ http.Handler = (*RegistrationHandler)(nil)
)
