// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/jose"
)

// StatementKind is the form of an Entity Statement, which selects the 'typ' header parameter, the Claims and the
// header parameters which ParseEntityStatement requires and permits.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
type StatementKind int

const (
	// KindEntityStatement is an Entity Configuration or a Subordinate Statement, which has the 'typ'
	// 'entity-statement+jwt' and has neither the 'aud' or 'trust_anchor' Claim nor the 'trust_chain' or
	// 'peer_trust_chain' header parameter.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	KindEntityStatement StatementKind = iota

	// KindExplicitRegistrationRequest is the Entity Configuration of an Explicit Registration request, which has the
	// 'typ' 'entity-statement+jwt', has the 'aud' Claim with a single value, the 'authority_hints' Claim and the
	// 'metadata' Claim with the Entity Type 'openid_relying_party', and is permitted to have the 'trust_chain' and
	// 'peer_trust_chain' header parameters.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
	KindExplicitRegistrationRequest

	// KindExplicitRegistrationResponse is the Entity Statement of an Explicit Registration response, which has the
	// 'typ' 'explicit-registration-response+jwt', has the 'aud' Claim with the single value of the 'sub' Claim, the
	// 'trust_anchor' Claim, the 'authority_hints' Claim with a single value and the 'metadata' Claim with the Entity
	// Type 'openid_relying_party', is permitted to have no 'jwks' Claim and the 'trust_chain' and 'peer_trust_chain'
	// header parameters, and has no other Claim which only an Entity Configuration or only a Subordinate Statement is
	// permitted to have.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	KindExplicitRegistrationResponse
)

// TrustMarkEntry is an element of the 'trust_marks' Claim of an Entity Configuration. The type is the same as the
// 'trust_mark_type' Claim of the Trust Mark.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
type TrustMarkEntry struct {
	// Type is the value of 'trust_mark_type', the identifier of the type of the Trust Mark.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	Type string `json:"trust_mark_type"`

	// TrustMark is the value of 'trust_mark', the signed JWT which is the Trust Mark. Its signature is not verified.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMark string `json:"trust_mark"`
}

// TrustMarkOwner is a value of the 'trust_mark_owners' Claim of an Entity Configuration, the owner of a Trust Mark
// type identifier.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
type TrustMarkOwner struct {
	// Subject is the value of 'sub', the Entity Identifier of the Trust Mark Owner.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	Subject string

	// JWKS is the value of 'jwks', the public Federation Entity Keys of the Trust Mark Owner, each with a unique
	// 'kid'. A key which is not usable is absent, as it is from the JWKS of an EntityStatement, and the set is empty
	// and not nil when no key is usable: no Trust Mark delegation of the owner then validates.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	JWKS *jose.JSONWebKeySet

	keyExpiries map[string]int64
}

// MarshalJSON returns the value of the 'trust_mark_owners' Claim for one Trust Mark type identifier: 'sub' and
// 'jwks', whose 'keys' is the empty array for a JWKS which is nil or has no key. An owner which ParseEntityStatement
// refuses is an error: a Subject which is not an Entity Identifier, and a key which is not a public key or has no
// 'kid' which no other has.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (o TrustMarkOwner) MarshalJSON() (data []byte, err error) {
	keys := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}

	if o.JWKS != nil && len(o.JWKS.Keys) != 0 {
		keys = o.JWKS
	}

	if data, err = json.Marshal(map[string]any{claimSubject: o.Subject, claimJWKS: keys}); err != nil {
		return nil, err
	}

	if _, err = decodeTrustMarkOwner(data, nil); err != nil {
		return nil, fmt.Errorf("federation: the Trust Mark Owner %w", err)
	}

	return data, nil
}

// UnmarshalJSON reads a value of the 'trust_mark_owners' Claim as ParseEntityStatement reads it, which is the form
// that MarshalJSON returns. A key which is not usable at the current time is absent, and the JWKS is empty and not nil
// when no key is usable. A value which ParseEntityStatement refuses is an error and changes nothing, as are the JSON
// value null and member names of the Go fields.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (o *TrustMarkOwner) UnmarshalJSON(data []byte) (err error) {
	var decoded TrustMarkOwner

	if err = refuseNull(data); err != nil {
		return fmt.Errorf("federation: the Trust Mark Owner is not a JSON object: %w", err)
	}

	if decoded, err = decodeTrustMarkOwner(data, nil); err != nil {
		return fmt.Errorf("federation: the Trust Mark Owner %w", err)
	}

	*o = decoded

	return nil
}

// EntityStatement is an Entity Configuration, a Subordinate Statement, or the Entity Statement of an Explicit
// Registration request or response. The contents of a statement which ParseEntityStatement returns are not verified.
// A signature which VerifySignature validates with the keys of the 'jwks' Claim of the statement itself shows only
// that an Entity Configuration is consistent with itself, and does not make its contents trusted: only a Trust Chain
// to a TrustAnchor which ValidateTrustChain accepted establishes trust in a statement.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
type EntityStatement struct {
	// Issuer is the value of 'iss', the Entity Identifier of the issuer.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Issuer string

	// Subject is the value of 'sub', the Entity Identifier of the subject.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Subject string

	// IssuedAt is the value of 'iat' in seconds since the epoch. A value with a fraction is rounded up, after it is
	// compared with the current time as it is.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	IssuedAt int64

	// ExpiresAt is the value of 'exp' in seconds since the epoch. A value with a fraction is rounded down, after it is
	// compared with the current time as it is.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	ExpiresAt int64

	// JWKS is the value of 'jwks', the public Federation Entity Keys of the subject, each with a unique 'kid'. A key
	// which is not usable is absent: a key of a type which is not understood, a key which does not parse, an RSA key
	// of fewer than 2048 bits, and a key which has a 'revoked' member, an 'exp' member which is not a number after
	// the current time or an 'nbf' member which is not a number at or before it, within Options.ClockSkew. The
	// value is nil only in an Explicit Registration response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	// See: https://openid.net/specs/openid-federation-1_0.html#section-20.7
	JWKS *jose.JSONWebKeySet

	// Metadata is the value of 'metadata'. A nil value is an absent Claim.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
	Metadata Metadata

	// Crit is the value of 'crit', the names of the Claims which are not defined by the specification and are
	// understood and processed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-13.4
	Crit []string

	// AuthorityHints is the value of 'authority_hints', the Entity Identifiers of the Immediate Superiors, which is
	// never the empty array. It is present only in an Entity Configuration and in an Explicit Registration response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	AuthorityHints []string

	// TrustAnchorHints is the value of 'trust_anchor_hints', the Entity Identifiers of the Trust Anchors which the
	// Entity trusts, which is never the empty array. It is present only in an Entity Configuration.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustAnchorHints []string

	// TrustMarks is the value of 'trust_marks'. It is present only in an Entity Configuration. No Trust Mark is
	// validated.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMarks []TrustMarkEntry

	// TrustMarkIssuers is the value of 'trust_mark_issuers', the Entity Identifiers of the issuers which are trusted
	// for each Trust Mark type identifier, where an empty array trusts every issuer. It is present only in an Entity
	// Configuration and is ignored unless the Entity is a Trust Anchor.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMarkIssuers map[string][]string

	// TrustMarkOwners is the value of 'trust_mark_owners', the owner of each Trust Mark type identifier. It is
	// present only in an Entity Configuration and is ignored unless the Entity is a Trust Anchor.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
	TrustMarkOwners map[string]TrustMarkOwner

	// Constraints is the value of 'constraints'. It is present only in a Subordinate Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	Constraints *Constraints

	// MetadataPolicy is the value of 'metadata_policy'. It is present only in a Subordinate Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	MetadataPolicy MetadataPolicy

	// MetadataPolicyCrit is the value of 'metadata_policy_crit', the names of the metadata policy operators which are
	// not defined by the specification and are understood and processed, which is never the empty array. It is
	// present only in a Subordinate Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	MetadataPolicyCrit []string

	// SourceEndpoint is the value of 'source_endpoint', the URL of the fetch endpoint which issued the statement. It
	// is present only in a Subordinate Statement.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.3
	SourceEndpoint string

	// Audience is the value of 'aud', which is present only in an Explicit Registration request or response and has
	// one value.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.4
	Audience []string

	// TrustAnchor is the value of 'trust_anchor', the Entity Identifier of the Trust Anchor which the OP selected. It
	// is present only in an Explicit Registration response.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.5
	TrustAnchor string

	// Extra are the Claims which are not defined by the specification, by their names.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1
	Extra map[string]json.RawMessage

	compact        string
	jws            *parsedJWS
	raw            map[string]json.RawMessage
	keyExpiries    map[string]int64
	trustChain     []string
	peerTrustChain []string
}

// ParseEntityStatement returns the Entity Statement of the JWS Compact Serialization, after every validation step of
// Section 3.2 which needs only the statement itself. The signature is not verified: the contents of the statement are
// not verified and MUST NOT be trusted, which only a Trust Chain that ValidateTrustChain accepted establishes. The
// current time is taken once. A statement which is larger than Options.MaxStatementBytes is refused before it is
// parsed. The 'iat' Claim is a number after the epoch which is not in the future, and the 'exp' Claim is a number
// which is not in the past, within Options.ClockSkew. A key of a 'jwks' which is revoked, is expired, is not yet
// valid or is an RSA key of fewer than 2048 bits is left out of it, and a 'jwks' without a key which remains is
// refused, except the 'jwks' of a value of 'trust_mark_owners' and that of an Explicit Registration response, which no
// signature of a Trust Chain is verified with and which is then the empty set. The 'jwks' Claim of an Explicit
// Registration request, of which the response has a copy, is refused when SignEntityStatement refuses it: it has a key
// of any type with a member of a private or symmetric key, or no usable key which verifies a signature. A 'trust_chain'
// or 'peer_trust_chain' header parameter has at most 13 Entity Statements. A statement which is refused is an
// ErrInvalidTrustChain, and a kind which is not known and an Options.Algorithms without an algorithm which is accepted
// are an ErrServerError.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
func ParseEntityStatement(compact string, kind StatementKind, opts *Options) (statement *EntityStatement, err error) {
	var typ string

	switch kind {
	case KindEntityStatement, KindExplicitRegistrationRequest:
		typ = TypeEntityStatement
	case KindExplicitRegistrationResponse:
		typ = TypeExplicitRegistrationResponse
	default:
		return nil, ErrServerError.WithCause(errors.New("federation: the kind of the Entity Statement is not known"))
	}

	if err = opts.check(); err != nil {
		return nil, err
	}

	if int64(len(compact)) > opts.statementLimit(kind) {
		return nil, statementError(nil, "The Entity Statement is larger than is permitted.")
	}

	p := &statementParser{statement: &EntityStatement{compact: compact}, kind: kind, opts: atOneTime(opts)}

	if p.statement.jws, err = parseJWS(compact, typ, opts); err != nil {
		return nil, statementJWSError(err)
	}

	if err = p.read(p.statement.jws.payload); err != nil {
		return nil, err
	}

	return p.statement, nil
}

// IsEntityConfiguration reports whether the 'iss' Claim and the 'sub' Claim are identical, which makes the statement
// an Entity Configuration and not a Subordinate Statement.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (s *EntityStatement) IsEntityConfiguration() (is bool) {
	return s != nil && s.Issuer != "" && s.Issuer == s.Subject
}

// VerifySignature returns an ErrInvalidTrustChain unless the signature of the statement validates with the one key of
// the keys which has the 'kid' of the statement. The keys are the Federation Entity Keys of the issuer: the 'jwks' of
// the Subordinate Statement of a superior about the issuer, and the keys which were distributed out of band for a
// Trust Anchor. The 'jwks' of an Entity Configuration validates its own signature, which Section 3.2 requires and
// which shows only that the statement is consistent with itself: it does not establish trust, which only a Trust
// Chain that ValidateTrustChain accepted does. A check which fails does not undo one which succeeded before, and the
// method is safe for concurrent use.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func (s *EntityStatement) VerifySignature(keys *jose.JSONWebKeySet) (err error) {
	if s == nil || s.jws == nil {
		return statementError(errors.New("federation: the Entity Statement was not parsed"), "The Entity Statement has no signature.")
	}

	if err = s.jws.verify(keys); err != nil {
		return statementJWSError(err)
	}

	return nil
}

// Compact returns the JWS Compact Serialization which the statement was parsed from.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3
func (s *EntityStatement) Compact() (compact string) {
	if s == nil {
		return ""
	}

	return s.compact
}

// TrustChainHeader returns a copy of the 'trust_chain' header parameter, which only an Explicit Registration request
// or response is permitted to have. No statement in it is validated.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
func (s *EntityStatement) TrustChainHeader() (chain []string) {
	if s == nil {
		return nil
	}

	return slices.Clone(s.trustChain)
}

// PeerTrustChainHeader returns a copy of the 'peer_trust_chain' header parameter, which only an Explicit Registration
// request or response is permitted to have. No statement in it is validated.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.4
func (s *EntityStatement) PeerTrustChainHeader() (chain []string) {
	if s == nil {
		return nil
	}

	return slices.Clone(s.peerTrustChain)
}

// RawClaim returns a copy of the JSON value of the Claim as the statement has it, which for the 'jwks' Claim has the
// keys which are absent from JWKS as well. Before VerifySignature has succeeded once, as it has for every statement
// of a TrustChain, the value is not verified and is not returned: the result is nil and false, as it is for a Claim
// which the statement does not have. A signature which validated with the keys of the statement itself verifies no
// more than that.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
func (s *EntityStatement) RawClaim(name string) (raw json.RawMessage, ok bool) {
	if !s.verified() {
		return nil, false
	}

	if raw, ok = s.raw[name]; !ok {
		return nil, false
	}

	return slices.Clone(raw), true
}

func (s *EntityStatement) verified() (verified bool) {
	return s != nil && s.jws != nil && s.jws.verified.Load()
}

func (s *EntityStatement) claims() (claims map[string]any) {
	claims = map[string]any{}

	if s == nil {
		return claims
	}

	for name, value := range s.Extra {
		if !slices.Contains(statementClaimNames, name) {
			claims[name] = value
		}
	}

	set := func(name string, present bool, value func() any) {
		if present {
			claims[name] = value()
		}
	}

	set(claimIssuer, s.Issuer != "", func() any { return s.Issuer })
	set(claimSubject, s.Subject != "", func() any { return s.Subject })
	set(claimIssuedAt, true, func() any { return s.IssuedAt })
	set(claimExpiresAt, true, func() any { return s.ExpiresAt })
	set(claimJWKS, s.JWKS != nil, func() any { return s.JWKS })
	set(claimMetadata, s.Metadata != nil, func() any { return s.Metadata })
	set(claimCritical, s.Crit != nil, func() any { return s.Crit })
	set(claimAuthorityHints, s.AuthorityHints != nil, func() any { return s.AuthorityHints })
	set(claimTrustAnchorHints, s.TrustAnchorHints != nil, func() any { return s.TrustAnchorHints })
	set(claimTrustMarks, s.TrustMarks != nil, func() any { return s.TrustMarks })
	set(claimTrustMarkIssuers, s.TrustMarkIssuers != nil, s.trustMarkIssuersClaim)
	set(claimTrustMarkOwners, s.TrustMarkOwners != nil, func() any { return s.TrustMarkOwners })
	set(claimConstraints, s.Constraints != nil, func() any { return s.Constraints })
	set(claimMetadataPolicy, s.MetadataPolicy != nil, func() any { return s.MetadataPolicy })
	set(claimMetadataPolicyCritical, s.MetadataPolicyCrit != nil, func() any { return s.MetadataPolicyCrit })
	set(claimSourceEndpoint, s.SourceEndpoint != "", func() any { return s.SourceEndpoint })
	set(claimAudience, len(s.Audience) != 0, s.audienceClaim)
	set(claimTrustAnchor, s.TrustAnchor != "", func() any { return s.TrustAnchor })

	return claims
}

func (s *EntityStatement) trustMarkIssuersClaim() (claim any) {
	issuers := make(map[string][]string, len(s.TrustMarkIssuers))

	for name, values := range s.TrustMarkIssuers {
		issuers[name] = append([]string{}, values...)
	}

	return issuers
}

func (s *EntityStatement) audienceClaim() (claim any) {
	if len(s.Audience) == 1 {
		return s.Audience[0]
	}

	return s.Audience
}

type statementParser struct {
	statement *EntityStatement
	claims    map[string]json.RawMessage
	kind      StatementKind
	opts      *Options
	issued    numericDate
	expires   numericDate
}

func (p *statementParser) read(payload []byte) (err error) {
	if p.claims, err = decodeObject(payload); err != nil {
		return statementError(err, "The JWT payload is not a JSON object without duplicate member names.")
	}

	p.statement.raw = p.claims

	for _, step := range []func() error{p.headers, p.decode, p.required, p.times, p.registration, p.placement, p.critical} {
		if err = step(); err != nil {
			return err
		}
	}

	return nil
}

func (p *statementParser) has(name string) (has bool) {
	_, has = p.claims[name]

	return has
}

func (p *statementParser) headers() (err error) {
	chains := []*[]string{&p.statement.trustChain, &p.statement.peerTrustChain}

	for i, name := range []string{headerTrustChain, headerPeerTrustChain} {
		chain := chains[i]

		raw, ok := p.statement.jws.header[name]
		if !ok {
			continue
		}

		if p.kind == KindEntityStatement {
			return statementError(nil, "The JWT has the header parameter '%s' which is not permitted in an Entity Configuration or a Subordinate Statement.", name)
		}

		if *chain, err = decodeStrings(raw); err != nil || len(*chain) == 0 || slices.Contains(*chain, "") {
			return statementError(err, "The JWT header parameter '%s' is not an array of Entity Statements.", name)
		}

		if len(*chain) > maxChainStatements {
			return statementError(nil, "The JWT header parameter '%s' has more Entity Statements than a Trust Chain is permitted.", name)
		}
	}

	return nil
}

func (p *statementParser) decode() (err error) {
	for _, claim := range statementClaims {
		raw, ok := p.claims[claim.name]
		if !ok {
			continue
		}

		if err = claim.decode(p, raw); err != nil {
			var (
				fault  *claimError
				reason = "is not valid"
			)

			if errors.As(err, &fault) {
				reason = fault.reason
			}

			return statementError(err, "The Claim '%s' %s.", claim.name, reason)
		}
	}

	for name, raw := range p.claims {
		if slices.Contains(statementClaimNames, name) {
			continue
		}

		if p.statement.Extra == nil {
			p.statement.Extra = map[string]json.RawMessage{}
		}

		p.statement.Extra[name] = slices.Clone(raw)
	}

	return nil
}

func (p *statementParser) required() (err error) {
	required := []string{claimIssuer, claimSubject, claimIssuedAt, claimExpiresAt}

	switch p.kind {
	case KindExplicitRegistrationRequest:
		required = append(required, claimJWKS, claimAudience, claimAuthorityHints, claimMetadata)
	case KindExplicitRegistrationResponse:
		required = append(required, claimAudience, claimTrustAnchor, claimAuthorityHints, claimMetadata)
	default:
		required = append(required, claimJWKS)
	}

	for _, name := range required {
		if !p.has(name) {
			return statementError(nil, "The Claim '%s' is absent.", name)
		}
	}

	return nil
}

func (p *statementParser) times() (err error) {
	if p.opts.issuedInFuture(p.issued) {
		return statementError(nil, "The Claim 'iat' is in the future.")
	}

	if p.opts.expired(p.expires) {
		return statementError(nil, "The Claim 'exp' is in the past.")
	}

	return nil
}

func (p *statementParser) registration() (err error) {
	s := p.statement

	if p.kind == KindEntityStatement {
		return nil
	}

	if len(s.Audience) != 1 || !IsEntityIdentifier(s.Audience[0]) {
		return statementError(nil, "The Claim 'aud' is not a single Entity Identifier.")
	}

	if _, ok := s.Metadata[EntityTypeOpenIDRelyingParty]; !ok {
		return statementError(nil, "The Claim 'metadata' has no metadata of the Entity Type '%s' in an Explicit Registration request or response.", EntityTypeOpenIDRelyingParty)
	}

	if p.kind == KindExplicitRegistrationRequest {
		if !s.IsEntityConfiguration() {
			return statementError(nil, "The Claim 'iss' is not the same as the Claim 'sub' in an Explicit Registration request.")
		}

		// The response has a verbatim copy of the keys.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
		if err = s.signedKeys(); err != nil {
			return statementError(err, "The Claim '%s' has a private or symmetric key, or no key which verifies a signature.", claimJWKS)
		}

		return nil
	}

	if s.Audience[0] != s.Subject {
		return statementError(nil, "The Claim 'aud' is not the same as the Claim 'sub' in an Explicit Registration response.")
	}

	if len(s.AuthorityHints) != 1 {
		return statementError(nil, "The Claim 'authority_hints' is not an array of one Entity Identifier in an Explicit Registration response.")
	}

	return nil
}

func (p *statementParser) placement() (err error) {
	configuration, response := p.statement.IsEntityConfiguration(), p.kind == KindExplicitRegistrationResponse

	for _, name := range entityConfigurationClaims {
		if p.has(name) && (response || !configuration) && (name != claimAuthorityHints || !response) {
			return statementError(nil, "The Claim '%s' is present in an Entity Statement which is not an Entity Configuration.", name)
		}
	}

	for _, name := range subordinateStatementClaims {
		if p.has(name) && (response || configuration) {
			return statementError(nil, "The Claim '%s' is present in an Entity Statement which is not a Subordinate Statement.", name)
		}
	}

	if p.has(claimAudience) && p.kind == KindEntityStatement {
		return statementError(nil, "The Claim 'aud' is present in an Entity Statement which is not an Explicit Registration request or response.")
	}

	if p.has(claimTrustAnchor) && p.kind != KindExplicitRegistrationResponse {
		return statementError(nil, "The Claim 'trust_anchor' is present in an Entity Statement which is not an Explicit Registration response.")
	}

	return nil
}

func (p *statementParser) critical() (err error) {
	for _, name := range p.statement.Crit {
		switch {
		case slices.Contains(statementClaimNames, name):
			return statementError(nil, "The Claim 'crit' names a Claim which is defined by the specification.")
		case !p.has(name):
			return statementError(nil, "The Claim 'crit' names a Claim which is absent.")
		case !p.opts.understands(name):
			return statementError(nil, "The Claim 'crit' names a Claim which is not understood.")
		}
	}

	return nil
}

const (
	reasonNotString  = "is not a string"
	reasonNotStrings = "is not an array of strings"
	reasonEmptyArray = "is the empty array"
	reasonNotObject  = "is not a JSON object"

	reasonNotAfterEpoch = "is not a time after the epoch"
)

type claimError struct {
	reason string
	cause  error
}

func (e *claimError) Error() (message string) {
	if e.cause == nil {
		return e.reason
	}

	return e.reason + ": " + e.cause.Error()
}

func (e *claimError) Unwrap() (cause error) {
	return e.cause
}

func statementError(cause error, format string, args ...any) (err error) {
	return ErrInvalidTrustChain.WithDescription(format, args...).WithCause(withoutCode(cause))
}

func statementJWSError(err error) (converted error) {
	var e *Error

	if !errors.As(err, &e) {
		return ErrInvalidTrustChain.WithCause(err)
	}

	return ErrInvalidTrustChain.WithDescription("%s", e.Description).WithCause(withoutCode(e.cause))
}

func withoutCode(err error) (cause error) {
	var e *Error

	if err == nil || !errors.As(err, &e) {
		return err
	}

	return errors.New(err.Error())
}

func decodeIdentifier(raw json.RawMessage) (id string, err error) {
	if id, err = decodeString(raw); err != nil {
		return "", &claimError{reasonNotString, err}
	}

	if err = ValidateEntityIdentifier(id); err != nil {
		return "", &claimError{"is not an Entity Identifier", err}
	}

	return id, nil
}

func decodeIdentifiers(raw json.RawMessage, empty bool) (ids []string, err error) {
	if ids, err = decodeStrings(raw); err != nil {
		return nil, &claimError{reasonNotStrings, err}
	}

	if len(ids) == 0 && !empty {
		return nil, &claimError{reasonEmptyArray, nil}
	}

	for _, id := range ids {
		if err = ValidateEntityIdentifier(id); err != nil {
			return nil, &claimError{"is not an array of Entity Identifiers", err}
		}
	}

	return ids, nil
}

func decodeClaimNames(raw json.RawMessage) (names []string, err error) {
	if names, err = decodeStrings(raw); err != nil {
		return nil, &claimError{reasonNotStrings, err}
	}

	if len(names) == 0 {
		return nil, &claimError{reasonEmptyArray, nil}
	}

	return names, nil
}

type numericDate struct {
	seconds int64
	nanos   int64
	rest    bool
}

func (d numericDate) after(t time.Time) (after bool) {
	seconds, nanos := t.Unix(), int64(t.Nanosecond())

	if d.seconds != seconds {
		return d.seconds > seconds
	}

	return d.nanos > nanos || (d.nanos == nanos && d.rest)
}

func (d numericDate) floor() (seconds int64) {
	return d.seconds
}

func (d numericDate) ceil() (seconds int64) {
	if d.nanos != 0 || d.rest {
		return d.seconds + 1
	}

	return d.seconds
}

func decodeNumericDate(raw json.RawMessage) (date numericDate, err error) {
	var number json.Number

	if number, err = decodeNumber(raw); err != nil {
		return date, &claimError{"is not a number", err}
	}

	if date, err = parseNumericDate(number.String()); err != nil {
		return date, &claimError{"is not a number of seconds since the epoch within the range", err}
	}

	return date, nil
}

func decodeIssuedAt(raw json.RawMessage) (issued numericDate, err error) {
	if issued, err = decodeNumericDate(raw); err != nil {
		return issued, err
	}

	if issued.floor() <= 0 {
		return issued, &claimError{reasonNotAfterEpoch, nil}
	}

	return issued, nil
}

func parseNumericDate(literal string) (date numericDate, err error) {
	literal, negative := strings.CutPrefix(literal, "-")

	mantissa, exponent, _ := strings.Cut(strings.ToLower(literal), "e")

	integer, fraction, _ := strings.Cut(mantissa, ".")

	digits := integer + fraction

	if strings.Trim(digits, "0") == "" {
		return date, nil
	}

	if integer, fraction, err = shiftDecimal(digits, len(integer), exponent); err != nil {
		return date, err
	}

	if date.seconds, err = strconv.ParseInt(integer, 10, 64); err != nil || date.seconds > numericDateMaximum {
		return numericDate{}, errNumericDateRange
	}

	if len(fraction) > 9 {
		fraction, date.rest = fraction[:9], strings.Trim(fraction[9:], "0") != ""
	}

	if date.nanos, err = strconv.ParseInt(fraction+strings.Repeat("0", 9-len(fraction)), 10, 64); err != nil {
		return date, errNumericDateRange
	}

	switch {
	case !negative:
		break
	case date.nanos == 0 && !date.rest:
		date.seconds = -date.seconds
	case date.rest:
		date.seconds, date.nanos = -date.seconds-1, 999999999-date.nanos
	default:
		date.seconds, date.nanos = -date.seconds-1, 1000000000-date.nanos
	}

	return date, nil
}

func shiftDecimal(digits string, point int, exponent string) (integer, fraction string, err error) {
	limit := len(digits) + numericDateDigits + 9

	if exponent != "" {
		shift, err := strconv.Atoi(exponent)

		switch {
		case err == nil && shift >= -limit && shift <= limit:
			point += shift
		case strings.HasPrefix(exponent, "-"):
			point -= limit
		default:
			point += limit
		}
	}

	switch {
	case point <= -9:
		return "0", "0000000001", nil
	case point <= 0:
		return "0", strings.Repeat("0", -point) + digits, nil
	case point < len(digits):
		integer, fraction = digits[:point], digits[point:]
	default:
		if integer = strings.TrimLeft(digits, "0"); len(integer)+point-len(digits) > numericDateDigits {
			return "", "", errNumericDateRange
		}

		integer += strings.Repeat("0", point-len(digits))
	}

	if integer = strings.TrimLeft(integer, "0"); len(integer) > numericDateDigits {
		return "", "", errNumericDateRange
	}

	if integer == "" {
		integer = "0"
	}

	return integer, fraction, nil
}

const (
	numericDateMaximum = 1 << 62
	numericDateDigits  = 19
)

var errNumericDateRange = errors.New("federation: the number is not within the range of a time")

func decodeCritical(raw json.RawMessage) (names []string, err error) {
	if names, err = decodeClaimNames(raw); err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(names))

	for _, name := range names {
		if _, ok := seen[name]; ok {
			return nil, &claimError{"names a Claim more than once", nil}
		}

		seen[name] = struct{}{}
	}

	return names, nil
}

func decodePolicyCritical(raw json.RawMessage) (names []string, err error) {
	if names, err = decodeClaimNames(raw); err != nil {
		return nil, err
	}

	for _, name := range names {
		if slices.Contains(standardPolicyOperators, name) {
			return nil, &claimError{"names a metadata policy operator which is defined by the specification", nil}
		}
	}

	return names, nil
}

func decodeTrustMarks(raw json.RawMessage) (marks []TrustMarkEntry, err error) {
	var elements []json.RawMessage

	if elements, err = decodeArray(raw); err != nil {
		return nil, &claimError{"is not an array", err}
	}

	marks = make([]TrustMarkEntry, 0, len(elements))

	for _, element := range elements {
		var (
			members  map[string]json.RawMessage
			mark     TrustMarkEntry
			embedded string
		)

		if members, err = decodeObject(element); err != nil {
			return nil, &claimError{"is not an array of JSON objects", err}
		}

		if mark.Type, err = decodeString(members[claimTrustMarkType]); err != nil || mark.Type == "" {
			return nil, &claimError{"has an element without a 'trust_mark_type' which is a string with a value", err}
		}

		if mark.TrustMark, err = decodeString(members[claimTrustMark]); err != nil {
			return nil, &claimError{"has an element without a 'trust_mark' which is a string", err}
		}

		if embedded, err = trustMarkType(mark.TrustMark); err != nil {
			return nil, &claimError{"has an element with a 'trust_mark' which is not a signed JWT with a 'trust_mark_type' Claim", err}
		}

		if embedded != mark.Type {
			return nil, &claimError{"has an element with a 'trust_mark_type' which is not the 'trust_mark_type' Claim of its 'trust_mark'", nil}
		}

		marks = append(marks, mark)
	}

	return marks, nil
}

func trustMarkType(compact string) (markType string, err error) {
	var claims map[string]json.RawMessage

	if err = checkTrustMarkJWS(compact); err != nil {
		return "", err
	}

	if claims, err = unverifiedTrustMarkClaims(compact); err != nil {
		return "", err
	}

	return decodeString(claims[claimTrustMarkType])
}

// checkTrustMarkJWS checks that a Trust Mark is a signed JWT, without its signature.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func checkTrustMarkJWS(compact string) (err error) {
	var (
		header  []byte
		members map[string]json.RawMessage
	)

	segments := strings.Split(compact, ".")

	if len(segments) != 3 {
		return errors.New("federation: the Trust Mark is not a JWS in the JWS Compact Serialization")
	}

	if header, err = base64.RawURLEncoding.Strict().DecodeString(segments[0]); err != nil {
		return errors.New("federation: the header of the Trust Mark is not base64url encoded")
	}

	if members, err = decodeObject(header); err != nil {
		return errors.New("federation: the header of the Trust Mark is not a JSON object")
	}

	if alg, err := decodeString(members[headerAlgorithm]); err != nil || alg == "" || alg == algorithmNone {
		return errors.New("federation: the header of the Trust Mark has no 'alg' of a signature")
	}

	if segments[2] == "" {
		return errors.New("federation: the Trust Mark has no signature")
	}

	if _, err = base64.RawURLEncoding.Strict().DecodeString(segments[2]); err != nil {
		return errors.New("federation: the signature of the Trust Mark is not base64url encoded")
	}

	return nil
}

func unverifiedTrustMarkClaims(compact string) (claims map[string]json.RawMessage, err error) {
	var payload []byte

	segments := strings.Split(compact, ".")

	if len(segments) != 3 {
		return nil, errors.New("federation: the Trust Mark is not a JWS in the JWS Compact Serialization")
	}

	if payload, err = base64.RawURLEncoding.Strict().DecodeString(segments[1]); err != nil {
		return nil, errors.New("federation: the payload of the Trust Mark is not base64url encoded")
	}

	return decodeObject(payload)
}

func decodeTrustMarkIssuers(raw json.RawMessage) (issuers map[string][]string, err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(raw); err != nil {
		return nil, &claimError{reasonNotObject, err}
	}

	issuers = make(map[string][]string, len(members))

	for name, value := range members {
		if issuers[name], err = decodeIdentifiers(value, true); err != nil {
			return nil, &claimError{"is not a JSON object of arrays of Entity Identifiers", err}
		}
	}

	return issuers, nil
}

func decodeTrustMarkOwners(raw json.RawMessage, opts *Options) (owners map[string]TrustMarkOwner, err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(raw); err != nil {
		return nil, &claimError{reasonNotObject, err}
	}

	owners = make(map[string]TrustMarkOwner, len(members))

	for name, value := range members {
		if owners[name], err = decodeTrustMarkOwner(value, opts); err != nil {
			return nil, err
		}
	}

	return owners, nil
}

func decodeTrustMarkOwner(raw json.RawMessage, opts *Options) (owner TrustMarkOwner, err error) {
	var values map[string]json.RawMessage

	if values, err = decodeObject(raw); err != nil {
		return owner, &claimError{"is not a JSON object of JSON objects", err}
	}

	if owner.Subject, err = decodeIdentifier(values[claimSubject]); err != nil {
		return owner, &claimError{"has a value without a 'sub' which is an Entity Identifier", err}
	}

	var expiries map[string]int64

	if owner.JWKS, expiries, err = decodeJWKS(values[claimJWKS], opts); errors.Is(err, errNoUsableKey) {
		owner.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	} else if err != nil {
		return owner, &claimError{"has a value without a 'jwks' which is a JWK Set of public keys which each have a unique 'kid'", err}
	}

	if len(expiries) != 0 {
		owner.keyExpiries = expiries
	}

	return owner, nil
}

func decodeSourceEndpoint(raw json.RawMessage) (endpoint string, err error) {
	if endpoint, err = decodeString(raw); err != nil {
		return "", &claimError{reasonNotString, err}
	}

	if u, err := url.Parse(endpoint); err != nil || u.Scheme != schemeHTTPS || u.Hostname() == "" {
		return "", &claimError{"is not a URL which uses the https scheme and has a host component", err}
	}

	return endpoint, nil
}

func decodeAudience(raw json.RawMessage) (audience []string, err error) {
	var value string

	if value, err = decodeString(raw); err == nil {
		return []string{value}, nil
	}

	if audience, err = decodeStrings(raw); err != nil {
		return nil, &claimError{"is not a string or an array of strings", err}
	}

	return audience, nil
}

var (
	statementClaims = []struct {
		name   string
		decode func(p *statementParser, raw json.RawMessage) (err error)
	}{
		{claimIssuer, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Issuer, err = decodeIdentifier(raw)

			return err
		}},
		{claimSubject, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Subject, err = decodeIdentifier(raw)

			return err
		}},
		{claimIssuedAt, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.issued, err = decodeIssuedAt(raw); err == nil {
				p.statement.IssuedAt = p.issued.ceil()
			}

			return err
		}},
		{claimExpiresAt, func(p *statementParser, raw json.RawMessage) (err error) {
			p.expires, err = decodeNumericDate(raw)

			p.statement.ExpiresAt = p.expires.floor()

			return err
		}},
		{claimJWKS, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.JWKS, p.statement.keyExpiries, err = decodeJWKS(raw, p.opts); errors.Is(err, errNoUsableKey) {
				if p.kind != KindExplicitRegistrationResponse {
					return &claimError{"has no key which is usable", err}
				}

				p.statement.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
			} else if err != nil {
				return &claimError{"is not a JWK Set of public keys which each have a unique 'kid'", err}
			}

			return nil
		}},
		{claimMetadata, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.Metadata, err = decodeMetadata(raw); err != nil {
				return &claimError{"is not a JSON object of JSON objects of metadata parameters which are not null", err}
			}

			return nil
		}},
		{claimCritical, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Crit, err = decodeCritical(raw)

			return err
		}},
		{claimAuthorityHints, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.AuthorityHints, err = decodeIdentifiers(raw, false)

			return err
		}},
		{claimTrustAnchorHints, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustAnchorHints, err = decodeIdentifiers(raw, false)

			return err
		}},
		{claimTrustMarks, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarks, err = decodeTrustMarks(raw)

			return err
		}},
		{claimTrustMarkIssuers, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarkIssuers, err = decodeTrustMarkIssuers(raw)

			return err
		}},
		{claimTrustMarkOwners, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustMarkOwners, err = decodeTrustMarkOwners(raw, p.opts)

			return err
		}},
		{claimConstraints, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.Constraints, err = decodeConstraints(raw); err != nil {
				return &claimError{"is not a JSON object of constraints which are valid", err}
			}

			return nil
		}},
		{claimMetadataPolicy, func(p *statementParser, raw json.RawMessage) (err error) {
			if p.statement.MetadataPolicy, err = decodeMetadataPolicy(raw); err != nil {
				return &claimError{"is not a JSON object of three levels of JSON objects", err}
			}

			return nil
		}},
		{claimMetadataPolicyCritical, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.MetadataPolicyCrit, err = decodePolicyCritical(raw)

			return err
		}},
		{claimSourceEndpoint, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.SourceEndpoint, err = decodeSourceEndpoint(raw)

			return err
		}},
		{claimAudience, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.Audience, err = decodeAudience(raw)

			return err
		}},
		{claimTrustAnchor, func(p *statementParser, raw json.RawMessage) (err error) {
			p.statement.TrustAnchor, err = decodeIdentifier(raw)

			return err
		}},
	}

	statementClaimNames = []string{
		claimIssuer, claimSubject, claimIssuedAt, claimExpiresAt, claimJWKS, claimMetadata, claimCritical,
		claimAuthorityHints, claimTrustAnchorHints, claimTrustMarks, claimTrustMarkIssuers, claimTrustMarkOwners,
		claimConstraints, claimMetadataPolicy, claimMetadataPolicyCritical, claimSourceEndpoint,
		claimAudience, claimTrustAnchor,
	}

	entityConfigurationClaims = []string{claimAuthorityHints, claimTrustAnchorHints, claimTrustMarks, claimTrustMarkIssuers, claimTrustMarkOwners}

	subordinateStatementClaims = []string{claimConstraints, claimMetadataPolicy, claimMetadataPolicyCritical, claimSourceEndpoint}
)
