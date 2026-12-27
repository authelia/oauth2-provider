// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/jwkset"
)

// TrustAnchor is an Entity which is trusted and its public Federation Entity Keys, which are distributed out of band
// and are the only keys which validate the signature of an Entity Statement which the Trust Anchor issued.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
type TrustAnchor struct {
	// EntityID is the Entity Identifier of the Trust Anchor, which is compared as an exact string.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
	EntityID string

	// Keys are the public Federation Entity Keys of the Trust Anchor, each with a unique and non-empty 'kid'. The keys
	// of the 'jwks' Claim of the Entity Configuration of the Trust Anchor are never used in their place.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4
	Keys *jose.JSONWebKeySet
}

// TrustChain is a Trust Chain which ValidateTrustChain accepted: the signature of every Entity Statement is verified,
// and the chain leads from its subject to a Trust Anchor which is trusted.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
type TrustChain struct {
	// Statements are the Entity Statements of the Trust Chain in its order: the Entity Configuration of the subject,
	// the Subordinate Statement about the subject and so on to the Subordinate Statement which the Trust Anchor
	// issued, and the Entity Configuration of the Trust Anchor when the Trust Chain has it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4
	Statements []*EntityStatement

	// Subject is the Entity Identifier of the subject of the Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.1
	Subject string

	// TrustAnchor is the Entity Identifier of the Trust Anchor at which the Trust Chain ends.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-4.1
	TrustAnchor string

	// ExpiresAt is the expiration time of the Trust Chain, which is the minimum of the 'exp' Claim of its Entity
	// Statements, the 'exp' member of each key which verified one of them, and the 'exp' member of each key of the
	// 'jwks' Claim of the Entity Configuration of the subject. The key which verified a statement is the key which
	// its 'kid' names in the 'jwks' Claim of the next statement, and for a statement which the Trust Anchor issued
	// in the 'jwks' Claim of the Entity Configuration of the Trust Anchor when the Trust Chain has it. Another key
	// of a superior and the keys of a TrustAnchor do not count. A value with a fraction is rounded down. It is in
	// the past, by no more than Options.ClockSkew, when a statement or a key was accepted within that leeway.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-10.4
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.7.2
	ExpiresAt time.Time

	// Metadata is the Resolved Metadata of the subject of the Trust Chain.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.2
	Metadata Metadata

	raw          []string
	registration bool
}

// ValidateTrustChain returns the Trust Chain of the Entity Statements in the JWS Compact Serialization, which are
// ordered from the Entity Configuration of the subject to the Subordinate Statement which the Trust Anchor issued,
// which the Entity Configuration of the Trust Anchor is permitted to follow. The current time is taken once.
//
// The chain has at least one statement and at most 10 Intermediate Entities, which is checked before any statement is
// parsed. Every statement passes ParseEntityStatement, which refuses a statement that is larger than
// Options.MaxStatementBytes before it is parsed. The first statement is an Entity Configuration and every other
// statement is a Subordinate Statement, except the last which is permitted to be the Entity Configuration of the
// Trust Anchor. The 'iss' Claim of a statement is the 'sub' Claim of the next, the 'authority_hints' Claim of the
// subject names the issuer of the Subordinate Statement about it, and no Entity Identifier, which is compared as an
// exact string, is in the chain more than once.
//
// The Entity Configuration of the subject validates with a key of its own 'jwks' Claim, every statement validates
// with the key of the 'jwks' Claim of the next which its 'kid' names, and the statements which the Trust Anchor
// issued validate with the keys of the TrustAnchor, and before that with the keys of the 'jwks' Claim of the Entity
// Configuration of the Trust Anchor when the chain has it, which are never enough. A chain of one statement is
// accepted when it is the Entity Configuration of a TrustAnchor, which is the reading of this package and is not
// stated by the specification.
//
// The constraints of every Subordinate Statement are applied independently. The Resolved Metadata is the metadata of
// the subject, to which the metadata of the Subordinate Statement about the subject is applied for the Entity Types
// of the subject, from which the Entity Types which a constraint does not allow are removed, and to which the
// metadata policy of the chain is applied.
//
// A chain which is refused is an ErrInvalidTrustChain, except that a chain which ends at an Entity which is not a
// TrustAnchor is an ErrInvalidTrustAnchor, a metadata policy which fails is an ErrInvalidMetadata, and a TrustAnchor
// or an operator of Options.PolicyOperators which is not valid is an ErrServerError. A TrustAnchor is not valid
// without an Entity Identifier which no other has, or without keys which are public and usable, have a unique and
// non-empty 'kid', and do not have a 'use' other than 'sig', a 'key_ops' without 'verify', an 'alg' which is not an
// accepted algorithm of the type of the key, or no 'alg' when no accepted algorithm is one of the type of the key. An
// Options.Algorithms without an algorithm which is accepted is an ErrServerError as well.
//
// The ExpiresAt of the result is the earliest of the 'exp' Claim of the statements, the 'exp' member of the keys
// which verified them and the 'exp' member of the keys of the Entity Configuration of the subject, after which no key
// of the chain is used. The result shares no memory with the statements, the anchors or the options.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func ValidateTrustChain(raw []string, anchors []TrustAnchor, opts *Options) (chain *TrustChain, err error) {
	return validateTrustChain(raw, anchors, opts, KindEntityStatement)
}

// ValidateRegistrationTrustChain returns the Trust Chain of an explicit registration request: the first statement is
// the request, which ParseEntityStatement accepts as a KindExplicitRegistrationRequest with its 'aud' Claim and its
// 'trust_chain' and 'peer_trust_chain' header parameters, and every other statement and every rule is that of
// ValidateTrustChain, which refuses such a first statement. The 'aud' Claim is not compared and no statement of a
// header parameter is parsed: the caller compares the Audience of the first statement of the result with its own
// Entity Identifier.
//
// The result is the Trust Chain of a request and not of the Entity Configuration which the subject publishes: it is
// not accepted where the Entity Configuration of the subject of a Trust Chain is used, such as by an
// EndpointTrustMarkStatusClient, its Raw is refused by ValidateTrustChain, and no statement of it is stored in a
// StatementCache.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func ValidateRegistrationTrustChain(raw []string, anchors []TrustAnchor, opts *Options) (chain *TrustChain, err error) {
	return validateTrustChain(raw, anchors, opts, KindExplicitRegistrationRequest)
}

func validateTrustChain(raw []string, anchors []TrustAnchor, opts *Options, first StatementKind) (chain *TrustChain, err error) {
	if err = opts.check(); err != nil {
		return nil, err
	}

	if err = validateChainLength(raw, maxChainIntermediates); err != nil {
		return nil, err
	}

	if err = validateTrustAnchors(anchors, opts.algorithms()); err != nil {
		return nil, err
	}

	v := &chainValidator{statements: make([]*EntityStatement, len(raw)), anchors: anchors, opts: atOneTime(opts)}

	for j, compact := range raw {
		kind := KindEntityStatement

		if j == 0 {
			kind = first
		}

		if v.statements[j], err = ParseEntityStatement(compact, kind, v.opts); err != nil {
			return nil, err
		}
	}

	// ASVS v5.0.0-16.5.3: Validation fails closed. No Trust Chain is returned unless every step succeeded, among them
	// the one which checks that each signature was verified.
	for _, step := range []func() error{v.shape, v.links, v.trusted, v.signatures, v.verified, v.constraints} {
		if err = step(); err != nil {
			return nil, err
		}
	}

	chain = &TrustChain{
		Statements:   v.statements,
		Subject:      v.statements[0].Subject,
		TrustAnchor:  v.anchor.EntityID,
		ExpiresAt:    v.expires(),
		raw:          slices.Clone(raw),
		registration: first != KindEntityStatement,
	}

	if chain.Metadata, err = v.metadata(); err != nil {
		return nil, err
	}

	return chain, nil
}

// IsRegistrationRequest returns whether the first statement is an explicit registration request and not the Entity
// Configuration which the subject publishes, as it is for the result of ValidateRegistrationTrustChain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.1
func (c *TrustChain) IsRegistrationRequest() (request bool) {
	return c != nil && c.registration
}

// Raw returns a copy of the Entity Statements in the JWS Compact Serialization which ValidateTrustChain accepted, in
// the order of the Trust Chain.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4.3
func (c *TrustChain) Raw() (raw []string) {
	if c == nil {
		return nil
	}

	return slices.Clone(c.raw)
}

type chainValidator struct {
	statements []*EntityStatement
	anchors    []TrustAnchor
	anchor     *TrustAnchor
	issued     int
	opts       *Options
}

func validateChainLength(raw []string, maxIntermediates int) (err error) {
	if len(raw) == 0 {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain has no Entity Statement.")
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A chain which is too long
	// is refused before a statement of it is parsed.
	if len(raw)-chainStatementsWithoutIntermediates > max(maxIntermediates, 0) {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain has more Entity Statements than are permitted.")
	}

	return nil
}

func validateTrustAnchors(anchors []TrustAnchor, algorithms []jose.SignatureAlgorithm) (err error) {
	ids := make(map[string]struct{}, len(anchors))

	for _, anchor := range anchors {
		if err = ValidateEntityIdentifier(anchor.EntityID); err != nil {
			return ErrServerError.WithCause(fmt.Errorf("federation: the Entity Identifier of the Trust Anchor %s is not valid: %w", quoteName(anchor.EntityID), withoutCode(err)))
		}

		// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted, preconfigured sources. A Trust Anchor is
		// configured once, so that its keys are unambiguous.
		if _, ok := ids[anchor.EntityID]; ok {
			return ErrServerError.WithCause(fmt.Errorf("federation: the Trust Anchor %s is configured more than once", quoteName(anchor.EntityID)))
		}

		ids[anchor.EntityID] = struct{}{}

		if err = validateTrustAnchorKeys(anchor.Keys, algorithms); err != nil {
			return ErrServerError.WithCause(fmt.Errorf("federation: the keys of the Trust Anchor %s are not valid: %w", quoteName(anchor.EntityID), err))
		}
	}

	return nil
}

func validateTrustAnchorKeys(keys *jose.JSONWebKeySet, algorithms []jose.SignatureAlgorithm) (err error) {
	if keys == nil || len(keys.Keys) == 0 {
		return errors.New("there is no key")
	}

	kids := make(map[string]struct{}, len(keys.Keys))

	for i := range keys.Keys {
		key := &keys.Keys[i]

		if key.KeyID == "" {
			return fmt.Errorf("the key at index %d has no 'kid'", i)
		}

		// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted, preconfigured sources. A 'kid' names
		// exactly one key of a Trust Anchor.
		if _, ok := kids[key.KeyID]; ok {
			return fmt.Errorf("the key at index %d has the 'kid' of another key", i)
		}

		kids[key.KeyID] = struct{}{}

		if err = validateTrustAnchorKey(key, algorithms); err != nil {
			return fmt.Errorf("the key at index %d is not usable: %w", i, err)
		}
	}

	return nil
}

func validateTrustAnchorKey(key *jose.JSONWebKey, algorithms []jose.SignatureAlgorithm) (err error) {
	// ASVS v5.0.0-9.1.2: Key confusion is prevented where algorithms are allowed. A symmetric or private key is refused
	// as a key of a Trust Anchor.
	if !key.IsPublic() || !key.Valid() {
		return errors.New("it is not a public key")
	}

	// MISS ASVS v5.0.0-11.2.3: Cryptographic primitives have at least 128 bits of security. RSA keys from 2048 bits are
	// accepted, which is about 112 bits: 3072 bits are needed. The federation specification requires no more, and no
	// option raises the minimum.
	if err = jwkset.ValidateRSAKeySize(key); err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.2: Only the permitted algorithms and purposes verify a token. A key of a Trust Anchor whose 'use'
	// or 'key_ops' is not for signature verification is refused.
	if key.Use != "" && key.Use != jwkUseSignature {
		return errors.New("its 'use' is not 'sig'")
	}

	if key.KeyOps != nil && !slices.Contains(key.KeyOps, jwkOperationVerify) {
		return errors.New("its 'key_ops' does not have 'verify'")
	}

	permitted := publicKeyAlgorithms(key.Key)

	if key.Algorithm != "" {
		// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. The 'alg' of the key is one of the accepted
		// algorithms and one of its key type.
		if alg := jose.SignatureAlgorithm(key.Algorithm); !slices.Contains(permitted, alg) || !slices.Contains(algorithms, alg) {
			return errors.New("its 'alg' is not an accepted algorithm of the type of the key")
		}

		return nil
	}

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist verify tokens. A key for which no accepted algorithm exists is
	// refused when it is configured.
	if !slices.ContainsFunc(permitted, func(alg jose.SignatureAlgorithm) bool { return slices.Contains(algorithms, alg) }) {
		return errors.New("it has no 'alg' and no accepted algorithm is an algorithm of the type of the key")
	}

	return nil
}

func publicKeyAlgorithms(key any) (algorithms []jose.SignatureAlgorithm) {
	// ASVS v5.0.0-9.1.2: Key confusion is prevented where several algorithms are allowed. Each type of key, and each
	// curve, has its own algorithms.
	switch k := key.(type) {
	case *rsa.PublicKey:
		return []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return []jose.SignatureAlgorithm{jose.ES256}
		case elliptic.P384():
			return []jose.SignatureAlgorithm{jose.ES384}
		case elliptic.P521():
			return []jose.SignatureAlgorithm{jose.ES512}
		}
	case ed25519.PublicKey:
		return []jose.SignatureAlgorithm{jose.EdDSA}
	case *mldsa.PublicKey:
		return []jose.SignatureAlgorithm{jose.SignatureAlgorithm(k.Parameters().String())}
	}

	return nil
}

func cloneTrustAnchorKeys(keys []jose.JSONWebKey) (cloned []jose.JSONWebKey) {
	cloned = slices.Clone(keys)

	for i := range cloned {
		key := &cloned[i]

		key.KeyOps, key.Certificates = slices.Clone(key.KeyOps), slices.Clone(key.Certificates)
		key.CertificateThumbprintSHA1, key.CertificateThumbprintSHA256 = slices.Clone(key.CertificateThumbprintSHA1), slices.Clone(key.CertificateThumbprintSHA256)

		switch k := key.Key.(type) {
		case ed25519.PublicKey:
			key.Key = slices.Clone(k)
		case *rsa.PublicKey:
			c := *k

			c.N = new(big.Int).Set(k.N)

			key.Key = &c
		case *ecdsa.PublicKey:
			key.Key = cloneECDSAPublicKey(k)
		}
	}

	return cloned
}

func cloneECDSAPublicKey(key *ecdsa.PublicKey) (cloned *ecdsa.PublicKey) {
	if b, err := key.Bytes(); err == nil {
		if cloned, err = ecdsa.ParseUncompressedPublicKey(key.Curve, b); err == nil {
			return cloned
		}
	}

	c := *key

	return &c
}

func atOneTime(opts *Options) (frozen *Options) {
	frozen = &Options{}

	if opts != nil {
		*frozen = *opts
	}

	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. The time is taken once, so that every
	// statement, key and nested token of a call is compared with the same time.
	now := opts.now()

	frozen.Clock = fixedClock{now: now}

	return frozen
}

func (v *chainValidator) shape() (err error) {
	last := len(v.statements) - 1

	// ASVS v5.0.0-9.2.2: A token is validated to be of the correct type before its contents are used. A chain begins
	// with an Entity Configuration, and the statements between it and the Trust Anchor are Subordinate Statements.
	if !v.statements[0].IsEntityConfiguration() {
		return ErrInvalidTrustChain.WithDescription("The first Entity Statement of the Trust Chain is not an Entity Configuration.")
	}

	v.issued = last

	if last >= 2 && v.statements[last].IsEntityConfiguration() {
		v.issued = last - 1
	}

	for j := 1; j <= v.issued; j++ {
		if v.statements[j].IsEntityConfiguration() {
			return ErrInvalidTrustChain.WithDescription("The Entity Statement at index %d of the Trust Chain is not a Subordinate Statement.", j)
		}
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The number of Intermediate
	// Entities is bounded.
	if v.issued-1 > maxChainIntermediates {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain has more Intermediate Entities than are permitted.")
	}

	return nil
}

func (v *chainValidator) links() (err error) {
	for j := range len(v.statements) - 1 {
		// ASVS v5.0.0-9.1.3: Tokens are verified with key material of the trusted source of their issuer. The issuer of
		// each statement is the subject of the next, whose keys verify it.
		if v.statements[j].Issuer != v.statements[j+1].Subject {
			return ErrInvalidTrustChain.WithDescription("The Claim 'iss' of the Entity Statement at index %d of the Trust Chain is not the Claim 'sub' of the next.", j)
		}
	}

	// The subject names its superiors. Nothing else keeps an Entity which can issue statements from a Trust Chain with
	// the Entity Configuration which another Entity publishes: the takeover protection of handler/oidfed rests on it.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted sources for their issuer. The subject itself
	// names the superior, so that no other Entity can vouch for the keys of the subject.
	if v.issued > 0 && !slices.Contains(v.statements[0].AuthorityHints, v.statements[1].Issuer) {
		return ErrInvalidTrustChain.WithDescription("The Claim 'authority_hints' of the subject of the Trust Chain does not name the issuer of the Subordinate Statement about it.")
	}

	entities := map[string]struct{}{v.statements[0].Subject: {}}

	for j := 1; j <= v.issued; j++ {
		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. An Entity is in a Trust Chain once, which
		// refuses a loop.
		if _, ok := entities[v.statements[j].Issuer]; ok {
			return ErrInvalidTrustChain.WithDescription("The Trust Chain has an Entity Identifier more than once.")
		}

		entities[v.statements[j].Issuer] = struct{}{}
	}

	return nil
}

func (v *chainValidator) trusted() (err error) {
	id := v.statements[len(v.statements)-1].Issuer

	// ASVS v5.0.0-9.1.3: Tokens are verified with key material of trusted, preconfigured sources. A chain is accepted
	// only when it ends at one of the Trust Anchors of the configuration.
	for i := range v.anchors {
		if v.anchors[i].EntityID == id {
			v.anchor = &v.anchors[i]

			return nil
		}
	}

	if len(v.statements) == 1 {
		return ErrInvalidTrustChain.WithDescription("The Trust Chain has one Entity Statement which is not the Entity Configuration of a Trust Anchor.")
	}

	return ErrInvalidTrustAnchor.WithDescription("The Trust Chain does not end at a Trust Anchor which is trusted.")
}

func (v *chainValidator) signatures() (err error) {
	last := len(v.statements) - 1

	if v.issued > 0 {
		// ASVS v5.0.0-9.1.1: Self-contained tokens are validated by their digital signature. The Entity Configuration
		// of the subject is verified with its own keys, which alone establishes no trust.
		if err = v.statements[0].VerifySignature(v.statements[0].JWKS); err != nil {
			return err
		}
	}

	for j := range v.issued {
		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature, with keys of
		// a trusted source. Each statement is verified with the keys which its superior states for the issuer.
		if err = v.statements[j].VerifySignature(v.statements[j+1].JWKS); err != nil {
			return err
		}
	}

	for j := v.issued; j <= last; j++ {
		if v.statements[last].IsEntityConfiguration() {
			if err = v.statements[j].VerifySignature(v.statements[last].JWKS); err != nil {
				return err
			}
		}

		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature, with
		// preconfigured keys. What the Trust Anchor issued is verified with the keys of the configuration, and not only
		// with those which it publishes.
		if err = v.statements[j].VerifySignature(v.anchor.Keys); err != nil {
			return err
		}
	}

	return nil
}

func (v *chainValidator) verified() (err error) {
	for j, statement := range v.statements {
		// ASVS v5.0.0-16.5.3: Validation fails closed. A chain with a statement whose signature was not verified is an
		// error, also if an earlier step was wrong.
		if !statement.verified() {
			return ErrServerError.WithCause(fmt.Errorf("federation: the signature of the Entity Statement at index %d of the Trust Chain was not verified", j))
		}
	}

	return nil
}

func (v *chainValidator) constraints() (err error) {
	hosts := make([]string, 0, v.issued)

	for j := 1; j <= v.issued; j++ {
		var subject *url.URL

		if subject, err = url.Parse(v.statements[j].Subject); err != nil {
			return ErrInvalidTrustChain.WithDescription("The Claim 'sub' of the Entity Statement at index %d of the Trust Chain is not an Entity Identifier.", j).WithCause(err)
		}

		hosts = append(hosts, subject.Host)

		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. The constraints which each superior sets are
		// applied to every Entity below it.
		if err = v.statements[j].Constraints.check(j-1, hosts); err != nil {
			return ErrInvalidTrustChain.WithDescription("The Trust Chain does not fulfill the constraints of the Subordinate Statement at index %d.", j).WithCause(err)
		}
	}

	return nil
}

func (v *chainValidator) metadata() (metadata Metadata, err error) {
	if metadata, err = v.subjectMetadata(); err != nil {
		return nil, ErrInvalidTrustChain.WithDescription("The metadata of the subject of the Trust Chain could not be resolved.").WithCause(withoutCode(err))
	}

	var policy MetadataPolicy

	if policy, err = ResolveMetadataPolicy(v.statements, v.opts); err != nil {
		return nil, err
	}

	return ApplyMetadataPolicy(metadata, policy, v.opts)
}

func (v *chainValidator) subjectMetadata() (metadata Metadata, err error) {
	var superior Metadata

	if v.issued > 0 {
		superior = v.statements[1].Metadata
	}

	if metadata, err = applySuperiorMetadata(v.statements[0].Metadata, superior); err != nil {
		return nil, err
	}

	for j := 1; j <= v.issued; j++ {
		if metadata, err = v.statements[j].Constraints.filterEntityTypes(metadata); err != nil {
			return nil, err
		}
	}

	return metadata, nil
}

func (v *chainValidator) statementsExpire() (expires int64) {
	expires = v.statements[0].ExpiresAt

	for _, statement := range v.statements[1:] {
		expires = min(expires, statement.ExpiresAt)
	}

	return expires
}

func (v *chainValidator) expires() (expires time.Time) {
	// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A chain expires with the first of its
	// statements and of the keys which verified them.
	minimum, last := v.statementsExpire(), len(v.statements)-1

	for _, bound := range v.statements[0].keyExpiries {
		minimum = min(minimum, bound)
	}

	for j := range v.issued {
		minimum = v.statements[j+1].keyExpires(v.statements[j], minimum)
	}

	if v.statements[last].IsEntityConfiguration() {
		for j := v.issued; j <= last; j++ {
			minimum = v.statements[last].keyExpires(v.statements[j], minimum)
		}
	}

	return time.Unix(minimum, 0)
}

// keyed refuses a Trust Chain with an Entity Statement whose 'kid' names no key which is usable at this time in the
// Entity Statement which verifies it. No signature is verified.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.2
func (v *chainValidator) keyed() (err error) {
	last := len(v.statements) - 1

	refused := ErrInvalidTrustChain.WithDescription("The Trust Chain has an Entity Statement whose 'kid' names no key of the Entity Statement which verifies it that is usable at this time.")

	if !v.statements[0].names(v.statements[0]) {
		return refused
	}

	for j := range v.issued {
		if !v.statements[j+1].names(v.statements[j]) {
			return refused
		}
	}

	if v.statements[last].IsEntityConfiguration() {
		for j := v.issued; j <= last; j++ {
			if !v.statements[last].names(v.statements[j]) {
				return refused
			}
		}
	}

	return nil
}

func (s *EntityStatement) names(signed *EntityStatement) (names bool) {
	return signed.jws != nil && s.JWKS != nil && len(s.JWKS.Key(signed.jws.kid)) != 0
}

func (s *EntityStatement) keyExpires(signed *EntityStatement, bound int64) (expires int64) {
	if signed.jws == nil {
		return bound
	}

	if expires, ok := s.keyExpiries[signed.jws.kid]; ok {
		return min(bound, expires)
	}

	return bound
}
