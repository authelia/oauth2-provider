// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
)

// Credential is the format-neutral view of a verified credential that matching runs against.
type Credential struct {
	// Format is the Credential Format Identifier.
	Format string

	// Types are the credential types: for SD-JWT VC the vct value, then the aka_vcts values.
	Types []string

	// Claims is the processed payload with json.Number numerics.
	Claims map[string]any

	// Certificates is the X.509 chain present in the credential, without an added trust anchor. OpenID4VP 1.0 Section
	// 6.1.1.1.
	Certificates []*x509.Certificate

	// HolderBound reports whether the presentation carries a Cryptographic Holder Binding proof.
	HolderBound bool

	// Issuer is the iss claim of the credential, empty when it has none. No key mechanism authenticates it by itself.
	// OpenID4VP 1.0 Section 14.4.
	Issuer string

	// IssuerKey is the public key which verified the Issuer-signed part of the credential.
	IssuerKey crypto.PublicKey
}

// MatchOptions configures CredentialQuery.Match.
type MatchOptions struct {
	// Formats are the registered formats. Empty means SD-JWT VC only.
	Formats []Format

	// Authorities are the matchers per trusted_authorities type. The "aki" type is built in unless set here; any other
	// type without a matcher never matches.
	Authorities map[string]AuthorityMatcher

	// Types optionally accepts a credential whose types do not include a requested type.
	Types TypeResolver
}

// Match is the result of a successful CredentialQuery.Match.
type Match struct {
	// ClaimSet is the index of the first claim_sets option the credential satisfies, or -1 without claim_sets.
	ClaimSet int

	// ClaimIDs are the claim identifiers of that option, or without claim_sets the identifiers of the claims that
	// have one.
	ClaimIDs []string
}

// Match checks that a verified credential meets the Credential Query, in order: format, format meta, Cryptographic
// Holder Binding, trusted_authorities and claims. This is the Verifier's own check of OpenID4VP 1.0 Section 8.6 step
// 2.b and Section 14.9; it never relies on the Wallet having applied the query, and values constraints are enforced
// here although the Wallet may ignore them (Section 6.4.1).
func (q *CredentialQuery) Match(ctx context.Context, credential *Credential, opts *MatchOptions) (match *Match, err error) {
	if q == nil {
		return nil, fmt.Errorf("%w: credential query is absent", ErrInvalidQuery)
	}

	if opts == nil {
		opts = &MatchOptions{}
	}

	// OpenID4VP 1.0 Section 6.1.
	// ASVS v5.0.0-9.2.2: a token must be of the expected type, so the credential must have the format of the query.
	if credential == nil || credential.Format != q.Format {
		return nil, fmt.Errorf("%w: expected format '%s'", ErrFormatMismatch, q.Format)
	}

	formats := opts.Formats
	if len(formats) == 0 {
		formats = []Format{SDJWTVC}
	}

	format := lookupFormat(formats, q.Format)
	if format == nil {
		return nil, fmt.Errorf("%w: format '%s' is not supported", ErrFormatMismatch, q.Format)
	}

	if err = format.MatchMeta(ctx, q.Meta, credential, opts); err != nil {
		return nil, err
	}

	// OpenID4VP 1.0 Section 6.1.
	// ASVS v5.0.0-9.1.1: possession of the holder key must be proven by a signature when the query requires it, which
	// is the default.
	if q.HolderBindingRequired() && !credential.HolderBound {
		return nil, ErrHolderBindingRequired
	}

	if err = q.matchTrustedAuthorities(ctx, credential, opts); err != nil {
		return nil, err
	}

	return q.matchClaims(credential)
}

// matchTrustedAuthorities requires the credential to match one value of one entry. An entry whose type has no matcher
// never matches. OpenID4VP 1.0 Section 6.1.1.
func (q *CredentialQuery) matchTrustedAuthorities(ctx context.Context, credential *Credential, opts *MatchOptions) (err error) {
	if len(q.TrustedAuthorities) == 0 {
		return nil
	}

	var first error

	for _, authority := range q.TrustedAuthorities {
		matcher, ok := opts.Authorities[authority.Type]
		// ASVS v5.0.0-16.5.3: a check which can not be made must not fail open, so a type without a matcher never
		// matches.
		if !ok || matcher == nil {
			if authority.Type != AuthorityTypeAKI {
				continue
			}

			matcher = &akiMatcher{}
		}

		matched, err := matcher.MatchAuthority(ctx, authority.Values, credential)
		if err != nil {
			if first == nil {
				first = err
			}

			continue
		}

		if matched {
			return nil
		}
	}

	if first != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityMismatch, first)
	}

	return ErrAuthorityMismatch
}

// matchClaims applies OpenID4VP 1.0 Section 6.4.1.
func (q *CredentialQuery) matchClaims(credential *Credential) (match *Match, err error) {
	if len(q.ClaimSets) == 0 {
		match = &Match{ClaimSet: -1}

		for _, claim := range q.Claims {
			if err = claim.match(credential.Claims); err != nil {
				return nil, err
			}

			if claim.ID != "" {
				match.ClaimIDs = append(match.ClaimIDs, claim.ID)
			}
		}

		return match, nil
	}

	present := make(map[string]bool, len(q.Claims))

	for _, claim := range q.Claims {
		present[claim.ID] = claim.match(credential.Claims) == nil
	}

	for i, set := range q.ClaimSets {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so the credential must have every claim of an option.
		satisfied := true

		for _, id := range set {
			if !present[id] {
				satisfied = false

				break
			}
		}

		if satisfied {
			return &Match{ClaimSet: i, ClaimIDs: append([]string(nil), set...)}, nil
		}
	}

	return nil, ErrClaimSetsUnsatisfied
}

// match reports whether the claim is present and, with values, whether a selected element equals one of them in type
// and value. A processing error of the claims path pointer makes the claim absent. OpenID4VP 1.0 Sections 6.3, 6.4.1
// and 7.1.1.
func (c *ClaimsQuery) match(claims map[string]any) (err error) {
	selected, err := c.Path.Select(claims)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrClaimMissing, c.Path.String(), err)
	}

	if len(c.Values) == 0 {
		return nil
	}

	// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so the values are checked here and not left to
	// the Wallet.
	for _, element := range selected {
		for _, value := range c.Values {
			if valueEqual(element, value) {
				return nil
			}
		}
	}

	return fmt.Errorf("%w: %s", ErrClaimValueMismatch, c.Path.String())
}

// valueEqual compares a claim element with a values element by JSON type and value: strings, booleans, and integers
// by numeric value. OpenID4VP 1.0 Section 6.3.
func valueEqual(element, value any) bool {
	// ASVS v5.0.0-15.3.5: comparisons must be strict and without type juggling, so both the type and the value must be
	// equal.
	switch v := value.(type) {
	case string:
		e, ok := element.(string)

		return ok && e == v
	case bool:
		e, ok := element.(bool)

		return ok && e == v
	case json.Number:
		e, ok := element.(json.Number)
		if !ok {
			return false
		}

		left, ok := parseInteger(e)
		if !ok {
			return false
		}

		right, ok := parseInteger(v)

		return ok && left.Cmp(right) == 0
	default:
		return false
	}
}

func parseInteger(number json.Number) (value *big.Int, ok bool) {
	if !isInteger(number) {
		return nil, false
	}

	return new(big.Int).SetString(number.String(), 10)
}

// Satisfied checks that the count of accepted presentations per Credential Query id satisfies the query: every
// Credential Query without credential_sets, otherwise one option of every required Credential Set Query. A count for
// an id the query does not define, or above one for a Credential Query without multiple, fails. OpenID4VP 1.0 Sections
// 6.4.2 and 8.1.
func (q *Query) Satisfied(presented map[string]int) (err error) {
	if q == nil {
		return fmt.Errorf("%w: query is absent", ErrNotSatisfied)
	}

	ids := make(map[string]struct{}, len(q.Credentials))

	for _, credential := range q.Credentials {
		ids[credential.ID] = struct{}{}
	}

	for id := range presented {
		if _, ok := ids[id]; !ok {
			return fmt.Errorf("%w: a presentation was accepted for a credential query the query does not define", ErrNotSatisfied)
		}
	}

	// OpenID4VP 1.0 Section 8.1: one Presentation unless multiple is true.
	for _, credential := range q.Credentials {
		// ASVS v5.0.0-2.2.3: related data must be consistent, so a query which permits one presentation gets no more.
		if !credential.Multiple && presented[credential.ID] > 1 {
			return fmt.Errorf("%w: credential query '%s' allows one presentation", ErrNotSatisfied, credential.ID)
		}
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so every required credential must be presented.
	if len(q.CredentialSets) == 0 {
		for _, credential := range q.Credentials {
			if presented[credential.ID] < 1 {
				return fmt.Errorf("%w: credential query '%s' has no presentation", ErrNotSatisfied, credential.ID)
			}
		}

		return nil
	}

	for i, set := range q.CredentialSets {
		if set.Required != nil && !*set.Required {
			continue
		}

		if !set.satisfied(presented) {
			return fmt.Errorf("%w: credential set %d is satisfied by no option", ErrNotSatisfied, i)
		}
	}

	return nil
}

func (s *CredentialSetQuery) satisfied(presented map[string]int) bool {
	for _, option := range s.Options {
		satisfied := true

		for _, id := range option {
			if presented[id] < 1 {
				satisfied = false

				break
			}
		}

		if satisfied {
			return true
		}
	}

	return false
}
