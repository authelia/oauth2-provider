// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Validate checks the query against OpenID4VP 1.0 Sections 6, 6.1, 6.1.1, 6.2 and 6.3, and the meta object of each
// Credential Query against its format. With no formats the SD-JWT VC format is the only one registered.
func (q *Query) Validate(formats ...Format) (err error) {
	if q == nil {
		return fmt.Errorf("%w: query is absent", ErrInvalidQuery)
	}

	if len(formats) == 0 {
		formats = []Format{SDJWTVC}
	}

	// OpenID4VP 1.0 Section 6.
	if len(q.Credentials) == 0 {
		return fmt.Errorf("%w: credentials must be a non-empty array", ErrInvalidQuery)
	}

	ids := make(map[string]struct{}, len(q.Credentials))

	for i := range q.Credentials {
		credential := &q.Credentials[i]

		// OpenID4VP 1.0 Section 6.1.
		if !reIdentifier.MatchString(credential.ID) {
			return fmt.Errorf("%w: credential query %d id must be a non-empty string of alphanumeric, underscore or hyphen characters", ErrInvalidQuery, i)
		}

		if _, ok := ids[credential.ID]; ok {
			return fmt.Errorf("%w: credential query id '%s' is present more than once", ErrInvalidQuery, credential.ID)
		}

		ids[credential.ID] = struct{}{}

		if err = credential.validate(formats); err != nil {
			return fmt.Errorf("%w: credential query '%s': %w", ErrInvalidQuery, credential.ID, err)
		}
	}

	return validateCredentialSets(q.CredentialSets, ids)
}

// validateCredentialSets checks OpenID4VP 1.0 Section 6.2.
func validateCredentialSets(sets []CredentialSetQuery, ids map[string]struct{}) (err error) {
	if sets != nil && len(sets) == 0 {
		return fmt.Errorf("%w: credential_sets must be a non-empty array", ErrInvalidQuery)
	}

	for i, set := range sets {
		if len(set.Options) == 0 {
			return fmt.Errorf("%w: credential set %d options must be a non-empty array", ErrInvalidQuery, i)
		}

		for j, option := range set.Options {
			if len(option) == 0 {
				return fmt.Errorf("%w: credential set %d option %d must be a non-empty array", ErrInvalidQuery, i, j)
			}

			for _, id := range option {
				if _, ok := ids[id]; !ok {
					return fmt.Errorf("%w: credential set %d option %d references an unknown credential query", ErrInvalidQuery, i, j)
				}
			}
		}
	}

	return nil
}

func (q *CredentialQuery) validate(formats []Format) (err error) {
	// OpenID4VP 1.0 Section 6.1.
	if q.Format == "" {
		return errors.New("format is required")
	}

	format := lookupFormat(formats, q.Format)
	if format == nil {
		return fmt.Errorf("format '%s' is not supported", q.Format)
	}

	if q.Meta == nil {
		return errors.New("meta must be an object")
	}

	if err = format.ValidateMeta(q.Meta); err != nil {
		return fmt.Errorf("meta: %w", err)
	}

	if err = validateTrustedAuthorities(q.TrustedAuthorities); err != nil {
		return err
	}

	return q.validateClaims()
}

// validateTrustedAuthorities checks OpenID4VP 1.0 Section 6.1.1, and the base64url encoding of aki values of Section
// 6.1.1.1.
func validateTrustedAuthorities(authorities []TrustedAuthoritiesQuery) (err error) {
	if authorities != nil && len(authorities) == 0 {
		return errors.New("trusted_authorities must be a non-empty array")
	}

	for i, authority := range authorities {
		if authority.Type == "" {
			return fmt.Errorf("trusted authority %d type is required", i)
		}

		if len(authority.Values) == 0 {
			return fmt.Errorf("trusted authority %d values must be a non-empty array", i)
		}

		if authority.Type != AuthorityTypeAKI {
			continue
		}

		for j, value := range authority.Values {
			if decoded, err := base64.RawURLEncoding.Strict().DecodeString(value); err != nil || len(decoded) == 0 {
				return fmt.Errorf("trusted authority %d value %d is not a base64url key identifier", i, j)
			}
		}
	}

	return nil
}

// validateClaims checks OpenID4VP 1.0 Sections 6.1, 6.3 and 6.4.1.
func (q *CredentialQuery) validateClaims() (err error) {
	if q.Claims != nil && len(q.Claims) == 0 {
		return errors.New("claims must be a non-empty array")
	}

	// OpenID4VP 1.0 Section 6.4.1.
	if q.ClaimSets != nil && len(q.Claims) == 0 {
		return errors.New("claim_sets must not be present without claims")
	}

	ids := make(map[string]struct{}, len(q.Claims))
	paths := make(map[string]struct{}, len(q.Claims))

	for i := range q.Claims {
		if err = q.Claims[i].validate(q.ClaimSets != nil, ids, paths); err != nil {
			return fmt.Errorf("claim %d: %w", i, err)
		}
	}

	if q.ClaimSets != nil && len(q.ClaimSets) == 0 {
		return errors.New("claim_sets must be a non-empty array")
	}

	for i, set := range q.ClaimSets {
		if len(set) == 0 {
			return fmt.Errorf("claim set %d must be a non-empty array", i)
		}

		for _, id := range set {
			if _, ok := ids[id]; !ok {
				return fmt.Errorf("claim set %d references an unknown claim", i)
			}
		}
	}

	return nil
}

// isValidValue reports whether a values element is a string, a boolean or an integer. OpenID4VP 1.0 Section 6.3.
func isValidValue(value any) bool {
	switch v := value.(type) {
	case string, bool:
		return true
	case json.Number:
		return isInteger(v)
	default:
		return false
	}
}

// isInteger reports whether the number is a JSON integer literal, with no fraction or exponent.
func isInteger(number json.Number) bool {
	return reInteger.MatchString(number.String())
}

func lookupFormat(formats []Format, identifier string) Format {
	for _, format := range formats {
		if format != nil && format.Identifier() == identifier {
			return format
		}
	}

	return nil
}

// validate checks one Claims Query against OpenID4VP 1.0 Sections 6.1 and 6.3, recording its id and path.
func (c *ClaimsQuery) validate(claimSets bool, ids, paths map[string]struct{}) (err error) {
	if err = c.Path.Validate(); err != nil {
		return fmt.Errorf("path: %w", err)
	}

	path := c.Path.String()

	// OpenID4VP 1.0 Section 6.1: the same claim must not be pointed to more than once.
	if _, ok := paths[path]; ok {
		return errors.New("path is present more than once")
	}

	paths[path] = struct{}{}

	switch {
	case c.ID == "" && claimSets:
		return errors.New("id is required with claim_sets")
	case c.ID == "":
	case !reIdentifier.MatchString(c.ID):
		return errors.New("id must be a string of alphanumeric, underscore or hyphen characters")
	default:
		if _, ok := ids[c.ID]; ok {
			return errors.New("id is present more than once")
		}

		ids[c.ID] = struct{}{}
	}

	if c.Values != nil && len(c.Values) == 0 {
		return errors.New("values must be a non-empty array")
	}

	for j, value := range c.Values {
		if !isValidValue(value) {
			return fmt.Errorf("value %d must be a string, an integer or a boolean", j)
		}
	}

	return nil
}
