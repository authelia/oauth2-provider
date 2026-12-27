// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Format validates the meta object of a Credential Query and matches it against a credential. OpenID4VP 1.0 Section
// 6.1 and Appendix B.
type Format interface {
	// Identifier returns the Credential Format Identifier.
	Identifier() string

	// ValidateMeta checks the meta object of a Credential Query of this format.
	ValidateMeta(meta map[string]any) (err error)

	// MatchMeta checks that the credential meets the meta object of a Credential Query of this format.
	MatchMeta(ctx context.Context, meta map[string]any, credential *Credential, opts *MatchOptions) (err error)
}

// TypeResolver decides whether a credential whose types do not include a requested type still satisfies it, for
// example through type inheritance. OpenID4VP 1.0 Appendix B.3.5.
type TypeResolver interface {
	ResolveType(ctx context.Context, requested string, credential *Credential) (matched bool, err error)
}

type sdJWTVC struct{}

// Identifier returns "dc+sd-jwt". OpenID4VP 1.0 Appendix B.3.1.
func (f *sdJWTVC) Identifier() string {
	return FormatSDJWTVC
}

// ValidateMeta requires vct_values to be a non-empty array of non-empty strings. OpenID4VP 1.0 Appendix B.3.5.
func (f *sdJWTVC) ValidateMeta(meta map[string]any) (err error) {
	_, err = vctValues(meta)

	return err
}

// MatchMeta requires one of the credential types to equal a vct_values entry, or the TypeResolver of the options to
// accept one. OpenID4VP 1.0 Appendix B.3.5.
func (f *sdJWTVC) MatchMeta(ctx context.Context, meta map[string]any, credential *Credential, opts *MatchOptions) (err error) {
	values, err := vctValues(meta)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidQuery, err)
	}

	if credential == nil {
		return fmt.Errorf("%w: credential is absent", ErrTypeMismatch)
	}

	for _, value := range values {
		// ASVS v5.0.0-9.2.2: a token must be of the expected type, so the credential must have a type of the query.
		if slices.Contains(credential.Types, value) {
			return nil
		}
	}

	// ASVS v5.0.0-16.5.3: a failed check must not fail open, so another type is refused without a resolver.
	if opts == nil || opts.Types == nil {
		return fmt.Errorf("%w: the credential is of none of the types in vct_values", ErrTypeMismatch)
	}

	for _, value := range values {
		matched, err := opts.Types.ResolveType(ctx, value, credential)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTypeMismatch, err)
		}

		if matched {
			return nil
		}
	}

	return fmt.Errorf("%w: the credential is of none of the types in vct_values", ErrTypeMismatch)
}

func vctValues(meta map[string]any) (values []string, err error) {
	switch raw := meta[MetaVCTValues].(type) {
	case []string:
		values = raw
	case []any:
		values = make([]string, 0, len(raw))

		for _, element := range raw {
			value, ok := element.(string)
			if !ok {
				return nil, errors.New("vct_values must be an array of strings")
			}

			values = append(values, value)
		}
	case nil:
		return nil, errors.New("vct_values is required")
	default:
		return nil, errors.New("vct_values must be an array of strings")
	}

	if len(values) == 0 {
		return nil, errors.New("vct_values must be a non-empty array")
	}

	if slices.Contains(values, "") {
		return nil, errors.New("vct_values must not contain an empty string")
	}

	return values, nil
}
