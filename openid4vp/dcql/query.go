// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/claimspath"
)

// Query is a DCQL query. OpenID4VP 1.0 Section 6.
type Query struct {
	Credentials    []CredentialQuery    `json:"credentials"`
	CredentialSets []CredentialSetQuery `json:"credential_sets,omitempty"`
}

// CredentialQuery requests a presentation of one or more matching Credentials. OpenID4VP 1.0 Section 6.1.
type CredentialQuery struct {
	ID                                string                    `json:"id"`
	Format                            string                    `json:"format"`
	Multiple                          bool                      `json:"multiple,omitempty"`
	Meta                              map[string]any            `json:"meta"`
	TrustedAuthorities                []TrustedAuthoritiesQuery `json:"trusted_authorities,omitempty"`
	RequireCryptographicHolderBinding *bool                     `json:"require_cryptographic_holder_binding,omitempty"`
	Claims                            []ClaimsQuery             `json:"claims,omitempty"`
	ClaimSets                         [][]string                `json:"claim_sets,omitempty"`
}

// TrustedAuthoritiesQuery identifies an authority or trust framework that certifies Issuers. OpenID4VP 1.0 Section
// 6.1.1.
type TrustedAuthoritiesQuery struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

// ClaimsQuery requests a claim of a Credential. Values holds strings, booleans and integers decoded as [json.Number].
// OpenID4VP 1.0 Section 6.3.
type ClaimsQuery struct {
	ID     string             `json:"id,omitempty"`
	Path   claimspath.Pointer `json:"path"`
	Values []any              `json:"values,omitempty"`
}

// CredentialSetQuery constrains which combinations of the requested Credentials are returned. OpenID4VP 1.0 Section
// 6.2.
type CredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required *bool      `json:"required,omitempty"`
}

// Parse decodes a DCQL query with [json.Number] numerics, ignoring unknown properties, and validates it against the
// SD-JWT VC format. OpenID4VP 1.0 Section 6.
func Parse(data []byte) (query *Query, err error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	var decoded *Query

	if err = decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidQuery, err)
	}

	if len(bytes.Trim(data[decoder.InputOffset():], jsonWhitespace)) != 0 {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalidQuery)
	}

	if err = decoded.Validate(); err != nil {
		return nil, err
	}

	return decoded, nil
}

// UnmarshalJSON decodes the members of a DCQL query by their exact names. OpenID4VP 1.0 Section 6.
func (q *Query) UnmarshalJSON(data []byte) (err error) {
	m, err := decodeMembers(data)
	if err != nil {
		return err
	}

	var decoded Query

	if err = m.decode("credentials", &decoded.Credentials); err != nil {
		return err
	}

	if err = m.decode("credential_sets", &decoded.CredentialSets); err != nil {
		return err
	}

	*q = decoded

	return nil
}

// UnmarshalJSON decodes the members of a Credential Query by their exact names. OpenID4VP 1.0 Section 6.1.
func (q *CredentialQuery) UnmarshalJSON(data []byte) (err error) {
	m, err := decodeMembers(data)
	if err != nil {
		return err
	}

	var decoded CredentialQuery

	fields := []struct {
		name   string
		target any
	}{
		{"id", &decoded.ID},
		{"format", &decoded.Format},
		{"multiple", &decoded.Multiple},
		{"meta", &decoded.Meta},
		{"trusted_authorities", &decoded.TrustedAuthorities},
		{"require_cryptographic_holder_binding", &decoded.RequireCryptographicHolderBinding},
		{"claims", &decoded.Claims},
		{"claim_sets", &decoded.ClaimSets},
	}

	for _, field := range fields {
		if err = m.decode(field.name, field.target); err != nil {
			return err
		}
	}

	*q = decoded

	return nil
}

// UnmarshalJSON decodes the members of a Trusted Authorities Query by their exact names. OpenID4VP 1.0 Section 6.1.1.
func (q *TrustedAuthoritiesQuery) UnmarshalJSON(data []byte) (err error) {
	m, err := decodeMembers(data)
	if err != nil {
		return err
	}

	var decoded TrustedAuthoritiesQuery

	if err = m.decode("type", &decoded.Type); err != nil {
		return err
	}

	if err = m.decode("values", &decoded.Values); err != nil {
		return err
	}

	*q = decoded

	return nil
}

// UnmarshalJSON decodes the members of a Claims Query by their exact names. A present id must be a non-empty string.
// OpenID4VP 1.0 Section 6.3.
func (q *ClaimsQuery) UnmarshalJSON(data []byte) (err error) {
	m, err := decodeMembers(data)
	if err != nil {
		return err
	}

	var decoded ClaimsQuery

	if err = m.decode("id", &decoded.ID); err != nil {
		return err
	}

	if _, ok := m["id"]; ok && decoded.ID == "" {
		return errors.New("id must be a non-empty string")
	}

	if err = m.decode("path", &decoded.Path); err != nil {
		return err
	}

	if err = m.decode("values", &decoded.Values); err != nil {
		return err
	}

	*q = decoded

	return nil
}

// UnmarshalJSON decodes the members of a Credential Set Query by their exact names. OpenID4VP 1.0 Section 6.2.
func (q *CredentialSetQuery) UnmarshalJSON(data []byte) (err error) {
	m, err := decodeMembers(data)
	if err != nil {
		return err
	}

	var decoded CredentialSetQuery

	if err = m.decode("options", &decoded.Options); err != nil {
		return err
	}

	if err = m.decode("required", &decoded.Required); err != nil {
		return err
	}

	*q = decoded

	return nil
}

// HolderBindingRequired reports whether the Credential Query requires Cryptographic Holder Binding, which is the
// default. OpenID4VP 1.0 Section 6.1.
func (q *CredentialQuery) HolderBindingRequired() bool {
	return q.RequireCryptographicHolderBinding == nil || *q.RequireCryptographicHolderBinding
}

// members are the members of a JSON object by their exact names. Unknown members are ignored, and a repeated
// name at any depth is an error. OpenID4VP 1.0 Section 6.
type members map[string]json.RawMessage

func decodeMembers(data []byte) (m members, err error) {
	// ASVS v5.0.0-1.5.3: parsers must read the same data in the same way, so members have their exact names and
	// repeated ones are refused.
	if string(bytes.TrimSpace(data)) == jsonNull {
		return nil, errors.New("must be an object")
	}

	if err = strictjson.Unmarshal(data, &m); err != nil {
		return nil, err
	}

	return m, nil
}

// decode decodes the member name into target with [json.Number] numerics. An absent member leaves target unchanged, and
// a null member is refused because every typed property is a string, a boolean, an object or a non-empty array.
func (m members) decode(name string, target any) (err error) {
	raw, ok := m[name]
	if !ok {
		return nil
	}

	if string(bytes.TrimSpace(raw)) == jsonNull {
		return fmt.Errorf("%s must not be null", name)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(target); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	return nil
}
