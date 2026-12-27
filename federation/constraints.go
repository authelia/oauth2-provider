// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Constraints are the Trust Chain constraints of the 'constraints' Claim of a Subordinate Statement, which apply to
// the subject of the statement and to every Entity which is Subordinate to it. A constraint which is not understood is
// ignored.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
type Constraints struct {
	// MaxPathLength is the maximum number of Intermediate Entities between the Entity which sets the constraint and
	// the Trust Chain subject, which is zero or more. A nil value is an absent constraint, with which the subject of the
	// statement is permitted to act as an Intermediate Entity, and the Entities below it too. The value 0 is the only
	// one which a superior prevents that with: a Leaf Entity which it enrolls then names no Entity below itself.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.1
	MaxPathLength *int

	// NamingConstraints are the restrictions on the Entity Identifiers of the Subordinate Entities. A nil value is an
	// absent constraint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
	NamingConstraints *NamingConstraints

	// AllowedEntityTypes are the Entity Type Identifiers which the Subordinate Entities are allowed to have, which
	// never name 'federation_entity' as it is always allowed. A nil value is an absent constraint and an empty value
	// allows 'federation_entity' only.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.3
	AllowedEntityTypes *[]string
}

// NamingConstraints are the permitted and excluded name subtrees of the 'naming_constraints' constraint, each a host
// or, with a leading period, a domain. A name which matches an excluded subtree is invalid regardless of the permitted
// subtrees. A host does not match its subdomains, and a domain does not match its own name: 'east.example.com' and
// '.east.example.com' together are the host and everything below it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
type NamingConstraints struct {
	// Permitted are the name subtrees within which an Entity Identifier is located. A nil value is an absent member.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
	Permitted []string

	// Excluded are the name subtrees within which an Entity Identifier is not located. A nil value is an absent
	// member.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
	Excluded []string
}

func decodeConstraints(raw json.RawMessage) (constraints *Constraints, err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(raw); err != nil {
		return nil, fmt.Errorf("federation: the constraints are not a JSON object: %w", err)
	}

	constraints = &Constraints{}

	if value, ok := members[constraintMaxPathLength]; ok {
		var length int

		if length, err = decodeMaxPathLength(value); err != nil {
			return nil, fmt.Errorf("federation: the constraint 'max_path_length' is not an integer which is zero or more: %w", err)
		}

		constraints.MaxPathLength = &length
	}

	if value, ok := members[constraintNamingConstraints]; ok {
		if constraints.NamingConstraints, err = decodeNamingConstraints(value); err != nil {
			return nil, fmt.Errorf("federation: the constraint 'naming_constraints' is not a JSON object of arrays of names: %w", err)
		}
	}

	if value, ok := members[constraintAllowedEntityTypes]; ok {
		var types []string

		if types, err = decodeNames(value); err != nil {
			return nil, fmt.Errorf("federation: the constraint 'allowed_entity_types' is not an array of Entity Type Identifiers: %w", err)
		}

		if slices.Contains(types, EntityTypeFederationEntity) {
			return nil, errors.New("federation: the constraint 'allowed_entity_types' names the Entity Type Identifier 'federation_entity'")
		}

		constraints.AllowedEntityTypes = &types
	}

	return constraints, nil
}

func decodeMaxPathLength(raw json.RawMessage) (length int, err error) {
	var number json.Number

	if number, err = decodeNumber(raw); err != nil {
		return 0, err
	}

	// ASVS v5.0.0-1.4.2: Range validation prevents integer overflows. A 'max_path_length' which does not fit an int is
	// refused here, and a negative one below.
	if length, err = strconv.Atoi(number.String()); err != nil {
		return 0, errors.New("federation: the number is not an integer within the range")
	}

	if length < 0 {
		return 0, errors.New("federation: the number is negative")
	}

	return length, nil
}

func decodeNamingConstraints(raw json.RawMessage) (naming *NamingConstraints, err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(raw); err != nil {
		return nil, err
	}

	naming = &NamingConstraints{}

	if value, ok := members[constraintPermitted]; ok {
		if naming.Permitted, err = decodeConstraintNames(value); err != nil {
			return nil, err
		}
	}

	if value, ok := members[constraintExcluded]; ok {
		if naming.Excluded, err = decodeConstraintNames(value); err != nil {
			return nil, err
		}
	}

	return naming, nil
}

func decodeConstraintNames(raw json.RawMessage) (names []string, err error) {
	if names, err = decodeStrings(raw); err != nil {
		return nil, err
	}

	if err = validateConstraintNames(names); err != nil {
		return nil, err
	}

	return names, nil
}

func decodeNames(raw json.RawMessage) (names []string, err error) {
	if names, err = decodeStrings(raw); err != nil {
		return nil, err
	}

	if slices.Contains(names, "") {
		return nil, errors.New("federation: the JSON array has an element which is the empty string")
	}

	return names, nil
}

// MarshalJSON returns the 'constraints' Claim: 'max_path_length' when MaxPathLength is not nil, also when it is 0,
// 'naming_constraints' when NamingConstraints is not nil, and 'allowed_entity_types' when AllowedEntityTypes is not
// nil, which is the empty array for an empty value. Constraints which ParseEntityStatement refuses are an error.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
func (c Constraints) MarshalJSON() (data []byte, err error) {
	members := map[string]any{}

	if c.MaxPathLength != nil {
		members[constraintMaxPathLength] = *c.MaxPathLength
	}

	if c.NamingConstraints != nil {
		members[constraintNamingConstraints] = c.NamingConstraints
	}

	if c.AllowedEntityTypes != nil {
		members[constraintAllowedEntityTypes] = append([]string{}, *c.AllowedEntityTypes...)
	}

	if data, err = json.Marshal(members); err != nil {
		return nil, err
	}

	if _, err = decodeConstraints(data); err != nil {
		return nil, err
	}

	return data, nil
}

// MarshalJSON returns the 'naming_constraints' constraint: 'permitted' when Permitted is not nil and 'excluded' when
// Excluded is not nil, each of which is the empty array for an empty value. A name which ParseEntityStatement refuses
// is an error.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
func (n NamingConstraints) MarshalJSON() (data []byte, err error) {
	members := map[string]any{}

	if n.Permitted != nil {
		members[constraintPermitted] = n.Permitted
	}

	if n.Excluded != nil {
		members[constraintExcluded] = n.Excluded
	}

	if data, err = json.Marshal(members); err != nil {
		return nil, err
	}

	if _, err = decodeNamingConstraints(data); err != nil {
		return nil, fmt.Errorf("federation: the constraint 'naming_constraints' is not a JSON object of arrays of names: %w", err)
	}

	return data, nil
}

// UnmarshalJSON reads the 'constraints' Claim as ParseEntityStatement reads it, which is the form that MarshalJSON
// returns, and replaces every constraint. A constraint which is not understood is ignored. A value which
// ParseEntityStatement refuses is an error and changes nothing, as are the JSON value null and a member whose name
// is that of a constraint, or of a list of 'naming_constraints', in another case or without its underscores, which is
// the name of the Go field.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
func (c *Constraints) UnmarshalJSON(data []byte) (err error) {
	var decoded *Constraints

	if err = refuseNull(data); err != nil {
		return fmt.Errorf("federation: the constraints are not a JSON object: %w", err)
	}

	if decoded, err = decodeConstraints(data); err != nil {
		return err
	}

	if err = refuseVariantNames(data, constraintMaxPathLength, constraintNamingConstraints, constraintAllowedEntityTypes); err != nil {
		return err
	}

	if err = refuseVariantNamingConstraints(data); err != nil {
		return err
	}

	*c = *decoded

	return nil
}

// UnmarshalJSON reads the 'naming_constraints' constraint as ParseEntityStatement reads it, which is the form that
// MarshalJSON returns, and replaces both lists. A value which ParseEntityStatement refuses is an error and changes
// nothing, as are the JSON value null and a member whose name is that of a list in another case.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2.2
func (n *NamingConstraints) UnmarshalJSON(data []byte) (err error) {
	var decoded *NamingConstraints

	if err = refuseNull(data); err == nil {
		decoded, err = decodeNamingConstraints(data)
	}

	if err == nil {
		err = refuseVariantNames(data, constraintPermitted, constraintExcluded)
	}

	if err != nil {
		return fmt.Errorf("federation: the constraint 'naming_constraints' is not a JSON object of arrays of names: %w", err)
	}

	*n = *decoded

	return nil
}

func refuseVariantNamingConstraints(data []byte) (err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(data); err != nil {
		return err
	}

	value, ok := members[constraintNamingConstraints]
	if !ok {
		return nil
	}

	if err = refuseVariantNames(value, constraintPermitted, constraintExcluded); err != nil {
		return fmt.Errorf("federation: the constraint 'naming_constraints' is not a JSON object of arrays of names: %w", err)
	}

	return nil
}

func refuseVariantNames(data []byte, names ...string) (err error) {
	var members map[string]json.RawMessage

	if members, err = decodeObject(data); err != nil {
		return err
	}

	for member := range members {
		for _, name := range names {
			// ASVS v5.0.0-1.5.3: Parsers of one data type behave consistently. A member whose name differs from a
			// constraint only in case or underscores is refused, as another parser would read it as that constraint.
			if member != name && strings.EqualFold(strings.ReplaceAll(member, "_", ""), strings.ReplaceAll(name, "_", "")) {
				return fmt.Errorf("federation: the member %s is not the member '%s', which it has the name of in another form", quoteName(member), name)
			}
		}
	}

	return nil
}

func (c *Constraints) check(intermediatesBelow int, subordinateHosts []string) (err error) {
	if c == nil {
		return nil
	}

	// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. A chain with more Intermediate Entities than a
	// superior permits is refused.
	if c.MaxPathLength != nil && intermediatesBelow > *c.MaxPathLength {
		return errors.New("federation: the constraint 'max_path_length' is exceeded by the number of Intermediate Entities between the Entity which sets it and the Trust Chain subject")
	}

	return c.NamingConstraints.check(subordinateHosts)
}

func (n *NamingConstraints) check(subordinateHosts []string) (err error) {
	if n == nil || (n.Permitted == nil && len(n.Excluded) == 0) {
		return nil
	}

	if err = validateConstraintNames(slices.Concat(n.Permitted, n.Excluded)); err != nil {
		return fmt.Errorf("federation: the constraint 'naming_constraints' is not valid: %w", err)
	}

	for _, subordinateHost := range subordinateHosts {
		host, ok := comparableHost(subordinateHost)

		// ASVS v5.0.0-2.2.1, v5.0.0-16.5.3: Input is validated against an allowlist, and the check fails closed. An
		// excluded name takes precedence, a name which is not permitted is refused, and so is a host which cannot be
		// compared.
		switch {
		case !ok:
			return errors.New("federation: the constraint 'naming_constraints' is applied to an Entity Identifier whose host is not a host name specified as a fully qualified domain name")
		case matchesConstraintName(n.Excluded, host):
			return errors.New("federation: the constraint 'naming_constraints' excludes the host of an Entity Identifier")
		case n.Permitted != nil && !matchesConstraintName(n.Permitted, host):
			return errors.New("federation: the constraint 'naming_constraints' does not permit the host of an Entity Identifier")
		}
	}

	return nil
}

func (c *Constraints) filterEntityTypes(metadata Metadata) (filtered Metadata, err error) {
	if filtered, err = copyMetadata(metadata); err != nil {
		return nil, err
	}

	if c == nil || c.AllowedEntityTypes == nil {
		return filtered, nil
	}

	for entityType := range filtered {
		// ASVS v5.0.0-2.2.1: Input is validated against an allowlist. The metadata of an Entity Type which a superior
		// does not permit is removed.
		if entityType != EntityTypeFederationEntity && !slices.Contains(*c.AllowedEntityTypes, entityType) {
			delete(filtered, entityType)
		}
	}

	return filtered, nil
}

func validateConstraintNames(names []string) (err error) {
	for _, name := range names {
		if !isHostName(strings.TrimSuffix(strings.TrimPrefix(name, constraintNamePeriod), constraintNamePeriod)) {
			return errConstraintName
		}
	}

	return nil
}

func matchesConstraintName(names []string, host string) (ok bool) {
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, constraintNamePeriod))

		if strings.HasPrefix(name, constraintNamePeriod) {
			if strings.HasSuffix(host, name) {
				return true
			}
		} else if host == name {
			return true
		}
	}

	return false
}

func comparableHost(host string) (name string, ok bool) {
	if i := strings.LastIndex(host, constraintHostPort); i >= 0 {
		if port := host[i+1:]; port != "" && !isDigits(port) {
			return "", false
		}

		host = host[:i]
	}

	host = strings.TrimSuffix(host, constraintNamePeriod)

	if !isHostName(host) || !strings.Contains(host, constraintNamePeriod) {
		return "", false
	}

	return strings.ToLower(host), true
}

func isHostName(name string) (ok bool) {
	if len(name) == 0 || len(name) > constraintNameLimit {
		return false
	}

	labels := strings.Split(name, constraintNamePeriod)

	for _, label := range labels {
		if !isHostLabel(label) {
			return false
		}
	}

	last := strings.ToLower(labels[len(labels)-1])

	if hexadecimal, found := strings.CutPrefix(last, constraintHexadecimal); found && isHexadecimal(hexadecimal) {
		return false
	}

	return !isDigits(last)
}

func isHostLabel(label string) (ok bool) {
	if len(label) == 0 || len(label) > constraintLabelLimit || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}

	for i := range len(label) {
		switch c := label[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}

	return true
}

func isHexadecimal(value string) (ok bool) {
	for i := range len(value) {
		switch c := value[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}

	return true
}
