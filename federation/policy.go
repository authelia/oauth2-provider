// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MetadataPolicy is the value of the 'metadata_policy' Claim of a Subordinate Statement, which has three levels: the
// Entity Type Identifier, the metadata parameter name, and the operator name with the value of the operator. No level
// has a duplicate member name.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.2
type MetadataPolicy map[string]map[string]map[string]json.RawMessage

// PolicyOperator is a metadata policy operator, which checks or modifies one metadata parameter and is configured by a
// JSON value. Neither Merge nor Apply modifies a value it is given, and no result of either shares memory with one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3
type PolicyOperator interface {
	// Name returns the case-sensitive name which identifies the operator.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3
	Name() (name string)

	// Modifies returns true when the operator modifies the metadata parameter. An additional operator which modifies
	// is applied after the 'value' operator, and one which only checks is applied before the 'essential' operator.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.2
	Modifies() (modifies bool)

	// Combine returns an error unless the value of the operator is valid and the operator is permitted to be combined
	// with the other operators of a metadata parameter policy, which is unconditional or depends on the values of
	// the operators. The operators are every operator of the metadata parameter policy which is understood by its
	// name, the operator itself included, and the operator values of a 'scope' metadata parameter are arrays of scope
	// values. It is called for the metadata parameter policy of each statement, for each merged one, and before a
	// metadata parameter policy is applied, and a change to the operators changes no metadata policy. An operator
	// which modifies the metadata parameter and permits the 'value' operator lets a Subordinate which adds it change
	// what a Superior fixed with 'value'. An error is a policy error.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3
	Combine(operators map[string]json.RawMessage) (err error)

	// Merge returns the operator value which results from the value of the operator in the policy of a Superior and
	// the value in the policy of an Entity which is Subordinate to it, which is identical to both or more restrictive.
	// An error is a policy error.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3
	Merge(superior, subordinate json.RawMessage) (merged json.RawMessage, err error)

	// Apply applies the operator, which is configured by the operator value, to a metadata parameter which has the
	// value when it is present, and returns the metadata parameter which results. A metadata parameter which is
	// returned as present is never null. An error is a policy error.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3
	Apply(value any, present bool, operator json.RawMessage) (out any, outPresent bool, err error)
}

// ResolveMetadataPolicy returns the metadata policy of a Trust Chain, or an ErrInvalidMetadata. The chain is ordered
// with the subject first: the Entity Configuration of the subject, the Subordinate Statement about the subject, and so
// on to the Subordinate Statement which the Trust Anchor issued, which the Entity Configuration of the Trust Anchor is
// permitted to follow. The signatures of the statements and the links between them are not checked and are to be
// validated before. An Entity Configuration has no metadata policy and is skipped. The names of the
// 'metadata_policy_crit' Claim of every Subordinate Statement are gathered first, and one which is neither a standard
// operator nor an operator of Options.PolicyOperators is an error. The iteration then begins with the Subordinate
// Statement which the most Superior Entity issued and ends with the one which the Immediate Superior of the subject
// issued: each 'metadata_policy' Claim is validated, which includes the combinations of its operators, and is merged
// into the current metadata policy at its three levels, and the combinations of a merged metadata parameter policy
// are checked again. An operator which is not understood and is not critical is ignored and is not in the result. The
// operator values of the 'scope' metadata parameter of an OpenID Relying Party and of an OAuth client are arrays of
// scope values in the result, except the value of 'one_of'. An operator of Options.PolicyOperators which is nil, or
// which has an empty name, the name of another operator or the name of a standard operator is an ErrServerError. The
// chain is not modified and the result shares no memory with it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.1
func ResolveMetadataPolicy(chain []*EntityStatement, opts *Options) (policy MetadataPolicy, err error) {
	var operators *operatorSet

	if operators, err = newOperatorSet(opts); err != nil {
		return nil, err
	}

	for _, statement := range chain {
		if statement == nil {
			return nil, ErrInvalidMetadata.WithDescription("The Trust Chain has an Entity Statement which is absent.")
		}

		if statement.IsEntityConfiguration() {
			continue
		}

		for _, name := range statement.MetadataPolicyCrit {
			// ASVS v5.0.0-16.5.3: Validation fails closed. A critical operator which is not understood refuses the
			// chain and is not ignored.
			if _, ok := operators.named[name]; !ok {
				return nil, ErrInvalidMetadata.WithDescription("The metadata policy operator %s is critical and is not understood.", quoteName(name))
			}
		}
	}

	policy = MetadataPolicy{}

	for _, c := range slices.Backward(chain) {
		if c.IsEntityConfiguration() || c.MetadataPolicy == nil {
			continue
		}

		var next MetadataPolicy

		if next, err = operators.validate(c.MetadataPolicy); err != nil {
			return nil, err
		}

		if err = operators.merge(policy, next); err != nil {
			return nil, err
		}
	}

	return policy, nil
}

// ApplyMetadataPolicy returns the metadata which results from the metadata policy, or an ErrInvalidMetadata. The
// metadata is the metadata of the subject of a Trust Chain to which the 'metadata' Claim of the Subordinate Statement
// about the subject is already applied, and the policy is the result of ResolveMetadataPolicy. A metadata policy is
// applied to the Entity Types which are present in the metadata only and never creates an Entity Type, and it is
// applied to a metadata parameter of such an Entity Type which is absent. The operators of a metadata parameter
// policy are applied in the order 'value', the operators of Options.PolicyOperators which modify in the order of the
// options, 'add', 'default', 'one_of', 'subset_of', 'superset_of', the operators of Options.PolicyOperators which
// check in the order of the options, and 'essential'. An operator which is not understood is an error, as the result
// of ResolveMetadataPolicy has none, and so is an operator of Options.PolicyOperators which is not valid, which is an
// ErrServerError. No operator outputs a metadata parameter which is null. The 'scope' metadata parameter of an OpenID
// Relying Party and of an OAuth client which has a metadata parameter policy is processed as an array of its scope
// values and results in the scope values which remain separated by a single space, which is the empty string when
// none remains. Neither the metadata nor the policy is modified and the result shares no memory with either.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.4.2
func ApplyMetadataPolicy(metadata Metadata, policy MetadataPolicy, opts *Options) (resolved Metadata, err error) {
	var operators *operatorSet

	if operators, err = newOperatorSet(opts); err != nil {
		return nil, err
	}

	if resolved, err = copyMetadata(metadata); err != nil {
		if e, ok := errors.AsType[*parameterError](err); ok {
			return nil, ErrInvalidMetadata.WithDescription("The metadata parameter %s of the Entity Type %s is null or is not a JSON value.", quoteName(e.parameter), quoteName(e.entityType)).WithCause(e.cause)
		}

		return nil, ErrInvalidMetadata.WithCause(err)
	}

	for _, entityType := range slices.Sorted(maps.Keys(policy)) {
		parameters, ok := resolved[entityType]
		if !ok {
			continue
		}

		for _, parameter := range slices.Sorted(maps.Keys(policy[entityType])) {
			if err = operators.apply(parameters, entityType, parameter, policy[entityType][parameter]); err != nil {
				return nil, err
			}
		}
	}

	return resolved, nil
}

type namedOperator struct {
	name     string
	operator PolicyOperator
	standard bool
}

type operatorSet struct {
	named map[string]*namedOperator
	order []*namedOperator
}

func newOperatorSet(opts *Options) (set *operatorSet, err error) {
	standard := standardOperators()

	set = &operatorSet{named: make(map[string]*namedOperator, len(standard))}

	for _, operator := range standard {
		set.named[operator.Name()] = &namedOperator{operator.Name(), operator, true}
	}

	var modifiers, checks []*namedOperator

	if opts != nil {
		for i, operator := range opts.PolicyOperators {
			var named *namedOperator

			if named, err = set.additional(operator); err != nil {
				return nil, ErrServerError.WithDescription("The metadata policy operators of the options are not valid.").WithCause(fmt.Errorf("federation: the metadata policy operator at index %d %w", i, err))
			}

			set.named[named.name] = named

			if operator.Modifies() {
				modifiers = append(modifiers, named)
			} else {
				checks = append(checks, named)
			}
		}
	}

	last := len(standard) - 1

	set.order = append(set.order, set.named[standard[0].Name()])
	set.order = append(set.order, modifiers...)

	for _, operator := range standard[1:last] {
		set.order = append(set.order, set.named[operator.Name()])
	}

	set.order = append(set.order, checks...)
	set.order = append(set.order, set.named[standard[last].Name()])

	return set, nil
}

func (s *operatorSet) additional(operator PolicyOperator) (named *namedOperator, err error) {
	if operator == nil || isNilPointer(operator) {
		return nil, errors.New("is nil")
	}

	name := operator.Name()

	switch existing, ok := s.named[name]; {
	case name == "":
		return nil, errors.New("has an empty name")
	case ok && existing.standard:
		return nil, errors.New("has the name of a standard operator")
	case ok:
		return nil, errors.New("has the name of another operator")
	}

	return &namedOperator{name, operator, false}, nil
}

func isNilPointer(operator PolicyOperator) (is bool) {
	switch value := reflect.ValueOf(operator); value.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return value.IsNil()
	default:
		return false
	}
}

func (s *operatorSet) validate(policy MetadataPolicy) (validated MetadataPolicy, err error) {
	validated = make(MetadataPolicy, len(policy))

	for _, entityType := range slices.Sorted(maps.Keys(policy)) {
		validated[entityType] = make(map[string]map[string]json.RawMessage, len(policy[entityType]))

		for _, parameter := range slices.Sorted(maps.Keys(policy[entityType])) {
			if validated[entityType][parameter], err = s.prepare(entityType, parameter, policy[entityType][parameter], false); err != nil {
				return nil, err
			}
		}
	}

	return validated, nil
}

func (s *operatorSet) prepare(entityType, parameter string, operators map[string]json.RawMessage, understood bool) (prepared map[string]json.RawMessage, err error) {
	prepared = make(map[string]json.RawMessage, len(operators))

	scope := isScope(entityType, parameter)

	for _, name := range slices.Sorted(maps.Keys(operators)) {
		raw := operators[name]

		named, ok := s.named[name]
		if !ok {
			// ASVS v5.0.0-16.5.3: Validation fails closed. An operator which is not understood when a resolved policy
			// is applied is an error.
			if understood {
				return nil, ErrInvalidMetadata.WithDescription("The metadata policy operator %s of the metadata parameter %s of the Entity Type %s is not understood.", quoteName(name), quoteName(parameter), quoteName(entityType))
			}

			continue
		}

		if prepared[name] = bytes.Clone(raw); !scope || !named.standard || name == operatorOneOf {
			continue
		}

		var decoded any

		if decodeStrict(raw, &decoded) != nil {
			continue
		}

		if values, ok := scopeValues(decoded); ok {
			if prepared[name], err = encodeValue(values); err != nil {
				return nil, operatorFailure(err, name, entityType, parameter, reasonNotValid)
			}
		}
	}

	if err = s.combine(prepared, entityType, parameter); err != nil {
		return nil, err
	}

	return prepared, nil
}

func (s *operatorSet) combine(operators map[string]json.RawMessage, entityType, parameter string) (err error) {
	if err = checkCombination(operators); err != nil {
		return combinationFailure(err, entityType, parameter)
	}

	for _, name := range slices.Sorted(maps.Keys(operators)) {
		if s.named[name].standard {
			continue
		}

		given := make(map[string]json.RawMessage, len(operators))

		for other, raw := range operators {
			given[other] = bytes.Clone(raw)
		}

		if err = s.named[name].operator.Combine(given); err != nil {
			return operatorFailure(err, name, entityType, parameter, reasonNotValid)
		}
	}

	return nil
}

func (s *operatorSet) merge(current, next MetadataPolicy) (err error) {
	for _, entityType := range slices.Sorted(maps.Keys(next)) {
		if _, ok := current[entityType]; !ok {
			current[entityType] = next[entityType]

			continue
		}

		for _, parameter := range slices.Sorted(maps.Keys(next[entityType])) {
			operators, ok := current[entityType][parameter]
			if !ok {
				current[entityType][parameter] = next[entityType][parameter]

				continue
			}

			if err = s.mergeOperators(operators, next[entityType][parameter], entityType, parameter); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *operatorSet) mergeOperators(current, next map[string]json.RawMessage, entityType, parameter string) (err error) {
	for _, name := range slices.Sorted(maps.Keys(next)) {
		superior, ok := current[name]
		if !ok {
			current[name] = next[name]

			continue
		}

		var merged json.RawMessage

		// ASVS v5.0.0-2.2.3: Combinations of related data are reasonable. The policy of a Subordinate is merged into
		// that of its superior and can only be as strict or stricter, and a conflict is refused.
		if merged, err = s.named[name].operator.Merge(superior, next[name]); err != nil {
			return operatorFailure(err, name, entityType, parameter, reasonNotMerged)
		}

		if !json.Valid(merged) {
			return operatorFailure(errors.New("federation: the metadata policy operator merged its values to a value which is not a JSON value"), name, entityType, parameter, reasonNotMerged)
		}

		current[name] = bytes.Clone(merged)
	}

	return s.combine(current, entityType, parameter)
}

func (s *operatorSet) apply(parameters map[string]any, entityType, parameter string, policy map[string]json.RawMessage) (err error) {
	var operators map[string]json.RawMessage

	if operators, err = s.prepare(entityType, parameter, policy, true); err != nil {
		return err
	}

	if len(operators) == 0 {
		return nil
	}

	value, present := parameters[parameter]

	scope := isScope(entityType, parameter)

	if scope && present {
		value = splitScope(value)
	}

	if value, present, err = s.run(operators, value, present, scope, entityType, parameter); err != nil {
		return err
	}

	if !present {
		delete(parameters, parameter)

		return nil
	}

	if scope {
		if value, err = joinScope(value); err != nil {
			return ErrInvalidMetadata.WithDescription("The metadata parameter %s of the Entity Type %s is an array which is not an array of scope values after the metadata policy.", quoteName(parameter), quoteName(entityType)).WithCause(err)
		}
	}

	parameters[parameter] = value

	return nil
}

func (s *operatorSet) run(operators map[string]json.RawMessage, value any, present, scope bool, entityType, parameter string) (out any, outPresent bool, err error) {
	for _, named := range s.order {
		raw, ok := operators[named.name]
		if !ok {
			continue
		}

		if value, present, err = named.operator.Apply(value, present, raw); err != nil {
			return nil, false, operatorFailure(err, named.name, entityType, parameter, reasonNotApplied)
		}

		if !present {
			value = nil

			continue
		}

		if value, err = operatorOutput(value, named.standard); err != nil {
			return nil, false, operatorFailure(err, named.name, entityType, parameter, reasonNotApplied)
		}

		if scope && !named.standard {
			value = splitScope(value)
		}
	}

	return value, present, nil
}

func splitScope(value any) (split any) {
	if values, ok := scopeValues(value); ok {
		return values
	}

	return value
}

func operatorOutput(value any, standard bool) (out any, err error) {
	if standard {
		if value == nil {
			return nil, errNullOutput
		}

		return value, nil
	}

	var raw json.RawMessage

	if raw, err = encodeValue(value); err != nil {
		return nil, fmt.Errorf("federation: the metadata policy operator output a metadata parameter which %w", err)
	}

	if string(raw) == jsonNull {
		return nil, errNullOutput
	}

	if err = decodeStrict(raw, &out); err != nil {
		return nil, fmt.Errorf("federation: the metadata policy operator output a metadata parameter which is not a JSON value: %w", err)
	}

	return out, nil
}

func isScope(entityType, parameter string) (is bool) {
	return parameter == parameterScope && (entityType == EntityTypeOpenIDRelyingParty || entityType == EntityTypeOAuthClient)
}

func scopeValues(value any) (values []any, ok bool) {
	values = []any{}

	switch value := value.(type) {
	case string:
		return appendScopeValues(values, value), true
	case []any:
		for _, element := range value {
			scope, ok := element.(string)
			if !ok {
				return nil, false
			}

			values = appendScopeValues(values, scope)
		}

		return values, true
	default:
		return nil, false
	}
}

func appendScopeValues(values []any, scope string) (appended []any) {
	for value := range strings.SplitSeq(scope, scopeSeparator) {
		if value != "" {
			values = append(values, value)
		}
	}

	return values
}

func joinScope(value any) (scope any, err error) {
	elements, ok := value.([]any)
	if !ok {
		return value, nil
	}

	values := make([]string, len(elements))

	for i, element := range elements {
		if values[i], ok = element.(string); !ok || values[i] == "" || strings.Contains(values[i], scopeSeparator) {
			return nil, errors.New("federation: the scope has a value which is not a scope value")
		}
	}

	return strings.Join(values, scopeSeparator), nil
}

func operatorFailure(cause error, operator, entityType, parameter, reason string) (err error) {
	return ErrInvalidMetadata.WithDescription("The metadata policy operator %s of the metadata parameter %s of the Entity Type %s %s.", quoteName(operator), quoteName(parameter), quoteName(entityType), reason).WithCause(withoutCode(cause))
}

func combinationFailure(cause error, entityType, parameter string) (err error) {
	if e, ok := errors.AsType[*operatorError](cause); ok {
		return operatorFailure(cause, e.operator, entityType, parameter, reasonNotValid)
	}

	return ErrInvalidMetadata.WithDescription("The metadata policy of the metadata parameter %s of the Entity Type %s is not valid.", quoteName(parameter), quoteName(entityType)).WithCause(withoutCode(cause))
}

func quoteName(name string) (quoted string) {
	// ASVS v5.0.0-16.4.1: Log injection is prevented by encoding. A name which another Entity chose is quoted and
	// truncated before it is in the text of an error.
	if len(name) <= policyNameLimit {
		return strconv.Quote(name)
	}

	end := policyNameLimit

	for end > 0 && !utf8.RuneStart(name[end]) {
		end--
	}

	return strconv.Quote(name[:end] + "...")
}

func decodeMetadataPolicy(raw json.RawMessage) (policy MetadataPolicy, err error) {
	var types, parameters map[string]json.RawMessage

	if types, err = decodeObject(raw); err != nil {
		return nil, fmt.Errorf("federation: the metadata policy is not a JSON object: %w", err)
	}

	policy = make(MetadataPolicy, len(types))

	for entityType, value := range types {
		if parameters, err = decodeObject(value); err != nil {
			return nil, fmt.Errorf("federation: the metadata policy of an Entity Type is not a JSON object: %w", err)
		}

		policy[entityType] = make(map[string]map[string]json.RawMessage, len(parameters))

		for parameter, operators := range parameters {
			if policy[entityType][parameter], err = decodeObject(operators); err != nil {
				return nil, fmt.Errorf("federation: the metadata policy of a metadata parameter is not a JSON object: %w", err)
			}
		}
	}

	return policy, nil
}
