// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func standardOperators() (operators []PolicyOperator) {
	operators = make([]PolicyOperator, len(standardOperatorTable))

	for i, operator := range standardOperatorTable {
		operators[i] = operator
	}

	return operators
}

func checkCombination(policy map[string]json.RawMessage) (err error) {
	var values map[string]*policyValue

	if values, err = decodeOperators(policy); err != nil {
		return err
	}

	for _, operator := range standardOperatorTable {
		if err = operator.combine(values); err != nil {
			return err
		}
	}

	return nil
}

func decodeOperators(policy map[string]json.RawMessage) (values map[string]*policyValue, err error) {
	values = make(map[string]*policyValue, len(standardOperatorTable))

	for _, operator := range standardOperatorTable {
		raw, ok := policy[operator.name]
		if !ok {
			continue
		}

		if values[operator.name], err = operator.decode(raw, operator.keyed || compares(policy)); err != nil {
			return nil, err
		}
	}

	return values, nil
}

func compares(policy map[string]json.RawMessage) (compares bool) {
	for _, name := range []string{operatorAdd, operatorOneOf, operatorSubsetOf, operatorSupersetOf} {
		if _, ok := policy[name]; ok {
			return true
		}
	}

	return false
}

type policyCondition func(values map[string]*policyValue) (permitted bool)

type standardOperator struct {
	name         string
	modifies     bool
	keyed        bool
	configured   valueKind
	parameter    valueKind
	combinations map[string]policyCondition
	merge        func(superior, subordinate *policyValue) (merged any, err error)
	apply        func(parameter, configured *policyValue) (out any, present bool, err error)
}

func (o *standardOperator) Name() (name string) {
	return o.name
}

func (o *standardOperator) Modifies() (modifies bool) {
	return o.modifies
}

func (o *standardOperator) Combine(operators map[string]json.RawMessage) (err error) {
	var values map[string]*policyValue

	if _, ok := operators[o.name]; !ok {
		return nil
	}

	if values, err = decodeOperators(operators); err != nil {
		return err
	}

	return o.combine(values)
}

func (o *standardOperator) combine(values map[string]*policyValue) (err error) {
	if values[o.name] == nil {
		return nil
	}

	for _, other := range standardOperatorTable {
		if other == o || values[other.name] == nil {
			continue
		}

		condition, ok := o.combinations[other.name]

		switch {
		case !ok:
			return &operatorError{o.name, fmt.Errorf("federation: the metadata policy operator '%s' is not permitted to be combined with the operator '%s'", o.name, other.name)}
		case condition != nil && !condition(values):
			return &operatorError{o.name, fmt.Errorf("federation: the metadata policy operator '%s' is not permitted to be combined with the operator '%s' when they have these values", o.name, other.name)}
		}
	}

	return nil
}

func (o *standardOperator) Merge(superior, subordinate json.RawMessage) (merged json.RawMessage, err error) {
	var a, b *policyValue

	if a, err = o.decode(superior, o.keyed); err != nil {
		return nil, err
	}

	if b, err = o.decode(subordinate, o.keyed); err != nil {
		return nil, err
	}

	var value any

	if value, err = o.merge(a, b); err != nil {
		return nil, o.failure(err)
	}

	if merged, err = encodeValue(value); err != nil {
		return nil, o.failure(err)
	}

	return merged, nil
}

func (o *standardOperator) Apply(value any, present bool, operator json.RawMessage) (out any, outPresent bool, err error) {
	var parameter, configured *policyValue

	if configured, err = o.decode(operator, o.keyed); err != nil {
		return nil, false, err
	}

	if present {
		if value, err = copyValue(value); err != nil {
			return nil, false, o.failure(fmt.Errorf("does not support the metadata parameter: %w", err))
		}

		if parameter, err = newPolicyValue(value, o.keyed); err != nil {
			return nil, false, o.failure(fmt.Errorf("does not support the metadata parameter: %w", err))
		}

		if parameter.kind&o.parameter == 0 {
			return nil, false, o.failure(errors.New("does not support the JSON value type of the metadata parameter"))
		}
	}

	if out, outPresent, err = o.apply(parameter, configured); err != nil || !outPresent {
		if err != nil {
			err = o.failure(err)
		}

		return nil, false, err
	}

	return out, true, nil
}

func (o *standardOperator) decode(raw json.RawMessage, keyed bool) (value *policyValue, err error) {
	var decoded any

	if string(bytes.Trim(raw, " \t\r\n")) != jsonNull {
		if err = decodeStrict(raw, &decoded); err != nil {
			return nil, o.failure(&concealedError{"has a value which is not a JSON value", err})
		}
	}

	if value, err = newPolicyValue(decoded, keyed); err != nil {
		return nil, o.failure(fmt.Errorf("has a value which is not supported: %w", err))
	}

	if value.kind&o.configured == 0 {
		return nil, o.failure(errors.New("has a value of a JSON value type which is not supported"))
	}

	return value, nil
}

func (o *standardOperator) failure(cause error) (err error) {
	return &operatorError{o.name, fmt.Errorf("federation: the metadata policy operator '%s' %w", o.name, cause)}
}

type operatorError struct {
	operator string
	cause    error
}

func (e *operatorError) Error() (message string) {
	return e.cause.Error()
}

func (e *operatorError) Unwrap() (cause error) {
	return e.cause
}

type concealedError struct {
	message string
	cause   error
}

func (e *concealedError) Error() (message string) {
	return e.message
}

func (e *concealedError) Unwrap() (cause error) {
	return e.cause
}

var standardOperatorTable = []*standardOperator{
	{
		name:       operatorValue,
		modifies:   true,
		configured: kindPresent | kindNull,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorAdd:        addWithinValue,
			operatorDefault:    valueNotNull,
			operatorOneOf:      valueAmongOneOf,
			operatorSubsetOf:   valueWithinSubsetOf,
			operatorSupersetOf: valueContainsSupersetOf,
			operatorEssential:  valueNotNullAndEssential,
		},
		merge: mergeEqual,
		apply: func(_, configured *policyValue) (out any, present bool, err error) {
			return configured.value, configured.kind != kindNull, nil
		},
	},
	{
		name:       operatorAdd,
		modifies:   true,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:      addWithinValue,
			operatorDefault:    nil,
			operatorSubsetOf:   addWithinSubsetOf,
			operatorSupersetOf: nil,
			operatorEssential:  nil,
		},
		merge: mergeUnion,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return configured.value, true, nil
			}

			return union(parameter, configured), true, nil
		},
	},
	{
		name:       operatorDefault,
		modifies:   true,
		configured: kindPresent,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorValue:      valueNotNull,
			operatorAdd:        nil,
			operatorOneOf:      nil,
			operatorSubsetOf:   nil,
			operatorSupersetOf: nil,
			operatorEssential:  nil,
		},
		merge: mergeEqual,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return configured.value, true, nil
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorOneOf,
		keyed:      true,
		configured: kindArray,
		parameter:  kindString | kindNumber,
		combinations: map[string]policyCondition{
			operatorValue:     valueAmongOneOf,
			operatorDefault:   nil,
			operatorEssential: nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			values := intersection(superior, subordinate, false)

			if len(values) == 0 {
				return nil, errors.New("has values which have an empty intersection")
			}

			return values, nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			if !slices.Contains(configured.keys, parameter.keys[0]) {
				return nil, false, errors.New("does not list the value of the metadata parameter")
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorSubsetOf,
		modifies:   true,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:      valueWithinSubsetOf,
			operatorAdd:        addWithinSubsetOf,
			operatorDefault:    nil,
			operatorSupersetOf: subsetOfContainsSupersetOf,
			operatorEssential:  nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			return intersection(superior, subordinate, false), nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			return intersection(parameter, configured, true), true, nil
		},
	},
	{
		name:       operatorSupersetOf,
		keyed:      true,
		configured: kindArray,
		parameter:  kindArray,
		combinations: map[string]policyCondition{
			operatorValue:     valueContainsSupersetOf,
			operatorAdd:       nil,
			operatorDefault:   nil,
			operatorSubsetOf:  subsetOfContainsSupersetOf,
			operatorEssential: nil,
		},
		merge: mergeUnion,
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			if parameter == nil {
				return nil, false, nil
			}

			if !within(configured.keys, parameter.keys) {
				return nil, false, errors.New("has a value which the metadata parameter does not contain")
			}

			return parameter.value, true, nil
		},
	},
	{
		name:       operatorEssential,
		configured: kindBoolean,
		parameter:  kindPresent,
		combinations: map[string]policyCondition{
			operatorValue:      valueNotNullAndEssential,
			operatorAdd:        nil,
			operatorDefault:    nil,
			operatorOneOf:      nil,
			operatorSubsetOf:   nil,
			operatorSupersetOf: nil,
		},
		merge: func(superior, subordinate *policyValue) (merged any, err error) {
			return superior.value == true || subordinate.value == true, nil
		},
		apply: func(parameter, configured *policyValue) (out any, present bool, err error) {
			switch {
			case parameter != nil:
				return parameter.value, true, nil
			case configured.value == true:
				return nil, false, errors.New("requires the metadata parameter, which is absent")
			default:
				return nil, false, nil
			}
		},
	},
}

func addWithinValue(values map[string]*policyValue) (permitted bool) {
	return values[operatorValue].kind != kindNull && values[operatorValue].comparable() && within(values[operatorAdd].keys, values[operatorValue].keys)
}

func addWithinSubsetOf(values map[string]*policyValue) (permitted bool) {
	return within(values[operatorAdd].keys, values[operatorSubsetOf].keys)
}

func valueNotNull(values map[string]*policyValue) (permitted bool) {
	return values[operatorValue].kind != kindNull
}

func valueNotNullAndEssential(values map[string]*policyValue) (permitted bool) {
	return values[operatorValue].kind != kindNull || values[operatorEssential].value != true
}

func valueAmongOneOf(values map[string]*policyValue) (permitted bool) {
	value := values[operatorValue]

	return value.kind&(kindString|kindNumber) != 0 && slices.Contains(values[operatorOneOf].keys, value.keys[0])
}

func valueWithinSubsetOf(values map[string]*policyValue) (permitted bool) {
	return values[operatorValue].comparable() && within(values[operatorValue].keys, values[operatorSubsetOf].keys)
}

func valueContainsSupersetOf(values map[string]*policyValue) (permitted bool) {
	return values[operatorValue].comparable() && within(values[operatorSupersetOf].keys, values[operatorValue].keys)
}

func subsetOfContainsSupersetOf(values map[string]*policyValue) (permitted bool) {
	return within(values[operatorSupersetOf].keys, values[operatorSubsetOf].keys)
}

func mergeEqual(superior, subordinate *policyValue) (merged any, err error) {
	var equal bool

	if equal, err = equalValues(superior.value, subordinate.value); err != nil {
		return nil, fmt.Errorf("has values which could not be compared: %w", err)
	}

	if !equal {
		return nil, errors.New("has values which are not equal")
	}

	return superior.value, nil
}

func equalValues(a, b any) (equal bool, err error) {
	switch a := a.(type) {
	case nil:
		return b == nil, nil
	case bool:
		other, ok := b.(bool)

		return ok && a == other, nil
	case string:
		other, ok := b.(string)

		return ok && a == other, nil
	case json.Number:
		other, ok := b.(json.Number)
		if !ok {
			return false, nil
		}

		return equalNumbers(a, other)
	case []any:
		other, ok := b.([]any)
		if !ok || len(a) != len(other) {
			return false, nil
		}

		return equalElements(a, other)
	case map[string]any:
		other, ok := b.(map[string]any)
		if !ok || len(a) != len(other) {
			return false, nil
		}

		return equalMembers(a, other)
	default:
		return false, errNotValue
	}
}

func equalNumbers(a, b json.Number) (equal bool, err error) {
	var first, second string

	if first, err = canonicalNumber(a.String()); err != nil {
		return false, err
	}

	if second, err = canonicalNumber(b.String()); err != nil {
		return false, err
	}

	return first == second, nil
}

func equalElements(a, b []any) (equal bool, err error) {
	for i := range a {
		if equal, err = equalValues(a[i], b[i]); err != nil || !equal {
			return false, err
		}
	}

	return true, nil
}

func equalMembers(a, b map[string]any) (equal bool, err error) {
	for name, member := range a {
		other, ok := b[name]
		if !ok {
			return false, nil
		}

		if equal, err = equalValues(member, other); err != nil || !equal {
			return false, err
		}
	}

	return true, nil
}

func mergeUnion(superior, subordinate *policyValue) (merged any, err error) {
	return union(&policyValue{}, superior, subordinate), nil
}

type valueKind uint8

const (
	kindNull valueKind = 1 << iota
	kindString
	kindNumber
	kindBoolean
	kindArray
	kindComposite
	kindObject

	kindPresent = kindString | kindNumber | kindBoolean | kindArray | kindComposite | kindObject
)

type policyValue struct {
	kind  valueKind
	value any
	keys  []string
}

func (v *policyValue) comparable() (comparable bool) {
	return v.kind&(kindComposite|kindObject) == 0
}

func (v *policyValue) elements() (elements []any) {
	elements, _ = v.value.([]any)

	return elements
}

func newPolicyValue(value any, keyed bool) (v *policyValue, err error) {
	v = &policyValue{value: value}

	switch value := value.(type) {
	case nil:
		v.kind = kindNull
	case bool:
		v.kind, v.keys = kindBoolean, []string{keyBoolean + strconv.FormatBool(value)}
	case string, json.Number:
		var key string

		if v.kind, key, err = scalarKey(value, keyed); err != nil {
			return nil, err
		}

		v.keys = []string{key}
	case []any:
		v.kind, v.keys = kindArray, make([]string, len(value))

		for i, element := range value {
			var kind valueKind

			if kind, v.keys[i], err = scalarKey(element, keyed); err != nil {
				return nil, err
			}

			if kind == 0 {
				v.kind, v.keys = kindComposite, nil

				break
			}
		}
	case map[string]any:
		v.kind = kindObject
	default:
		return nil, errNotValue
	}

	return v, nil
}

func scalarKey(value any, keyed bool) (kind valueKind, key string, err error) {
	switch value := value.(type) {
	case string:
		return kindString, keyString + value, nil
	case json.Number:
		if !keyed {
			return kindNumber, "", nil
		}

		if key, err = canonicalNumber(value.String()); err != nil {
			return 0, "", err
		}

		return kindNumber, keyNumber + key, nil
	default:
		return 0, "", nil
	}
}

const (
	keyString  = "s"
	keyNumber  = "n"
	keyBoolean = "b"
)

func canonicalNumber(literal string) (canonical string, err error) {
	unsigned, negative := strings.CutPrefix(literal, "-")

	mantissa, exponent, exponential := unsigned, "", false

	if i := strings.IndexAny(unsigned, "eE"); i >= 0 {
		mantissa, exponent, exponential = unsigned[:i], unsigned[i+1:], true
	}

	exponent, reciprocal := strings.CutPrefix(exponent, "-")

	if !reciprocal {
		exponent = strings.TrimPrefix(exponent, "+")
	}

	integer, fraction, fractional := strings.Cut(mantissa, ".")

	if !isDigits(integer) || (len(integer) > 1 && integer[0] == '0') || (fractional && !isDigits(fraction)) || (exponential && !isDigits(exponent)) {
		return "", errNotNumber
	}

	significant := strings.TrimRight(fraction, "0")

	scale := -len(significant)

	if significant = strings.TrimLeft(integer+significant, "0"); significant == "" {
		return "0", nil
	}

	trimmed := strings.TrimRight(significant, "0")

	scale += len(significant) - len(trimmed)

	var magnitude int64

	if magnitude, err = numberExponent(exponent, reciprocal); err != nil {
		return "", err
	}

	if negative {
		canonical = "-"
	}

	return canonical + trimmed + "e" + strconv.FormatInt(magnitude+int64(scale), 10), nil
}

func numberExponent(digits string, reciprocal bool) (exponent int64, err error) {
	if digits = strings.TrimLeft(digits, "0"); len(digits) > numberExponentDigits {
		return 0, errNumberRange
	}

	if digits == "" {
		return 0, nil
	}

	if exponent, err = strconv.ParseInt(digits, 10, 64); err != nil {
		return 0, errNumberRange
	}

	if reciprocal {
		return -exponent, nil
	}

	return exponent, nil
}

func isDigits(s string) (is bool) {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return s != ""
}

const numberExponentDigits = 18

var (
	errNotValue    = errors.New("a value is not a JSON value")
	errNotNumber   = errors.New("a number is not a JSON number")
	errNumberRange = errors.New("a number has an exponent which is not within the range of the numbers which are compared")
)

func within(keys, set []string) (within bool) {
	if len(keys) == 0 {
		return true
	}

	members := make(map[string]struct{}, len(set))

	for _, key := range set {
		members[key] = struct{}{}
	}

	for _, key := range keys {
		if _, ok := members[key]; !ok {
			return false
		}
	}

	return true
}

func union(values ...*policyValue) (elements []any) {
	seen := map[string]struct{}{}

	elements = []any{}

	for i, value := range values {
		for j, element := range value.elements() {
			if _, ok := seen[value.keys[j]]; ok && i != 0 {
				continue
			}

			seen[value.keys[j]] = struct{}{}

			elements = append(elements, element)
		}
	}

	return elements
}

func intersection(a, b *policyValue, duplicates bool) (elements []any) {
	members := make(map[string]struct{}, len(b.keys))

	for _, key := range b.keys {
		members[key] = struct{}{}
	}

	elements = []any{}

	for i, element := range a.elements() {
		if _, ok := members[a.keys[i]]; !ok {
			continue
		}

		if !duplicates {
			delete(members, a.keys[i])
		}

		elements = append(elements, element)
	}

	return elements
}

func copyValue(value any) (copied any, err error) {
	switch value := value.(type) {
	case nil, string, bool:
		return value, nil
	case json.Number:
		if _, err = canonicalNumber(value.String()); err != nil && !errors.Is(err, errNumberRange) {
			return nil, err
		}

		return value, nil
	case []any:
		elements := make([]any, len(value))

		for i := range value {
			if elements[i], err = copyValue(value[i]); err != nil {
				return nil, err
			}
		}

		return elements, nil
	case map[string]any:
		members := make(map[string]any, len(value))

		for name := range value {
			if members[name], err = copyValue(value[name]); err != nil {
				return nil, err
			}
		}

		return members, nil
	default:
		return nil, errNotValue
	}
}

func encodeValue(value any) (raw json.RawMessage, err error) {
	buffer := &bytes.Buffer{}

	encoder := json.NewEncoder(buffer)

	encoder.SetEscapeHTML(false)

	if err = encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("has a value which could not be encoded: %w", err)
	}

	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}
