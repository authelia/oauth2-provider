// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStandardOperators(t *testing.T) {
	testCases := []struct {
		name     string
		modifies bool
	}{
		{operatorValue, true},
		{operatorAdd, true},
		{operatorDefault, true},
		{operatorOneOf, false},
		{operatorSubsetOf, true},
		{operatorSupersetOf, false},
		{operatorEssential, false},
	}

	operators := standardOperators()

	require.Len(t, operators, len(testCases))
	require.Len(t, standardPolicyOperators, len(testCases))

	for i, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.name, operators[i].Name())
			assert.Equal(t, tc.name, standardPolicyOperators[i])
			assert.Equal(t, tc.modifies, operators[i].Modifies())
		})
	}

	operators[0] = nil

	assert.NotNil(t, standardOperators()[0])
}

func TestOperatorApply(t *testing.T) {
	const absent = ""

	testCases := []struct {
		name     string
		operator string
		value    string
		input    string
		expected string
		err      string
	}{
		// Section 6.1.3.1.1.
		{"ShouldAssignTheValueToAnAbsentParameter", operatorValue, `"pairwise"`, absent, `"pairwise"`, ""},
		{"ShouldAssignTheValueToAPresentParameter", operatorValue, `"pairwise"`, `"public"`, `"pairwise"`, ""},
		{"ShouldRemoveTheParameterWhenTheValueIsNull", operatorValue, `null`, `"x"`, absent, ""},
		{"ShouldLeaveTheParameterAbsentWhenTheValueIsNull", operatorValue, `null`, absent, absent, ""},
		{"ShouldRemoveTheParameterWhenTheValueIsNullWithWhitespace", operatorValue, " \t\r\nnull\n", `"x"`, absent, ""},
		{"ShouldRefuseAValueWhichIsNullWithACharacterWhichIsNotWhitespace", operatorValue, "\vnull", `"x"`, absent, "'value'"},
		{"ShouldRefuseAValueWhichIsNullTwice", operatorValue, `null null`, `"x"`, absent, "'value'"},
		{"ShouldAssignABooleanValue", operatorValue, `false`, `true`, `false`, ""},
		{"ShouldAssignANumberValueAsGiven", operatorValue, `1.50e1`, `2`, `1.50e1`, ""},
		{"ShouldAssignAnArrayValueAsGiven", operatorValue, `["b","a","b",1]`, `["c"]`, `["b","a","b",1]`, ""},
		{"ShouldAssignAnEmptyArrayValue", operatorValue, `[]`, absent, `[]`, ""},
		{"ShouldAssignAnEmptyStringValue", operatorValue, `""`, absent, `""`, ""},
		{"ShouldAssignAValueWhichIsAnObject", operatorValue, `{"keys":[{"kty":"EC","x":null}]}`, absent, `{"keys":[{"kty":"EC","x":null}]}`, ""},
		{"ShouldAssignAValueWhichIsAnArrayOfObjects", operatorValue, `[{"a":1}]`, `"a"`, `[{"a":1}]`, ""},
		{"ShouldAssignAValueWhichIsAnArrayOfArrays", operatorValue, `[["a"],[]]`, absent, `[["a"],[]]`, ""},
		{"ShouldAssignAValueWhichIsAnArrayWithNull", operatorValue, `[null]`, absent, `[null]`, ""},
		{"ShouldAssignAValueWhichIsAnArrayOfBooleans", operatorValue, `[true,false]`, absent, `[true,false]`, ""},
		{"ShouldAssignAValueToAParameterWhichIsAnObject", operatorValue, `"a"`, `{"a":1}`, `"a"`, ""},
		{"ShouldAssignAValueToAParameterWhichIsAnArrayOfObjects", operatorValue, `"a"`, `[{"a":null}]`, `"a"`, ""},
		{"ShouldRemoveAParameterWhichIsAnObject", operatorValue, `null`, `{"keys":[{"kty":"EC"}]}`, absent, ""},
		{"ShouldAssignAValueToAParameterWhichIsANumberBeyondTheRange", operatorValue, `"a"`, `1e9999999999999999999`, `"a"`, ""},
		{"ShouldAssignAValueWhichIsANumberBeyondTheRange", operatorValue, `1e9999999999999999999`, absent, `1e9999999999999999999`, ""},
		{"ShouldRefuseAValueWhichIsNotJSON", operatorValue, `{`, absent, absent, "'value'"},
		{"ShouldRefuseAValueWhichIsEmpty", operatorValue, ``, absent, absent, "'value'"},

		// Section 6.1.3.1.2.
		{"ShouldAddAValue", operatorAdd, `["b"]`, `["a"]`, `["a","b"]`, ""},
		{"ShouldNotAddAValueWhichIsPresent", operatorAdd, `["a"]`, `["a"]`, `["a"]`, ""},
		{"ShouldInitializeAnAbsentParameter", operatorAdd, `["a"]`, absent, `["a"]`, ""},
		{"ShouldInitializeAnAbsentParameterWithNoValue", operatorAdd, `[]`, absent, `[]`, ""},
		{"ShouldAddAfterTheValuesOfTheParameterInTheOrderOfTheOperator", operatorAdd, `["d","a","c"]`, `["b","a"]`, `["b","a","d","c"]`, ""},
		{"ShouldNotAddAValueOfTheOperatorTwice", operatorAdd, `["b","b"]`, `["a"]`, `["a","b"]`, ""},
		{"ShouldInitializeAnAbsentParameterWithTheValueAsGiven", operatorAdd, `["b","a","b",1,1.0]`, absent, `["b","a","b",1,1.0]`, ""},
		{"ShouldKeepTheDuplicatesOfTheParameter", operatorAdd, `["b"]`, `["a","a"]`, `["a","a","b"]`, ""},
		{"ShouldNotAddANumberWhichIsPresentInAnotherForm", operatorAdd, `[1.0,2]`, `[1e0]`, `[1e0,2]`, ""},
		{"ShouldAddAStringWhichHasTheTextOfANumber", operatorAdd, `["1"]`, `[1]`, `[1,"1"]`, ""},
		{"ShouldRefuseToAddToAString", operatorAdd, `["a"]`, `"a"`, absent, "'add'"},
		{"ShouldRefuseToAddToABoolean", operatorAdd, `["a"]`, `true`, absent, "'add'"},
		{"ShouldRefuseToAddToAnObject", operatorAdd, `["a"]`, `{"a":1}`, absent, "'add'"},
		{"ShouldRefuseToAddToAnArrayWithNull", operatorAdd, `["a"]`, `["a",null]`, absent, "'add'"},
		{"ShouldRefuseToAddToANumberBeyondTheRange", operatorAdd, `[1]`, `[1e9999999999999999999]`, absent, "'add'"},
		{"ShouldRefuseToAddToAnArrayOfObjects", operatorAdd, `["a"]`, `[{"a":1}]`, absent, "'add'"},
		{"ShouldRefuseToAddAString", operatorAdd, `"a"`, `["a"]`, absent, "'add'"},
		{"ShouldRefuseToAddNull", operatorAdd, `null`, `["a"]`, absent, "'add'"},
		{"ShouldRefuseToAddAnArrayOfObjects", operatorAdd, `[{"a":1}]`, `["a"]`, absent, "'add'"},
		{"ShouldRefuseToAddAnArrayOfBooleans", operatorAdd, `[true]`, `["a"]`, absent, "'add'"},

		// Section 6.1.3.1.3.
		{"ShouldSetTheDefaultOfAnAbsentParameter", operatorDefault, `"ES256"`, absent, `"ES256"`, ""},
		{"ShouldNotSetTheDefaultOfAPresentParameter", operatorDefault, `"ES256"`, `"RS256"`, `"RS256"`, ""},
		{"ShouldSetADefaultWhichIsAnArrayAsGiven", operatorDefault, `["b","a","b"]`, absent, `["b","a","b"]`, ""},
		{"ShouldSetADefaultWhichIsFalse", operatorDefault, `false`, absent, `false`, ""},
		{"ShouldNotSetTheDefaultOfAParameterWhichIsAnEmptyArray", operatorDefault, `["a"]`, `[]`, `[]`, ""},
		{"ShouldNotSetTheDefaultOfAParameterWhichIsFalse", operatorDefault, `true`, `false`, `false`, ""},
		{"ShouldRefuseADefaultWhichIsNull", operatorDefault, `null`, absent, absent, "'default'"},
		{"ShouldSetADefaultWhichIsAnObject", operatorDefault, `{"a":[null,{"b":1}]}`, absent, `{"a":[null,{"b":1}]}`, ""},
		{"ShouldSetADefaultWhichIsAnArrayOfObjects", operatorDefault, `[{"a":1}]`, absent, `[{"a":1}]`, ""},
		{"ShouldSetADefaultWhichIsAnArrayOfBooleans", operatorDefault, `[true]`, absent, `[true]`, ""},
		{"ShouldSetADefaultWhichIsANumberBeyondTheRange", operatorDefault, `1e9999999999999999999`, absent, `1e9999999999999999999`, ""},
		{"ShouldNotSetTheDefaultOfAParameterWhichIsAnObject", operatorDefault, `"a"`, `{"a":null}`, `{"a":null}`, ""},
		{"ShouldNotSetTheDefaultOfAParameterWhichIsAnArrayOfObjects", operatorDefault, `"a"`, `[{"a":1},null]`, `[{"a":1},null]`, ""},
		{"ShouldNotSetTheDefaultOfAParameterWhichIsANumberBeyondTheRange", operatorDefault, `1`, `1e9999999999999999999`, `1e9999999999999999999`, ""},

		// Section 6.1.3.1.4.
		{"ShouldAcceptAParameterWhichIsOneOfTheValues", operatorOneOf, `["ES256","ES384"]`, `"ES384"`, `"ES384"`, ""},
		{"ShouldRefuseAParameterWhichIsNotOneOfTheValues", operatorOneOf, `["ES256","ES384"]`, `"RS256"`, absent, "'one_of'"},
		{"ShouldNotCheckAnAbsentParameterIsOneOfTheValues", operatorOneOf, `["ES256"]`, absent, absent, ""},
		{"ShouldAcceptANumberWhichIsOneOfTheValuesInAnotherForm", operatorOneOf, `[1,2]`, `2.0`, `2.0`, ""},
		{"ShouldRefuseAStringWhichHasTheTextOfANumber", operatorOneOf, `[1,2]`, `"1"`, absent, "'one_of'"},
		{"ShouldRefuseANumberWhichIsTheTextOfAString", operatorOneOf, `["1"]`, `1`, absent, "'one_of'"},
		{"ShouldRefuseANumberWhichIsTheCanonicalTextOfAString", operatorOneOf, `["1e0","0"]`, `1`, absent, "'one_of'"},
		{"ShouldRefuseZeroWhichIsTheTextOfAString", operatorOneOf, `["1e0","0"]`, `0`, absent, "'one_of'"},
		{"ShouldRefuseAStringWhichHasTheCanonicalTextOfANumber", operatorOneOf, `[1,0]`, `"1e0"`, absent, "'one_of'"},
		{"ShouldRefuseAStringWhichHasTheTextOfZero", operatorOneOf, `[1,0]`, `"0"`, absent, "'one_of'"},
		{"ShouldRefuseAStringWhichDiffersInCase", operatorOneOf, `["ES256"]`, `"es256"`, absent, "'one_of'"},
		{"ShouldRefuseEveryParameterWhenThereIsNoValue", operatorOneOf, `[]`, `"a"`, absent, "'one_of'"},
		{"ShouldRefuseOneOfForAnArray", operatorOneOf, `["a"]`, `["a"]`, absent, "'one_of'"},
		{"ShouldRefuseOneOfForABoolean", operatorOneOf, `["true"]`, `true`, absent, "'one_of'"},
		{"ShouldRefuseOneOfForAnObject", operatorOneOf, `["a"]`, `{"a":1}`, absent, "'one_of'"},
		{"ShouldRefuseOneOfWhichIsAString", operatorOneOf, `"a"`, `"a"`, absent, "'one_of'"},
		{"ShouldRefuseOneOfWhichIsNull", operatorOneOf, `null`, absent, absent, "'one_of'"},
		{"ShouldRefuseOneOfWhichIsAnArrayOfObjects", operatorOneOf, `[{"a":1}]`, absent, absent, "'one_of'"},

		// Section 6.1.3.1.5 and Table 1.
		{"ShouldAssignTheIntersection", operatorSubsetOf, `["a","b","c"]`, `["a","e"]`, `["a"]`, ""},
		{"ShouldAssignAnEmptyIntersection", operatorSubsetOf, `["a","b","c"]`, `["d","e"]`, `[]`, ""},
		{"ShouldNotAssignTheIntersectionToAnAbsentParameter", operatorSubsetOf, `["a","b","c"]`, absent, absent, ""},
		{"ShouldKeepTheOrderAndTheDuplicatesOfTheParameter", operatorSubsetOf, `["a","b","c"]`, `["c","d","a","c"]`, `["c","a","c"]`, ""},
		{"ShouldKeepAnEmptyParameter", operatorSubsetOf, `["a"]`, `[]`, `[]`, ""},
		{"ShouldAssignAnEmptyIntersectionWhenThereIsNoValue", operatorSubsetOf, `[]`, `["a"]`, `[]`, ""},
		{"ShouldIntersectNumbersInAnyForm", operatorSubsetOf, `[1,20]`, `[2e1,3,1.0]`, `[2e1,1.0]`, ""},
		{"ShouldRefuseSubsetOfForAString", operatorSubsetOf, `["a"]`, `"a"`, absent, "'subset_of'"},
		{"ShouldRefuseSubsetOfForAnObject", operatorSubsetOf, `["a"]`, `{"a":1}`, absent, "'subset_of'"},
		{"ShouldRefuseSubsetOfForAnArrayOfObjects", operatorSubsetOf, `["a"]`, `[{"a":1}]`, absent, "'subset_of'"},
		{"ShouldRefuseSubsetOfWhichIsAString", operatorSubsetOf, `"a"`, `["a"]`, absent, "'subset_of'"},
		{"ShouldRefuseSubsetOfWhichIsNull", operatorSubsetOf, `null`, absent, absent, "'subset_of'"},

		// Section 6.1.3.1.6.
		{"ShouldAcceptAParameterWhichContainsTheValues", operatorSupersetOf, `["a"]`, `["a","b"]`, `["a","b"]`, ""},
		{"ShouldAcceptAParameterWhichEqualsTheValues", operatorSupersetOf, `["b","a"]`, `["a","b"]`, `["a","b"]`, ""},
		{"ShouldRefuseAParameterWhichDoesNotContainTheValues", operatorSupersetOf, `["a","c"]`, `["a","b"]`, absent, "'superset_of'"},
		{"ShouldNotCheckAnAbsentParameterContainsTheValues", operatorSupersetOf, `["a"]`, absent, absent, ""},
		{"ShouldAcceptEveryParameterWhenThereIsNoValue", operatorSupersetOf, `[]`, `[]`, `[]`, ""},
		{"ShouldRefuseSupersetOfForAString", operatorSupersetOf, `["a"]`, `"a"`, absent, "'superset_of'"},
		{"ShouldRefuseSupersetOfForAnObject", operatorSupersetOf, `["a"]`, `{"a":1}`, absent, "'superset_of'"},
		{"ShouldRefuseSupersetOfWhichIsAString", operatorSupersetOf, `"a"`, `["a"]`, absent, "'superset_of'"},
		{"ShouldRefuseSupersetOfWhichIsNull", operatorSupersetOf, `null`, absent, absent, "'superset_of'"},

		// Section 6.1.3.1.7.
		{"ShouldRefuseAnAbsentParameterWhichIsEssential", operatorEssential, `true`, absent, absent, "'essential'"},
		{"ShouldAcceptAnAbsentParameterWhichIsVoluntary", operatorEssential, `false`, absent, absent, ""},
		{"ShouldAcceptAPresentParameterWhichIsEssential", operatorEssential, `true`, `"a"`, `"a"`, ""},
		{"ShouldAcceptAPresentParameterWhichIsVoluntary", operatorEssential, `false`, `["a"]`, `["a"]`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsAnObject", operatorEssential, `true`, `{"keys":[{"kty":"EC"}]}`, `{"keys":[{"kty":"EC"}]}`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsAnArrayOfObjects", operatorEssential, `true`, `[{"a":[1]}]`, `[{"a":[1]}]`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsAnObjectWithNull", operatorEssential, `true`, `{"a":null,"b":[null,{"c":null}]}`, `{"a":null,"b":[null,{"c":null}]}`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsAnArrayWithNull", operatorEssential, `false`, `[null]`, `[null]`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsEmpty", operatorEssential, `true`, `[]`, `[]`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsFalse", operatorEssential, `true`, `false`, `false`, ""},
		{"ShouldAcceptAnEssentialParameterWhichIsANumberBeyondTheRange", operatorEssential, `true`, `1e99999999999999999999`, `1e99999999999999999999`, ""},
		{"ShouldRefuseEssentialWhichIsAString", operatorEssential, `"true"`, `"a"`, absent, "'essential'"},
		{"ShouldRefuseEssentialWhichIsANumber", operatorEssential, `1`, `"a"`, absent, "'essential'"},
		{"ShouldRefuseEssentialWhichIsNull", operatorEssential, `null`, `"a"`, absent, "'essential'"},
		{"ShouldRefuseEssentialWhichIsAnArray", operatorEssential, `[true]`, `"a"`, absent, "'essential'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var input any

			if tc.input != absent {
				require.NoError(t, decodeStrict([]byte(tc.input), &input))
			}

			out, present, err := operatorNamed(t, tc.operator).Apply(input, tc.input != absent, json.RawMessage(tc.value))

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, out)
				assert.False(t, present)

				return
			}

			require.NoError(t, err)

			if tc.expected == absent {
				assert.Nil(t, out)
				assert.False(t, present)

				return
			}

			require.True(t, present)
			require.NotNil(t, out)

			assert.Equal(t, tc.expected, encodeJSON(t, out))
		})
	}
}

func TestOperatorApplyUnsupportedParameter(t *testing.T) {
	testCases := []struct {
		name  string
		input any
	}{
		{"ShouldRefuseAPresentNull", nil},
		{"ShouldRefuseAFloat", float64(1)},
		{"ShouldRefuseAnInteger", 1},
		{"ShouldRefuseASliceOfStrings", []string{"a"}},
		{"ShouldRefuseANumberWhichIsNotANumber", json.Number("1x")},
		{"ShouldRefuseAnArrayWithANumberWhichIsNotANumber", []any{json.Number("--1")}},
		{"ShouldRefuseAnObjectWithAFloat", map[string]any{"a": []any{float64(1)}}},
	}

	values := map[string]string{
		operatorValue:      `"a"`,
		operatorAdd:        `["a"]`,
		operatorDefault:    `"a"`,
		operatorOneOf:      `["a"]`,
		operatorSubsetOf:   `["a"]`,
		operatorSupersetOf: `["a"]`,
		operatorEssential:  `false`,
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, operator := range standardOperators() {
				out, present, err := operator.Apply(tc.input, true, json.RawMessage(values[operator.Name()]))

				assert.ErrorContains(t, err, "'"+operator.Name()+"'")
				assert.Nil(t, out)
				assert.False(t, present)
			}
		})
	}
}

func TestOperatorApplyErrorHasNoValue(t *testing.T) {
	const secret = "s3cret"

	testCases := []struct {
		name     string
		operator string
		value    string
		input    string
	}{
		{"ShouldNotNameTheValuesOfOneOf", operatorOneOf, `["` + secret + `-a"]`, `"` + secret + `-b"`},
		{"ShouldNotNameTheValuesOfSupersetOf", operatorSupersetOf, `["` + secret + `-a"]`, `["` + secret + `-b"]`},
		{"ShouldNotNameTheParameterOfAdd", operatorAdd, `["a"]`, `"` + secret + `"`},
		{"ShouldNotNameTheOperatorValueOfEssential", operatorEssential, `"` + secret + `"`, `"a"`},
		{"ShouldNotNameTheOperatorValueWhichIsNotJSON", operatorValue, `"` + secret, `"a"`},
		{"ShouldNotNameAMemberOfTheOperatorValueWhichIsADuplicate", operatorValue, `{"` + secret + `":1,"` + secret + `":2}`, `"a"`},
		{"ShouldNotNameAMemberOfTheOperatorValueWhichIsADuplicateInAnArray", operatorAdd, `[{"` + secret + `":1,"` + secret + `":2}]`, `["a"]`},
		{"ShouldNotNameACharacterOfTheOperatorValueWhichIsNotJSON", operatorOneOf, `[§` + secret + `]`, `"a"`},
		{"ShouldNotNameTheOperatorValueWhichIsNotUTF8", operatorDefault, "\"" + secret + "\xff\"", `"a"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var input any

			require.NoError(t, decodeStrict([]byte(tc.input), &input))

			_, _, err := operatorNamed(t, tc.operator).Apply(input, true, json.RawMessage(tc.value))

			require.Error(t, err)
			assert.NotContains(t, err.Error(), secret)
			assert.NotContains(t, err.Error(), "§")

			var concealed *concealedError

			if errors.As(err, &concealed) {
				assert.Error(t, errors.Unwrap(concealed))
			}

			_, err = operatorNamed(t, tc.operator).Merge(json.RawMessage(tc.value), json.RawMessage(tc.value))
			if err != nil {
				assert.NotContains(t, err.Error(), secret)
				assert.NotContains(t, err.Error(), "§")
			}

			err = checkCombination(map[string]json.RawMessage{tc.operator: json.RawMessage(tc.value)})
			if err != nil {
				assert.NotContains(t, err.Error(), secret)
				assert.NotContains(t, err.Error(), "§")
			}
		})
	}
}

func TestOperatorApplyDoesNotShare(t *testing.T) {
	testCases := []struct {
		name     string
		operator string
		value    string
		input    string
	}{
		{"ShouldCopyTheValue", operatorValue, `["a","b"]`, `["c"]`},
		{"ShouldCopyAValueWhichIsAnObject", operatorValue, `{"a":{"b":["c"]}}`, `["c"]`},
		{"ShouldCopyAnObjectOfDefault", operatorDefault, `"a"`, `{"a":{"b":["c"]}}`},
		{"ShouldCopyTheParameterOfAdd", operatorAdd, `["b"]`, `["a"]`},
		{"ShouldCopyTheParameterOfAddWithNothingToAdd", operatorAdd, `[]`, `["a"]`},
		{"ShouldCopyTheParameterOfDefault", operatorDefault, `["b"]`, `["a"]`},
		{"ShouldCopyTheParameterOfSubsetOf", operatorSubsetOf, `["a"]`, `["a"]`},
		{"ShouldCopyTheParameterOfSupersetOf", operatorSupersetOf, `["a"]`, `["a"]`},
		{"ShouldCopyTheParameterOfEssential", operatorEssential, `true`, `["a"]`},
		{"ShouldCopyAnObjectOfEssential", operatorEssential, `true`, `{"a":{"b":["c"]}}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var input any

			require.NoError(t, decodeStrict([]byte(tc.input), &input))

			raw := json.RawMessage(tc.value)

			out, present, err := operatorNamed(t, tc.operator).Apply(input, true, raw)

			require.NoError(t, err)
			require.True(t, present)

			expected := encodeJSON(t, out)

			scribble(out)

			assert.Equal(t, tc.input, encodeJSON(t, input))
			assert.Equal(t, tc.value, string(raw))

			out, present, err = operatorNamed(t, tc.operator).Apply(input, true, raw)

			require.NoError(t, err)
			require.True(t, present)

			scribble(input)

			assert.Equal(t, expected, encodeJSON(t, out))
			assert.Equal(t, tc.value, string(raw))
		})
	}
}

func TestOperatorMerge(t *testing.T) {
	testCases := []struct {
		name        string
		operator    string
		superior    string
		subordinate string
		expected    string
		err         string
	}{
		// Section 6.1.3.1.1.
		{"ShouldMergeEqualValues", operatorValue, `"a"`, `"a"`, `"a"`, ""},
		{"ShouldMergeValuesWhichAreBothNull", operatorValue, `null`, `null`, `null`, ""},
		{"ShouldMergeEqualValuesWhichAreArrays", operatorValue, `["a","b"]`, `[ "a", "b" ]`, `["a","b"]`, ""},
		{"ShouldMergeEqualValuesWhichAreNumbersInAnotherForm", operatorValue, `1`, `1.0`, `1`, ""},
		{"ShouldMergeEqualValuesWhichAreStringsInAnotherForm", operatorValue, `"a<"`, `"a<"`, `"a<"`, ""},
		{"ShouldRefuseToMergeUnequalValues", operatorValue, `"a"`, `"b"`, "", "'value'"},
		{"ShouldRefuseToMergeAValueWithNull", operatorValue, `"a"`, `null`, "", "'value'"},
		{"ShouldRefuseToMergeNullWithAnEmptyArray", operatorValue, `null`, `[]`, "", "'value'"},
		{"ShouldRefuseToMergeAStringWithANumber", operatorValue, `"1"`, `1`, "", "'value'"},
		{"ShouldRefuseToMergeAStringWithANumberOfItsCanonicalText", operatorValue, `"1e0"`, `1`, "", "'value'"},
		{"ShouldRefuseToMergeAStringWithZero", operatorValue, `0`, `"0"`, "", "'value'"},
		{"ShouldRefuseToMergeAStringWithABoolean", operatorValue, `"true"`, `true`, "", "'value'"},
		{"ShouldRefuseToMergeAStringWithAnArrayOfIt", operatorValue, `"a"`, `["a"]`, "", "'value'"},
		{"ShouldRefuseToMergeArrayValuesInAnotherOrder", operatorValue, `["a","b"]`, `["b","a"]`, "", "'value'"},
		{"ShouldRefuseToMergeArrayValuesWithADuplicate", operatorValue, `["a"]`, `["a","a"]`, "", "'value'"},
		{"ShouldMergeEqualValuesWhichAreObjectsInAnotherOrder", operatorValue, `{"a":1,"b":[null,{"c":true,"d":2}]}`, `{"b":[null,{"d":2.0,"c":true}],"a":1e0}`, `{"a":1,"b":[null,{"c":true,"d":2}]}`, ""},
		{"ShouldMergeEqualValuesWhichAreArraysOfAnything", operatorValue, `[true,null,["a"],{"a":1}]`, `[true,null,["a"],{"a":1}]`, `[true,null,["a"],{"a":1}]`, ""},
		{"ShouldMergeEqualValuesWhichAreBooleans", operatorValue, `false`, `false`, `false`, ""},
		{"ShouldRefuseToMergeUnequalValuesWhichAreBooleans", operatorValue, `false`, `true`, "", "'value'"},
		{"ShouldRefuseToMergeObjectsWithAnUnequalMember", operatorValue, `{"a":1,"b":2}`, `{"a":1,"b":3}`, "", "'value'"},
		{"ShouldRefuseToMergeObjectsWithAnotherMemberName", operatorValue, `{"a":1,"b":2}`, `{"a":1,"B":2}`, "", "'value'"},
		{"ShouldRefuseToMergeObjectsWithAnotherMember", operatorValue, `{"a":1}`, `{"a":1,"b":null}`, "", "'value'"},
		{"ShouldRefuseToMergeObjectsWithAMemberWhichIsNullAndOneWhichIsAbsent", operatorValue, `{"a":1,"b":null}`, `{"a":1,"c":null}`, "", "'value'"},
		{"ShouldRefuseToMergeArraysOfObjectsInAnotherOrder", operatorValue, `[{"a":1},{"b":1}]`, `[{"b":1},{"a":1}]`, "", "'value'"},
		{"ShouldRefuseToMergeNestedArraysInAnotherOrder", operatorValue, `{"a":["b","c"]}`, `{"a":["c","b"]}`, "", "'value'"},
		{"ShouldRefuseToMergeNullWithAnArrayOfNull", operatorValue, `null`, `[null]`, "", "'value'"},
		{"ShouldRefuseToMergeAnEmptyObjectWithAnEmptyArray", operatorValue, `{}`, `[]`, "", "'value'"},
		{"ShouldRefuseToMergeValuesWithANestedNumberBeyondTheRange", operatorValue, `{"a":1e9999999999999999999}`, `{"a":1e9999999999999999999}`, "", "range"},
		{"ShouldRefuseToMergeUnequalTypesWithoutComparingANumberBeyondTheRange", operatorValue, `1e9999999999999999999`, `"a"`, "", "values which are not equal"},

		// Section 6.1.3.1.2.
		{"ShouldMergeAddAsTheUnion", operatorAdd, `["a","b"]`, `["c","b","d"]`, `["a","b","c","d"]`, ""},
		{"ShouldMergeAddWithoutDuplicates", operatorAdd, `["a","a"]`, `["a",1,1.0]`, `["a",1]`, ""},
		{"ShouldMergeAddWithNoValue", operatorAdd, `[]`, `[]`, `[]`, ""},
		{"ShouldRefuseToMergeAddWhichIsAString", operatorAdd, `["a"]`, `"a"`, "", "'add'"},
		{"ShouldRefuseToMergeAddWhichIsNull", operatorAdd, `null`, `["a"]`, "", "'add'"},

		// Section 6.1.3.1.3.
		{"ShouldMergeEqualDefaults", operatorDefault, `"ES256"`, `"ES256"`, `"ES256"`, ""},
		{"ShouldMergeEqualDefaultsWhichAreArrays", operatorDefault, `["a",2]`, `["a",2.0]`, `["a",2]`, ""},
		{"ShouldRefuseToMergeUnequalDefaults", operatorDefault, `"ES256"`, `"ES384"`, "", "'default'"},
		{"ShouldRefuseToMergeDefaultsWhichAreArraysInAnotherOrder", operatorDefault, `["a","b"]`, `["b","a"]`, "", "'default'"},
		{"ShouldRefuseToMergeDefaultsWhichAreNull", operatorDefault, `null`, `null`, "", "'default'"},
		{"ShouldMergeEqualDefaultsWhichAreObjects", operatorDefault, `{"a":[1],"b":null}`, `{"b":null,"a":[1.0]}`, `{"a":[1],"b":null}`, ""},
		{"ShouldMergeEqualDefaultsWhichAreEmptyObjects", operatorDefault, `{}`, `{}`, `{}`, ""},
		{"ShouldRefuseToMergeUnequalDefaultsWhichAreObjects", operatorDefault, `{"a":1}`, `{"a":2}`, "", "'default'"},

		// Section 6.1.3.1.4.
		{"ShouldMergeOneOfAsTheIntersection", operatorOneOf, `["a","b","c"]`, `["c","d","b"]`, `["b","c"]`, ""},
		{"ShouldMergeOneOfWithoutDuplicates", operatorOneOf, `["a","a",1]`, `["a",1.0]`, `["a",1]`, ""},
		{"ShouldRefuseToMergeOneOfWithAnEmptyIntersection", operatorOneOf, `["a"]`, `["b"]`, "", "'one_of'"},
		{"ShouldRefuseToMergeOneOfWithNoValue", operatorOneOf, `[]`, `[]`, "", "'one_of'"},
		{"ShouldRefuseToMergeOneOfOfAStringWithANumber", operatorOneOf, `["1"]`, `[1]`, "", "'one_of'"},
		{"ShouldRefuseToMergeOneOfWhichIsAString", operatorOneOf, `"a"`, `["a"]`, "", "'one_of'"},

		// Section 6.1.3.1.5.
		{"ShouldMergeSubsetOfAsTheIntersection", operatorSubsetOf, `["a","b","c"]`, `["c","d","b"]`, `["b","c"]`, ""},
		{"ShouldMergeSubsetOfWithAnEmptyIntersection", operatorSubsetOf, `["a"]`, `["b"]`, `[]`, ""},
		{"ShouldMergeSubsetOfWithoutDuplicates", operatorSubsetOf, `["a","a"]`, `["a"]`, `["a"]`, ""},
		{"ShouldRefuseToMergeSubsetOfWhichIsAnArrayOfObjects", operatorSubsetOf, `["a"]`, `[{"a":1}]`, "", "'subset_of'"},

		// Section 6.1.3.1.6.
		{"ShouldMergeSupersetOfAsTheUnion", operatorSupersetOf, `["a","b"]`, `["c","b"]`, `["a","b","c"]`, ""},
		{"ShouldRefuseToMergeSupersetOfWhichIsABoolean", operatorSupersetOf, `true`, `["a"]`, "", "'superset_of'"},

		// Section 6.1.3.1.7.
		{"ShouldMergeEssentialFalseAndFalse", operatorEssential, `false`, `false`, `false`, ""},
		{"ShouldMergeEssentialFalseAndTrue", operatorEssential, `false`, `true`, `true`, ""},
		{"ShouldMergeEssentialTrueAndFalse", operatorEssential, `true`, `false`, `true`, ""},
		{"ShouldMergeEssentialTrueAndTrue", operatorEssential, `true`, `true`, `true`, ""},
		{"ShouldRefuseToMergeEssentialWhichIsAString", operatorEssential, `true`, `"true"`, "", "'essential'"},
		{"ShouldRefuseToMergeEssentialWhichIsNull", operatorEssential, `null`, `true`, "", "'essential'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			superior, subordinate := json.RawMessage(tc.superior), json.RawMessage(tc.subordinate)

			merged, err := operatorNamed(t, tc.operator).Merge(superior, subordinate)

			assert.Equal(t, tc.superior, string(superior))
			assert.Equal(t, tc.subordinate, string(subordinate))

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, merged)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, tc.expected, string(merged))

			for i := range merged {
				merged[i] = ' '
			}

			assert.Equal(t, tc.superior, string(superior))
			assert.Equal(t, tc.subordinate, string(subordinate))
		})
	}
}

func TestCheckCombinationPairs(t *testing.T) {
	names := []string{operatorValue, operatorAdd, operatorDefault, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorEssential}

	// The "MAY be combined with" list of each operator, Sections 6.1.3.1.1 to 6.1.3.1.7.
	lists := map[string][]string{
		operatorValue:      {operatorAdd, operatorDefault, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorEssential},
		operatorAdd:        {operatorValue, operatorDefault, operatorSubsetOf, operatorSupersetOf, operatorEssential},
		operatorDefault:    {operatorValue, operatorAdd, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorEssential},
		operatorOneOf:      {operatorValue, operatorDefault, operatorEssential},
		operatorSubsetOf:   {operatorValue, operatorAdd, operatorDefault, operatorSupersetOf, operatorEssential},
		operatorSupersetOf: {operatorValue, operatorAdd, operatorDefault, operatorSubsetOf, operatorEssential},
		operatorEssential:  {operatorValue, operatorAdd, operatorDefault, operatorOneOf, operatorSubsetOf, operatorSupersetOf},
	}

	values := map[string]json.RawMessage{
		operatorValue:      json.RawMessage(`"a"`),
		operatorAdd:        json.RawMessage(`["a"]`),
		operatorDefault:    json.RawMessage(`"a"`),
		operatorOneOf:      json.RawMessage(`["a"]`),
		operatorSubsetOf:   json.RawMessage(`["a"]`),
		operatorSupersetOf: json.RawMessage(`["a"]`),
		operatorEssential:  json.RawMessage(`true`),
	}

	require.Len(t, standardOperators(), len(names))

	for _, first := range names {
		for _, second := range names {
			t.Run(first+"/"+second, func(t *testing.T) {
				listed := contains(lists[first], second)

				if first == second {
					assert.False(t, listed)
					assert.NoError(t, checkCombination(map[string]json.RawMessage{first: values[first]}))

					return
				}

				assert.Equal(t, listed, contains(lists[second], first))
				_, combinable := standardOperatorNamed(t, first).combinations[second]

				assert.Equal(t, listed, combinable)

				err := checkCombination(map[string]json.RawMessage{first: values[first], second: values[second]})

				if listed {
					assert.NoError(t, err)

					return
				}

				assert.ErrorContains(t, err, "'"+first+"'")
				assert.ErrorContains(t, err, "'"+second+"'")
			})
		}
	}
}

func TestCheckCombination(t *testing.T) {
	testCases := []struct {
		name   string
		policy string
		err    string
	}{
		{"ShouldAcceptNoOperator", `{}`, ""},
		{"ShouldAcceptFigure9", `{"default":"ES256","one_of":["ES256","ES384","ES512"]}`, ""},
		{"ShouldAcceptEveryOperatorButOneOf", `{"value":["a","b"],"add":["a"],"default":["a"],"subset_of":["a","b","c"],"superset_of":["a"],"essential":true}`, ""},
		{"ShouldIgnoreAnOperatorWhichIsNotStandard", `{"value":"a","regex":{"a":null},"VALUE":null,"one_of":["a"]}`, ""},

		// Sections 6.1.3.1.1 and 6.1.3.1.2.
		{"ShouldAcceptValueAndAddWhenAddIsASubset", `{"value":["a","b"],"add":["b"]}`, ""},
		{"ShouldAcceptValueAndAddWhenAddIsEqualInAnotherOrder", `{"value":["a","b","b"],"add":["b","a"]}`, ""},
		{"ShouldAcceptValueAndAddOfNumbersInAnotherForm", `{"value":[1,2],"add":[2.0]}`, ""},
		{"ShouldAcceptValueAndAddWhenAddIsEmpty", `{"value":[],"add":[]}`, ""},
		{"ShouldAcceptValueWhichIsAStringAndAddOfIt", `{"value":"a","add":["a"]}`, ""},
		{"ShouldRefuseValueAndAddWhenAddIsNotASubset", `{"value":["a","b"],"add":["b","c"]}`, "'add'"},
		{"ShouldRefuseValueAndAddOfAStringAndANumber", `{"value":["1"],"add":[1]}`, "'add'"},
		{"ShouldRefuseValueWhichIsAStringAndAddOfAnother", `{"value":"a","add":["b"]}`, "'add'"},
		{"ShouldRefuseValueNullAndAdd", `{"value":null,"add":["a"]}`, "'add'"},
		{"ShouldRefuseValueNullAndAddWhichIsEmpty", `{"value":null,"add":[]}`, "'add'"},

		// Sections 6.1.3.1.1 and 6.1.3.1.3.
		{"ShouldAcceptValueAndDefault", `{"value":"a","default":"b"}`, ""},
		{"ShouldAcceptValueWhichIsFalseAndDefault", `{"value":false,"default":true}`, ""},
		{"ShouldAcceptValueWhichIsEmptyAndDefault", `{"value":[],"default":"b"}`, ""},
		{"ShouldRefuseValueNullAndDefault", `{"value":null,"default":"b"}`, "'default'"},

		// Sections 6.1.3.1.1 and 6.1.3.1.4.
		{"ShouldAcceptValueAmongOneOf", `{"value":"b","one_of":["a","b"]}`, ""},
		{"ShouldAcceptValueWhichIsANumberAmongOneOfInAnotherForm", `{"value":1e1,"one_of":[10]}`, ""},
		{"ShouldRefuseValueNotAmongOneOf", `{"value":"c","one_of":["a","b"]}`, "'one_of'"},
		{"ShouldRefuseValueWhichIsAnArrayWithOneOf", `{"value":["a"],"one_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseValueWhichIsABooleanWithOneOf", `{"value":true,"one_of":["true"]}`, "'one_of'"},
		{"ShouldRefuseValueWhichIsANumberWithOneOfOfItsText", `{"value":1,"one_of":["1"]}`, "'one_of'"},
		{"ShouldRefuseValueNullAndOneOf", `{"value":null,"one_of":["a"]}`, "'one_of'"},

		// Sections 6.1.3.1.1 and 6.1.3.1.5.
		{"ShouldAcceptValueWhichIsASubsetOfSubsetOf", `{"value":["b","a","a"],"subset_of":["a","b","c"]}`, ""},
		{"ShouldAcceptValueWhichIsEmptyAndSubsetOf", `{"value":[],"subset_of":[]}`, ""},
		{"ShouldAcceptValueNullAndSubsetOf", `{"value":null,"subset_of":["a"]}`, ""},
		{"ShouldRefuseValueWhichIsNotASubsetOfSubsetOf", `{"value":["a","d"],"subset_of":["a","b","c"]}`, "'subset_of'"},
		{"ShouldRefuseValueWhichIsAStringNotAmongSubsetOf", `{"value":"d","subset_of":["a"]}`, "'subset_of'"},

		// Sections 6.1.3.1.1 and 6.1.3.1.6.
		{"ShouldAcceptValueWhichIsASupersetOfSupersetOf", `{"value":["a","b","c"],"superset_of":["c","a"]}`, ""},
		{"ShouldAcceptValueWhichEqualsSupersetOf", `{"value":["a"],"superset_of":["a"]}`, ""},
		{"ShouldAcceptValueNullAndSupersetOfWhichIsEmpty", `{"value":null,"superset_of":[]}`, ""},
		{"ShouldRefuseValueWhichIsNotASupersetOfSupersetOf", `{"value":["a","b"],"superset_of":["a","c"]}`, "'superset_of'"},
		{"ShouldRefuseValueWhichIsEmptyAndSupersetOf", `{"value":[],"superset_of":["a"]}`, "'superset_of'"},
		{"ShouldRefuseValueNullAndSupersetOf", `{"value":null,"superset_of":["a"]}`, "'superset_of'"},

		// Sections 6.1.3.1.1 and 6.1.3.1.7.
		{"ShouldAcceptValueAndEssentialTrue", `{"value":"a","essential":true}`, ""},
		{"ShouldAcceptValueNullAndEssentialFalse", `{"value":null,"essential":false}`, ""},
		{"ShouldRefuseValueNullAndEssentialTrue", `{"value":null,"essential":true}`, "'essential'"},

		// Sections 6.1.3.1.2 and 6.1.3.1.5.
		{"ShouldAcceptAddWhichIsASubsetOfSubsetOf", `{"add":["a"],"subset_of":["a","b"]}`, ""},
		{"ShouldAcceptAddWhichIsEmptyAndSubsetOf", `{"add":[],"subset_of":[]}`, ""},
		{"ShouldRefuseAddWhichIsNotASubsetOfSubsetOf", `{"add":["a","c"],"subset_of":["a","b"]}`, "'subset_of'"},

		// Sections 6.1.3.1.2, 6.1.3.1.4, 6.1.3.1.5 and 6.1.3.1.6.
		{"ShouldRefuseAddAndOneOf", `{"add":["a"],"one_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseOneOfAndSubsetOf", `{"one_of":["a"],"subset_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseOneOfAndSupersetOf", `{"one_of":["a"],"superset_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseOneOfAndSubsetOfWithOperatorsWhichArePermitted", `{"default":"a","one_of":["a"],"subset_of":["a"],"essential":true}`, "'one_of'"},
		{"ShouldAcceptAddAndSupersetOfWhichAreDisjoint", `{"add":["a"],"superset_of":["b"]}`, ""},

		// Sections 6.1.3.1.5 and 6.1.3.1.6.
		{"ShouldAcceptSubsetOfWhichIsASupersetOfSupersetOf", `{"subset_of":["a","b","c"],"superset_of":["a","b"]}`, ""},
		{"ShouldAcceptSubsetOfWhichEqualsSupersetOf", `{"subset_of":["a","b"],"superset_of":["b","a"]}`, ""},
		{"ShouldRefuseSubsetOfWhichIsNotASupersetOfSupersetOf", `{"subset_of":["a","b"],"superset_of":["a","c"]}`, "'superset_of'"},
		{"ShouldRefuseSubsetOfWhichIsEmptyAndSupersetOf", `{"subset_of":[],"superset_of":["a"]}`, "'superset_of'"},

		// Section 6.1.3.1.3.
		{"ShouldAcceptDefaultAndAdd", `{"default":["b"],"add":["a"]}`, ""},
		{"ShouldAcceptDefaultAndOneOfWhichDoesNotListIt", `{"default":"c","one_of":["a"]}`, ""},
		{"ShouldAcceptDefaultAndSubsetOfWhichDoesNotContainIt", `{"default":["c"],"subset_of":["a"]}`, ""},
		{"ShouldAcceptDefaultAndSupersetOfWhichItDoesNotContain", `{"default":["c"],"superset_of":["a"]}`, ""},
		{"ShouldAcceptDefaultAndEssential", `{"default":"a","essential":true}`, ""},

		// Section 6.1.3.1.7.
		{"ShouldAcceptEssentialAndEveryOperatorButValueAndOneOf", `{"essential":true,"add":["a"],"default":["a"],"subset_of":["a"],"superset_of":["a"]}`, ""},
		{"ShouldAcceptEssentialAndOneOf", `{"essential":false,"one_of":["a"]}`, ""},

		// Section 6.1.3.
		{"ShouldRefuseAnOperatorValueOfATypeWhichIsNotSupported", `{"essential":"true"}`, "'essential'"},
		{"ShouldAcceptValueWhichIsAnObjectAndEssential", `{"value":{"a":1},"essential":true}`, ""},
		{"ShouldAcceptValueWhichIsAnObjectAndDefaultWhichIsAnObject", `{"value":{"a":1},"default":{"b":[null]}}`, ""},
		{"ShouldAcceptValueWhichIsANumberBeyondTheRangeAndDefault", `{"value":1e9999999999999999999,"default":1e9999999999999999999,"essential":true}`, ""},
		{"ShouldRefuseValueWhichIsANumberBeyondTheRangeAndOneOf", `{"value":1e9999999999999999999,"one_of":[1]}`, "'value'"},
		{"ShouldRefuseValueWhichIsAnObjectAndAdd", `{"value":{"a":1},"add":[]}`, "'add'"},
		{"ShouldRefuseValueWhichIsAnObjectAndOneOf", `{"value":{"a":1},"one_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseValueWhichIsAnObjectAndSubsetOf", `{"value":{"a":1},"subset_of":["a"]}`, "'subset_of'"},
		{"ShouldRefuseValueWhichIsAnObjectAndSupersetOf", `{"value":{"a":1},"superset_of":[]}`, "'superset_of'"},
		{"ShouldRefuseValueWhichIsAnArrayOfBooleansAndAdd", `{"value":[true],"add":[]}`, "'add'"},
		{"ShouldRefuseValueWhichIsAnArrayWithNullAndSubsetOf", `{"value":["a",null],"subset_of":["a"]}`, "'subset_of'"},
		{"ShouldRefuseValueWhichIsAnArrayOfArraysAndSupersetOf", `{"value":[["a"]],"superset_of":[]}`, "'superset_of'"},
		{"ShouldRefuseValueWhichIsAnArrayOfObjectsAndOneOf", `{"value":[{"a":1}],"one_of":["a"]}`, "'one_of'"},
		{"ShouldRefuseAnOperatorValueWhichIsAnObjectWhereAnArrayIsRequired", `{"subset_of":{"a":1},"essential":true}`, "'subset_of'"},
		{"ShouldRefuseAnOperatorValueWhichIsNullWhereItIsNotSupported", `{"default":null}`, "'default'"},
		{"ShouldRefuseAnOperatorValueWhichIsAStringWhereAnArrayIsRequired", `{"add":"a","essential":true}`, "'add'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := decodeObject([]byte(tc.policy))

			require.NoError(t, err)

			err = checkCombination(policy)

			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestCanonicalNumber(t *testing.T) {
	testCases := []struct {
		name     string
		literals []string
		expected string
		err      string
	}{
		{"ShouldEqualOne", []string{"1", "1.0", "1e0", "1E0", "1e+0", "1e-0", "10e-1", "0.1e1", "100.00e-2", "1e00"}, "1e0", ""},
		{"ShouldEqualZero", []string{"0", "-0", "0.0", "0e0", "0e99999999999999999999999999", "-0.000e-99999999999999999999999999"}, "0", ""},
		{"ShouldEqualMinusOneAndAHalf", []string{"-1.5", "-15e-1", "-0.15E1", "-1.50"}, "-15e-1", ""},
		{"ShouldEqualOneThousand", []string{"1000", "1e3", "1.0E+3", "0.001e6"}, "1e3", ""},
		{"ShouldEqualOneThousandth", []string{"0.001", "1e-3", "10e-4"}, "1e-3", ""},
		{"ShouldKeepEveryDigit", []string{"123456789012345678901234567890.5", "1234567890123456789012345678905e-1"}, "1234567890123456789012345678905e-1", ""},
		{"ShouldDifferInTheLastDigit", []string{"123456789012345678901234567890.6"}, "1234567890123456789012345678906e-1", ""},
		{"ShouldNotExpandALargeExponent", []string{"1e1000000000", "10e999999999", "0.1e1000000001"}, "1e1000000000", ""},
		{"ShouldNotExpandALargeNegativeExponent", []string{"1e-1000000000", "0.1e-999999999"}, "1e-1000000000", ""},
		{"ShouldAcceptTheLargestExponent", []string{"1e999999999999999999"}, "1e999999999999999999", ""},

		{"ShouldRefuseAnExponentBeyondTheRange", []string{"1e1000000000000000000", "1e-1000000000000000000", "1e99999999999999999999999999"}, "", "range"},
		{"ShouldRefuseALiteralWhichIsNotANumber", []string{"", "-", "+1", "01", "1.", ".1", "1e", "1e+", "1x", "0x1", "1e1.5", "1 ", " 1", "NaN", "Infinity", "--1", "1.e1", "1e1e1", "١"}, "", "not a JSON number"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, literal := range tc.literals {
				canonical, err := canonicalNumber(literal)

				if tc.err != "" {
					assert.ErrorContains(t, err, tc.err, literal)
					assert.Empty(t, canonical, literal)

					continue
				}

				require.NoError(t, err, literal)

				assert.Equal(t, tc.expected, canonical, literal)
			}
		})
	}
}

func TestOperatorBounds(t *testing.T) {
	const size = 50000

	first, second := make([]string, size), make([]string, size)

	for i := range size {
		first[i], second[i] = strconv.Quote("v"+strconv.Itoa(i)), strconv.Quote("v"+strconv.Itoa(size/2+i))
	}

	a, b := json.RawMessage("["+strings.Join(first, ",")+"]"), json.RawMessage("["+strings.Join(second, ",")+"]")

	var input any

	require.NoError(t, decodeStrict(b, &input))

	digits := json.RawMessage(strings.Repeat("9", 1<<20) + "." + strings.Repeat("9", 1<<20) + "e-" + strings.Repeat("0", 1<<20) + "1")

	operators := map[string]PolicyOperator{}

	for _, name := range []string{operatorAdd, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorValue} {
		operators[name] = operatorNamed(t, name)
	}

	testCases := []struct {
		name string
		have func(t *testing.T)
	}{
		{"ShouldAddALargeArray", func(t *testing.T) {
			out, present, err := operators[operatorAdd].Apply(input, true, a)

			if !assert.NoError(t, err) || !assert.True(t, present) {
				return
			}

			assert.Len(t, out, size+size/2)
		}},
		{"ShouldIntersectALargeArray", func(t *testing.T) {
			out, present, err := operators[operatorSubsetOf].Apply(input, true, a)

			if !assert.NoError(t, err) || !assert.True(t, present) {
				return
			}

			assert.Len(t, out, size/2)
		}},
		{"ShouldCheckALargeArray", func(t *testing.T) {
			_, _, err := operators[operatorSupersetOf].Apply(input, true, a)

			assert.ErrorContains(t, err, "'superset_of'")
		}},
		{"ShouldMergeLargeArrays", func(t *testing.T) {
			for _, name := range []string{operatorAdd, operatorOneOf, operatorSubsetOf, operatorSupersetOf, operatorValue} {
				_, err := operators[name].Merge(a, a)

				assert.NoError(t, err)
			}

			_, err := operators[operatorValue].Merge(a, b)

			assert.ErrorContains(t, err, "'value'")
		}},
		{"ShouldCheckTheCombinationOfLargeArrays", func(t *testing.T) {
			assert.NoError(t, checkCombination(map[string]json.RawMessage{operatorValue: a, operatorAdd: a, operatorSubsetOf: a, operatorSupersetOf: a}))
			assert.Error(t, checkCombination(map[string]json.RawMessage{operatorValue: a, operatorAdd: b, operatorSubsetOf: a, operatorSupersetOf: a}))
		}},
		{"ShouldCompareANumberWithALargeExponent", func(t *testing.T) {
			merged, err := operators[operatorValue].Merge(json.RawMessage(`1e1000000000`), json.RawMessage(`10e999999999`))

			if !assert.NoError(t, err) {
				return
			}

			assert.Equal(t, `1e1000000000`, string(merged))

			_, err = operators[operatorValue].Merge(json.RawMessage(`1e1000000000`), json.RawMessage(`1e1000000001`))

			assert.ErrorContains(t, err, "'value'")

			out, present, err := operators[operatorOneOf].Apply(json.Number("1e-1000000000"), true, json.RawMessage(`[1,0.1e-999999999]`))

			if !assert.NoError(t, err) {
				return
			}

			assert.True(t, present)
			assert.Equal(t, json.Number("1e-1000000000"), out)
		}},
		{"ShouldCompareANumberWithManyDigits", func(t *testing.T) {
			merged, err := operators[operatorValue].Merge(digits, digits)

			if !assert.NoError(t, err) {
				return
			}

			assert.Len(t, merged, len(digits))
		}},
		{"ShouldRefuseANumberWithAnExponentBeyondTheRange", func(t *testing.T) {
			_, err := operators[operatorValue].Merge(json.RawMessage(`1e1000000000000000000`), json.RawMessage(`1e1000000000000000000`))

			assert.ErrorContains(t, err, "'value'")
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})

			go func() {
				defer close(done)

				tc.have(t)
			}()

			select {
			case <-done:
			case <-time.After(time.Minute):
				require.FailNow(t, "the work is not bounded by the size of the input")
			}
		})
	}
}

func operatorNamed(t *testing.T, name string) (operator PolicyOperator) {
	t.Helper()

	for _, operator = range standardOperators() {
		if operator.Name() == name {
			return operator
		}
	}

	require.FailNow(t, "the operator is not a standard operator", name)

	return nil
}

func standardOperatorNamed(t *testing.T, name string) (operator *standardOperator) {
	t.Helper()

	operator, ok := operatorNamed(t, name).(*standardOperator)

	require.True(t, ok)

	return operator
}

func encodeJSON(t *testing.T, value any) (encoded string) {
	t.Helper()

	raw, err := encodeValue(value)

	require.NoError(t, err)

	return string(raw)
}

func contains(values []string, value string) (contains bool) {
	for _, v := range values {
		if v == value {
			return true
		}
	}

	return false
}

func scribble(value any) {
	switch v := value.(type) {
	case []any:
		for i := range v {
			scribble(v[i])

			v[i] = "scribble"
		}
	case map[string]any:
		for name := range v {
			scribble(v[name])

			v[name] = "scribble"
		}

		v["scribble"] = true
	}
}
