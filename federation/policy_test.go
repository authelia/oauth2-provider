// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpecificationPolicyExample(t *testing.T) {
	figure10, figure11, figure13 := testFigure(t, 10), testFigure(t, 11), testFigure(t, 13)

	subject := &EntityStatement{
		Issuer:   testLeaf,
		Subject:  testLeaf,
		Metadata: testMetadata(t, string(figure13[claimMetadata])),
	}

	intermediate := &EntityStatement{
		Issuer:         testIntermediate,
		Subject:        testLeaf,
		Metadata:       testMetadata(t, string(figure11[claimMetadata])),
		MetadataPolicy: testPolicy(t, string(figure11[claimMetadataPolicy])),
	}

	anchor := &EntityStatement{
		Issuer:         testAnchor,
		Subject:        testIntermediate,
		MetadataPolicy: testPolicy(t, string(figure10[claimMetadataPolicy])),
	}

	configuration := &EntityStatement{Issuer: testAnchor, Subject: testAnchor}

	for _, chain := range [][]*EntityStatement{
		{subject, intermediate, anchor, configuration},
		{subject, intermediate, anchor},
	} {
		// Section 6.1.4.1.
		policy, err := ResolveMetadataPolicy(chain, nil)
		require.NoError(t, err)

		require.Len(t, policy, 1)
		assert.JSONEq(t, testFile(t, 12), encodeJSON(t, policy[EntityTypeOpenIDRelyingParty]))

		// Section 3.1.1.
		metadata, err := applySuperiorMetadata(subject.Metadata, intermediate.Metadata)
		require.NoError(t, err)

		// Section 6.1.4.2.
		resolved, err := ApplyMetadataPolicy(metadata, policy, nil)
		require.NoError(t, err)

		require.Len(t, resolved, 1)

		rp := resolved[EntityTypeOpenIDRelyingParty]

		assert.JSONEq(t, testFile(t, 14), encodeJSON(t, rp))
		assert.Equal(t, []any{"authorization_code"}, rp["grant_types"])
		assert.Equal(t, "self_signed_tls_client_auth", rp["token_endpoint_auth_method"])
		assert.Equal(t, "pairwise", rp["subject_type"])
		assert.Equal(t, []any{"rp_admins@rp.example.org", "helpdesk@federation.example.org", "helpdesk@org.example.org"}, rp["contacts"])
	}
}

func TestEssentialSubsetOfTable(t *testing.T) {
	const absent = ""

	testCases := []struct {
		name      string
		essential string
		input     string
		expected  string
		err       bool
	}{
		{"ShouldKeepTheIntersectionWhenEssential", "true", `["a","e"]`, `["a"]`, false},
		{"ShouldKeepTheIntersectionWhenVoluntary", "false", `["a","e"]`, `["a"]`, false},
		{"ShouldKeepAnEmptyArrayWhenEssential", "true", `["d","e"]`, `[]`, false},
		{"ShouldKeepAnEmptyArrayWhenVoluntary", "false", `["d","e"]`, `[]`, false},
		{"ShouldRefuseAnAbsentParameterWhenEssential", "true", absent, absent, true},
		{"ShouldLeaveAnAbsentParameterAbsentWhenVoluntary", "false", absent, absent, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy := testPolicy(t, `{"openid_relying_party":{"p":{"essential":`+tc.essential+`,"subset_of":["a","b","c"]}}}`)

			metadata := Metadata{EntityTypeOpenIDRelyingParty: {}}

			if tc.input != absent {
				metadata = testMetadata(t, `{"openid_relying_party":{"p":`+tc.input+`}}`)
			}

			resolved, err := ApplyMetadataPolicy(metadata, policy, nil)

			if tc.err {
				require.ErrorIs(t, err, ErrInvalidMetadata)
				assert.Nil(t, resolved)

				return
			}

			require.NoError(t, err)

			value, present := resolved[EntityTypeOpenIDRelyingParty]["p"]

			if tc.expected == absent {
				assert.False(t, present)

				return
			}

			require.True(t, present)
			assert.JSONEq(t, tc.expected, encodeJSON(t, value))
		})
	}
}

func TestResolveMetadataPolicy(t *testing.T) {
	joined := &testOperator{
		name: "joined",
		merge: func(superior, subordinate json.RawMessage) (merged json.RawMessage, err error) {
			var a, b string

			if err = json.Unmarshal(superior, &a); err != nil {
				return nil, err
			}

			if err = json.Unmarshal(subordinate, &b); err != nil {
				return nil, err
			}

			return json.Marshal(a + ">" + b)
		},
	}

	refusing := &testOperator{
		name: "refusing",
		merge: func(_, subordinate json.RawMessage) (merged json.RawMessage, err error) {
			return nil, fmt.Errorf("the value %s is secret", subordinate)
		},
	}

	broken := &testOperator{
		name: "broken",
		merge: func(_, _ json.RawMessage) (merged json.RawMessage, err error) {
			return json.RawMessage(`{"a":`), nil
		},
	}

	long := strings.Repeat("é", 200)

	testCases := []struct {
		name     string
		chain    []*EntityStatement
		opts     *Options
		expected string
		err      string
		cause    string
	}{
		{
			"ShouldReturnAnEmptyPolicyForAnEmptyChain",
			nil, nil, `{}`, "", "",
		},
		{
			"ShouldReturnAnEmptyPolicyWhenNoStatementHasAPolicy",
			testChain(t, "", "", nil, nil), nil, `{}`, "", "",
		},
		{
			"ShouldBeginWithTheStatementIssuedByTheTrustAnchor",
			testChain(t, `{"openid_relying_party":{"p":{"add":["b"],"joined":"intermediate"}}}`, `{"openid_relying_party":{"p":{"add":["a"],"joined":"anchor"}}}`, nil, nil),
			&Options{PolicyOperators: []PolicyOperator{joined}},
			`{"openid_relying_party":{"p":{"add":["a","b"],"joined":"anchor>intermediate"}}}`, "", "",
		},
		{
			"ShouldCopyWhatTheCurrentPolicyDoesNotHave",
			testChain(t,
				`{"openid_relying_party":{"p":{"essential":true},"q":{"value":"x"}},"oauth_client":{"r":{"default":1}}}`,
				`{"openid_relying_party":{"p":{"default":"y"}},"openid_provider":{"s":{"one_of":["z"]}}}`, nil, nil),
			nil,
			`{"openid_relying_party":{"p":{"default":"y","essential":true},"q":{"value":"x"}},"oauth_client":{"r":{"default":1}},"openid_provider":{"s":{"one_of":["z"]}}}`, "", "",
		},
		{
			"ShouldSkipEntityConfigurations",
			[]*EntityStatement{
				{Issuer: testLeaf, Subject: testLeaf, MetadataPolicy: testPolicy(t, `{"openid_relying_party":{"p":{"value":"leaf"}}}`), MetadataPolicyCrit: []string{"unknown"}},
				{Issuer: testAnchor, Subject: testLeaf, MetadataPolicy: testPolicy(t, `{"openid_relying_party":{"p":{"value":"anchor"}}}`)},
				{Issuer: testAnchor, Subject: testAnchor, MetadataPolicy: testPolicy(t, `{"openid_relying_party":{"p":{"value":"configuration"}}}`), MetadataPolicyCrit: []string{"unknown"}},
			},
			nil,
			`{"openid_relying_party":{"p":{"value":"anchor"}}}`, "", "",
		},
		{
			"ShouldRefuseAValueWhichConflicts",
			testChain(t, `{"openid_relying_party":{"p":{"value":"secret-b"}}}`, `{"openid_relying_party":{"p":{"value":"secret-a"}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "value" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be merged.`,
			"has values which are not equal",
		},
		{
			"ShouldRefuseAMergedPolicyWithAForbiddenCombination",
			testChain(t, `{"openid_relying_party":{"p":{"superset_of":["secret-c"]}}}`, `{"openid_relying_party":{"p":{"subset_of":["secret-a","secret-b"]}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "subset_of" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"'superset_of'",
		},
		{
			"ShouldRefuseAMergedPolicyWithValueNullAndAddWhichIsEmpty",
			testChain(t, `{"openid_relying_party":{"p":{"add":[]}}}`, `{"openid_relying_party":{"p":{"value":null}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "value" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"'add'",
		},
		{
			"ShouldRefuseAStatementWithAForbiddenCombination",
			testChain(t, `{"openid_relying_party":{"p":{"essential":true}}}`, `{"openid_relying_party":{"p":{"one_of":["secret-a"],"subset_of":["secret-a"]}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "one_of" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"'subset_of'",
		},
		{
			"ShouldRefuseASubordinateStatementWithAForbiddenCombinationBeforeTheMerge",
			testChain(t, `{"openid_relying_party":{"p":{"value":"a","one_of":["b"]}}}`, `{"openid_relying_party":{"q":{"essential":true}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "value" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"'one_of'",
		},
		{
			"ShouldRefuseAnOperatorValueOfATypeWhichIsNotSupported",
			testChain(t, "", `{"openid_relying_party":{"p":{"essential":"secret"}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "essential" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"JSON value type",
		},
		{
			"ShouldIgnoreAnOperatorWhichIsNotUnderstood",
			testChain(t, `{"openid_relying_party":{"p":{"regexp":"b"}}}`, `{"openid_relying_party":{"p":{"regexp":"a","essential":true}}}`, nil, nil),
			nil,
			`{"openid_relying_party":{"p":{"essential":true}}}`, "", "",
		},
		{
			"ShouldRefuseAnOperatorWhichIsNotUnderstoodAndIsCriticalInAnotherStatement",
			testChain(t, `{"openid_relying_party":{"p":{"essential":true}}}`, `{"openid_relying_party":{"p":{"regexp":"a"}}}`, []string{"regexp"}, nil),
			nil, "",
			`The metadata policy operator "regexp" is critical and is not understood.`, "",
		},
		{
			"ShouldRefuseAnOperatorWhichIsNotUnderstoodAndIsCriticalWhenNoPolicyHasIt",
			testChain(t, "", "", nil, []string{"regexp"}),
			nil, "",
			`The metadata policy operator "regexp" is critical and is not understood.`, "",
		},
		{
			"ShouldBoundAndQuoteTheNameOfACriticalOperator",
			testChain(t, "", "", []string{long + "\n"}, nil),
			nil, "",
			`The metadata policy operator "` + strings.Repeat("é", 32) + `..." is critical and is not understood.`, "",
		},
		{
			"ShouldAcceptACriticalOperatorWhichTheOptionsHave",
			testChain(t, `{"openid_relying_party":{"p":{"joined":"b"}}}`, `{"openid_relying_party":{"p":{"joined":"a"}}}`, []string{"joined"}, []string{"joined"}),
			&Options{PolicyOperators: []PolicyOperator{joined}},
			`{"openid_relying_party":{"p":{"joined":"a>b"}}}`, "", "",
		},
		{
			"ShouldAcceptACriticalOperatorWhichIsAStandardOperator",
			testChain(t, "", `{"openid_relying_party":{"p":{"essential":true}}}`, nil, []string{"essential"}),
			nil,
			`{"openid_relying_party":{"p":{"essential":true}}}`, "", "",
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichDoesNotMergeWithoutItsValues",
			testChain(t, `{"openid_relying_party":{"p":{"refusing":"b"}}}`, `{"openid_relying_party":{"p":{"refusing":"a"}}}`, nil, nil),
			&Options{PolicyOperators: []PolicyOperator{refusing}}, "",
			`The metadata policy operator "refusing" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be merged.`,
			`the value "b" is secret`,
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichMergesToAValueWhichIsNotJSON",
			testChain(t, `{"openid_relying_party":{"p":{"broken":"b"}}}`, `{"openid_relying_party":{"p":{"broken":"a"}}}`, nil, nil),
			&Options{PolicyOperators: []PolicyOperator{broken}}, "",
			`The metadata policy operator "broken" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be merged.`,
			"not a JSON value",
		},
		{
			"ShouldBoundAndQuoteTheNamesOfTheEntityTypeAndTheParameter",
			testChain(t, "", `{"`+long+`":{"a\"\n`+long+`":{"essential":1}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "essential" of the metadata parameter "a\"\n` + strings.Repeat("é", 30) + `..." of the Entity Type "` + strings.Repeat("é", 32) + `..." is not valid.`,
			"",
		},
		{
			"ShouldSplitAScopeValueWhichIsAString",
			testChain(t, "", `{"openid_relying_party":{"scope":{"value":"openid email","subset_of":["openid","email","profile"]}}}`, nil, nil),
			nil,
			`{"openid_relying_party":{"scope":{"value":["openid","email"],"subset_of":["openid","email","profile"]}}}`, "", "",
		},
		{
			"ShouldSplitEveryScopeValueOfAnOAuthClient",
			testChain(t, "", `{"oauth_client":{"scope":{"add":" a  b ","default":"a b c","subset_of":"a b c d","superset_of":["a b"],"essential":true}}}`, nil, nil),
			nil,
			`{"oauth_client":{"scope":{"add":["a","b"],"default":["a","b","c"],"subset_of":["a","b","c","d"],"superset_of":["a","b"],"essential":true}}}`, "", "",
		},
		{
			"ShouldNotSplitTheOneOfValuesOfAScope",
			testChain(t, "", `{"openid_relying_party":{"scope":{"one_of":["openid","openid email"]}}}`, nil, nil),
			nil,
			`{"openid_relying_party":{"scope":{"one_of":["openid","openid email"]}}}`, "", "",
		},
		{
			"ShouldMergeScopeValuesAsArrays",
			testChain(t, `{"openid_relying_party":{"scope":{"subset_of":"openid email","value":["email openid"]}}}`, `{"openid_relying_party":{"scope":{"subset_of":["openid","email","profile"],"value":"email openid"}}}`, nil, nil),
			nil,
			`{"openid_relying_party":{"scope":{"subset_of":["openid","email"],"value":["email","openid"]}}}`, "", "",
		},
		{
			"ShouldRefuseAScopeValueOutsideTheSubset",
			testChain(t, "", `{"openid_relying_party":{"scope":{"value":"openid admin","subset_of":["openid","email"]}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "value" of the metadata parameter "scope" of the Entity Type "openid_relying_party" is not valid.`,
			"'subset_of'",
		},
		{
			"ShouldNotSplitScopeUnderAnEntityTypeWhichIsNotAClient",
			testChain(t, "", `{"openid_provider":{"scope":{"value":"openid email","subset_of":["openid","email","profile"]}}}`, nil, nil),
			nil, "",
			`The metadata policy operator "value" of the metadata parameter "scope" of the Entity Type "openid_provider" is not valid.`,
			"'subset_of'",
		},
		{
			"ShouldRefuseAStatementWhichIsNil",
			[]*EntityStatement{{Issuer: testLeaf, Subject: testLeaf}, nil},
			nil, "",
			"The Trust Chain has an Entity Statement which is absent.", "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := ResolveMetadataPolicy(tc.chain, tc.opts)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrInvalidMetadata)
				assert.Nil(t, policy)
				assert.Equal(t, tc.err, testErrorDescription(t, err))
				assert.NotContains(t, testErrorDescription(t, err), "secret")

				if tc.cause != "" {
					require.Error(t, errors.Unwrap(err))
					assert.Contains(t, errors.Unwrap(err).Error(), tc.cause)
				}

				return
			}

			require.NoError(t, err)
			require.NotNil(t, policy)
			assert.JSONEq(t, tc.expected, encodeJSON(t, policy))
		})
	}
}

func TestResolveMetadataPolicyInputs(t *testing.T) {
	const (
		intermediate = `{"openid_relying_party":{"p":{"add":["b"]},"q":{"value":{"a":["b"]}}},"oauth_client":{"scope":{"value":"a b"}}}`
		anchor       = `{"openid_relying_party":{"p":{"add":["a"]},"r":{"default":["c"]}}}`
	)

	chain := testChain(t, intermediate, anchor, nil, nil)

	policy, err := ResolveMetadataPolicy(chain, nil)
	require.NoError(t, err)

	for _, parameters := range policy {
		for _, operators := range parameters {
			for name, value := range operators {
				for i := range value {
					value[i] = 'x'
				}

				operators[name] = nil
			}

			operators["scribble"] = json.RawMessage(`true`)
		}

		parameters["scribble"] = nil
	}

	policy["scribble"] = nil

	assert.JSONEq(t, intermediate, encodeJSON(t, chain[1].MetadataPolicy))
	assert.JSONEq(t, anchor, encodeJSON(t, chain[2].MetadataPolicy))
}

func TestPolicyOperatorOptions(t *testing.T) {
	testCases := []struct {
		name      string
		operators []PolicyOperator
		cause     string
	}{
		{"ShouldRefuseAnOperatorWhichIsNil", []PolicyOperator{&testOperator{name: "a"}, nil}, "at index 1 is nil"},
		{"ShouldRefuseAnOperatorWhichIsANilPointer", []PolicyOperator{(*testOperator)(nil)}, "at index 0 is nil"},
		{"ShouldRefuseAnOperatorWithAnEmptyName", []PolicyOperator{&testOperator{}}, "at index 0 has an empty name"},
		{"ShouldRefuseAnOperatorWithTheNameOfAnother", []PolicyOperator{&testOperator{name: "a"}, &testOperator{name: "b"}, &testOperator{name: "a"}}, "at index 2 has the name of another operator"},
		{"ShouldRefuseAnOperatorWithTheNameOfAStandardOperator", []PolicyOperator{&testOperator{name: operatorEssential}}, "at index 0 has the name of a standard operator"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &Options{PolicyOperators: tc.operators}

			policy, err := ResolveMetadataPolicy(nil, opts)

			require.ErrorIs(t, err, ErrServerError)
			assert.Nil(t, policy)
			assert.Equal(t, "The metadata policy operators of the options are not valid.", testErrorDescription(t, err))
			assert.Contains(t, errors.Unwrap(err).Error(), tc.cause)

			resolved, err := ApplyMetadataPolicy(Metadata{}, MetadataPolicy{}, opts)

			require.ErrorIs(t, err, ErrServerError)
			assert.Nil(t, resolved)
			assert.Equal(t, "The metadata policy operators of the options are not valid.", testErrorDescription(t, err))
			assert.Contains(t, errors.Unwrap(err).Error(), tc.cause)
		})
	}
}

func TestPolicyOperatorCombine(t *testing.T) {
	var seen []string

	rewrite := &testOperator{
		name:     "rewrite",
		modifies: true,
		combine: func(operators map[string]json.RawMessage) (err error) {
			seen = append(seen, encodeJSON(t, operators))

			_, refused := operators[operatorValue]

			for name, value := range operators {
				for i := range value {
					value[i] = 'x'
				}

				operators[name] = nil
			}

			operators["scribble"] = json.RawMessage(`true`)

			if refused {
				return errors.New("the operator is not combined with a secret value")
			}

			return nil
		},
		merge: func(_, subordinate json.RawMessage) (merged json.RawMessage, err error) {
			return subordinate, nil
		},
		apply: func(value any, present bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return value, present, nil
		},
	}

	opts := &Options{PolicyOperators: []PolicyOperator{rewrite}}

	const refused = `The metadata policy operator "rewrite" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`

	testCases := []struct {
		name         string
		intermediate string
		anchor       string
		expected     string
		err          string
		seen         []string
	}{
		// Section 6.1.3.
		{
			"ShouldRefuseACombinationInAStatement",
			"", `{"openid_relying_party":{"p":{"value":"a","rewrite":"b","regexp":1}}}`,
			"", refused,
			[]string{`{"rewrite":"b","value":"a"}`},
		},
		{
			"ShouldRefuseACombinationWhichAModifierOfASubordinateMakesWithTheValueOfASuperior",
			`{"openid_relying_party":{"p":{"rewrite":"b"}}}`, `{"openid_relying_party":{"p":{"value":"a"}}}`,
			"", refused,
			[]string{`{"rewrite":"b"}`, `{"rewrite":"b","value":"a"}`},
		},
		{
			"ShouldGiveEveryOperatorWithTheScopeValuesSplitAndKeepThePolicy",
			`{"oauth_client":{"scope":{"rewrite":"c"}}}`, `{"oauth_client":{"scope":{"subset_of":"a b","rewrite":"d"}}}`,
			`{"oauth_client":{"scope":{"subset_of":["a","b"],"rewrite":"c"}}}`, "",
			[]string{`{"rewrite":"d","subset_of":["a","b"]}`, `{"rewrite":"c"}`, `{"rewrite":"c","subset_of":["a","b"]}`},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil

			policy, err := ResolveMetadataPolicy(testChain(t, tc.intermediate, tc.anchor, nil, nil), opts)

			assert.Equal(t, tc.seen, seen)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrInvalidMetadata)
				assert.Nil(t, policy)
				assert.Equal(t, tc.err, testErrorDescription(t, err))
				assert.Contains(t, errors.Unwrap(err).Error(), "secret")

				return
			}

			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, encodeJSON(t, policy))
		})
	}

	t.Run("ShouldRefuseACombinationAtApplication", func(t *testing.T) {
		seen = nil

		resolved, err := ApplyMetadataPolicy(testMetadata(t, `{"openid_relying_party":{"p":"z"}}`), testPolicy(t, `{"openid_relying_party":{"p":{"value":"a","rewrite":"b"}}}`), opts)

		require.ErrorIs(t, err, ErrInvalidMetadata)
		assert.Nil(t, resolved)
		assert.Equal(t, refused, testErrorDescription(t, err))
		assert.Equal(t, []string{`{"rewrite":"b","value":"a"}`}, seen)
	})

	t.Run("ShouldKeepThePolicyAtApplication", func(t *testing.T) {
		seen = nil

		resolved, err := ApplyMetadataPolicy(testMetadata(t, `{"openid_relying_party":{"p":["a","z"]}}`), testPolicy(t, `{"openid_relying_party":{"p":{"subset_of":["a"],"rewrite":"b"}}}`), opts)

		require.NoError(t, err)
		assert.JSONEq(t, `{"openid_relying_party":{"p":["a"]}}`, encodeJSON(t, resolved))
		assert.Equal(t, []string{`{"rewrite":"b","subset_of":["a"]}`}, seen)
	})
}

func TestPolicyStandardOperatorCombine(t *testing.T) {
	testCases := []struct {
		name      string
		operator  string
		operators string
		err       string
	}{
		{"ShouldAcceptAnOperatorAlone", operatorSubsetOf, `{"subset_of":["a"]}`, ""},
		{"ShouldAcceptAPermittedCombination", operatorSubsetOf, `{"subset_of":["a","b"],"superset_of":["a"],"essential":true}`, ""},
		{"ShouldAcceptAPolicyWhichDoesNotHaveTheOperator", operatorValue, `{"one_of":["a"],"subset_of":["a"]}`, ""},
		{"ShouldIgnoreAnOperatorWhichIsNotStandard", operatorValue, `{"value":"a","regexp":{"a":1}}`, ""},
		{"ShouldRefuseACombinationWhichIsNotPermitted", operatorOneOf, `{"one_of":["a"],"subset_of":["a"]}`, "'subset_of'"},
		{"ShouldRefuseACombinationWithTheseValues", operatorSupersetOf, `{"subset_of":["a"],"superset_of":["b"]}`, "'subset_of'"},
		{"ShouldRefuseItsOwnValueOfATypeWhichIsNotSupported", operatorEssential, `{"essential":"true"}`, "'essential'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			operators, err := decodeObject([]byte(tc.operators))
			require.NoError(t, err)

			err = operatorNamed(t, tc.operator).Combine(operators)

			assert.JSONEq(t, tc.operators, encodeJSON(t, operators))

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}

func TestApplyMetadataPolicyCriticalOperator(t *testing.T) {
	strict := &testOperator{
		name: "strict",
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return nil, false, errors.New("the metadata parameter is refused")
		},
	}

	opts := &Options{PolicyOperators: []PolicyOperator{strict}}

	policy, err := ResolveMetadataPolicy(testChain(t, "", `{"openid_relying_party":{"p":{"strict":true}}}`, nil, []string{"strict"}), opts)
	require.NoError(t, err)

	metadata := testMetadata(t, `{"openid_relying_party":{"p":"a"}}`)

	resolved, err := ApplyMetadataPolicy(metadata, policy, opts)

	require.ErrorIs(t, err, ErrInvalidMetadata)
	assert.Nil(t, resolved)
	assert.Equal(t, `The metadata policy operator "strict" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`, testErrorDescription(t, err))

	resolved, err = ApplyMetadataPolicy(metadata, policy, nil)

	require.ErrorIs(t, err, ErrInvalidMetadata)
	assert.Nil(t, resolved)
	assert.Equal(t, `The metadata policy operator "strict" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not understood.`, testErrorDescription(t, err))
}

func TestApplyMetadataPolicyAdditionalOperators(t *testing.T) {
	var calls []string

	record := func(name string) func(value any, present bool, operator json.RawMessage) (out any, outPresent bool, err error) {
		return func(value any, present bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			if !present {
				calls = append(calls, name+":absent")

				return nil, false, nil
			}

			raw, err := encodeValue(value)
			if err != nil {
				return nil, false, err
			}

			calls = append(calls, name+":"+string(raw))

			return value, true, nil
		}
	}

	opts := &Options{PolicyOperators: []PolicyOperator{
		&testOperator{name: "check_b", apply: record("check_b")},
		&testOperator{name: "modify_b", modifies: true, apply: record("modify_b")},
		&testOperator{name: "check_a", apply: record("check_a")},
		&testOperator{name: "modify_a", modifies: true, apply: record("modify_a")},
	}}

	testCases := []struct {
		name     string
		policy   string
		metadata string
		expected []string
		err      bool
	}{
		// Section 6.1.3.2.
		{
			"ShouldApplyAModifierAfterValue",
			`{"value":["a","b"],"modify_a":1}`, `{"p":["z"]}`,
			[]string{`modify_a:["a","b"]`}, false,
		},
		{
			"ShouldApplyAModifierBeforeAdd",
			`{"add":["b"],"modify_a":1}`, `{"p":["a"]}`,
			[]string{`modify_a:["a"]`}, false,
		},
		{
			"ShouldApplyACheckAfterTheStandardModifiers",
			`{"add":["b"],"subset_of":["b","c"],"check_a":1}`, `{"p":["a"]}`,
			[]string{`check_a:["b"]`}, false,
		},
		{
			"ShouldApplyACheckBeforeEssential",
			`{"essential":true,"check_a":1}`, `{}`,
			[]string{"check_a:absent"}, true,
		},
		{
			"ShouldApplyTheOperatorsInTheOrderOfTheOptions",
			`{"modify_a":1,"check_a":1,"modify_b":1,"check_b":1,"default":"d"}`, `{}`,
			[]string{"modify_b:absent", "modify_a:absent", `check_b:"d"`, `check_a:"d"`}, false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil

			_, err := ApplyMetadataPolicy(testMetadata(t, `{"openid_relying_party":`+tc.metadata+`}`), testPolicy(t, `{"openid_relying_party":{"p":`+tc.policy+`}}`), opts)

			if tc.err {
				require.ErrorIs(t, err, ErrInvalidMetadata)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.expected, calls)
		})
	}
}

func TestApplyMetadataPolicy(t *testing.T) {
	null := &testOperator{
		name:     "null",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return nil, true, nil
		},
	}

	pointer := &testOperator{
		name:     "pointer",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			var value *string

			return value, true, nil
		},
	}

	typed := &testOperator{
		name:     "typed",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return map[string][]int{"a": {1, 2}}, true, nil
		},
	}

	channel := &testOperator{
		name:     "channel",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return make(chan int), true, nil
		},
	}

	remove := &testOperator{
		name:     "remove",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return "ignored", false, nil
		},
	}

	refusing := &testOperator{
		name: "refusing",
		apply: func(value any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return nil, false, fmt.Errorf("the value %v is secret", value)
		},
	}

	stringer := &testOperator{
		name:     "stringer",
		modifies: true,
		apply: func(_ any, _ bool, _ json.RawMessage) (out any, outPresent bool, err error) {
			return "a  b c", true, nil
		},
	}

	opts := &Options{PolicyOperators: []PolicyOperator{null, pointer, typed, channel, remove, refusing, stringer}}

	long := strings.Repeat("é", 200)

	testCases := []struct {
		name     string
		metadata Metadata
		policy   string
		expected string
		err      string
		cause    string
	}{
		{
			"ShouldReturnEmptyMetadataForNilMetadata",
			nil, `{"openid_relying_party":{"p":{"default":"a"}}}`, `{}`, "", "",
		},
		{
			"ShouldNotCreateAnEntityType",
			testMetadata(t, `{"federation_entity":{"organization_name":"a"}}`),
			`{"openid_relying_party":{"p":{"default":"a","value":"b"},"q":{"add":["c"]}}}`,
			`{"federation_entity":{"organization_name":"a"}}`, "", "",
		},
		{
			"ShouldNotRefuseAnEssentialParameterOfAnEntityTypeWhichIsAbsent",
			testMetadata(t, `{"federation_entity":{}}`),
			`{"openid_relying_party":{"p":{"essential":true}}}`,
			`{"federation_entity":{}}`, "", "",
		},
		{
			"ShouldApplyThePolicyToAnEntityTypeWithoutParameters",
			testMetadata(t, `{"openid_relying_party":{}}`),
			`{"openid_relying_party":{"p":{"default":"a"},"q":{"essential":false},"r":{"value":null}}}`,
			`{"openid_relying_party":{"p":"a"}}`, "", "",
		},
		{
			"ShouldApplyThePolicyToAnEntityTypeWithNilParameters",
			Metadata{EntityTypeOpenIDRelyingParty: nil},
			`{"openid_relying_party":{"p":{"default":"a"}}}`,
			`{"openid_relying_party":{"p":"a"}}`, "", "",
		},
		{
			"ShouldApplyTheStandardOperatorsInTheirOrder",
			testMetadata(t, `{"openid_relying_party":{"p":["z"],"q":["c","x"]}}`),
			`{"openid_relying_party":{"p":{"value":["a","b"],"add":["b"],"subset_of":["a","b","c"],"superset_of":["a","b"],"essential":true},"q":{"add":["a"],"default":["y"],"subset_of":["a","b","c"],"superset_of":["a","c"]},"r":{"default":"d","one_of":["d","e"],"essential":true}}}`,
			`{"openid_relying_party":{"p":["a","b"],"q":["c","a"],"r":"d"}}`, "", "",
		},
		{
			"ShouldRemoveAParameterWhenTheValueIsNull",
			testMetadata(t, `{"openid_relying_party":{"p":"a","q":"b"}}`),
			`{"openid_relying_party":{"p":{"value":null}}}`,
			`{"openid_relying_party":{"q":"b"}}`, "", "",
		},
		{
			"ShouldRefuseAnOperatorWhichIsNotUnderstood",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"regexp":"^b$","essential":true}}}`, "",
			`The metadata policy operator "regexp" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not understood.`,
			"",
		},
		{
			"ShouldNormalizeAScopeWhichAnAdditionalOperatorOutputsAsAString",
			testMetadata(t, `{"openid_relying_party":{"scope":"a"}}`),
			`{"openid_relying_party":{"scope":{"stringer":true,"subset_of":["a","b"]}}}`,
			`{"openid_relying_party":{"scope":"a b"}}`, "", "",
		},
		{
			"ShouldApplyAPolicyToAParameterWithALanguageTagOnly",
			testMetadata(t, `{"openid_relying_party":{"client_name":"a","client_name#fr":"b"}}`),
			`{"openid_relying_party":{"client_name#fr":{"value":"c"}}}`,
			`{"openid_relying_party":{"client_name":"a","client_name#fr":"c"}}`, "", "",
		},
		{
			"ShouldKeepAnObjectWithANullMember",
			testMetadata(t, `{"openid_relying_party":{"jwks":{"keys":[{"x":null}]}}}`),
			`{"openid_relying_party":{"jwks":{"essential":true}}}`,
			`{"openid_relying_party":{"jwks":{"keys":[{"x":null}]}}}`, "", "",
		},
		{
			"ShouldRemoveAParameterWhichAnAdditionalOperatorRemoves",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"remove":true}}}`,
			`{"openid_relying_party":{}}`, "", "",
		},
		{
			"ShouldEncodeTheOutputOfAnAdditionalOperator",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"typed":true,"essential":true}}}`,
			`{"openid_relying_party":{"p":{"a":[1,2]}}}`, "", "",
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichOutputsNull",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"null":true}}}`, "",
			`The metadata policy operator "null" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"null",
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichOutputsANilPointer",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"pointer":true}}}`, "",
			`The metadata policy operator "pointer" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"null",
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichOutputsAValueWhichIsNotJSON",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"channel":true}}}`, "",
			`The metadata policy operator "channel" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"could not be encoded",
		},
		{
			"ShouldRefuseAnAdditionalOperatorWhichFailsWithoutTheValue",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"refusing":true}}}`, "",
			`The metadata policy operator "refusing" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"the value a is secret",
		},
		{
			"ShouldRefuseAValueWhichIsNotListed",
			testMetadata(t, `{"openid_relying_party":{"p":"secret-a"}}`),
			`{"openid_relying_party":{"p":{"one_of":["secret-b"]}}}`, "",
			`The metadata policy operator "one_of" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"'one_of'",
		},
		{
			"ShouldRefuseAParameterOfATypeTheOperatorDoesNotSupport",
			testMetadata(t, `{"openid_relying_party":{"p":{"secret":1}}}`),
			`{"openid_relying_party":{"p":{"subset_of":["a"]}}}`, "",
			`The metadata policy operator "subset_of" of the metadata parameter "p" of the Entity Type "openid_relying_party" could not be applied.`,
			"'subset_of'",
		},
		{
			"ShouldRefuseAPolicyWithAForbiddenCombination",
			testMetadata(t, `{"openid_relying_party":{"p":"a"}}`),
			`{"openid_relying_party":{"p":{"one_of":["a"],"subset_of":["a"]}}}`, "",
			`The metadata policy operator "one_of" of the metadata parameter "p" of the Entity Type "openid_relying_party" is not valid.`,
			"'subset_of'",
		},
		{
			"ShouldNotValidateThePolicyOfAnEntityTypeWhichIsAbsent",
			testMetadata(t, `{"federation_entity":{}}`),
			`{"openid_relying_party":{"p":{"one_of":["a"],"subset_of":["a"]}}}`,
			`{"federation_entity":{}}`, "", "",
		},
		{
			"ShouldRefuseAParameterWhichIsNull",
			Metadata{EntityTypeOpenIDRelyingParty: {"p": nil}},
			`{}`, "",
			`The metadata parameter "p" of the Entity Type "openid_relying_party" is null or is not a JSON value.`,
			"",
		},
		{
			"ShouldRefuseAParameterWhichIsNotAJSONValue",
			Metadata{EntityTypeOpenIDRelyingParty: {"p": []string{"secret"}}},
			`{}`, "",
			`The metadata parameter "p" of the Entity Type "openid_relying_party" is null or is not a JSON value.`,
			"",
		},
		{
			"ShouldBoundAndQuoteTheNamesOfTheEntityTypeAndTheParameter",
			Metadata{long: {}},
			`{"` + long + `":{"\u0000` + long + `":{"essential":true}}}`, "",
			`The metadata policy operator "essential" of the metadata parameter "\x00` + strings.Repeat("é", 31) + `..." of the Entity Type "` + strings.Repeat("é", 32) + `..." could not be applied.`,
			"",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := ApplyMetadataPolicy(tc.metadata, testPolicy(t, tc.policy), opts)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrInvalidMetadata)
				assert.Nil(t, resolved)
				assert.Equal(t, tc.err, testErrorDescription(t, err))
				assert.NotContains(t, testErrorDescription(t, err), "secret")

				if tc.cause != "" {
					require.Error(t, errors.Unwrap(err))
					assert.Contains(t, errors.Unwrap(err).Error(), tc.cause)
				}

				return
			}

			require.NoError(t, err)
			require.NotNil(t, resolved)
			assert.JSONEq(t, tc.expected, encodeJSON(t, resolved))
		})
	}
}

func TestApplyMetadataPolicyInputs(t *testing.T) {
	const (
		metadata = `{"openid_relying_party":{"p":["a",{"b":["c"]}],"q":{"d":["e"]},"scope":"a b"},"oauth_client":{"r":["f"]}}`
		policy   = `{"openid_relying_party":{"p":{"essential":true},"s":{"value":{"g":["h"]}},"t":{"default":["i"]},"scope":{"subset_of":"a b c"}}}`
	)

	inputMetadata, inputPolicy := testMetadata(t, metadata), testPolicy(t, policy)

	resolved, err := ApplyMetadataPolicy(inputMetadata, inputPolicy, nil)
	require.NoError(t, err)

	assert.JSONEq(t, `{"openid_relying_party":{"p":["a",{"b":["c"]}],"q":{"d":["e"]},"s":{"g":["h"]},"t":["i"],"scope":"a b"},"oauth_client":{"r":["f"]}}`, encodeJSON(t, resolved))

	for _, parameters := range resolved {
		for name := range parameters {
			scribble(parameters[name])

			parameters[name] = "scribble"
		}

		parameters["scribble"] = true
	}

	resolved["scribble"] = nil

	assert.JSONEq(t, metadata, encodeJSON(t, inputMetadata))
	assert.JSONEq(t, policy, encodeJSON(t, inputPolicy))

	again, err := ApplyMetadataPolicy(inputMetadata, inputPolicy, nil)
	require.NoError(t, err)

	assert.JSONEq(t, `{"g":["h"]}`, encodeJSON(t, again[EntityTypeOpenIDRelyingParty]["s"]))
}

func TestApplyScope(t *testing.T) {
	const absent = "absent"

	testCases := []struct {
		name       string
		entityType string
		metadata   string
		policy     string
		expected   string
		err        string
	}{
		// Section 6.1.3.1.8.
		{"ShouldKeepTheScopeValuesOfTheSubset", EntityTypeOpenIDRelyingParty, `"openid profile email"`, `{"subset_of":["openid","email"]}`, `"openid email"`, ""},
		{"ShouldKeepTheScopeValuesOfTheSubsetOfAnOAuthClient", EntityTypeOAuthClient, `"openid profile email"`, `{"subset_of":["openid","email"]}`, `"openid email"`, ""},
		{"ShouldAcceptASubsetWhichIsAString", EntityTypeOpenIDRelyingParty, `"openid profile email"`, `{"subset_of":"email openid"}`, `"openid email"`, ""},
		{"ShouldKeepAnEmptyStringWhenNoScopeValueRemains", EntityTypeOpenIDRelyingParty, `"profile address"`, `{"subset_of":["openid","email"],"essential":true}`, `""`, ""},
		{"ShouldKeepAnEmptyStringWhichIsEmpty", EntityTypeOpenIDRelyingParty, `""`, `{"subset_of":["openid"],"essential":true}`, `""`, ""},
		{"ShouldLeaveAnAbsentScopeAbsent", EntityTypeOpenIDRelyingParty, absent, `{"subset_of":["openid","email"]}`, absent, ""},
		{"ShouldRefuseAnAbsentScopeWhichIsEssential", EntityTypeOpenIDRelyingParty, absent, `{"subset_of":["openid","email"],"essential":true}`, "", `"essential"`},
		{"ShouldJoinADefaultWhichIsAnArray", EntityTypeOpenIDRelyingParty, absent, `{"default":["openid","email"]}`, `"openid email"`, ""},
		{"ShouldJoinADefaultWhichIsAString", EntityTypeOpenIDRelyingParty, absent, `{"default":"openid  email"}`, `"openid email"`, ""},
		{"ShouldJoinAValueWhichIsAString", EntityTypeOpenIDRelyingParty, `"profile"`, `{"value":"openid email","subset_of":["openid","email","profile"]}`, `"openid email"`, ""},
		{"ShouldAddScopeValuesWhichAreAbsent", EntityTypeOpenIDRelyingParty, `"openid profile"`, `{"add":"profile email"}`, `"openid profile email"`, ""},
		{"ShouldAcceptAScopeWhichContainsTheSuperset", EntityTypeOpenIDRelyingParty, `"openid profile"`, `{"superset_of":"openid"}`, `"openid profile"`, ""},
		{"ShouldRefuseAScopeWhichDoesNotContainTheSuperset", EntityTypeOpenIDRelyingParty, `"profile"`, `{"superset_of":["openid"]}`, "", `"superset_of"`},
		{"ShouldCollapseTheSpacesOfAScope", EntityTypeOpenIDRelyingParty, `" openid   email "`, `{"essential":true}`, `"openid email"`, ""},
		{"ShouldSplitAScopeWhichIsAnArray", EntityTypeOpenIDRelyingParty, `["openid profile","email"]`, `{"subset_of":["openid","email"]}`, `"openid email"`, ""},
		{"ShouldRemoveAScopeWhenTheValueIsNull", EntityTypeOpenIDRelyingParty, `"openid"`, `{"value":null}`, absent, ""},
		{"ShouldRefuseOneOfForAScope", EntityTypeOpenIDRelyingParty, `"openid"`, `{"one_of":["openid"]}`, "", `"one_of"`},
		{"ShouldRefuseAScopeWhichIsNotStrings", EntityTypeOpenIDRelyingParty, absent, `{"value":["openid",1]}`, "", `"scope"`},
		{"ShouldLeaveAScopeWhichIsNotAnArrayAsItIs", EntityTypeOpenIDRelyingParty, `{"a":1}`, `{"essential":true}`, `{"a":1}`, ""},
		{"ShouldLeaveAScopeWithoutAPolicyAsItIs", EntityTypeOpenIDRelyingParty, `" openid   email "`, ``, `" openid   email "`, ""},
		{"ShouldLeaveAScopeWithoutAnOperatorAsItIs", EntityTypeOpenIDRelyingParty, `" openid   email "`, `{}`, `" openid   email "`, ""},
		{"ShouldLeaveAScopeWhichIsAnArrayWithoutAnOperatorAsItIs", EntityTypeOpenIDRelyingParty, `["openid email"]`, `{}`, `["openid email"]`, ""},
		{"ShouldNotSplitAScopeOfAnEntityTypeWhichIsNotAClient", EntityTypeOpenIDProvider, `"openid profile email"`, `{"subset_of":["openid","email"]}`, "", `"subset_of"`},
		{"ShouldNotSplitAParameterWhichIsNotScope", EntityTypeOpenIDRelyingParty + "/scopes", `"openid profile email"`, `{"essential":true}`, `"openid profile email"`, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			entityType, parameter, _ := strings.Cut(tc.entityType, "/")

			if parameter == "" {
				parameter = "scope"
			}

			metadata := Metadata{entityType: {}}

			if tc.metadata != absent {
				metadata = testMetadata(t, `{"`+entityType+`":{"`+parameter+`":`+tc.metadata+`}}`)
			}

			policy := MetadataPolicy{}

			if tc.policy != "" {
				policy = testPolicy(t, `{"`+entityType+`":{"`+parameter+`":`+tc.policy+`}}`)
			}

			resolved, err := ApplyMetadataPolicy(metadata, policy, nil)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrInvalidMetadata)
				assert.Contains(t, testErrorDescription(t, err), tc.err)

				return
			}

			require.NoError(t, err)

			value, present := resolved[entityType][parameter]

			if tc.expected == absent {
				assert.False(t, present)

				return
			}

			require.True(t, present)
			assert.JSONEq(t, tc.expected, encodeJSON(t, value))
		})
	}
}

func TestApplyLeavesOtherTypesAlone(t *testing.T) {
	metadata := testMetadata(t, `{"openid_relying_party":{"subject_type":"public","contacts":["a"]},"oauth_client":{"subject_type":"public","contacts":["a"]}}`)

	policy := testPolicy(t, `{"openid_relying_party":{"subject_type":{"value":"pairwise"},"contacts":{"add":["b"]},"grant_types":{"default":["authorization_code"]}}}`)

	resolved, err := ApplyMetadataPolicy(metadata, policy, nil)
	require.NoError(t, err)

	assert.JSONEq(t, `{"subject_type":"pairwise","contacts":["a","b"],"grant_types":["authorization_code"]}`, encodeJSON(t, resolved[EntityTypeOpenIDRelyingParty]))
	assert.JSONEq(t, `{"subject_type":"public","contacts":["a"]}`, encodeJSON(t, resolved[EntityTypeOAuthClient]))
}

func TestApplySuperiorMetadata(t *testing.T) {
	testCases := []struct {
		name     string
		subject  Metadata
		superior Metadata
		expected string
		err      string
	}{
		// Section 3.1.1.
		{
			"ShouldOverrideAndAddTheParametersOfTheSuperior",
			testMetadata(t, `{"openid_relying_party":{"a":"subject","b":["subject"]}}`),
			testMetadata(t, `{"openid_relying_party":{"a":"superior","c":{"d":["superior"]}}}`),
			`{"openid_relying_party":{"a":"superior","b":["subject"],"c":{"d":["superior"]}}}`, "",
		},
		{
			"ShouldIgnoreAnEntityTypeTheSubjectDoesNotDeclare",
			testMetadata(t, `{"openid_relying_party":{"a":"subject"}}`),
			testMetadata(t, `{"oauth_client":{"a":"superior"},"federation_entity":{}}`),
			`{"openid_relying_party":{"a":"subject"}}`, "",
		},
		{
			"ShouldSupplyTheParametersOfAnEntityTypeWhichIsEmpty",
			Metadata{EntityTypeOpenIDRelyingParty: nil, EntityTypeFederationEntity: {}},
			testMetadata(t, `{"openid_relying_party":{"a":"superior"}}`),
			`{"openid_relying_party":{"a":"superior"},"federation_entity":{}}`, "",
		},
		{
			"ShouldCopyTheSubjectWhenTheSuperiorHasNoMetadata",
			testMetadata(t, `{"openid_relying_party":{"a":"subject"}}`),
			nil,
			`{"openid_relying_party":{"a":"subject"}}`, "",
		},
		{
			"ShouldReturnEmptyMetadataWhenTheSubjectHasNoMetadata",
			nil,
			testMetadata(t, `{"openid_relying_party":{"a":"superior"}}`),
			`{}`, "",
		},
		{
			"ShouldRefuseAParameterOfTheSuperiorWhichIsNull",
			testMetadata(t, `{"openid_relying_party":{"a":"subject"}}`),
			Metadata{EntityTypeOpenIDRelyingParty: {"a": nil}},
			"", `the metadata parameter "a" of the Entity Type "openid_relying_party"`,
		},
		{
			"ShouldRefuseAParameterOfTheSubjectWhichIsNull",
			Metadata{EntityTypeOpenIDRelyingParty: {"a": nil}},
			nil,
			"", `the metadata parameter "a" of the Entity Type "openid_relying_party"`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := applySuperiorMetadata(tc.subject, tc.superior)

			if tc.err != "" {
				require.Error(t, err)
				assert.Nil(t, metadata)
				assert.Contains(t, err.Error(), tc.err)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, metadata)
			assert.JSONEq(t, tc.expected, encodeJSON(t, metadata))
		})
	}

	subject := testMetadata(t, `{"openid_relying_party":{"a":["subject"]}}`)
	superior := testMetadata(t, `{"openid_relying_party":{"b":{"c":["superior"]}}}`)

	metadata, err := applySuperiorMetadata(subject, superior)
	require.NoError(t, err)

	scribble(metadata[EntityTypeOpenIDRelyingParty])

	assert.JSONEq(t, `{"openid_relying_party":{"a":["subject"]}}`, encodeJSON(t, subject))
	assert.JSONEq(t, `{"openid_relying_party":{"b":{"c":["superior"]}}}`, encodeJSON(t, superior))
}

const (
	testLeaf         = "https://rp.example.org"
	testIntermediate = "https://org.example.org"
	testAnchor       = "https://ta.example.org"
)

type testOperator struct {
	name     string
	modifies bool
	combine  func(operators map[string]json.RawMessage) (err error)
	merge    func(superior, subordinate json.RawMessage) (merged json.RawMessage, err error)
	apply    func(value any, present bool, operator json.RawMessage) (out any, outPresent bool, err error)
}

func (o *testOperator) Name() (name string) {
	return o.name
}

func (o *testOperator) Modifies() (modifies bool) {
	return o.modifies
}

func (o *testOperator) Combine(operators map[string]json.RawMessage) (err error) {
	if o.combine == nil {
		return nil
	}

	return o.combine(operators)
}

func (o *testOperator) Merge(superior, subordinate json.RawMessage) (merged json.RawMessage, err error) {
	return o.merge(superior, subordinate)
}

func (o *testOperator) Apply(value any, present bool, operator json.RawMessage) (out any, outPresent bool, err error) {
	return o.apply(value, present, operator)
}

func testChain(t *testing.T, intermediate, anchor string, intermediateCritical, anchorCritical []string) (chain []*EntityStatement) {
	t.Helper()

	chain = []*EntityStatement{
		{Issuer: testLeaf, Subject: testLeaf},
		{Issuer: testIntermediate, Subject: testLeaf, MetadataPolicyCrit: intermediateCritical},
		{Issuer: testAnchor, Subject: testIntermediate, MetadataPolicyCrit: anchorCritical},
		{Issuer: testAnchor, Subject: testAnchor},
	}

	if intermediate != "" {
		chain[1].MetadataPolicy = testPolicy(t, intermediate)
	}

	if anchor != "" {
		chain[2].MetadataPolicy = testPolicy(t, anchor)
	}

	return chain
}

func testPolicy(t *testing.T, raw string) (policy MetadataPolicy) {
	t.Helper()

	policy, err := decodeMetadataPolicy(json.RawMessage(raw))

	require.NoError(t, err)

	return policy
}

func testMetadata(t *testing.T, raw string) (metadata Metadata) {
	t.Helper()

	metadata, err := decodeMetadata(json.RawMessage(raw))

	require.NoError(t, err)

	return metadata
}

func testFile(t *testing.T, figure int) (content string) {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", fmt.Sprintf("policy_figure%d.json", figure)))

	require.NoError(t, err)

	return string(raw)
}

func testFigure(t *testing.T, figure int) (object map[string]json.RawMessage) {
	t.Helper()

	object, err := decodeObject([]byte(testFile(t, figure)))

	require.NoError(t, err)

	return object
}
