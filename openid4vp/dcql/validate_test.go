// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/token/claimspath"
)

func TestValidate(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldFailCredentialsAbsent", `{}`},
		{"ShouldFailCredentialsEmpty", `{"credentials":[]}`},
		{"ShouldFailIDEmpty", fmt.Sprintf(testQueryTemplate, `{"id":"","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}`)},
		{"ShouldFailIDCharset", fmt.Sprintf(testQueryTemplate, `{"id":"a.b","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}`)},
		{"ShouldFailIDDuplicate", fmt.Sprintf(testQueryTemplate, credential("")+","+credential(""))},
		{"ShouldFailFormatAbsent", fmt.Sprintf(testQueryTemplate, `{"id":"pid","meta":{"vct_values":["urn:pid"]}}`)},
		{"ShouldFailFormatUnregistered", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}`)},
		{"ShouldFailMetaAbsent", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt"}`)},
		{"ShouldFailMetaNull", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":null}`)},
		{"ShouldFailVCTValuesAbsent", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":{}}`)},
		{"ShouldFailVCTValuesEmpty", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":[]}}`)},
		{"ShouldFailVCTValuesNonString", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":[1]}}`)},
		{"ShouldFailVCTValuesEmptyString", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":[""]}}`)},
		{"ShouldFailVCTValuesNotArray", fmt.Sprintf(testQueryTemplate, `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":"urn:pid"}}`)},
		{"ShouldFailTrustedAuthoritiesEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[]`))},
		{"ShouldFailTrustedAuthorityTypeAbsent", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"values":["s9tIpPmhxdiuNkHMEWNpYim8S8Y"]}]`))},
		{"ShouldFailTrustedAuthorityValuesEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki","values":[]}]`))},
		{"ShouldFailTrustedAuthorityValuesAbsent", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki"}]`))},
		{"ShouldFailAKINotBase64URL", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki","values":["not base64url!"]}]`))},
		{"ShouldFailAKIPadded", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki","values":["AQI="]}]`))},
		{"ShouldFailAKIEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki","values":[""]}]`))},
		{"ShouldFailClaimsEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[]`))},
		{"ShouldFailClaimPathAbsent", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a"}]`))},
		{"ShouldFailClaimPathEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":[]}]`))},
		{"ShouldFailClaimPathFraction", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":[1.5]}]`))},
		{"ShouldFailClaimPathDuplicate", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a",0]},{"path":["a",0]}]`))},
		{"ShouldFailClaimValuesEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[]}]`))},
		{"ShouldFailClaimValuesFraction", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[1.5]}]`))},
		{"ShouldFailClaimValuesExponent", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[1e3]}]`))},
		{"ShouldFailClaimValuesObject", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[{}]}]`))},
		{"ShouldFailClaimValuesNull", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[null]}]`))},
		{"ShouldFailClaimIDCharset", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a b","path":["a"]}]`))},
		{"ShouldFailClaimSetsWithoutClaims", fmt.Sprintf(testQueryTemplate, credential(`,"claim_sets":[["a"]]`))},
		{"ShouldFailClaimSetsEmpty", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]}],"claim_sets":[]`))},
		{"ShouldFailClaimSetsEmptyOption", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]}],"claim_sets":[[]]`))},
		{"ShouldFailClaimSetsUnknownID", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]}],"claim_sets":[["b"]]`))},
		{"ShouldFailClaimIDAbsentWithClaimSets", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]},{"path":["b"]}],"claim_sets":[["a"]]`))},
		{"ShouldFailClaimIDDuplicate", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]},{"id":"a","path":["b"]}]`))},
		{"ShouldFailCredentialSetsEmpty", `{"credentials":[` + credential("") + `],"credential_sets":[]}`},
		{"ShouldFailOptionsAbsent", `{"credentials":[` + credential("") + `],"credential_sets":[{}]}`},
		{"ShouldFailOptionsEmpty", `{"credentials":[` + credential("") + `],"credential_sets":[{"options":[]}]}`},
		{"ShouldFailOptionsEmptyOption", `{"credentials":[` + credential("") + `],"credential_sets":[{"options":[[]]}]}`},
		{"ShouldFailOptionsUnknownID", `{"credentials":[` + credential("") + `],"credential_sets":[{"options":[["other"]]}]}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			query, err := Parse([]byte(tc.have))

			assert.ErrorIs(t, err, ErrInvalidQuery)
			assert.Nil(t, query)
		})
	}
}

func TestValidate_Valid(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldAcceptMinimal", fmt.Sprintf(testQueryTemplate, credential(""))},
		{"ShouldAcceptUnknownAuthorityType", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"etsi_tl","values":["https://lotl.example.com"]}]`))},
		{"ShouldAcceptAKI", fmt.Sprintf(testQueryTemplate, credential(`,"trusted_authorities":[{"type":"aki","values":["s9tIpPmhxdiuNkHMEWNpYim8S8Y"]}]`))},
		{"ShouldAcceptIntegerValues", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a"],"values":[-1,0,123456789012345678901234567890]}]`))},
		{"ShouldAcceptDistinctPaths", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"path":["a",0]},{"path":["a",null]},{"path":["a","0"]}]`))},
		{"ShouldAcceptClaimIDAbsentWithoutClaimSets", fmt.Sprintf(testQueryTemplate, credential(`,"claims":[{"id":"a","path":["a"]},{"path":["b"]}]`))},
		{"ShouldAcceptRequiredFalse", `{"credentials":[` + credential("") + `],"credential_sets":[{"options":[["pid"]],"required":false}]}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			query, err := Parse([]byte(tc.have))

			require.NoError(t, err)
			assert.NotNil(t, query)
		})
	}
}

func TestValidate_Formats(t *testing.T) {
	query := &Query{Credentials: []CredentialQuery{{ID: "mdl", Format: "mso_mdoc", Meta: map[string]any{}}}}

	assert.ErrorIs(t, query.Validate(), ErrInvalidQuery)
	assert.NoError(t, query.Validate(&testFormat{identifier: "mso_mdoc"}))
	assert.ErrorIs(t, query.Validate(&testFormat{identifier: "mso_mdoc", err: errors.New("bad meta")}), ErrInvalidQuery)
}

func TestValidate_MixedFormats(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(testFixtures, "mixed", "appendix-d-multiple.json"))
	require.NoError(t, err)

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	var query *Query

	require.NoError(t, decoder.Decode(&query))

	mdoc := &testFormat{identifier: "mso_mdoc"}

	parsed, errParse := Parse(data)
	errDefault := query.Validate()
	errMixed := query.Validate(SDJWTVC, mdoc)

	query.CredentialSets = []CredentialSetQuery{{Options: [][]string{{"pid", "mdl"}, {"pid"}}}}
	errSets := query.Validate(SDJWTVC, mdoc)

	query.CredentialSets = []CredentialSetQuery{{Options: [][]string{{"mdl", "other"}}}}
	errUnknown := query.Validate(SDJWTVC, mdoc)

	assert.Nil(t, parsed)
	assert.ErrorIs(t, errParse, ErrInvalidQuery)
	assert.ErrorIs(t, errDefault, ErrInvalidQuery)
	assert.NoError(t, errMixed)
	assert.NoError(t, errSets)
	assert.ErrorIs(t, errUnknown, ErrInvalidQuery)
}

func TestValidate_GoValues(t *testing.T) {
	query := &Query{Credentials: []CredentialQuery{{
		ID:     "pid",
		Format: FormatSDJWTVC,
		Meta:   map[string]any{MetaVCTValues: []string{testVCT}},
		Claims: []ClaimsQuery{{Path: claimspath.Pointer{claimspath.Key("a")}}},
	}}}

	var nilQuery *Query

	assert.NoError(t, query.Validate())
	assert.ErrorIs(t, nilQuery.Validate(), ErrInvalidQuery)
}

func credential(extra string) string {
	return fmt.Sprintf(testCredentialQueryTemplate, extra)
}

type testFormat struct {
	identifier string
	err        error
}

func (f *testFormat) Identifier() string {
	return f.identifier
}

func (f *testFormat) ValidateMeta(_ map[string]any) error {
	return f.err
}

func (f *testFormat) MatchMeta(_ context.Context, _ map[string]any, _ *Credential, _ *MatchOptions) error {
	return f.err
}
