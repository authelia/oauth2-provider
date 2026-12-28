// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse_Examples(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(testFixtures, "*.json"))

	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)

			require.NoError(t, err)

			query, err := Parse(data)

			require.NoError(t, err)
			require.NotNil(t, query)
			assert.NotEmpty(t, query.Credentials)

			for _, credential := range query.Credentials {
				assert.Equal(t, FormatSDJWTVC, credential.Format)
			}
		})
	}
}

func TestParse_UnknownProperties(t *testing.T) {
	query, err := Parse([]byte(`{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"future":{"a":1}}],"extension":true}`))

	require.NoError(t, err)
	require.Len(t, query.Credentials, 1)
	assert.Equal(t, "pid", query.Credentials[0].ID)
}

func TestParse_ExactPropertyNames(t *testing.T) {
	query, err := Parse([]byte(`{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"REQUIRE_CRYPTOGRAPHIC_HOLDER_BINDING":false,"Multiple":true,"ID":"other","Claims":[{"path":null}]}],"Credential_Sets":null}`))

	require.NoError(t, err)
	require.Len(t, query.Credentials, 1)
	assert.Equal(t, "pid", query.Credentials[0].ID)
	assert.True(t, query.Credentials[0].HolderBindingRequired())
	assert.False(t, query.Credentials[0].Multiple)
	assert.Nil(t, query.Credentials[0].Claims)
	assert.Nil(t, query.CredentialSets)
}

func TestParse_ValuesNumbers(t *testing.T) {
	query, err := Parse([]byte(`{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"path":["age"],"values":[34,"x",true]}]}]}`))

	require.NoError(t, err)
	assert.Equal(t, []any{json.Number("34"), "x", true}, query.Credentials[0].Claims[0].Values)
}

func TestParse_Errors(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldFailNotJSON", `{`},
		{"ShouldFailNotObject", `[]`},
		{"ShouldFailNull", `null`},
		{"ShouldFailTrailingData", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]} {}`},
		{"ShouldFailTrailingBrace", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]} }`},
		{"ShouldFailWrongType", `{"credentials":{}}`},
		{"ShouldFailRepeatedCredentials", `{"credentials":[],"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]}`},
		{"ShouldFailRepeatedID", `{"credentials":[{"id":"a","id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]}`},
		{"ShouldFailRepeatedMetaMember", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:a"],"vct_values":["urn:pid"]}}]}`},
		{"ShouldFailNullCredentials", `{"credentials":null}`},
		{"ShouldFailNullCredentialSets", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}],"credential_sets":null}`},
		{"ShouldFailNullCredentialQuery", `{"credentials":[null]}`},
		{"ShouldFailNullID", `{"credentials":[{"id":null,"format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]}`},
		{"ShouldFailNullFormat", `{"credentials":[{"id":"pid","format":null,"meta":{"vct_values":["urn:pid"]}}]}`},
		{"ShouldFailNullMultiple", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"multiple":null}]}`},
		{"ShouldFailNullMeta", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":null}]}`},
		{"ShouldFailNullTrustedAuthorities", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"trusted_authorities":null}]}`},
		{"ShouldFailNullTrustedAuthorityType", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"trusted_authorities":[{"type":null,"values":["a"]}]}]}`},
		{"ShouldFailNullTrustedAuthorityValues", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"trusted_authorities":[{"type":"aki","values":null}]}]}`},
		{"ShouldFailNullRequireCryptographicHolderBinding", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"require_cryptographic_holder_binding":null}]}`},
		{"ShouldFailNullClaims", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":null}]}`},
		{"ShouldFailNullClaimsQuery", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[null]}]}`},
		{"ShouldFailNullClaimID", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"id":null,"path":["a"]}]}]}`},
		{"ShouldFailNullClaimPath", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"path":null}]}]}`},
		{"ShouldFailNullClaimValues", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"path":["a"],"values":null}]}]}`},
		{"ShouldFailNullClaimSets", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"id":"a","path":["a"]}],"claim_sets":null}]}`},
		{"ShouldFailNullCredentialSetOptions", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}],"credential_sets":[{"options":null}]}`},
		{"ShouldFailNullCredentialSetRequired", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}],"credential_sets":[{"options":[["pid"]],"required":null}]}`},
		{"ShouldFailEmptyClaimID", `{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]},"claims":[{"id":"","path":["a"]}]}]}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			query, err := Parse([]byte(tc.have))

			assert.ErrorIs(t, err, ErrInvalidQuery)
			assert.Nil(t, query)
		})
	}
}

func TestCredentialQuery_HolderBindingRequired(t *testing.T) {
	required, notRequired := true, false

	assert.True(t, (&CredentialQuery{}).HolderBindingRequired())
	assert.True(t, (&CredentialQuery{RequireCryptographicHolderBinding: &required}).HolderBindingRequired())
	assert.False(t, (&CredentialQuery{RequireCryptographicHolderBinding: &notRequired}).HolderBindingRequired())
}
