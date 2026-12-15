// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeConstraints(t *testing.T) {
	number := func(n int) *int { return &n }
	list := func(values ...string) *[]string {
		values = append([]string{}, values...)

		return &values
	}

	testCases := []struct {
		name     string
		raw      string
		expected *Constraints
		err      string
	}{
		{"ShouldDecodeFigure15", `{"max_path_length":2,"naming_constraints":{"permitted":[".example.com"],"excluded":["east.example.com"]},"allowed_entity_types":["openid_provider","openid_relying_party"]}`, &Constraints{
			MaxPathLength:      number(2),
			NamingConstraints:  &NamingConstraints{Permitted: []string{".example.com"}, Excluded: []string{"east.example.com"}},
			AllowedEntityTypes: list("openid_provider", "openid_relying_party"),
		}, ""},
		{"ShouldDecodeNoConstraint", `{}`, &Constraints{}, ""},
		{"ShouldDecodeAMaxPathLengthOfZero", `{"max_path_length":0}`, &Constraints{MaxPathLength: number(0)}, ""},
		{"ShouldDecodeEmptyAllowedEntityTypes", `{"allowed_entity_types":[]}`, &Constraints{AllowedEntityTypes: list()}, ""},
		{"ShouldDecodeNamingConstraintsWithOneMember", `{"naming_constraints":{"excluded":[]}}`, &Constraints{NamingConstraints: &NamingConstraints{Excluded: []string{}}}, ""},
		{"ShouldDecodeNamesInAnyCase", `{"naming_constraints":{"permitted":[".Example.COM"],"excluded":["xn--bcher-kva.example.com","_a.example.com"]}}`, &Constraints{NamingConstraints: &NamingConstraints{Permitted: []string{".Example.COM"}, Excluded: []string{"xn--bcher-kva.example.com", "_a.example.com"}}}, ""},
		{"ShouldDecodeNamesWithOneTrailingPeriod", `{"naming_constraints":{"permitted":[".example.com."],"excluded":["east.example.com."]}}`, &Constraints{NamingConstraints: &NamingConstraints{Permitted: []string{".example.com."}, Excluded: []string{"east.example.com."}}}, ""},
		{"ShouldDecodeNamesWithOneLabel", `{"naming_constraints":{"permitted":[".se"],"excluded":["se"]}}`, &Constraints{NamingConstraints: &NamingConstraints{Permitted: []string{".se"}, Excluded: []string{"se"}}}, ""},
		{"ShouldIgnoreAnUnknownConstraint", `{"max_path_length":1,"other":{"a":null},"MAX_PATH_LENGTH":-1}`, &Constraints{MaxPathLength: number(1)}, ""},
		{"ShouldIgnoreAnUnknownNamingConstraint", `{"naming_constraints":{"other":1}}`, &Constraints{NamingConstraints: &NamingConstraints{}}, ""},
		{"ShouldIgnoreANamingConstraintNamedInAnotherCase", `{"naming_constraints":{"Permitted":[".example.com"]}}`, &Constraints{NamingConstraints: &NamingConstraints{}}, ""},

		{"ShouldRefuseNull", `null`, nil, "JSON object"},
		{"ShouldRefuseAnArray", `[]`, nil, "JSON object"},
		{"ShouldRefuseANegativeMaxPathLength", `{"max_path_length":-1}`, nil, "'max_path_length'"},
		{"ShouldRefuseAFractionalMaxPathLength", `{"max_path_length":1.5}`, nil, "'max_path_length'"},
		{"ShouldRefuseAMaxPathLengthWithAFraction", `{"max_path_length":1.0}`, nil, "'max_path_length'"},
		{"ShouldRefuseAMaxPathLengthWithAnExponent", `{"max_path_length":1e1}`, nil, "'max_path_length'"},
		{"ShouldRefuseAMaxPathLengthBeyondTheRange", `{"max_path_length":99999999999999999999}`, nil, "'max_path_length'"},
		{"ShouldRefuseAMaxPathLengthWhichIsAString", `{"max_path_length":"1"}`, nil, "'max_path_length'"},
		{"ShouldRefuseAMaxPathLengthNull", `{"max_path_length":null}`, nil, "'max_path_length'"},
		{"ShouldRefuseNamingConstraintsNull", `{"naming_constraints":null}`, nil, "'naming_constraints'"},
		{"ShouldRefuseNamingConstraintsWhichIsNotAnObject", `{"naming_constraints":[".example.com"]}`, nil, "'naming_constraints'"},
		{"ShouldRefusePermittedWhichIsNotAnArray", `{"naming_constraints":{"permitted":".example.com"}}`, nil, "'naming_constraints'"},
		{"ShouldRefusePermittedNull", `{"naming_constraints":{"permitted":null}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseExcludedWithAnElementWhichIsNotAString", `{"naming_constraints":{"excluded":[1]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseExcludedWithAnEmptyName", `{"naming_constraints":{"excluded":[""]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAPermittedNameWhichIsAURL", `{"naming_constraints":{"permitted":["https://host.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsAURL", `{"naming_constraints":{"excluded":["https://host.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithAPort", `{"naming_constraints":{"excluded":["host.example.com:443"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithAWildcard", `{"naming_constraints":{"excluded":["*.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithAPath", `{"naming_constraints":{"excluded":["host.example.com/"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithTwoLeadingPeriods", `{"naming_constraints":{"excluded":["..example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithAnEmptyLabel", `{"naming_constraints":{"excluded":["host..example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithTwoTrailingPeriods", `{"naming_constraints":{"excluded":["host.example.com.."]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsTwoPeriods", `{"naming_constraints":{"excluded":[".."]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsAPeriod", `{"naming_constraints":{"excluded":["."]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithUserinfo", `{"naming_constraints":{"excluded":["user@host.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithPercentEncoding", `{"naming_constraints":{"excluded":["host%2Eexample.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsNotASCII", `{"naming_constraints":{"excluded":["b\u00fccher.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithASpace", `{"naming_constraints":{"excluded":[" host.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsAnIPv4Address", `{"naming_constraints":{"excluded":["192.0.2.1"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWhichIsAnIPv6Address", `{"naming_constraints":{"excluded":["[2001:db8::1]"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithALabelWhichStartsWithAHyphen", `{"naming_constraints":{"excluded":["-host.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameWithALabelBeyondTheLimit", `{"naming_constraints":{"excluded":["` + strings.Repeat("a", 64) + `.example.com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAnExcludedNameBeyondTheLimit", `{"naming_constraints":{"excluded":["` + strings.Repeat("a.", 126) + `com"]}}`, nil, "'naming_constraints'"},
		{"ShouldRefuseAllowedEntityTypesWithFederationEntity", `{"allowed_entity_types":["openid_provider","federation_entity"]}`, nil, "'allowed_entity_types'"},
		{"ShouldRefuseAllowedEntityTypesNull", `{"allowed_entity_types":null}`, nil, "'allowed_entity_types'"},
		{"ShouldRefuseAllowedEntityTypesWhichIsNotAnArray", `{"allowed_entity_types":"openid_provider"}`, nil, "'allowed_entity_types'"},
		{"ShouldRefuseAllowedEntityTypesWithAnElementWhichIsNotAString", `{"allowed_entity_types":[null]}`, nil, "'allowed_entity_types'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			constraints, err := decodeConstraints(json.RawMessage(tc.raw))

			if tc.err != "" {
				assert.Nil(t, constraints)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, constraints)
		})
	}
}

func TestMaxPathLength(t *testing.T) {
	const (
		none     = `{}`
		negative = `{"max_path_length":-1}`
	)

	// Section 6.2.1: the Trust Chain of four Entity Statements, in which I1, I2 and the TA issue the Subordinate
	// Statements about the LE, I1 and I2.
	testCases := []struct {
		name   string
		i1     string
		i2     string
		ta     string
		setter string
	}{
		{"ShouldPassTheTrustAnchorWithTwo", none, none, `{"max_path_length":2}`, ""},
		{"ShouldPassTheTrustAnchorWithMoreThanTwo", none, none, `{"max_path_length":3}`, ""},
		{"ShouldPassTheTrustAnchorWithTwoAndTheSecondIntermediateWithOne", none, `{"max_path_length":1}`, `{"max_path_length":2}`, ""},
		{"ShouldPassTheFirstIntermediateWithZeroAlone", `{"max_path_length":0}`, none, none, ""},
		{"ShouldPassNoConstraint", none, none, none, ""},
		{"ShouldFailTheTrustAnchorWithOne", none, none, `{"max_path_length":1}`, "TA"},
		{"ShouldFailTheTrustAnchorWithZero", none, none, `{"max_path_length":0}`, "TA"},
		{"ShouldFailTheSecondIntermediateWithZero", none, `{"max_path_length":0}`, `{"max_path_length":2}`, "I2"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setters := []struct {
				name string
				raw  string
			}{{"I1", tc.i1}, {"I2", tc.i2}, {"TA", tc.ta}}

			failed := ""

			for intermediatesBelow, setter := range setters {
				constraints, err := decodeConstraints(json.RawMessage(setter.raw))
				require.NoError(t, err)

				if err = constraints.check(intermediatesBelow, nil); err != nil {
					assert.Contains(t, err.Error(), "'max_path_length'")

					failed += setter.name
				}
			}

			assert.Equal(t, tc.setter, failed)
		})
	}

	t.Run("ShouldRefuseANegativeValue", func(t *testing.T) {
		constraints, err := decodeConstraints(json.RawMessage(negative))

		assert.Nil(t, constraints)
		assert.ErrorContains(t, err, "'max_path_length'")
	})

	t.Run("ShouldFailANegativeValueWhichWasNotDecoded", func(t *testing.T) {
		length := -1

		assert.ErrorContains(t, (&Constraints{MaxPathLength: &length}).check(0, nil), "'max_path_length'")
	})

	t.Run("ShouldPassWithoutConstraints", func(t *testing.T) {
		var constraints *Constraints

		assert.NoError(t, constraints.check(100, []string{"192.0.2.1", ""}))
		assert.NoError(t, (&Constraints{}).check(100, []string{"192.0.2.1", ""}))
	})
}

func TestNamingConstraints(t *testing.T) {
	const (
		domain         = `{"permitted":[".example.com"]}`
		host           = `{"permitted":["host.example.com"]}`
		figure15       = `{"permitted":[".example.com"],"excluded":["east.example.com"]}`
		excludedDomain = `{"excluded":[".example.com"]}`
		excludedHost   = `{"excluded":["east.example.com"]}`
		reason         = "'naming_constraints'"
		excluded       = "excludes"
		permitted      = "does not permit"
		qualified      = "fully qualified domain name"
	)

	testCases := []struct {
		name   string
		naming string
		hosts  []string
		err    string
	}{
		{"ShouldPermitAHostInTheDomain", domain, []string{"host.example.com"}, ""},
		{"ShouldPermitAHostWithTwoLabelsInTheDomain", domain, []string{"my.host.example.com"}, ""},
		{"ShouldNotPermitTheDomainItself", domain, []string{"example.com"}, permitted},
		{"ShouldNotPermitAHostWhichOnlyEndsWithTheDomainName", domain, []string{"badexample.com"}, permitted},
		{"ShouldNotPermitAHostWhichHasTheDomainInTheMiddle", domain, []string{"host.example.com.example.org"}, permitted},
		{"ShouldPermitTheHost", host, []string{"host.example.com"}, ""},
		{"ShouldNotPermitAHostBelowTheHost", host, []string{"my.host.example.com"}, permitted},
		{"ShouldNotPermitAHostBesideTheHost", host, []string{"other.example.com"}, permitted},
		{"ShouldNotPermitAHostWhichOnlyEndsWithTheHost", host, []string{"myhost.example.com"}, permitted},
		{"ShouldPermitAHostOfAnyPermittedName", `{"permitted":["host.example.org",".example.com"]}`, []string{"host.example.org", "a.example.com"}, ""},
		{"ShouldLetExcludedWinOverPermitted", figure15, []string{"east.example.com"}, excluded},
		{"ShouldLetExcludedWinOverPermittedInTheOtherOrder", `{"excluded":["east.example.com"],"permitted":[".example.com"]}`, []string{"east.example.com"}, excluded},
		{"ShouldLetExcludedWinOverThePermittedHostItself", `{"permitted":["east.example.com"],"excluded":["east.example.com"]}`, []string{"east.example.com"}, excluded},
		{"ShouldPermitAHostBesideTheExcludedHost", figure15, []string{"west.example.com"}, ""},
		{"ShouldPermitAHostBelowTheExcludedHost", figure15, []string{"a.east.example.com"}, ""},
		{"ShouldExcludeAHostInTheExcludedDomain", excludedDomain, []string{"a.b.example.com"}, excluded},
		{"ShouldNotExcludeTheExcludedDomainItself", excludedDomain, []string{"example.com"}, ""},
		{"ShouldPassAHostWhichIsNotExcludedWithoutPermitted", excludedHost, []string{"west.example.com", "example.org"}, ""},
		{"ShouldCheckEveryHost", figure15, []string{"a.example.com", "b.example.com", "east.example.com"}, excluded},
		{"ShouldCheckEveryHostAgainstPermitted", domain, []string{"a.example.com", "a.example.org", "b.example.com"}, permitted},
		{"ShouldPassNoHosts", figure15, nil, ""},
		{"ShouldPermitNothingWithEmptyPermitted", `{"permitted":[]}`, []string{"host.example.com"}, permitted},
		{"ShouldPassAnythingWithEmptyExcluded", `{"excluded":[]}`, []string{"host.example.com"}, ""},
		{"ShouldPassAnythingWithNoMembers", `{}`, []string{"host.example.com", "192.0.2.1"}, ""},

		{"ShouldCompareTheHostWithoutCase", figure15, []string{"EAST.Example.COM"}, excluded},
		{"ShouldCompareThePermittedHostWithoutCase", figure15, []string{"West.EXAMPLE.com"}, ""},
		{"ShouldCompareTheExcludedNameWithoutCase", `{"excluded":["East.EXAMPLE.com"]}`, []string{"east.example.com"}, excluded},
		{"ShouldCompareThePermittedNameWithoutCase", `{"permitted":[".EXAMPLE.Com"]}`, []string{"host.example.com"}, ""},
		{"ShouldExcludeAHostWithATrailingPeriod", excludedHost, []string{"east.example.com."}, excluded},
		{"ShouldExcludeAHostWithATrailingPeriodInTheDomain", excludedDomain, []string{"a.example.com."}, excluded},
		{"ShouldPermitAHostWithATrailingPeriod", domain, []string{"host.example.com."}, ""},
		{"ShouldNotPermitTheDomainItselfWithATrailingPeriod", domain, []string{"example.com."}, permitted},
		{"ShouldExcludeAHostWithAPort", excludedHost, []string{"east.example.com:8443"}, excluded},
		{"ShouldExcludeAHostWithAnEmptyPort", excludedHost, []string{"east.example.com:"}, excluded},
		{"ShouldExcludeAHostWithATrailingPeriodAndAPort", excludedHost, []string{"east.example.com.:8443"}, excluded},
		{"ShouldPermitAHostWithAPort", domain, []string{"host.example.com:8443"}, ""},
		{"ShouldExcludeAPunycodeHost", `{"excluded":["xn--bcher-kva.example.com"]}`, []string{"XN--Bcher-KVA.example.com"}, excluded},
		{"ShouldPermitAHostWithAnUnderscore", domain, []string{"credential_issuer.example.com"}, ""},

		{"ShouldExcludeAHostByANameWithATrailingPeriod", `{"excluded":["East.example.com."]}`, []string{"east.example.com"}, excluded},
		{"ShouldExcludeAHostWithATrailingPeriodByANameWithATrailingPeriod", `{"excluded":["east.example.com."]}`, []string{"east.example.com."}, excluded},
		{"ShouldExcludeAHostByADomainWithATrailingPeriod", `{"excluded":[".example.com."]}`, []string{"a.example.com"}, excluded},
		{"ShouldPermitAHostByADomainWithATrailingPeriod", `{"permitted":[".Example.com."]}`, []string{"host.example.com", "my.host.example.com."}, ""},
		{"ShouldNotPermitTheDomainItselfByADomainWithATrailingPeriod", `{"permitted":[".example.com."]}`, []string{"example.com"}, permitted},
		{"ShouldPermitAHostInADomainOfOneLabel", `{"permitted":[".se"]}`, []string{"umu.se", "op.umu.se"}, ""},

		{"ShouldFailAHostOfOneLabel", excludedHost, []string{"east"}, qualified},
		{"ShouldFailAHostOfOneLabelWithATrailingPeriod", excludedHost, []string{"east."}, qualified},
		{"ShouldFailAHostOfOneLabelWithAPort", excludedHost, []string{"localhost:8443"}, qualified},
		{"ShouldFailAHostOfOneLabelWhichIsPermitted", `{"permitted":["east"]}`, []string{"east"}, qualified},
		{"ShouldFailAHostWithTwoTrailingPeriods", excludedHost, []string{"east.example.com.."}, qualified},
		{"ShouldFailAHostWithAnEmptyLabel", excludedHost, []string{"east..example.com"}, qualified},
		{"ShouldFailAHostWithUserinfo", excludedHost, []string{"user@east.example.com"}, qualified},
		{"ShouldFailAHostWithPercentEncoding", excludedHost, []string{"east%2Eexample.com"}, qualified},
		{"ShouldFailAHostWhichIsNotASCII", excludedHost, []string{"bücher.example.com"}, qualified},
		{"ShouldFailAHostWithAFullWidthPeriod", excludedHost, []string{"east．example.com"}, qualified},
		{"ShouldFailAHostWithAPortWhichIsNotANumber", excludedHost, []string{"east.example.com:https"}, qualified},
		{"ShouldFailAHostWithASpace", excludedHost, []string{"east.example.com "}, qualified},
		{"ShouldFailAHostWithAPath", excludedHost, []string{"east.example.com/"}, qualified},
		{"ShouldFailAHostWithALabelBeyondTheLimit", excludedHost, []string{strings.Repeat("a", 64) + ".example.org"}, qualified},
		{"ShouldFailAHostBeyondTheLimit", excludedHost, []string{strings.Repeat("a.", 126) + "org"}, qualified},
		{"ShouldFailAnEmptyHost", excludedHost, []string{""}, qualified},
		{"ShouldFailAnEmptyHostWithAPort", excludedHost, []string{":443"}, qualified},
		{"ShouldFailAnIPv4Address", excludedHost, []string{"192.0.2.1"}, qualified},
		{"ShouldFailAnIPv4AddressWithPermitted", domain, []string{"192.0.2.1"}, qualified},
		{"ShouldPassAnIPv4AddressWithEmptyExcluded", `{"excluded":[]}`, []string{"192.0.2.1", "b\u00fccher.example.com", "east"}, ""},
		{"ShouldFailAnIPv4AddressWithEmptyPermitted", `{"permitted":[]}`, []string{"192.0.2.1"}, qualified},
		{"ShouldFailAnIPv4AddressWithEmptyExcludedAndPermitted", `{"permitted":[".example.com"],"excluded":[]}`, []string{"192.0.2.1"}, qualified},
		{"ShouldFailAnIPv4AddressWithAPort", excludedHost, []string{"192.0.2.1:443"}, qualified},
		{"ShouldFailAnIPv4AddressWithATrailingPeriod", excludedHost, []string{"192.0.2.1."}, qualified},
		{"ShouldFailAShortIPv4Address", excludedHost, []string{"127.1"}, qualified},
		{"ShouldFailAHexadecimalIPv4Address", excludedHost, []string{"0x7f.0.0.0x1"}, qualified},
		{"ShouldFailAnIPv6Address", excludedHost, []string{"2001:db8::1"}, qualified},
		{"ShouldFailAnIPv6AddressInBrackets", excludedHost, []string{"[2001:db8::1]"}, qualified},
		{"ShouldFailAnIPv6AddressInBracketsWithAPort", excludedHost, []string{"[2001:db8::1]:443"}, qualified},
		{"ShouldFailAHostAfterAPermittedHost", domain, []string{"host.example.com", "192.0.2.1"}, qualified},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			constraints, err := decodeConstraints(json.RawMessage(`{"naming_constraints":` + tc.naming + `}`))
			require.NoError(t, err)

			err = constraints.check(0, tc.hosts)

			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			require.Error(t, err)
			assert.Contains(t, err.Error(), reason)
			assert.Contains(t, err.Error(), tc.err)

			for _, host := range tc.hosts {
				if host != "" {
					assert.NotContains(t, err.Error(), host)
				}
			}
		})
	}

	t.Run("ShouldUseTheHostOfTheEntityIdentifier", func(t *testing.T) {
		constraints, err := decodeConstraints(json.RawMessage(`{"naming_constraints":` + figure15 + `}`))
		require.NoError(t, err)

		assert.NoError(t, constraints.check(0, hostsOf(t, "https://west.example.com:8443/east.example.com/a", "https://WEST.example.com/EAST.EXAMPLE.COM")))
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://east.example.com:8443/west.example.com")), excluded)
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://EAST.example.com/a/b")), excluded)
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://host.example.org/host.example.com")), permitted)
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://example.com:443/.example.com")), permitted)
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://[2001:db8::1]:8443/a")), qualified)
		assert.ErrorContains(t, constraints.check(0, hostsOf(t, "https://east%E2%80%8B.example.com")), qualified)
	})

	t.Run("ShouldFailANameWhichWasNotDecoded", func(t *testing.T) {
		for _, name := range []string{"", ".", "https://east.example.com", "east.example.com:443", "*.example.com", "east.example.com..", "192.0.2.1"} {
			assert.ErrorContains(t, (&Constraints{NamingConstraints: &NamingConstraints{Excluded: []string{name}}}).check(0, nil), reason)
			assert.ErrorContains(t, (&Constraints{NamingConstraints: &NamingConstraints{Permitted: []string{".example.com", name}}}).check(0, []string{"a.example.com"}), reason)
		}
	})

	t.Run("ShouldCheckThePathLengthAndTheNames", func(t *testing.T) {
		constraints, err := decodeConstraints(json.RawMessage(`{"max_path_length":1,"naming_constraints":` + figure15 + `}`))
		require.NoError(t, err)

		assert.NoError(t, constraints.check(1, []string{"a.example.com", "b.example.com"}))
		assert.ErrorContains(t, constraints.check(2, []string{"a.example.com", "b.example.com", "c.example.com"}), "'max_path_length'")
		assert.ErrorContains(t, constraints.check(1, []string{"a.example.com", "east.example.com"}), reason)
	})
}

func TestAllowedEntityTypes(t *testing.T) {
	metadata := func() Metadata {
		return Metadata{
			EntityTypeFederationEntity:   {"organization_name": "Example", "contacts": []any{"ops@example.com"}},
			EntityTypeOpenIDProvider:     {"issuer": "https://op.example.com", "nested": map[string]any{"a": []any{"b"}}},
			EntityTypeOpenIDRelyingParty: {"redirect_uris": []any{"https://rp.example.com/cb"}},
			EntityTypeOAuthClient:        {"grant_types": []any{"authorization_code"}},
		}
	}

	without := func(types ...string) Metadata {
		expected := metadata()

		for _, entityType := range types {
			delete(expected, entityType)
		}

		return expected
	}

	testCases := []struct {
		name     string
		raw      string
		metadata Metadata
		expected Metadata
	}{
		{"ShouldKeepTheTypesOfFigure15", `{"allowed_entity_types":["openid_provider","openid_relying_party"]}`, metadata(), without(EntityTypeOAuthClient)},
		{"ShouldLeaveOnlyTheFederationEntityWithAnEmptyArray", `{"allowed_entity_types":[]}`, metadata(), without(EntityTypeOpenIDProvider, EntityTypeOpenIDRelyingParty, EntityTypeOAuthClient)},
		{"ShouldKeepEverythingWithoutTheConstraint", `{"max_path_length":0}`, metadata(), metadata()},
		{"ShouldKeepAnUnknownTypeWithoutTheConstraint", `{}`, Metadata{"other": {"a": "b"}}, Metadata{"other": {"a": "b"}}},
		{"ShouldRemoveAnUnknownType", `{"allowed_entity_types":["openid_provider"]}`, Metadata{"other": {"a": "b"}, EntityTypeOpenIDProvider: {}}, Metadata{EntityTypeOpenIDProvider: {}}},
		{"ShouldKeepAnUnknownTypeWhichIsAllowed", `{"allowed_entity_types":["other"]}`, Metadata{"other": {"a": "b"}, EntityTypeOpenIDProvider: {}}, Metadata{"other": {"a": "b"}}},
		{"ShouldNotAddAnAllowedType", `{"allowed_entity_types":["openid_provider","oauth_resource"]}`, Metadata{EntityTypeOAuthClient: {}}, Metadata{}},
		{"ShouldNotAddTheFederationEntity", `{"allowed_entity_types":[]}`, Metadata{EntityTypeOpenIDProvider: {"a": "b"}}, Metadata{}},
		{"ShouldNotAddTheFederationEntityWithoutTheConstraint", `{}`, Metadata{EntityTypeOpenIDProvider: {"a": "b"}}, Metadata{EntityTypeOpenIDProvider: {"a": "b"}}},
		{"ShouldKeepAnEmptyFederationEntity", `{"allowed_entity_types":[]}`, Metadata{EntityTypeFederationEntity: {}}, Metadata{EntityTypeFederationEntity: {}}},
		{"ShouldCompareTheTypesExactly", `{"allowed_entity_types":["OpenID_Provider"]}`, Metadata{EntityTypeOpenIDProvider: {}, "Federation_Entity": {}}, Metadata{}},
		{"ShouldReturnEmptyMetadataForNoMetadata", `{"allowed_entity_types":["openid_provider"]}`, nil, Metadata{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			constraints, err := decodeConstraints(json.RawMessage(tc.raw))
			require.NoError(t, err)

			filtered, err := constraints.filterEntityTypes(tc.metadata)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, filtered)
		})
	}

	t.Run("ShouldRefuseTheFederationEntityInTheConstraint", func(t *testing.T) {
		constraints, err := decodeConstraints(json.RawMessage(`{"allowed_entity_types":["federation_entity"]}`))

		assert.Nil(t, constraints)
		assert.ErrorContains(t, err, "'allowed_entity_types'")
	})

	t.Run("ShouldKeepEverythingWithoutConstraints", func(t *testing.T) {
		var constraints *Constraints

		filtered, err := constraints.filterEntityTypes(metadata())
		require.NoError(t, err)

		assert.Equal(t, metadata(), filtered)
	})

	t.Run("ShouldNotModifyOrShareTheMetadata", func(t *testing.T) {
		for _, raw := range []string{`{}`, `{"allowed_entity_types":["openid_provider"]}`} {
			constraints, err := decodeConstraints(json.RawMessage(raw))
			require.NoError(t, err)

			input := metadata()

			filtered, err := constraints.filterEntityTypes(input)
			require.NoError(t, err)

			assert.Equal(t, metadata(), input)

			filtered[EntityTypeFederationEntity]["organization_name"] = "Other"
			filtered[EntityTypeFederationEntity]["contacts"].([]any)[0] = "other@example.com"
			filtered[EntityTypeOpenIDProvider]["nested"].(map[string]any)["a"].([]any)[0] = "c"
			filtered[EntityTypeOpenIDProvider]["nested"].(map[string]any)["d"] = "e"
			delete(filtered, EntityTypeFederationEntity)

			assert.Equal(t, metadata(), input)
		}
	})

	t.Run("ShouldNotRemoveTheFederationEntityListedWithoutDecoding", func(t *testing.T) {
		types := []string{EntityTypeFederationEntity}

		filtered, err := (&Constraints{AllowedEntityTypes: &types}).filterEntityTypes(metadata())
		require.NoError(t, err)

		assert.Equal(t, without(EntityTypeOpenIDProvider, EntityTypeOpenIDRelyingParty, EntityTypeOAuthClient), filtered)
	})

	t.Run("ShouldFailMetadataWhichIsNotJSON", func(t *testing.T) {
		filtered, err := (&Constraints{}).filterEntityTypes(Metadata{EntityTypeOpenIDProvider: {"a": []string{"b"}}})

		assert.Nil(t, filtered)
		assert.Error(t, err)
	})
}

func TestUnknownConstraintIgnored(t *testing.T) {
	constraints, err := decodeConstraints(json.RawMessage(`{"other":{"max_path_length":0},"max_path_len":0,"permitted":[],"excluded":[".example.com"],"allowed_entity_type":[],"naming_constraints":{"denied":[".example.com"]}}`))
	require.NoError(t, err)

	assert.Equal(t, &Constraints{NamingConstraints: &NamingConstraints{}}, constraints)
	assert.NoError(t, constraints.check(5, []string{"host.example.com", "192.0.2.1"}))

	metadata := Metadata{EntityTypeFederationEntity: {}, EntityTypeOAuthClient: {"a": "b"}}

	filtered, err := constraints.filterEntityTypes(metadata)
	require.NoError(t, err)

	assert.Equal(t, metadata, filtered)
}

func TestDecodeMetadataPolicy(t *testing.T) {
	testCases := []struct {
		name string
		raw  string
		err  bool
	}{
		{"ShouldDecodeFigure9", `{"openid_relying_party":{"id_token_signed_response_alg":{"default":"ES256","one_of":["ES256","ES384","ES512"]}}}`, false},
		{"ShouldDecodeAnEmptyPolicy", `{}`, false},
		{"ShouldDecodeAnEmptyLevel", `{"openid_relying_party":{"scope":{}},"openid_provider":{}}`, false},
		{"ShouldRefuseNull", `null`, true},
		{"ShouldRefuseAnArray", `[]`, true},
		{"ShouldRefuseATypeNull", `{"openid_relying_party":null}`, true},
		{"ShouldRefuseATypeWhichIsNotAnObject", `{"openid_relying_party":"a"}`, true},
		{"ShouldRefuseAParameterNull", `{"openid_relying_party":{"scope":null}}`, true},
		{"ShouldRefuseAParameterWhichIsNotAnObject", `{"openid_relying_party":{"scope":["a"]}}`, true},
		{"ShouldRefuseADuplicateType", `{"openid_relying_party":{},"openid_relying_party":{}}`, true},
		{"ShouldRefuseADuplicateParameter", `{"openid_relying_party":{"scope":{},"scope":{}}}`, true},
		{"ShouldRefuseADuplicateOperator", `{"openid_relying_party":{"scope":{"value":"a","value":"b"}}}`, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := decodeMetadataPolicy(json.RawMessage(tc.raw))

			if tc.err {
				assert.Nil(t, policy)
				assert.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, policy)
		})
	}

	t.Run("ShouldKeepTheOperatorValues", func(t *testing.T) {
		policy, err := decodeMetadataPolicy(json.RawMessage(`{"openid_relying_party":{"id_token_signed_response_alg":{"default":"ES256","one_of":["ES256","ES384","ES512"]}}}`))
		require.NoError(t, err)

		assert.JSONEq(t, `"ES256"`, string(policy[EntityTypeOpenIDRelyingParty]["id_token_signed_response_alg"]["default"]))
		assert.JSONEq(t, `["ES256","ES384","ES512"]`, string(policy[EntityTypeOpenIDRelyingParty]["id_token_signed_response_alg"]["one_of"]))
	})
}

func hostsOf(t *testing.T, identifiers ...string) (hosts []string) {
	t.Helper()

	for _, identifier := range identifiers {
		u, err := url.Parse(identifier)
		require.NoError(t, err)

		hosts = append(hosts, u.Host)
	}

	return hosts
}
