// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
)

func TestEndpointClientRequests(t *testing.T) {
	yes, no := true, false

	testCases := []struct {
		name        string
		call        func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error)
		post        bool
		parameters  string
		contentType string
		body        string
		expected    any
	}{
		{
			"ShouldListSubordinates",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.ListSubordinates(ctx, testEndpointID, endpoint, federation.ListFilter{
					EntityTypes: []string{federation.EntityTypeOpenIDProvider, federation.EntityTypeOpenIDRelyingParty}, TrustMarked: &yes, Intermediate: &no, TrustMarkType: testMarkTypeValue,
				})
			},
			false,
			"entity_type=openid_provider&entity_type=openid_relying_party&trust_marked=true&trust_mark_type=" + testMarkTypeQuery + "&intermediate=false",
			"application/json", `["https://a.example", "https://b.example/x"]`, []string{"https://a.example", "https://b.example/x"},
		},
		{
			"ShouldListSubordinatesWithoutFilter",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.ListSubordinates(ctx, testEndpointID, endpoint, federation.ListFilter{})
			},
			false, "", "application/json; charset=utf-8", `[]`, []string{},
		},
		{
			"ShouldResolve",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.Resolve(ctx, testEndpointID, endpoint, "https://rp.example/a%3Fb", []string{testAnchorID, "https://ta2.example"}, []string{federation.EntityTypeOpenIDRelyingParty, federation.EntityTypeFederationEntity})
			},
			false,
			"sub=https%3A%2F%2Frp.example%2Fa%253Fb&trust_anchor=https%3A%2F%2Fta.example&trust_anchor=https%3A%2F%2Fta2.example&entity_type=openid_relying_party&entity_type=federation_entity",
			federation.MediaTypeResolveResponse, "r.e.s", "r.e.s",
		},
		{
			"ShouldAskForTrustMarkStatus",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.TrustMarkStatus(ctx, testEndpointID, endpoint, "m.a.r-k_")
			},
			true, "trust_mark=m.a.r-k_", federation.MediaTypeTrustMarkStatusResponse, "s.t.a", "s.t.a",
		},
		{
			"ShouldAskForTrustMark",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.TrustMark(ctx, testEndpointID, endpoint, testMarkTypeValue, testLeafID)
			},
			false, "trust_mark_type=" + testMarkTypeQuery + "&sub=https%3A%2F%2Frp.example", federation.MediaTypeTrustMark, "m.a.r", "m.a.r",
		},
		{
			"ShouldListTrustMarkedEntities",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.TrustMarkedEntities(ctx, testEndpointID, endpoint, testMarkTypeValue, "")
			},
			false, "trust_mark_type=" + testMarkTypeQuery, "application/json", `["https://rp.example","https://a.example"]`, []string{testLeafID, "https://a.example"},
		},
		{
			"ShouldListTrustMarkedEntitiesOfSubject",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.TrustMarkedEntities(ctx, testEndpointID, endpoint, testMarkTypeValue, testLeafID)
			},
			false, "trust_mark_type=" + testMarkTypeQuery + "&sub=https%3A%2F%2Frp.example", "application/json", `["https://rp.example"]`, []string{testLeafID},
		},
		{
			"ShouldAskForHistoricalKeys",
			func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
				return c.HistoricalKeys(ctx, testEndpointID, endpoint)
			},
			false, "", federation.MediaTypeJWKSet, "k.e.y", "k.e.y",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, query := range []string{"", "tenant=a%26b&x"} {
				e := testNewEndpoint(t, testBody(tc.contentType, tc.body))

				endpoint, path := testEndpointURL, "/federation"

				if query != "" {
					endpoint, path = endpoint+"?"+query, path+"?"+query
				}

				// 1.0 Sections 8.2.1, 8.3.1, 8.5.1, 8.6.1 and 8.7.1: GET with query parameters without client authentication.
				actual, err := tc.call(t.Context(), e.client(nil), endpoint)
				require.NoError(t, err)

				r := e.last(t)

				assert.Equal(t, tc.expected, actual)
				assert.Equal(t, 1, e.f.Requests(""))
				assert.Equal(t, strings.TrimSuffix(tc.contentType, "; charset=utf-8"), r.accept)

				if tc.post {
					// 1.0 Section 8.4.1: the Trust Mark status request is always a POST.
					assert.Equal(t, http.MethodPost, r.method)
					assert.Equal(t, path, r.uri)
					assert.Equal(t, "application/x-www-form-urlencoded", r.contentType)
					assert.Equal(t, tc.parameters, r.body)
				} else {
					expected := path

					switch {
					case tc.parameters != "" && query != "":
						expected += "&" + tc.parameters
					case tc.parameters != "":
						expected += "?" + tc.parameters
					}

					assert.Equal(t, http.MethodGet, r.method)
					assert.Equal(t, expected, r.uri)
					assert.Empty(t, r.contentType)
					assert.Empty(t, r.body)
				}

				// 1.0 Section 8.8: POST with the parameters and the client authentication in the body.
				actual, err = tc.call(t.Context(), e.client(e.entity.Signer()), endpoint)
				require.NoError(t, err)

				r = e.last(t)

				assert.Equal(t, tc.expected, actual)
				assert.Equal(t, 2, e.f.Requests(""))
				assert.Equal(t, http.MethodPost, r.method)
				assert.Equal(t, path, r.uri)
				assert.Equal(t, "application/x-www-form-urlencoded", r.contentType)

				prefix := "client_assertion_type=" + testAssertionType + "&client_assertion="

				if tc.parameters != "" {
					prefix = tc.parameters + "&" + prefix
				}

				require.True(t, strings.HasPrefix(r.body, prefix), r.body)

				assertion := strings.TrimPrefix(r.body, prefix)

				issuer, jti, expires, err := federation.VerifyEndpointClientAssertion(assertion, testEndpointID, e.entity.TrustAnchor().Keys, nil)
				require.NoError(t, err)

				assert.Equal(t, testClientID, issuer)
				assert.NotEmpty(t, jti)
				assert.WithinDuration(t, time.Now().Add(federation.DefaultEndpointClientAssertionLifespan), expires, 5*time.Second)
			}
		})
	}

	t.Run("ShouldSignAnAssertionForEveryRequest", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		client := e.client(e.entity.Signer())

		seen := map[string]struct{}{}

		for range 3 {
			_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)
			require.NoError(t, err)

			seen[e.last(t).body] = struct{}{}
		}

		assert.Len(t, seen, 3)
	})
}

func TestEndpointClientRefusals(t *testing.T) {
	t.Run("ShouldRefuseClientWhichConnectsToEveryAddress", func(t *testing.T) {
		for _, client := range []*federation.EndpointClient{nil, {}, {Client: &resilient.Client{}}, {Client: resilient.New()}} {
			for _, call := range testEndpointCalls() {
				_, err := call(t.Context(), client, testEndpointURL)
				testAssertError(t, err, federation.ErrServerError)
			}
		}
	})

	t.Run("ShouldRefuseSignerWithoutEntityIdentifier", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		for _, id := range []string{"", "client.example", "http://client.example", "https://client.example#f"} {
			client := e.client(e.entity.Signer())
			client.EntityID = id

			for _, call := range testEndpointCalls() {
				_, err := call(t.Context(), client, testEndpointURL)
				testAssertError(t, err, federation.ErrServerError)
			}
		}

		assert.Equal(t, 0, e.f.Requests(""))
	})

	t.Run("ShouldRefuseSignerWhichFails", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		client := e.client(&testSigner{Signer: e.entity.Signer(), err: errors.New("the keys are not available")})

		for _, call := range testEndpointCalls() {
			_, err := call(t.Context(), client, testEndpointURL)
			testAssertError(t, err, federation.ErrServerError)
		}

		assert.Equal(t, 0, e.f.Requests(""))
	})

	t.Run("ShouldRefuseEndpointBeforeAnyRequest", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		for _, have := range []string{
			"http://endpoint.example/federation", "https://user:pass@endpoint.example/federation", "https://endpoint.example/federation#f", "https://endpoint.example/federation#",
			"https:///federation", "https://endpoint.example%E2%80%8B/federation", "https://[fe80::1%25eth0]/federation", "HTTPS://endpoint.example/federation", "//endpoint.example/federation", "/federation",
			"https://endpoint.example/fe tch", "", "https://endpoint.example/federation?a b=1", "https://endpoint.example/federation?a=%zz", "https://endpoint.example/federation?a=\u00e9",
			"https://endpoint.example:/federation", "https://endpoint.example:0/federation", "https://endpoint.example:65536/federation",
			"https://endpoint.example/federation?client_assertion=a.b.c", "https://endpoint.example/federation?a=1&client_assertion_type=x", "https://endpoint.example/federation?client%5Fassertion=x",
			"https://endpoint.example/federation?a=1;client_assertion",
		} {
			for _, signer := range []federation.Signer{nil, e.entity.Signer()} {
				for _, call := range testEndpointCalls() {
					_, err := call(t.Context(), e.client(signer), have)
					testAssertError(t, err, federation.ErrInvalidRequest)
				}
			}
		}

		assert.Equal(t, 0, e.f.Requests(""))
	})
}

func TestEndpointClientEndpointQuery(t *testing.T) {
	t.Run("ShouldRefuseEndpointWithParameterOfTheRequest", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		calls := testEndpointCalls()

		testCases := []struct {
			name     string
			call     int
			refused  []string
			accepted []string
		}{
			{"ShouldRefuseListParameters", 0, []string{"entity_type", "trust_marked", "trust_mark_type", "intermediate", "%69ntermediate"}, []string{"sub", "trust_anchor", "trust_mark", "Entity_Type"}},
			{"ShouldRefuseResolveParameters", 1, []string{"sub", "trust_anchor", "entity_type", "s%75b"}, []string{"trust_mark", "trust_mark_type", "subject"}},
			{"ShouldRefuseStatusParameters", 2, []string{"trust_mark", "trust%5Fmark"}, []string{"sub", "trust_mark_type"}},
			{"ShouldRefuseTrustMarkParameters", 3, []string{"trust_mark_type", "sub"}, []string{"trust_mark", "entity_type"}},
			{"ShouldRefuseTrustMarkedEntitiesParameters", 4, []string{"trust_mark_type", "sub"}, []string{"trust_mark", "entity_type"}},
			{"ShouldRefuseHistoricalKeysParameters", 5, nil, []string{"sub", "trust_mark", "entity_type"}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				for _, signer := range []federation.Signer{nil, e.entity.Signer()} {
					before := e.f.Requests("")

					for _, name := range tc.refused {
						for _, query := range []string{"?" + name + "=x", "?a=1&" + name, "?a=1;" + name + "=x&b=2"} {
							_, err := calls[tc.call](t.Context(), e.client(signer), testEndpointURL+query)
							testAssertError(t, err, federation.ErrInvalidRequest)
						}
					}

					assert.Equal(t, before, e.f.Requests(""))

					for _, name := range tc.accepted {
						_, err := calls[tc.call](t.Context(), e.client(signer), testEndpointURL+"?"+name+"=x")

						if coded, ok := errors.AsType[*federation.Error](err); ok {
							assert.NotEqual(t, federation.ErrInvalidRequest.Code, coded.Code, name)
						}
					}

					assert.Equal(t, before+len(tc.accepted), e.f.Requests(""))
				}
			})
		}
	})
}

func TestValidateEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
		metadata []string
		err      *federation.Error
	}{
		{"ShouldAcceptEndpoint", "https://ta.example/fetch", testEndpointNames, nil},
		{"ShouldAcceptPortPathAndQuery", "https://ta.example:8443/a/b?tenant=a&x=1", testEndpointNames, nil},
		{"ShouldRefuseHTTPScheme", "http://ta.example/fetch", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseFragment", "https://ta.example/fetch#a", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseEmptyFragment", "https://ta.example/fetch#", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseEmpty", "", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseNoHost", "https:///fetch", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseUserinfo", "https://a@ta.example/fetch", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseClientAssertionParameter", "https://ta.example/fetch?client_assertion=x", testEndpointNames, federation.ErrInvalidRequest},
		{"ShouldRefuseSubjectAtFetch", "https://ta.example/fetch?sub=x", []string{federation.MetadataFetchEndpoint, federation.MetadataResolveEndpoint, federation.MetadataTrustMarkEndpoint, federation.MetadataTrustMarkListEndpoint}, federation.ErrInvalidRequest},
		{"ShouldAcceptSubjectWhereItIsNotAParameter", "https://ta.example/fetch?sub=x", []string{federation.MetadataListEndpoint, federation.MetadataTrustMarkStatusEndpoint, federation.MetadataHistoricalKeysEndpoint}, nil},
		{"ShouldRefuseEntityTypeAtList", "https://ta.example/list?entity_type=x", []string{federation.MetadataListEndpoint, federation.MetadataResolveEndpoint}, federation.ErrInvalidRequest},
		{"ShouldRefuseTrustMarkAtStatus", "https://ta.example/status?trust_mark=x", []string{federation.MetadataTrustMarkStatusEndpoint}, federation.ErrInvalidRequest},
		{"ShouldRefuseNameWhichIsNotAnEndpoint", "https://ta.example/fetch", []string{"", "organization_name", "federation_fetch_endpoint_auth_methods"}, federation.ErrServerError},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range tc.metadata {
				err := federation.ValidateEndpoint(name, tc.endpoint)

				if tc.err == nil {
					assert.NoError(t, err, name)
				} else {
					assert.ErrorIs(t, err, tc.err, name)
				}
			}
		})
	}
}

func TestEndpointClientParameters(t *testing.T) {
	t.Run("ShouldRefuseParameterBeforeAnyRequest", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		empty := ""

		testCases := []struct {
			name string
			call func(ctx context.Context, c *federation.EndpointClient) (any, error)
		}{
			{"ShouldRefuseListOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.ListSubordinates(ctx, "endpoint.example", testEndpointURL, federation.ListFilter{})
			}},
			{"ShouldRefuseListWithEmptyEntityType", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.ListSubordinates(ctx, testEndpointID, testEndpointURL, federation.ListFilter{EntityTypes: []string{federation.EntityTypeOpenIDProvider, empty}})
			}},
			{"ShouldRefuseResolveOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, "", testEndpointURL, testLeafID, []string{testAnchorID}, nil)
			}},
			{"ShouldRefuseResolveWithoutSubject", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, "", []string{testAnchorID}, nil)
			}},
			{"ShouldRefuseResolveOfSubjectWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, "http://rp.example", []string{testAnchorID}, nil)
			}},
			{"ShouldRefuseResolveWithoutTrustAnchor", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, testLeafID, nil, nil)
			}},
			{"ShouldRefuseResolveWithEmptyTrustAnchor", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, testLeafID, []string{testAnchorID, ""}, nil)
			}},
			{"ShouldRefuseResolveWithTrustAnchorWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, testLeafID, []string{"ta.example"}, nil)
			}},
			{"ShouldRefuseResolveWithEmptyEntityType", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.Resolve(ctx, testEndpointID, testEndpointURL, testLeafID, []string{testAnchorID}, []string{""})
			}},
			{"ShouldRefuseStatusOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMarkStatus(ctx, "https://", testEndpointURL, "a.b.c")
			}},
			{"ShouldRefuseStatusWithoutTrustMark", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMarkStatus(ctx, testEndpointID, testEndpointURL, "")
			}},
			{"ShouldRefuseTrustMarkOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMark(ctx, "https://endpoint.example?a=1", testEndpointURL, testMarkTypeValue, testLeafID)
			}},
			{"ShouldRefuseTrustMarkWithoutType", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMark(ctx, testEndpointID, testEndpointURL, "", testLeafID)
			}},
			{"ShouldRefuseTrustMarkWithoutSubject", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMark(ctx, testEndpointID, testEndpointURL, testMarkTypeValue, "")
			}},
			{"ShouldRefuseTrustMarkOfSubjectWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMark(ctx, testEndpointID, testEndpointURL, testMarkTypeValue, "rp.example")
			}},
			{"ShouldRefuseTrustMarkedEntitiesOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMarkedEntities(ctx, "x", testEndpointURL, testMarkTypeValue, "")
			}},
			{"ShouldRefuseTrustMarkedEntitiesWithoutType", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMarkedEntities(ctx, testEndpointID, testEndpointURL, "", "")
			}},
			{"ShouldRefuseTrustMarkedEntitiesOfSubjectWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.TrustMarkedEntities(ctx, testEndpointID, testEndpointURL, testMarkTypeValue, "rp.example")
			}},
			{"ShouldRefuseHistoricalKeysOfEntityWhichIsNotAnIdentifier", func(ctx context.Context, c *federation.EndpointClient) (any, error) {
				return c.HistoricalKeys(ctx, "https://user@endpoint.example", testEndpointURL)
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				for _, signer := range []federation.Signer{nil, e.entity.Signer()} {
					_, err := tc.call(t.Context(), e.client(signer))
					testAssertError(t, err, federation.ErrInvalidRequest)
				}
			})
		}

		assert.Equal(t, 0, e.f.Requests(""))
	})
}

func TestEndpointClientResponses(t *testing.T) {
	list := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.ListSubordinates(ctx, testEndpointID, testEndpointURL, federation.ListFilter{})
	}

	marked := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.TrustMarkedEntities(ctx, testEndpointID, testEndpointURL, testMarkListed, testLeafID)
	}

	resolve := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.Resolve(ctx, testEndpointID, testEndpointURL, testLeafID, []string{testAnchorID}, nil)
	}

	status := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.TrustMarkStatus(ctx, testEndpointID, testEndpointURL, "a.b.c")
	}

	mark := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.TrustMark(ctx, testEndpointID, testEndpointURL, testMarkListed, testLeafID)
	}

	keys := func(ctx context.Context, c *federation.EndpointClient) (any, error) {
		return c.HistoricalKeys(ctx, testEndpointID, testEndpointURL)
	}

	many := func(count int) string {
		ids := make([]string, count)

		for i := range ids {
			ids[i] = "https://a.example"
		}

		encoded, _ := json.Marshal(ids)

		return string(encoded)
	}

	testCases := []struct {
		name        string
		call        func(ctx context.Context, c *federation.EndpointClient) (any, error)
		contentType string
		body        string
		mutate      func(c *federation.EndpointClient)
		ok          bool
	}{
		{"ShouldRefuseListWhichIsHTML", list, "text/html", `["https://a.example"]`, nil, false},
		{"ShouldRefuseListWithoutContentType", list, "", `["https://a.example"]`, nil, false},
		{"ShouldRefuseListWhichIsAJWT", list, federation.MediaTypeEntityStatement, `["https://a.example"]`, nil, false},
		{"ShouldRefuseListWhichIsAnObject", list, "application/json", `{"https://a.example":true}`, nil, false},
		{"ShouldRefuseListWhichIsNull", list, "application/json", `null`, nil, false},
		{"ShouldRefuseListWhichIsEmptyBody", list, "application/json", ``, nil, false},
		{"ShouldRefuseListWhichIsNotJSON", list, "application/json", `["https://a.example"`, nil, false},
		{"ShouldRefuseListWithTwoValues", list, "application/json", `["https://a.example"]["https://b.example"]`, nil, false},
		{"ShouldRefuseListWithElementWhichIsNotAString", list, "application/json", `["https://a.example", 1]`, nil, false},
		{"ShouldRefuseListWithNestedArray", list, "application/json", `[["https://a.example"]]`, nil, false},
		{"ShouldRefuseListWithElementWhichIsNotAnIdentifier", list, "application/json", `["https://a.example", "http://b.example"]`, nil, false},
		{"ShouldRefuseListWithElementWithUserinfo", list, "application/json", `["https://user@a.example"]`, nil, false},
		{"ShouldRefuseListWithEmptyElement", list, "application/json", `[""]`, nil, false},
		{"ShouldRefuseListOverMaxListEntriesBeforeDuplicatesAreRemoved", list, "application/json", `["https://a.example","https://a.example","https://a.example"]`, func(c *federation.EndpointClient) { c.MaxListEntries = 2 }, false},
		{"ShouldAcceptListOfDefaultMaxListEntries", list, "application/json", many(federation.DefaultMaxListEntries), nil, true},
		{"ShouldRefuseListOverDefaultMaxListEntries", list, "application/json", many(federation.DefaultMaxListEntries + 1), nil, false},
		{"ShouldAcceptListOfMaxListEntries", list, "application/json", many(3), func(c *federation.EndpointClient) { c.MaxListEntries = 3 }, true},
		{"ShouldRefuseListOverMaxListEntries", list, "application/json", many(4), func(c *federation.EndpointClient) { c.MaxListEntries = 3 }, false},
		{"ShouldRefuseListOverDefaultMaxBodyBytes", list, "application/json", `["https://a.example"` + strings.Repeat(" ", 1048576) + `]`, nil, false},
		{"ShouldRefuseListOverMaxBodyBytes", list, "application/json", `["https://a.example" ]`, func(c *federation.EndpointClient) { c.MaxBodyBytes = 21 }, false},
		{"ShouldAcceptListOfMaxBodyBytes", list, "application/json", `["https://a.example"]`, func(c *federation.EndpointClient) { c.MaxBodyBytes = 21 }, true},
		{"ShouldRefuseTrustMarkedEntitiesWhichAreNotTheSubject", marked, "application/json", `["https://rp.example","https://evil.example"]`, nil, false},
		{"ShouldAcceptTrustMarkedEntitiesWithoutTheSubject", marked, "application/json", `[]`, nil, true},
		{"ShouldRefuseTrustMarkedEntitiesWhichAreHTML", marked, "text/html", `[]`, nil, false},
		{"ShouldRefuseResolveResponseWhichIsAnEntityStatement", resolve, federation.MediaTypeEntityStatement, "a.b.c", nil, false},
		{"ShouldRefuseResolveResponseWhichIsJSON", resolve, "application/json", "a.b.c", nil, false},
		{"ShouldRefuseResolveResponseWhichIsEmpty", resolve, federation.MediaTypeResolveResponse, "", nil, false},
		{"ShouldAcceptResolveResponseOverTheSizeOfAStatement", resolve, federation.MediaTypeResolveResponse, strings.Repeat("a", 1048576), nil, true},
		{"ShouldRefuseResolveResponseOverItsSize", resolve, federation.MediaTypeResolveResponse, strings.Repeat("a", 1048577), nil, false},
		{"ShouldRefuseResolveResponseOverMaxBodyBytes", resolve, federation.MediaTypeResolveResponse, strings.Repeat("a", 65), func(c *federation.EndpointClient) { c.MaxBodyBytes = 64 }, false},
		{"ShouldRefuseStatusResponseWhichIsATrustMark", status, federation.MediaTypeTrustMark, "a.b.c", nil, false},
		{"ShouldRefuseStatusResponseWhichIsJWT", status, "application/jwt", "a.b.c", nil, false},
		{"ShouldAcceptStatusResponseOfItsSize", status, federation.MediaTypeTrustMarkStatusResponse, strings.Repeat("a", 262144), nil, true},
		{"ShouldRefuseStatusResponseOverItsSize", status, federation.MediaTypeTrustMarkStatusResponse, strings.Repeat("a", 262145), nil, false},
		{"ShouldRefuseTrustMarkWhichIsAStatusResponse", mark, federation.MediaTypeTrustMarkStatusResponse, "a.b.c", nil, false},
		{"ShouldRefuseTrustMarkWhichIsADelegation", mark, federation.MediaTypeTrustMarkDelegation, "a.b.c", nil, false},
		{"ShouldAcceptTrustMarkOfItsSize", mark, federation.MediaTypeTrustMark, strings.Repeat("a", 65536), nil, true},
		{"ShouldRefuseTrustMarkOverItsSize", mark, federation.MediaTypeTrustMark, strings.Repeat("a", 65537), nil, false},
		{"ShouldRefuseHistoricalKeysWhichAreAnEntityStatement", keys, federation.MediaTypeEntityStatement, "a.b.c", nil, false},
		{"ShouldRefuseHistoricalKeysWhichAreAJWKSet", keys, "application/jwk-set+json", "a.b.c", nil, false},
		{"ShouldAcceptHistoricalKeysOfTheirSize", keys, federation.MediaTypeJWKSet, strings.Repeat("a", 262144), nil, true},
		{"ShouldRefuseHistoricalKeysOverTheirSize", keys, federation.MediaTypeJWKSet, strings.Repeat("a", 262145), nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewEndpoint(t, testBody(tc.contentType, tc.body))

			client := e.client(nil)

			if tc.mutate != nil {
				tc.mutate(client)
			}

			actual, err := tc.call(t.Context(), client)

			assert.Equal(t, 1, e.f.Requests(""))

			if tc.ok {
				require.NoError(t, err)

				return
			}

			testAssertError(t, err, federation.ErrInvalidTrustChain)
			assert.Empty(t, actual)
			assert.Nil(t, testEndpointError(err))
		})
	}
}

func TestEndpointClientListDuplicates(t *testing.T) {
	const body = `["https://b.example","https://a.example","https://b.example","https://a.example/","https://a.example","https://B.example"]`

	expected := []string{"https://b.example", "https://a.example", "https://a.example/", "https://B.example"}

	e := testNewEndpoint(t, testBody("application/json", body))

	ids, err := e.client(nil).ListSubordinates(t.Context(), testEndpointID, testEndpointURL, federation.ListFilter{})
	require.NoError(t, err)
	assert.Equal(t, expected, ids)

	ids, err = e.client(nil).TrustMarkedEntities(t.Context(), testEndpointID, testEndpointURL, testMarkListed, "")
	require.NoError(t, err)
	assert.Equal(t, expected, ids)

	e = testNewEndpoint(t, testBody("application/json", `["https://rp.example","https://rp.example"]`))

	ids, err = e.client(nil).TrustMarkedEntities(t.Context(), testEndpointID, testEndpointURL, testMarkListed, testLeafID)
	require.NoError(t, err)
	assert.Equal(t, []string{testLeafID}, ids)
}

func TestEndpointClientTransport(t *testing.T) {
	calls := testEndpointCalls()

	t.Run("ShouldNotFollowRedirect", func(t *testing.T) {
		for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			for _, call := range calls {
				e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
					http.Redirect(rw, r, "https://other.example/federation", code)
				})

				e.f.Handle(testOtherHost, testBody(federation.MediaTypeJWKSet, "k.e.y"))

				for i, signer := range []federation.Signer{nil, e.entity.Signer()} {
					_, err := call(t.Context(), e.client(signer), testEndpointURL)

					testAssertError(t, err, federation.ErrTemporarilyUnavailable)
					assert.Equal(t, i+1, e.f.Requests(testEndpointHost))
					assert.Equal(t, 0, e.f.Requests(testOtherHost))

					remote := testEndpointError(err)

					require.NotNil(t, remote)
					assert.Equal(t, code, remote.Status)
				}
			}
		}
	})

	t.Run("ShouldNotRetryNorChangeTheClient", func(t *testing.T) {
		for _, call := range calls {
			e := testNewEndpoint(t, nil)
			e.f.Fail(testEndpointHost, http.StatusServiceUnavailable)

			client := e.client(nil)
			client.Client.RetryMax = 4
			client.Client.RetryWaitMin, client.Client.RetryWaitMax = time.Millisecond, time.Millisecond

			_, err := call(t.Context(), client, testEndpointURL)

			testAssertError(t, err, federation.ErrTemporarilyUnavailable)
			assert.Equal(t, 1, e.f.Requests(testEndpointHost))
			assert.Equal(t, 4, client.Client.RetryMax)
			assert.Nil(t, client.Client.HTTPClient.CheckRedirect)
		}
	})

	t.Run("ShouldNotUseCookieJarOfClient", func(t *testing.T) {
		var cookies atomic.Int64

		e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
			cookies.Add(int64(len(r.Cookies())))

			http.SetCookie(rw, &http.Cookie{Name: "session", Value: "value", Path: "/", Secure: true})
			testBody(federation.MediaTypeJWKSet, "k.e.y")(rw, r)
		})

		jar, err := cookiejar.New(nil)
		require.NoError(t, err)

		client := e.client(nil)
		client.Client.HTTPClient.Jar = jar

		for range 2 {
			_, err = client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)
			require.NoError(t, err)
		}

		location, err := url.Parse(testEndpointID)
		require.NoError(t, err)

		assert.Equal(t, int64(0), cookies.Load())
		assert.Empty(t, jar.Cookies(location))
		assert.Same(t, jar, client.Client.HTTPClient.Jar)
	})

	t.Run("ShouldRefuseEndlessBody", func(t *testing.T) {
		for _, contentType := range []string{federation.MediaTypeJWKSet, "application/json"} {
			e := testNewEndpoint(t, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", contentType)

				chunk := bytes.Repeat([]byte("a"), 4096)

				for {
					if _, err := rw.Write(chunk); err != nil {
						return
					}
				}
			})

			client := e.client(nil)
			client.Timeout, client.MaxBodyBytes = time.Minute, 1024

			started := time.Now()

			_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

			if contentType == federation.MediaTypeJWKSet {
				testAssertError(t, err, federation.ErrInvalidTrustChain)
			} else {
				require.Error(t, err)
			}

			assert.Less(t, time.Since(started), 10*time.Second)
		}
	})

	t.Run("ShouldRefuseEndlessErrorBody", func(t *testing.T) {
		e := testNewEndpoint(t, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusBadRequest)

			chunk := bytes.Repeat([]byte(" "), 4096)

			for {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
		})

		client := e.client(nil)
		client.Timeout = time.Minute

		started := time.Now()

		_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Less(t, time.Since(started), 10*time.Second)

		remote := testEndpointError(err)

		require.NotNil(t, remote)
		assert.Equal(t, http.StatusBadRequest, remote.Status)
		assert.Empty(t, remote.Code)
	})

	t.Run("ShouldRetryLaterServerWhichNeverAnswers", func(t *testing.T) {
		e := testNewEndpoint(t, func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})

		client := e.client(e.entity.Signer())
		client.Timeout = 50 * time.Millisecond

		started := time.Now()

		_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
		assert.Less(t, time.Since(started), 10*time.Second)
		assert.NotContains(t, err.Error(), "client_assertion=")
	})

	t.Run("ShouldRetryLaterBodyWhichNeverEnds", func(t *testing.T) {
		e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", federation.MediaTypeJWKSet)

			_, _ = rw.Write([]byte("a"))

			rw.(http.Flusher).Flush()

			<-r.Context().Done()
		})

		client := e.client(nil)
		client.Timeout = 50 * time.Millisecond

		_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldRetryLaterBodyWhichEndsAfterTheTimeout", func(t *testing.T) {
		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "a"))

		client := e.client(nil)
		client.Client = testLateClient(client.Client, nil)
		client.Timeout = 50 * time.Millisecond

		_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldNotReadAnErrorWhichEndsAfterTheTimeout", func(t *testing.T) {
		e := testNewEndpoint(t, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusBadRequest)

			_, _ = rw.Write([]byte(`{"error":"invalid_client"}`))
		})

		client := e.client(nil)
		client.Client = testLateClient(client.Client, nil)
		client.Timeout = time.Second

		_, err := client.HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		var remote *federation.EndpointError

		require.ErrorAs(t, err, &remote)
		assert.Equal(t, http.StatusBadRequest, remote.Status)
		assert.Empty(t, remote.Code)
	})

	t.Run("ShouldReturnContextErrorForBodyWhichEndsAfterTheContext", func(t *testing.T) {
		for _, call := range calls {
			ctx, cancel := context.WithCancel(t.Context())

			e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
				testBody(r.Header.Get("Accept"), "a")(rw, r)
			})

			client := e.client(nil)
			client.Client = testLateClient(client.Client, cancel)

			_, err := call(ctx, client, testEndpointURL)

			testAssertContextError(t, err, context.Canceled)
		}
	})

	t.Run("ShouldReturnContextErrorWithoutCode", func(t *testing.T) {
		for _, call := range calls {
			ctx, cancel := context.WithCancel(t.Context())

			e := testNewEndpoint(t, func(_ http.ResponseWriter, r *http.Request) {
				cancel()

				<-r.Context().Done()
			})

			_, err := call(ctx, e.client(nil), testEndpointURL)

			testAssertContextError(t, err, context.Canceled)
		}
	})

	t.Run("ShouldReturnContextErrorBeforeAnyRequest", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		e := testNewEndpoint(t, testBody(federation.MediaTypeJWKSet, "k.e.y"))

		_, err := e.client(e.entity.Signer()).HistoricalKeys(ctx, testEndpointID, testEndpointURL)

		testAssertContextError(t, err, context.Canceled)
		assert.Equal(t, 0, e.f.Requests(""))
	})
}

func TestResponseAfterTheContextEnded(t *testing.T) {
	const host = "entity.example"

	calls := append(testEndpointCalls(), func(ctx context.Context, client *federation.EndpointClient, _ string) (result any, err error) {
		return (&federation.HTTPFetcher{Client: client.Client, Timeout: client.Timeout}).EntityConfiguration(ctx, "https://"+host)
	})

	testCases := []struct {
		name   string
		status int
	}{
		{"ShouldNotJudgeTheContentType", http.StatusOK},
		{"ShouldNotJudgeARefusal", http.StatusNotFound},
		{"ShouldNotJudgeAFailure", http.StatusServiceUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, call := range calls {
				e := testNewEndpoint(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(tc.status) })
				e.f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(tc.status) }))

				ctx, cancel := context.WithCancel(t.Context())

				client := e.client(nil)
				client.Client = testLateResponseClient(e.f.HTTPClient(), cancel)

				_, err := call(ctx, client, testEndpointURL)

				testAssertContextError(t, err, context.Canceled)

				client.Client = testLateResponseClient(e.f.HTTPClient(), nil)
				client.Timeout = 50 * time.Millisecond

				_, err = call(t.Context(), client, testEndpointURL)

				testAssertError(t, err, federation.ErrTemporarilyUnavailable)
				require.ErrorIs(t, err, context.DeadlineExceeded)
			}
		})
	}
}

func TestEndpointClientErrors(t *testing.T) {
	page := "<html><body><h1>" + testRemoteText + "</h1></body></html>"

	object := func(code, description string) string {
		encoded, _ := json.Marshal(map[string]string{"error": code, "error_description": description})

		return string(encoded)
	}

	testCases := []struct {
		name        string
		status      int
		contentType string
		body        string
		expected    *federation.Error
		code        string
	}{
		{"ShouldKeepNotFound", http.StatusNotFound, "application/json", object("not_found", testRemoteText), federation.ErrNotFound, "not_found"},
		{"ShouldKeepInvalidSubject", http.StatusNotFound, "application/json; charset=utf-8", object("invalid_subject", testRemoteText), federation.ErrInvalidSubject, "invalid_subject"},
		{"ShouldKeepInvalidIssuer", http.StatusNotFound, "application/json", object("invalid_issuer", testRemoteText), federation.ErrInvalidIssuer, "invalid_issuer"},
		{"ShouldKeepInvalidTrustAnchor", http.StatusNotFound, "application/json", object("invalid_trust_anchor", testRemoteText), federation.ErrInvalidTrustAnchor, "invalid_trust_anchor"},
		{"ShouldKeepInvalidTrustChain", http.StatusBadRequest, "application/json", object("invalid_trust_chain", testRemoteText), federation.ErrInvalidTrustChain, "invalid_trust_chain"},
		{"ShouldKeepInvalidMetadata", http.StatusBadRequest, "application/json", object("invalid_metadata", testRemoteText), federation.ErrInvalidMetadata, "invalid_metadata"},
		{"ShouldKeepUnsupportedParameter", http.StatusBadRequest, "application/json", object("unsupported_parameter", testRemoteText), federation.ErrUnsupportedParameter, "unsupported_parameter"},
		{"ShouldKeepNotFoundWithAnotherStatus", http.StatusBadRequest, "application/json", object("not_found", testRemoteText), federation.ErrNotFound, "not_found"},
		{"ShouldNotKeepInvalidRequest", http.StatusBadRequest, "application/json", object("invalid_request", testRemoteText), federation.ErrTemporarilyUnavailable, "invalid_request"},
		{"ShouldNotKeepInvalidClient", http.StatusUnauthorized, "application/json", object("invalid_client", testRemoteText), federation.ErrTemporarilyUnavailable, "invalid_client"},
		{"ShouldNotKeepInvalidClientWithBadRequest", http.StatusBadRequest, "application/json", object("invalid_client", testRemoteText), federation.ErrTemporarilyUnavailable, "invalid_client"},
		{"ShouldNotKeepServerError", http.StatusInternalServerError, "application/json", object("server_error", testRemoteText), federation.ErrTemporarilyUnavailable, "server_error"},
		{"ShouldNotKeepServerErrorWithAnotherStatus", http.StatusNotFound, "application/json", object("server_error", testRemoteText), federation.ErrTemporarilyUnavailable, "server_error"},
		{"ShouldKeepTemporarilyUnavailable", http.StatusServiceUnavailable, "application/json", object("temporarily_unavailable", testRemoteText), federation.ErrTemporarilyUnavailable, "temporarily_unavailable"},
		{"ShouldRetryLaterNotFoundWithStatusOfAServerError", http.StatusBadGateway, "application/json", object("not_found", testRemoteText), federation.ErrTemporarilyUnavailable, "not_found"},
		{"ShouldRetryLaterTooManyRequests", http.StatusTooManyRequests, "application/json", object("invalid_subject", testRemoteText), federation.ErrTemporarilyUnavailable, "invalid_subject"},
		{"ShouldRetryLaterRequestTimeout", http.StatusRequestTimeout, "text/plain", testRemoteText, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotKeepCodeWhichIsNotKnown", http.StatusBadRequest, "application/json", object("access_denied", testRemoteText), federation.ErrTemporarilyUnavailable, "access_denied"},
		{"ShouldNotKeepForbidden", http.StatusForbidden, "application/json", object("insufficient_scope", testRemoteText), federation.ErrTemporarilyUnavailable, "insufficient_scope"},
		{"ShouldReadNotFoundPageAsNotFound", http.StatusNotFound, "text/html", page, federation.ErrNotFound, ""},
		{"ShouldReadNotFoundWithoutBodyAsNotFound", http.StatusNotFound, "", "", federation.ErrNotFound, ""},
		{"ShouldReadNotFoundWithCodeWhichIsNotKnownAsNotFound", http.StatusNotFound, "application/json", object("no_such_mark", testRemoteText), federation.ErrNotFound, "no_such_mark"},
		{"ShouldNotReadErrorPage", http.StatusBadRequest, "text/html", page, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorPageOfAGateway", http.StatusBadGateway, "text/html", page, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorObjectWithAnotherContentType", http.StatusBadRequest, "text/html", object("not_found", testRemoteText), federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorObjectWithoutContentType", http.StatusBadRequest, "", object("not_found", testRemoteText), federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorPageWithTheContentTypeOfJSON", http.StatusBadRequest, "application/json", page, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorWhichIsNotAnObject", http.StatusBadRequest, "application/json", `["not_found"]`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorWhichIsTruncated", http.StatusBadRequest, "application/json", `{"error":"not_found"`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadErrorWithDuplicateMembers", http.StatusBadRequest, "application/json", `{"error":"not_found","error":"invalid_subject"}`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWhichIsNotAString", http.StatusBadRequest, "application/json", `{"error":["not_found"],"error_description":"` + testRemoteText + `"}`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWithControlCharacters", http.StatusBadRequest, "application/json", `{"error":"not_found\r\nX-Injected: 1"}`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWithQuote", http.StatusBadRequest, "application/json", `{"error":"not\"found"}`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWhichIsNotASCII", http.StatusBadRequest, "application/json", `{"error":"not_fo\u00fcnd"}`, federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWhichIsLong", http.StatusBadRequest, "application/json", object(strings.Repeat("a", 65), testRemoteText), federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadCodeWhichIsEmpty", http.StatusBadRequest, "application/json", object("", testRemoteText), federation.ErrTemporarilyUnavailable, ""},
		{"ShouldReadCodeWithoutDescription", http.StatusNotFound, "application/json", `{"error":"invalid_subject"}`, federation.ErrInvalidSubject, "invalid_subject"},
		{"ShouldReadCodeWithDescriptionWhichIsNotAString", http.StatusNotFound, "application/json", `{"error":"invalid_subject","error_description":{"a":1}}`, federation.ErrInvalidSubject, "invalid_subject"},
		{"ShouldNotReadErrorObjectWhichIsLarge", http.StatusNotFound, "application/json", object("invalid_subject", strings.Repeat("A", 8192)), federation.ErrNotFound, ""},
		{"ShouldNotReadSuccessWithAnotherStatus", http.StatusNoContent, federation.MediaTypeJWKSet, "", federation.ErrTemporarilyUnavailable, ""},
		{"ShouldNotReadSuccessWithStatusCreated", http.StatusCreated, federation.MediaTypeJWKSet, "k.e.y", federation.ErrTemporarilyUnavailable, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewEndpoint(t, func(rw http.ResponseWriter, _ *http.Request) {
				if tc.contentType != "" {
					rw.Header().Set("Content-Type", tc.contentType)
				}

				rw.WriteHeader(tc.status)

				_, _ = rw.Write([]byte(tc.body))
			})

			for i, call := range testEndpointCalls() {
				actual, err := call(t.Context(), e.client(nil), testEndpointURL)

				assert.Equal(t, i+1, e.f.Requests(""))
				assert.Empty(t, actual)

				testAssertError(t, err, tc.expected)

				// 1.0 Section 8.9: the error of another Entity is not the error of this one.
				assert.NotErrorIs(t, err, federation.ErrServerError)
				assert.NotErrorIs(t, err, federation.ErrInvalidClient)
				assert.NotErrorIs(t, err, federation.ErrInvalidRequest)

				var coded *federation.Error

				require.ErrorAs(t, err, &coded)
				assert.Equal(t, tc.expected.Status, coded.Status)
				assert.NotContains(t, coded.Description, testRemoteText)

				remote := testEndpointError(err)

				require.NotNil(t, remote)
				assert.Equal(t, tc.status, remote.Status)
				assert.Equal(t, tc.code, remote.Code)

				recorder := httptest.NewRecorder()

				federation.WriteError(recorder, err)

				assert.Equal(t, tc.expected.Status, recorder.Code)
				assert.NotContains(t, recorder.Body.String(), testRemoteText)
				assert.NotContains(t, recorder.Body.String(), "<html>")
			}
		})
	}

	t.Run("ShouldKeepDescriptionOnlyInCause", func(t *testing.T) {
		e := testNewEndpoint(t, testStatusBody(http.StatusNotFound, "application/json", object("invalid_subject", testRemoteText)))

		_, err := e.client(nil).HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)

		var coded *federation.Error

		require.ErrorAs(t, err, &coded)

		assert.Equal(t, federation.ErrInvalidSubject.Description, coded.Description)
		assert.Contains(t, err.Error(), `"`+testRemoteText+`"`)
		assert.Contains(t, testEndpointError(err).Error(), `"`+testRemoteText+`"`)
		assert.Contains(t, testEndpointError(err).Error(), "invalid_subject")
		assert.Contains(t, testEndpointError(err).Error(), "404")
	})

	t.Run("ShouldBoundAndQuoteDescription", func(t *testing.T) {
		testCases := []struct {
			name        string
			description string
			refused     []string
		}{
			{"ShouldBoundLongDescription", strings.Repeat("A", 3000), []string{strings.Repeat("A", 300)}},
			{"ShouldQuoteControlCharacters", "line\r\n2026-12-13 ERROR forged\x1b[31m\x00\u2028\u202e end", []string{"\r", "\n", "\x1b", "\x00", "\u2028", "\u202e"}},
			{"ShouldQuoteQuotes", `a" and "b`, []string{`a" and "b`}},
			{"ShouldBoundMultibyteDescription", strings.Repeat("\u00e9", 1500), []string{"\u00e9", "\ufffd"}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				e := testNewEndpoint(t, testStatusBody(http.StatusBadRequest, "application/json", object("invalid_request", tc.description)))

				_, err := e.client(nil).HistoricalKeys(t.Context(), testEndpointID, testEndpointURL)
				require.Error(t, err)

				assert.Less(t, len(err.Error()), 2048)

				for _, refused := range tc.refused {
					assert.NotContains(t, err.Error(), refused)
				}

				remote := testEndpointError(err)

				require.NotNil(t, remote)
				assert.Equal(t, "invalid_request", remote.Code)
			})
		}
	})

	t.Run("ShouldNotKeepAssertionWhichTheEndpointReturns", func(t *testing.T) {
		testCases := []struct {
			name string
			echo func(assertion, jti string) (code, description string)
			code string
		}{
			{"ShouldDropDescriptionWithAssertion", func(assertion, _ string) (string, string) {
				return "invalid_client", "The assertion " + assertion + " is refused, " + assertion
			}, "invalid_client"},
			{"ShouldDropDescriptionWithSignature", func(assertion, _ string) (string, string) {
				return "invalid_client", "The signature " + strings.Split(assertion, ".")[2] + " is refused"
			}, "invalid_client"},
			{"ShouldDropDescriptionWithPayload", func(assertion, _ string) (string, string) {
				return "invalid_client", "The payload " + strings.Split(assertion, ".")[1] + " is refused"
			}, "invalid_client"},
			{"ShouldDropDescriptionWithHeaderAndPayload", func(assertion, _ string) (string, string) {
				return "invalid_client", assertion[:strings.LastIndex(assertion, ".")] + " is refused"
			}, "invalid_client"},
			{"ShouldDropDescriptionWithIdentifier", func(_, jti string) (string, string) {
				return "invalid_client", "The identifier " + jti + " is refused"
			}, "invalid_client"},
			{"ShouldDropDescriptionWithPartOfSignature", func(assertion, _ string) (string, string) {
				signature := strings.Split(assertion, ".")[2]

				return "invalid_client", "The signature ..." + signature[len(signature)-24:] + " is refused"
			}, "invalid_client"},
			{"ShouldDropDescriptionWithPartOfIdentifier", func(_, jti string) (string, string) {
				return "invalid_client", "The identifier " + jti[4:28] + "... is refused"
			}, "invalid_client"},
			{"ShouldDropCodeWithPartOfSignature", func(assertion, _ string) (string, string) {
				return strings.Split(assertion, ".")[2][:40], "is refused"
			}, ""},
			{"ShouldKeepDescriptionWithoutAssertion", func(_, _ string) (string, string) {
				return "invalid_client", "The assertion is refused"
			}, "invalid_client"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				var sent atomic.Pointer[string]

				e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
					require.NoError(t, r.ParseForm())

					value := r.PostForm.Get("client_assertion")

					sent.Store(&value)

					code, description := tc.echo(value, testSegment(t, value, 1)["jti"].(string))

					testStatusBody(http.StatusUnauthorized, "application/json", object(code, description))(rw, r)
				})

				for _, call := range testEndpointCalls() {
					_, err := call(t.Context(), e.client(e.entity.Signer()), testEndpointURL)

					testAssertError(t, err, federation.ErrTemporarilyUnavailable)

					assertion := *sent.Load()

					require.NotEmpty(t, assertion)

					segments, jti := strings.Split(assertion, "."), testSegment(t, assertion, 1)["jti"].(string)

					for _, secret := range []string{assertion, segments[1], segments[2], segments[2][len(segments[2])-24:], segments[2][:40], jti, jti[4:28]} {
						assert.NotContains(t, err.Error(), secret)
					}

					assert.Equal(t, tc.code, testEndpointError(err).Code)
					assert.Equal(t, tc.name == "ShouldKeepDescriptionWithoutAssertion" || tc.name == "ShouldDropCodeWithPartOfSignature", strings.Contains(err.Error(), "is refused"))
				}
			})
		}
	})

	t.Run("ShouldNotSendAssertionInTheURL", func(t *testing.T) {
		var seen atomic.Pointer[http.Request]

		e := testNewEndpoint(t, func(rw http.ResponseWriter, r *http.Request) {
			seen.Store(r)

			testBody(federation.MediaTypeJWKSet, "k.e.y")(rw, r)
		})

		var logged, hooked []string

		// The log hooks do not see a request with the assertion, and the hook which instruments the client does.
		client := e.client(e.entity.Signer())
		client.Client.RequestLogHook = func(_ *slog.Logger, r *http.Request, _ int) {
			hooked = append(hooked, r.Method+" "+r.URL.String())
		}
		client.Client.ResponseLogHook = func(_ *slog.Logger, r *http.Response) {
			hooked = append(hooked, r.Request.Method+" "+r.Request.URL.String())
		}
		client.Client.AttemptHook = func(_ context.Context, info resilient.AttemptInfo) {
			logged = append(logged, info.Request.Method+" "+info.Request.URL.String())
		}

		for _, call := range testEndpointCalls() {
			_, _ = call(t.Context(), client, testEndpointURL)

			r := seen.Load()

			assert.NotContains(t, r.URL.String(), "client_assertion")
			assert.Empty(t, r.Header.Get("Authorization"))
		}

		assert.Empty(t, hooked)
		require.Len(t, logged, 6)

		for _, line := range logged {
			assert.Equal(t, "POST "+testEndpointURL, line)
		}
	})
}

func TestEndpointClientAssertion(t *testing.T) {
	f := federationtest.New(t)

	client, evil := f.AddEntity(testClientID), f.AddEntity(testEvilID)

	keys := client.TrustAnchor().Keys

	t.Run("ShouldSignAssertion", func(t *testing.T) {
		before := time.Now().Unix()

		assertion, err := federation.NewEndpointClientAssertion(t.Context(), client.Signer(), testClientID, testEndpointID, 90*time.Second, nil)
		require.NoError(t, err)

		after := time.Now().Unix()

		key, err := client.Signer().SigningKey(t.Context())
		require.NoError(t, err)

		header, claims := testSegment(t, assertion, 0), testSegment(t, assertion, 1)

		// OpenID Connect Core 1.0 Section 9 and 1.0 Section 8.8.
		assert.Equal(t, map[string]any{"typ": "JWT", "alg": "EdDSA", "kid": key.KeyID}, header)
		assert.Len(t, claims, 6)
		assert.Equal(t, testClientID, claims["iss"])
		assert.Equal(t, testClientID, claims["sub"])
		assert.Equal(t, testEndpointID, claims["aud"])

		jti, ok := claims["jti"].(string)
		require.True(t, ok)

		raw, err := base64.RawURLEncoding.DecodeString(jti)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(raw), 16)

		issued, expires := testInteger(t, claims["iat"]), testInteger(t, claims["exp"])

		assert.GreaterOrEqual(t, issued, before)
		assert.LessOrEqual(t, issued, after)
		assert.Equal(t, issued+90, expires)

		issuer, verified, until, err := federation.VerifyEndpointClientAssertion(assertion, testEndpointID, keys, nil)
		require.NoError(t, err)

		assert.Equal(t, testClientID, issuer)
		assert.Equal(t, jti, verified)
		assert.Equal(t, time.Unix(expires, 0), until)

		unverified, err := federation.UnverifiedEndpointClientAssertionIssuer(assertion)
		require.NoError(t, err)
		assert.Equal(t, testClientID, unverified)
	})

	t.Run("ShouldNotReuseIdentifier", func(t *testing.T) {
		seen := map[any]struct{}{}

		for range 16 {
			assertion, err := federation.NewEndpointClientAssertion(t.Context(), client.Signer(), testClientID, testEndpointID, 0, nil)
			require.NoError(t, err)

			claims := testSegment(t, assertion, 1)

			seen[claims["jti"]] = struct{}{}

			assert.Equal(t, testInteger(t, claims["iat"])+int64(federation.DefaultEndpointClientAssertionLifespan/time.Second), testInteger(t, claims["exp"]))
		}

		assert.Len(t, seen, 16)
	})

	t.Run("ShouldRefuseToSign", func(t *testing.T) {
		testCases := []struct {
			name     string
			signer   federation.Signer
			entity   string
			audience string
			lifespan time.Duration
		}{
			{"ShouldRefuseNilSigner", nil, testClientID, testEndpointID, time.Minute},
			{"ShouldRefuseEntityWhichIsEmpty", client.Signer(), "", testEndpointID, time.Minute},
			{"ShouldRefuseEntityWhichIsNotAnIdentifier", client.Signer(), "client.example", testEndpointID, time.Minute},
			{"ShouldRefuseAudienceWhichIsEmpty", client.Signer(), testClientID, "", time.Minute},
			{"ShouldRefuseAudienceWhichIsNotAnIdentifier", client.Signer(), testClientID, "http://endpoint.example", time.Minute},
			{"ShouldRefuseAudienceWhichIsAnEndpoint", client.Signer(), testClientID, "https://endpoint.example/list?a=1", time.Minute},
			{"ShouldRefuseNegativeLifespan", client.Signer(), testClientID, testEndpointID, -time.Minute},
			{"ShouldRefuseLifespanUnderASecond", client.Signer(), testClientID, testEndpointID, time.Millisecond},
			{"ShouldRefuseLifespanOverTheMaximum", client.Signer(), testClientID, testEndpointID, federation.MaxEndpointClientAssertionLifespan + time.Second},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				assertion, err := federation.NewEndpointClientAssertion(t.Context(), tc.signer, tc.entity, tc.audience, tc.lifespan, nil)

				testAssertError(t, err, federation.ErrServerError)
				assert.Empty(t, assertion)
			})
		}

		assertion, err := federation.NewEndpointClientAssertion(t.Context(), client.Signer(), testClientID, testEndpointID, federation.MaxEndpointClientAssertionLifespan, nil)
		require.NoError(t, err)

		_, _, _, err = federation.VerifyEndpointClientAssertion(assertion, testEndpointID, keys, nil)
		require.NoError(t, err)
	})

	now := f.Now()

	valid := func(mutate ...func(claims map[string]any)) map[string]any {
		claims := map[string]any{
			"iss": testClientID, "sub": testClientID, "aud": testEndpointID, "jti": "an-identifier", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}

		for _, change := range mutate {
			change(claims)
		}

		return claims
	}

	t.Run("ShouldVerifyClaims", func(t *testing.T) {
		limit := int64(federation.MaxEndpointClientAssertionLifespan / time.Second)

		testCases := []struct {
			name   string
			claims map[string]any
			skew   time.Duration
			ok     bool
		}{
			{"ShouldAcceptAudienceString", valid(), 0, true},
			{"ShouldAcceptAudienceArrayOfOne", valid(testPut("aud", []string{testEndpointID})), 0, true},
			{"ShouldAcceptWithoutIssuedAt", valid(testDelete("iat")), 0, true},
			{"ShouldAcceptOtherClaims", valid(testPut("client_id", testEvilID), testPut("scope", "x")), 0, true},
			{"ShouldAcceptExpirationAtTheMaximum", valid(testPut("exp", now.Unix()+limit)), 0, true},
			{"ShouldAcceptExpirationOverTheMaximumWithinTheClockSkew", valid(testPut("exp", now.Unix()+limit+30)), 30 * time.Second, true},
			{"ShouldAcceptExpiredWithinTheClockSkew", valid(testPut("exp", now.Unix()-10)), 30 * time.Second, true},
			{"ShouldAcceptNotBeforeInThePast", valid(testPut("nbf", now.Unix())), 0, true},
			{"ShouldRefuseTwoAudiences", valid(testPut("aud", []string{testEndpointID, testEvilID})), 0, false},
			{"ShouldRefuseTheSameAudienceTwice", valid(testPut("aud", []string{testEndpointID, testEndpointID})), 0, false},
			{"ShouldRefuseAnotherAudience", valid(testPut("aud", testEvilID)), 0, false},
			{"ShouldRefuseAnotherAudienceInAnArray", valid(testPut("aud", []string{testEvilID})), 0, false},
			{"ShouldRefuseAudienceOfAnEndpointOfTheEntity", valid(testPut("aud", testEndpointURL)), 0, false},
			{"ShouldRefuseAudienceWithTrailingSlash", valid(testPut("aud", testEndpointID+"/")), 0, false},
			{"ShouldRefuseAudienceInAnotherCase", valid(testPut("aud", "https://ENDPOINT.example")), 0, false},
			{"ShouldRefuseEmptyAudienceArray", valid(testPut("aud", []string{})), 0, false},
			{"ShouldRefuseEmptyAudience", valid(testPut("aud", "")), 0, false},
			{"ShouldRefuseAudienceWhichIsANumber", valid(testPut("aud", 1)), 0, false},
			{"ShouldRefuseAudienceWhichIsNull", valid(testPut("aud", nil)), 0, false},
			{"ShouldRefuseAudienceWhichIsAnObject", valid(testPut("aud", map[string]any{"0": testEndpointID})), 0, false},
			{"ShouldRefuseAudienceArrayWithANumber", valid(testPut("aud", []any{testEndpointID, 1})), 0, false},
			{"ShouldRefuseNestedAudienceArray", valid(testPut("aud", []any{[]string{testEndpointID}})), 0, false},
			{"ShouldRefuseMissingAudience", valid(testDelete("aud")), 0, false},
			{"ShouldRefuseSubjectWhichIsNotTheIssuer", valid(testPut("sub", testEvilID)), 0, false},
			{"ShouldRefuseIssuerWhichIsNotTheSubject", valid(testPut("iss", testEvilID)), 0, false},
			{"ShouldRefuseSubjectWithTrailingSlash", valid(testPut("sub", testClientID+"/")), 0, false},
			{"ShouldRefuseMissingSubject", valid(testDelete("sub")), 0, false},
			{"ShouldRefuseMissingIssuer", valid(testDelete("iss")), 0, false},
			{"ShouldRefuseIssuerWhichIsNotAnIdentifier", valid(testPut("iss", "client"), testPut("sub", "client")), 0, false},
			{"ShouldRefuseIssuerWhichIsNotAString", valid(testPut("iss", []string{testClientID}), testPut("sub", []string{testClientID})), 0, false},
			{"ShouldRefuseExpired", valid(testPut("exp", now.Unix()-1)), 0, false},
			{"ShouldRefuseExpiredNow", valid(testPut("exp", now.Unix())), 0, false},
			{"ShouldRefuseExpiredBeyondTheClockSkew", valid(testPut("exp", now.Unix()-31)), 30 * time.Second, false},
			{"ShouldRefuseMissingExpiration", valid(testDelete("exp")), 0, false},
			{"ShouldRefuseExpirationWhichIsAString", valid(testPut("exp", "1")), 0, false},
			{"ShouldAcceptExpirationOverTheMaximumWithinTheDefaultClockSkew", valid(testPut("exp", now.Unix()+limit+10)), 0, true},
			{"ShouldRefuseExpirationOverTheMaximum", valid(testPut("exp", now.Unix()+limit+11)), 0, false},
			{"ShouldRefuseExpirationOverTheMaximumWithoutAClockSkew", valid(testPut("exp", now.Unix()+limit+1)), -1, false},
			{"ShouldRefuseExpirationOverTheMaximumBeyondTheClockSkew", valid(testPut("exp", now.Unix()+limit+31)), 30 * time.Second, false},
			{"ShouldRefuseExpirationFarInTheFuture", valid(testPut("exp", now.Add(24*time.Hour).Unix())), 0, false},
			{"ShouldRefuseMissingIdentifier", valid(testDelete("jti")), 0, false},
			{"ShouldRefuseEmptyIdentifier", valid(testPut("jti", "")), 0, false},
			{"ShouldRefuseIdentifierWhichIsANumber", valid(testPut("jti", 7)), 0, false},
			{"ShouldRefuseIdentifierWhichIsLong", valid(testPut("jti", strings.Repeat("a", 257))), 0, false},
			{"ShouldAcceptIssuedAtInTheFutureWithinTheDefaultClockSkew", valid(testPut("iat", now.Unix()+10)), 0, true},
			{"ShouldRefuseIssuedAtInTheFuture", valid(testPut("iat", now.Unix()+11)), 0, false},
			{"ShouldRefuseIssuedAtInTheFutureWithoutAClockSkew", valid(testPut("iat", now.Unix()+1)), -1, false},
			{"ShouldRefuseIssuedAtWhichIsAString", valid(testPut("iat", "now")), 0, false},
			{"ShouldRefuseNotBeforeInTheFuture", valid(testPut("nbf", now.Unix()+11)), 0, false},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				assertion := testSignTyped(t, client, "JWT", tc.claims)

				issuer, jti, expires, err := federation.VerifyEndpointClientAssertion(assertion, testEndpointID, keys, &federation.Options{Clock: f, ClockSkew: tc.skew})

				if tc.ok {
					require.NoError(t, err)

					assert.Equal(t, testClientID, issuer)
					assert.Equal(t, "an-identifier", jti)
					assert.Equal(t, time.Unix(testInteger(t, testSegment(t, assertion, 1)["exp"]), 0).Add(tc.skew), expires)

					return
				}

				testAssertError(t, err, federation.ErrInvalidClient)
				assert.Empty(t, issuer)
				assert.Empty(t, jti)
				assert.True(t, expires.IsZero())
				assert.NotContains(t, err.Error(), assertion)
			})
		}
	})

	t.Run("ShouldAcceptIdentifierOfTheLargestLength", func(t *testing.T) {
		_, jti, _, err := federation.VerifyEndpointClientAssertion(testSignTyped(t, client, "JWT", valid(testPut("jti", strings.Repeat("a", 256)))), testEndpointID, keys, f.Options())

		require.NoError(t, err)
		assert.Len(t, jti, 256)
	})

	t.Run("ShouldRoundExpirationWithAFractionUp", func(t *testing.T) {
		assertion := testSignTyped(t, client, "JWT", valid(testPut("exp", json.RawMessage(testNumber(now.Unix()+10)+".5"))))

		_, _, expires, err := federation.VerifyEndpointClientAssertion(assertion, testEndpointID, keys, f.Options())

		require.NoError(t, err)
		assert.Equal(t, now.Unix()+11, expires.Unix())
	})

	t.Run("ShouldVerifySignatureBeforeClaims", func(t *testing.T) {
		assertion := testSignTyped(t, evil, "JWT", valid(testPut("aud", testEvilID)))

		_, _, _, err := federation.VerifyEndpointClientAssertion(assertion, testEndpointID, keys, f.Options())

		testAssertError(t, err, federation.ErrInvalidClient)
		assert.NotContains(t, err.Error(), "aud")
	})

	t.Run("ShouldVerifySignatureWithKeysOfCallerOnly", func(t *testing.T) {
		opts := f.Options()

		testCases := []struct {
			name      string
			assertion string
			keys      *jose.JSONWebKeySet
			expected  *federation.Error
		}{
			{"ShouldRefuseKeyOfAnotherEntity", testSignTyped(t, evil, "JWT", valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseKeyOfAnotherEntityWithTheSameKeyID", testSignBy(t, testImpersonate(t, evil, client), "JWT", valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseSignatureWhichIsChanged", testChangeSignature(t, testSignTyped(t, client, "JWT", valid())), keys, federation.ErrInvalidClient},
			{"ShouldRefusePayloadWhichIsChanged", testChangePayload(t, testSignTyped(t, client, "JWT", valid()), valid(testPut("jti", "another"))), keys, federation.ErrInvalidClient},
			{"ShouldRefuseEmbeddedKey", testSignEmbedded(t, evil, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseEmbeddedKeyOfTheClient", testSignEmbedded(t, client, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseEmbeddedKeyBesideKeyID", testUnsigned(t, map[string]any{"typ": "JWT", "alg": "EdDSA", "kid": "a", "jwk": evil.TrustAnchor().Keys.Keys[0]}, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseAlgorithmNone", testUnsigned(t, map[string]any{"typ": "JWT", "alg": "none", "kid": keys.Keys[0].KeyID}, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseAlgorithmNoneWithoutSignature", strings.TrimSuffix(testUnsigned(t, map[string]any{"typ": "JWT", "alg": "none", "kid": keys.Keys[0].KeyID}, valid()), "AA"), keys, federation.ErrInvalidClient},
			{"ShouldRefuseAlgorithmHS256", testUnsigned(t, map[string]any{"typ": "JWT", "alg": "HS256", "kid": keys.Keys[0].KeyID}, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseMissingKeyID", testUnsigned(t, map[string]any{"typ": "JWT", "alg": "EdDSA"}, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseCriticalHeader", testUnsigned(t, map[string]any{"typ": "JWT", "alg": "EdDSA", "kid": keys.Keys[0].KeyID, "crit": []string{"x"}, "x": 1}, valid()), keys, federation.ErrInvalidClient},
			{"ShouldRefuseTextWhichIsNotAJWT", "not a jwt", keys, federation.ErrInvalidClient},
			{"ShouldRefuseEmptyText", "", keys, federation.ErrInvalidClient},
			{"ShouldRefuseJSONSerialization", `{"payload":"e30","signatures":[]}`, keys, federation.ErrInvalidClient},
			{"ShouldRefuseLargeAssertion", testSignTyped(t, client, "JWT", valid(testPut("pad", strings.Repeat("a", 16384)))), keys, federation.ErrInvalidClient},
			{"ShouldRefuseNilKeys", testSignTyped(t, client, "JWT", valid()), nil, federation.ErrServerError},
			{"ShouldRefuseEmptyKeys", testSignTyped(t, client, "JWT", valid()), &jose.JSONWebKeySet{}, federation.ErrServerError},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				issuer, jti, expires, err := federation.VerifyEndpointClientAssertion(tc.assertion, testEndpointID, tc.keys, opts)

				testAssertError(t, err, tc.expected)
				assert.Empty(t, issuer)
				assert.Empty(t, jti)
				assert.True(t, expires.IsZero())

				if len(tc.assertion) > 20 {
					assert.NotContains(t, err.Error(), tc.assertion)
				}
			})
		}

		_, _, _, err := federation.VerifyEndpointClientAssertion(testSignTyped(t, client, "JWT", valid()), "endpoint.example", keys, opts)
		testAssertError(t, err, federation.ErrServerError)

		_, _, _, err = federation.VerifyEndpointClientAssertion(testSignTyped(t, client, "JWT", valid()), testEndpointID, keys, &federation.Options{Clock: f, Algorithms: []jose.SignatureAlgorithm{jose.ES256}})
		testAssertError(t, err, federation.ErrInvalidClient)
	})

	t.Run("ShouldRefuseEveryOtherJWTAsAnAssertion", func(t *testing.T) {
		for _, typ := range []string{
			federation.TypeEntityStatement, federation.TypeTrustMark, federation.TypeTrustMarkDelegation, federation.TypeResolveResponse, federation.TypeJWKSet,
			federation.TypeTrustMarkStatusResponse, federation.TypeExplicitRegistrationResponse, "jwt", "application/jwt", "at+jwt", "client-authentication+jwt", "JWT ", "x+jwt",
		} {
			_, _, _, err := federation.VerifyEndpointClientAssertion(testSignTyped(t, client, typ, valid()), testEndpointID, keys, f.Options())

			testAssertError(t, err, federation.ErrInvalidClient)
		}

		for _, typ := range []any{nil, "", 1, []string{"JWT"}} {
			header := map[string]any{"typ": typ, "alg": "EdDSA", "kid": keys.Keys[0].KeyID}

			_, _, _, err := federation.VerifyEndpointClientAssertion(testSignHeader(t, client, header, valid()), testEndpointID, keys, f.Options())

			testAssertError(t, err, federation.ErrInvalidClient)
		}

		// OpenID Connect Core 1.0 Section 9 does not define a 'typ' header parameter.
		_, _, _, err := federation.VerifyEndpointClientAssertion(testSignUntyped(t, client, valid()), testEndpointID, keys, f.Options())
		require.NoError(t, err)

		// 1.0 Section 12.2.1: the Entity Configuration of an explicit registration request has an audience.
		registration := valid(testPut("jwks", keys), testPut("authority_hints", []string{testAnchorID}), testPut("metadata", map[string]any{federation.EntityTypeOpenIDRelyingParty: map[string]any{}}))

		_, err = federation.ParseEntityStatement(testSignTyped(t, client, federation.TypeEntityStatement, registration), federation.KindExplicitRegistrationRequest, f.Options())
		require.NoError(t, err)

		_, _, _, err = federation.VerifyEndpointClientAssertion(testSignTyped(t, client, federation.TypeEntityStatement, registration), testEndpointID, keys, f.Options())
		testAssertError(t, err, federation.ErrInvalidClient)
	})

	t.Run("ShouldRefuseAnAssertionAsEveryOtherJWT", func(t *testing.T) {
		assertion, err := federation.NewEndpointClientAssertion(t.Context(), client.Signer(), testClientID, testEndpointID, time.Minute, nil)
		require.NoError(t, err)

		full := testSignTyped(t, client, "JWT", valid(
			testPut("jwks", keys), testPut("keys", keys.Keys), testPut("trust_mark_type", testMarkListed), testPut("trust_mark", "a.b.c"), testPut("status", federation.StatusActive),
			testPut("metadata", map[string]any{}), testPut("trust_chain", []string{}),
		))

		_, _, _, err = federation.VerifyEndpointClientAssertion(full, testEndpointID, keys, f.Options())
		require.NoError(t, err)

		for _, compact := range []string{assertion, full} {
			for _, kind := range []federation.StatementKind{federation.KindEntityStatement, federation.KindExplicitRegistrationRequest, federation.KindExplicitRegistrationResponse} {
				_, err = federation.ParseEntityStatement(compact, kind, nil)
				require.Error(t, err)
			}

			_, err = federation.ParseTrustMark(compact, nil)
			require.Error(t, err)

			_, err = federation.VerifyTrustMarkStatusResponse(compact, testClientID, "a.b.c", keys, nil)
			testAssertError(t, err, federation.ErrInvalidTrustChain)

			_, err = federation.VerifyResolveResponse(compact, testClientID, testClientID, testEndpointID, keys, nil)
			testAssertError(t, err, federation.ErrInvalidTrustChain)

			_, err = federation.VerifyHistoricalKeys(compact, testClientID, keys, nil)
			testAssertError(t, err, federation.ErrInvalidTrustChain)

			_, _, err = federation.VerifySignedJWKS(compact, testClientID, keys, nil)
			testAssertError(t, err, federation.ErrInvalidMetadata)
		}

		for _, typ := range []string{"JWT", "jwt", "application/JWT"} {
			_, err = federation.ParseTrustMark(full, &federation.Options{TrustMarkTypes: map[string][]string{testMarkListed: {typ}}})
			testAssertError(t, err, federation.ErrServerError)
		}
	})

	t.Run("ShouldReadUnverifiedIssuer", func(t *testing.T) {
		testCases := []struct {
			name      string
			assertion string
			expected  string
		}{
			{"ShouldReadIssuer", testSignTyped(t, client, "JWT", valid()), testClientID},
			{"ShouldReadIssuerWhichDidNotSign", testSignTyped(t, evil, "JWT", valid()), testClientID},
			{"ShouldReadIssuerWithoutSignature", testUnsigned(t, map[string]any{"alg": "none"}, valid()), testClientID},
			{"ShouldRefuseIssuerWhichIsNotAnIdentifier", testSignTyped(t, client, "JWT", valid(testPut("iss", "http://client.example"))), ""},
			{"ShouldRefuseIssuerWhichIsNotAString", testSignTyped(t, client, "JWT", valid(testPut("iss", []string{testClientID}))), ""},
			{"ShouldRefuseMissingIssuer", testSignTyped(t, client, "JWT", valid(testDelete("iss"))), ""},
			{"ShouldRefuseDuplicateIssuer", "e30." + testEncodeSegment(`{"iss":"https://client.example","iss":"https://evil.example"}`) + ".AA", ""},
			{"ShouldRefusePayloadWhichIsNotAnObject", "e30." + testEncodeSegment(`["https://client.example"]`) + ".AA", ""},
			{"ShouldRefusePayloadWhichIsNotEncoded", "e30.{}.AA", ""},
			{"ShouldRefuseTwoSegments", "e30." + testEncodeSegment(`{"iss":"https://client.example"}`), ""},
			{"ShouldRefuseEmptyText", "", ""},
			{"ShouldRefuseLargeAssertion", testSignTyped(t, client, "JWT", valid(testPut("pad", strings.Repeat("a", 16384)))), ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				issuer, err := federation.UnverifiedEndpointClientAssertionIssuer(tc.assertion)

				if tc.expected != "" {
					require.NoError(t, err)
					assert.Equal(t, tc.expected, issuer)

					return
				}

				testAssertError(t, err, federation.ErrInvalidClient)
				assert.Empty(t, issuer)
			})
		}
	})
}

func TestEndpointTrustMarkStatusClient(t *testing.T) {
	type answer struct {
		signer *federationtest.Entity
		typ    string
		claims func(m *testMarks, mark string) map[string]any
	}

	claims := func(status string, mutate ...func(claims map[string]any)) func(m *testMarks, mark string) map[string]any {
		return func(m *testMarks, mark string) map[string]any {
			c := map[string]any{"iss": testMarkIssuerID, "iat": m.f.Now().Unix(), "trust_mark": mark, "status": status}

			for _, change := range mutate {
				change(c)
			}

			return c
		}
	}

	setup := func(t *testing.T, respond func(m *testMarks, rw http.ResponseWriter, mark string)) (m *testMarks, chain *federation.TrustChain, client *federation.EndpointTrustMarkStatusClient, requests *atomic.Pointer[testRequest]) {
		t.Helper()

		m = testNewMarks(t)

		m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"federation_trust_mark_status_endpoint": testStatusEndpoint}})

		requests = &atomic.Pointer[testRequest]{}

		m.f.Handle(testStatusHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)

			requests.Store(&testRequest{method: r.Method, uri: r.URL.RequestURI(), contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), body: string(body)})

			form, _ := url.ParseQuery(string(body))

			respond(m, rw, form.Get("trust_mark"))
		}))

		chain, err := m.validator.Chains.Resolve(t.Context(), testMarkIssuerID)
		require.NoError(t, err)

		client = &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: m.f.HTTPClient()}}

		return m, chain, client, requests
	}

	signed := func(a func(m *testMarks) answer) func(m *testMarks, rw http.ResponseWriter, mark string) {
		return func(m *testMarks, rw http.ResponseWriter, mark string) {
			have := a(m)

			compact, err := federation.Sign(context.Background(), have.signer.Signer(), have.typ, have.claims(m, mark), nil)
			if err != nil {
				rw.WriteHeader(http.StatusInternalServerError)

				return
			}

			rw.Header().Set("Content-Type", federation.MediaTypeTrustMarkStatusResponse)

			_, _ = rw.Write([]byte(compact))
		}
	}

	testCases := []struct {
		name     string
		answer   func(m *testMarks) answer
		expected string
		err      *federation.Error
	}{
		{"ShouldReturnActive", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive)}
		}, federation.StatusActive, nil},
		{"ShouldReturnRevoked", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusRevoked)}
		}, federation.StatusRevoked, nil},
		{"ShouldReturnStatusWhichIsNotKnown", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims("suspended")}
		}, "suspended", nil},
		{"ShouldRefuseAnswerAboutAnotherMark", func(m *testMarks) answer {
			other := m.mark(t, m.tmi, testEvilID, testMarkListed)

			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive, testPut("trust_mark", other))}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerWithoutMark", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive, testDelete("trust_mark"))}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerOfAnotherEntity", func(m *testMarks) answer {
			return answer{m.evil, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive)}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerWhichNamesAnotherIssuer", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive, testPut("iss", testEvilID))}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerWithAnotherType", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMark, claims(federation.StatusActive)}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerFromTheFuture", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive, testPut("iat", m.f.Now().Add(time.Hour).Unix()))}
		}, "", federation.ErrInvalidTrustChain},
		{"ShouldRefuseAnswerWithoutStatus", func(m *testMarks) answer {
			return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive, testDelete("status"))}
		}, "", federation.ErrInvalidTrustChain},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m, chain, client, requests := setup(t, signed(tc.answer))

			mark := m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))

			status, err := client.TrustMarkStatus(t.Context(), chain, mark, m.f.Options())

			r := requests.Load()

			require.NotNil(t, r)

			// 1.0 Section 8.4.1.
			assert.Equal(t, http.MethodPost, r.method)
			assert.Equal(t, "/status?tenant=a", r.uri)
			assert.Equal(t, "trust_mark="+mark, r.body)
			assert.Equal(t, 1, m.f.Requests(testStatusHost))

			if tc.err == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, status)

				return
			}

			testAssertError(t, err, tc.err)
			assert.NotErrorIs(t, err, federation.ErrNotFound)
			assert.Empty(t, status)
		})
	}

	active := signed(func(m *testMarks) answer {
		return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(federation.StatusActive)}
	})

	t.Run("ShouldReturnNotFoundOfIssuerWhichDoesNotKnowTheMark", func(t *testing.T) {
		m, chain, client, _ := setup(t, func(_ *testMarks, rw http.ResponseWriter, _ string) {
			testStatusBody(http.StatusNotFound, "application/json", `{"error":"not_found","error_description":"The Trust Mark is not known."}`)(rw, nil)
		})

		status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

		testAssertError(t, err, federation.ErrNotFound)
		assert.Empty(t, status)
	})

	t.Run("ShouldReturnNotFoundOfEveryNotFoundStatus", func(t *testing.T) {
		// 1.0 Section 8.4.2.
		for _, body := range []string{`{"error":"invalid_subject"}`, `{"error":"server_error"}`, `{"error":"temporarily_unavailable"}`, `{"error":"invalid_request"}`, `{"error":"no_such_mark"}`, `<html></html>`, ``} {
			for _, contentType := range []string{"application/json", "text/html"} {
				m, chain, client, _ := setup(t, func(_ *testMarks, rw http.ResponseWriter, _ string) {
					testStatusBody(http.StatusNotFound, contentType, body)(rw, nil)
				})

				status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

				testAssertError(t, err, federation.ErrNotFound)
				assert.Empty(t, status)
				assert.Equal(t, http.StatusNotFound, testEndpointError(err).Status)
			}
		}
	})

	t.Run("ShouldNotReturnNotFoundOfCodeWithAnotherStatus", func(t *testing.T) {
		for _, code := range []int{http.StatusBadGateway, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
			m, chain, client, _ := setup(t, func(_ *testMarks, rw http.ResponseWriter, _ string) {
				testStatusBody(code, "application/json", `{"error":"not_found"}`)(rw, nil)
			})

			mark := m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))

			status, err := client.TrustMarkStatus(t.Context(), chain, mark, m.f.Options())

			m.validator.Status = client

			_, invalid := m.validate(t, mark)

			testAssertError(t, err, federation.ErrTemporarilyUnavailable)
			assert.NotErrorIs(t, err, federation.ErrNotFound)
			assert.Empty(t, status)
			assert.Equal(t, code, testEndpointError(err).Status)
			testAssertError(t, invalid, federation.ErrTemporarilyUnavailable)
			assert.NotErrorIs(t, invalid, federation.ErrInvalidTrustChain)
		}
	})

	t.Run("ShouldNotReturnNotFoundOfIssuerWhichFails", func(t *testing.T) {
		for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest, http.StatusInternalServerError, http.StatusFound} {
			m, chain, client, _ := setup(t, func(_ *testMarks, rw http.ResponseWriter, _ string) {
				testStatusBody(code, "text/html", "<html></html>")(rw, nil)
			})

			status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

			require.Error(t, err)
			assert.NotErrorIs(t, err, federation.ErrNotFound)
			assert.Empty(t, status)
		}
	})

	t.Run("ShouldNotObtainStatusWithoutEndpoint", func(t *testing.T) {
		testCases := []struct {
			name     string
			metadata federation.Metadata
		}{
			{"ShouldRefuseIssuerWithoutMetadata", nil},
			{"ShouldRefuseIssuerWithoutEndpoint", federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "issuer"}}},
			{"ShouldRefuseEndpointOfAnotherEntityType", federation.Metadata{federation.EntityTypeOpenIDProvider: {"federation_trust_mark_status_endpoint": testStatusEndpoint}, federation.EntityTypeFederationEntity: {}}},
			{"ShouldRefuseEndpointWhichIsNotAString", federation.Metadata{federation.EntityTypeFederationEntity: {"federation_trust_mark_status_endpoint": []any{testStatusEndpoint}}}},
			{"ShouldRefuseEndpointWhichIsEmpty", federation.Metadata{federation.EntityTypeFederationEntity: {"federation_trust_mark_status_endpoint": ""}}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				m, _, client, _ := setup(t, active)

				m.tmi.SetMetadata(tc.metadata)

				chain, err := m.resolver(t, nil).Resolve(t.Context(), testMarkIssuerID)
				require.NoError(t, err)

				status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

				testAssertError(t, err, federation.ErrInvalidMetadata)
				assert.NotErrorIs(t, err, federation.ErrNotFound)
				assert.Empty(t, status)
				assert.Equal(t, 0, m.f.Requests(testStatusHost))
			})
		}
	})

	t.Run("ShouldNotUseEndpointWhichASuperiorSets", func(t *testing.T) {
		m, _, client, _ := setup(t, active)

		// 1.0 Section 8.4: the endpoint is published directly in Entity Configuration metadata.
		m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"organization_name": "issuer"}})
		m.ta.SetPolicyFor(testMarkIssuerID, federation.MetadataPolicy{federation.EntityTypeFederationEntity: {"federation_trust_mark_status_endpoint": {"value": []byte(`"` + testStatusEndpoint + `"`)}}})

		chain, err := m.resolver(t, nil).Resolve(t.Context(), testMarkIssuerID)
		require.NoError(t, err)
		require.Equal(t, testStatusEndpoint, chain.Metadata[federation.EntityTypeFederationEntity]["federation_trust_mark_status_endpoint"])

		status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

		testAssertError(t, err, federation.ErrInvalidMetadata)
		assert.Empty(t, status)
		assert.Equal(t, 0, m.f.Requests(testStatusHost))
	})

	t.Run("ShouldRefuseEndpointWhichIsNotValid", func(t *testing.T) {
		for _, endpoint := range []string{"http://status.tmi.example/status", "https://status.tmi.example/status#f", "https://status.tmi.example/status?trust_mark=a.b.c", "status"} {
			m, _, client, _ := setup(t, active)

			m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: {"federation_trust_mark_status_endpoint": endpoint}})

			chain, err := m.resolver(t, nil).Resolve(t.Context(), testMarkIssuerID)
			require.NoError(t, err)

			status, err := client.TrustMarkStatus(t.Context(), chain, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")), m.f.Options())

			require.Error(t, err)
			assert.NotErrorIs(t, err, federation.ErrNotFound)
			assert.Empty(t, status)
			assert.Equal(t, 0, m.f.Requests(testStatusHost))
		}
	})

	t.Run("ShouldRefuseChainWhichIsNotValidated", func(t *testing.T) {
		m, chain, client, _ := setup(t, active)

		mark := m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp"))

		configuration, err := federation.ParseEntityStatement(m.tmi.Configuration(), federation.KindEntityStatement, m.f.Options())
		require.NoError(t, err)

		for _, have := range []*federation.TrustChain{nil, {}, {Subject: testMarkIssuerID}, {Subject: testMarkIssuerID, Statements: []*federation.EntityStatement{configuration}}, {Subject: testEvilID, Statements: chain.Statements}} {
			status, err := client.TrustMarkStatus(t.Context(), have, mark, m.f.Options())

			testAssertError(t, err, federation.ErrServerError)
			assert.Empty(t, status)
		}

		for _, have := range []*federation.EndpointTrustMarkStatusClient{nil, {}, {Client: &federation.EndpointClient{}}} {
			status, err := have.TrustMarkStatus(t.Context(), chain, mark, m.f.Options())

			testAssertError(t, err, federation.ErrServerError)
			assert.Empty(t, status)
		}

		status, err := client.TrustMarkStatus(t.Context(), chain, "", m.f.Options())

		testAssertError(t, err, federation.ErrInvalidRequest)
		assert.Empty(t, status)
		assert.Equal(t, 0, m.f.Requests(testStatusHost))
	})

	t.Run("ShouldValidateTrustMarkWhichDoesNotExpire", func(t *testing.T) {
		testCases := []struct {
			name   string
			status string
			err    *federation.Error
		}{
			{"ShouldAcceptActive", federation.StatusActive, nil},
			{"ShouldRefuseRevoked", federation.StatusRevoked, federation.ErrInvalidTrustChain},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				m, _, client, _ := setup(t, signed(func(m *testMarks) answer {
					return answer{m.tmi, federation.TypeTrustMarkStatusResponse, claims(tc.status)}
				}))

				m.validator.Status = client

				mark, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))

				assert.Equal(t, 1, m.f.Requests(testStatusHost))

				if tc.err == nil {
					require.NoError(t, err)
					assert.Equal(t, testMarkListed, mark.Type)

					return
				}

				testAssertError(t, err, tc.err)
			})
		}

		m, _, client, _ := setup(t, active)

		m.tmi.SetMetadata(nil)
		m.validator.Status = client

		_, err := m.validate(t, m.mark(t, m.tmi, testLeafID, testMarkListed, testDelete("exp")))

		testAssertError(t, err, federation.ErrTemporarilyUnavailable)
	})
}

func TestEndpointTrustMarkStatusClientAuthentication(t *testing.T) {
	for _, tc := range testStatusAuthenticationCases() {
		t.Run(tc.name, func(t *testing.T) {
			s := testNewStatusIssuer(t, tc)

			chain, err := s.m.resolver(t, nil).Resolve(t.Context(), testMarkIssuerID)
			require.NoError(t, err)

			mark := s.m.mark(t, s.m.tmi, testLeafID, testMarkListed, testDelete("exp"))

			status, err := s.client.TrustMarkStatus(t.Context(), chain, mark, s.m.f.Options())

			s.assertCallerClient(t, tc)

			if tc.err != nil {
				testAssertError(t, err, tc.err)
				assert.NotErrorIs(t, err, federation.ErrNotFound)
				assert.Empty(t, status)
				assert.Equal(t, 0, s.m.f.Requests(testStatusHost))

				return
			}

			require.NoError(t, err)

			assert.Equal(t, federation.StatusActive, status)
			assert.Equal(t, 1, s.m.f.Requests(testStatusHost))

			s.assertRequest(t, tc, mark)
		})
	}
}

func TestEndpointClientForEndpoint(t *testing.T) {
	const (
		none = "none"
		jwt  = "private_key_jwt"
	)

	// 1.0 Section 8.8.1.
	testCases := []struct {
		name          string
		methods       any
		signer        bool
		authenticated bool
		err           error
	}{
		{name: "ShouldNotAuthenticateWithoutMethods", signer: true},
		{name: "ShouldNotAuthenticateWithNoneAlone", methods: []any{none}, signer: true},
		{name: "ShouldAuthenticateWithPrivateKeyJWT", methods: []any{jwt}, signer: true, authenticated: true},
		{name: "ShouldAuthenticateWithPrivateKeyJWTBesideNone", methods: []any{none, jwt}, signer: true, authenticated: true},
		{name: "ShouldNotAuthenticateWithoutSigner", methods: []any{none, jwt}},
		{name: "ShouldRefuseMethodWhichRequiresSigner", methods: []any{jwt}, err: federation.ErrServerError},
		{name: "ShouldRefuseMethodWhichIsNotKnown", methods: []any{"tls_client_auth"}, signer: true, err: federation.ErrServerError},
		{name: "ShouldRefuseMethodsWhichAreAString", methods: none, signer: true, err: federation.ErrInvalidMetadata},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := testNewEndpoint(t, testBody("application/json", `[]`))

			metadata := map[string]any{"federation_list_endpoint": testEndpointURL, "federation_fetch_endpoint_auth_methods": []any{jwt}}

			if tc.methods != nil {
				metadata["federation_list_endpoint_auth_methods"] = tc.methods
			}

			var signer federation.Signer

			if tc.signer {
				signer = e.entity.Signer()
			}

			caller := e.client(signer)

			client, err := caller.ForEndpoint(t.Context(), metadata, federation.MetadataListEndpoint)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, client)
				assert.Nil(t, e.request.Load())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, signer, caller.Signer)

			_, err = client.ListSubordinates(t.Context(), testEndpointID, testEndpointURL, federation.ListFilter{})
			require.NoError(t, err)

			request := e.last(t)

			if !tc.authenticated {
				assert.Equal(t, http.MethodGet, request.method)
				assert.NotContains(t, request.uri, "client_assertion")
				assert.Empty(t, request.body)

				return
			}

			assert.Equal(t, http.MethodPost, request.method)
			assert.Contains(t, request.body, "client_assertion=")
		})
	}

	t.Run("ShouldRefuseNilClient", func(t *testing.T) {
		client, err := (*federation.EndpointClient)(nil).ForEndpoint(t.Context(), nil, federation.MetadataListEndpoint)

		require.ErrorIs(t, err, federation.ErrServerError)
		assert.Nil(t, client)
	})
}

type testStatusAuthentication struct {
	name          string
	methods       any
	algorithms    any
	signer        bool
	authenticated bool
	err           *federation.Error
}

type testStatusIssuer struct {
	m       *testMarks
	client  *federation.EndpointTrustMarkStatusClient
	signer  federation.Signer
	request atomic.Pointer[testRequest]
}

type testRequest struct {
	method      string
	uri         string
	contentType string
	accept      string
	body        string
}

type testEndpoint struct {
	f       *federationtest.Federation
	entity  *federationtest.Entity
	request atomic.Pointer[testRequest]
}

func testStatusAuthenticationCases() (cases []testStatusAuthentication) {
	const (
		none = "none"
		jwt  = "private_key_jwt"
	)

	// 1.0 Section 8.8.1.
	return []testStatusAuthentication{
		{name: "ShouldNotAuthenticateWithoutMethods", signer: true},
		{name: "ShouldNotAuthenticateWithoutMethodsNorSigner"},
		{name: "ShouldNotAuthenticateWithNone", methods: []any{none}, signer: true},
		{name: "ShouldNotAuthenticateWithNoneAndAnotherMethod", methods: []any{"tls_client_auth", none}, signer: true},
		{name: "ShouldAuthenticateWithPrivateKeyJWT", methods: []any{jwt}, signer: true, authenticated: true},
		{name: "ShouldAuthenticateWithPrivateKeyJWTBesideNone", methods: []any{none, jwt}, signer: true, authenticated: true},
		{name: "ShouldAuthenticateWithPrivateKeyJWTBesideAnotherMethod", methods: []any{"client_secret_basic", jwt}, signer: true, authenticated: true},
		{name: "ShouldNotAuthenticateWithPrivateKeyJWTBesideNoneWithoutSigner", methods: []any{jwt, none}},
		{name: "ShouldNotAskWithPrivateKeyJWTWithoutSigner", methods: []any{jwt}, err: federation.ErrServerError},
		{name: "ShouldNotAskWithMethodWhichIsNotKnown", methods: []any{"tls_client_auth"}, signer: true, err: federation.ErrServerError},
		{name: "ShouldNotAskWithMethodInAnotherCase", methods: []any{"Private_Key_JWT"}, signer: true, err: federation.ErrServerError},
		{name: "ShouldNotAskWithNoneInAnotherCase", methods: []any{"None"}, err: federation.ErrServerError},
		{name: "ShouldNotAskWithEmptyMethods", methods: []any{}, signer: true, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotAskWithMethodsWhichAreAString", methods: none, signer: true, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotAskWithMethodsWhichAreAnObject", methods: map[string]any{none: true}, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotAskWithMethodWhichIsNotAString", methods: []any{none, 1}, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotAskWithMethodWhichIsEmpty", methods: []any{none, ""}, err: federation.ErrInvalidMetadata},
		{name: "ShouldAuthenticateWithAlgorithmOfSigner", methods: []any{jwt}, algorithms: []any{"RS256", "EdDSA"}, signer: true, authenticated: true},
		{name: "ShouldNotAskWithoutAlgorithmOfSigner", methods: []any{jwt}, algorithms: []any{"RS256", "ES256"}, signer: true, err: federation.ErrServerError},
		{name: "ShouldNotAskWithAlgorithmOfSignerInAnotherCase", methods: []any{jwt}, algorithms: []any{"eddsa"}, signer: true, err: federation.ErrServerError},
		{name: "ShouldNotAskWithNoAlgorithm", methods: []any{jwt}, algorithms: []any{}, signer: true, err: federation.ErrServerError},
		{name: "ShouldNotAuthenticateWithoutAlgorithmOfSignerBesideNone", methods: []any{jwt, none}, algorithms: []any{"RS256"}, signer: true},
		{name: "ShouldNotAskWithAlgorithmsWhichAreAString", methods: []any{jwt, none}, algorithms: "EdDSA", signer: true, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotAskWithAlgorithmWhichIsNotAString", methods: []any{jwt}, algorithms: []any{"EdDSA", 1}, signer: true, err: federation.ErrInvalidMetadata},
		{name: "ShouldNotReadAlgorithmsWithoutPrivateKeyJWT", methods: []any{none}, algorithms: "EdDSA", signer: true},
		{name: "ShouldNotReadAlgorithmsWithoutSigner", methods: []any{jwt, none}, algorithms: "EdDSA"},
	}
}

func testNewStatusIssuer(t *testing.T, tc testStatusAuthentication) (s *testStatusIssuer) {
	t.Helper()

	s = &testStatusIssuer{m: testNewMarks(t)}

	metadata := map[string]any{"federation_trust_mark_status_endpoint": testStatusEndpoint}

	if tc.methods != nil {
		metadata["federation_trust_mark_status_endpoint_auth_methods"] = tc.methods
	}

	if tc.algorithms != nil {
		metadata["endpoint_auth_signing_alg_values_supported"] = tc.algorithms
	}

	s.m.tmi.SetMetadata(federation.Metadata{federation.EntityTypeFederationEntity: metadata})

	s.m.f.Handle(testStatusHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		s.request.Store(&testRequest{method: r.Method, uri: r.URL.RequestURI(), contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), body: string(body)})

		form, _ := url.ParseQuery(string(body))

		claims := map[string]any{"iss": testMarkIssuerID, "iat": s.m.f.Now().Unix(), "trust_mark": form.Get("trust_mark"), "status": federation.StatusActive}

		compact, err := federation.Sign(context.Background(), s.m.tmi.Signer(), federation.TypeTrustMarkStatusResponse, claims, nil)
		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)

			return
		}

		rw.Header().Set("Content-Type", federation.MediaTypeTrustMarkStatusResponse)

		_, _ = rw.Write([]byte(compact))
	}))

	s.client = &federation.EndpointTrustMarkStatusClient{Client: &federation.EndpointClient{Client: s.m.f.HTTPClient()}}

	if tc.signer {
		s.signer = s.m.rp.Signer()

		s.client.Client.Signer, s.client.Client.EntityID = s.signer, testLeafID
	}

	return s
}

func (s *testStatusIssuer) assertCallerClient(t *testing.T, tc testStatusAuthentication) {
	t.Helper()

	if !tc.signer {
		assert.Nil(t, s.client.Client.Signer)
		assert.Empty(t, s.client.Client.EntityID)

		return
	}

	assert.Same(t, s.signer, s.client.Client.Signer)
	assert.Equal(t, testLeafID, s.client.Client.EntityID)
}

func (s *testStatusIssuer) assertRequest(t *testing.T, tc testStatusAuthentication, mark string) {
	t.Helper()

	r := s.request.Load()

	require.NotNil(t, r)

	form, err := url.ParseQuery(r.body)
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, r.method)
	assert.Equal(t, mark, form.Get("trust_mark"))

	if !tc.authenticated {
		assert.Equal(t, "trust_mark="+mark, r.body)

		return
	}

	// 1.0 Section 8.8: the audience is the Entity Identifier of the issuer and not its endpoint.
	issuer, _, _, err := federation.VerifyEndpointClientAssertion(form.Get("client_assertion"), testMarkIssuerID, s.m.rp.TrustAnchor().Keys, nil)
	require.NoError(t, err)

	assert.Equal(t, testLeafID, issuer)
}

func testLateClient(client *resilient.Client, end func()) (late *resilient.Client) {
	inner := *client.HTTPClient

	inner.Transport = testTransport(func(r *http.Request) (response *http.Response, err error) {
		if response, err = client.HTTPClient.Transport.RoundTrip(r); err == nil {
			response.Body = &testLateBody{ReadCloser: response.Body, ctx: r.Context(), end: end}
		}

		return response, err
	})

	return &resilient.Client{HTTPClient: &inner}
}

func testLateResponseClient(client *resilient.Client, end func()) (late *resilient.Client) {
	inner := *client.HTTPClient

	inner.Transport = testTransport(func(r *http.Request) (response *http.Response, err error) {
		if response, err = client.HTTPClient.Transport.RoundTrip(r); err != nil {
			return nil, err
		}

		if end != nil {
			end()
		}

		<-r.Context().Done()

		return response, nil
	})

	return &resilient.Client{HTTPClient: &inner}
}

type testTransport func(r *http.Request) (response *http.Response, err error)

func (f testTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	return f(r)
}

type testLateBody struct {
	io.ReadCloser

	ctx context.Context
	end func()
}

func (b *testLateBody) Read(p []byte) (n int, err error) {
	if n, err = b.ReadCloser.Read(p); errors.Is(err, io.EOF) {
		if b.end != nil {
			b.end()
		}

		<-b.ctx.Done()
	}

	return n, err
}

func testNewEndpoint(t *testing.T, respond http.HandlerFunc) (e *testEndpoint) {
	t.Helper()

	e = &testEndpoint{f: federationtest.New(t)}

	e.entity = e.f.AddEntity(testClientID)

	if respond != nil {
		e.f.Handle(testEndpointHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)

			e.request.Store(&testRequest{method: r.Method, uri: r.URL.RequestURI(), contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), body: string(body)})

			r.Body = io.NopCloser(bytes.NewReader(body))

			respond(rw, r)
		}))
	}

	return e
}

func (e *testEndpoint) client(signer federation.Signer) (client *federation.EndpointClient) {
	client = &federation.EndpointClient{Client: e.f.HTTPClient(), Signer: signer}

	if signer != nil {
		client.EntityID = testClientID
	}

	return client
}

func (e *testEndpoint) last(t *testing.T) (request *testRequest) {
	t.Helper()

	request = e.request.Load()

	require.NotNil(t, request)

	return request
}

func testEndpointCalls() (calls []func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error)) {
	return []func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error){
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.ListSubordinates(ctx, testEndpointID, endpoint, federation.ListFilter{})
		},
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.Resolve(ctx, testEndpointID, endpoint, testLeafID, []string{testAnchorID}, nil)
		},
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.TrustMarkStatus(ctx, testEndpointID, endpoint, "a.b.c")
		},
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.TrustMark(ctx, testEndpointID, endpoint, testMarkListed, testLeafID)
		},
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.TrustMarkedEntities(ctx, testEndpointID, endpoint, testMarkListed, "")
		},
		func(ctx context.Context, c *federation.EndpointClient, endpoint string) (any, error) {
			return c.HistoricalKeys(ctx, testEndpointID, endpoint)
		},
	}
}

func testBody(contentType, content string) (handler http.HandlerFunc) {
	return testStatusBody(http.StatusOK, contentType, content)
}

func testStatusBody(status int, contentType, content string) (handler http.HandlerFunc) {
	return func(rw http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			rw.Header().Set("Content-Type", contentType)
		}

		rw.WriteHeader(status)

		_, _ = rw.Write([]byte(content))
	}
}

func testEndpointError(err error) (remote *federation.EndpointError) {
	remote, _ = errors.AsType[*federation.EndpointError](err)

	return remote
}

func testSegment(t *testing.T, compact string, index int) (object map[string]any) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	decoded, err := base64.RawURLEncoding.DecodeString(segments[index])
	require.NoError(t, err)

	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.UseNumber()

	require.NoError(t, decoder.Decode(&object))

	return object
}

func testInteger(t *testing.T, value any) (integer int64) {
	t.Helper()

	number, ok := value.(json.Number)
	require.True(t, ok)

	integer, err := number.Int64()
	require.NoError(t, err)

	return integer
}

func testSignBy(t *testing.T, signer federation.Signer, typ string, claims map[string]any) (compact string) {
	t.Helper()

	compact, err := federation.Sign(t.Context(), signer, typ, claims, nil)
	require.NoError(t, err)

	return compact
}

func testSignHeader(t *testing.T, entity *federationtest.Entity, header, claims map[string]any) (compact string) {
	t.Helper()

	key, err := entity.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	options := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{}}

	for name, value := range header {
		if name != "alg" && name != "kid" {
			options.ExtraHeaders[jose.HeaderKey(name)] = value
		}
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: *key}, options)
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	return compact
}

func testSignEmbedded(t *testing.T, entity *federationtest.Entity, claims map[string]any) (compact string) {
	t.Helper()

	key, err := entity.Signer().SigningKey(t.Context())
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key.Key}, &jose.SignerOptions{EmbedJWK: true, ExtraHeaders: map[jose.HeaderKey]any{"typ": "JWT"}})
	require.NoError(t, err)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	compact, err = signed.CompactSerialize()
	require.NoError(t, err)

	require.Contains(t, testSegment(t, compact, 0), "jwk")

	return compact
}

func testUnsigned(t *testing.T, header, claims map[string]any) (compact string) {
	t.Helper()

	h, err := json.Marshal(header)
	require.NoError(t, err)

	c, err := json.Marshal(claims)
	require.NoError(t, err)

	return testEncodeSegment(string(h)) + "." + testEncodeSegment(string(c)) + ".AA"
}

func testChangeSignature(t *testing.T, compact string) (changed string) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	signature, err := base64.RawURLEncoding.DecodeString(segments[2])
	require.NoError(t, err)

	signature[0] ^= 1

	return segments[0] + "." + segments[1] + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func testChangePayload(t *testing.T, compact string, claims map[string]any) (changed string) {
	t.Helper()

	segments := strings.Split(compact, ".")
	require.Len(t, segments, 3)

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	return segments[0] + "." + testEncodeSegment(string(payload)) + "." + segments[2]
}
