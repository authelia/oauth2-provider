// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testSecondIntermediateID = "https://int2.example"
	testDeepLeafID           = "https://deep.example"
	testOperatorName         = "test_check"
	testExtraClaim           = "https://ta.example/claims/tier"
)

func TestServeFetch(t *testing.T) {
	t.Run("ShouldServeTheSubordinateStatement", func(t *testing.T) {
		f := federationtest.New(t)

		stored := testFullSubordinate(t, f)

		e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(stored))

		recorder := testFetch(t, e, testIntermediateID)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		compact := recorder.Body.String()

		assert.Equal(t, []string{"application/entity-statement+jwt"}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{strconv.Itoa(len(compact))}, recorder.Header().Values("Content-Length"))
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		header, claims := testSegment(t, compact, 0), testSegment(t, compact, 1)

		assert.Equal(t, "entity-statement+jwt", header["typ"])

		assert.Equal(t, testAnchorID, claims["iss"])
		assert.Equal(t, testIntermediateID, claims["sub"])
		assert.EqualValues(t, f.Now().Unix(), claims["iat"])
		assert.EqualValues(t, f.Now().Add(time.Hour).Unix(), claims["exp"])
		assert.Equal(t, testAnchorID+"/fetch", claims["source_endpoint"])
		assert.Equal(t, map[string]any{"openid_relying_party": map[string]any{"client_name": "Named"}}, claims["metadata"])
		assert.Equal(t, map[string]any{"openid_relying_party": map[string]any{
			"contacts":    map[string]any{"add": []any{"ops@ta.example"}},
			"client_name": map[string]any{testOperatorName: true},
		}}, claims["metadata_policy"])
		assert.Equal(t, []any{testOperatorName}, claims["metadata_policy_crit"])
		assert.Equal(t, map[string]any{"max_path_length": float64(0)}, claims["constraints"])
		assert.Equal(t, "gold", claims[testExtraClaim])
		assert.NotContains(t, claims, "authority_hints")
		assert.NotContains(t, claims, "trust_marks")
		assert.NotContains(t, claims, "aud")

		signed, err := json.Marshal(claims["jwks"])
		require.NoError(t, err)

		assert.JSONEq(t, string(stored.JWKS), string(signed))

		statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, testOptions(f))
		require.NoError(t, err)

		keys, err := testEntitySigner(f, testAnchorID).PublicKeys(t.Context())
		require.NoError(t, err)

		assert.NoError(t, statement.VerifySignature(keys))
		assert.False(t, statement.IsEntityConfiguration())
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldOmitTheClaimsWhichTheSubordinateDoesNotHave", func(t *testing.T) {
		f := federationtest.New(t)

		e, _ := testSuperior(t, f, entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID)))

		recorder := testFetch(t, e, testLeafID)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		claims := testSegment(t, recorder.Body.String(), 1)

		names := make([]string, 0, len(claims))

		for name := range claims {
			names = append(names, name)
		}

		assert.ElementsMatch(t, []string{"iss", "sub", "iat", "exp", "jwks", "source_endpoint"}, names)
	})

	t.Run("ShouldIgnoreAParameterWhichIsNotDefined", func(t *testing.T) {
		f := federationtest.New(t)

		e, _ := testSuperior(t, f, entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID)))

		recorder := testRequest(t, e.ServeFetch, http.MethodGet, "/fetch?unknown=1&sub="+url.QueryEscape(testLeafID)+"&unknown=2&iss=x&entity_type=a&entity_type=b")

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assert.Equal(t, testLeafID, testSegment(t, recorder.Body.String(), 1)["sub"])
	})

	t.Run("ShouldRefuseTheRequest", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testStore{inner: entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))}

		e, errs := testSuperior(t, f, store)

		escaped := url.QueryEscape(testLeafID)

		testCases := []struct {
			name   string
			query  string
			status int
			code   string
		}{
			{"ShouldRefuseNoParameter", "", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnotherParameterOnly", "?subject=" + escaped, http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnEmptySubject", "?sub=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedSubject", "?sub=" + escaped + "&sub=" + escaped, http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseARepeatedSubjectWithAnEmptyValue", "?sub=" + escaped + "&sub=", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseTheEntityItself", "?sub=" + url.QueryEscape(testAnchorID), http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAQueryWhichIsNotEncoded", "?sub=" + escaped + "&x=%zz", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseASemicolonSeparator", "?sub=" + escaped + ";x=1", http.StatusBadRequest, "invalid_request"},
			{"ShouldRefuseAnUnknownSubject", "?sub=" + url.QueryEscape(testOtherID), http.StatusNotFound, "not_found"},
			{"ShouldRefuseTheSubjectWithATrailingSlash", "?sub=" + url.QueryEscape(testLeafID+"/"), http.StatusNotFound, "not_found"},
			{"ShouldRefuseTheSubjectInUpperCase", "?sub=" + url.QueryEscape("https://RP.EXAMPLE"), http.StatusNotFound, "not_found"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				recorder := testRequest(t, e.ServeFetch, http.MethodGet, "/fetch"+tc.query)

				testAssertError(t, recorder, tc.status, tc.code)
			})
		}

		assert.Empty(t, errs.Errors())
		assert.Equal(t, []string{testOtherID, testLeafID + "/", "https://RP.EXAMPLE"}, store.Gets())
	})

	t.Run("ShouldRefuseASubjectWhichIsNotAnEntityIdentifier", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testStore{inner: entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))}

		e, errs := testSuperior(t, f, store)

		testCases := []struct {
			name    string
			subject string
		}{
			{"ShouldRefuseAHTTPScheme", "http://rp.example"},
			{"ShouldRefuseNoScheme", "rp.example"},
			{"ShouldRefuseAnUpperCaseScheme", "HTTPS://rp.example"},
			{"ShouldRefuseAQuery", testLeafID + "?a=b"},
			{"ShouldRefuseAnEmptyQuery", testLeafID + "?"},
			{"ShouldRefuseAFragment", testLeafID + "#fragment"},
			{"ShouldRefuseUserinfo", "https://user:secret@rp.example"},
			{"ShouldRefuseNoHost", "https:///path"},
			{"ShouldRefuseAPortWhichIsNotANumber", "https://rp.example:port"},
			{"ShouldRefuseANullByte", testLeafID + "/\x00"},
			{"ShouldRefuseALineFeed", testLeafID + "/\r\nSet-Cookie: a=b"},
			{"ShouldRefuseASpace", testLeafID + "/a b"},
			{"ShouldRefuseBytesWhichAreNotUTF8", testLeafID + "/\xff\xfe"},
			{"ShouldRefuseAPathWhichIsNotEncoded", testLeafID + "/<script>alert(1)</script>"},
			{"ShouldRefuseAHostWhichIsNotASCII", "https://rp.exаmple"},
			{"ShouldRefuseAnEncodedHost", "https://rp%2Eexample"},
			{"ShouldRefuseAJavaScriptURL", "javascript:alert(1)"},
			{"ShouldRefuseAFileURL", "file:///etc/passwd"},
			{"ShouldRefuseAStatement", "eyJhbGciOiJub25lIn0.e30."},
			{"ShouldRefuseAWildcard", "*"},
			{"ShouldRefuseAVeryLongValueWhichIsNotAURL", strings.Repeat("A", 200000)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				recorder := testFetch(t, e, tc.subject)

				description := testAssertError(t, recorder, http.StatusBadRequest, "invalid_request")

				assert.Less(t, len(description), 200)
				assert.NotContains(t, description, "secret")
				assert.NotContains(t, description, "script")
				assert.NotContains(t, description, "AAAA")
			})
		}

		assert.Empty(t, errs.Errors())
		assert.Empty(t, store.Gets())
	})

	t.Run("ShouldAnswerAVeryLongSubjectWithoutTheSubject", func(t *testing.T) {
		f := federationtest.New(t)

		e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage())

		recorder := testFetch(t, e, testLeafID+"/"+strings.Repeat("a", 200000))

		description := testAssertError(t, recorder, http.StatusNotFound, "not_found")

		assert.Less(t, len(description), 200)
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldServeHead", func(t *testing.T) {
		f := federationtest.New(t)

		e, _ := testSuperior(t, f, entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID)))

		server := httptest.NewServer(http.HandlerFunc(e.ServeFetch))
		defer server.Close()

		request, err := http.NewRequestWithContext(t.Context(), http.MethodHead, server.URL+"/fetch?sub="+url.QueryEscape(testLeafID), nil)
		require.NoError(t, err)

		response, err := server.Client().Do(request)
		require.NoError(t, err)

		defer response.Body.Close()

		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, response.StatusCode)
		assert.Equal(t, "application/entity-statement+jwt", response.Header.Get("Content-Type"))
		assert.Equal(t, "max-age=60", response.Header.Get("Cache-Control"))
		assert.Positive(t, response.ContentLength)
		assert.Empty(t, body)
	})

	t.Run("ShouldRefuseAnotherMethod", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testStore{inner: entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))}

		e, errs := testSuperior(t, f, store)

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect, "PROPFIND", "get"} {
			recorder := testRequest(t, e.ServeFetch, method, "/fetch?sub="+url.QueryEscape(testLeafID))

			testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")

			assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"), method)
		}

		assert.Empty(t, errs.Errors())
		assert.Empty(t, store.Gets())
	})

	t.Run("ShouldAnswerNotFoundWithoutSubordinates", func(t *testing.T) {
		f := federationtest.New(t)

		errs := &testErrors{}

		config := testLeafConfig(f)
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		for _, target := range []string{"/fetch?sub=" + url.QueryEscape(testOtherID), "/fetch", "/fetch?sub=" + url.QueryEscape(testLeafID), "/fetch?sub=x&sub=y"} {
			testAssertError(t, testRequest(t, e.ServeFetch, http.MethodGet, target), http.StatusNotFound, "not_found")
		}

		for _, target := range []string{"/list", "/list?intermediate=maybe", "/list?trust_marked=true"} {
			testAssertError(t, testRequest(t, e.ServeList, http.MethodGet, target), http.StatusNotFound, "not_found")
		}

		recorder := testRequest(t, e.ServeFetch, http.MethodPost, "/fetch")

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldSignEveryRequestAtTheTimeOfTheOptions", func(t *testing.T) {
		f := federationtest.New(t)

		store := &testStore{inner: entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))}

		config := testAnchorConfig(f)
		config.Subordinates = store
		config.Lifespan = 0

		e, err := entity.New(config)
		require.NoError(t, err)

		first := testFetch(t, e, testLeafID)
		require.Equal(t, http.StatusOK, first.Code)

		claims := testSegment(t, first.Body.String(), 1)

		assert.EqualValues(t, f.Now().Unix(), claims["iat"])
		assert.EqualValues(t, f.Now().Add(24*time.Hour).Unix(), claims["exp"])

		f.SetNow(f.Now().Add(90 * time.Second))

		second := testFetch(t, e, testLeafID)
		require.Equal(t, http.StatusOK, second.Code)

		claims = testSegment(t, second.Body.String(), 1)

		assert.EqualValues(t, f.Now().Unix(), claims["iat"])
		assert.EqualValues(t, f.Now().Add(24*time.Hour).Unix(), claims["exp"])
		assert.NotEqual(t, first.Body.String(), second.Body.String())
		assert.Equal(t, []string{testLeafID, testLeafID}, store.Gets())
	})

	t.Run("ShouldTakeTheTimeOnceForAStatement", func(t *testing.T) {
		f := federationtest.New(t)

		var (
			mu      sync.Mutex
			advance time.Duration
			elapsed time.Duration
		)

		config := testAnchorConfig(f)
		config.Lifespan = time.Hour
		config.Subordinates = entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))
		config.Options = &federation.Options{Clock: testClockFunc(func() time.Time {
			mu.Lock()
			defer mu.Unlock()

			elapsed += advance

			return f.Now().Add(elapsed)
		})}

		e, err := entity.New(config)
		require.NoError(t, err)

		mu.Lock()
		advance = 2 * time.Hour
		mu.Unlock()

		compact, err := e.SubordinateStatement(t.Context(), testLeafID)
		require.NoError(t, err)

		claims := testSegment(t, compact, 1)

		assert.EqualValues(t, f.Now().Add(2*time.Hour).Unix(), claims["iat"])
		assert.EqualValues(t, f.Now().Add(3*time.Hour).Unix(), claims["exp"])
	})

	t.Run("ShouldServeWhatTheStorageHasAtTheRequest", func(t *testing.T) {
		f := federationtest.New(t)

		memory := entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))

		e, errs := testSuperior(t, f, memory)

		require.Equal(t, http.StatusOK, testFetch(t, e, testLeafID).Code)

		changed := testSubordinate(t, f, testLeafID)
		changed.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "Changed"}}

		memory.Put(changed)

		recorder := testFetch(t, e, testLeafID)
		require.Equal(t, http.StatusOK, recorder.Code)

		assert.Equal(t, map[string]any{"openid_relying_party": map[string]any{"client_name": "Changed"}}, testSegment(t, recorder.Body.String(), 1)["metadata"])

		memory.Delete(testLeafID)

		testAssertError(t, testFetch(t, e, testLeafID), http.StatusNotFound, "not_found")

		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldSignTheKeysAsTheyAreStored", func(t *testing.T) {
		f := federationtest.New(t)

		expires := f.Now().Add(30 * time.Minute).Unix()

		var set struct {
			Keys []map[string]any `json:"keys"`
		}

		require.NoError(t, json.Unmarshal(testSubordinate(t, f, testLeafID).JWKS, &set))
		require.Len(t, set.Keys, 1)

		set.Keys[0]["exp"] = expires
		set.Keys[0]["iat"] = f.Now().Add(-time.Hour).Unix()
		set.Keys[0]["https://rp.example/member"] = map[string]any{"nested": []any{"a", 1.5, nil}}

		other := map[string]any{"kty": "FUTURE", "kid": "future", "value": "x"}

		set.Keys = append(set.Keys, other)

		data, err := json.Marshal(map[string]any{"keys": set.Keys, "https://rp.example/set": true})
		require.NoError(t, err)

		raw := json.RawMessage("  " + strings.ReplaceAll(string(data), `"keys":`, `"keys" : `) + "\n")

		e, _ := testSuperior(t, f, entity.NewMemorySubordinateStorage(&entity.Subordinate{EntityID: testLeafID, JWKS: raw}))

		recorder := testFetch(t, e, testLeafID)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		claims := testSegment(t, recorder.Body.String(), 1)

		signed, err := json.Marshal(claims["jwks"])
		require.NoError(t, err)

		assert.JSONEq(t, string(raw), string(signed))

		keys, ok := claims["jwks"].(map[string]any)["keys"].([]any)
		require.True(t, ok)
		require.Len(t, keys, 2)

		assert.EqualValues(t, expires, keys[0].(map[string]any)["exp"])
		assert.Equal(t, other, keys[1])

		statement, err := federation.ParseEntityStatement(recorder.Body.String(), federation.KindEntityStatement, testOptions(f))
		require.NoError(t, err)
		require.Len(t, statement.JWKS.Keys, 1)

		// Section 3.1.1: the key is not usable after its 'exp'.
		f.SetNow(time.Unix(expires, 0).Add(time.Second))

		_, err = federation.ParseEntityStatement(recorder.Body.String(), federation.KindEntityStatement, testOptions(f))
		assert.Error(t, err)
	})

	t.Run("ShouldNotChangeWhatTheStorageReturned", func(t *testing.T) {
		f := federationtest.New(t)

		held := testFullSubordinate(t, f)

		store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) { return held, nil }}

		e, _ := testSuperior(t, f, store)

		before, err := json.Marshal(held)
		require.NoError(t, err)

		raw := string(held.JWKS)

		for range 3 {
			require.Equal(t, http.StatusOK, testFetch(t, e, testIntermediateID).Code)
		}

		after, err := json.Marshal(held)
		require.NoError(t, err)

		assert.Equal(t, string(before), string(after))
		assert.Equal(t, raw, string(held.JWKS))
		assert.Equal(t, testFullSubordinate(t, f), held)
	})
}

func TestServeFetchFaults(t *testing.T) {
	t.Run("ShouldAnswerAFaultOfTheStorageWithoutItsCause", func(t *testing.T) {
		f := federationtest.New(t)

		cause := errors.New(testCause)

		valid := func() *entity.Subordinate { return testSubordinate(t, f, testLeafID) }

		with := func(change func(s *entity.Subordinate)) func() (*entity.Subordinate, error) {
			return func() (*entity.Subordinate, error) {
				s := valid()

				change(s)

				return s, nil
			}
		}

		negative := -1

		policy := func(parameter, operator, value string) federation.MetadataPolicy {
			return federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {parameter: {operator: json.RawMessage(value)}}}
		}

		private, err := json.Marshal(map[string]any{"keys": []any{testKey(t)}})
		require.NoError(t, err)

		require.Contains(t, string(private), `"d":`)

		testCases := []struct {
			name     string
			get      func() (*entity.Subordinate, error)
			contains string
		}{
			{"ShouldRefuseAnError", func() (*entity.Subordinate, error) { return nil, cause }, testCause},
			{"ShouldRefuseAnErrorWithASubordinate", func() (*entity.Subordinate, error) { return valid(), cause }, testCause},
			{"ShouldRefuseAnErrorWhichWrapsInvalidRequest", func() (*entity.Subordinate, error) {
				return nil, federation.ErrInvalidRequest.WithDescription(testCause)
			}, testCause},
			{"ShouldRefuseAnErrorWhichWrapsInvalidClient", func() (*entity.Subordinate, error) {
				return nil, fmt.Errorf("%s: %w", testCause, federation.ErrInvalidClient)
			}, testCause},
			{"ShouldRefuseATemporaryError", func() (*entity.Subordinate, error) {
				return nil, federation.ErrTemporarilyUnavailable.WithCause(cause)
			}, testCause},
			{"ShouldRefuseAServerErrorWhichWrapsNotFound", func() (*entity.Subordinate, error) {
				return nil, federation.ErrServerError.WithCause(fmt.Errorf("%s: %w", testCause, federation.ErrNotFound))
			}, testCause},
			{"ShouldRefuseACancelledContext", func() (*entity.Subordinate, error) { return nil, context.Canceled }, "context canceled"},
			{"ShouldRefuseNoSubordinateAndNoError", func() (*entity.Subordinate, error) { return nil, nil }, "nil"},
			{"ShouldRefuseAnotherSubordinate", with(func(s *entity.Subordinate) { s.EntityID = testOtherID }), testOtherID},
			{"ShouldRefuseASubordinateWithoutAnIdentifier", with(func(s *entity.Subordinate) { s.EntityID = "" }), "Entity Identifier"},
			{"ShouldRefuseNoKeys", with(func(s *entity.Subordinate) { s.JWKS = nil }), "jwks"},
			{"ShouldRefuseEmptyKeys", with(func(s *entity.Subordinate) { s.JWKS = json.RawMessage{} }), "jwks"},
			{"ShouldRefuseNullKeys", with(func(s *entity.Subordinate) { s.JWKS = json.RawMessage(`null`) }), "JWK Set"},
			{"ShouldRefuseAnEmptyKeySet", with(func(s *entity.Subordinate) { s.JWKS = json.RawMessage(`{"keys":[]}`) }), "no key which is usable"},
			{"ShouldRefuseKeysWhichAreNotJSON", with(func(s *entity.Subordinate) { s.JWKS = json.RawMessage(`{"keys":[`) }), "jwks"},
			{"ShouldRefuseKeysWhichAreAnArray", with(func(s *entity.Subordinate) { s.JWKS = json.RawMessage(`[]`) }), "JWK Set"},
			{"ShouldRefuseAKeyOfAnUnknownTypeOnly", with(func(s *entity.Subordinate) {
				s.JWKS = json.RawMessage(`{"keys":[{"kty":"FUTURE","kid":"a"}]}`)
			}), "no key which is usable"},
			{"ShouldRefuseAPrivateKey", with(func(s *entity.Subordinate) { s.JWKS = private }), "private key material"},
			{"ShouldRefuseASymmetricKey", with(func(s *entity.Subordinate) {
				s.JWKS = json.RawMessage(`{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0"}]}`)
			}), "symmetric"},
			{"ShouldRefuseKeysWithoutAKeyID", with(func(s *entity.Subordinate) {
				s.JWKS = json.RawMessage(strings.ReplaceAll(string(s.JWKS), `"kid"`, `"other"`))
			}), "kid"},
			{"ShouldRefuseAnEmptyPolicyCrit", with(func(s *entity.Subordinate) { s.MetadataPolicyCrit = []string{} }), "metadata_policy_crit"},
			{"ShouldRefuseACriticalOperatorWhichTheOptionsDoNotHave", with(func(s *entity.Subordinate) {
				s.MetadataPolicy, s.MetadataPolicyCrit = policy("scope", "regexp", `"a"`), []string{"regexp"}
			}), "regexp"},
			{"ShouldRefuseACriticalOperatorWithoutAPolicy", with(func(s *entity.Subordinate) { s.MetadataPolicyCrit = []string{"other"} }), "other"},
			{"ShouldRefuseACriticalOperatorWithAnEmptyName", with(func(s *entity.Subordinate) { s.MetadataPolicyCrit = []string{""} }), "critical"},
			{"ShouldRefuseEssentialWhichIsNotABoolean", with(func(s *entity.Subordinate) { s.MetadataPolicy = policy("scope", "essential", `"yes"`) }), "essential"},
			{"ShouldRefuseSubsetOfWhichIsNotAnArray", with(func(s *entity.Subordinate) { s.MetadataPolicy = policy("contacts", "subset_of", `"a"`) }), "subset_of"},
			{"ShouldRefuseOperatorsWhichConflict", with(func(s *entity.Subordinate) {
				s.MetadataPolicy = policy("scope", "value", `"a"`)
				s.MetadataPolicy[federation.EntityTypeOpenIDRelyingParty]["scope"]["one_of"] = json.RawMessage(`["b"]`)
			}), "one_of"},
			{"ShouldRefuseAnOperatorValueWhichIsNil", with(func(s *entity.Subordinate) {
				s.MetadataPolicy = federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {"scope": {"essential": nil}}}
			}), "essential"},
			{"ShouldRefuseAnOperatorValueWhichIsNotJSON", with(func(s *entity.Subordinate) { s.MetadataPolicy = policy("scope", "value", `{`) }), "metadata_policy"},
			{"ShouldRefuseAnOperatorValueWhichEndsTheObject", with(func(s *entity.Subordinate) {
				s.MetadataPolicy = policy("scope", "essential", `true},"x":{"essential":"yes"`)
			}), "metadata_policy"},
			{"ShouldRefuseAKeyWhichDoesNotVerifyOnly", with(func(s *entity.Subordinate) {
				s.JWKS = testChangeKeys(t, s.JWKS, func(key map[string]any) { key["use"] = "enc" })
			}), "verifies a signature"},
			{"ShouldRefuseAKeyWithASymmetricAlgorithmOnly", with(func(s *entity.Subordinate) {
				s.JWKS = testChangeKeys(t, s.JWKS, func(key map[string]any) { key["alg"] = "HS256" })
			}), "verifies a signature"},
			{"ShouldRefuseAPrivateMemberOfAKeyOfAnUnknownType", with(func(s *entity.Subordinate) {
				s.JWKS = json.RawMessage(strings.Replace(string(s.JWKS), `[`, `[{"kty":"FUTURE","kid":"future","d":"AAAA"},`, 1))
			}), "private"},
			{"ShouldRefuseAMaxPathLengthWhichIsNegative", with(func(s *entity.Subordinate) {
				s.Constraints = &federation.Constraints{MaxPathLength: &negative}
			}), "max_path_length"},
			{"ShouldRefuseAConstraintNameWhichIsEmpty", with(func(s *entity.Subordinate) {
				s.Constraints = &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{""}}}
			}), "naming_constraints"},
			{"ShouldRefuseAConstraintNameWhichIsAURL", with(func(s *entity.Subordinate) {
				s.Constraints = &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{"https://rp.example"}}}
			}), "naming_constraints"},
			{"ShouldRefuseAnAllowedEntityTypeWhichIsEmpty", with(func(s *entity.Subordinate) {
				s.Constraints = &federation.Constraints{AllowedEntityTypes: &[]string{""}}
			}), "allowed_entity_types"},
			{"ShouldRefuseAnExtraClaimWhichIsDefined", with(func(s *entity.Subordinate) { s.Extra = map[string]any{"authority_hints": []string{testAnchorID}} }), "authority_hints"},
			{"ShouldRefuseAnExtraClaimWhichReplacesTheIssuer", with(func(s *entity.Subordinate) { s.Extra = map[string]any{"iss": testOtherID} }), "iss"},
			{"ShouldRefuseAnExtraClaimWhichCannotBeMarshaled", with(func(s *entity.Subordinate) { s.Extra = map[string]any{"a": make(chan int)} }), "Extra"},
			{"ShouldRefuseMetadataWithANullParameter", with(func(s *entity.Subordinate) {
				s.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": nil}}
			}), "null"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				signer := &testCountingSigner{Signer: testEntitySigner(f, testAnchorID)}
				store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) { return tc.get() }}

				config := testAnchorConfig(f)
				config.Signer = signer
				config.Subordinates = store

				errs := &testErrors{}

				config.OnError = errs.OnError
				config.Options = testOptions(f)

				e, err := entity.New(config)
				require.NoError(t, err)

				signed := signer.Signed()

				recorder := testFetch(t, e, testLeafID)

				description := testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

				assert.Equal(t, "The server encountered an unexpected condition that prevented it from fulfilling the request.", description)
				assert.NotContains(t, recorder.Body.String(), testCause)
				assert.NotContains(t, recorder.Body.String(), "example")
				assert.Equal(t, signed, signer.Signed(), "a statement was signed")

				reported := errs.Wait(t, 1)

				require.Len(t, reported, 1)

				assert.ErrorIs(t, reported[0], federation.ErrServerError)
				assert.Contains(t, reported[0].Error(), tc.contains)

				record, failed := tc.get()
				if failed != nil || record == nil || record.EntityID != testLeafID {
					return
				}

				err = e.CheckSubordinate(t.Context(), record)

				assert.ErrorIs(t, err, federation.ErrServerError)
				assert.ErrorContains(t, err, tc.contains)
				assert.Equal(t, signed, signer.Signed(), "a statement was signed")
				assert.Len(t, errs.Wait(t, 1), 1)
			})
		}
	})

	t.Run("ShouldNotReportARequestWhichEnded", func(t *testing.T) {
		f := federationtest.New(t)

		testCases := []struct {
			name string
			get  func() (*entity.Subordinate, error)
		}{
			{"ShouldNotSignForARequestWhichEnded", func() (*entity.Subordinate, error) { return testSubordinate(t, f, testLeafID), nil }},
			{"ShouldNotReportTheErrorOfARequestWhichEnded", func() (*entity.Subordinate, error) { return nil, context.Canceled }},
			{"ShouldNotReportAnotherErrorOfARequestWhichEnded", func() (*entity.Subordinate, error) { return nil, errors.New(testCause) }},
			{"ShouldNotReportNoSubordinateOfARequestWhichEnded", func() (*entity.Subordinate, error) { return nil, nil }},
			{"ShouldNotAnswerNotFoundToARequestWhichEnded", func() (*entity.Subordinate, error) { return nil, federation.ErrNotFound }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				signer := &testCountingSigner{Signer: testEntitySigner(f, testAnchorID)}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				config := testAnchorConfig(f)
				config.Signer = signer
				config.Subordinates = &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
					cancel()

					return tc.get()
				}}

				errs := &testErrors{}

				config.OnError = errs.OnError

				e, err := entity.New(config)
				require.NoError(t, err)

				signed := signer.Signed()

				recorder := httptest.NewRecorder()

				e.ServeFetch(recorder, httptest.NewRequestWithContext(ctx, http.MethodGet, "/fetch?sub="+url.QueryEscape(testLeafID), nil))

				testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

				assert.Equal(t, signed, signer.Signed(), "a statement was signed")
				assert.Empty(t, errs.Errors())
			})
		}
	})

	t.Run("ShouldAnswerNotFoundWithoutTheTextOfTheStorage", func(t *testing.T) {
		f := federationtest.New(t)

		testCases := []struct {
			name string
			err  error
		}{
			{"ShouldAnswerNotFound", federation.ErrNotFound},
			{"ShouldAnswerNotFoundWithADescription", federation.ErrNotFound.WithDescription(testCause)},
			{"ShouldAnswerNotFoundWithACause", federation.ErrNotFound.WithCause(errors.New(testCause))},
			{"ShouldAnswerNotFoundWhichIsWrapped", fmt.Errorf("%s: %w", testCause, federation.ErrNotFound)},
			{"ShouldAnswerNotFoundWithAnotherStatus", &federation.Error{Code: "not_found", Description: testCause, Status: http.StatusTeapot}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				for _, held := range []*entity.Subordinate{nil, testSubordinate(t, f, testLeafID)} {
					e, errs := testSuperior(t, f, &testStore{get: func(context.Context, string) (*entity.Subordinate, error) { return held, tc.err }})

					recorder := testFetch(t, e, testLeafID)

					description := testAssertError(t, recorder, http.StatusNotFound, "not_found")

					assert.NotContains(t, description, testCause)
					assert.Empty(t, errs.Errors())
				}
			})
		}
	})

	t.Run("ShouldAnswerAFaultOfTheSignerWithoutItsCause", func(t *testing.T) {
		f := federationtest.New(t)

		signer := &testCountingSigner{Signer: testEntitySigner(f, testAnchorID)}

		config := testAnchorConfig(f)
		config.Signer = signer
		config.Subordinates = entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))

		errs := &testErrors{}

		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		signer.FailSigning(errors.New(testCause))

		recorder := testFetch(t, e, testLeafID)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")

		assert.NotContains(t, recorder.Body.String(), testCause)

		reported := errs.Wait(t, 1)

		require.Len(t, reported, 1)
		assert.Contains(t, reported[0].Error(), testCause)
	})

	t.Run("ShouldRecoverAPanicOfOnError", func(t *testing.T) {
		f := federationtest.New(t)

		config := testAnchorConfig(f)
		config.Subordinates = &testStore{get: func(context.Context, string) (*entity.Subordinate, error) { return nil, errors.New(testCause) }}
		config.OnError = func(context.Context, error) { panic(testCause) }

		e, err := entity.New(config)
		require.NoError(t, err)

		recorder := testFetch(t, e, testLeafID)

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
	})

	t.Run("ShouldGiveTheStorageTheContextOfTheRequest", func(t *testing.T) {
		f := federationtest.New(t)

		type key struct{}

		var seen any

		store := &testStore{get: func(ctx context.Context, _ string) (*entity.Subordinate, error) {
			seen = ctx.Value(key{})

			return testSubordinate(t, f, testLeafID), nil
		}}

		e, _ := testSuperior(t, f, store)

		recorder := httptest.NewRecorder()

		e.ServeFetch(recorder, httptest.NewRequestWithContext(context.WithValue(t.Context(), key{}, "value"), http.MethodGet, "/fetch?sub="+url.QueryEscape(testLeafID), nil))

		assert.Equal(t, http.StatusOK, recorder.Code)
		assert.Equal(t, "value", seen)
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		f := federationtest.New(t)

		memory := entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID), testFullSubordinate(t, f))

		e, errs := testSuperior(t, f, memory)

		changing := testSubordinate(t, f, testOtherID)

		var wg sync.WaitGroup

		for i := range 8 {
			wg.Go(func() {
				for range 25 {
					switch i % 4 {
					case 0:
						assert.Equal(t, http.StatusOK, testFetch(t, e, testLeafID).Code)
					case 1:
						assert.Equal(t, http.StatusOK, testFetch(t, e, testIntermediateID).Code)
					case 2:
						assert.Contains(t, []int{http.StatusOK, http.StatusNotFound}, testFetch(t, e, testOtherID).Code)
						assert.Equal(t, http.StatusOK, testRequest(t, e.ServeList, http.MethodGet, "/list").Code)
					default:
						memory.Put(changing)
						memory.Delete(testOtherID)
					}
				}
			})
		}

		wg.Wait()

		assert.Empty(t, errs.Errors())
	})
}

func TestSubordinateJSON(t *testing.T) {
	f := federationtest.New(t)

	record := testFullSubordinate(t, f)

	one, types := 1, []string{federation.EntityTypeOpenIDRelyingParty}

	record.Constraints = &federation.Constraints{
		MaxPathLength:      &one,
		NamingConstraints:  &federation.NamingConstraints{Permitted: []string{".example"}, Excluded: []string{"east.example"}},
		AllowedEntityTypes: &types,
	}

	data, err := json.Marshal(record)
	require.NoError(t, err)

	stored := &entity.Subordinate{}

	require.NoError(t, json.Unmarshal(data, stored))

	require.NotNil(t, stored.Constraints)
	assert.Equal(t, record.Constraints, stored.Constraints)
	assert.Equal(t, record.MetadataPolicy, stored.MetadataPolicy)

	claims := func(record *entity.Subordinate) (payload string) {
		e, errs := testSuperior(t, f, &testStore{get: func(context.Context, string) (*entity.Subordinate, error) { return record, nil }})

		compact, err := e.SubordinateStatement(t.Context(), testIntermediateID)
		require.NoError(t, err)
		require.Empty(t, errs.Errors())

		parts := strings.Split(compact, ".")

		require.Len(t, parts, 3)

		decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)

		return string(decoded)
	}

	expected := claims(record)

	assert.Contains(t, expected, `"naming_constraints"`)
	assert.JSONEq(t, expected, claims(stored))
}

func TestServeFetchKeysOfAnotherTime(t *testing.T) {
	f := federationtest.New(t)

	usable := testSubordinate(t, f, testLeafID).JWKS

	change := func(member string, value any) json.RawMessage {
		return testChangeKeys(t, usable, func(key map[string]any) { key[member] = value })
	}

	both := func(first, second json.RawMessage) json.RawMessage {
		var a, b struct {
			Keys []map[string]any `json:"keys"`
		}

		require.NoError(t, json.Unmarshal(first, &a))
		require.NoError(t, json.Unmarshal(second, &b))

		for _, key := range b.Keys {
			key["kid"] = "second"
		}

		merged, err := json.Marshal(map[string]any{"keys": append(a.Keys, b.Keys...)})
		require.NoError(t, err)

		return merged
	}

	expired, early := change("exp", f.Now().Add(-time.Minute).Unix()), change("nbf", f.Now().Add(time.Hour).Unix())
	revoked := change("revoked", map[string]any{"revoked_at": f.Now().Add(-time.Minute).Unix()})

	testCases := []struct {
		name string
		jwks json.RawMessage
		skew time.Duration
	}{
		{"ShouldAnswerNotFoundForAKeyWhichIsExpired", expired, 0},
		{"ShouldAnswerNotFoundForAKeyWhichExpiresNow", change("exp", f.Now().Unix()), 0},
		{"ShouldAnswerNotFoundForAKeyWhichExpiredWithinTheClockSkew", change("exp", f.Now().Add(-5*time.Second).Unix()), time.Minute},
		{"ShouldAnswerNotFoundForAKeyWhichIsNotValidYet", early, 0},
		{"ShouldAnswerNotFoundForAKeyWhichIsNotValidYetWithinTheClockSkew", change("nbf", f.Now().Add(5*time.Second).Unix()), 0},
		{"ShouldAnswerNotFoundForAKeyWhichIsRevoked", revoked, 0},
		{"ShouldAnswerNotFoundForKeysOfWhichEachIsNotUsableNow", both(expired, revoked), 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer := &testCountingSigner{Signer: testEntitySigner(f, testAnchorID)}
			store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
				return &entity.Subordinate{EntityID: testLeafID, JWKS: tc.jwks}, nil
			}}

			errs := &testErrors{}

			config := testAnchorConfig(f)
			config.Signer, config.Subordinates, config.OnError = signer, store, errs.OnError

			if tc.skew != 0 {
				config.Options = f.Options()
				config.Options.ClockSkew = tc.skew
			}

			e, err := entity.New(config)
			require.NoError(t, err)

			signed := signer.Signed()

			// Section 8.1.2: the Entity has no statement to issue about the subject at this time.
			for range 5 {
				description := testAssertError(t, testFetch(t, e, testLeafID), http.StatusNotFound, "not_found")

				assert.NotContains(t, description, "key")
			}

			_, err = e.SubordinateStatement(t.Context(), testLeafID)

			assert.ErrorIs(t, err, federation.ErrNotFound)
			assert.NotErrorIs(t, err, federation.ErrServerError)
			assert.ErrorContains(t, err, "usable at this time")

			assert.Equal(t, signed, signer.Signed(), "a statement was signed")

			reported := errs.Wait(t, 1)

			require.Len(t, reported, 1)

			assert.ErrorIs(t, reported[0], federation.ErrServerError)
			assert.ErrorContains(t, reported[0], "usable at this time")

			err = e.CheckSubordinate(t.Context(), &entity.Subordinate{EntityID: testLeafID, JWKS: tc.jwks})

			assert.ErrorIs(t, err, federation.ErrServerError)
			assert.Len(t, errs.Wait(t, 1), 1)
		})
	}

	t.Run("ShouldReportAgainAfterAStatementWasIssuedInBetween", func(t *testing.T) {
		var served atomic.Pointer[json.RawMessage]

		store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
			return &entity.Subordinate{EntityID: testLeafID, JWKS: *served.Load()}, nil
		}}

		e, errs := testSuperior(t, f, store)

		for i, step := range []struct {
			jwks    json.RawMessage
			code    int
			reports int
		}{
			{expired, http.StatusNotFound, 1},
			{expired, http.StatusNotFound, 1},
			{usable, http.StatusOK, 1},
			{revoked, http.StatusNotFound, 2},
			{expired, http.StatusNotFound, 2},
			{usable, http.StatusOK, 2},
			{expired, http.StatusNotFound, 3},
		} {
			served.Store(&step.jwks)

			assert.Equal(t, step.code, testFetch(t, e, testLeafID).Code, "step %d", i)
			assert.Len(t, errs.Wait(t, step.reports), step.reports, "step %d", i)
		}
	})

	t.Run("ShouldIssueWithOneKeyWhichIsUsable", func(t *testing.T) {
		store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
			return &entity.Subordinate{EntityID: testLeafID, JWKS: both(expired, usable)}, nil
		}}

		e, errs := testSuperior(t, f, store)

		assert.Equal(t, http.StatusOK, testFetch(t, e, testLeafID).Code)
		assert.Empty(t, errs.Errors())
	})

	t.Run("ShouldAnswerServerErrorForKeysWhichCheckSubordinateRefuses", func(t *testing.T) {
		unnamed := testChangeKeys(t, expired, func(key map[string]any) { delete(key, "kid") })

		repeated := testChangeKeys(t, both(expired, expired), func(key map[string]any) { key["kid"] = "repeated" })

		for _, jwks := range []json.RawMessage{unnamed, repeated} {
			store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
				return &entity.Subordinate{EntityID: testLeafID, JWKS: jwks}, nil
			}}

			e, errs := testSuperior(t, f, store)

			testAssertError(t, testFetch(t, e, testLeafID), http.StatusInternalServerError, "server_error")

			assert.Len(t, errs.Wait(t, 1), 1)
		}
	})

	t.Run("ShouldAnswerServerErrorForAKeyWhichIsNeverUsable", func(t *testing.T) {
		store := &testStore{get: func(context.Context, string) (*entity.Subordinate, error) {
			return &entity.Subordinate{EntityID: testLeafID, JWKS: both(expired, json.RawMessage(`{"keys":[{"kty":"FUTURE"}]}`))}, nil
		}}

		e, errs := testSuperior(t, f, store)

		for range 2 {
			testAssertError(t, testFetch(t, e, testLeafID), http.StatusInternalServerError, "server_error")
		}

		assert.Len(t, errs.Wait(t, 2), 2)
	})
}

func TestServeFetchEndedWhileSigning(t *testing.T) {
	f := federationtest.New(t)

	signer := testNewHookSigner(t)

	errs := &testErrors{}

	config := testAnchorConfig(f)
	config.Lifespan = time.Hour
	config.Signer = signer
	config.Subordinates = entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))
	config.OnError = errs.OnError

	e, err := entity.New(config)
	require.NoError(t, err)

	testAssertEndedWhileSigning(t, signer, errs, e.ServeFetch, "/fetch?sub="+url.QueryEscape(testLeafID))
}

func TestServeFetchCacheControl(t *testing.T) {
	testCases := []struct {
		name     string
		lifespan time.Duration
		expected string
	}{
		{"ShouldPermitAMinuteByDefault", 0, "max-age=60"},
		{"ShouldPermitAMinuteOfTenMinutes", 10 * time.Minute, "max-age=60"},
		{"ShouldPermitATenthOfFiveMinutes", 5 * time.Minute, "max-age=30"},
		{"ShouldPermitATenthOfNineteenSeconds", 19 * time.Second, "max-age=1"},
		{"ShouldPermitNoneOfASecond", time.Second, "max-age=0"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := federationtest.New(t)

			config := testAnchorConfig(f)
			config.Lifespan = tc.lifespan
			config.Subordinates = entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))

			e, err := entity.New(config)
			require.NoError(t, err)

			recorder := testFetch(t, e, testLeafID)

			require.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, []string{tc.expected}, recorder.Header().Values("Cache-Control"))

			recorder = testRequest(t, e.ServeList, http.MethodGet, "/list")

			require.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, []string{tc.expected}, recorder.Header().Values("Cache-Control"))
		})
	}
}

func TestServeFetchConstraints(t *testing.T) {
	f := federationtest.New(t)

	zero, large := 0, 1000

	var none []string

	testCases := []struct {
		name        string
		constraints *federation.Constraints
		expected    string
	}{
		{"ShouldIssueEmptyConstraints", &federation.Constraints{}, `{}`},
		{"ShouldIssueAMaxPathLengthOfZero", &federation.Constraints{MaxPathLength: &zero}, `{"max_path_length":0}`},
		{"ShouldIssueALargeMaxPathLength", &federation.Constraints{MaxPathLength: &large}, `{"max_path_length":1000}`},
		{"ShouldIssueEmptyNamingConstraints", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{}}, `{"naming_constraints":{}}`},
		{"ShouldIssueEmptyPermitted", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{}}}, `{"naming_constraints":{"permitted":[]}}`},
		{"ShouldIssueEmptyExcluded", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Excluded: []string{}}}, `{"naming_constraints":{"excluded":[]}}`},
		{"ShouldIssuePermittedAndExcluded", &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example"}, Excluded: []string{"bad.example"}}}, `{"naming_constraints":{"permitted":[".example"],"excluded":["bad.example"]}}`},
		{"ShouldIssueEmptyAllowedEntityTypes", &federation.Constraints{AllowedEntityTypes: &[]string{}}, `{"allowed_entity_types":[]}`},
		{"ShouldIssueAllowedEntityTypesOfANilSlice", &federation.Constraints{AllowedEntityTypes: &none}, `{"allowed_entity_types":[]}`},
		{"ShouldIssueAllowedEntityTypes", &federation.Constraints{AllowedEntityTypes: &[]string{federation.EntityTypeOpenIDRelyingParty}}, `{"allowed_entity_types":["openid_relying_party"]}`},
		{"ShouldIssueEveryConstraint", &federation.Constraints{MaxPathLength: &zero, NamingConstraints: &federation.NamingConstraints{Permitted: []string{".example"}}, AllowedEntityTypes: &[]string{}}, `{"max_path_length":0,"naming_constraints":{"permitted":[".example"]},"allowed_entity_types":[]}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stored := testSubordinate(t, f, testLeafID)
			stored.Constraints = tc.constraints

			e, errs := testSuperior(t, f, entity.NewMemorySubordinateStorage(stored))

			recorder := testFetch(t, e, testLeafID)

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

			signed, err := json.Marshal(testSegment(t, recorder.Body.String(), 1)["constraints"])
			require.NoError(t, err)

			assert.JSONEq(t, tc.expected, string(signed))

			statement, err := federation.ParseEntityStatement(recorder.Body.String(), federation.KindEntityStatement, testOptions(f))
			require.NoError(t, err)

			require.NotNil(t, statement.Constraints)

			again, err := json.Marshal(statement.Constraints)
			require.NoError(t, err)

			assert.JSONEq(t, tc.expected, string(again))
			assert.Empty(t, errs.Errors())
		})
	}
}

func TestCheckSubordinate(t *testing.T) {
	f := federationtest.New(t)

	signer := &testCountingSigner{Signer: testEntitySigner(f, testAnchorID)}
	store := &testStore{inner: entity.NewMemorySubordinateStorage()}

	config := testAnchorConfig(f)
	config.Signer = signer
	config.Subordinates = store

	errs := &testErrors{}

	config.OnError = errs.OnError
	config.Options = testOptions(f)

	e, err := entity.New(config)
	require.NoError(t, err)

	signed := signer.Signed()

	record := testFullSubordinate(t, f)

	require.NoError(t, e.CheckSubordinate(t.Context(), record))

	assert.Equal(t, testFullSubordinate(t, f), record)
	assert.Equal(t, signed+1, signer.Signed())

	err = e.CheckSubordinate(t.Context(), nil)
	assert.ErrorIs(t, err, federation.ErrServerError)
	assert.ErrorContains(t, err, "nil")

	for _, id := range []string{"", "http://rp.example", testLeafID + "#a", testAnchorID} {
		other := testSubordinate(t, f, testLeafID)
		other.EntityID = id

		err = e.CheckSubordinate(t.Context(), other)
		assert.ErrorIs(t, err, federation.ErrServerError, id)
	}

	itself := testSubordinate(t, f, testAnchorID)

	assert.ErrorContains(t, e.CheckSubordinate(t.Context(), itself), "the Entity itself")
	assert.Equal(t, signed+1, signer.Signed())

	// Section 3.1.1: a key is not usable after its 'exp', so that the answer changes with the time.
	timed := testSubordinate(t, f, testLeafID)

	var set struct {
		Keys []map[string]any `json:"keys"`
	}

	require.NoError(t, json.Unmarshal(timed.JWKS, &set))

	set.Keys[0]["exp"] = f.Now().Add(time.Minute).Unix()

	timed.JWKS, err = json.Marshal(set)
	require.NoError(t, err)

	require.NoError(t, e.CheckSubordinate(t.Context(), timed))

	f.SetNow(f.Now().Add(2 * time.Minute))

	assert.ErrorContains(t, e.CheckSubordinate(t.Context(), timed), "no key which is usable")

	cancelled, cancel := context.WithCancel(t.Context())

	cancel()

	signed = signer.Signed()

	err = e.CheckSubordinate(cancelled, record)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, signed, signer.Signed())

	signer.FailSigning(errors.New(testCause))

	assert.ErrorContains(t, e.CheckSubordinate(t.Context(), record), testCause)

	assert.Empty(t, errs.Errors())
	assert.Empty(t, store.Gets())
	assert.Zero(t, store.Lists())

	leaf, err := entity.New(testLeafConfig(f))
	require.NoError(t, err)

	assert.ErrorContains(t, leaf.CheckSubordinate(t.Context(), record), "no Subordinates")
}

func TestSubordinateStatement(t *testing.T) {
	f := federationtest.New(t)

	cause := errors.New(testCause)

	store := &testStore{inner: entity.NewMemorySubordinateStorage(testSubordinate(t, f, testLeafID))}

	e, errs := testSuperior(t, f, store)

	compact, err := e.SubordinateStatement(t.Context(), testLeafID)
	require.NoError(t, err)

	statement, err := federation.ParseEntityStatement(compact, federation.KindEntityStatement, testOptions(f))
	require.NoError(t, err)

	assert.Equal(t, testAnchorID, statement.Issuer)
	assert.Equal(t, testLeafID, statement.Subject)
	assert.Equal(t, testAnchorID+"/fetch", statement.SourceEndpoint)

	_, err = e.SubordinateStatement(t.Context(), testAnchorID)
	assert.ErrorIs(t, err, federation.ErrInvalidRequest)

	_, err = e.SubordinateStatement(t.Context(), "")
	assert.ErrorIs(t, err, federation.ErrInvalidRequest)

	_, err = e.SubordinateStatement(t.Context(), "http://rp.example")
	assert.ErrorIs(t, err, federation.ErrInvalidRequest)

	_, err = e.SubordinateStatement(t.Context(), testOtherID)
	assert.ErrorIs(t, err, federation.ErrNotFound)

	store.Set(func(context.Context, string) (*entity.Subordinate, error) { return nil, cause })

	_, err = e.SubordinateStatement(t.Context(), testLeafID)
	assert.ErrorIs(t, err, federation.ErrServerError)
	assert.ErrorIs(t, err, cause)

	store.Set(func(context.Context, string) (*entity.Subordinate, error) {
		return nil, federation.ErrInvalidRequest.WithCause(cause)
	})

	_, err = e.SubordinateStatement(t.Context(), testLeafID)

	var written *federation.Error

	require.ErrorAs(t, err, &written)
	assert.Equal(t, "server_error", written.Code)
	assert.ErrorIs(t, err, cause)

	assert.Empty(t, errs.Errors())

	leaf, err := entity.New(testLeafConfig(f))
	require.NoError(t, err)

	_, err = leaf.SubordinateStatement(t.Context(), testOtherID)
	assert.ErrorIs(t, err, federation.ErrNotFound)
}

func TestFetchTrustChain(t *testing.T) {
	f := federationtest.New(t)

	subordinate := func(id string, change func(s *entity.Subordinate)) (s *entity.Subordinate) {
		s = testSubordinate(t, f, id)

		if change != nil {
			change(s)
		}

		return s
	}

	zero, one, two := 0, 1, 2

	policy := federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {
		"contacts":                   {"add": json.RawMessage(`["ops@ta.example"]`)},
		"token_endpoint_auth_method": {"default": json.RawMessage(`"private_key_jwt"`), "one_of": json.RawMessage(`["private_key_jwt","none"]`)},
	}}

	anchorStore := entity.NewMemorySubordinateStorage(subordinate(testIntermediateID, func(s *entity.Subordinate) {
		s.Constraints = &federation.Constraints{MaxPathLength: &two}
		s.MetadataPolicy = policy
	}))

	intermediateStore := entity.NewMemorySubordinateStorage(
		subordinate(testLeafID, func(s *entity.Subordinate) {
			s.Constraints = &federation.Constraints{MaxPathLength: &zero}
			s.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "Named by the Intermediate"}}
			s.MetadataPolicy = federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {
				"contacts": {"add": json.RawMessage(`["ops@int.example"]`)},
			}}
		}),
		subordinate(testSecondIntermediateID, nil),
	)

	secondStore := entity.NewMemorySubordinateStorage(subordinate(testDeepLeafID, nil))

	anchorConfig := testAnchorConfig(f)
	anchorConfig.Subordinates = anchorStore

	intermediateConfig := testIntermediateConfig(f)
	intermediateConfig.Subordinates = intermediateStore

	secondConfig := entity.Config{
		EntityID:       testSecondIntermediateID,
		Signer:         testEntitySigner(f, testSecondIntermediateID),
		AuthorityHints: testHints(testIntermediateID),
		Endpoints:      entity.Endpoints{Fetch: testSecondIntermediateID + "/fetch", List: testSecondIntermediateID + "/list"},
		Subordinates:   secondStore,
		Options:        f.Options(),
	}

	leafConfig := testLeafConfig(f)
	leafConfig.Metadata = testMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP", "contacts": []any{"rp@rp.example"}}})

	deepConfig := testLeafConfig(f)
	deepConfig.EntityID, deepConfig.Signer, deepConfig.AuthorityHints = testDeepLeafID, testEntitySigner(f, testDeepLeafID), testHints(testSecondIntermediateID)

	errs := &testErrors{}

	for _, config := range []entity.Config{anchorConfig, intermediateConfig, secondConfig, leafConfig, deepConfig} {
		config.OnError = errs.OnError

		e, err := entity.New(config)
		require.NoError(t, err)

		testMount(f, config.EntityID, e)
	}

	resolver, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{f.Entity(testAnchorID).TrustAnchor()},
		Options:      f.Options(),
	})
	require.NoError(t, err)

	// Section 10.1: the chain of the Leaf Entity is resolved from the endpoints of the three Entities.
	chain, err := resolver.Resolve(t.Context(), testLeafID)
	require.NoError(t, err)

	require.Len(t, chain.Statements, 4)

	assert.Equal(t, testLeafID, chain.Subject)
	assert.Equal(t, testAnchorID, chain.TrustAnchor)
	assert.Equal(t, []string{testLeafID, testIntermediateID, testAnchorID, testAnchorID}, []string{chain.Statements[0].Issuer, chain.Statements[1].Issuer, chain.Statements[2].Issuer, chain.Statements[3].Issuer})
	assert.Equal(t, testIntermediateID+"/fetch", chain.Statements[1].SourceEndpoint)
	assert.Equal(t, testAnchorID+"/fetch", chain.Statements[2].SourceEndpoint)
	assert.Equal(t, f.Now().Add(24*time.Hour).Unix(), chain.ExpiresAt.Unix())

	// Section 6.1.4: the metadata of the Immediate Superior is applied, then the merged metadata policy.
	assert.Equal(t, federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {
		"client_name":                "Named by the Intermediate",
		"contacts":                   []any{"rp@rp.example", "ops@ta.example", "ops@int.example"},
		"token_endpoint_auth_method": "private_key_jwt",
	}}, chain.Metadata)

	// Section 6.2.1: a 'max_path_length' of 0 permits a Subordinate Statement about the Trust Chain subject.
	require.NotNil(t, chain.Statements[1].Constraints)
	require.NotNil(t, chain.Statements[1].Constraints.MaxPathLength)

	assert.Equal(t, 0, *chain.Statements[1].Constraints.MaxPathLength)

	// Section 6.2.1: with a 'max_path_length' of 2 two Intermediates are permitted below the Trust Anchor.
	chain, err = resolver.Resolve(t.Context(), testDeepLeafID)
	require.NoError(t, err)

	assert.Len(t, chain.Statements, 5)

	// Section 6.2.1: with a 'max_path_length' of 0 no Intermediate is permitted below the Intermediate.
	intermediateStore.Put(subordinate(testSecondIntermediateID, func(s *entity.Subordinate) {
		s.Constraints = &federation.Constraints{MaxPathLength: &zero}
	}))

	_, err = resolver.Resolve(t.Context(), testDeepLeafID)
	assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)

	intermediateStore.Put(subordinate(testSecondIntermediateID, nil))

	_, err = resolver.Resolve(t.Context(), testDeepLeafID)
	require.NoError(t, err)

	// Section 6.2.1: with a 'max_path_length' of 1 one Intermediate is permitted below the Trust Anchor.
	anchorStore.Put(subordinate(testIntermediateID, func(s *entity.Subordinate) {
		s.Constraints = &federation.Constraints{MaxPathLength: &one}
	}))

	_, err = resolver.Resolve(t.Context(), testDeepLeafID)
	assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)

	_, err = resolver.Resolve(t.Context(), testLeafID)
	require.NoError(t, err)

	// Section 6.2.1: with a 'max_path_length' of 0 no Intermediate is permitted below the Trust Anchor.
	anchorStore.Put(subordinate(testIntermediateID, func(s *entity.Subordinate) {
		s.Constraints = &federation.Constraints{MaxPathLength: &zero}
	}))

	_, err = resolver.Resolve(t.Context(), testLeafID)
	assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)

	chain, err = resolver.Resolve(t.Context(), testIntermediateID)
	require.NoError(t, err)

	require.Len(t, chain.Statements, 3)
	require.NotNil(t, chain.Statements[1].Constraints)
	require.NotNil(t, chain.Statements[1].Constraints.MaxPathLength)

	assert.Equal(t, 0, *chain.Statements[1].Constraints.MaxPathLength)

	// Section 6.2.2: the Leaf Entity is not within the names which are permitted.
	anchorStore.Put(subordinate(testIntermediateID, func(s *entity.Subordinate) {
		s.Constraints = &federation.Constraints{NamingConstraints: &federation.NamingConstraints{Permitted: []string{".permitted.example"}}}
	}))

	_, err = resolver.Resolve(t.Context(), testLeafID)
	assert.ErrorIs(t, err, federation.ErrInvalidTrustChain)

	// Section 6.1.4.1: a metadata policy which the metadata of the Leaf Entity does not satisfy.
	anchorStore.Put(subordinate(testIntermediateID, func(s *entity.Subordinate) {
		s.MetadataPolicy = federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {
			"client_name": {"one_of": json.RawMessage(`["Another"]`)},
		}}
	}))

	_, err = resolver.Resolve(t.Context(), testLeafID)
	assert.ErrorContains(t, err, "the metadata policy operator 'one_of' does not list the value of the metadata parameter")

	// Section 8.1.2: an Entity which is removed is no longer the subject of a Subordinate Statement.
	anchorStore.Put(subordinate(testIntermediateID, nil))
	intermediateStore.Delete(testLeafID)

	_, err = resolver.Resolve(t.Context(), testLeafID)
	assert.Error(t, err)

	assert.Empty(t, errs.Errors())
}

func BenchmarkServeFetch(b *testing.B) {
	f := federationtest.New(b)

	config := testAnchorConfig(f)
	config.Subordinates = entity.NewMemorySubordinateStorage(testFullSubordinate(b, f))
	config.Options = testOptions(f)

	e, err := entity.New(config)
	require.NoError(b, err)

	target := "/fetch?sub=" + url.QueryEscape(testIntermediateID)

	b.ReportAllocs()

	for b.Loop() {
		recorder := httptest.NewRecorder()

		e.ServeFetch(recorder, httptest.NewRequestWithContext(b.Context(), http.MethodGet, target, nil))

		if recorder.Code != http.StatusOK {
			b.Fatal(recorder.Body.String())
		}
	}
}

type testStore struct {
	mu    sync.Mutex
	inner entity.SubordinateStorage
	get   func(ctx context.Context, id string) (subordinate *entity.Subordinate, err error)
	list  func(ctx context.Context) (listings []entity.SubordinateListing, err error)
	gets  []string
	lists int
}

func (s *testStore) GetSubordinate(ctx context.Context, id string) (subordinate *entity.Subordinate, err error) {
	s.mu.Lock()

	s.gets = append(s.gets, id)

	get := s.get

	s.mu.Unlock()

	if get != nil {
		return get(ctx, id)
	}

	return s.inner.GetSubordinate(ctx, id)
}

func (s *testStore) ListSubordinates(ctx context.Context) (listings []entity.SubordinateListing, err error) {
	s.mu.Lock()

	s.lists++

	list := s.list

	s.mu.Unlock()

	if list != nil {
		return list(ctx)
	}

	return s.inner.ListSubordinates(ctx)
}

func (s *testStore) Set(get func(ctx context.Context, id string) (subordinate *entity.Subordinate, err error)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.get = get
}

func (s *testStore) Lists() (lists int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.lists
}

func (s *testStore) Gets() (gets []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string{}, s.gets...)
}

type testCountingSigner struct {
	federation.Signer

	mu     sync.Mutex
	signed int
	err    error
}

func (s *testCountingSigner) SigningKey(ctx context.Context) (key *jose.JSONWebKey, err error) {
	s.mu.Lock()

	s.signed++

	err = s.err

	s.mu.Unlock()

	if err != nil {
		return nil, err
	}

	return s.Signer.SigningKey(ctx)
}

func (s *testCountingSigner) Signed() (signed int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.signed
}

func (s *testCountingSigner) FailSigning(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.err = err
}

type testCheckOperator struct{}

func (testCheckOperator) Name() (name string) {
	return testOperatorName
}

func (testCheckOperator) Modifies() (modifies bool) {
	return false
}

func (testCheckOperator) Combine(map[string]json.RawMessage) (err error) {
	return nil
}

func (testCheckOperator) Merge(superior, _ json.RawMessage) (merged json.RawMessage, err error) {
	return superior, nil
}

func (testCheckOperator) Apply(value any, present bool, _ json.RawMessage) (out any, outPresent bool, err error) {
	return value, present, nil
}

func testOptions(f *federationtest.Federation) (opts *federation.Options) {
	opts = f.Options()

	opts.PolicyOperators = []federation.PolicyOperator{testCheckOperator{}}

	return opts
}

func testSuperior(t testing.TB, f *federationtest.Federation, storage entity.SubordinateStorage) (e *entity.Entity, errs *testErrors) {
	t.Helper()

	errs = &testErrors{}

	config := testAnchorConfig(f)
	config.Lifespan = time.Hour
	config.Subordinates = storage
	config.OnError = errs.OnError
	config.Options = testOptions(f)

	e, err := entity.New(config)
	require.NoError(t, err)

	return e, errs
}

func testSubordinate(t testing.TB, f *federationtest.Federation, id string) (subordinate *entity.Subordinate) {
	t.Helper()

	keys, err := testEntitySigner(f, id).PublicKeys(t.Context())
	require.NoError(t, err)

	raw, err := json.Marshal(keys)
	require.NoError(t, err)

	return &entity.Subordinate{EntityID: id, JWKS: raw}
}

func testFullSubordinate(t testing.TB, f *federationtest.Federation) (subordinate *entity.Subordinate) {
	t.Helper()

	zero, intermediate := 0, true

	subordinate = testSubordinate(t, f, testIntermediateID)

	subordinate.Metadata = federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "Named"}}
	subordinate.MetadataPolicy = federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {
		"contacts":    {"add": json.RawMessage(`["ops@ta.example"]`)},
		"client_name": {testOperatorName: json.RawMessage(`true`)},
	}}
	subordinate.MetadataPolicyCrit = []string{testOperatorName}
	subordinate.Constraints = &federation.Constraints{MaxPathLength: &zero}
	subordinate.EntityTypes = []string{federation.EntityTypeFederationEntity}
	subordinate.Intermediate = &intermediate
	subordinate.Extra = map[string]any{testExtraClaim: "gold"}

	return subordinate
}

func testChangeKeys(t *testing.T, raw json.RawMessage, change func(key map[string]any)) (changed json.RawMessage) {
	t.Helper()

	var set struct {
		Keys []map[string]any `json:"keys"`
	}

	require.NoError(t, json.Unmarshal(raw, &set))

	for _, key := range set.Keys {
		change(key)
	}

	changed, err := json.Marshal(set)
	require.NoError(t, err)

	return changed
}

func testMount(f *federationtest.Federation, id string, e *entity.Entity) {
	mux := http.NewServeMux()

	mux.HandleFunc(federation.WellKnownPath, e.ServeEntityConfiguration)
	mux.HandleFunc("/fetch", e.ServeFetch)
	mux.HandleFunc("/list", e.ServeList)

	f.Handle(strings.TrimPrefix(id, "https://"), mux)
}

func testFetch(t testing.TB, e *entity.Entity, subject string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	return testRequest(t, e.ServeFetch, http.MethodGet, "/fetch?sub="+url.QueryEscape(subject))
}

func testRequest(t testing.TB, handler http.HandlerFunc, method, target string) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	request.Method = method

	recorder = httptest.NewRecorder()

	handler(recorder, request)

	return recorder
}

func testAssertError(t testing.TB, recorder *httptest.ResponseRecorder, status int, code string) (description string) {
	t.Helper()

	var body map[string]any

	require.Equal(t, status, recorder.Code, recorder.Body.String())
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body), recorder.Body.String())

	assert.Equal(t, []string{"application/json"}, recorder.Header().Values("Content-Type"))
	assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
	assert.Equal(t, code, body["error"])
	assert.Len(t, body, 2)

	description, ok := body["error_description"].(string)

	assert.True(t, ok)
	assert.NotEmpty(t, description)

	return description
}
