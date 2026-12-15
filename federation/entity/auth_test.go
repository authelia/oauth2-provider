// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federation/federationtest"
)

const (
	testServerID      = "https://server.example"
	testServerHost    = "server.example"
	testSubordinateID = "https://sub.example"
	testAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	testAuthFailed    = "The client authentication of the request failed."
)

func TestClientAuthentication(t *testing.T) {
	t.Run("ShouldRequireAuthenticationAtTheFetchEndpoint", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

		fetch := testAuthEndpoints()[0]

		recorder := a.request(t, fetch, http.MethodGet, fetch.form(a), nil)

		testAssertError(t, recorder, http.StatusBadRequest, "invalid_client")
		assert.Empty(t, recorder.Header().Values("WWW-Authenticate"))

		recorder = a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assert.Equal(t, []string{federation.MediaTypeEntityStatement}, recorder.Header().Values("Content-Type"))
		assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))

		statement, err := federation.ParseEntityStatement(recorder.Body.String(), federation.KindEntityStatement, a.f.Options())
		require.NoError(t, err)

		assert.Equal(t, testServerID, statement.Issuer)
		assert.Equal(t, testSubordinateID, statement.Subject)
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldAcceptBothWhenBothAreListed", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT}})

		fetch := testAuthEndpoints()[0]

		recorder := a.request(t, fetch, http.MethodGet, fetch.form(a), nil)

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assert.Equal(t, []string{"max-age=60"}, recorder.Header().Values("Cache-Control"))

		recorder = a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
	})

	t.Run("ShouldNeverAuthenticateTheEntityConfiguration", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

		target := federation.WellKnownPath + "?" + a.credentials(t, url.Values{}, "not-an-assertion").Encode()

		assert.Equal(t, http.StatusOK, testRequest(t, a.e.ServeEntityConfiguration, http.MethodGet, target).Code)

		recorder := testAuthRequest(t, a.e.ServeEntityConfiguration, http.MethodPost, federation.WellKnownPath, a.credentials(t, url.Values{}, a.assertion(t, testLeafID)))

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")
		assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
		assert.Zero(t, a.replay.Calls())
	})

	t.Run("ShouldRefuseCredentialsInAQueryWhichIsNotParsed", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

		historical := testAuthEndpoints()[6]

		require.Equal(t, http.StatusOK, testRequest(t, a.e.ServeHistoricalKeys, http.MethodGet, historical.path+"?a=b;c=d").Code)

		for _, query := range []string{"a=b;client_assertion=c", "client%5Fassertion%5Ftype=c", "a=%zz&client_assertion"} {
			testAssertError(t, testRequest(t, a.e.ServeHistoricalKeys, http.MethodGet, historical.path+"?"+query), http.StatusBadRequest, "invalid_request")
		}
	})

	t.Run("ShouldAuthenticateWithoutAResolver", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
			a.config.Resolver, a.config.Endpoints.Resolve = nil, ""
		})

		fetch := testAuthEndpoints()[0]

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testOrphanID))), http.StatusBadRequest, "invalid_client")
	})

	t.Run("ShouldAllowThePostMethodOnlyWhereItAuthenticates", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

		endpoints := testAuthEndpoints()

		recorder := a.request(t, endpoints[0], http.MethodPut, nil, nil)

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")
		assert.Equal(t, []string{"GET, HEAD, POST"}, recorder.Header().Values("Allow"))

		recorder = a.request(t, endpoints[1], http.MethodPost, nil, url.Values{})

		testAssertError(t, recorder, http.StatusMethodNotAllowed, "invalid_request")
		assert.Equal(t, []string{"GET, HEAD"}, recorder.Header().Values("Allow"))
	})
}

func TestClientAuthenticationEveryEndpoint(t *testing.T) {
	methods := []struct {
		name   string
		values []string
	}{
		{"Absent", nil},
		{"None", []string{federation.EndpointAuthMethodNone}},
		{"PrivateKeyJWT", []string{federation.EndpointAuthMethodPrivateKeyJWT}},
		{"Both", []string{federation.EndpointAuthMethodPrivateKeyJWT, federation.EndpointAuthMethodNone}},
	}

	states := []string{"WithoutCredentials", "PostWithoutCredentials", "PostWithCredentials", "PostWithWrongCredentials", "CredentialsInTheQuery", "PostWithCredentialsInTheQuery"}

	for _, method := range methods {
		configured := map[string][]string{}

		for _, endpoint := range testAuthEndpoints() {
			if method.values != nil {
				configured[endpoint.parameter] = method.values
			}
		}

		a := testNewAuth(t, configured)

		for _, endpoint := range testAuthEndpoints() {
			for _, state := range states {
				t.Run("Should"+method.name+endpoint.name+state, func(t *testing.T) {
					var recorder *httptest.ResponseRecorder

					switch state {
					case "WithoutCredentials":
						if endpoint.method == http.MethodPost {
							recorder = a.request(t, endpoint, http.MethodPost, nil, endpoint.form(a))
						} else {
							recorder = a.request(t, endpoint, http.MethodGet, endpoint.form(a), nil)
						}
					case "PostWithoutCredentials":
						recorder = a.request(t, endpoint, http.MethodPost, nil, endpoint.form(a))
					case "PostWithCredentials":
						recorder = a.request(t, endpoint, http.MethodPost, nil, a.credentials(t, endpoint.form(a), a.assertion(t, testLeafID)))
					case "PostWithWrongCredentials":
						recorder = a.request(t, endpoint, http.MethodPost, nil, a.credentials(t, endpoint.form(a), a.forged(t, testLeafID, testOtherID)))
					case "CredentialsInTheQuery":
						recorder = a.request(t, endpoint, endpoint.method, a.credentials(t, endpoint.form(a), a.assertion(t, testLeafID)), url.Values{})
					case "PostWithCredentialsInTheQuery":
						recorder = a.request(t, endpoint, http.MethodPost, a.credentials(t, url.Values{}, a.assertion(t, testLeafID)), endpoint.form(a))
					}

					status, code := testAuthExpected(method.name, endpoint.method, state)

					if status == http.StatusOK {
						require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
						assert.Equal(t, []string{endpoint.mediaType}, recorder.Header().Values("Content-Type"))

						if state == "PostWithCredentials" {
							assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))
						}

						return
					}

					testAssertError(t, recorder, status, code)
					assert.Empty(t, recorder.Header().Values("WWW-Authenticate"))
				})
			}
		}

		assert.Empty(t, a.errs.Errors())
	}
}

func TestClientAuthenticationAssertions(t *testing.T) {
	a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

	fetch := testAuthEndpoints()[0]

	now, issued := a.f.Now().Unix(), 0

	claims := func(change func(claims map[string]any)) (changed map[string]any) {
		issued++

		changed = map[string]any{"iss": testLeafID, "sub": testLeafID, "aud": testServerID, "jti": fmt.Sprintf("id-%d", issued), "iat": now, "exp": now + 60}

		change(changed)

		return changed
	}

	testCases := []struct {
		name      string
		signer    string
		typ       string
		claims    map[string]any
		assertion string
		status    int
		code      string
		text      string
	}{
		{name: "ShouldAcceptTheAssertion", signer: testLeafID, typ: "JWT", claims: claims(func(map[string]any) {}), status: http.StatusOK},
		{name: "ShouldAcceptTheAudienceAsAnArrayOfTheEntityAlone", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["aud"] = []string{testServerID} }), status: http.StatusOK},
		{name: "ShouldRefuseTheEndpointAsTheAudience", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["aud"] = testServerID + "/fetch" })},
		{name: "ShouldRefuseTwoAudiences", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["aud"] = []string{testServerID, testServerID + "/fetch"} })},
		{name: "ShouldRefuseAnotherAudience", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["aud"] = testOtherID })},
		{name: "ShouldRefuseTheKeyOfAnotherEntity", signer: testOtherID, typ: "JWT", claims: claims(func(map[string]any) {})},
		{name: "ShouldRefuseAnExpiredAssertion", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["iat"], c["exp"] = now-120, now-60 })},
		{name: "ShouldRefuseAnAssertionWhichExpiresTooLate", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["exp"] = now + 3600 })},
		{name: "ShouldRefuseAnotherType", signer: testLeafID, typ: "entity-statement+jwt", claims: claims(func(map[string]any) {})},
		{name: "ShouldRefuseAnIssuerWhichIsNotTheSubject", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["sub"] = testOtherID })},
		{name: "ShouldRefuseAnAssertionWithoutAnIdentifier", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { delete(c, "jti") })},
		{name: "ShouldRefuseACallerWithoutATrustChain", signer: testOrphanID, typ: "JWT", claims: claims(func(c map[string]any) { c["iss"], c["sub"] = testOrphanID, testOrphanID })},
		{name: "ShouldRefuseACallerWhichPublishesNothing", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["iss"], c["sub"] = testAbsentID, testAbsentID })},
		{name: "ShouldRefuseAnIssuerWhichIsNotAnEntityIdentifier", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) { c["iss"], c["sub"] = "rp", "rp" })},
		{name: "ShouldRefuseAnIssuerWhichIsLongerThanIsPermitted", signer: testLeafID, typ: "JWT", claims: claims(func(c map[string]any) {
			c["iss"] = testLeafID + "/" + strings.Repeat("a", entity.MaxClientIdentifierLength)
			c["sub"] = c["iss"]
		})},
		{name: "ShouldRefuseWhatIsNotAJWT", assertion: "not-an-assertion"},
		{name: "ShouldRefuseAnEmptyAssertion", assertion: ""},
		{name: "ShouldRefuseAnAssertionWhichIsLargerThanIsPermitted", assertion: strings.Repeat("a", 20000) + ".e30.e30"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assertion := tc.assertion

			if tc.claims != nil {
				var err error

				assertion, err = federation.Sign(t.Context(), a.f.Entity(tc.signer).Signer(), tc.typ, tc.claims, nil)
				require.NoError(t, err)
			}

			recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), assertion))

			if tc.status == http.StatusOK {
				require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

				return
			}

			description := testAssertError(t, recorder, http.StatusBadRequest, "invalid_client")

			assert.Equal(t, testAuthFailed, description)

			if assertion != "" {
				assert.NotContains(t, recorder.Body.String(), assertion)
			}
		})
	}

	assert.Empty(t, a.errs.Errors())

	t.Run("ShouldRefuseAnotherAssertionType", func(t *testing.T) {
		form := fetch.form(a)

		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer")
		form.Set("client_assertion", a.assertion(t, testLeafID))

		assert.Equal(t, testAuthFailed, testAssertError(t, a.request(t, fetch, http.MethodPost, nil, form), http.StatusBadRequest, "invalid_client"))
	})

	t.Run("ShouldRefuseOneParameterWithoutTheOther", func(t *testing.T) {
		for _, name := range []string{"client_assertion_type", "client_assertion"} {
			form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

			form.Del(name)

			description := testAssertError(t, a.request(t, fetch, http.MethodPost, nil, form), http.StatusBadRequest, "invalid_request")

			assert.Contains(t, description, "'client_assertion_type'")
			assert.Contains(t, description, "'client_assertion'")
		}
	})

	t.Run("ShouldRefuseAParameterWhichIsRepeated", func(t *testing.T) {
		for _, name := range []string{"client_assertion_type", "client_assertion"} {
			form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

			form.Add(name, form.Get(name))

			testAssertError(t, a.request(t, fetch, http.MethodPost, nil, form), http.StatusBadRequest, "invalid_request")
		}
	})

	t.Run("ShouldRefuseABodyWhichIsNotAForm", func(t *testing.T) {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, fetch.path, strings.NewReader(`{"client_assertion":"x"}`))
		request.Header.Set("Content-Type", "application/json")

		recorder := httptest.NewRecorder()

		a.e.ServeFetch(recorder, request)

		testAssertError(t, recorder, http.StatusBadRequest, "invalid_request")
	})

	t.Run("ShouldAnswerTheParametersOfTheBodyAndNotOfTheQuery", func(t *testing.T) {
		recorder := a.request(t, fetch, http.MethodPost, url.Values{"sub": {testSubordinateID}}, a.credentials(t, url.Values{}, a.assertion(t, testLeafID)))

		testAssertError(t, recorder, http.StatusBadRequest, "invalid_request")
	})
}

func TestClientAuthenticationReplay(t *testing.T) {
	methods := map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}

	t.Run("ShouldRefuseTheSameAssertionTwice", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, form).Code)

		assert.Equal(t, testAuthFailed, testAssertError(t, a.request(t, fetch, http.MethodPost, nil, form), http.StatusBadRequest, "invalid_client"))
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldGiveTheIssuerTheIdentifierAndTheExpiryToReplay", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		assertion, err := federation.Sign(t.Context(), a.f.Entity(testLeafID).Signer(), "JWT", map[string]any{
			"iss": testLeafID, "sub": testLeafID, "aud": testServerID, "jti": "one", "exp": a.f.Now().Unix() + 30,
		}, nil)
		require.NoError(t, err)

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), assertion)).Code)

		assert.Equal(t, map[string]time.Time{testLeafID + " one": a.f.Now().Add(30 * time.Second)}, a.replay.Seen())
	})

	t.Run("ShouldAcceptOneOfOneHundredUsesOfOneAssertionAtOnce", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

		codes := make(chan int, 100)

		for range 100 {
			go func() { codes <- a.request(t, fetch, http.MethodPost, nil, form).Code }()
		}

		counts := map[int]int{}

		for range 100 {
			counts[<-codes]++
		}

		assert.Equal(t, map[int]int{http.StatusOK: 1, http.StatusBadRequest: 99}, counts)
		assert.Equal(t, 100, a.replay.Calls())
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldNotUseUpTheIdentifierOfAnotherCaller", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		taken := map[string]any{"iss": testLeafID, "sub": testLeafID, "aud": testServerID, "jti": "taken", "exp": a.f.Now().Unix() + 30}

		forged, err := federation.Sign(t.Context(), a.f.Entity(testOtherID).Signer(), "JWT", taken, nil)
		require.NoError(t, err)

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), forged)), http.StatusBadRequest, "invalid_client")

		assert.Zero(t, a.replay.Calls())

		genuine, err := federation.Sign(t.Context(), a.f.Entity(testLeafID).Signer(), "JWT", taken, nil)
		require.NoError(t, err)

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), genuine)).Code)
	})

	t.Run("ShouldAnswerAServerErrorForAnotherErrorOfReplay", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		a.replay.Fail(errors.New(testCause))

		recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

		testAssertError(t, recorder, http.StatusInternalServerError, "server_error")
		assert.NotContains(t, recorder.Body.String(), testCause)

		reported := a.errs.Wait(t, 1)

		require.Len(t, reported, 1)
		assert.ErrorContains(t, reported[0], testCause)
	})
}

func TestClientAuthenticationDiscovery(t *testing.T) {
	methods := map[string][]string{
		federation.MetadataFetchEndpoint:   {federation.EndpointAuthMethodPrivateKeyJWT},
		federation.MetadataResolveEndpoint: {federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT},
	}

	t.Run("ShouldSendNoRequestBeforeTheAssertionNamesACaller", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		valid := a.assertion(t, testLeafID)

		unnamed, err := federation.Sign(t.Context(), a.f.Entity(testLeafID).Signer(), "JWT", map[string]any{"iss": "rp", "sub": "rp", "aud": testServerID, "jti": "x", "exp": a.f.Now().Unix() + 30}, nil)
		require.NoError(t, err)

		long, err := federation.Sign(t.Context(), a.f.Entity(testLeafID).Signer(), "JWT", map[string]any{"iss": testLeafID + "/" + strings.Repeat("a", 4096), "aud": testServerID}, nil)
		require.NoError(t, err)

		forms := []url.Values{
			{"client_assertion": {valid}},
			{"client_assertion_type": {testAssertionType}},
			{"client_assertion_type": {"other"}, "client_assertion": {valid}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {""}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {"a.b"}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {"a.!.c"}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {"e30.e30.e30"}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {unnamed}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {long}},
			{"client_assertion_type": {testAssertionType}, "client_assertion": {valid + strings.Repeat("a", 20000)}},
			{"client_assertion_type": {testAssertionType, testAssertionType}, "client_assertion": {valid}},
		}

		for _, form := range forms {
			form.Set("sub", testSubordinateID)

			recorder := a.request(t, fetch, http.MethodPost, nil, form)

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
		}

		a.request(t, fetch, http.MethodGet, fetch.form(a), nil)
		a.request(t, fetch, http.MethodGet, a.credentials(t, fetch.form(a), valid), nil)

		assert.Zero(t, a.f.Requests(""))
		assert.Zero(t, a.replay.Calls())
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldAnswerATemporaryFailureAsUnavailable", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		a.f.Fail("int.example", http.StatusInternalServerError)

		recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

		testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")
		assert.Zero(t, a.replay.Calls())
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldRememberACallerWhichFailedForAShortTime", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		attempt := func() (requests int) {
			before := a.f.Requests("")

			testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testOrphanID))), http.StatusBadRequest, "invalid_client")

			return a.f.Requests("") - before
		}

		assert.NotZero(t, attempt())
		assert.Zero(t, attempt())

		a.f.SetNow(a.f.Now().Add(entity.ResolveFailureAge))

		assert.NotZero(t, attempt())
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldResolveACallerOnceForTheTimeItIsKept", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		attempt := func() (requests int) {
			before := a.f.Requests("")

			require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)

			return a.f.Requests("") - before
		}

		assert.NotZero(t, attempt())
		assert.Zero(t, attempt())

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge - time.Second))

		assert.Zero(t, attempt())

		a.f.SetNow(a.f.Now().Add(time.Second))

		assert.NotZero(t, attempt())
	})

	t.Run("ShouldAcceptAKeyWhichWasReplacedForNoLongerThanTheCallerIsKept", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		replaced := a.f.Entity(testLeafID).Signer()

		sign := func() (form url.Values) {
			assertion, err := federation.NewEndpointClientAssertion(t.Context(), replaced, testLeafID, testServerID, 0, a.f.Options())
			require.NoError(t, err)

			return a.credentials(t, fetch.form(a), assertion)
		}

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, sign()).Code)

		a.f.Entity(testLeafID).RotateKey()

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge - time.Second))

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, sign()).Code)

		a.f.SetNow(a.f.Now().Add(time.Second))

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, sign()), http.StatusBadRequest, "invalid_client")

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
	})

	t.Run("ShouldAcceptACallerWhichWasRemovedForNoLongerThanItIsKept", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		attempt := func() (code int) {
			return a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code
		}

		require.Equal(t, http.StatusOK, attempt())

		a.f.Entity(testIntermediateID).RemoveSubordinate(testLeafID)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge - time.Second))

		assert.Equal(t, http.StatusOK, attempt())

		a.f.SetNow(a.f.Now().Add(time.Second))

		assert.Equal(t, http.StatusBadRequest, attempt())
	})

	t.Run("ShouldShareOneDiscoveryBetweenTheRequestsOfOneCaller", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		gate := a.gate(t, testLeafID)

		codes := make(chan int, 50)

		for range 50 {
			form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

			go func() { codes <- a.request(t, fetch, http.MethodPost, nil, form).Code }()
		}

		gate.await(t, 1)
		gate.open()

		for range 50 {
			assert.Equal(t, http.StatusOK, <-codes)
		}

		assert.Equal(t, 1, a.f.Requests("rp.example"))
	})

	t.Run("ShouldNotResolveACallerThroughItsOwnFetchEndpointWhichRequiresAuthentication", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 1 })

		fetch := testAuthEndpoints()[0]

		done := make(chan *httptest.ResponseRecorder, 1)

		go func() {
			done <- a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testSubordinateID)))
		}()

		select {
		case recorder := <-done:
			testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the request was not answered")
		}

		assert.Positive(t, a.f.Requests(testServerHost))
		assert.Zero(t, a.replay.Calls())
		assert.Empty(t, a.errs.Errors())

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
	})

	t.Run("ShouldResolveACallerThroughItsOwnFetchEndpointWhichAcceptsNone", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
			a.config.Resolver.MaxDiscoveries = 1
		})

		fetch := testAuthEndpoints()[0]

		recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testSubordinateID)))

		assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assert.Positive(t, a.f.Requests(testServerHost))
	})

	t.Run("ShouldAnswerARequestWhichEndsWhileItWaitsAsUnavailableWithoutAReport", func(t *testing.T) {
		a := testNewAuth(t, methods)

		endpoints := testAuthEndpoints()

		fetch, resolve := endpoints[0], endpoints[2]

		slow := "https://slow.example"

		a.f.AddEntity(slow, testAnchorID)

		a.gate(t, slow)

		body := a.credentials(t, fetch.form(a), a.assertion(t, slow)).Encode()

		recorders := make(chan *httptest.ResponseRecorder, 40)

		for i := range 40 {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()

				if i%2 == 0 {
					cancel()
				}

				request := httptest.NewRequestWithContext(ctx, http.MethodPost, fetch.path, strings.NewReader(body))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				if i%4 > 1 {
					request = httptest.NewRequestWithContext(ctx, http.MethodGet, resolve.path+"?"+url.Values{"sub": {slow}, "trust_anchor": {testAnchorID}}.Encode(), nil)
				}

				recorder := httptest.NewRecorder()

				if i%4 > 1 {
					a.e.ServeResolve(recorder, request)
				} else {
					a.e.ServeFetch(recorder, request)
				}

				recorders <- recorder
			}()
		}

		for range 40 {
			testAssertError(t, <-recorders, http.StatusServiceUnavailable, "temporarily_unavailable")
		}

		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldRefuseAnAssertionWhichExpiresDuringTheDiscovery", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		gate := a.gate(t, testLeafID)

		assertion, err := federation.NewEndpointClientAssertion(t.Context(), a.f.Entity(testLeafID).Signer(), testLeafID, testServerID, 10*time.Second, a.options())
		require.NoError(t, err)

		code := make(chan int, 1)

		go func() {
			code <- a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), assertion)).Code
		}()

		gate.await(t, 1)

		a.f.SetNow(a.f.Now().Add(11 * time.Second))

		gate.open()

		assert.Equal(t, http.StatusBadRequest, <-code)
		assert.Zero(t, a.replay.Calls())
	})

	t.Run("ShouldKeepACallerFromTheTimeAtWhichItsDiscoveryStarted", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		gate := a.gate(t, testLeafID)

		code := make(chan int, 1)

		form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

		go func() { code <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

		gate.await(t, 1)

		a.f.SetNow(a.f.Now().Add(20 * time.Second))

		gate.open()

		require.Equal(t, http.StatusOK, <-code)

		attempt := func() (requests int) {
			before := a.f.Requests("")

			require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)

			return a.f.Requests("") - before
		}

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge - 21*time.Second))

		assert.Zero(t, attempt())

		a.f.SetNow(a.f.Now().Add(time.Second))

		assert.NotZero(t, attempt())
	})

	t.Run("ShouldAuthenticateARequestWhoseDiscoveryTookLongerThanItsKeysAuthenticate", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		gate := a.gate(t, testLeafID)

		code := make(chan int, 1)

		form := a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))

		go func() { code <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

		gate.await(t, 1)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge + 10*time.Second))

		gate.open()

		assert.Equal(t, http.StatusOK, <-code)
		assert.Equal(t, 1, a.replay.Calls())
	})

	t.Run("ShouldNotAuthenticateWithATrustChainWhichExpiresDuringTheDiscovery", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) {
			chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
				Fetcher:      &federation.HTTPFetcher{Client: a.f.HTTPClient()},
				TrustAnchors: []federation.TrustAnchor{a.f.Entity(testAnchorID).TrustAnchor()},
				Cache:        &testAdvancingCache{f: a.f, by: 31 * time.Second},
				Options:      a.options(),
			})
			require.NoError(t, err)

			a.config.ClientAuthentication.Chains = chains
		})

		fetch := testAuthEndpoints()[0]

		a.f.Entity(testLeafID).SetLifetime(30 * time.Second)

		recorder := a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID)))

		testAssertError(t, recorder, http.StatusServiceUnavailable, "temporarily_unavailable")
		assert.Zero(t, a.replay.Calls())
		assert.Empty(t, a.errs.Errors())

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
	})

	t.Run("ShouldNotGiveTheFailuresOfStrangersToOnError", func(t *testing.T) {
		a := testNewAuth(t, methods)

		fetch := testAuthEndpoints()[0]

		for i := range 20 {
			a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.forged(t, testLeafID, testOtherID)))
			a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testOrphanID)))
			a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.forged(t, fmt.Sprintf("https://absent%d.example", i), testOtherID)))
			a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), "a.b.c"))
			a.request(t, fetch, http.MethodGet, fetch.form(a), nil)
		}

		assert.Empty(t, a.errs.Errors())
	})
}

//nolint:gocyclo
func TestClientAuthenticationShare(t *testing.T) {
	methods := map[string][]string{
		federation.MetadataFetchEndpoint:   {federation.EndpointAuthMethodPrivateKeyJWT},
		federation.MetadataResolveEndpoint: {federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT},
	}

	t.Run("ShouldLimitTheDiscoveriesOfUnknownCallersAndKeepAShareForKnownCallers", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 4 })

		endpoints := testAuthEndpoints()

		fetch, resolve := endpoints[0], endpoints[2]

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)

		strangers := make([]string, 64)

		for i := range strangers {
			strangers[i] = fmt.Sprintf("https://stranger%d.example", i)

			a.f.AddEntity(strangers[i], testAnchorID)
		}

		gate := a.gate(t, strangers...)

		before := a.f.Requests("")

		codes := make(chan int, len(strangers))

		for _, stranger := range strangers {
			form := a.credentials(t, fetch.form(a), a.assertion(t, stranger))

			go func() { codes <- a.request(t, fetch, http.MethodPost, nil, form).Code }()
		}

		gate.await(t, 2)

		for range len(strangers) - 2 {
			assert.Equal(t, http.StatusServiceUnavailable, <-codes)
		}

		assert.Equal(t, before+2, a.f.Requests(""))

		testAssertError(t, a.request(t, resolve, http.MethodGet, url.Values{"sub": {testOtherID}, "trust_anchor": {testAnchorID}}, nil), http.StatusServiceUnavailable, "temporarily_unavailable")

		form := a.credentials(t, url.Values{"sub": {testOtherID}, "trust_anchor": {testAnchorID}}, a.assertion(t, testLeafID))

		assert.Equal(t, http.StatusOK, a.request(t, resolve, http.MethodPost, nil, form).Code)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		before = a.f.Requests("rp.example")

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		assert.Greater(t, a.f.Requests("rp.example"), before)

		gate.open()

		for range 2 {
			assert.Equal(t, http.StatusOK, <-codes)
		}

		for _, stranger := range strangers[:8] {
			assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, stranger))).Code)
		}

		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldKeepAShareForKnownCallersWhileOneCallerResolvesManySubjects", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 4 })

		endpoints := testAuthEndpoints()

		fetch, resolve := endpoints[0], endpoints[2]

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testOtherID))).Code)

		slow := make([]string, 4)

		for i := range slow {
			slow[i] = fmt.Sprintf("https://slow%d.example", i)

			a.f.AddEntity(slow[i], testAnchorID)
		}

		gate := a.gate(t, slow...)

		codes := make(chan int, len(slow))

		for _, subject := range slow {
			form := a.credentials(t, url.Values{"sub": {subject}, "trust_anchor": {testAnchorID}}, a.assertion(t, testOtherID))

			go func() { codes <- a.request(t, resolve, http.MethodPost, nil, form).Code }()
		}

		gate.await(t, 3)

		assert.Equal(t, http.StatusServiceUnavailable, <-codes)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		before := a.f.Requests("rp.example")

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		assert.Greater(t, a.f.Requests("rp.example"), before)

		gate.open()

		for range 3 {
			assert.Equal(t, http.StatusOK, <-codes)
		}

		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldNotKeepAShareForACallerWhichOnlyClaimedAnEntity", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 2 })

		fetch := testAuthEndpoints()[0]

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.forged(t, testLeafID, testOtherID))), http.StatusBadRequest, "invalid_client")

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		stranger := "https://stranger.example"

		a.f.AddEntity(stranger, testAnchorID)

		gate := a.gate(t, stranger)

		code := make(chan int, 1)

		form := a.credentials(t, fetch.form(a), a.assertion(t, stranger))

		go func() { code <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

		gate.await(t, 1)

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.forged(t, testLeafID, testOtherID))), http.StatusServiceUnavailable, "temporarily_unavailable")

		gate.open()

		assert.Equal(t, http.StatusOK, <-code)
	})

	t.Run("ShouldKeepAShareOnceForAnAssertion", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 2 })

		fetch := testAuthEndpoints()[0]

		stranger := "https://stranger.example"

		a.f.AddEntity(stranger, testAnchorID)

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		gate := a.gate(t, stranger)

		code := make(chan int, 1)

		form := a.credentials(t, fetch.form(a), a.assertion(t, stranger))

		go func() { code <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

		gate.await(t, 1)

		used := a.assertion(t, testLeafID)

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), used)).Code)

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		before := a.f.Requests("rp.example")

		for range 3 {
			testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), used)), http.StatusServiceUnavailable, "temporarily_unavailable")
		}

		assert.Equal(t, before, a.f.Requests("rp.example"))

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		assert.Greater(t, a.f.Requests("rp.example"), before)

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), used)), http.StatusBadRequest, "invalid_client")

		gate.open()

		assert.Equal(t, http.StatusOK, <-code)
		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldNotKeepAShareForAnAssertionWhichTheKeptKeysDoNotVerify", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 4 })

		endpoints := testAuthEndpoints()

		fetch, resolve := endpoints[0], endpoints[2]

		members := []string{"https://m1.example", "https://m2.example", "https://m3.example", "https://m4.example"}

		for _, member := range append([]string{testLeafID}, members...) {
			if member != testLeafID {
				a.f.AddEntity(member, testAnchorID)
			}

			require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, member))).Code)
		}

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		gate := a.gate(t, members...)

		codes := make(chan int, len(members))

		for _, member := range members {
			form := a.credentials(t, fetch.form(a), a.forged(t, member, testOtherID))

			go func() { codes <- a.request(t, fetch, http.MethodPost, nil, form).Code }()
		}

		gate.await(t, 2)

		for range 2 {
			assert.Equal(t, http.StatusServiceUnavailable, <-codes)
		}

		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)

		form := a.credentials(t, url.Values{"sub": {testOtherID}, "trust_anchor": {testAnchorID}}, a.assertion(t, testLeafID))

		assert.Equal(t, http.StatusOK, a.request(t, resolve, http.MethodPost, nil, form).Code)

		gate.open()

		for range 2 {
			assert.Equal(t, http.StatusBadRequest, <-codes)
		}

		assert.Empty(t, a.errs.Errors())
	})

	t.Run("ShouldNotCountADiscoveryTwiceOrMoveItWhenAnotherRequestJoinsIt", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 2 })

		fetch := testAuthEndpoints()[0]

		first, second, stranger := "https://m1.example", "https://m2.example", "https://stranger.example"

		for _, member := range []string{first, second, stranger} {
			a.f.AddEntity(member, testAnchorID)
		}

		for _, member := range []string{first, second, testLeafID} {
			require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, member))).Code)
		}

		a.f.SetNow(a.f.Now().Add(entity.ClientAuthenticationMaxAge))

		before := a.f.Requests("m1.example") + a.f.Requests("m2.example")

		gate := a.gate(t, first, second)

		attempt := func(assertion string) (code chan int) {
			code = make(chan int, 1)

			form := a.credentials(t, fetch.form(a), assertion)

			go func() { code <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

			return code
		}

		forgedFirst := attempt(a.forged(t, first, testOtherID))

		gate.await(t, 1)

		testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, stranger))), http.StatusServiceUnavailable, "temporarily_unavailable")

		genuineFirst := attempt(a.assertion(t, first))

		genuineSecond := attempt(a.assertion(t, second))

		gate.await(t, 1)

		forgedSecond := attempt(a.forged(t, second, testOtherID))

		require.Never(t, func() bool { return len(genuineFirst)+len(forgedSecond) != 0 }, 100*time.Millisecond, 10*time.Millisecond)

		for _, assertion := range []string{a.assertion(t, stranger), a.assertion(t, testLeafID)} {
			testAssertError(t, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), assertion)), http.StatusServiceUnavailable, "temporarily_unavailable")
		}

		gate.open()

		assert.Equal(t, http.StatusOK, <-genuineFirst)
		assert.Equal(t, http.StatusOK, <-genuineSecond)
		assert.Equal(t, http.StatusBadRequest, <-forgedFirst)
		assert.Equal(t, http.StatusBadRequest, <-forgedSecond)
		assert.Equal(t, before+2, a.f.Requests("m1.example")+a.f.Requests("m2.example"))
	})

	t.Run("ShouldForgetACallerWithoutATrustChainAndNotOneWhichFailedForATime", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.MaxDiscoveries = 2 })

		fetch := testAuthEndpoints()[0]

		stranger := "https://stranger.example"

		a.f.AddEntity(stranger, testAnchorID)

		attempt := func(caller string) (recorder *httptest.ResponseRecorder) {
			return a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, caller)))
		}

		later := func(d time.Duration) { a.f.SetNow(a.f.Now().Add(d)) }

		require.Equal(t, http.StatusOK, attempt(testLeafID).Code)

		later(entity.ClientAuthenticationMaxAge)

		a.f.Fail("int.example", http.StatusInternalServerError)

		testAssertError(t, attempt(testLeafID), http.StatusServiceUnavailable, "temporarily_unavailable")

		a.f.Fail("int.example", 0)

		later(entity.ResolveFailureAge)

		gate := a.gate(t, stranger)

		held := make(chan int, 1)

		form := a.credentials(t, fetch.form(a), a.assertion(t, stranger))

		go func() { held <- a.request(t, fetch, http.MethodPost, nil, form).Code }()

		gate.await(t, 1)

		require.Equal(t, http.StatusOK, attempt(testLeafID).Code)

		a.f.Entity(testIntermediateID).RemoveSubordinate(testLeafID)

		later(entity.ClientAuthenticationMaxAge)

		testAssertError(t, attempt(testLeafID), http.StatusBadRequest, "invalid_client")

		later(entity.ResolveFailureAge)

		testAssertError(t, attempt(testLeafID), http.StatusServiceUnavailable, "temporarily_unavailable")

		gate.open()

		assert.Equal(t, http.StatusOK, <-held)
	})
}

func TestMemoryReplay(t *testing.T) {
	now := time.Unix(1700000000, 0)

	clock := testClockFunc(func() time.Time { return now })

	t.Run("ShouldRecordAnIssuerAndAnIdentifierOnceUntilAMinuteAfterTheyExpire", func(t *testing.T) {
		replay := entity.NewMemoryReplay(clock)

		expires := now.Add(time.Minute)

		require.NoError(t, replay.Record(t.Context(), testLeafID, "a", expires))

		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", expires), entity.ErrClientAssertionReplayed)
		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", expires.Add(time.Hour)), entity.ErrClientAssertionReplayed)
		assert.NoError(t, replay.Record(t.Context(), testLeafID, "b", expires))
		assert.NoError(t, replay.Record(t.Context(), testOtherID, "a", expires))
		assert.NoError(t, replay.Record(t.Context(), testLeafID+"a", "", expires))
		assert.NoError(t, replay.Record(t.Context(), testLeafID, "a\x00", expires))

		now = expires

		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", expires), entity.ErrClientAssertionReplayed)

		now = expires.Add(time.Nanosecond)

		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", expires), entity.ErrClientAssertionReplayed)

		now = expires.Add(time.Minute + time.Nanosecond)

		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "b", expires), entity.ErrClientAssertionReplayed)

		now = expires.Add(2*time.Minute + time.Nanosecond)

		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", expires), entity.ErrClientAssertionReplayed)
		assert.NoError(t, replay.Record(t.Context(), testLeafID, "a", now.Add(time.Minute)))
		assert.ErrorIs(t, replay.Record(t.Context(), testLeafID, "a", now.Add(time.Minute)), entity.ErrClientAssertionReplayed)
	})

	t.Run("ShouldRecordOneOfOneHundredAtOnce", func(t *testing.T) {
		replay := entity.NewMemoryReplay(nil)

		results := make(chan error, 100)

		for range 100 {
			go func() { results <- replay.Record(t.Context(), testLeafID, "a", time.Now().Add(time.Minute)) }()
		}

		recorded := 0

		for range 100 {
			if err := <-results; err == nil {
				recorded++
			} else {
				assert.ErrorIs(t, err, entity.ErrClientAssertionReplayed)
			}
		}

		assert.Equal(t, 1, recorded)
	})

	t.Run("ShouldRefuseAnAssertionOfARequestTwice", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
			a.config.Options.ClockSkew = 30 * time.Second
			a.config.ClientAuthentication.Replay = entity.NewMemoryReplay(testClockFunc(a.f.Now)).Record
		})

		fetch := testAuthEndpoints()[0]

		assertion, err := federation.NewEndpointClientAssertion(t.Context(), a.f.Entity(testLeafID).Signer(), testLeafID, testServerID, 10*time.Second, a.options())
		require.NoError(t, err)

		form := a.credentials(t, fetch.form(a), assertion)

		require.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, form).Code)

		for _, later := range []time.Duration{0, 10 * time.Second, 30 * time.Second, time.Second} {
			a.f.SetNow(a.f.Now().Add(later))

			testAssertError(t, a.request(t, fetch, http.MethodPost, nil, form), http.StatusBadRequest, "invalid_client")
		}
	})
}

func TestClientAuthenticationMetadata(t *testing.T) {
	metadata := func(t *testing.T, a *testAuth) (parameters map[string]any) {
		t.Helper()

		statement, err := federation.ParseEntityStatement(testConfiguration(t, a.config), federation.KindEntityStatement, a.f.Options())
		require.NoError(t, err)

		return statement.Metadata[federation.EntityTypeFederationEntity]
	}

	t.Run("ShouldPublishTheMethodsAndTheAlgorithms", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{
			federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT},
			federation.MetadataListEndpoint:  {federation.EndpointAuthMethodNone},
		})

		parameters := metadata(t, a)

		assert.Equal(t, []any{"private_key_jwt"}, parameters["federation_fetch_endpoint_auth_methods"])
		assert.Equal(t, []any{"none"}, parameters["federation_list_endpoint_auth_methods"])
		assert.NotContains(t, parameters, "federation_resolve_endpoint_auth_methods")
		assert.Equal(t, []any{"RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"}, parameters["endpoint_auth_signing_alg_values_supported"])
	})

	t.Run("ShouldPublishTheAlgorithmsOfTheOptions", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
			a.config.Options.Algorithms = []jose.SignatureAlgorithm{jose.ES256, "none", jose.HS256, jose.ES256, jose.RS512}
		})

		assert.Equal(t, []any{"ES256", "RS512"}, metadata(t, a)["endpoint_auth_signing_alg_values_supported"])
	})

	t.Run("ShouldAcceptOnlyAnAlgorithmWhichIsPublished", func(t *testing.T) {
		signed := testSegment(t, testNewAuth(t, nil).assertion(t, testLeafID), 0)["alg"].(string)

		other := jose.ES256

		if signed == string(other) {
			other = jose.RS256
		}

		for algorithm, status := range map[jose.SignatureAlgorithm]int{jose.SignatureAlgorithm(signed): http.StatusOK, other: http.StatusBadRequest} {
			a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}}, func(a *testAuth) {
				a.config.Options.Algorithms = []jose.SignatureAlgorithm{algorithm}
			})

			fetch := testAuthEndpoints()[0]

			assert.Equal(t, []any{string(algorithm)}, metadata(t, a)["endpoint_auth_signing_alg_values_supported"])
			assert.Equal(t, status, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
		}
	})

	t.Run("ShouldPublishNoAlgorithmWithoutPrivateKeyJWT", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodNone}})

		parameters := metadata(t, a)

		assert.Equal(t, []any{"none"}, parameters["federation_fetch_endpoint_auth_methods"])
		assert.NotContains(t, parameters, "endpoint_auth_signing_alg_values_supported")
	})

	t.Run("ShouldPublishNeitherWithoutAConfiguration", func(t *testing.T) {
		a := testNewAuth(t, nil)

		for name := range metadata(t, a) {
			assert.NotContains(t, name, "auth")
		}
	})

	t.Run("ShouldRefuseMetadataWhichNamesAMethodOrAnAlgorithm", func(t *testing.T) {
		for _, name := range []string{"federation_fetch_endpoint_auth_methods", "federation_historical_keys_endpoint_auth_methods", "endpoint_auth_signing_alg_values_supported"} {
			a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {federation.EndpointAuthMethodPrivateKeyJWT}})

			a.config.Metadata = testFederationEntity(name, []any{"none"})

			_, err := entity.New(a.config)

			assert.ErrorContains(t, err, name)
		}
	})
}

func TestNewClientAuthentication(t *testing.T) {
	jwt, none := federation.EndpointAuthMethodPrivateKeyJWT, federation.EndpointAuthMethodNone

	testCases := []struct {
		name   string
		change func(config *entity.Config)
		err    string
	}{
		{"ShouldAcceptNoMethod", func(config *entity.Config) { config.ClientAuthentication = &entity.ClientAuthenticationConfig{} }, ""},
		{"ShouldAcceptNoneWithoutChainsAndReplay", func(config *entity.Config) {
			config.ClientAuthentication = &entity.ClientAuthenticationConfig{Methods: map[string][]string{federation.MetadataFetchEndpoint: {none}}}
		}, ""},
		{"ShouldAcceptEveryEndpoint", func(config *entity.Config) {
			for _, endpoint := range testAuthEndpoints() {
				config.ClientAuthentication.Methods[endpoint.parameter] = []string{jwt, none}
			}
		}, ""},
		{"ShouldRefuseAnUnknownEndpoint", func(config *entity.Config) {
			config.ClientAuthentication.Methods["federation_registration_endpoint"] = []string{jwt}
		}, "'federation_registration_endpoint', which is not the metadata parameter of a federation endpoint"},
		{"ShouldRefuseTheNameOfAField", func(config *entity.Config) { config.ClientAuthentication.Methods["Fetch"] = []string{jwt} }, "'Fetch', which is not the metadata parameter"},
		{"ShouldRefuseAnUnknownMethod", func(config *entity.Config) {
			config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint] = []string{"client_secret_basic"}
		}, "the method 'client_secret_basic'"},
		{"ShouldRefuseAnEmptyMethod", func(config *entity.Config) {
			config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint] = []string{""}
		}, "the method ''"},
		{"ShouldRefuseAnEmptyList", func(config *entity.Config) {
			config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint] = []string{}
		}, "has no method"},
		{"ShouldRefuseANilList", func(config *entity.Config) {
			config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint] = nil
		}, "has no method"},
		{"ShouldRefuseADuplicate", func(config *entity.Config) {
			config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint] = []string{jwt, none, jwt}
		}, "more than once"},
		{"ShouldRefuseAnEndpointWhichIsNotConfigured", func(config *entity.Config) {
			config.Endpoints.TrustMarkList = ""
			config.ClientAuthentication.Methods[federation.MetadataTrustMarkListEndpoint] = []string{none}
		}, "Endpoints.TrustMarkList is not configured"},
		{"ShouldRefusePrivateKeyJWTWithoutChains", func(config *entity.Config) { config.ClientAuthentication.Chains = nil }, "Chains"},
		{"ShouldRefusePrivateKeyJWTWithChainsWhichWereNotMade", func(config *entity.Config) {
			config.ClientAuthentication.Chains = &federation.ChainResolver{}
		}, "Chains"},
		{"ShouldRefusePrivateKeyJWTWithoutReplay", func(config *entity.Config) { config.ClientAuthentication.Replay = nil }, "Replay"},
		{"ShouldRefusePrivateKeyJWTWithoutAnAlgorithm", func(config *entity.Config) {
			config.Options.Algorithms = []jose.SignatureAlgorithm{jose.HS256}
		}, "algorithm"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {jwt}})

			tc.change(&a.config)

			e, err := entity.New(a.config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.NotNil(t, e)

				return
			}

			assert.Nil(t, e)
			assert.ErrorContains(t, err, tc.err)
		})
	}

	t.Run("ShouldCopyTheMethods", func(t *testing.T) {
		a := testNewAuth(t, map[string][]string{federation.MetadataFetchEndpoint: {jwt}})

		fetch := testAuthEndpoints()[0]

		a.config.ClientAuthentication.Methods[federation.MetadataFetchEndpoint][0] = none
		a.config.ClientAuthentication.Methods[federation.MetadataListEndpoint] = []string{jwt}
		a.config.ClientAuthentication.Replay = nil

		testAssertError(t, a.request(t, fetch, http.MethodGet, fetch.form(a), nil), http.StatusBadRequest, "invalid_client")
		assert.Equal(t, http.StatusOK, a.request(t, fetch, http.MethodPost, nil, a.credentials(t, fetch.form(a), a.assertion(t, testLeafID))).Code)
	})
}

func TestResolveAudience(t *testing.T) {
	methods := map[string][]string{federation.MetadataResolveEndpoint: {federation.EndpointAuthMethodNone, federation.EndpointAuthMethodPrivateKeyJWT}}

	parameters := url.Values{"sub": {testOtherID}, "trust_anchor": {testAnchorID}}

	verify := func(t *testing.T, a *testAuth, recorder *httptest.ResponseRecorder, audience string) (response *federation.ResolveResponse) {
		t.Helper()

		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		keys, err := a.f.Entity(testServerID).Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		response, err = federation.VerifyResolveResponse(recorder.Body.String(), testServerID, testOtherID, audience, keys, a.f.Options())
		require.NoError(t, err)

		return response
	}

	t.Run("ShouldNameExactlyTheCallerAsTheAudience", func(t *testing.T) {
		a := testNewAuth(t, methods)

		resolve := testAuthEndpoints()[2]

		recorder := a.request(t, resolve, http.MethodPost, nil, a.credentials(t, parameters, a.assertion(t, testLeafID)))

		assert.Equal(t, []string{testLeafID}, verify(t, a, recorder, testLeafID).Audience)
		assert.Equal(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))

		recorder = a.request(t, resolve, http.MethodPost, nil, a.credentials(t, parameters, a.assertion(t, testIntermediateID)))

		assert.Equal(t, []string{testIntermediateID}, verify(t, a, recorder, testIntermediateID).Audience)

		recorder = a.request(t, resolve, http.MethodGet, parameters, nil)

		assert.Empty(t, verify(t, a, recorder, "").Audience)
		assert.NotEqual(t, []string{"no-store"}, recorder.Header().Values("Cache-Control"))

		resolution, ok := a.config.Resolver.Cache.Get(t.Context(), testOtherID, testAnchorID)

		require.True(t, ok)
		assert.Empty(t, resolution.Response.Audience)
	})

	t.Run("ShouldAlwaysDiscoverForAnAuthenticatedCaller", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.AllowDiscovery = false })

		resolve := testAuthEndpoints()[2]

		testAssertError(t, a.request(t, resolve, http.MethodGet, parameters, nil), http.StatusNotFound, "not_found")

		assert.Zero(t, a.f.Requests(""))

		recorder := a.request(t, resolve, http.MethodPost, nil, a.credentials(t, parameters, a.assertion(t, testLeafID)))

		assert.Equal(t, []string{testLeafID}, verify(t, a, recorder, testLeafID).Audience)

		assert.Empty(t, verify(t, a, a.request(t, resolve, http.MethodGet, parameters, nil), "").Audience)
	})

	t.Run("ShouldNotDiscoverForCredentialsWhichFail", func(t *testing.T) {
		a := testNewAuth(t, methods, func(a *testAuth) { a.config.Resolver.AllowDiscovery = false })

		resolve := testAuthEndpoints()[2]

		testAssertError(t, a.request(t, resolve, http.MethodPost, nil, a.credentials(t, parameters, a.forged(t, testLeafID, testIntermediateID))), http.StatusBadRequest, "invalid_client")

		assert.Zero(t, a.f.Requests("other.example"))
	})
}

func TestClientAuthenticationEndpointClient(t *testing.T) {
	configured := map[string][]string{}

	for _, endpoint := range testAuthEndpoints() {
		configured[endpoint.parameter] = []string{federation.EndpointAuthMethodPrivateKeyJWT}
	}

	a := testNewAuthAt(t, time.Now, configured)

	client := &federation.EndpointClient{Client: a.f.HTTPClient(), Signer: a.f.Entity(testLeafID).Signer(), EntityID: testLeafID}

	anonymous := &federation.EndpointClient{Client: a.f.HTTPClient()}

	refused := func(t *testing.T, err error) {
		t.Helper()

		var answered *federation.EndpointError

		require.ErrorAs(t, err, &answered)

		assert.Equal(t, http.StatusBadRequest, answered.Status)
		assert.Equal(t, "invalid_client", answered.Code)
	}

	t.Run("ShouldFetch", func(t *testing.T) {
		post := func(form url.Values) (response *http.Response, body string) {
			request, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodPost, testServerID+"/fetch", []byte(form.Encode()))
			require.NoError(t, err)

			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			response, err = a.f.HTTPClient().Do(request)
			require.NoError(t, err)

			defer response.Body.Close()

			data, err := io.ReadAll(response.Body)
			require.NoError(t, err)

			return response, string(data)
		}

		response, body := post(a.credentials(t, url.Values{"sub": {testSubordinateID}}, a.assertion(t, testLeafID)))

		require.Equal(t, http.StatusOK, response.StatusCode, body)

		statement, err := federation.ParseEntityStatement(body, federation.KindEntityStatement, a.options())
		require.NoError(t, err)

		assert.Equal(t, testSubordinateID, statement.Subject)

		response, _ = post(url.Values{"sub": {testSubordinateID}})

		assert.Equal(t, http.StatusBadRequest, response.StatusCode)

		_, err = (&federation.HTTPFetcher{Client: a.f.HTTPClient()}).SubordinateStatement(t.Context(), testServerID, testServerID+"/fetch", testSubordinateID)

		assert.ErrorIs(t, err, federation.ErrTemporarilyUnavailable)
	})

	t.Run("ShouldList", func(t *testing.T) {
		ids, err := client.ListSubordinates(t.Context(), testServerID, testServerID+"/list", federation.ListFilter{})
		require.NoError(t, err)

		assert.Equal(t, []string{testSubordinateID}, ids)

		_, err = anonymous.ListSubordinates(t.Context(), testServerID, testServerID+"/list", federation.ListFilter{})

		refused(t, err)
	})

	t.Run("ShouldResolve", func(t *testing.T) {
		compact, err := client.Resolve(t.Context(), testServerID, testServerID+"/resolve", testOtherID, []string{testAnchorID}, nil)
		require.NoError(t, err)

		keys, err := a.f.Entity(testServerID).Signer().PublicKeys(t.Context())
		require.NoError(t, err)

		response, err := federation.VerifyResolveResponse(compact, testServerID, testOtherID, testLeafID, keys, a.options())
		require.NoError(t, err)

		assert.Equal(t, []string{testLeafID}, response.Audience)

		_, err = anonymous.Resolve(t.Context(), testServerID, testServerID+"/resolve", testOtherID, []string{testAnchorID}, nil)

		refused(t, err)
	})

	t.Run("ShouldIssueATrustMark", func(t *testing.T) {
		compact, err := client.TrustMark(t.Context(), testServerID, testServerID+"/mark", testMarkType, testLeafID)
		require.NoError(t, err)

		mark, err := federation.ParseTrustMark(compact, a.options())
		require.NoError(t, err)

		assert.Equal(t, testLeafID, mark.Subject)

		_, err = anonymous.TrustMark(t.Context(), testServerID, testServerID+"/mark", testMarkType, testLeafID)

		refused(t, err)
	})

	t.Run("ShouldAnswerTheStatusOfATrustMark", func(t *testing.T) {
		compact, err := client.TrustMarkStatus(t.Context(), testServerID, testServerID+"/status", a.mark)
		require.NoError(t, err)

		assert.Len(t, strings.Split(compact, "."), 3)

		_, err = anonymous.TrustMarkStatus(t.Context(), testServerID, testServerID+"/status", a.mark)

		refused(t, err)
	})

	t.Run("ShouldListTheEntitiesWithATrustMark", func(t *testing.T) {
		ids, err := client.TrustMarkedEntities(t.Context(), testServerID, testServerID+"/marked", testMarkType, "")
		require.NoError(t, err)

		assert.Equal(t, []string{testLeafID}, ids)

		_, err = anonymous.TrustMarkedEntities(t.Context(), testServerID, testServerID+"/marked", testMarkType, "")

		refused(t, err)
	})

	t.Run("ShouldAnswerTheHistoricalKeys", func(t *testing.T) {
		compact, err := client.HistoricalKeys(t.Context(), testServerID, testServerID+"/historical")
		require.NoError(t, err)

		assert.Len(t, strings.Split(compact, "."), 3)

		_, err = anonymous.HistoricalKeys(t.Context(), testServerID, testServerID+"/historical")

		refused(t, err)
	})

	t.Run("ShouldChooseTheMethodWhichTheEntityPublishes", func(t *testing.T) {
		chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
			Fetcher:      &federation.HTTPFetcher{Client: a.f.HTTPClient()},
			TrustAnchors: []federation.TrustAnchor{a.f.Entity(testAnchorID).TrustAnchor()},
			Options:      a.options(),
		})
		require.NoError(t, err)

		chain, err := chains.Resolve(t.Context(), testServerID)
		require.NoError(t, err)

		status, err := (&federation.EndpointTrustMarkStatusClient{Client: client}).TrustMarkStatus(t.Context(), chain, a.mark, a.options())
		require.NoError(t, err)

		assert.Equal(t, "active", status)

		_, err = (&federation.EndpointTrustMarkStatusClient{Client: anonymous}).TrustMarkStatus(t.Context(), chain, a.mark, a.options())

		assert.Error(t, err)
	})

	assert.Empty(t, a.errs.Errors())
}

type testAuth struct {
	f      *federationtest.Federation
	now    func() time.Time
	errs   *testErrors
	replay *testReplay
	config entity.Config
	e      *entity.Entity
	mark   string
}

func (a *testAuth) request(t *testing.T, endpoint testAuthEndpoint, method string, query, body url.Values) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	target := endpoint.path

	if len(query) != 0 {
		target += "?" + query.Encode()
	}

	return testAuthRequest(t, endpoint.handler(a.e), method, target, body)
}

func (a *testAuth) assertion(t *testing.T, caller string) (assertion string) {
	t.Helper()

	assertion, err := federation.NewEndpointClientAssertion(t.Context(), a.f.Entity(caller).Signer(), caller, testServerID, federation.MaxEndpointClientAssertionLifespan, a.options())
	require.NoError(t, err)

	return assertion
}

func (a *testAuth) forged(t *testing.T, caller, signer string) (assertion string) {
	t.Helper()

	assertion, err := federation.NewEndpointClientAssertion(t.Context(), a.f.Entity(signer).Signer(), caller, testServerID, federation.MaxEndpointClientAssertionLifespan, a.options())
	require.NoError(t, err)

	return assertion
}

func (a *testAuth) credentials(t *testing.T, parameters url.Values, assertion string) (form url.Values) {
	t.Helper()

	form = url.Values{}

	for name, values := range parameters {
		form[name] = values
	}

	form.Set("client_assertion_type", testAssertionType)
	form.Set("client_assertion", assertion)

	return form
}

func (a *testAuth) gate(t *testing.T, callers ...string) (gate *testGate) {
	t.Helper()

	gate = &testGate{entered: make(chan struct{}, 1024), release: make(chan struct{})}

	t.Cleanup(gate.open)

	for _, caller := range callers {
		served := a.f.Entity(caller)

		a.f.Handle(strings.TrimPrefix(caller, "https://"), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			gate.entered <- struct{}{}

			<-gate.release

			rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

			_, _ = rw.Write([]byte(served.Configuration()))
		}))
	}

	return gate
}

type testAdvancingCache struct {
	f    *federationtest.Federation
	by   time.Duration
	once sync.Once
}

func (c *testAdvancingCache) Get(context.Context, string, string) (compact string, ok bool) {
	return "", false
}

func (c *testAdvancingCache) Set(context.Context, string, string, string, time.Time) {
	c.once.Do(func() { c.f.SetNow(c.f.Now().Add(c.by)) })
}

type testAuthEndpoint struct {
	name      string
	parameter string
	path      string
	method    string
	mediaType string
	handler   func(e *entity.Entity) http.HandlerFunc
	form      func(a *testAuth) url.Values
}

func testAuthEndpoints() (endpoints []testAuthEndpoint) {
	return []testAuthEndpoint{
		{"Fetch", federation.MetadataFetchEndpoint, "/fetch", http.MethodGet, federation.MediaTypeEntityStatement, func(e *entity.Entity) http.HandlerFunc { return e.ServeFetch }, func(*testAuth) url.Values {
			return url.Values{"sub": {testSubordinateID}}
		}},
		{"List", federation.MetadataListEndpoint, "/list", http.MethodGet, "application/json", func(e *entity.Entity) http.HandlerFunc { return e.ServeList }, func(*testAuth) url.Values {
			return url.Values{}
		}},
		{"Resolve", federation.MetadataResolveEndpoint, "/resolve", http.MethodGet, federation.MediaTypeResolveResponse, func(e *entity.Entity) http.HandlerFunc { return e.ServeResolve }, func(*testAuth) url.Values {
			return url.Values{"sub": {testOtherID}, "trust_anchor": {testAnchorID}}
		}},
		{"TrustMark", federation.MetadataTrustMarkEndpoint, "/mark", http.MethodGet, federation.MediaTypeTrustMark, func(e *entity.Entity) http.HandlerFunc { return e.ServeTrustMark }, func(*testAuth) url.Values {
			return url.Values{"trust_mark_type": {testMarkType}, "sub": {testLeafID}}
		}},
		{"TrustMarkStatus", federation.MetadataTrustMarkStatusEndpoint, "/status", http.MethodPost, federation.MediaTypeTrustMarkStatusResponse, func(e *entity.Entity) http.HandlerFunc { return e.ServeTrustMarkStatus }, func(a *testAuth) url.Values {
			return url.Values{"trust_mark": {a.mark}}
		}},
		{"TrustMarkList", federation.MetadataTrustMarkListEndpoint, "/marked", http.MethodGet, "application/json", func(e *entity.Entity) http.HandlerFunc { return e.ServeTrustMarkList }, func(*testAuth) url.Values {
			return url.Values{"trust_mark_type": {testMarkType}}
		}},
		{"HistoricalKeys", federation.MetadataHistoricalKeysEndpoint, "/historical", http.MethodGet, federation.MediaTypeJWKSet, func(e *entity.Entity) http.HandlerFunc { return e.ServeHistoricalKeys }, func(*testAuth) url.Values {
			return url.Values{}
		}},
	}
}

func testAuthExpected(methods, base, state string) (status int, code string) {
	const (
		request = "invalid_request"
		client  = "invalid_client"
	)

	if state == "CredentialsInTheQuery" || state == "PostWithCredentialsInTheQuery" {
		if state == "PostWithCredentialsInTheQuery" && base == http.MethodGet && (methods == "Absent" || methods == "None") {
			return http.StatusMethodNotAllowed, request
		}

		return http.StatusBadRequest, request
	}

	unauthenticated := state == "WithoutCredentials" || (base == http.MethodPost && state == "PostWithoutCredentials")

	switch methods {
	case "Absent", "None":
		return testAuthExpectedNone(base, unauthenticated)
	case "PrivateKeyJWT":
		if state == "PostWithCredentials" {
			return http.StatusOK, ""
		}

		return http.StatusBadRequest, client
	}

	switch {
	case unauthenticated, state == "PostWithCredentials":
		return http.StatusOK, ""
	case state == "PostWithoutCredentials":
		return http.StatusBadRequest, request
	default:
		return http.StatusBadRequest, client
	}
}

func testAuthExpectedNone(base string, unauthenticated bool) (status int, code string) {
	switch {
	case unauthenticated:
		return http.StatusOK, ""
	case base == http.MethodPost:
		return http.StatusBadRequest, "invalid_request"
	default:
		return http.StatusMethodNotAllowed, "invalid_request"
	}
}

func testAuthRequest(t *testing.T, handler http.HandlerFunc, method, target string, body url.Values) (recorder *httptest.ResponseRecorder) {
	t.Helper()

	var reader io.Reader

	if body != nil {
		reader = strings.NewReader(body.Encode())
	}

	request := httptest.NewRequestWithContext(t.Context(), method, target, reader)

	if body != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	recorder = httptest.NewRecorder()

	handler(recorder, request)

	return recorder
}

func (a *testAuth) options() (opts *federation.Options) {
	return &federation.Options{Clock: testClockFunc(a.now)}
}

func testNewAuth(t *testing.T, methods map[string][]string, mutate ...func(a *testAuth)) (a *testAuth) {
	t.Helper()

	return testNewAuthAt(t, nil, methods, mutate...)
}

func testNewAuthAt(t *testing.T, now func() time.Time, methods map[string][]string, mutate ...func(a *testAuth)) (a *testAuth) {
	t.Helper()

	f := federationtest.New(t)

	if now == nil {
		now = f.Now
	}

	a = &testAuth{f: f, now: now, errs: &testErrors{}, replay: &testReplay{seen: map[string]time.Time{}}}

	anchor := f.AddEntity(testAnchorID)

	f.AddEntity(testIntermediateID, testAnchorID)
	f.AddEntity(testLeafID, testIntermediateID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "RP"}})
	f.AddEntity(testOtherID, testAnchorID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_name": "Other"}})
	f.AddEntity(testOrphanID)

	server := f.AddEntity(testServerID, testAnchorID)

	keys, err := f.AddEntity(testSubordinateID, testServerID).Signer().PublicKeys(t.Context())
	require.NoError(t, err)

	raw, err := json.Marshal(keys)
	require.NoError(t, err)

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: f.HTTPClient()},
		TrustAnchors: []federation.TrustAnchor{anchor.TrustAnchor()},
		Options:      a.options(),
	})
	require.NoError(t, err)

	storage := entity.NewMemoryTrustMarkStorage()

	storage.Grant(testMarkType, testLeafID)

	a.config = entity.Config{
		EntityID:       testServerID,
		Signer:         server.Signer(),
		Lifespan:       time.Hour,
		AuthorityHints: testHints(testAnchorID),
		Endpoints: entity.Endpoints{
			Fetch:           testServerID + "/fetch",
			List:            testServerID + "/list",
			Resolve:         testServerID + "/resolve",
			TrustMark:       testServerID + "/mark",
			TrustMarkStatus: testServerID + "/status",
			TrustMarkList:   testServerID + "/marked",
			HistoricalKeys:  testServerID + "/historical",
		},
		Subordinates:    entity.NewMemorySubordinateStorage(&entity.Subordinate{EntityID: testSubordinateID, JWKS: raw}),
		TrustMarkIssuer: &entity.TrustMarkIssuerConfig{Storage: storage, Types: map[string]entity.TrustMarkType{testMarkType: {Lifespan: time.Hour}}},
		Resolver:        &entity.ResolverConfig{Chains: chains, Cache: entity.NewMemoryResolveCache(nil), AllowDiscovery: true},
		HistoricalKeys:  &testHistory{},
		OnError:         a.errs.OnError,
		Options:         a.options(),
	}

	if methods != nil {
		a.config.ClientAuthentication = &entity.ClientAuthenticationConfig{Methods: methods, Chains: chains, Replay: a.replay.Use}
	}

	for _, change := range mutate {
		change(a)
	}

	a.e, err = entity.New(a.config)
	require.NoError(t, err)

	mux := http.NewServeMux()

	mux.HandleFunc(federation.WellKnownPath, a.e.ServeEntityConfiguration)

	for _, endpoint := range testAuthEndpoints() {
		mux.HandleFunc(endpoint.path, endpoint.handler(a.e))
	}

	f.Handle(testServerHost, mux)

	a.mark, err = a.e.IssueTrustMark(t.Context(), testMarkType, testLeafID)
	require.NoError(t, err)

	return a
}

type testReplay struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	err   error
	calls int
}

func (r *testReplay) Use(_ context.Context, issuer, jti string, expires time.Time) (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.calls++

	if r.err != nil {
		return r.err
	}

	key := issuer + " " + jti

	if _, ok := r.seen[key]; ok {
		return fmt.Errorf("test: %w", entity.ErrClientAssertionReplayed)
	}

	r.seen[key] = expires

	return nil
}

func (r *testReplay) Fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.err = err
}

func (r *testReplay) Calls() (calls int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.calls
}

func (r *testReplay) Seen() (seen map[string]time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	seen = make(map[string]time.Time, len(r.seen))

	for key, expires := range r.seen {
		seen[key] = expires
	}

	return seen
}
