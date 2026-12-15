// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/addressguard"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/federationclient"
)

const testEndpointHost = "as.example"

// The examples are run as they are, with a federation in place of the network.
func TestExampleAutomaticRegistration(t *testing.T) {
	t.Run("ShouldSignIn", func(t *testing.T) {
		e := newTestExample(t, "automatic")

		location, pending, err := e.rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		assert.Equal(t, "https://as.example/auth?client_id=https%3A%2F%2Frp.example&request_uri=urn%3Aa", location)

		header, request := testVerified(t, e.form(t, "/par").Get("request"), &e.key.PublicKey)

		assert.Contains(t, header, "trust_chain")
		assert.Equal(t, pending.state, request["state"])
		assert.Equal(t, callback, request["redirect_uri"])

		idToken, err := e.rp.signedIn(t.Context(), pending, url.Values{"code": {"c"}, "iss": {testProviderID}})

		require.NoError(t, err)
		assert.Equal(t, "token", idToken)
		assert.Equal(t, []string{"token", `{"keys":[]}`, testProviderID, entityID, pending.nonce}, e.verified)

		form := e.form(t, "/token")

		assert.Equal(t, pending.verifier, form.Get("code_verifier"))
		assert.Equal(t, testProviderID, testClaims(t, form.Get("client_assertion"))["aud"])
	})

	// RFC 9207 Section 2.4.
	for name, response := range map[string]url.Values{
		"ShouldRefuseResponseOfOtherProvider":          {"code": {"c"}, "iss": {testEvilID}},
		"ShouldRefuseResponseWithoutIssuer":            {"code": {"c"}},
		"ShouldCompareIssuerAsString":                  {"code": {"c"}, "iss": {testProviderID + "/"}},
		"ShouldRefuseErrorOfProviderWithoutNewRequest": {"error": {"invalid_client"}, "iss": {testProviderID}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "automatic")

			_, pending, err := e.rp.signIn(t.Context(), testProviderID)
			require.NoError(t, err)

			_, err = e.rp.signedIn(t.Context(), pending, response)

			require.Error(t, err)
			require.NotErrorIs(t, err, errInvalidClient)
			assert.Empty(t, e.form(t, "/token"))
		})
	}

	for name, response := range map[string]url.Values{
		"ShouldRefuseErrorBeforeProviderIsResolved":         {"error": {"access_denied"}, "iss": {testProviderID}},
		"ShouldRefuseOtherIssuerBeforeProviderIsResolved":   {"code": {"c"}, "iss": {testEvilID}},
		"ShouldRefuseMissingIssuerBeforeProviderIsResolved": {"code": {"c"}},
		"ShouldRefuseMissingCodeBeforeProviderIsResolved":   {"iss": {testProviderID}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "automatic")

			_, pending, err := e.rp.signIn(t.Context(), testProviderID)
			require.NoError(t, err)

			requests := e.unresolvable()

			_, err = e.rp.signedIn(t.Context(), pending, response)

			require.Error(t, err)
			require.NotErrorIs(t, err, federation.ErrTemporarilyUnavailable)
			assert.Equal(t, requests, e.f.Requests(""))
			assert.Empty(t, e.form(t, "/token"))
		})
	}

	for name, answer := range map[string]http.HandlerFunc{
		"ShouldRefusePushedResponseWithoutRequestURI":   testAnswer(http.StatusCreated, "application/json", `{}`),
		"ShouldRefusePushedResponseOfAnotherStatusCode": testAnswer(http.StatusOK, "application/json", `{"request_uri":"urn:a"}`),
		"ShouldRefusePushedResponseWithError":           testAnswer(http.StatusCreated, "application/json", `{"request_uri":"urn:a","error":"invalid_request"}`),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "automatic")
			e.endpoint = answer

			location, pending, err := e.rp.signIn(t.Context(), testProviderID)

			require.Error(t, err)
			assert.Empty(t, location)
			assert.Nil(t, pending)
			assert.NotEmpty(t, e.form(t, "/par"))
		})
	}

	for name, answer := range map[string]http.HandlerFunc{
		"ShouldRefuseTokenResponseWithoutIDToken":      testAnswer(http.StatusOK, "application/json", `{}`),
		"ShouldRefuseTokenResponseOfAnotherStatusCode": testAnswer(http.StatusCreated, "application/json", `{"id_token":"token"}`),
		"ShouldRefuseTokenResponseWithError":           testAnswer(http.StatusOK, "application/json", `{"id_token":"token","error":"invalid_grant"}`),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "automatic")

			_, pending, err := e.rp.signIn(t.Context(), testProviderID)
			require.NoError(t, err)

			e.endpoint = answer

			idToken, err := e.rp.signedIn(t.Context(), pending, url.Values{"code": {"c"}, "iss": {testProviderID}})

			require.Error(t, err)
			assert.Empty(t, idToken)
			assert.Empty(t, e.verified)
			assert.NotEmpty(t, e.form(t, "/token"))
		})
	}

	t.Run("ShouldRequireIssuerOfProviderWhichNoLongerSendsIt", func(t *testing.T) {
		e := newTestExample(t, "automatic")

		_, pending, err := e.rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		e.withdrawIssuer(t)

		_, err = e.rp.signedIn(t.Context(), pending, url.Values{"code": {"c"}})

		require.ErrorContains(t, err, "not that of the provider")
		assert.Empty(t, e.form(t, "/token"))
	})

	t.Run("ShouldSendRequestWithoutTrustChainWhichFailed", func(t *testing.T) {
		e := newTestExample(t, "automatic")
		e.f.Fail(strings.TrimPrefix(entityID, "https://"), http.StatusServiceUnavailable)

		_, pending, err := e.rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		header, _ := testVerified(t, e.form(t, "/par").Get("request"), &e.key.PublicKey)

		assert.NotContains(t, header, "trust_chain")

		idToken, err := e.rp.signedIn(t.Context(), pending, url.Values{"code": {"c"}, "iss": {testProviderID}})

		require.NoError(t, err)
		assert.Equal(t, "token", idToken)
	})

	t.Run("ShouldRefuseProviderOutsideTheFederation", func(t *testing.T) {
		_, _, err := newTestExample(t, "automatic").rp.signIn(t.Context(), testEvilID)

		require.ErrorIs(t, err, federation.ErrNotFound)
	})

	t.Run("ShouldRefuseSpecialUseAddress", func(t *testing.T) {
		e := newTestExample(t, "automatic")

		outbound, err := newOutbound()
		require.NoError(t, err)

		key := &jose.JSONWebKey{Key: e.key, KeyID: testProtocolKeyID}

		rp, err := newRelyingParty(e.f.Entity(entityID).Signer(), key, e.f.Entity(testAnchorID).TrustAnchor(), nil, outbound, e.f.Options(), "automatic")
		require.NoError(t, err)

		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1", nil)
		require.NoError(t, err)

		_, err = rp.outbound.Do(request)

		require.ErrorIs(t, err, addressguard.ErrSpecialUseAddress)
	})

	t.Run("ShouldNotAskProviderWhichSendsNoIssuer", func(t *testing.T) {
		e := newTestExample(t, "automatic")
		e.describe(false)

		_, _, err := e.rp.signIn(t.Context(), testProviderID)

		require.ErrorContains(t, err, "'iss'")
		assert.Empty(t, e.form(t, "/par"))
	})
}

func TestExampleExplicitRegistration(t *testing.T) {
	returned := func(t *testing.T, pending *login) (received *url.URL) {
		t.Helper()

		received, err := url.Parse(pending.redirectURI + "?code=c")
		require.NoError(t, err)

		return received
	}

	t.Run("ShouldRegisterOnceAndSignIn", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		// The redirect URI alone tells which provider answered.
		e.describe(false)

		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		_, pending, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		assert.Equal(t, testAssignedID, pending.clientID)
		assert.Equal(t, testAssignedID, testClaims(t, e.form(t, "/par").Get("client_assertion"))["sub"])

		idToken, err := rp.signedIn(t.Context(), pending, returned(t, pending))

		require.NoError(t, err)
		assert.Equal(t, "token", idToken)
		assert.Equal(t, []string{"token", `{"keys":[]}`, testProviderID, testAssignedID, pending.nonce}, e.verified)
		e.sent(t, 1)
	})

	t.Run("ShouldRequireIssuerOfProviderWhichNoLongerSendsIt", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		rp := e.explicit()

		_, pending, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		e.withdrawIssuer(t)

		_, err = rp.signedIn(t.Context(), pending, returned(t, pending))

		require.ErrorContains(t, err, "not that of the provider")
		assert.Empty(t, e.form(t, "/token"))
	})

	for name, query := range map[string]string{
		"ShouldRefuseErrorBeforeProviderIsResolved":       "?error=access_denied&iss=" + url.QueryEscape(testProviderID),
		"ShouldRefuseOtherIssuerBeforeProviderIsResolved": "?code=c&iss=" + url.QueryEscape(testEvilID),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "explicit")
			rp := e.explicit()

			_, pending, err := rp.signIn(t.Context(), testProviderID)
			require.NoError(t, err)

			received, err := url.Parse(pending.redirectURI + query)
			require.NoError(t, err)

			requests := e.unresolvable()

			_, err = rp.signedIn(t.Context(), pending, received)

			require.Error(t, err)
			require.NotErrorIs(t, err, federation.ErrTemporarilyUnavailable)
			require.NotErrorIs(t, err, federation.ErrInvalidTrustChain)
			assert.Equal(t, requests, e.f.Requests(""))
			assert.Empty(t, e.form(t, "/token"))
			e.sent(t, 1)
		})
	}

	t.Run("ShouldNotRegisterOutsideTheFederation", func(t *testing.T) {
		e := newTestExample(t, "explicit")

		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testEvilID)

		require.ErrorIs(t, err, federation.ErrNotFound)
		require.ErrorIs(t, rp.renew(t.Context(), testEvilID), federation.ErrNotFound)
		e.sent(t, 0)
	})

	t.Run("ShouldRefuseResponseAtRedirectURIOfOtherProvider", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		rp := e.explicit()

		_, pending, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		_, err = rp.signedIn(t.Context(), pending, returned(t, &login{redirectURI: redirectURIOf(testEvilID)}))

		require.Error(t, err)
		assert.Empty(t, e.form(t, "/token"))
	})

	t.Run("ShouldRegisterAgainOnceWhenProviderDoesNotKnowClient", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)
		e.sent(t, 1)

		e.refuses.Store(true)
		e.f.SetNow(e.f.Now().Add(time.Second))

		// The registration was just made, and another one is not a remedy.
		_, _, err = rp.signIn(t.Context(), testProviderID)

		require.ErrorContains(t, err, "is not tried before")
		e.sent(t, 1)

		rp.waits[testProviderID] = registrationPause{}

		_, _, err = rp.signIn(t.Context(), testProviderID)

		require.ErrorIs(t, err, errInvalidClient)
		e.sent(t, 2)
	})

	for name, answer := range map[string]http.HandlerFunc{
		"ShouldNotRegisterAgainForInvalidClientOfAnotherStatusCode": testAnswer(http.StatusBadGateway, "application/json", `{"error":"invalid_client"}`),
		"ShouldNotRegisterAgainForInvalidClientWhichIsNotDecoded":   testAnswer(http.StatusUnauthorized, "application/json", `{"error":"invalid_client","request_uri":1}`),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExample(t, "explicit")
			rp := e.explicit()

			_, _, err := rp.signIn(t.Context(), testProviderID)
			require.NoError(t, err)

			e.endpoint = answer
			e.f.SetNow(e.f.Now().Add(time.Second))

			rp.waits[testProviderID] = registrationPause{}

			_, _, err = rp.signIn(t.Context(), testProviderID)

			require.Error(t, err)
			require.NotErrorIs(t, err, errInvalidClient)
			assert.NotEmpty(t, e.form(t, "/par"))
			e.sent(t, 1)
		})
	}

	t.Run("ShouldWaitLongerAfterEachFailure", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		e.answer.handler = testAnswer(http.StatusServiceUnavailable, "application/json", `{}`)

		rp := e.explicit()

		for i, expected := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute} {
			for range 2 {
				_, _, err := rp.signIn(t.Context(), testProviderID)
				require.Error(t, err)
			}

			e.sent(t, i+1)
			// A call which has to wait does not take the lock.
			assert.Equal(t, i+1, e.locks)

			pause := rp.waits[testProviderID]

			assert.Equal(t, expected, pause.last)
			assert.WithinDuration(t, time.Now().Add(expected), pause.until, 10*time.Second)

			rp.waits[testProviderID] = registrationPause{last: pause.last}
		}
	})

	t.Run("ShouldFinishRegistrationOfUserWhoWentAway", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		entered, open := e.block()

		rp := e.explicit()
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})

		go func() {
			defer close(ended)

			_, _, _ = rp.signIn(ctx, testProviderID)
		}()

		testNext(t, entered)
		cancel()
		close(open)
		testNext(t, ended)

		_, _, err := rp.signIn(t.Context(), testProviderID)

		require.NoError(t, err)
		e.sent(t, 1)
	})

	t.Run("ShouldRenewBeforeExpiration", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		rp.waits[testProviderID] = registrationPause{}

		require.NoError(t, rp.renew(t.Context(), testProviderID))
		e.sent(t, 1)

		e.lifetime(5 * time.Minute)
		e.f.SetNow(e.f.Now().Add(time.Second))

		provider, err := rp.client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		registration, err := rp.client.Registration(t.Context(), provider)
		require.NoError(t, err)

		_, err = rp.register(t.Context(), provider, registration)
		require.NoError(t, err)

		rp.waits[testProviderID] = registrationPause{}
		rp.renewals[testProviderID] = time.Time{}

		e.f.SetNow(e.f.Now().Add(time.Second))

		require.NoError(t, rp.renew(t.Context(), testProviderID))
		e.sent(t, 3)
	})

	// The lifetime of 5 minutes is shorter than the 10 minutes before the expiration at which the job renews.
	t.Run("ShouldRenewShortRegistrationWhenHalfOfItIsOver", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		e.lifetime(5 * time.Minute)

		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		for range 3 {
			rp.waits[testProviderID] = registrationPause{}

			e.f.SetNow(e.f.Now().Add(time.Second))

			require.NoError(t, rp.renew(t.Context(), testProviderID))
		}

		e.sent(t, 1)
		assert.WithinDuration(t, time.Now().Add(150*time.Second), rp.renewals[testProviderID], 10*time.Second)

		rp.renewals[testProviderID] = time.Now()
		rp.waits[testProviderID] = registrationPause{}

		e.f.SetNow(e.f.Now().Add(time.Second))

		require.NoError(t, rp.renew(t.Context(), testProviderID))
		e.sent(t, 2)
		assert.WithinDuration(t, time.Now().Add(150*time.Second), rp.renewals[testProviderID], 10*time.Second)
	})

	t.Run("ShouldNotRenewRegistrationWhoseExpirationDoesNotMove", func(t *testing.T) {
		e := newTestExample(t, "explicit")

		fixed := e.f.Now().Add(8 * time.Minute)

		e.answer.claims = func(claims map[string]any) { claims["exp"] = fixed.Unix() }

		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		// Half of the 8 minutes is over.
		assert.WithinDuration(t, time.Now().Add(4*time.Minute), rp.renewals[testProviderID], 10*time.Second)

		rp.renewals[testProviderID] = time.Now()

		for range 6 {
			rp.waits[testProviderID] = registrationPause{}

			e.f.SetNow(e.f.Now().Add(time.Second))

			require.NoError(t, rp.renew(t.Context(), testProviderID))
		}

		e.sent(t, 2)
		assert.Equal(t, fixed.Unix(), rp.renewals[testProviderID].Unix())

		_, _, err = rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)
		e.sent(t, 2)
	})

	// The provider no longer had the registration, and the next one expires earlier.
	t.Run("ShouldRenewRegistrationWhichReplacedOneThatWasNotDue", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		e.lifetime(25 * time.Minute)

		rp := e.explicit()

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		provider, err := rp.client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		first, err := rp.client.Registration(t.Context(), provider)
		require.NoError(t, err)

		rp.waits[testProviderID] = registrationPause{}

		e.lifetime(20 * time.Minute)
		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = rp.register(t.Context(), provider, first)
		require.NoError(t, err)

		e.sent(t, 2)
		assert.WithinDuration(t, time.Now().Add(10*time.Minute), rp.renewals[testProviderID], 10*time.Second)
	})

	t.Run("ShouldRegisterAgainAfterExpiration", func(t *testing.T) {
		e := newTestExample(t, "explicit")
		e.lifetime(5 * time.Minute)

		rp := e.explicit()

		// The job registers with no provider which the application did not.
		require.ErrorIs(t, rp.renew(t.Context(), testProviderID), federationclient.ErrNotRegistered)
		e.sent(t, 0)

		_, _, err := rp.signIn(t.Context(), testProviderID)
		require.NoError(t, err)

		rp.waits[testProviderID] = registrationPause{}

		e.f.SetNow(e.f.Now().Add(5 * time.Minute))

		require.NoError(t, rp.renew(t.Context(), testProviderID))
		e.sent(t, 2)

		provider, err := rp.client.Provider(t.Context(), testProviderID)
		require.NoError(t, err)

		_, err = rp.client.Registration(t.Context(), provider)
		require.NoError(t, err)
	})
}

type testExample struct {
	*testRegistrar

	rp       *relyingParty
	verified []string
	refuses  atomic.Bool
	endpoint http.HandlerFunc
	forms    map[string]url.Values
	locked   sync.Mutex
	locks    int
}

func newTestExample(t *testing.T, registration string) (e *testExample) {
	t.Helper()

	e = &testExample{testRegistrar: newTestRegistrar(t), forms: map[string]url.Values{}}

	e.describe(true)

	e.f.Handle(testEndpointHost, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_, _ = io.WriteString(rw, `{"keys":[]}`)

			return
		}

		assert.NoError(t, r.ParseForm())

		e.mu.Lock()
		e.forms[r.URL.Path] = r.PostForm
		e.mu.Unlock()

		switch {
		case e.endpoint != nil:
			e.endpoint(rw, r)
		case e.refuses.Load():
			testAnswer(http.StatusUnauthorized, "application/json", `{"error":"invalid_client"}`)(rw, r)
		case r.URL.Path == "/par":
			testAnswer(http.StatusCreated, "application/json", `{"request_uri":"urn:a"}`)(rw, r)
		default:
			testAnswer(http.StatusOK, "application/json", `{"id_token":"token"}`)(rw, r)
		}
	}))

	verify := func(idToken string, jwks []byte, issuer, clientID, nonce string) (err error) {
		e.verified = []string{idToken, string(jwks), issuer, clientID, nonce}

		return nil
	}

	key := &jose.JSONWebKey{Key: e.key, KeyID: testProtocolKeyID, Algorithm: string(jose.ES256)}

	rp, err := newRelyingParty(e.f.Entity(entityID).Signer(), key, e.f.Entity(testAnchorID).TrustAnchor(), verify, e.f.HTTPClient(), e.f.Options(), registration)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc(federation.WellKnownPath, rp.entity.ServeEntityConfiguration)

	e.f.Handle(strings.TrimPrefix(entityID, "https://"), mux)

	e.rp = rp

	return e
}

func (e *testExample) describe(issuer bool) {
	metadata := testRegistrarMetadata()

	for name, path := range map[string]string{"authorization_endpoint": "/auth", "pushed_authorization_request_endpoint": "/par", "token_endpoint": "/token", "jwks_uri": "/jwks"} {
		metadata[name] = "https://" + testEndpointHost + path
	}

	metadata["authorization_response_iss_parameter_supported"] = issuer

	e.f.Entity(testProviderID).SetMetadata(federation.Metadata{federation.EntityTypeOpenIDProvider: metadata})
}

// withdrawIssuer makes the Client resolve the provider again, whose metadata no longer has the support for 'iss'.
func (e *testExample) withdrawIssuer(t *testing.T) {
	t.Helper()

	e.describe(false)
	e.f.SetNow(e.f.Now().Add(testMemoryLifespan))

	provider, err := e.rp.client.Provider(t.Context(), testProviderID, federationclient.WithRefresh())

	require.NoError(t, err)
	require.False(t, sendsIssuer(provider))
}

// unresolvable expires the Trust Chain of the provider, which does not answer, and returns the number of requests.
func (e *testExample) unresolvable() (requests int) {
	e.f.Fail(testProviderHost, http.StatusServiceUnavailable)
	e.f.SetNow(e.f.Now().Add(federationtest.DefaultLifetime))

	return e.f.Requests("")
}

func (e *testExample) lifetime(lifetime time.Duration) {
	e.answer.claims = func(claims map[string]any) { claims["exp"] = e.f.Now().Add(lifetime).Unix() }
}

func (e *testExample) form(t *testing.T, path string) (form url.Values) {
	t.Helper()

	e.mu.Lock()
	defer e.mu.Unlock()

	return e.forms[path]
}

func (e *testExample) explicit() (rp *explicitRelyingParty) {
	return &explicitRelyingParty{relyingParty: e.rp, lock: func(ctx context.Context, name string, lease time.Duration) (unlock func(), err error) {
		if ctx.Done() != nil || name != testProviderID || lease < 136*time.Second {
			return nil, errors.New("the lock is not used as it is documented")
		}

		e.locked.Lock()
		e.locks++

		return e.locked.Unlock, nil
	}}
}
