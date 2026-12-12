// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

// RFC 9449 Section 8 and OpenID Connect CIBA Core 1.0 Section 10.1.
func TestPollLongPollingWithDPoPNonce(t *testing.T) {
	for _, tc := range cibaNonceCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ShouldEndTheHoldBeforeTheNonceExpiresAndHoldTheNextPoll", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.CIBAPollingInterval = 5 * time.Second
					config.DPoPNonceLifespan = 4 * time.Second
				})

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)
				issued := time.Now()
				nonce := newCIBANonce(t, config)

				sent := time.Now()

				status, body, fresh, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce}))
				answered := time.Now()

				// The hold ends 500 milliseconds before the nonce expires, which is measured from when it was issued.
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "authorization_pending", body["error"])
				assert.NotEmpty(t, fresh)
				assert.NotEqual(t, nonce, fresh)
				assert.True(t, answered.After(issued.Add(config.DPoPNonceLifespan-time.Second)), "the poll was not held until shortly before the nonce expired")
				assert.True(t, answered.Before(issued.Add(config.DPoPNonceLifespan+time.Second)), "the poll was held past the expiry of the nonce")

				// CIBA Core Section 10.1: the client waits out the interval, measured from when the poll was sent.
				time.Sleep(time.Until(sent.Add(5*time.Second + 100*time.Millisecond)))

				approved := make(chan time.Time, 1)

				// The request is approved once the next poll is held, so the tokens can only come from that held poll.
				go func(previous string) {
					for flow.pollID() == previous {
						time.Sleep(10 * time.Millisecond)
					}

					at := time.Now()

					flow.approve(t)

					approved <- at
				}(flow.pollID())

				status, body, _, _ = flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: fresh}))
				answered = time.Now()

				require.Equal(t, http.StatusOK, status, "token error: %+v", body)
				assert.Equal(t, oauth2.DPoPAccessToken, body["token_type"])

				select {
				case at := <-approved:
					assert.True(t, answered.After(at), "the poll was answered before the request was approved")
				case <-time.After(5 * time.Second):
					require.FailNow(t, "the request was not approved")
				}
			})

			t.Run("ShouldSlowDownAPollOverlappingAHoldBoundedByTheNonce", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.CIBAPollingInterval = 20 * time.Second
					config.DPoPNonceLifespan = 4 * time.Second
				})

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)
				issued := time.Now()
				nonce := newCIBANonce(t, config)

				// The hold bounded by the nonce ends no earlier than the nonce lifespan less the 500 millisecond margin
				// after the nonce was issued.
				bound := issued.Add(config.DPoPNonceLifespan - 500*time.Millisecond)

				form := url.Values{
					consts.FormParameterGrantType: {consts.GrantTypeOpenIDCIBA},
					consts.FormParameterAuthReqID: {id},
				}

				proof := signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce})

				held := make(chan cibaNonceResult, 1)

				go func() {
					result := flow.requestNonce(form, proof)
					result.done = time.Now()

					held <- result
				}()

				require.Eventually(t, flow.polled, 5*time.Second, 10*time.Millisecond)

				overlapped := time.Now()
				require.True(t, overlapped.Before(bound.Add(-time.Second)), "the overlapping poll was sent too close to the end of the hold to prove it was displaced")

				status, body, _, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce}))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "slow_down", body["error"])

				var result cibaNonceResult

				select {
				case result = <-held:
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the held poll did not return")
				}

				// The held poll was still held when the overlapping poll was sent, and answered before its hold would have
				// ended, so it was displaced.
				require.NoError(t, result.err)
				assert.Equal(t, http.StatusBadRequest, result.status)
				assert.Equal(t, "authorization_pending", result.body["error"])
				assert.True(t, result.done.After(overlapped), "the held poll returned before the overlapping poll was sent")
				assert.True(t, result.done.Before(bound), "the held poll returned at the end of its hold rather than when it was displaced")
			})

			t.Run("ShouldReturnTokensFromTheHeldPollWhenApprovedBeforeTheNonceExpires", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.CIBAPollingInterval = 20 * time.Second
					config.DPoPNonceLifespan = 4 * time.Second
				})

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)
				nonce := newCIBANonce(t, config)

				approved := make(chan time.Time, 1)

				// The request is approved once the poll is held, so the tokens can only come from the held poll.
				go func() {
					for !flow.polled() {
						time.Sleep(10 * time.Millisecond)
					}

					at := time.Now()

					flow.approve(t)

					approved <- at
				}()

				status, body, _, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce}))
				answered := time.Now()

				require.Equal(t, http.StatusOK, status, "token error: %+v", body)
				assert.Equal(t, oauth2.DPoPAccessToken, body["token_type"])

				select {
				case at := <-approved:
					assert.True(t, answered.After(at), "the poll was answered before the request was approved")
				case <-time.After(5 * time.Second):
					require.FailNow(t, "the request was not approved")
				}
			})

			t.Run("ShouldNotHoldAPollWithoutAValidNonceAndSupplyOne", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.DPoPNonceLifespan = time.Second
				})

				key := newDPoPProofKey(t)
				expired := newCIBANonce(t, config)

				time.Sleep(1200 * time.Millisecond)

				testCases := []struct {
					name  string
					extra map[string]any
				}{
					{name: "ShouldSupplyANonceForAMissingNonce"},
					{name: "ShouldSupplyANonceForAnExpiredNonce", extra: map[string]any{jwt.ClaimNonce: expired}},
					{name: "ShouldSupplyANonceForAnUnknownNonce", extra: map[string]any{jwt.ClaimNonce: "bm90LWEtbm9uY2U"}},
				}

				for _, stc := range testCases {
					t.Run(stc.name, func(t *testing.T) {
						id := flow.authenticate(t, cibaClientID, nil)

						status, body, fresh, took := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, stc.extra))
						assert.Equal(t, http.StatusBadRequest, status)
						assert.Equal(t, "authorization_pending", body["error"])
						assert.NotEmpty(t, fresh)
						assert.Less(t, took, 400*time.Millisecond)
						assert.NoError(t, config.GetDPoPStrategy(t.Context()).ValidateDPoPNonce(t.Context(), fresh))
					})
				}
			})

			t.Run("ShouldSupplyANonceWithSlowDown", func(t *testing.T) {
				t.Parallel()

				flow, _ := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBAPollingInterval = 20 * time.Second
				})

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)

				status, body, fresh, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, nil))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "authorization_pending", body["error"])
				assert.NotEmpty(t, fresh)

				status, body, fresh, _ = flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, nil))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "slow_down", body["error"])
				assert.NotEmpty(t, fresh)

				status, body, next, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: fresh}))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "slow_down", body["error"])
				assert.Empty(t, next)
			})

			t.Run("ShouldRevalidateTheNonceWhileHeldWhenItsExpiryIsUnknown", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.DPoPNonceLifespan = 3 * time.Second
				})

				config.DPoPStrategy = cibaNonceStrategy{DPoPStrategy: config.DPoPStrategy}

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)
				issued := time.Now()
				nonce := newCIBANonce(t, config)

				status, body, fresh, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce}))
				answered := time.Now()

				// The nonce is refused once it expires, which is measured from when it was issued.
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "authorization_pending", body["error"])
				assert.NotEmpty(t, fresh)
				assert.True(t, answered.After(issued.Add(config.DPoPNonceLifespan-time.Second)), "the poll was not held until the nonce was refused")
				assert.True(t, answered.Before(issued.Add(config.DPoPNonceLifespan+2*time.Second)), "the poll was held long after the nonce expired")

				approved := make(chan time.Time, 1)

				// The request is approved once the next poll is held, so the tokens can only come from that held poll.
				go func(previous string) {
					for flow.pollID() == previous {
						time.Sleep(10 * time.Millisecond)
					}

					at := time.Now()

					flow.approve(t)

					approved <- at
				}(flow.pollID())

				status, body, _, _ = flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: fresh}))
				answered = time.Now()

				require.Equal(t, http.StatusOK, status, "token error: %+v", body)
				assert.Equal(t, oauth2.DPoPAccessToken, body["token_type"])

				select {
				case at := <-approved:
					assert.True(t, answered.After(at), "the poll was answered before the request was approved")
				case <-time.After(5 * time.Second):
					require.FailNow(t, "the request was not approved")
				}
			})

			t.Run("ShouldAnswerUseDPoPNonceForAnApprovedRequestAndLeaveItRedeemable", func(t *testing.T) {
				t.Parallel()

				flow, config := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = 10 * time.Second
					config.DPoPNonceLifespan = time.Second
				})

				key := newDPoPProofKey(t)
				id := flow.authenticate(t, cibaClientID, nil)
				nonce := newCIBANonce(t, config)

				flow.approve(t)

				time.Sleep(1200 * time.Millisecond)

				status, body, fresh, _ := flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: nonce}))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "use_dpop_nonce", body["error"])
				require.NotEmpty(t, fresh)

				status, body, _, _ = flow.pollNonce(t, id, signDPoPProof(t, key, flow.ts.URL+tokenRelativePath, map[string]any{jwt.ClaimNonce: fresh}))
				require.Equal(t, http.StatusOK, status, "token error: %+v", body)
				assert.Equal(t, oauth2.DPoPAccessToken, body["token_type"])
			})

			t.Run("ShouldNotSupplyANonceToAPollWithoutAProof", func(t *testing.T) {
				t.Parallel()

				flow, _ := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = time.Second
				})

				id := flow.authenticate(t, cibaClientID, nil)

				status, body, fresh, took := flow.pollNonce(t, id, "")
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "authorization_pending", body["error"])
				assert.Empty(t, fresh)
				assert.Greater(t, took, 900*time.Millisecond)
			})

			t.Run("ShouldNotSupplyANonceWhenNoncesAreNotRequired", func(t *testing.T) {
				t.Parallel()

				flow, _ := newCIBANonceFlow(t, tc, func(config *oauth2.Config) {
					config.CIBALongPollingTimeout = time.Second
					config.DPoPNonceRequired = false
				})

				id := flow.authenticate(t, cibaClientID, nil)

				status, body, fresh, took := flow.pollNonce(t, id, signDPoPProof(t, newDPoPProofKey(t), flow.ts.URL+tokenRelativePath, nil))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "authorization_pending", body["error"])
				assert.Empty(t, fresh)
				assert.Greater(t, took, 900*time.Millisecond)
			})

			t.Run("ShouldNotSupplyANonceWithOtherErrors", func(t *testing.T) {
				t.Parallel()

				flow, _ := newCIBANonceFlow(t, tc, nil)

				id := flow.authenticate(t, cibaClientID, nil)

				status, body, fresh, _ := flow.pollNonce(t, id+"x", signDPoPProof(t, newDPoPProofKey(t), flow.ts.URL+tokenRelativePath, nil))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_grant", body["error"])
				assert.Empty(t, fresh)

				status, body, fresh, _ = flow.tokenNonce(t, url.Values{
					consts.FormParameterGrantType:    {consts.GrantTypeRefreshToken},
					consts.FormParameterRefreshToken: {"unknown"},
				}, signDPoPProof(t, newDPoPProofKey(t), flow.ts.URL+tokenRelativePath, nil))
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_grant", body["error"])
				assert.Empty(t, fresh)
			})
		})
	}
}

// RFC 8628 Section 3.5 and RFC 9449 Section 8.
func TestDeviceGrantPendingPollWithDPoPNonceRequired(t *testing.T) {
	provider, _, _, clientID := newOIDCKeyBindingProvider(t, false)

	config, ok := provider.(*oauth2.Fosite).Config.(*oauth2.Config)
	require.True(t, ok)

	config.DPoPNonceRequired = true

	ts := oidckbServer(t, provider, newIDSession(&jwt.IDTokenClaims{Subject: "peter"}))
	defer ts.Close()

	post := func(path string, form url.Values, proof string) (status int, body map[string]any, nonce string) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
		require.NoError(t, err)

		req.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
		req.SetBasicAuth(clientID, oidckbClientSecret)

		if proof != "" {
			req.Header.Set(consts.HeaderDPoP, proof)
		}

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))

		return resp.StatusCode, body, resp.Header.Get(consts.HeaderDPoPNonce)
	}

	status, body, _ := post("/device_authorization", url.Values{consts.FormParameterScope: {consts.ScopeOpenID}}, "")
	require.Equal(t, http.StatusOK, status, "device authorization error: %+v", body)

	code, _ := body[consts.FormParameterDeviceCode].(string)
	require.NotEmpty(t, code)

	status, body, nonce := post(tokenRelativePath, url.Values{
		consts.FormParameterGrantType:  {consts.GrantTypeOAuthDeviceCode},
		consts.FormParameterDeviceCode: {code},
	}, signDPoPProof(t, newDPoPProofKey(t), ts.URL+tokenRelativePath, nil))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "authorization_pending", body["error"])
	assert.Empty(t, nonce)
}

type cibaNonceCase struct {
	name      string
	stateless bool
	new       func() (any, map[string]oauth2.Client)
}

func cibaNonceCases() (cases []cibaNonceCase) {
	stores := []struct {
		name string
		new  func() (any, map[string]oauth2.Client)
	}{
		{name: idjagStoreMemory, new: func() (any, map[string]oauth2.Client) {
			s := storage.NewMemoryStore()
			return s, s.Clients
		}},
		{name: idjagStoreHydrate, new: func() (any, map[string]oauth2.Client) {
			s := storage.NewHydratingMemoryStore()
			return s, s.Clients
		}},
	}

	for _, st := range stores {
		cases = append(cases,
			cibaNonceCase{name: st.name + "Stateless", stateless: true, new: st.new},
			cibaNonceCase{name: st.name + "Stateful", new: st.new},
		)
	}

	return cases
}

func newCIBANonceFlow(t *testing.T, tc cibaNonceCase, configure func(config *oauth2.Config)) (flow *cibaFlow, config *oauth2.Config) {
	t.Helper()

	flow = newCIBAFlow(t, tc.new, func(c *oauth2.Config) {
		c.DPoPNonceRequired = true
		c.DPoPNonceStateless = tc.stateless

		if configure != nil {
			configure(c)
		}

		config = c
	})

	return flow, config
}

func newCIBANonce(t *testing.T, config *oauth2.Config) (nonce string) {
	t.Helper()

	nonce, err := config.GetDPoPStrategy(context.Background()).NewDPoPNonce(context.Background())
	require.NoError(t, err)

	return nonce
}

type cibaNonceStrategy struct {
	oauth2.DPoPStrategy
}

func (f *cibaFlow) pollNonce(t *testing.T, id, proof string) (status int, body map[string]any, nonce string, took time.Duration) {
	t.Helper()

	return f.tokenNonce(t, url.Values{
		consts.FormParameterGrantType: {consts.GrantTypeOpenIDCIBA},
		consts.FormParameterAuthReqID: {id},
	}, proof)
}

func (f *cibaFlow) tokenNonce(t *testing.T, form url.Values, proof string) (status int, body map[string]any, nonce string, took time.Duration) {
	t.Helper()

	result := f.requestNonce(form, proof)
	require.NoError(t, result.err)

	require.LessOrEqual(t, len(result.nonces), 1)

	if len(result.nonces) != 0 {
		nonce = result.nonces[0]
	}

	return result.status, result.body, nonce, result.took
}

type cibaNonceResult struct {
	status int
	body   map[string]any
	nonces []string
	took   time.Duration
	done   time.Time
	err    error
}

func (f *cibaFlow) requestNonce(form url.Values, proof string) (result cibaNonceResult) {
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+tokenRelativePath, strings.NewReader(form.Encode()))
	if err != nil {
		return cibaNonceResult{err: err}
	}

	req.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)
	req.SetBasicAuth(cibaClientID, testClientSecret)

	if proof != "" {
		req.Header.Set(consts.HeaderDPoP, proof)
	}

	start := time.Now()

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return cibaNonceResult{err: err}
	}

	defer resp.Body.Close()

	result.status, result.nonces, result.took = resp.StatusCode, resp.Header.Values(consts.HeaderDPoPNonce), time.Since(start)
	result.err = json.NewDecoder(resp.Body).Decode(&result.body)

	return result
}
