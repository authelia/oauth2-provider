// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ciba

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestLongPollingTimeoutDPoPClockSkew(t *testing.T) {
	testCases := []struct {
		name  string
		fapi2 bool
		min   time.Duration
		max   time.Duration
	}{
		{name: "ShouldHoldForTheConfiguredSkew", min: 30 * time.Second, max: 30 * time.Second},
		{name: "ShouldHoldForTheSkewOfAFAPI2Client", fapi2: true, min: 8 * time.Second, max: 11 * time.Second},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &TokenHandler{Config: &oauth2.Config{
				CIBALongPollingTimeout: 30 * time.Second,
				DPoPEnabled:            true,
				DPoPProofLifespan:      time.Minute,
				DPoPClockSkew:          5 * time.Minute,
			}}

			now := time.Now()
			payload := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"iat":%d}`, now.Add(-110*time.Second).Unix()))

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", nil)
			r.Header.Set(consts.HeaderDPoP, "e30."+payload+".c2ln")

			ctx := context.WithValue(t.Context(), oauth2.RequestContextKey, r)

			var client oauth2.Client = &oauth2.DefaultClient{ID: "client"}

			if tc.fapi2 {
				client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}, FAPI2SecurityProfile: true}
			}

			hold := handler.longPollingTimeout(ctx, client, now)

			assert.GreaterOrEqual(t, hold.timeout, tc.min)
			assert.LessOrEqual(t, hold.timeout, tc.max)
			assert.False(t, hold.nonce)
		})
	}
}

func TestLongPollingTimeoutDPoPNonce(t *testing.T) {
	testCases := []struct {
		name       string
		timeout    time.Duration
		optional   bool
		fapi2      bool
		proof      bool
		nonce      string
		iat        time.Duration
		strategy   oauth2.DPoPStrategy
		min        time.Duration
		max        time.Duration
		renew      bool
		revalidate bool
	}{
		{
			name:    "ShouldEndTheHoldBeforeTheNonceExpires",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{expiry: 10 * time.Second},
			min:      9 * time.Second, max: 9600 * time.Millisecond, renew: true,
		},
		{
			name:    "ShouldEndTheHoldAtTheProofBoundWhenItIsBeforeTheNonceExpiry",
			timeout: 30 * time.Second, proof: true, nonce: "nonce", iat: -5*time.Minute - 50*time.Second,
			strategy: &holdTestExpiryStrategy{expiry: 20 * time.Second},
			min:      8 * time.Second, max: 10 * time.Second,
		},
		{
			name:    "ShouldEndTheHoldAtTheNonceBoundWhenItIsBeforeTheProofBound",
			timeout: 30 * time.Second, proof: true, nonce: "nonce", iat: -5*time.Minute - 50*time.Second,
			strategy: &holdTestExpiryStrategy{expiry: 5 * time.Second},
			min:      4 * time.Second, max: 4600 * time.Millisecond, renew: true,
		},
		{
			name:    "ShouldEndTheHoldAtTheProofBoundOfAFAPI2ClientWhenItIsBeforeTheNonceExpiry",
			timeout: 30 * time.Second, fapi2: true, proof: true, nonce: "nonce", iat: -110 * time.Second,
			strategy: &holdTestExpiryStrategy{expiry: 20 * time.Second},
			min:      8 * time.Second, max: 11 * time.Second,
		},
		{
			name:    "ShouldEndTheHoldAtTheNonceBoundOfAFAPI2ClientWhenItIsBeforeTheProofBound",
			timeout: 30 * time.Second, fapi2: true, proof: true, nonce: "nonce", iat: -110 * time.Second,
			strategy: &holdTestExpiryStrategy{expiry: 5 * time.Second},
			min:      4 * time.Second, max: 4600 * time.Millisecond, renew: true,
		},
		{
			name:    "ShouldHoldForTheTimeoutWhenTheNonceOutlivesIt",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{expiry: time.Hour},
			min:      30 * time.Second, max: 30 * time.Second,
		},
		{
			name:    "ShouldNotHoldWhenTheNonceExpiresWithinTheMargin",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{expiry: 400 * time.Millisecond},
			renew:    true,
		},
		{
			name:  "ShouldSupplyANonceWithoutLongPollingWhenTheNonceExpiresWithinTheMargin",
			proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{expiry: 400 * time.Millisecond},
			renew:    true,
		},
		{
			name:  "ShouldNotSupplyANonceWithoutLongPollingWhenTheNonceIsValid",
			proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{expiry: time.Minute},
		},
		{
			name:    "ShouldNotHoldAProofWithoutANonce",
			timeout: 30 * time.Second, proof: true,
			strategy: &holdTestExpiryStrategy{expiry: time.Hour},
			renew:    true,
		},
		{
			name:    "ShouldNotHoldAProofWithANonceWhichIsNotValid",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{err: oauth2.ErrUseDPoPNonce},
			renew:    true,
		},
		{
			name:    "ShouldRevalidateWhenTheExpiryIsNotKnown",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestExpiryStrategy{},
			min:      30 * time.Second, max: 30 * time.Second, revalidate: true,
		},
		{
			name:    "ShouldRevalidateWhenTheStrategyDoesNotReportTheExpiry",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestStrategy{},
			min:      30 * time.Second, max: 30 * time.Second, revalidate: true,
		},
		{
			name:    "ShouldNotHoldWhenTheStrategyWhichDoesNotReportTheExpiryRejectsTheNonce",
			timeout: 30 * time.Second, proof: true, nonce: "nonce",
			strategy: &holdTestStrategy{err: oauth2.ErrUseDPoPNonce},
			renew:    true,
		},
		{
			name:    "ShouldIgnoreTheNonceWhenNoncesAreNotRequired",
			timeout: 30 * time.Second, optional: true, proof: true,
			strategy: &holdTestExpiryStrategy{err: oauth2.ErrUseDPoPNonce},
			min:      30 * time.Second, max: 30 * time.Second,
		},
		{
			name:     "ShouldIgnoreTheNonceRequirementWithoutAProof",
			timeout:  30 * time.Second,
			strategy: &holdTestExpiryStrategy{err: oauth2.ErrUseDPoPNonce},
			min:      30 * time.Second, max: 30 * time.Second,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := &TokenHandler{Config: &oauth2.Config{
				CIBALongPollingTimeout: tc.timeout,
				DPoPEnabled:            true,
				DPoPNonceRequired:      !tc.optional,
				DPoPProofLifespan:      time.Minute,
				DPoPClockSkew:          5 * time.Minute,
				DPoPStrategy:           tc.strategy,
			}}

			now := time.Now()

			r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", nil)

			if tc.proof {
				claims := fmt.Sprintf(`{"iat":%d`, now.Add(tc.iat).Unix())

				if tc.nonce != "" {
					claims += fmt.Sprintf(`,"nonce":%q`, tc.nonce)
				}

				r.Header.Set(consts.HeaderDPoP, "e30."+base64.RawURLEncoding.EncodeToString([]byte(claims+"}"))+".c2ln")
			}

			ctx := context.WithValue(t.Context(), oauth2.RequestContextKey, r)

			var client oauth2.Client = &oauth2.DefaultClient{ID: "client"}

			if tc.fapi2 {
				client = &oauth2.DefaultRegisteredClient{DefaultClient: &oauth2.DefaultClient{ID: "client"}, FAPI2SecurityProfile: true}
			}

			hold := handler.longPollingTimeout(ctx, client, now)

			assert.GreaterOrEqual(t, hold.timeout, tc.min)
			assert.LessOrEqual(t, hold.timeout, tc.max)
			assert.Equal(t, tc.renew, hold.nonce)
			assert.Equal(t, tc.revalidate, hold.revalidate != nil)
		})
	}
}

func TestUnverifiedDPoPProofClaims(t *testing.T) {
	testCases := []struct {
		name     string
		payload  string
		expected dpopProofClaims
		ok       bool
	}{
		{"ShouldIgnoreCaseVariant", `{"nonce":"a","NONCE":"b","iat":1}`, dpopProofClaims{Nonce: "a", IssuedAt: new(1.0)}, true},
		{"ShouldRejectRepeatedMember", `{"nonce":"a","nonce":"b","iat":1}`, dpopProofClaims{}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, ok := unverifiedDPoPProofClaims("e30." + base64.RawURLEncoding.EncodeToString([]byte(tc.payload)) + ".")

			assert.Equal(t, tc.ok, ok)

			if tc.ok {
				assert.Equal(t, tc.expected, actual)
			}
		})
	}
}

func TestLongPollDeadline(t *testing.T) {
	testCases := []struct {
		name    string
		timeout time.Duration
		bound   time.Duration
		nonce   bool
		update  time.Duration
		get     time.Duration
		decide  oauth2.CIBAStatus
		err     string
		renew   bool
	}{
		{
			name:    "ShouldNotHoldWhenRecordingThePollPassesTheNonceBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, nonce: true, update: 1200 * time.Millisecond,
			decide: oauth2.CIBAStatusApproved, err: "authorization_pending", renew: true,
		},
		{
			name:    "ShouldNotRedeemAReadReturnedAfterTheNonceBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, nonce: true, get: 800 * time.Millisecond,
			decide: oauth2.CIBAStatusApproved, err: "authorization_pending", renew: true,
		},
		{
			name:    "ShouldNotHoldWhenRecordingThePollPassesTheBoundOfANonceWhichOutlivedTheTimeout",
			timeout: time.Second, bound: 2 * time.Second, nonce: true, update: 1700 * time.Millisecond,
			decide: oauth2.CIBAStatusApproved, err: "authorization_pending", renew: true,
		},
		{
			name:    "ShouldSupplyANonceWhenTheHoldEndsAtTheBoundOfANonceWhichOutlivedTheTimeout",
			timeout: time.Second, bound: 2500 * time.Millisecond, nonce: true, update: 1200 * time.Millisecond,
			err: "authorization_pending", renew: true,
		},
		{
			name:    "ShouldNotHoldWhenRecordingThePollPassesTheProofBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, update: 1200 * time.Millisecond,
			decide: oauth2.CIBAStatusApproved, err: "authorization_pending",
		},
		{
			name:    "ShouldNotRedeemAReadReturnedAfterTheProofBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, get: 800 * time.Millisecond,
			decide: oauth2.CIBAStatusApproved, err: "authorization_pending",
		},
		{
			name:    "ShouldAnswerADenialReadAfterTheNonceBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, nonce: true, get: 800 * time.Millisecond,
			decide: oauth2.CIBAStatusDenied, err: "access_denied",
		},
		{
			name:    "ShouldAnswerAnExpiryReadAfterTheNonceBound",
			timeout: 10 * time.Second, bound: 1500 * time.Millisecond, nonce: true, get: 800 * time.Millisecond,
			decide: oauth2.CIBAStatusExpired, err: "expired_token",
		},
	}

	stores := []struct {
		name string
		new  func() Storage
	}{
		{name: "MemoryStore", new: func() Storage { return storage.NewMemoryStore() }},
		{name: "HydratingMemoryStore", new: func() Storage { return storage.NewHydratingMemoryStore() }},
	}

	for _, sc := range stores {
		t.Run(sc.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()

					config := &oauth2.Config{
						GlobalSecret:           []byte("some-super-cool-secret-that-nobody-knows"),
						CIBALongPollingTimeout: tc.timeout,
						DPoPEnabled:            true,
						DPoPNonceRequired:      tc.nonce,
						DPoPProofLifespan:      time.Minute,
						DPoPClockSkew:          time.Second,
						DPoPStrategy:           &holdTestExpiryStrategy{expiry: tc.bound},
					}

					strategy := hoauth2.NewHMACCoreStrategy(config, "")
					client := &oauth2.DefaultCIBAClient{BackChannelTokenDeliveryMode: consts.CIBAModePoll, DefaultClient: &oauth2.DefaultClient{ID: "client"}}

					id, signature, err := strategy.GenerateCIBAAuthRequestID(t.Context())
					require.NoError(t, err)

					store := &holdTestStore{Storage: sc.new(), update: tc.update, get: tc.get}

					require.NoError(t, store.CreateCIBASession(t.Context(), signature, newHoldTestRequest(client, signature, oauth2.CIBAStatusPending)))

					decide := func(status oauth2.CIBAStatus) {
						assert.NoError(t, store.DecideCIBASession(context.Background(), signature, newHoldTestRequest(client, signature, status)))
					}

					if tc.decide != oauth2.CIBAStatusPending {
						store.decide = func() { decide(tc.decide) }
					}

					handler := &TokenHandler{Storage: store, Strategy: strategy, Config: config}

					now := time.Now()
					iat := now

					if !tc.nonce {
						iat = time.Unix(now.Unix()-30, 0)
						config.DPoPProofLifespan = now.Add(tc.bound).Sub(iat) - config.DPoPClockSkew
					}

					r := httptest.NewRequest(http.MethodPost, "https://as.example.com/token", nil)
					r.Header.Set(consts.HeaderDPoP, "e30."+base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"iat":%d,"nonce":"nonce"}`, iat.Unix()))+".c2ln")

					ctx := context.WithValue(t.Context(), oauth2.RequestContextKey, r)

					_, _, requester, err := handler.GetCodeAndSession(ctx, newHoldTestPoll(client, id, now))
					require.Error(t, err)
					assert.Nil(t, requester)
					assert.Equal(t, tc.err, oauth2.ErrorToRFC6749Error(err).ErrorField)
					assert.False(t, time.Now().Before(now.Add(tc.bound-longPollingInterval)))

					if tc.update > 0 && tc.decide != oauth2.CIBAStatusPending {
						assert.Equal(t, int32(1), store.reads.Load())
					}

					rw := httptest.NewRecorder()

					(&oauth2.Fosite{Config: config}).WriteAccessError(ctx, rw, nil, err)
					assert.Equal(t, tc.renew, rw.Header().Get(consts.HeaderDPoPNonce) != "")

					if tc.err != "authorization_pending" {
						return
					}

					if tc.decide == oauth2.CIBAStatusPending {
						decide(oauth2.CIBAStatusApproved)
					}

					store.update, store.get = 0, 0

					_, _, requester, err = handler.GetCodeAndSession(ctx, newHoldTestPoll(client, id, time.Now()))
					require.NoError(t, err)
					require.NotNil(t, requester)
					assert.Equal(t, "approved", requester.GetSession().GetUsername())
				})
			}
		})
	}
}

type holdTestStrategy struct {
	err error
}

func (s *holdTestStrategy) ValidateDPoPProof(context.Context, string, string, string, bool, ...string) (*oauth2.DPoPProof, error) {
	return nil, oauth2.ErrInvalidDPoPProof
}

func (s *holdTestStrategy) NewDPoPNonce(context.Context) (string, error) {
	return "fresh", nil
}

func (s *holdTestStrategy) ValidateDPoPNonce(context.Context, string) error {
	return s.err
}

type holdTestExpiryStrategy struct {
	holdTestStrategy

	expiry time.Duration
	err    error
}

func (s *holdTestExpiryStrategy) GetDPoPNonceExpiry(context.Context, string) (time.Time, error) {
	if s.err != nil || s.expiry == 0 {
		return time.Time{}, s.err
	}

	return time.Now().Add(s.expiry), nil
}

type holdTestStore struct {
	Storage

	update time.Duration
	get    time.Duration
	decide func()
	reads  atomic.Int32
}

func (s *holdTestStore) UpdateCIBASession(ctx context.Context, signature string, request oauth2.BackChannelAuthenticationRequester) (err error) {
	err = s.Storage.UpdateCIBASession(ctx, signature, request)

	if s.update > 0 {
		time.Sleep(s.update)

		if s.decide != nil {
			s.decide()
		}
	}

	return err
}

func (s *holdTestStore) GetCIBASession(ctx context.Context, signature string, session oauth2.Session) (request oauth2.BackChannelAuthenticationRequester, err error) {
	if s.reads.Add(1) > 1 && s.get > 0 {
		s.decide()
		time.Sleep(s.get)
	}

	return s.Storage.GetCIBASession(ctx, signature, session)
}

func newHoldTestRequest(client oauth2.Client, signature string, status oauth2.CIBAStatus) (request *oauth2.BackChannelAuthenticationRequest) {
	request = oauth2.NewBackChannelAuthenticationRequest()
	request.SetID("request-id")
	request.Client = client
	request.DeliveryMode = consts.CIBAModePoll
	request.RequestedAt = time.Now().UTC().Add(-time.Minute)
	request.SetAuthRequestIDSignature(signature)
	request.SetStatus(status)
	request.SetPollingInterval(5 * time.Second)

	session := &oauth2.DefaultSession{Subject: "john", Username: holdTestUsername(status)}
	session.SetExpiresAt(oauth2.CIBAAuthRequestID, time.Now().UTC().Add(time.Minute).Truncate(jwt.TimePrecision))

	request.Session = session

	return request
}

func newHoldTestPoll(client oauth2.Client, id string, at time.Time) (request *oauth2.AccessRequest) {
	request = oauth2.NewAccessRequest(&oauth2.DefaultSession{})
	request.GrantTypes = oauth2.Arguments{consts.GrantTypeOpenIDCIBA}
	request.Client = client
	request.Form = url.Values{consts.FormParameterAuthReqID: []string{id}}
	request.RequestedAt = at

	return request
}

func holdTestUsername(status oauth2.CIBAStatus) (username string) {
	if status == oauth2.CIBAStatusApproved {
		return "approved"
	}

	return "pending"
}
