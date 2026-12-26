// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"context"
	"encoding/base64"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

func TestCredentialOfferHandleRoundTrip(t *testing.T) {
	strategy := &DefaultStrategy{Config: newTestNonceConfig(&testClock{now: time.Unix(1_700_000_000, 0)}, testNonceSecretA)}

	value, signature, err := strategy.NewCredentialOfferHandle(t.Context())
	require.NoError(t, err)

	other, otherSignature, err := strategy.NewCredentialOfferHandle(t.Context())
	require.NoError(t, err)

	actual, err := strategy.CredentialOfferHandleSignature(t.Context(), value)

	assert.NoError(t, err)
	assert.Equal(t, signature, actual)
	assert.NotEqual(t, value, signature)
	assert.NotEqual(t, value, other)
	assert.NotEqual(t, signature, otherSignature)
}

func TestCredentialOfferHandleTampered(t *testing.T) {
	strategy := &DefaultStrategy{Config: newTestNonceConfig(&testClock{now: time.Unix(1_700_000_000, 0)}, testNonceSecretA)}

	value, _, err := strategy.NewCredentialOfferHandle(t.Context())
	require.NoError(t, err)

	raw, err := base64.RawURLEncoding.DecodeString(value)
	require.NoError(t, err)

	nonce, err := strategy.NewCredentialNonce(t.Context())
	require.NoError(t, err)

	flip := func(i int) string {
		tampered := append([]byte(nil), raw...)
		tampered[i] ^= 0x01

		return base64.RawURLEncoding.EncodeToString(tampered)
	}

	testCases := []struct {
		name string
		have string
	}{
		{"ShouldRejectAModifiedFirstByte", flip(0)},
		{"ShouldRejectAModifiedLastByte", flip(len(raw) - 1)},
		{"ShouldRejectAnEmptyValue", ""},
		{"ShouldRejectAnUndecodableValue", "!"},
		{"ShouldRejectATruncatedValue", value[:len(value)-1]},
		{"ShouldRejectANonce", nonce},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := strategy.CredentialOfferHandleSignature(t.Context(), tc.have)

			assert.ErrorIs(t, err, oauth2.ErrNotFound)
		})
	}
}

func TestCredentialOfferHandleRotatedSecret(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}

	value, signature, err := (&DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretA)}).NewCredentialOfferHandle(t.Context())
	require.NoError(t, err)

	rotated := newTestNonceConfig(clock, testNonceSecretB)
	rotated.RotatedGlobalSecretKeys = []oauth2.HMACKey{{ID: "previous", Secret: testNonceSecretA}}

	actual, err := (&DefaultStrategy{Config: rotated}).CredentialOfferHandleSignature(t.Context(), value)

	_, errUnrotated := (&DefaultStrategy{Config: newTestNonceConfig(clock, testNonceSecretB)}).CredentialOfferHandleSignature(t.Context(), value)

	assert.NoError(t, err)
	assert.Equal(t, signature, actual)
	assert.ErrorIs(t, errUnrotated, oauth2.ErrNotFound)
}

func TestCredentialOfferHandleShortSecret(t *testing.T) {
	strategy := &DefaultStrategy{Config: newTestNonceConfig(&testClock{now: time.Unix(1_700_000_000, 0)}, []byte("short"))}

	_, _, err := strategy.NewCredentialOfferHandle(t.Context())

	assert.ErrorIs(t, err, oauth2.ErrServerError)
}

func TestIssuerStateValidateAuthorizeRequest(t *testing.T) {
	t.Run("ShouldIgnoreARequestWithoutIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		assert.NoError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request("", "pid_scope")))
	})

	t.Run("ShouldAcceptAnOfferedConfiguration", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		assert.NoError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request(h.offer(nil), "pid_scope", "openid")))
	})

	t.Run("ShouldAcceptAnOfferedDetail", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil))
		request.SetRequestedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid")})

		assert.NoError(t, h.handler.ValidateAuthorizeRequest(t.Context(), request))
	})

	t.Run("ShouldRefuseAnUnknownIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value, _, err := h.strategy.NewCredentialOfferHandle(t.Context())
		require.NoError(t, err)

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request(value, "pid_scope")), oauth2.ErrInvalidRequest)
		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request("forged", "pid_scope")), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseAnExpiredIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		h.clock.now = h.clock.now.Add(5*time.Minute + time.Second)

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request(value, "pid_scope")), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldAcceptAnExpiredIssuerStateFromAPushedRequest", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil), "pid_scope")

		session := &oauth2.DefaultSession{}
		session.SetExpiresAt(oauth2.PushedAuthorizeRequestContext, h.clock.now.Add(time.Minute))
		request.SetSession(session)

		h.clock.now = h.clock.now.Add(5*time.Minute + time.Second)

		assert.NoError(t, h.handler.ValidateAuthorizeRequest(t.Context(), request))
	})

	t.Run("ShouldRefuseAConsumedIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		state := h.state(value)
		require.NoError(t, h.store.ConsumeCredentialOfferIssuerState(t.Context(), state.ID))

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request(value, "pid_scope")), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseAScopeOutsideTheOffer", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), h.request(h.offer(nil), "pid_scope", "mdl_scope")), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseADetailOutsideTheOffer", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil))
		request.SetRequestedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("mdl")})

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), request), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseAnotherClient", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(func(state *oauth2.CredentialOfferState) { state.ClientID = "other" })

		rfc := oauth2.ErrorToRFC6749Error(h.handler.ValidateAuthorizeRequest(t.Context(), h.request(value, "pid_scope")))

		assert.Equal(t, oauth2.ErrInvalidRequest.ErrorField, rfc.ErrorField)
		assert.Equal(t, errInvalidIssuerState.HintField, rfc.HintField)
		assert.Contains(t, rfc.DebugField, "'client'")
		assert.Contains(t, rfc.DebugField, "'other'")
	})

	t.Run("ShouldFailWithoutStorage", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil), "pid_scope")

		h.handler.Storage = nil

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), request), oauth2.ErrServerError)
	})

	t.Run("ShouldWrapAStrategyFailure", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil), "pid_scope")

		h.config.CredentialIssuer.Strategy = &failingOfferHandleStrategy{DefaultStrategy: h.strategy}

		err := h.handler.ValidateAuthorizeRequest(t.Context(), request)

		assertIssuerStateError(t, err, oauth2.ErrServerError)
		assert.ErrorIs(t, err, errTestOfferHandle)
	})

	t.Run("ShouldFailWithoutAStrategy", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.request(h.offer(nil), "pid_scope")

		h.config.CredentialIssuer.Strategy = nil

		assertIssuerStateError(t, h.handler.ValidateAuthorizeRequest(t.Context(), request), oauth2.ErrServerError)
	})
}

func TestIssuerStateHandleAuthorizeEndpointRequest(t *testing.T) {
	t.Run("ShouldConsumeTheIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		request := h.granted(value, "peter")

		err := h.handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse())

		assert.NoError(t, err)
		assert.True(t, h.state(value).IssuerStateConsumed)
		assert.Equal(t, oauth2.Arguments{"https://as.example.com"}, request.GetGrantedAudience())
	})

	t.Run("ShouldConsumeAnExpiredIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		h.clock.now = h.clock.now.Add(time.Hour)

		assert.NoError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted(value, "peter"), oauth2.NewAuthorizeResponse()))
	})

	t.Run("ShouldRefuseASecondUse", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		require.NoError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted(value, "peter"), oauth2.NewAuthorizeResponse()))

		assertIssuerStateError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted(value, "peter"), oauth2.NewAuthorizeResponse()), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseAnotherSubject", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(func(state *oauth2.CredentialOfferState) { state.Subject = "peter" })

		err := h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted(value, "john"), oauth2.NewAuthorizeResponse())

		assertIssuerStateError(t, err, oauth2.ErrAccessDenied)
		assert.False(t, h.state(value).IssuerStateConsumed)
	})

	t.Run("ShouldAcceptTheOfferedSubject", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(func(state *oauth2.CredentialOfferState) { state.Subject = "peter" })

		assert.NoError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted(value, "peter"), oauth2.NewAuthorizeResponse()))
	})

	t.Run("ShouldRefuseAnUnknownIssuerState", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		assertIssuerStateError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), h.granted("forged", "peter"), oauth2.NewAuthorizeResponse()), oauth2.ErrInvalidRequest)
	})

	t.Run("ShouldRefuseAGrantOutsideTheOffer", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		request := h.granted(value, "peter")
		request.GrantScope("mdl_scope")

		err := h.handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse())

		assertIssuerStateError(t, err, oauth2.ErrInvalidRequest)
		assert.False(t, h.state(value).IssuerStateConsumed)
	})

	t.Run("ShouldRefuseAGrantedDetailOutsideTheOffer", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		request := h.granted(value, "peter")
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("mdl")})

		err := h.handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse())

		assertIssuerStateError(t, err, oauth2.ErrInvalidRequest)
		assert.False(t, h.state(value).IssuerStateConsumed)
	})

	t.Run("ShouldNotConsumeOnALaterFailure", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		value := h.offer(nil)

		request := h.granted(value, "peter")
		request.SetGrantedAuthorizationDetails(oauth2.AuthorizationDetails{newTestDetail("pid"), newTestDetail("pid")})

		err := h.handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse())

		assertIssuerStateError(t, err, oauth2.ErrInvalidAuthorizationDetails)
		assert.False(t, h.state(value).IssuerStateConsumed)
	})

	t.Run("ShouldFailWithoutStorage", func(t *testing.T) {
		h := newIssuerStateTestHarness(t)

		request := h.granted(h.offer(nil), "peter")

		h.handler.Storage = nil

		assertIssuerStateError(t, h.handler.HandleAuthorizeEndpointRequest(t.Context(), request, oauth2.NewAuthorizeResponse()), oauth2.ErrServerError)
	})
}

type failingOfferHandleStrategy struct {
	*DefaultStrategy
}

func (s *failingOfferHandleStrategy) CredentialOfferHandleSignature(_ context.Context, _ string) (string, error) {
	return "", errTestOfferHandle
}

type issuerStateTestHarness struct {
	t        *testing.T
	clock    *testClock
	config   *oauth2.Config
	store    *storage.MemoryStore
	strategy *DefaultStrategy
	handler  *AuthorizeHandler
}

func newIssuerStateTestHarness(t *testing.T) *issuerStateTestHarness {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	config := newTestNonceConfig(clock, testNonceSecretA)
	store := storage.NewMemoryStore()
	store.Clock = clock.Now
	strategy := &DefaultStrategy{Config: config}

	config.CredentialIssuer.Strategy = strategy

	return &issuerStateTestHarness{
		t:        t,
		clock:    clock,
		config:   config,
		store:    store,
		strategy: strategy,
		handler:  &AuthorizeHandler{Config: config, Storage: store},
	}
}

func (h *issuerStateTestHarness) offer(modify func(state *oauth2.CredentialOfferState)) string {
	h.t.Helper()

	value, signature, err := h.strategy.NewCredentialOfferHandle(h.t.Context())
	require.NoError(h.t, err)

	state := &oauth2.CredentialOfferState{
		ID:                   "offer-" + signature,
		IssuerStateSignature: signature,
		ConfigurationIDs:     []string{"pid"},
		ClientID:             "client",
		ExpiresAt:            h.clock.now.Add(5 * time.Minute),
	}

	if modify != nil {
		modify(state)
	}

	require.NoError(h.t, h.store.CreateCredentialOfferSession(h.t.Context(), state, nil))

	return value
}

func (h *issuerStateTestHarness) state(value string) *oauth2.CredentialOfferState {
	h.t.Helper()

	signature, err := h.strategy.CredentialOfferHandleSignature(h.t.Context(), value)
	require.NoError(h.t, err)

	state, err := h.store.GetCredentialOfferSessionByIssuerState(h.t.Context(), signature)
	require.NoError(h.t, err)

	return state
}

func (h *issuerStateTestHarness) request(value string, scopes ...string) *oauth2.AuthorizeRequest {
	request := oauth2.NewAuthorizeRequest()
	request.Client = &oauth2.DefaultClient{ID: "client"}
	request.Form = url.Values{}
	request.SetRequestedScopes(scopes)

	if value != "" {
		request.Form.Set("issuer_state", value)
	}

	return request
}

func (h *issuerStateTestHarness) granted(value, subject string) *oauth2.AuthorizeRequest {
	request := h.request(value, "pid_scope")
	request.GrantScope("pid_scope")
	request.SetSession(&oauth2.DefaultSession{Subject: subject})

	return request
}

func assertIssuerStateError(t *testing.T, err error, expected *oauth2.RFC6749Error) {
	t.Helper()

	rfc := oauth2.ErrorToRFC6749Error(err)

	assert.Equal(t, expected.ErrorField, rfc.ErrorField)
}
