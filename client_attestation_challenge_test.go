// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestWriteClientAttestationChallengeResponse(t *testing.T) {
	t.Run("ShouldWriteChallenge", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, consts.ContentTypeApplicationJSON, rw.Header().Get(consts.HeaderContentType))
		assert.Equal(t, "no-store", rw.Header().Get(consts.HeaderCacheControl))
		assert.Empty(t, rw.Header().Get(consts.HeaderDPoPNonce))

		var body map[string]any

		require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))
		require.Len(t, body, 1)

		challenge, ok := body["attestation_challenge"].(string)
		require.True(t, ok)
		assert.Len(t, challenge, 55)

		_, err := base64.RawURLEncoding.DecodeString(challenge)
		assert.NoError(t, err)
	})

	for _, profile := range []ClientAttestationProfile{ClientAttestationDraft12, ClientAttestationDraft07} {
		t.Run("ShouldWriteDPoPNonce"+attestationTestProfileName(profile), func(t *testing.T) {
			f := newAttestationTestFixture(t, nil, profile)
			f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"
			f.config.DPoPEnabled = true
			f.config.DPoPNonceRequired = true
			f.config.DPoPStrategy = &attestationTestDPoPStrategy{}

			rw := httptest.NewRecorder()

			f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, "dpop-nonce", rw.Header().Get(consts.HeaderDPoPNonce))
		})
	}

	t.Run("ShouldFailDPoPNonceError", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"
		f.config.DPoPEnabled = true
		f.config.DPoPNonceRequired = true
		f.config.DPoPStrategy = &attestationTestDPoPStrategy{err: errors.New("nonce secret unavailable")}

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.Empty(t, rw.Header().Get(consts.HeaderDPoPNonce))
		assert.NotContains(t, rw.Body.String(), "attestation_challenge")
	})

	t.Run("ShouldFailDPoPStrategyMissing", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"
		f.config.DPoPEnabled = true
		f.config.DPoPNonceRequired = true

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
		assert.NotContains(t, rw.Body.String(), "attestation_challenge")
	})

	t.Run("ShouldFailMethodGet", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodGet, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusMethodNotAllowed, rw.Code)
		assert.Equal(t, http.MethodPost, rw.Header().Get(consts.HeaderAllow))
	})

	t.Run("ShouldFailNoEndpoint", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusNotFound, rw.Code)
	})

	t.Run("ShouldFailShortSecret", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"
		f.config.GlobalSecret = []byte("sixteen-byte-key")

		rw := httptest.NewRecorder()

		f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

		assert.Equal(t, http.StatusInternalServerError, rw.Code)
	})
}

func TestClientAttestationChallenge(t *testing.T) {
	endpoints := []struct {
		name string
		do   func(t *testing.T, provider *Fosite, r *http.Request) *httptest.ResponseRecorder
	}{
		{name: "Token", do: clientAuthenticationEndpointErrorTestToken},
		{name: "PushedAuthorization", do: clientAuthenticationEndpointErrorTestPAR},
		{name: "Revocation", do: clientAuthenticationEndpointErrorTestRevocation},
		{name: "Introspection", do: clientAuthenticationEndpointErrorTestIntrospection},
		{name: "DeviceAuthorization", do: clientAuthenticationEndpointErrorTestDevice},
		{name: "DeviceAuthorizationErrorWriter", do: attestationTestDeviceAuthorizeErrorWriter},
		{name: "BackChannelAuthentication", do: clientAuthenticationEndpointErrorTestCIBA},
	}

	testCases := []struct {
		name      string
		challenge func(t *testing.T) any
	}{
		{"ShouldFailMissingChallenge", nil},
		{"ShouldFailStaleChallenge", func(t *testing.T) any {
			return issueAttestationTestChallenge(t, attestationTestNow.Add(-5*time.Minute-time.Second), nil)
		}},
		{"ShouldFailOtherSecret", func(t *testing.T) any {
			return issueAttestationTestChallenge(t, attestationTestNow, []byte("a-completely-different-global-secret"))
		}},
		{"ShouldFailTamperedChallenge", func(t *testing.T) any {
			raw, err := base64.RawURLEncoding.DecodeString(issueAttestationTestChallenge(t, attestationTestNow, nil))
			require.NoError(t, err)

			raw[5] ^= 0x01

			return base64.RawURLEncoding.EncodeToString(raw)
		}},
		{"ShouldFailNotAString", func(t *testing.T) any { return 1 }},
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
					f.config.attestation.ChallengeRequired = true
					f.config.TokenEndpointHandlers = TokenEndpointHandlers{&clientAuthenticationEndpointErrorGrant{}}

					pop := f.pop(func(claims map[string]any) {
						if tc.challenge != nil {
							claims["challenge"] = tc.challenge(t)
						}
					}, nil, nil)

					rw := endpoint.do(t, f.provider, f.request(f.attestation(nil, nil), pop, f.form()))

					assert.Equal(t, http.StatusBadRequest, rw.Code)
					assert.Contains(t, rw.Body.String(), `"error":"use_attestation_challenge"`)

					fresh := rw.Header().Get(consts.HeaderOAuthClientAttestationChallenge)
					assert.Len(t, fresh, 55)

					_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = fresh }, nil, nil), f.form()))
					assert.NoError(t, err)
				})
			}
		})
	}

	t.Run("ShouldPassFreshChallenge", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeRequired = true

		challenge := issueAttestationTestChallenge(t, attestationTestNow, nil)

		for range 2 {
			_, method, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = challenge }, nil, nil), f.form()))

			require.NoError(t, err)
			assert.Equal(t, consts.ClientAuthMethodAttestJWTClientAuth, method)
		}
	})

	t.Run("ShouldPassRotatedSecret", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeRequired = true

		challenge := issueAttestationTestChallenge(t, attestationTestNow, nil)

		f.config.RotatedGlobalSecretKeys = []HMACKey{{ID: "previous", Secret: f.config.GlobalSecret}}
		f.config.GlobalSecret = []byte("a-completely-different-global-secret")

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = challenge }, nil, nil), f.form()))

		require.NoError(t, err)
	})

	t.Run("ShouldRequireChallengeWithEndpoint", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))
		assertAttestationError(t, err, "use_attestation_challenge", "")

		_, _, err = f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = "garbage" }, nil, nil), f.form()))
		assertAttestationError(t, err, "use_attestation_challenge", "")

		challenge := issueAttestationTestChallenge(t, attestationTestNow, nil)

		_, _, err = f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = challenge }, nil, nil), f.form()))
		require.NoError(t, err)
	})

	t.Run("ShouldIgnoreChallengeWhenNotProvided", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(func(claims map[string]any) { claims["challenge"] = "garbage" }, nil, nil), f.form()))

		require.NoError(t, err)
	})

	t.Run("ShouldFailShortSecret", func(t *testing.T) {
		f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
		f.config.attestation.ChallengeRequired = true
		f.config.GlobalSecret = []byte("sixteen-byte-key")

		_, _, err := f.authenticate(f.request(f.attestation(nil, nil), f.pop(nil, nil, nil), f.form()))

		assertAttestationError(t, err, "server_error", "")
	})
}

func TestClientAuthenticationEndpointError_Attestation(t *testing.T) {
	endpoints := []struct {
		name string
		do   func(t *testing.T, provider *Fosite, r *http.Request) *httptest.ResponseRecorder
	}{
		{name: "Token", do: clientAuthenticationEndpointErrorTestToken},
		{name: "Revocation", do: clientAuthenticationEndpointErrorTestRevocation},
		{name: "Introspection", do: clientAuthenticationEndpointErrorTestIntrospection},
		{name: "PushedAuthorization", do: clientAuthenticationEndpointErrorTestPAR},
		{name: "DeviceAuthorization", do: clientAuthenticationEndpointErrorTestDevice},
		{name: "BackChannelAuthentication", do: clientAuthenticationEndpointErrorTestCIBA},
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, inject := range []*RFC6749Error{ErrUseAttestationChallenge, ErrUseFreshAttestation} {
				t.Run(inject.ErrorField, func(t *testing.T) {
					config := &Config{
						GlobalSecret:                 []byte("foofoofoofoofoofoofoofoofoofoofoo"),
						TokenEndpointHandlers:        TokenEndpointHandlers{&clientAuthenticationEndpointErrorGrant{}},
						ClientAuthenticationStrategy: &clientAuthenticationEndpointErrorStrategy{err: errorsx.WithStack(inject.WithDebug("injected"))},
					}

					f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)

					rw := endpoint.do(t, &Fosite{Store: storage.NewMemoryStore(), Config: config}, f.request("", "", f.form()))

					assert.Equal(t, http.StatusBadRequest, rw.Code)
					assert.Contains(t, rw.Body.String(), `"error":"`+inject.ErrorField+`"`)
				})
			}
		})
	}

	assert.Equal(t, "use_attestation_challenge", ErrUseAttestationChallenge.ErrorField)
	assert.Equal(t, http.StatusBadRequest, ErrUseAttestationChallenge.CodeField)
	assert.Equal(t, "use_fresh_attestation", ErrUseFreshAttestation.ErrorField)
	assert.Equal(t, http.StatusBadRequest, ErrUseFreshAttestation.CodeField)
}

func attestationTestDeviceAuthorizeErrorWriter(t *testing.T, provider *Fosite, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()

	rw := httptest.NewRecorder()

	request, err := provider.NewRFC862DeviceAuthorizeRequest(t.Context(), r)
	require.Error(t, err)

	provider.WriteRFC8628UserAuthorizeError(t.Context(), rw, request, err)

	return rw
}

type attestationTestDPoPStrategy struct {
	DPoPStrategy

	err error
}

func (s *attestationTestDPoPStrategy) NewDPoPNonce(_ context.Context) (string, error) {
	if s.err != nil {
		return "", s.err
	}

	return "dpop-nonce", nil
}

func issueAttestationTestChallenge(t *testing.T, at time.Time, secret []byte) string {
	t.Helper()

	f := newAttestationTestFixture(t, nil, ClientAttestationDraft12)
	f.config.attestation.ChallengeEndpoint = attestationTestIssuer + "/challenge"
	f.config.Clock = attestationTestClock{now: at}

	if secret != nil {
		f.config.GlobalSecret = secret
	}

	rw := httptest.NewRecorder()

	f.provider.WriteClientAttestationChallengeResponse(t.Context(), rw, httptest.NewRequest(http.MethodPost, attestationTestIssuer+"/challenge", nil))

	require.Equal(t, http.StatusOK, rw.Code)

	var body map[string]string

	require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &body))

	return body["attestation_challenge"]
}
