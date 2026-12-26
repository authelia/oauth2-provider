// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
)

func TestHTTPNotifierPostsPing(t *testing.T) {
	var (
		method, auth, contentType, body string
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		method, auth, contentType = r.Method, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		data, _ := io.ReadAll(r.Body)
		body = string(data)

		rw.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}, BackChannelTokenDeliveryMode: "ping", BackChannelClientNotificationEndpoint: server.URL}

	notification, err := oauth2.NewBackChannelPingNotification(client, newCIBANotifierTestRequest("r1", "tok"), "x")
	require.NoError(t, err)
	assert.Equal(t, "ping", notification.Mode)
	assert.Equal(t, "c", notification.ClientID)
	assert.Equal(t, "r1", notification.RequestID)

	require.NoError(t, oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(server.Client()))).NotifyBackChannelClient(t.Context(), notification))

	assert.Equal(t, http.MethodPost, method)
	assert.Equal(t, "Bearer tok", auth)
	assert.Equal(t, "application/json", contentType)
	assert.JSONEq(t, `{"auth_req_id":"x"}`, body)
}

func TestHTTPNotifierAccepts200And204(t *testing.T) {
	testCases := []struct {
		name   string
		status int
	}{
		{"ShouldAcceptOK", http.StatusOK},
		{"ShouldAcceptNoContent", http.StatusNoContent},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				rw.WriteHeader(tc.status)
			}))
			defer server.Close()

			err := oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(server.Client()))).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
			assert.NoError(t, err)
		})
	}
}

func TestHTTPNotifierRejectsOtherStatuses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	err := oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(server.Client()))).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "418")
}

func TestHTTPNotifierRefusesRedirect(t *testing.T) {
	var hits atomic.Int32

	target := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer target.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, target.URL, http.StatusFound)
	}))
	defer server.Close()

	err := oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(server.Client()))).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "302")
	assert.Equal(t, int32(0), hits.Load())
}

func TestHTTPNotifierRefusesSpecialUseAddress(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	err := oauth2.NewHTTPBackChannelNotifier(nil).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrSpecialUseAddress)
}

func TestHTTPNotifierRejectsHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		t.Error("the notifier must not contact an http endpoint")
	}))
	defer server.Close()

	err := oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(server.Client()))).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
	require.Error(t, err)
}

func TestPushErrorNotificationBody(t *testing.T) {
	client := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}, BackChannelTokenDeliveryMode: "push", BackChannelClientNotificationEndpoint: "https://client.example.com/cb"}

	notification, err := oauth2.NewBackChannelPushErrorNotification(client, newCIBANotifierTestRequest("r1", "tok"), "x", oauth2.ErrAccessDenied.WithHint(`said "no"`))
	require.NoError(t, err)
	assert.Equal(t, "push", notification.Mode)

	members := map[string]string{}
	require.NoError(t, json.Unmarshal(notification.Body, &members))

	assert.Equal(t, "x", members["auth_req_id"])
	assert.Equal(t, "access_denied", members["error"])
	assert.NotContains(t, members["error_description"], `"`)
	assert.True(t, strings.Contains(members["error_description"], "no"))

	notification, err = oauth2.NewBackChannelPushErrorNotification(client, newCIBANotifierTestRequest("r1", "tok"), "x", &oauth2.RFC6749Error{ErrorField: "transaction_failed"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"auth_req_id":"x","error":"transaction_failed"}`, string(notification.Body))
}

func TestBackChannelNotificationBuildersRequireEndpointAndToken(t *testing.T) {
	good := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}, BackChannelClientNotificationEndpoint: "https://client.example.com/cb"}
	noEndpoint := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}}

	testCases := []struct {
		name   string
		client *oauth2.DefaultCIBAClient
		token  string
	}{
		{"ShouldRequireAnEndpoint", noEndpoint, "tok"},
		{"ShouldRequireAToken", good, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := oauth2.NewBackChannelPingNotification(tc.client, newCIBANotifierTestRequest("r", tc.token), "x")
			assert.Error(t, err)

			_, err = oauth2.NewBackChannelPushErrorNotification(tc.client, newCIBANotifierTestRequest("r", tc.token), "x", oauth2.ErrAccessDenied)
			assert.Error(t, err)
		})
	}

	t.Run("ShouldRequireAnAuthRequestIDToPing", func(t *testing.T) {
		_, err := oauth2.NewBackChannelPingNotification(good, newCIBANotifierTestRequest("r", "tok"), "")
		assert.Error(t, err)
	})

	t.Run("ShouldRequireAnErrorToPushAnError", func(t *testing.T) {
		_, err := oauth2.NewBackChannelPushErrorNotification(good, newCIBANotifierTestRequest("r", "tok"), "x", nil)
		assert.Error(t, err)
	})
}

func TestBackChannelNotificationBuildersRequireAnHTTPSEndpoint(t *testing.T) {
	testCases := []struct {
		name     string
		endpoint string
	}{
		{"ShouldRejectHTTP", "http://client.example.com/cb"},
		{"ShouldRejectARelativeURL", "/cb"},
		{"ShouldRejectAnHTTPSURLWithoutAHost", "https:///cb"},
		{"ShouldRejectAnUnparsableURL", "https://client.example.com/%zz"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}, BackChannelClientNotificationEndpoint: tc.endpoint}

			_, err := oauth2.NewBackChannelPingNotification(client, newCIBANotifierTestRequest("r", "tok"), "x")
			assert.EqualError(t, err, "the client backchannel_client_notification_endpoint is not an absolute https URL")

			_, err = oauth2.NewBackChannelPushErrorNotification(client, newCIBANotifierTestRequest("r", "tok"), "x", oauth2.ErrAccessDenied)
			assert.EqualError(t, err, "the client backchannel_client_notification_endpoint is not an absolute https URL")
		})
	}
}

func TestConfigGetBackChannelNotifier(t *testing.T) {
	config := &oauth2.Config{}
	ctx := t.Context()

	def := config.GetBackChannelNotifier(ctx)
	require.NotNil(t, def)
	assert.IsType(t, &oauth2.HTTPBackChannelNotifier{}, def)
	assert.Same(t, def, config.GetBackChannelNotifier(ctx))

	custom := oauth2.NewHTTPBackChannelNotifier(resilient.New(resilient.WithHTTPClient(http.DefaultClient)))
	assert.Same(t, custom, (&oauth2.Config{BackChannelNotifier: custom}).GetBackChannelNotifier(ctx))
}

func TestHTTPNotifierDefaultClientPermitsOnlyBCP195CipherSuites(t *testing.T) {
	hello := make(chan *tls.ClientHelloInfo, 1)

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		hello <- info

		return nil, errors.New("only the ClientHello is needed")
	}}
	server.StartTLS()

	defer server.Close()

	// The guard is replaced by one which permits the server. The TLS settings are kept.
	client := oauth2.NewHTTPBackChannelNotifier(nil).Client.Clone(resilient.WithSSRFGuard(resilient.WithSSRFAllow(netip.MustParsePrefix("127.0.0.0/8"))))

	_, err := client.Get(server.URL) //nolint:bodyclose
	require.Error(t, err)

	info := <-hello

	assert.ElementsMatch(t, []uint16{tls.VersionTLS13, tls.VersionTLS12}, info.SupportedVersions)

	// The TLS 1.3 cipher suites are not configurable, and every one of them is permitted.
	suites := slices.DeleteFunc(slices.Clone(info.CipherSuites), func(suite uint16) bool { return suite>>8 == 0x13 })

	assert.ElementsMatch(t, []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}, suites)
}

func TestHTTPNotifierZeroValueRefusesSpecialUseAddress(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	err := (&oauth2.HTTPBackChannelNotifier{}).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrSpecialUseAddress)
}

func TestPushErrorNotificationRejectsUnpermittedErrors(t *testing.T) {
	client := &oauth2.DefaultCIBAClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}, BackChannelTokenDeliveryMode: "push", BackChannelClientNotificationEndpoint: "https://client.example.com/cb"}

	testCases := []struct {
		name      string
		have      *oauth2.RFC6749Error
		permitted bool
	}{
		{"ShouldPermitAccessDenied", oauth2.ErrAccessDenied, true},
		{"ShouldPermitExpiredToken", oauth2.ErrDeviceExpiredToken, true},
		{"ShouldPermitTransactionFailed", oauth2.ErrTransactionFailed, true},
		{"ShouldRejectInvalidRequest", oauth2.ErrInvalidRequest, false},
		{"ShouldRejectServerError", oauth2.ErrServerError, false},
		{"ShouldRejectAuthorizationPending", oauth2.ErrAuthorizationPending, false},
		{"ShouldRejectAnEmptyError", &oauth2.RFC6749Error{ErrorField: ""}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := oauth2.NewBackChannelPushErrorNotification(client, newCIBANotifierTestRequest("r", "tok"), "x", tc.have)

			if tc.permitted {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func newCIBANotifierTestRequest(id, token string) *oauth2.BackChannelAuthenticationRequest {
	request := oauth2.NewBackChannelAuthenticationRequest()
	request.SetID(id)
	request.ClientNotificationToken = token

	return request
}

func TestHTTPNotifierAcceptsAResponseOverTheBodyLimitOfTheClient(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("the notification is accepted"))
	}))
	defer server.Close()

	client := resilient.New(resilient.WithHTTPClient(server.Client()), resilient.WithMaxResponseBodySize(4))

	err := oauth2.NewHTTPBackChannelNotifier(client).NotifyBackChannelClient(t.Context(), &oauth2.BackChannelNotification{Endpoint: server.URL, BearerToken: "t", Body: json.RawMessage(`{}`)})

	assert.NoError(t, err)
	assert.Equal(t, int64(4), client.MaxResponseBodySize)
}
