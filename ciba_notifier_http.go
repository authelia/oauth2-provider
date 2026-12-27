// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/internal/reflection"
	"authelia.com/provider/oauth2/token/jwt"
)

// HTTPBackChannelNotifier is a BackChannelNotifier which POSTs the notification to the client. It never follows a
// redirect and treats a 3xx response as a failure. It must not be copied after first use.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.2
type HTTPBackChannelNotifier struct {
	// Client is the HTTP client used for delivery to every client except one of OpenID Federation, including to a
	// client which was not registered by the operator, so it must refuse to connect to a special-use address.
	//
	// It is never used as it is for a client of OpenID Federation, see Config. When Config is nil, a client which
	// implements OpenIDFederationClient is delivered to with a copy of it which is guarded without exception, see
	// GuardHTTPClient, and not at all when it can not be guarded.
	Client *resilient.Client

	// Config is read for each delivery. A client of OpenID Federation is delivered to with the HTTP client of
	// OpenIDFederationConfigProvider, whose TLS settings apply, whether or not Client is set, and not at all without
	// one. Such a client implements OpenIDFederationClient, or has an Entity Identifier as described there; when the
	// notification carries no Client, its ClientID decides. Set Config as well as Client when OpenID Federation is
	// configured, as without it a client which has only its identifier is not recognized.
	//
	// When Client is nil, the special-use address guard settings of SpecialUseAddressGuardProvider apply to every other
	// client, as at every other location a client supplies, except that the notification endpoint of a client resolved
	// from a Client ID Metadata Document is always guarded without exception. When Config is nil too the guard applies
	// without exception to every client.
	Config any

	once sync.Once
	base *resilient.Client
}

// NewHTTPBackChannelNotifier returns an HTTPBackChannelNotifier. When client is nil the notifier uses the guarded
// client of NewSpecialUseAddressGuardedHTTPClient with TLS 1.2 as the minimum version and only the TLS 1.2 cipher
// suites BCP 195 recommends, which refuses special-use addresses. A supplied client is used as is, except that it
// makes one attempt, never follows redirects, has no cookies, does not log the request and is not used as is for a
// client of OpenID Federation. Set Config of the returned notifier when OpenID Federation is configured.
//
// See: https://www.rfc-editor.org/rfc/rfc9325#section-4.2
// See: https://openid.github.io/fapi/fapi-ciba.html#section-5.6
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.2.1
func NewHTTPBackChannelNotifier(client *resilient.Client) (notifier *HTTPBackChannelNotifier) {
	if client == nil {
		// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The default client refuses special-use addresses so that a registered
		// endpoint can not reach internal services.
		client = (&httpguard.Guard{}).NewHTTPClient(newBackChannelTLSConfig())
	}

	return &HTTPBackChannelNotifier{Client: client}
}

func (n *HTTPBackChannelNotifier) deliveryClient(ctx context.Context, notification *BackChannelNotification) (client *resilient.Client, err error) {
	n.once.Do(func() {
		if n.base == nil {
			n.base = newBackChannelBaseHTTPClient()
		}
	})

	var hc *resilient.Client

	recipient, configured := backChannelNotificationClient(notification), !reflection.IsNil(n.Config)

	document := configured && isClientIDMetadataDocumentFetchClient(ctx, n.Config, recipient)

	switch {
	case configured && !document && isOpenIDFederationFetchClient(ctx, n.Config, recipient):
		hc, err = openIDFederationHTTPClient(ctx, n.Config)

		return boundedBackChannelHTTPClient(hc, err)
	case n.Client != nil && jwt.OpenIDFederationRegistrationType(recipient) != "":
		hc, err = guardedHTTPClient(n.Client, nil)

		return boundedBackChannelHTTPClient(hc, err)
	case n.Client != nil:
		return n.Client, nil
	case !configured, document:
		// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The guard is always applied without exceptions for the endpoint of a Client
		// ID Metadata Document client, as anyone can choose it.
		hc, err = guardedHTTPClient(n.base, nil)
	default:
		// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The client refuses special-use addresses unless
		// DisableSpecialUseAddressGuard is set, which is not the default.
		hc, err = SpecialUseAddressGuardHTTPClient(ctx, n.Config, n.base)
	}

	return hc, err
}

func boundedBackChannelHTTPClient(hc *resilient.Client, failure error) (client *resilient.Client, err error) {
	if failure != nil {
		return nil, failure
	}

	bounded := hc.Clone()

	// The default of the client is for a call of any kind, and is not a choice of the application.
	// ASVS v5.0.0-15.2.2: A notification has a timeout even when the application did not choose one.
	if hc.HTTPClient.Timeout <= 0 && (hc.Timeout <= 0 || hc.Timeout >= resilient.DefaultTimeout) {
		bounded.Timeout = FetchTimeout
	}

	return bounded, nil
}

func backChannelNotificationClient(notification *BackChannelNotification) (client any) {
	if !reflection.IsNil(notification.Client) {
		return notification.Client
	}

	return &DefaultClient{ID: notification.ClientID}
}

func newBackChannelBaseHTTPClient() (client *resilient.Client) {
	return httpguard.NewBackChannelHTTPClient(newBackChannelTLSConfig())
}

func newBackChannelTLSConfig() *tls.Config {
	return &tls.Config{
		// ASVS v5.0.0-12.1.1: TLS 1.2 is the minimum version and TLS 1.3 is preferred.
		MinVersion: tls.VersionTLS12,
		// ASVS v5.0.0-12.1.2: Only cipher suites with forward secrecy and authenticated encryption are enabled for TLS
		// 1.2.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

// NotifyBackChannelClient implements BackChannelNotifier. The endpoint must be https; 200 and 204 are success, the
// body of the response is ignored, and any other status is an error.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.2
func (n *HTTPBackChannelNotifier) NotifyBackChannelClient(ctx context.Context, notification *BackChannelNotification) (err error) {
	if notification == nil {
		return errors.New("the notification is nil")
	}

	// ASVS v5.0.0-12.2.1, v5.0.0-1.2.2: The endpoint must be an https URL with a host.
	if u, perr := url.Parse(notification.Endpoint); perr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("the notification endpoint must be an https URL")
	}

	var req *http.Request

	if req, err = http.NewRequestWithContext(ctx, http.MethodPost, notification.Endpoint, bytes.NewReader(notification.Body)); err != nil {
		return fmt.Errorf("could not create the notification request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+notification.BearerToken)

	var client *resilient.Client

	if client, err = n.deliveryClient(ctx, notification); err != nil {
		return fmt.Errorf("could not deliver the notification: %w", err)
	}

	var resp *http.Response

	// ASVS v5.0.0-16.2.5: The request has a bearer token and possibly tokens, so it is not given to the logger or the
	// log hooks of the client.
	if resp, err = secretHTTPClient(client).Do(req); err != nil {
		return fmt.Errorf("could not deliver the notification: %w", err)
	}

	defer resp.Body.Close()

	// ASVS v5.0.0-15.2.2: Only a bounded part of the response is read.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusNoContent:
		return nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fmt.Errorf("the notification endpoint responded with the redirect status %d, which is not followed", resp.StatusCode)
	default:
		return fmt.Errorf("the notification endpoint responded with the status %d", resp.StatusCode)
	}
}
