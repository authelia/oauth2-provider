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

	"github.com/hashicorp/go-retryablehttp"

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
	Client *http.Client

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

	once     sync.Once
	base     *retryablehttp.Client
	supplied *retryablehttp.Client
}

// NewHTTPBackChannelNotifier returns an HTTPBackChannelNotifier. When client is nil the notifier uses the guarded
// client of NewSpecialUseAddressGuardedHTTPClient with TLS 1.2 as the minimum version and only the TLS 1.2 cipher
// suites BCP 195 recommends, which refuses special-use addresses. A supplied client is used as is, except that it
// never follows redirects and is not used as is for a client of OpenID Federation. Set Config of the returned notifier
// when OpenID Federation is configured.
//
// See: https://www.rfc-editor.org/rfc/rfc9325#section-4.2
// See: https://openid.github.io/fapi/fapi-ciba.html#section-5.6
// See: https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.2.1
func NewHTTPBackChannelNotifier(client *http.Client) (notifier *HTTPBackChannelNotifier) {
	if client == nil {
		client = newGuardedBackChannelHTTPClient()
	}

	return &HTTPBackChannelNotifier{Client: client}
}

func (n *HTTPBackChannelNotifier) deliveryClient(ctx context.Context, notification *BackChannelNotification) (client *http.Client, err error) {
	n.once.Do(func() {
		if n.base == nil {
			n.base = newBackChannelBaseHTTPClient()
		}

		if n.Client != nil {
			n.supplied = &retryablehttp.Client{HTTPClient: n.Client}
		}
	})

	var hc *retryablehttp.Client

	recipient, configured := backChannelNotificationClient(notification), !reflection.IsNil(n.Config)

	document := configured && isClientIDMetadataDocumentFetchClient(ctx, n.Config, recipient)

	switch {
	case configured && !document && isOpenIDFederationFetchClient(ctx, n.Config, recipient):
		hc, err = openIDFederationHTTPClient(ctx, n.Config)

		return boundedBackChannelHTTPClient(hc, err)
	case n.Client != nil && jwt.OpenIDFederationRegistrationType(recipient) != "":
		hc, err = guardedHTTPClient(n.supplied, nil)

		return boundedBackChannelHTTPClient(hc, err)
	case n.Client != nil:
		return n.Client, nil
	case !configured, document:
		hc, err = guardedHTTPClient(n.base, nil)
	default:
		hc, err = SpecialUseAddressGuardHTTPClient(ctx, n.Config, n.base)
	}

	if err != nil {
		return nil, err
	}

	return hc.HTTPClient, nil
}

func boundedBackChannelHTTPClient(hc *retryablehttp.Client, failure error) (client *http.Client, err error) {
	if failure != nil {
		return nil, failure
	}

	bounded := *hc.HTTPClient

	if bounded.Timeout <= 0 {
		bounded.Timeout = FetchTimeout
	}

	return &bounded, nil
}

func backChannelNotificationClient(notification *BackChannelNotification) (client any) {
	if !reflection.IsNil(notification.Client) {
		return notification.Client
	}

	return &DefaultClient{ID: notification.ClientID}
}

func newBackChannelBaseHTTPClient() (client *retryablehttp.Client) {
	return httpguard.NewBackChannelHTTPClient(nil, newBackChannelTLSConfig())
}

func newBackChannelTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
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

func newGuardedBackChannelHTTPClient() (client *http.Client) {
	client = NewSpecialUseAddressGuardedHTTPClient().HTTPClient

	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.TLSClientConfig = newBackChannelTLSConfig()
	}

	return client
}

// NotifyBackChannelClient implements BackChannelNotifier. The endpoint must be https; 200 and 204 are success, the
// body of the response is ignored, and any other status is an error.
//
// See: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.2
func (n *HTTPBackChannelNotifier) NotifyBackChannelClient(ctx context.Context, notification *BackChannelNotification) (err error) {
	if notification == nil {
		return errors.New("the notification is nil")
	}

	if u, perr := url.Parse(notification.Endpoint); perr != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("the notification endpoint must be an https URL")
	}

	var req *http.Request

	if req, err = http.NewRequestWithContext(ctx, http.MethodPost, notification.Endpoint, bytes.NewReader(notification.Body)); err != nil {
		return fmt.Errorf("could not create the notification request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+notification.BearerToken)

	var base *http.Client

	if base, err = n.deliveryClient(ctx, notification); err != nil {
		return fmt.Errorf("could not deliver the notification: %w", err)
	}

	client := *base

	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var resp *http.Response

	if resp, err = client.Do(req); err != nil {
		return fmt.Errorf("could not deliver the notification: %w", err)
	}

	defer resp.Body.Close()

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
