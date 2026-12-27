// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/httpguard"
	"authelia.com/provider/oauth2/x/errorsx"
)

// SendBackChannelLogout delivers a Logout Token to each of the supplied clients, as per OpenID Connect
// Back-Channel Logout 1.0.
//
// The caller supplies the clients: this library does not track which clients participated in a session, and
// does not end any session. A result is returned for every client supplied, in the order supplied.
//
// Delivery is best effort. A Relying Party that is unreachable or that rejects the Logout Token is reported in
// its own result and never fails the call, so one broken Relying Party cannot prevent the others being
// notified. Only whole-operation failures are returned as err.
//
// Deliveries run concurrently, up to the configured concurrency limit. Each supplied Client and the requester's
// Extra map are read concurrently from the delivery goroutines, and so must be safe for concurrent reads.
//
// See: https://openid.net/specs/openid-connect-backchannel-1_0.html
func (f *Fosite) SendBackChannelLogout(ctx context.Context, requester BackChannelLogoutRequester) (results []BackChannelLogoutResult, err error) {
	subject, sid := requester.GetSubject(), requester.GetSessionID()

	// A Logout Token MUST contain either a 'sub' or a 'sid' claim, and MAY contain both.
	if subject == "" && sid == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("A Logout Token must contain either the 'sub' or the 'sid' claim."))
	}

	clients := requester.GetClients()

	// A session in which no client participates is an ordinary outcome, not an error.
	if len(clients) == 0 {
		return []BackChannelLogoutResult{}, nil
	}

	strategy := f.Config.GetBackChannelLogoutTokenStrategy(ctx)

	if strategy == nil {
		return nil, errorsx.WithStack(ErrServerError.WithDebug("Failed to send the Back-Channel Logout requests because the Back-Channel Logout token strategy is not configured."))
	}

	extra := requester.GetExtra()

	concurrency := f.Config.GetBackChannelLogoutConcurrency(ctx)

	if concurrency <= 0 {
		concurrency = 1
	}

	results = make([]BackChannelLogoutResult, len(clients))

	// Constructed once, outside the delivery loop, so every delivery shares a transport and connection pool.
	senders := newBackChannelLogoutHTTPClients(ctx, f.Config)

	var wg sync.WaitGroup

	// ASVS v5.0.0-15.2.2, v5.0.0-15.4.4: The number of concurrent logout requests is bounded.
	sem := make(chan struct{}, concurrency)

	for i, c := range clients {
		wg.Go(func() {
			sem <- struct{}{}

			defer func() { <-sem }()

			// Each goroutine writes its own index, so no synchronization of results is required and the order
			// always matches the order the clients were supplied in.
			results[i] = f.sendBackChannelLogout(ctx, strategy, senders, c, subject, sid, extra)
		})
	}

	wg.Wait()

	return results, nil
}

type backChannelLogoutHTTPClients struct {
	ordinary, document, federation *resilient.Client
	ordinaryErr, federationErr     error
}

func newBackChannelLogoutHTTPClients(ctx context.Context, config Configurator) (clients *backChannelLogoutHTTPClients) {
	clients = &backChannelLogoutHTTPClients{}

	var (
		hc  *resilient.Client
		err error
	)

	// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: The client refuses special-use addresses so that a registered URI can not reach
	// internal services, unless DisableSpecialUseAddressGuard is set, which is not the default.
	if hc, err = SpecialUseAddressGuardHTTPClient(ctx, config, config.GetHTTPClient(ctx)); err != nil {
		clients.ordinaryErr = errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugError(err))
	} else {
		clients.ordinary = backChannelLogoutHTTPClient(hc)
	}

	if provider, ok := config.(ClientIDMetadataDocumentConfigProvider); ok {
		if hc = provider.GetClientIDMetadataDocumentHTTPClient(ctx); hc != nil {
			clients.document = backChannelLogoutHTTPClient(hc)
		}
	}

	if hc, clients.federationErr = openIDFederationHTTPClient(ctx, config); clients.federationErr == nil {
		clients.federation = backChannelLogoutHTTPClient(hc)
	}

	return clients
}

func (c *backChannelLogoutHTTPClients) forClient(ctx context.Context, config Configurator, client Client) (hc *resilient.Client, err error) {
	switch {
	case isClientIDMetadataDocumentFetchClient(ctx, config, client):
		// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7
		if c.document == nil {
			return nil, errorsx.WithStack(ErrServerError.WithDebug("The client was resolved from a Client ID Metadata Document but no HTTP client is configured to fetch the URLs of such a client."))
		}

		return c.document, nil
	case isOpenIDFederationFetchClient(ctx, config, client):
		return c.federation, c.federationErr
	default:
		return c.ordinary, c.ordinaryErr
	}
}

func (f *Fosite) sendBackChannelLogout(ctx context.Context, strategy BackChannelLogoutTokenStrategy, senders *backChannelLogoutHTTPClients, client Client, subject, sid string, extra map[string]any) (result BackChannelLogoutResult) {
	result.ClientID = client.GetID()

	uri, reason := backChannelLogoutURI(client, sid)

	if reason != "" {
		result.Skipped, result.Reason = true, reason

		return result
	}

	var (
		httpClient *resilient.Client
		token      string
		err        error
	)

	// A client to which nothing is sent is skipped whether or not there is an HTTP client for it.
	if httpClient, err = senders.forClient(ctx, f.Config, client); err != nil {
		result.Err = err

		return result
	}

	lifespan := f.Config.GetBackChannelLogoutLifespan(ctx)

	if custom := GetEffectiveLifespan(client, "", LogoutToken, lifespan); custom > 0 {
		lifespan = custom
	}

	// The audience names only this client, so each Relying Party receives a token with its own 'jti'.
	// ASVS v5.0.0-9.2.4: The audience of the Logout Token is only the client it is sent to, so another client can not
	// accept it.
	if token, err = strategy.GenerateBackChannelLogoutToken(ctx, client, lifespan, subject, sid, []string{client.GetID()}, extra); err != nil {
		result.Err = errorsx.WithStack(ErrServerError.WithHint("Failed to generate the Logout Token.").WithWrap(err).WithDebugError(err))

		return result
	}

	result.Status, result.Err = postBackChannelLogout(ctx, httpClient, uri, token)

	return result
}

func postBackChannelLogout(ctx context.Context, client *resilient.Client, uri, token string) (status int, err error) {
	// ASVS v5.0.0-14.2.1: The Logout Token is sent in the body and not in the URL.
	body := url.Values{consts.FormParameterLogoutToken: []string{token}}

	// ASVS v5.0.0-15.2.2: A slow Relying Party can not hold the request open beyond the timeout.
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	var request *http.Request

	// MISS ASVS v5.0.0-12.2.1: TLS must be used for every external connection. The scheme of a statically registered
	// 'backchannel_logout_uri' is not checked, so the Logout Token can be sent over http. Only dynamic client
	// registration requires https.
	if request, err = http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(body.Encode())); err != nil {
		return 0, errorsx.WithStack(ErrServerError.WithHint("Failed to create the Back-Channel Logout request.").WithWrap(err).WithDebugError(err))
	}

	request.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

	var response *http.Response

	response, err = client.Do(request)

	// A CheckRetry which refuses a response returns it with the error, and its body is still open.
	if response != nil {
		defer response.Body.Close()
	}

	if err != nil {
		return 0, errorsx.WithStack(ErrServerError.WithHint("Failed to perform the Back-Channel Logout request.").WithWrap(err).WithDebugError(err))
	}

	// Drain a bounded amount of the body so the connection can be reused; the content is not used.
	// ASVS v5.0.0-15.2.2: Only a bounded part of the response is read.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, backChannelLogoutResponseBodyLimit))

	// The specification requires 200 on success and 400 on failure, and warns that some frameworks substitute
	// 204 for 200 when the body is empty. Nothing else is sanctioned, so nothing else is treated as success.
	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return response.StatusCode, nil
	default:
		return response.StatusCode, errorsx.WithStack(ErrServerError.WithHintf("The Relying Party responded with status code '%d', expected '200' or '204'.", response.StatusCode))
	}
}

// backChannelLogoutHTTPClient returns a client configured like base, except that it always returns the final
// response and error once retries are exhausted, so the Relying Party's actual status code can be reported, and
// never follows redirects, so the Logout Token is only ever sent to the registered URI.
//
// A Logout Token is sent again after a failure although the method is not idempotent, as a second one for the same
// session has no effect. Neither the logger nor the log hooks of base see the request, as whoever has the Logout Token
// can end the session with it. The limit which base has for the body of a response does not apply, as only the status
// code and a bounded part of the body are read, and a response which is larger would otherwise be reported without the
// status code of the Relying Party. base is shared, so it is copied and never mutated.
func backChannelLogoutHTTPClient(base *resilient.Client) (client *resilient.Client) {
	// ASVS v5.0.0-16.2.5: The Logout Token is a credential, so the request is not given to the logger or the log hooks
	// of the client.
	client = httpguard.Unlogged(base.Clone(
		// ASVS v5.0.0-15.3.2: Redirects are not followed, so the token is only sent to the registered URI.
		resilient.WithoutRedirects(),
		resilient.WithErrorHandler(resilient.PassthroughErrorHandler),
		resilient.WithRetryNonIdempotent(true),
	))

	client.MaxResponseBodySize = 0

	return client
}
