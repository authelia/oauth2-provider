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

	"github.com/hashicorp/go-retryablehttp"

	"authelia.com/provider/oauth2/internal/consts"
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
	ordinary, document, federation *retryablehttp.Client
	ordinaryErr, federationErr     error
}

func newBackChannelLogoutHTTPClients(ctx context.Context, config Configurator) (clients *backChannelLogoutHTTPClients) {
	clients = &backChannelLogoutHTTPClients{}

	var (
		hc  *retryablehttp.Client
		err error
	)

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

func (c *backChannelLogoutHTTPClients) forClient(ctx context.Context, config Configurator, client Client) (hc *retryablehttp.Client, err error) {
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
		httpClient *retryablehttp.Client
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
	if token, err = strategy.GenerateBackChannelLogoutToken(ctx, client, lifespan, subject, sid, []string{client.GetID()}, extra); err != nil {
		result.Err = errorsx.WithStack(ErrServerError.WithHint("Failed to generate the Logout Token.").WithWrap(err).WithDebugError(err))

		return result
	}

	result.Status, result.Err = postBackChannelLogout(ctx, httpClient, uri, token)

	return result
}

func postBackChannelLogout(ctx context.Context, client *retryablehttp.Client, uri, token string) (status int, err error) {
	body := url.Values{consts.FormParameterLogoutToken: []string{token}}

	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	var request *retryablehttp.Request

	if request, err = retryablehttp.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(body.Encode())); err != nil {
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
// Both base and base.HTTPClient are shared, so they are copied and never mutated.
func backChannelLogoutHTTPClient(base *retryablehttp.Client) (client *retryablehttp.Client) {
	httpClient := &http.Client{}

	if base.HTTPClient != nil {
		copied := *base.HTTPClient
		httpClient = &copied
	}

	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &retryablehttp.Client{
		HTTPClient:      httpClient,
		Logger:          base.Logger,
		RetryWaitMin:    base.RetryWaitMin,
		RetryWaitMax:    base.RetryWaitMax,
		RetryMax:        base.RetryMax,
		RequestLogHook:  base.RequestLogHook,
		ResponseLogHook: base.ResponseLogHook,
		CheckRetry:      checkRetryOrDefault(base.CheckRetry),
		Backoff:         boundedBackoff(base.Backoff),
		PrepareRetry:    base.PrepareRetry,
		ErrorHandler:    retryablehttp.PassthroughErrorHandler,
	}
}
