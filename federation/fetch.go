// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/oauth2/internal/httpguard"
)

// Fetcher obtains the Entity Statements which an Entity publishes. A statement which it returns is not validated. An
// ErrNotFound says that the statement is not published: only it makes a ChainResolver answer that a subject publishes
// no Entity Configuration. An ErrTemporarilyUnavailable is every failure which does not say whether the statement is
// published, which includes a request that the Entity refused, and a ChainResolver which finds no Trust Chain after
// one answers with an ErrTemporarilyUnavailable. Every other error is final for the statement.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
type Fetcher interface {
	// EntityConfiguration returns the Entity Configuration which is published for the Entity Identifier.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-9
	EntityConfiguration(ctx context.Context, id string) (compact string, err error)

	// SubordinateStatement returns the Subordinate Statement about the subject which the fetch endpoint of the issuer
	// serves. The issuer is the Entity Identifier of the Entity which publishes the endpoint.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
	SubordinateStatement(ctx context.Context, issuer, endpoint, subject string) (compact string, err error)
}

// HTTPFetcher is a Fetcher which makes one HTTP GET request for each statement. Only a URL which uses the https
// scheme, has a host which is ASCII without percent-encoding, has no port or a port from 1 to 65535, and has no
// userinfo or fragment component is requested. A fetch endpoint is requested only when its query component is encoded
// and has no parameter 'sub'. A redirect is not followed, the retry settings of the Client are not used, so that a
// call is never more than one request, and no cookie is stored or sent. The Client is not modified. The response is a
// statement only with the status code 200 and the content type 'application/entity-statement+jwt'. The status codes
// 404 and 410 are an ErrNotFound, as are a status code below 400 other than 200 and another content type. Every other
// status code of 400 or more, which includes 400, 401 and 403, a request which fails and a response which is not read
// within the Timeout are an ErrTemporarilyUnavailable: such a response does not say that the statement is not
// published, and the error is then also a refusal which is final. A body which is larger than MaxBodyBytes, which is
// counted after any content coding which the Client removes, is an ErrInvalidTrustChain, and a URL which is refused
// is an ErrInvalidRequest. A context which ends is returned as its own error, without an error code. A response body
// is read only from a response which is a statement, and no error has a description with text of the response.
//
// The requests are made to hosts which the Entities of a federation choose. The Client MUST refuse to connect to a
// special-use address after name resolution, as those of package addressguard do. One which evidently can not is an
// ErrServerError. A host which is an IP address literal is requested when the Client connects to it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
type HTTPFetcher struct {
	// Client is the HTTP client, which is required and has an HTTPClient. Its transport, its timeout and its hooks
	// are used, and its cookie jar is not.
	//
	// A cache which it has from resilient.WithETagCache is used. With resilient.WithFreshness the cache answers from a
	// response it stored, without a request, for as long as the headers of that response permit: a statement which was
	// replaced, such as one with other keys, is then seen only afterwards, also when it is fetched again for a key
	// identifier which is not known, and a statement which is expired is returned until then.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Client *resilient.Client

	// Timeout is the time which a request and the reading of its response is permitted to take. The default is
	// DefaultFetchTimeout.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	Timeout time.Duration

	// MaxBodyBytes is the size of the largest response body which is accepted. The default is DefaultMaxBodyBytes. A
	// statement which is larger than Options.MaxStatementBytes is refused when it is parsed.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
	MaxBodyBytes int64
}

// EntityConfiguration returns the response of the HTTP GET request to the Entity Identifier without one trailing "/"
// followed by WellKnownPath.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.1
func (f *HTTPFetcher) EntityConfiguration(ctx context.Context, id string) (compact string, err error) {
	var location string

	if location, err = ConfigurationURL(id); err != nil {
		return "", err
	}

	return f.get(ctx, location)
}

// SubordinateStatement returns the response of the HTTP GET request to the fetch endpoint with the query parameter
// 'sub', which follows the query component of the endpoint when it has one. The issuer is an Entity Identifier, and
// is not sent: the request is not authenticated.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
func (f *HTTPFetcher) SubordinateStatement(ctx context.Context, issuer, endpoint, subject string) (compact string, err error) {
	var u *url.URL

	if err = ValidateEntityIdentifier(issuer); err != nil {
		return "", err
	}

	if u, err = parseEndpoint(endpoint, fetchParameters); err != nil {
		return "", err
	}

	if err = ValidateEntityIdentifier(subject); err != nil {
		return "", err
	}

	if u.RawQuery != "" {
		u.RawQuery += "&"
	}

	// ASVS v5.0.0-1.2.2: Untrusted data is encoded for its context when a URL is built. The subject is URL encoded.
	u.RawQuery += claimSubject + "=" + url.QueryEscape(subject)

	return f.get(ctx, u.String())
}

// ValidateEndpoint returns an ErrInvalidRequest unless the endpoint is a URL which the 'federation_entity' metadata
// parameter with the name, such as MetadataFetchEndpoint, is permitted to have: one which uses the https scheme and has
// no fragment component, and which is permitted a port, a path and a query component. A name which is not that of
// the metadata parameter of a federation endpoint is an ErrServerError.
//
// This package also refuses every endpoint which an HTTPFetcher and an EndpointClient do not request: one without a
// host component, one which an Entity Identifier is refused for other than its query component, and one with a query
// component which is not encoded or which has a parameter of the request to the endpoint or of client authentication.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
func ValidateEndpoint(name, endpoint string) (err error) {
	parameters, ok := endpointParameters[name]
	if !ok {
		return ErrServerError.WithCause(fmt.Errorf("federation: the metadata parameter %s is not that of a federation endpoint", quoteName(name)))
	}

	_, err = parseEndpoint(endpoint, append(slices.Clone(parameters), parameterClientAssertion, parameterClientAssertionType))

	return err
}

func parseEndpoint(endpoint string, parameters []string) (u *url.URL, err error) {
	if u, err = url.Parse(endpoint); err != nil {
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint is not a URL.").WithCause(err)
	}

	switch {
	// ASVS v5.0.0-12.3.1, v5.0.0-1.2.2: Outbound connections are encrypted, and only safe URL schemes are permitted. An
	// endpoint which does not use https is never requested.
	case u.Scheme != schemeHTTPS:
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint does not use the https scheme.")
	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs. The host is plain
	// ASCII, the port is a number in range, and userinfo and a fragment are refused.
	case u.Hostname() == "":
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has no host component.")
	case u.User != nil:
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has a userinfo component.")
	case !isPlainHost(u.Host):
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has a host component which is not ASCII without percent-encoding.")
	case !hasValidPort(u):
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has a port which is not a number from 1 to 65535.")
	case !isEndpointQuery(u.RawQuery, parameters):
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has a query component which is not encoded or has a parameter of the request.")
	case u.Fragment != "" || u.RawFragment != "" || strings.Contains(endpoint, "#"):
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint has a fragment component.")
	// ASVS v5.0.0-1.5.3: URL parsers behave consistently. A URL which is not in its serialized form is refused, as
	// another parser can read it in another way.
	case u.String() != endpoint:
		return nil, ErrInvalidRequest.WithDescription("The federation endpoint is not written in its serialized form.")
	}

	return u, nil
}

func isEndpointQuery(query string, parameters []string) (valid bool) {
	for i := range len(query) {
		if c := query[i]; c <= ' ' || c >= utf8.RuneSelf-1 {
			return false
		}
	}

	for parameter := range strings.FieldsFuncSeq(query, func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, _ := strings.Cut(parameter, "=")

		decoded, err := url.QueryUnescape(name)
		// ASVS v5.0.0-15.3.7: HTTP parameter pollution is prevented. An endpoint whose query already has a parameter of
		// the request, in any encoding, is refused.
		if err != nil || slices.Contains(parameters, decoded) {
			return false
		}

		if _, err = url.QueryUnescape(value); err != nil {
			return false
		}
	}

	return true
}

func (f *HTTPFetcher) client() (client *resilient.Client, err error) {
	if f == nil {
		return nil, ErrServerError.WithCause(errors.New("federation: the HTTP client of the fetcher is nil"))
	}

	return scopedClient(f.Client, "fetcher")
}

func scopedClient(client *resilient.Client, owner string) (scoped *resilient.Client, err error) {
	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented. A client which evidently connects to every address
	// is refused, as is one with a proxy. The refusal of special-use addresses itself is that of the client which the
	// application supplies.
	if err = httpguard.Validate(client); err != nil {
		return nil, ErrServerError.WithCause(fmt.Errorf("federation: the client of the %s is refused: %w", owner, err))
	}

	// ASVS v5.0.0-15.3.2: Outbound calls do not follow redirects. A redirect is returned as the response, and the
	// request is neither repeated nor sent with cookies.
	return httpguard.SingleAttempt(client), nil
}

func (f *HTTPFetcher) get(ctx context.Context, location string) (compact string, err error) {
	var client *resilient.Client

	if client, err = f.client(); err != nil {
		return "", err
	}

	timeout, limit := f.Timeout, f.MaxBodyBytes

	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}

	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}

	// ASVS v5.0.0-15.2.2, v5.0.0-16.5.2: The application stays available when an external resource is slow or fails.
	// The request and the reading of its response end after the timeout.
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		request  *http.Request
		response *http.Response
	)

	if request, err = newRequest(requestCtx, http.MethodGet, location, MediaTypeEntityStatement, nil); err != nil {
		return "", ErrInvalidRequest.WithDescription("The request for the Entity Statement could not be made.").WithCause(err)
	}

	if response, err = doRequest(client, request); err != nil {
		return "", fetchFailure(ctx, err)
	}

	defer response.Body.Close()

	if err = checkFetchResponse(response); err != nil {
		return "", err
	}

	var (
		body     []byte
		complete bool
	)

	if body, complete, err = readBody(requestCtx, response.Body, limit); err != nil {
		return "", fetchFailure(ctx, err)
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A statement which is larger
	// than the limit is refused and is not read further.
	if !complete {
		return "", ErrInvalidTrustChain.WithDescription("The Entity Statement is larger than is permitted.").WithCause(fmt.Errorf("federation: the response body is larger than %d bytes", limit))
	}

	return string(body), nil
}

func newRequest(ctx context.Context, method, location, accept string, form []byte) (request *http.Request, err error) {
	var body io.Reader

	if form != nil {
		body = bytes.NewReader(form)
	}

	if request, err = http.NewRequestWithContext(ctx, method, location, body); err != nil {
		return nil, err
	}

	request.Header.Set(headerAccept, accept)

	if form != nil {
		request.Header.Set(headerContentType, mediaTypeForm)
	}

	return request, nil
}

// doRequest fails for a response which arrived after the context ended: the server may have answered the end of the
// request, not the request.
func doRequest(client *resilient.Client, request *http.Request) (response *http.Response, err error) {
	if response, err = client.Do(request); err == nil {
		err = request.Context().Err()
	}

	if err != nil {
		if response != nil {
			_ = response.Body.Close()
		}

		return nil, err
	}

	return response, nil
}

// readBody fails for a body which ended after the context: the end may be that of the request, not of the content.
func readBody(ctx context.Context, body io.Reader, limit int64) (data []byte, complete bool, err error) {
	probe := limit

	// ASVS v5.0.0-1.4.2: Range validation prevents integer overflows. The limit is only increased by one when that fits
	// an int64.
	if limit < math.MaxInt64 {
		probe = limit + 1
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. No more than one byte
	// beyond the limit is read.
	if data, err = io.ReadAll(io.LimitReader(body, probe)); err == nil {
		err = ctx.Err()
	}

	if err != nil {
		return nil, false, err
	}

	if int64(len(data)) > limit {
		return nil, false, nil
	}

	return data, true, nil
}

func fetchFailure(ctx context.Context, cause error) (err error) {
	// The Client has a limit of its own, which a response can exceed before MaxBodyBytes is checked.
	if errors.Is(cause, resilient.ErrBodyTooLarge) {
		return ErrInvalidTrustChain.WithDescription("The Entity Statement is larger than is permitted.").WithCause(cause)
	}

	if ctx.Err() != nil {
		return contextError(ctx)
	}

	return ErrTemporarilyUnavailable.WithDescription("The Entity Statement could not be fetched.").WithCause(cause)
}

func contextError(ctx context.Context) (err error) {
	return fmt.Errorf("federation: the context ended before the Entity Statements were obtained: %w", ctx.Err())
}

func checkFetchResponse(response *http.Response) (err error) {
	switch status := response.StatusCode; {
	case status == http.StatusOK:
		break
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= http.StatusInternalServerError:
		return ErrTemporarilyUnavailable.WithDescription("The Entity Statement could not be fetched.").WithCause(fmt.Errorf("federation: the response has the status code %d", status))
	case status >= http.StatusBadRequest && status != http.StatusNotFound && status != http.StatusGone:
		return ErrTemporarilyUnavailable.WithDescription("The request for the Entity Statement was not accepted.").WithCause(fmt.Errorf("federation: the response has the status code %d", status))
	default:
		return ErrNotFound.WithDescription("The Entity Statement is not published.").WithCause(fmt.Errorf("federation: the response has the status code %d", status))
	}

	if mediaType, _, _ := mime.ParseMediaType(response.Header.Get(headerContentType)); mediaType != MediaTypeEntityStatement {
		return ErrNotFound.WithDescription("The Entity Statement is not published.").WithCause(fmt.Errorf("federation: the response does not have the content type '%s'", MediaTypeEntityStatement))
	}

	return nil
}
