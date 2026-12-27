// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/statuslist"
)

// WriteStatusListResponse answers a GET to the Status List endpoint with the Status List Token of the list named by
// the last path segment, as 'application/statuslist+jwt'. It answers 404 for an unknown list or when status lists are
// not configured, 405 for another method, 406 when the Accept header excludes the media type, and 501 to the 'time'
// parameter. The token response sets no Cache-Control, since the 'exp' and 'ttl' claims govern caching; error
// responses carry 'Cache-Control: no-store'.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.1
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.2
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.4
func (f *Fosite) WriteStatusListResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request) {
	status, storage, err := f.credentialStatus(ctx)

	switch {
	case err != nil:
		f.writeErrorJSONRFC(ctx, rw, ErrorToRFC6749Error(err))

		return
	case status == nil:
		f.writeErrorJSONRFC(ctx, rw, errCredentialStatusNotFound("The Status List endpoint is not available.", ErrNotFound))

		return
	// ASVS v5.0.0-4.1.4: Only the supported HTTP method may be used.
	case r.Method != http.MethodGet:
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHint("The HTTP method must be 'GET'.").WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodGet))

		return
	case r.URL.Query().Has(statusListParameterTime):
		// Token Status List Section 8.4.
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHint("Historical resolution is not supported.").WithCode(http.StatusNotImplemented))

		return
	case !acceptsStatusListToken(r.Header.Values(consts.HeaderAccept)):
		// Token Status List Section 8.2.
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHintf("The Accept header must permit '%s'.", statuslist.MediaType).WithCode(http.StatusNotAcceptable))

		return
	}

	id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]

	if id == "" {
		f.writeErrorJSONRFC(ctx, rw, errCredentialStatusNotFound("The Status List is unknown.", ErrNotFound))

		return
	}

	list, err := storage.GetCredentialStatusList(ctx, id)

	switch {
	case errors.Is(err, ErrNotFound):
		f.writeErrorJSONRFC(ctx, rw, errCredentialStatusNotFound("The Status List is unknown.", err))

		return
	case err != nil:
		f.writeErrorJSONRFC(ctx, rw, ErrServerError.WithWrap(err).WithDebug("The Status List could not be loaded."))

		return
	}

	compact, err := f.credentialStatusListToken(ctx, status, list)
	if err != nil {
		f.writeErrorJSONRFC(ctx, rw, ErrServerError.WithWrap(err).WithDebug("The Status List Token could not be signed."))

		return
	}

	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, statuslist.MediaType)
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write([]byte(compact)) //nolint:gosec // G705: a compact JWS served as application/statuslist+jwt.
}

// WriteStatusListAggregationResponse answers a GET to the Status List Aggregation endpoint with the URI of every list
// as 'application/json'. It answers 404 when the endpoint is not configured and 405 for another method.
//
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-9.3
func (f *Fosite) WriteStatusListAggregationResponse(ctx context.Context, rw http.ResponseWriter, r *http.Request) {
	status, storage, err := f.credentialStatus(ctx)

	switch {
	case err != nil:
		f.writeErrorJSONRFC(ctx, rw, ErrorToRFC6749Error(err))

		return
	case status == nil || status.AggregationEndpoint == "":
		f.writeErrorJSONRFC(ctx, rw, errCredentialStatusNotFound("The Status List Aggregation endpoint is not available.", ErrNotFound))

		return
	// ASVS v5.0.0-4.1.4: Only the supported HTTP method may be used.
	case r.Method != http.MethodGet:
		f.writeErrorJSONRFC(ctx, rw, ErrInvalidRequest.WithHint("The HTTP method must be 'GET'.").WithCode(http.StatusMethodNotAllowed).withAllow(http.MethodGet))

		return
	}

	ids, err := storage.GetCredentialStatusLists(ctx)
	if err != nil {
		f.writeErrorJSONRFC(ctx, rw, ErrServerError.WithWrap(err).WithDebug("The Status Lists could not be loaded."))

		return
	}

	aggregation := &credentialStatusAggregation{StatusLists: make([]string, len(ids))}

	for i, id := range ids {
		aggregation.StatusLists[i] = credentialStatusListURI(status.Endpoint, id)
	}

	slices.Sort(aggregation.StatusLists)

	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, consts.ContentTypeApplicationJSON)

	f.writeJSON(ctx, rw, http.StatusOK, aggregation)
}

// credentialStatusAggregation is the Status List Aggregation. Token Status List Section 9.3.
type credentialStatusAggregation struct {
	StatusLists []string `json:"status_lists"`
}

// credentialStatusListToken returns the Status List Token of a list, from the cache while the list version is
// unchanged, the token is younger than TokenTTL and it has not expired. Token Status List Section 5.1 and
// Section 13.7.
func (f *Fosite) credentialStatusListToken(ctx context.Context, status *CredentialStatusConfig, list *CredentialStatusList) (compact string, err error) {
	uri := credentialStatusListURI(status.Endpoint, list.ID)
	now := GetClock(ctx, f.Config).NowUTC().Truncate(time.Second)

	var ok bool

	if compact, ok = status.Cache.get(uri, list.Version, now, status.TokenTTL); ok {
		return compact, nil
	}

	var values *statuslist.List

	if values, err = statuslist.NewListFromBytes(list.Bits, list.Entries); err != nil {
		return "", err
	}

	// ASVS v5.0.0-9.2.1: A token must carry its validity time span. A Status List Token always has an expiration.
	token := &statuslist.Token{
		URI:            uri,
		IssuedAt:       now,
		ExpiresAt:      now.Add(status.TokenLifespan).Truncate(time.Second),
		TTL:            status.TokenTTL,
		List:           values,
		AggregationURI: status.AggregationEndpoint,
	}

	if compact, err = statuslist.Issue(ctx, status.Keys, token); err != nil {
		return "", err
	}

	status.Cache.put(uri, list.Version, token.IssuedAt, token.ExpiresAt, compact)

	return compact, nil
}

// acceptsStatusListToken reports whether the Accept header values permit 'application/statuslist+jwt', which
// '*/*' and 'application/*' also match, the most specific range taking precedence. A range of weight 0 excludes it,
// a malformed element is ignored, and a header without a well-formed element permits it as if absent.
//
// See: https://www.rfc-editor.org/rfc/rfc9110#section-12.5.1
func acceptsStatusListToken(values []string) bool {
	var (
		weight     float64
		precedence int
		present    bool
	)

	for _, value := range values {
		for element := range strings.SplitSeq(value, ",") {
			if element = strings.TrimSpace(element); element == "" {
				continue
			}

			mediaRange, w, ok := parseMediaRange(element)
			if !ok {
				continue
			}

			present = true

			p := 0

			switch mediaRange {
			case statuslist.MediaType:
				p = 3
			case vciMediaRangeAnyApp:
				p = 2
			case vciMediaRangeAny:
				p = 1
			default:
				continue
			}

			switch {
			case p > precedence:
				precedence, weight = p, w
			case p == precedence:
				weight = max(weight, w)
			}
		}
	}

	return !present || (precedence != 0 && weight > 0)
}

func errCredentialStatusNotFound(hint string, cause error) *RFC6749Error {
	return ErrInvalidRequest.WithHint(hint).WithCode(http.StatusNotFound).WithWrap(cause)
}
