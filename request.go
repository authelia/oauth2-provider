// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"maps"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"golang.org/x/text/language"

	"authelia.com/provider/oauth2/internal/consts"
)

// Request is an implementation of Requester.
type Request struct {
	ID                string       `json:"id" gorethink:"id"`
	RequestedAt       time.Time    `json:"requestedAt" gorethink:"requestedAt"`
	Client            Client       `json:"-" gorethink:"client"`
	RequestedScope    Arguments    `json:"scopes" gorethink:"scopes"`
	GrantedScope      Arguments    `json:"grantedScopes" gorethink:"grantedScopes"`
	Form              url.Values   `json:"form" gorethink:"form"`
	Session           Session      `json:"session" gorethink:"session"`
	RequestedAudience Arguments    `json:"requestedAudience"`
	GrantedAudience   Arguments    `json:"grantedAudience"`
	RequestedResource Arguments    `json:"requestedResource"`
	GrantedResource   Arguments    `json:"grantedResource"`
	Lang              language.Tag `json:"-"`

	RequestedAuthorizationDetails AuthorizationDetails `json:"authorizationDetails"`
	GrantedAuthorizationDetails   AuthorizationDetails `json:"grantedAuthorizationDetails"`

	Claims *ClaimsRequest `json:"claims,omitempty"`
}

// NewRequest returns a Request with its slice and map fields initialized, a default empty client, and RequestedAt set
// to the current time in UTC.
func NewRequest() *Request {
	return &Request{
		Client:            &DefaultClient{},
		RequestedScope:    Arguments{},
		RequestedAudience: Arguments{},
		GrantedAudience:   Arguments{},
		RequestedResource: Arguments{},
		GrantedResource:   Arguments{},
		GrantedScope:      Arguments{},
		Form:              url.Values{},
		RequestedAt:       time.Now().UTC(),
	}
}

// GetID returns the request identifier, generating a new UUID on first access if one has not been assigned.
func (a *Request) GetID() string {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}

	return a.ID
}

// SetID assigns the request identifier. Callers should ensure the value is unique across requests for storage lookups.
func (a *Request) SetID(id string) {
	a.ID = id
}

// GetRequestForm returns the original HTTP form values associated with the request.
func (a *Request) GetRequestForm() url.Values {
	return a.Form
}

// GetRequestedAt returns the time at which the request was received.
func (a *Request) GetRequestedAt() time.Time {
	return a.RequestedAt
}

// SetRequestedAt overrides the time at which the request was received, typically used when restoring requests from
// persistent storage.
func (a *Request) SetRequestedAt(rat time.Time) {
	a.RequestedAt = rat
}

// GetClient returns the OAuth 2.0 client associated with the request.
func (a *Request) GetClient() Client {
	return a.Client
}

// GetRequestedScopes returns the scopes asked for by the client.
func (a *Request) GetRequestedScopes() Arguments {
	return a.RequestedScope
}

// SetRequestedScopes replaces the requested scopes, de-duplicating entries.
func (a *Request) SetRequestedScopes(s Arguments) {
	a.RequestedScope = deduplicateArguments(s)
}

// SetRequestedAudience replaces the requested audience, de-duplicating entries.
func (a *Request) SetRequestedAudience(s Arguments) {
	a.RequestedAudience = deduplicateArguments(s)
}

// AppendRequestedScope adds the given scope to the requested scopes if it is not already present.
func (a *Request) AppendRequestedScope(scope string) {
	if slices.Contains(a.RequestedScope, scope) {
		return
	}

	a.RequestedScope = append(a.RequestedScope, scope)
}

// AppendRequestedAudience adds the given audience value to the requested audiences if it is not already present.
func (a *Request) AppendRequestedAudience(audience string) {
	if slices.Contains(a.RequestedAudience, audience) {
		return
	}

	a.RequestedAudience = append(a.RequestedAudience, audience)
}

// GetRequestedAudience returns the audience values asked for by the client.
func (a *Request) GetRequestedAudience() (audience Arguments) {
	return a.RequestedAudience
}

// GrantAudience marks the given audience as granted to the client if it is not already present.
func (a *Request) GrantAudience(audience string) {
	if slices.Contains(a.GrantedAudience, audience) {
		return
	}

	a.GrantedAudience = append(a.GrantedAudience, audience)
}

// SetRequestedResource replaces the requested RFC 8707 resource indicators, de-duplicating entries.
func (a *Request) SetRequestedResource(s Arguments) {
	a.RequestedResource = deduplicateArguments(s)
}

// AppendRequestedResource adds the given resource indicator if it is not already present.
func (a *Request) AppendRequestedResource(resource string) {
	if slices.Contains(a.RequestedResource, resource) {
		return
	}

	a.RequestedResource = append(a.RequestedResource, resource)
}

// GetRequestedResource returns the RFC 8707 resource indicators asked for by the client.
func (a *Request) GetRequestedResource() Arguments {
	return a.RequestedResource
}

// GrantResource marks the given RFC 8707 resource indicator as granted if it is not already present.
func (a *Request) GrantResource(resource string) {
	if slices.Contains(a.GrantedResource, resource) {
		return
	}

	a.GrantedResource = append(a.GrantedResource, resource)
}

// GetGrantedResource returns the RFC 8707 resource indicators that have been granted to the client.
func (a *Request) GetGrantedResource() Arguments {
	return a.GrantedResource
}

// GetRequestedAuthorizationDetails returns the RFC 9396 authorization details requested by the client.
func (a *Request) GetRequestedAuthorizationDetails() AuthorizationDetails {
	return a.RequestedAuthorizationDetails
}

// SetRequestedAuthorizationDetails stores a copy of the requested RFC 9396 authorization details. The copy normalizes
// Extra through JSON: numbers become [json.Number] and structs become maps.
func (a *Request) SetRequestedAuthorizationDetails(details AuthorizationDetails) {
	a.RequestedAuthorizationDetails = details.Clone()
}

// GetGrantedAuthorizationDetails returns the RFC 9396 authorization details granted to the client.
func (a *Request) GetGrantedAuthorizationDetails() AuthorizationDetails {
	return a.GrantedAuthorizationDetails
}

// SetGrantedAuthorizationDetails stores a copy of the granted RFC 9396 authorization details. The granted set
// replaces any previous value and may differ from the requested set, e.g. when enriched during consent. The copy
// normalizes Extra through JSON: numbers become [json.Number] and structs become maps.
func (a *Request) SetGrantedAuthorizationDetails(details AuthorizationDetails) {
	a.GrantedAuthorizationDetails = details.Clone()
}

// GetClaims returns the OpenID Connect 1.0 'claims' request parameter of the authorization request. The value is
// shared with the request and must not be modified; use ClaimsRequest.Clone to obtain a copy.
func (a *Request) GetClaims() *ClaimsRequest {
	return a.Claims
}

// SetClaims stores a copy of the OpenID Connect 1.0 'claims' request parameter.
func (a *Request) SetClaims(claims *ClaimsRequest) {
	a.Claims = claims.Clone()
}

// GetGrantedScopes returns the scopes that have been granted to the client.
func (a *Request) GetGrantedScopes() Arguments {
	return a.GrantedScope
}

// GetGrantedAudience returns the audience values that have been granted to the client.
func (a *Request) GetGrantedAudience() Arguments {
	return a.GrantedAudience
}

// GrantScope marks the given scope as granted to the client if it is not already present.
func (a *Request) GrantScope(scope string) {
	if slices.Contains(a.GrantedScope, scope) {
		return
	}

	a.GrantedScope = append(a.GrantedScope, scope)
}

// RestoreGranted implements GrantedRestorer.
func (a *Request) RestoreGranted(scopes, audience, resources Arguments, details AuthorizationDetails) {
	a.GrantedScope, a.GrantedAudience, a.GrantedResource = scopes, audience, resources

	a.SetGrantedAuthorizationDetails(details)
}

// SetSession sets the session associated with the request.
func (a *Request) SetSession(session Session) {
	a.Session = session
}

// GetSession returns the session associated with the request, or nil if none has been set.
func (a *Request) GetSession() Session {
	return a.Session
}

// Merge copies the requested and granted scopes, audiences, resource indicators, authorization details and claims
// request from the given Requester into this request alongside its ID, RequestedAt timestamp, client, session, and form
// values.
func (a *Request) Merge(request Requester) {
	for _, scope := range request.GetRequestedScopes() {
		a.AppendRequestedScope(scope)
	}

	for _, scope := range request.GetGrantedScopes() {
		a.GrantScope(scope)
	}

	for _, aud := range request.GetRequestedAudience() {
		a.AppendRequestedAudience(aud)
	}

	for _, aud := range request.GetGrantedAudience() {
		a.GrantAudience(aud)
	}

	for _, resource := range request.GetRequestedResource() {
		a.AppendRequestedResource(resource)
	}

	for _, resource := range request.GetGrantedResource() {
		a.GrantResource(resource)
	}

	if details := request.GetRequestedAuthorizationDetails(); len(details) != 0 {
		a.SetRequestedAuthorizationDetails(details)
	}

	if details := request.GetGrantedAuthorizationDetails(); len(details) != 0 {
		a.SetGrantedAuthorizationDetails(details)
	}

	if requester, ok := request.(ClaimsRequester); ok {
		if claims := requester.GetClaims(); claims != nil {
			a.SetClaims(claims)
		}
	}

	a.ID = request.GetID()
	a.RequestedAt = request.GetRequestedAt()
	a.Client = request.GetClient()
	a.Session = request.GetSession()

	maps.Copy(a.Form, request.GetRequestForm())
}

var alwaysAllowedParameters = []string{
	consts.FormParameterGrantType,
	consts.FormParameterResponseType,
	consts.FormParameterScope,
	consts.FormParameterClientID,
}

// Sanitize returns a shallow copy of the request with its form values restricted to allowedParameters and a small set
// of always-allowed parameters (grant_type, response_type, scope, client_id). It is used by handlers to scrub
// credentials and other sensitive form fields before persisting the request to storage.
func (a *Request) Sanitize(allowedParameters []string) Requester {
	b := new(Request)

	allowed := map[string]bool{}
	for _, v := range allowedParameters {
		allowed[v] = true
	}

	for _, v := range alwaysAllowedParameters {
		if _, ok := allowed[v]; !ok {
			allowed[v] = true
		}
	}

	*b = *a
	b.ID = a.GetID()

	b.Form = url.Values{}
	for k := range a.Form {
		if allowed[k] {
			b.Form[k] = a.Form[k]
		}
	}

	return b
}

// GetLang returns the language tag negotiated for the request, used to localize error descriptions.
func (a *Request) GetLang() language.Tag {
	return a.Lang
}

func deduplicateArguments(arguments Arguments) (deduplicated Arguments) {
	seen := map[string]struct{}{}

	for _, argument := range arguments {
		if _, ok := seen[argument]; ok {
			continue
		}

		seen[argument] = struct{}{}
		deduplicated = append(deduplicated, argument)
	}

	return deduplicated
}
