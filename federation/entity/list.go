// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package entity

import (
	"encoding/json"
	"net/http"
	"slices"

	"authelia.com/provider/oauth2/federation"
)

// ServeList answers a request to the list endpoint of the Entity. An HTTP GET request is answered with the status
// code 200, the content type 'application/json' and a JSON array of the Entity Identifiers of the Immediate
// Subordinates which the Subordinates return, in the order of their code points and '[]' when there is none, and an
// HTTP HEAD request with the same without the body. A parameter which is not defined is ignored. The 'Cache-Control'
// header of the list is that of the statement of ServeFetch, and every other response has 'no-store'.
//
// The 'entity_type' parameter lists the Subordinates whose EntityTypes have its value, and those whose EntityTypes
// have one or more of its values when it is in the request more than once. The 'intermediate' parameter with the
// value 'true' lists the Subordinates whose Intermediate is true, and with the value 'false' does not filter. A
// Subordinate is listed when every parameter of the request lists it. A parameter which cannot be answered is
// answered with the status code 400 and the error 'unsupported_parameter', whatever its value: 'entity_type' when
// the EntityTypes of a Subordinate are nil, 'intermediate' when the Intermediate of a Subordinate is nil, and
// 'trust_marked' and 'trust_mark_type' of an Entity without Config.TrustMarkIssuer, for which the Subordinates are
// not called.
//
// The 'trust_mark_type' parameter lists the Subordinates which the Storage of Config.TrustMarkIssuer returns for the
// type: those for which the Entity has issued a Trust Mark of the type which is still valid. A type which is not one
// of TrustMarkIssuerConfig.Types, and one whose delegation is expired, is one of which the Entity has no Trust Mark
// which is valid, and lists none. The 'trust_marked' parameter with the value 'true' lists the Subordinates which the
// Storage returns for one or more of the types, and with the value 'false' does not filter; with 'trust_mark_type' it
// lists the same as 'trust_mark_type' alone. The Storage is called once for each type which is asked about, after the
// Subordinates and never once for a Subordinate, and what it returns is checked as ServeTrustMarkList checks it.
//
// A request with another method is answered with the status code 405, the 'Allow' header and the error
// 'invalid_request'. A request of an Entity without Subordinates is answered with the status code 404 and the error
// 'not_found'. An 'entity_type' or 'trust_mark_type' parameter which is empty, an 'intermediate' or 'trust_marked'
// parameter which is not 'true' or 'false', an 'intermediate', 'trust_marked' or 'trust_mark_type' parameter which
// is in the request more than once, and parameters which are not encoded in the application/x-www-form-urlencoded
// format, are answered with the status code 400 and the error 'invalid_request', before a parameter which cannot be
// answered and without a call of the Subordinates. An error of the Subordinates or of the Storage, whichever error it
// wraps, an EntityID which is not an Entity Identifier or is the Entity, and an EntityID which is returned more than
// once, are answered with the status code 500 and the error 'server_error', without the cause, which Config.OnError
// receives once, and does not receive when the request was cancelled, and nothing is listed. Nothing which the
// Subordinates or the Storage returned is changed. A panic of the Subordinates or of the Storage is not recovered.
//
// The client authentication of the request is that of ClientAuthenticationConfig for 'federation_list_endpoint'. Where
// the endpoint accepts 'private_key_jwt', an HTTP POST request with the parameters of the endpoint and of the client
// authentication in its body is answered as well, and the response to a request which is authenticated has the
// 'Cache-Control' header 'no-store'.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.1
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (e *Entity) ServeList(rw http.ResponseWriter, r *http.Request) {
	x := e.receive(rw, r, nameListEndpoint, federation.MetadataListEndpoint, http.MethodGet)
	if x == nil {
		return
	}

	if e.config.Subordinates == nil {
		x.refuse(notSubordinate())

		return
	}

	filter, err := x.listFilter()

	switch {
	case err != nil:
		x.refuse(err)

		return
	case filter.trustMarks != "" && e.config.TrustMarkIssuer == nil:
		x.refuse(unsupported(filter.trustMarks))

		return
	}

	listings, err := e.config.Subordinates.ListSubordinates(r.Context())

	switch {
	case r.Context().Err() != nil:
		x.refuse(ended(r.Context()))

		return
	case err != nil:
		x.refuse(fault("the Subordinates could not be listed: %w", err))

		return
	}

	ids, err := e.list(listings, filter)
	if err != nil {
		x.refuse(err)

		return
	}

	if filter.trustMarked || filter.markType != "" {
		var marked map[string]struct{}

		if marked, err = e.trustMarked(r.Context(), filter); err != nil {
			x.refuse(err)

			return
		}

		ids = slices.DeleteFunc(ids, func(id string) bool {
			_, ok := marked[id]

			return !ok
		})
	}

	// ASVS v5.0.0-1.2.3: Output is encoded when JSON is built. The identifiers are encoded and cannot change the
	// structure of the list.
	body, err := json.Marshal(ids)
	if err != nil {
		x.refuse(fault("the list of the Subordinates could not be marshaled: %w", err))

		return
	}

	x.answer(mediaTypeJSON, e.cacheControl(), string(body))
}

type listFilter struct {
	entityTypes     []string
	intermediate    bool
	hasIntermediate bool
	trustMarks      string
	trustMarked     bool
	markType        string
}

func (x *exchange) listFilter() (filter *listFilter, err error) {
	filter = &listFilter{}

	if filter.entityTypes, err = x.parameters(parameterEntityType); err != nil {
		return nil, err
	}

	if slices.Contains(filter.entityTypes, "") {
		return nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is empty.", parameterEntityType)
	}

	if filter.intermediate, filter.hasIntermediate, err = x.boolean(parameterIntermediate); err != nil {
		return nil, err
	}

	var (
		markType string
		present  bool
	)

	if filter.trustMarked, present, err = x.boolean(parameterTrustMarked); err != nil {
		return nil, err
	} else if present {
		filter.trustMarks = parameterTrustMarked
	}

	switch markType, present, err = x.parameter(parameterTrustMarkType); {
	case err != nil:
		return nil, err
	case present && markType == "":
		return nil, federation.ErrInvalidRequest.WithDescription("The parameter '%s' is empty.", parameterTrustMarkType)
	case present:
		if filter.markType = markType; filter.trustMarks == "" {
			filter.trustMarks = parameterTrustMarkType
		}
	}

	return filter, nil
}

func (e *Entity) list(listings []SubordinateListing, filter *listFilter) (ids []string, err error) {
	all := make([]string, 0, len(listings))

	ids = make([]string, 0, len(listings))

	var typesUnknown, intermediateUnknown bool

	for i := range listings {
		listing := &listings[i]

		switch {
		case !federation.IsEntityIdentifier(listing.EntityID):
			return nil, fault("the Subordinate at index %d of the Subordinates has %q, which is not an Entity Identifier", i, listing.EntityID)
		case listing.EntityID == e.config.EntityID:
			return nil, fault("the Subordinate at index %d of the Subordinates is the Entity itself", i)
		}

		all = append(all, listing.EntityID)

		typesUnknown = typesUnknown || listing.EntityTypes == nil
		intermediateUnknown = intermediateUnknown || listing.Intermediate == nil

		if filter.lists(listing) {
			ids = append(ids, listing.EntityID)
		}
	}

	slices.Sort(all)

	for i := 1; i < len(all); i++ {
		if all[i] == all[i-1] {
			return nil, fault("the Subordinates returned the Subordinate %q more than once", all[i])
		}
	}

	switch {
	case typesUnknown && len(filter.entityTypes) != 0:
		return nil, unsupported(parameterEntityType)
	case intermediateUnknown && filter.hasIntermediate:
		return nil, unsupported(parameterIntermediate)
	}

	slices.Sort(ids)

	return ids, nil
}

func (f *listFilter) lists(subordinate *SubordinateListing) (listed bool) {
	if f.hasIntermediate && f.intermediate && (subordinate.Intermediate == nil || !*subordinate.Intermediate) {
		return false
	}

	if len(f.entityTypes) == 0 {
		return true
	}

	return slices.ContainsFunc(f.entityTypes, func(entityType string) bool {
		return slices.Contains(subordinate.EntityTypes, entityType)
	})
}

func unsupported(name string) (err error) {
	return federation.ErrUnsupportedParameter.WithDescription("The parameter '%s' is not supported.", name)
}
