// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// DefaultAuthorizationDetailsTypeHandler is a configurable AuthorizationDetailsTypeHandler for an RFC 9396
// authorization details type whose meaning belongs to the resource servers it is used with, so the authorization
// server needs only its shape and the values it may carry.
//
// A requested detail is validated against the permitted values of each common data field, the permitted
// type-specific members, the required fields, and the Validator. At the token endpoint each requested detail selects a
// distinct granted detail which contains it: its identifier, when present, is that of the granted detail, every value
// of each common data field is one the granted detail carries, and every type-specific member equals that of the
// granted detail. The assigned detail is the granted detail with each common data field the requested detail carries
// narrowed to its values. Without the 'authorization_details' parameter every granted detail is assigned.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-2
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
type DefaultAuthorizationDetailsTypeHandler struct {
	// Name is the authorization details type.
	Name string

	// Locations, Actions, DataTypes and Privileges are the values a detail may carry in the common data field of the
	// same name. Every value is permitted when nil, and none when empty.
	Locations  []string
	Actions    []string
	DataTypes  []string
	Privileges []string

	// Members are the names of the type-specific members a detail may carry. Every member is permitted when nil, and
	// none when empty.
	Members []string

	// Required are the names of the common data fields and type-specific members every detail requested for
	// authorization, and every detail assigned at the token endpoint, must carry. An array field must not be empty.
	Required []string

	// Validator is called for each detail requested for authorization after every other check passes, for checks the
	// fields above cannot express, such as a JSON Schema for the type-specific members.
	Validator func(ctx context.Context, request Requester, detail AuthorizationDetail) (err error)

	// LimitDisclosure discloses a detail which has locations only to resource servers they identify. A JWT access token
	// carries it only when every value of its audience is one of the locations, as every resource server in the
	// audience can read the token; a client needing details for several resource servers requests a token for each.
	// An introspection response carries it only when a value the client making the request serves is one of the
	// locations: its introspection audience when it is an IntrospectionClient permitted to introspect the tokens
	// intended for it and that audience is not nil, and otherwise its client ID. A detail without locations is
	// disclosed to every resource server.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-9
	LimitDisclosure bool

	// UniqueAuthorizationContext declares that every detail of the type identifies a unique authorization context,
	// such as a single transaction, which exempts a CIBA authentication request carrying one from a required
	// 'binding_message'. Set it only when the Required fields make each detail unique.
	//
	// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
	UniqueAuthorizationContext bool
}

// Type implements AuthorizationDetailsTypeHandler.
func (h *DefaultAuthorizationDetailsTypeHandler) Type() string {
	return h.Name
}

// Validate implements AuthorizationDetailsTypeHandler.
func (h *DefaultAuthorizationDetailsTypeHandler) Validate(ctx context.Context, request Requester, detail AuthorizationDetail) (err error) {
	if err = h.validatePermitted(detail); err != nil {
		return err
	}

	if err = h.validateRequired(detail); err != nil {
		return err
	}

	if h.Validator != nil {
		return h.Validator(ctx, request, detail)
	}

	return nil
}

// IsUniqueAuthorizationContext implements AuthorizationDetailsTypeUniqueContextHandler.
func (h *DefaultAuthorizationDetailsTypeHandler) IsUniqueAuthorizationContext(_ context.Context, _ Requester, _ AuthorizationDetail) (unique bool) {
	return h.UniqueAuthorizationContext
}

// Assign implements AuthorizationDetailsTypeHandler.
func (h *DefaultAuthorizationDetailsTypeHandler) Assign(_ context.Context, _ AccessRequester, granted, requested AuthorizationDetails) (assigned AuthorizationDetails, err error) {
	if len(requested) == 0 {
		for _, detail := range granted {
			if err = h.validateRequired(detail); err != nil {
				return nil, err
			}
		}

		return granted, nil
	}

	for _, detail := range requested {
		if err = h.validatePermitted(detail); err != nil {
			return nil, err
		}
	}

	// ASVS v5.0.0-10.4.11: only permissions that were granted may be assigned; each requested object must be contained
	// in a granted one.
	matches, ok := MatchAuthorizationDetails(granted, requested, containsAuthorizationDetail)
	if !ok {
		return nil, errors.New("the requested details are not contained in the granted details")
	}

	for i, r := range requested {
		detail := granted[matches[i]].Clone()

		if r.Locations != nil {
			detail.Locations = slices.Clone(r.Locations)
		}

		if r.Actions != nil {
			detail.Actions = slices.Clone(r.Actions)
		}

		if r.DataTypes != nil {
			detail.DataTypes = slices.Clone(r.DataTypes)
		}

		if r.Privileges != nil {
			detail.Privileges = slices.Clone(r.Privileges)
		}

		if err = h.validateRequired(detail); err != nil {
			return nil, err
		}

		assigned = append(assigned, detail)
	}

	return assigned, nil
}

// Disclose implements AuthorizationDetailsTypeDisclosingHandler.
func (h *DefaultAuthorizationDetailsTypeHandler) Disclose(_ context.Context, _ Requester, recipient AuthorizationDetailsRecipient, details AuthorizationDetails) (disclosed AuthorizationDetails, err error) {
	// DEFAULT MISS ASVS v5.0.0-8.2.3, v5.0.0-14.2.6: a consumer must only receive the fields it is permitted and needs;
	// every recipient is shown all details unless LimitDisclosure is set, which is not the default.
	if !h.LimitDisclosure {
		return details, nil
	}

	if recipient.Client != nil {
		served := introspectionServedValues(recipient.Client)

		for _, detail := range details {
			// ASVS v5.0.0-8.2.3: field-level access must be restricted to permitted consumers; an introspecting client
			// is only shown details for a location it serves when LimitDisclosure is set, which is not the default.
			if len(detail.Locations) == 0 || slices.ContainsFunc(served, func(value string) bool { return slices.Contains(detail.Locations, value) }) {
				disclosed = append(disclosed, detail)
			}
		}

		return disclosed, nil
	}

	for _, detail := range details {
		// ASVS v5.0.0-8.2.3: field-level access must be restricted to permitted consumers; a token only has details
		// whose locations suit its whole audience when LimitDisclosure is set, which is not the default.
		if len(detail.Locations) == 0 || isEveryLocation(recipient.Audience, detail.Locations) {
			disclosed = append(disclosed, detail)
		}
	}

	return disclosed, nil
}

func introspectionServedValues(client Client) []string {
	if c, ok := client.(IntrospectionClient); ok && c.GetIntrospectionPermitted() {
		if served := c.GetIntrospectionAudience(); served != nil {
			return served
		}
	}

	return []string{client.GetID()}
}

func isEveryLocation(identifiers, locations []string) bool {
	if len(identifiers) == 0 {
		return false
	}

	for _, identifier := range identifiers {
		if !slices.Contains(locations, identifier) {
			return false
		}
	}

	return true
}

func (h *DefaultAuthorizationDetailsTypeHandler) validatePermitted(detail AuthorizationDetail) (err error) {
	for _, field := range []struct {
		name      string
		values    []string
		permitted []string
	}{
		{authorizationDetailMemberLocations, detail.Locations, h.Locations},
		{authorizationDetailMemberActions, detail.Actions, h.Actions},
		{authorizationDetailMemberDataTypes, detail.DataTypes, h.DataTypes},
		{authorizationDetailMemberPrivileges, detail.Privileges, h.Privileges},
	} {
		if field.permitted == nil {
			continue
		}

		for _, value := range field.values {
			// ASVS v5.0.0-2.2.1: input must be validated against an allowlist; a value outside the ones configured for
			// the field is refused.
			if !slices.Contains(field.permitted, value) {
				return fmt.Errorf("the '%s' value '%s' is not permitted", field.name, value)
			}
		}
	}

	if h.Members == nil {
		return nil
	}

	for name := range detail.Extra {
		// ASVS v5.0.0-15.3.3: the fields a request may set must be limited; a member outside the configured list is
		// refused when Members is set, which is not the default.
		if !slices.Contains(h.Members, name) {
			return fmt.Errorf("the '%s' member is not permitted", name)
		}
	}

	return nil
}

func (h *DefaultAuthorizationDetailsTypeHandler) validateRequired(detail AuthorizationDetail) (err error) {
	// ASVS v5.0.0-2.2.1: input must match its expected structure; a missing required member is refused.
	for _, name := range h.Required {
		if !hasAuthorizationDetailMember(detail, name) {
			return fmt.Errorf("the '%s' member is required", name)
		}
	}

	return nil
}

func hasAuthorizationDetailMember(detail AuthorizationDetail, name string) bool {
	switch name {
	case authorizationDetailMemberType:
		return detail.Type != ""
	case authorizationDetailMemberLocations:
		return len(detail.Locations) != 0
	case authorizationDetailMemberActions:
		return len(detail.Actions) != 0
	case authorizationDetailMemberDataTypes:
		return len(detail.DataTypes) != 0
	case authorizationDetailMemberPrivileges:
		return len(detail.Privileges) != 0
	case authorizationDetailMemberIdentifier:
		return detail.Identifier != nil
	default:
		_, ok := detail.Extra[name]

		return ok
	}
}

func containsAuthorizationDetail(granted, requested AuthorizationDetail) bool {
	// ASVS v5.0.0-10.4.11: only permissions that were granted may be assigned; a requested object may not have another
	// identifier than the granted one.
	if requested.Identifier != nil && (granted.Identifier == nil || *requested.Identifier != *granted.Identifier) {
		return false
	}

	// Empty 'locations' read as no restriction to a resource server, so they never narrow a detail which has them.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6.1
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-12
	if requested.Locations != nil && len(requested.Locations) == 0 && len(granted.Locations) != 0 {
		return false
	}

	for _, field := range [][2][]string{
		{granted.Locations, requested.Locations},
		{granted.Actions, requested.Actions},
		{granted.DataTypes, requested.DataTypes},
		{granted.Privileges, requested.Privileges},
	} {
		for _, value := range field[1] {
			if !slices.Contains(field[0], value) {
				return false
			}
		}
	}

	for name, value := range requested.Extra {
		if g, ok := granted.Extra[name]; !ok || !reflect.DeepEqual(g, value) {
			return false
		}
	}

	return true
}

var (
	_ AuthorizationDetailsTypeHandler              = (*DefaultAuthorizationDetailsTypeHandler)(nil)
	_ AuthorizationDetailsTypeDisclosingHandler    = (*DefaultAuthorizationDetailsTypeHandler)(nil)
	_ AuthorizationDetailsTypeUniqueContextHandler = (*DefaultAuthorizationDetailsTypeHandler)(nil)
)
