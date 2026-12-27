// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/x/errorsx"
)

// AuthorizationDetail is a single RFC 9396 authorization details object. The common data fields are typed; every
// other member is kept in Extra so type-specific and enriched members round-trip unchanged. Numbers in Extra decode
// as [json.Number]. A nil slice or Identifier is an absent member and a non-nil empty one is present, so an empty
// member is issued exactly as it was validated and granted.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-2
type AuthorizationDetail struct {
	Type       string
	Locations  []string
	Actions    []string
	DataTypes  []string
	Identifier *string
	Privileges []string
	Extra      map[string]any
}

// AuthorizationDetails is the RFC 9396 'authorization_details' array.
type AuthorizationDetails []AuthorizationDetail

// MarshalJSON encodes the detail as a single JSON object. The common fields take precedence over an Extra member of
// the same name.
func (d AuthorizationDetail) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(d.Extra)+6)

	for key, value := range d.Extra {
		if !isAuthorizationDetailCommonMember(key) {
			m[key] = value
		}
	}

	m[authorizationDetailMemberType] = d.Type

	if d.Locations != nil {
		m[authorizationDetailMemberLocations] = d.Locations
	}

	if d.Actions != nil {
		m[authorizationDetailMemberActions] = d.Actions
	}

	if d.DataTypes != nil {
		m[authorizationDetailMemberDataTypes] = d.DataTypes
	}

	if d.Identifier != nil {
		m[authorizationDetailMemberIdentifier] = *d.Identifier
	}

	if d.Privileges != nil {
		m[authorizationDetailMemberPrivileges] = d.Privileges
	}

	return json.Marshal(m)
}

// UnmarshalJSON decodes a JSON object, rejecting common fields of the wrong JSON type, including null members and
// null array elements. A repeated member name at any depth is an error.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-2.2
// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
func (d *AuthorizationDetail) UnmarshalJSON(data []byte) (err error) {
	var raw map[string]json.RawMessage

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted JSON is parsed by one strict decoder that refuses duplicate members
	// and matches names case-sensitively.
	if err = strictjson.Unmarshal(data, &raw); err != nil {
		return err
	}

	if raw == nil {
		return fmt.Errorf("authorization detail is not a JSON object")
	}

	*d = AuthorizationDetail{}

	for key, value := range raw {
		// ASVS v5.0.0-15.3.5: a value must be of the correct type; a null common member is refused rather than read as
		// absent.
		if isAuthorizationDetailCommonMember(key) && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return &authorizationDetailNullMemberError{member: key}
		}

		switch key {
		case authorizationDetailMemberType:
			err = strictjson.Unmarshal(value, &d.Type)
		case authorizationDetailMemberLocations:
			d.Locations, err = decodeAuthorizationDetailStrings(key, value)
		case authorizationDetailMemberActions:
			d.Actions, err = decodeAuthorizationDetailStrings(key, value)
		case authorizationDetailMemberDataTypes:
			d.DataTypes, err = decodeAuthorizationDetailStrings(key, value)
		case authorizationDetailMemberIdentifier:
			err = strictjson.Unmarshal(value, &d.Identifier)
		case authorizationDetailMemberPrivileges:
			d.Privileges, err = decodeAuthorizationDetailStrings(key, value)
		default:
			var decoded any

			if decoded, err = decodeAuthorizationDetailValue(value); err == nil {
				if d.Extra == nil {
					d.Extra = map[string]any{}
				}

				d.Extra[key] = decoded
			}
		}

		if err != nil {
			return fmt.Errorf("authorization detail member '%s' is invalid: %w", key, err)
		}
	}

	return nil
}

// Clone returns a deep copy of the detail. Extra is normalized through JSON: numbers become [json.Number] and structs
// become maps.
func (d AuthorizationDetail) Clone() AuthorizationDetail {
	c := d

	c.Locations = slices.Clone(d.Locations)
	c.Actions = slices.Clone(d.Actions)
	c.DataTypes = slices.Clone(d.DataTypes)
	c.Privileges = slices.Clone(d.Privileges)

	if d.Identifier != nil {
		c.Identifier = new(*d.Identifier)
	}

	c.Extra = cloneAuthorizationDetailExtra(d.Extra)

	return c
}

// Clone returns a deep copy of the details, or nil when d is nil.
func (d AuthorizationDetails) Clone() AuthorizationDetails {
	if d == nil {
		return nil
	}

	c := make(AuthorizationDetails, len(d))

	for i, detail := range d {
		c[i] = detail.Clone()
	}

	return c
}

// ParseAuthorizationDetails parses the 'authorization_details' parameter value. An empty value is absent and returns
// nil. Anything other than a non-empty JSON array of objects that each have a non-empty string 'type' is rejected
// with ErrInvalidAuthorizationDetails.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-2
func ParseAuthorizationDetails(raw string) (details AuthorizationDetails, err error) {
	if raw == "" {
		return nil, nil
	}

	var elements []json.RawMessage

	if err = json.Unmarshal([]byte(raw), &elements); err != nil {
		return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("The 'authorization_details' parameter must be a JSON array.").WithWrap(err).WithDebugError(err))
	}

	if elements == nil {
		return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("The 'authorization_details' parameter must be a JSON array."))
	}

	if len(elements) == 0 {
		return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("The 'authorization_details' parameter must contain at least one authorization details object."))
	}

	details = make(AuthorizationDetails, len(elements))

	for i, element := range elements {
		// ASVS v5.0.0-15.3.5: a value must be of the correct type; an element that is not a JSON object is refused.
		if trimmed := bytes.TrimSpace(element); len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter element at index %d must be a JSON object.", i))
		}

		// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted JSON is parsed by one strict decoder that refuses duplicate
		// members and matches names case-sensitively.
		if err = strictjson.Unmarshal(element, &details[i]); err != nil {
			if null, ok := errors.AsType[*authorizationDetailNullMemberError](err); ok {
				if null.element {
					return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter element at index %d member '%s' must not contain null.", i, null.member).WithWrap(err).WithDebugError(err))
				}

				return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter element at index %d member '%s' must not be null.", i, null.member).WithWrap(err).WithDebugError(err))
			}

			return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter element at index %d is malformed.", i).WithWrap(err).WithDebugError(err))
		}

		// ASVS v5.0.0-2.2.1: input must match its expected structure; every object must have a type.
		if details[i].Type == "" {
			return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter element at index %d must have a non-empty 'type'.", i))
		}
	}

	return details, nil
}

type authorizationDetailNullMemberError struct {
	member  string
	element bool
}

func (e *authorizationDetailNullMemberError) Error() string {
	if e.element {
		return fmt.Sprintf("authorization detail member '%s' must not contain null", e.member)
	}

	return fmt.Sprintf("authorization detail member '%s' must not be null", e.member)
}

func decodeAuthorizationDetailStrings(key string, value []byte) (values []string, err error) {
	var raw []*string

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted JSON is parsed by one strict decoder that refuses duplicate members
	// and matches names case-sensitively.
	if err = strictjson.Unmarshal(value, &raw); err != nil {
		return nil, err
	}

	values = make([]string, len(raw))

	for i, v := range raw {
		if v == nil {
			return nil, &authorizationDetailNullMemberError{member: key, element: true}
		}

		values[i] = *v
	}

	return values, nil
}

func isAuthorizationDetailCommonMember(key string) bool {
	switch key {
	case authorizationDetailMemberType, authorizationDetailMemberLocations, authorizationDetailMemberActions,
		authorizationDetailMemberDataTypes, authorizationDetailMemberIdentifier, authorizationDetailMemberPrivileges:
		return true
	default:
		return false
	}
}

func decodeAuthorizationDetailValue(data []byte) (value any, err error) {
	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted JSON is parsed by one strict decoder that refuses duplicate members
	// and matches names case-sensitively.
	if err = strictjson.UnmarshalUseNumber(data, &value); err != nil {
		return nil, err
	}

	return value, nil
}

func cloneAuthorizationDetailExtra(extra map[string]any) map[string]any {
	if extra == nil {
		return nil
	}

	data, err := json.Marshal(extra)
	if err != nil {
		return maps.Clone(extra)
	}

	value, err := decodeAuthorizationDetailValue(data)
	if err != nil {
		return maps.Clone(extra)
	}

	clone, _ := value.(map[string]any)

	return clone
}

// AuthorizationDetailsTypeHandler implements a single RFC 9396 authorization details type.
type AuthorizationDetailsTypeHandler interface {
	// Type returns the authorization details type this handler implements.
	Type() string

	// Validate returns an error when the detail is not a conforming instance of the type: it contains unknown fields,
	// fields of the wrong type or with invalid values, or is missing required fields. It is called where the detail
	// asks for authorization that is yet to be granted: the authorization endpoint, the pushed authorization request
	// endpoint, the device authorization endpoint, and a grant with no underlying authorization such as the client
	// credentials grant, where it also applies the policy of the client. It is not called for a token request made
	// against a grant, which Assign handles. Errors which are not an *RFC6749Error are returned to the client as
	// 'invalid_authorization_details'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
	Validate(ctx context.Context, request Requester, detail AuthorizationDetail) (err error)

	// Assign returns the details of this type to assign to the access token of a token request made against a grant.
	// The granted details are those of this type the grant carries and are never empty. The requested details are
	// those of this type in the 'authorization_details' parameter of the token request, and are empty when the
	// request has no such parameter, in which case the result is at the discretion of the type. A requested detail
	// need not be a conforming instance of the type, as the type defines how it selects from the granted details. An
	// error is returned when a requested detail is malformed or asks for more than the granted details justify, and
	// every assigned detail must carry no more than the granted details justify. Errors which are not an
	// *RFC6749Error are returned to the client as 'invalid_authorization_details'.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
	// See: https://www.rfc-editor.org/rfc/rfc9396#section-7
	Assign(ctx context.Context, request AccessRequester, granted, requested AuthorizationDetails) (assigned AuthorizationDetails, err error)
}

// AuthorizationDetailsTypeDisclosingHandler is an AuthorizationDetailsTypeHandler which limits the details of its type
// a resource server learns from a JWT access token or an introspection response. Without it every detail of the type
// assigned to the token is disclosed to every resource server.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.1
// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.2
type AuthorizationDetailsTypeDisclosingHandler interface {
	AuthorizationDetailsTypeHandler

	// Disclose returns the details of this type to disclose to the recipient. The details are those of this type
	// assigned to the token of the request, and are never empty. The result may filter or omit them, or remove members
	// the recipient does not need, but must not carry more than the details justify. An empty result discloses none
	// of this type. Errors answer 'server_error'.
	Disclose(ctx context.Context, request Requester, recipient AuthorizationDetailsRecipient, details AuthorizationDetails) (disclosed AuthorizationDetails, err error)
}

// AuthorizationDetailsTypeUniqueContextHandler is an AuthorizationDetailsTypeHandler whose details can identify a unique
// authorization context, such as a single payment, which the end user can match to an authentication request without
// a 'binding_message'. Without it no detail of the type exempts a request from a required 'binding_message'.
//
// See: https://openid.github.io/fapi/fapi-ciba.html#section-4.1.1
type AuthorizationDetailsTypeUniqueContextHandler interface {
	AuthorizationDetailsTypeHandler

	// IsUniqueAuthorizationContext reports whether the detail identifies a unique authorization context. The detail
	// has passed Validate.
	IsUniqueAuthorizationContext(ctx context.Context, request Requester, detail AuthorizationDetail) (unique bool)
}

// AuthorizationDetailsRecipient identifies the resource server authorization details are disclosed to.
type AuthorizationDetailsRecipient struct {
	// Audience is the 'aud' claim of the JWT access token the details are disclosed in, and is empty for an
	// introspection response.
	Audience []string

	// Client is the authenticated client which made the introspection request, and is nil for a JWT access token.
	Client Client
}

// AuthorizationDetailsClient restricts the RFC 9396 authorization details types a client may request. A nil list
// permits every type and a non-nil empty list permits none, so stores must preserve nil versus empty.
type AuthorizationDetailsClient interface {
	Client

	// GetAuthorizationDetailsTypes returns the authorization details types this client may request.
	GetAuthorizationDetailsTypes() (types []string)
}

// GetAuthorizationDetailsTypeHandlers returns the handlers from config when it implements
// AuthorizationDetailsTypeHandlersProvider, and nil otherwise.
func GetAuthorizationDetailsTypeHandlers(ctx context.Context, config any) map[string]AuthorizationDetailsTypeHandler {
	if provider, ok := config.(AuthorizationDetailsTypeHandlersProvider); ok {
		return provider.GetAuthorizationDetailsTypeHandlers(ctx)
	}

	return nil
}

// GetAuthorizationDetailsMaxObjects returns the maximum from config when it implements
// AuthorizationDetailsMaxObjectsProvider with a positive value, and the default of 32 otherwise.
func GetAuthorizationDetailsMaxObjects(ctx context.Context, config any) int {
	if provider, ok := config.(AuthorizationDetailsMaxObjectsProvider); ok {
		if maximum := provider.GetAuthorizationDetailsMaxObjects(ctx); maximum > 0 {
			return maximum
		}
	}

	return defaultAuthorizationDetailsMaxObjects
}

// CheckAuthorizationDetailsMaxObjects rejects details with more objects than GetAuthorizationDetailsMaxObjects allows.
// ParseRequestedAuthorizationDetails applies it; callers parsing details from any other source must apply it too.
func CheckAuthorizationDetailsMaxObjects(ctx context.Context, config any, details AuthorizationDetails) (err error) {
	// ASVS v5.0.0-15.2.2: resource-demanding input must be bounded; the number of authorization details objects is
	// limited, by default to 32.
	if maximum := GetAuthorizationDetailsMaxObjects(ctx, config); len(details) > maximum {
		return errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The 'authorization_details' parameter must not contain more than %d authorization details objects.", maximum))
	}

	return nil
}

// IsAuthorizationDetailsEnabled reports whether at least one RFC 9396 authorization details type handler is
// configured.
func IsAuthorizationDetailsEnabled(ctx context.Context, config any) bool {
	return len(GetAuthorizationDetailsTypeHandlers(ctx, config)) != 0
}

// ValidateAuthorizationDetailsTypes rejects details of a type the client may not request or of a type with no
// configured handler. It does not call the type handler's Validate. A client with no list of types may request every
// type, except a client resolved from a Client ID Metadata Document or registered through OpenID Federation, which may
// then request none. While OpenID Federation is configured this includes every client with an Entity Identifier as its
// identifier, so that a registered one needs a list.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
// See: https://www.rfc-editor.org/rfc/rfc9396#section-10
func ValidateAuthorizationDetailsTypes(ctx context.Context, config any, client Client, details AuthorizationDetails) (err error) {
	if len(details) == 0 {
		return nil
	}

	handlers := GetAuthorizationDetailsTypeHandlers(ctx, config)

	var allowed []string

	if c, ok := client.(AuthorizationDetailsClient); ok {
		allowed = c.GetAuthorizationDetailsTypes()
	}

	// ASVS v5.0.0-8.2.2, v5.0.0-10.4.7: the risk of an unauthenticated registration must be mitigated; a client that
	// describes itself is permitted no types unless they are explicitly allowed.
	if allowed == nil && (jwt.IsClientIDMetadataDocumentClient(client) || isOpenIDFederationFetchClient(ctx, config, client)) {
		allowed = []string{}
	}

	for _, detail := range details {
		// ASVS v5.0.0-8.2.2, v5.0.0-10.4.11: a client must only be assigned the permissions it requires; a type not
		// registered for the client is refused, while a client with no registered list may use any supported type.
		if allowed != nil && !slices.Contains(allowed, detail.Type) {
			return errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("The OAuth 2.0 Client is not allowed to request one or more of the authorization details types.").WithDebugf("The OAuth 2.0 Client is not allowed to request authorization details type '%s'.", detail.Type))
		}

		// ASVS v5.0.0-2.2.1: input must be validated against an allowlist; a type without a configured handler is
		// refused.
		if _, ok := handlers[detail.Type]; !ok {
			return errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("One or more of the authorization details types is not supported.").WithDebugf("The authorization details type '%s' is not supported.", detail.Type))
		}
	}

	return nil
}

// ValidateAuthorizationDetails rejects details which fail ValidateAuthorizationDetailsTypes for the client of the
// request or which the type's handler does not accept.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-5
func ValidateAuthorizationDetails(ctx context.Context, config any, request Requester, details AuthorizationDetails) (err error) {
	if len(details) == 0 {
		return nil
	}

	if err = ValidateAuthorizationDetailsTypes(ctx, config, request.GetClient(), details); err != nil {
		return err
	}

	handlers := GetAuthorizationDetailsTypeHandlers(ctx, config)

	for _, detail := range details {
		// ASVS v5.0.0-2.2.1: input must match its expected structure; the handler of the type validates each object.
		if err = handlers[detail.Type].Validate(ctx, request, detail); err != nil {
			if _, ok := errors.AsType[*RFC6749Error](err); ok {
				return errorsx.WithStack(err)
			}

			return errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The authorization details object of type '%s' is invalid.", detail.Type).WithWrap(err).WithDebugError(err))
		}
	}

	return nil
}

// ParseRequestedAuthorizationDetails parses the 'authorization_details' parameter of form and rejects details which
// fail CheckAuthorizationDetailsMaxObjects or ValidateAuthorizationDetailsTypes. It does not call the type handlers:
// the caller validates the details with ValidateAuthorizationDetails or assigns them with AssignAuthorizationDetails.
// It returns nil without reading the parameter when no handlers are configured, and rejects the parameter when it is
// included more than once.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#section-3.1
func ParseRequestedAuthorizationDetails(ctx context.Context, config any, client Client, form url.Values) (details AuthorizationDetails, err error) {
	return parseRequestedAuthorizationDetails(ctx, config, client, form, true)
}

func parseRequestedAuthorizationDetails(ctx context.Context, config any, client Client, form url.Values, types bool) (details AuthorizationDetails, err error) {
	if !IsAuthorizationDetailsEnabled(ctx, config) {
		return nil, nil
	}

	// ASVS v5.0.0-15.3.7: defend against parameter pollution; a repeated authorization_details parameter is refused.
	if len(form[consts.FormParameterAuthorizationDetails]) > 1 {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The 'authorization_details' parameter must not be included more than once."))
	}

	if details, err = ParseAuthorizationDetails(form.Get(consts.FormParameterAuthorizationDetails)); err != nil {
		return nil, err
	}

	if err = CheckAuthorizationDetailsMaxObjects(ctx, config, details); err != nil {
		return nil, err
	}

	if !types {
		return details, nil
	}

	if err = ValidateAuthorizationDetailsTypes(ctx, config, client, details); err != nil {
		return nil, err
	}

	return details, nil
}

// AssignAuthorizationDetails returns the authorization details to assign to the access token of a token request made
// against a grant which carries the granted details. The handler of each type assigns the details of its type. A
// request without the 'authorization_details' parameter is assigned details of every granted type, and otherwise only
// details of the requested types, each of which must have been granted. The types must be ones the client may request
// and the authorization server supports, except that a granted 'openid_credential' detail carrying the
// CredentialMemberDerivedFromScope member is authorized by its scope and is not checked against the client.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-6
// See: https://www.rfc-editor.org/rfc/rfc9396#section-7
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
func AssignAuthorizationDetails(ctx context.Context, config any, request AccessRequester, granted AuthorizationDetails) (assigned AuthorizationDetails, err error) {
	requested := request.GetRequestedAuthorizationDetails()

	source, checked := requested, requested

	if len(source) == 0 {
		source, checked = granted, withoutScopeDerivedAuthorizationDetails(granted)
	}

	if err = ValidateAuthorizationDetailsTypes(ctx, config, request.GetClient(), checked); err != nil {
		return nil, err
	}

	handlers := GetAuthorizationDetailsTypeHandlers(ctx, config)

	var seen []string

	for _, detail := range source {
		if slices.Contains(seen, detail.Type) {
			continue
		}

		seen = append(seen, detail.Type)

		g, r := filterAuthorizationDetails(granted, detail.Type), filterAuthorizationDetails(requested, detail.Type)

		// ASVS v5.0.0-8.2.2, v5.0.0-10.4.11: only permissions that were granted may be assigned; a requested type that
		// was not granted is refused.
		if len(g) == 0 {
			return nil, errorsx.WithStack(errAuthorizationDetailsNotGranted(detail.Type))
		}

		handler, ok := handlers[detail.Type]
		if !ok {
			return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHint("One or more of the authorization details types is not supported.").WithDebugf("The authorization details type '%s' is not supported.", detail.Type))
		}

		var a AuthorizationDetails

		if a, err = handler.Assign(ctx, request, g, r); err != nil {
			if _, ok := errors.AsType[*RFC6749Error](err); ok {
				return nil, errorsx.WithStack(err)
			}

			return nil, errorsx.WithStack(errAuthorizationDetailsNotGranted(detail.Type).WithWrap(err).WithDebugError(err))
		}

		// ASVS v5.0.0-10.4.11: only permissions that were granted may be assigned; a request the granted details do not
		// cover is refused.
		if len(r) != 0 && len(a) == 0 {
			return nil, errorsx.WithStack(errAuthorizationDetailsNotGranted(detail.Type))
		}

		for _, d := range a {
			// ASVS v5.0.0-16.5.3: fail securely; assigned details of another type than the handler is for are refused.
			if d.Type != detail.Type {
				return nil, errorsx.WithStack(ErrServerError.WithDebugf("The authorization details type handler for type '%s' assigned an authorization details object of type '%s'.", detail.Type, d.Type))
			}
		}

		assigned = append(assigned, a...)
	}

	return assigned, nil
}

// DiscloseAuthorizationDetails returns the details assigned to the token of the request to disclose to the recipient.
// The details of a type whose handler implements AuthorizationDetailsTypeDisclosingHandler are those it discloses, and
// the details of any other type are disclosed unchanged.
//
// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.1
// See: https://www.rfc-editor.org/rfc/rfc9396#section-9.2
func DiscloseAuthorizationDetails(ctx context.Context, config any, request Requester, recipient AuthorizationDetailsRecipient) (disclosed AuthorizationDetails, err error) {
	details := request.GetGrantedAuthorizationDetails()
	if len(details) == 0 {
		return nil, nil
	}

	handlers := GetAuthorizationDetailsTypeHandlers(ctx, config)

	var seen []string

	for _, detail := range details {
		if slices.Contains(seen, detail.Type) {
			continue
		}

		seen = append(seen, detail.Type)

		typed := filterAuthorizationDetails(details, detail.Type)

		handler, ok := handlers[detail.Type].(AuthorizationDetailsTypeDisclosingHandler)
		if !ok {
			disclosed = append(disclosed, typed...)

			continue
		}

		var d AuthorizationDetails

		// ASVS v5.0.0-8.2.3: field-level access must be restricted to permitted consumers; the handler of the type
		// decides what the recipient is shown.
		if d, err = handler.Disclose(ctx, request, recipient, typed); err != nil {
			return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebugf("The authorization details type handler for type '%s' failed to disclose the authorization details: %s", detail.Type, err))
		}

		for _, x := range d {
			// ASVS v5.0.0-16.5.3: fail securely; disclosed details of another type than the handler is for are refused.
			if x.Type != detail.Type {
				return nil, errorsx.WithStack(ErrServerError.WithDebugf("The authorization details type handler for type '%s' disclosed an authorization details object of type '%s'.", detail.Type, x.Type))
			}
		}

		disclosed = append(disclosed, d...)
	}

	return disclosed, nil
}

// MatchAuthorizationDetails assigns each requested detail a distinct granted detail for which contains reports true,
// so one granted detail never justifies more than one requested detail. It returns the index of the granted detail
// matched to each requested detail, and false when there is no such assignment. It is a building block for an
// AuthorizationDetailsTypeHandler which assigns details one requested detail at a time.
func MatchAuthorizationDetails(granted, requested AuthorizationDetails, contains func(granted, requested AuthorizationDetail) bool) (matches []int, ok bool) {
	candidates := make([][]int, len(requested))

	for i, r := range requested {
		for j, g := range granted {
			if g.Type == r.Type && contains(g, r) {
				candidates[i] = append(candidates[i], j)
			}
		}

		if len(candidates[i]) == 0 {
			return nil, false
		}
	}

	assigned := make([]int, len(granted))

	for j := range assigned {
		assigned[j] = -1
	}

	for i := range requested {
		if !assignAuthorizationDetail(i, candidates, assigned, make([]bool, len(granted))) {
			return nil, false
		}
	}

	matches = make([]int, len(requested))

	for j, i := range assigned {
		if i != -1 {
			matches[i] = j
		}
	}

	return matches, true
}

// withoutScopeDerivedAuthorizationDetails returns the details other than the 'openid_credential' details derived from a
// granted scope.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
func withoutScopeDerivedAuthorizationDetails(details AuthorizationDetails) (filtered AuthorizationDetails) {
	for _, detail := range details {
		if _, derived := detail.Extra[CredentialMemberDerivedFromScope].(string); derived && detail.Type == AuthorizationDetailsTypeOpenIDCredential {
			continue
		}

		filtered = append(filtered, detail)
	}

	return filtered
}

func filterAuthorizationDetails(details AuthorizationDetails, t string) (filtered AuthorizationDetails) {
	for _, detail := range details {
		if detail.Type == t {
			filtered = append(filtered, detail.Clone())
		}
	}

	return filtered
}

func assignAuthorizationDetail(i int, candidates [][]int, assigned []int, visited []bool) bool {
	for _, j := range candidates[i] {
		if assigned[j] == -1 {
			assigned[j] = i

			return true
		}
	}

	for _, j := range candidates[i] {
		if visited[j] {
			continue
		}

		visited[j] = true

		if assignAuthorizationDetail(assigned[j], candidates, assigned, visited) {
			assigned[j] = i

			return true
		}
	}

	return false
}

func errAuthorizationDetailsNotGranted(t string) *RFC6749Error {
	return ErrInvalidAuthorizationDetails.WithHintf("The requested authorization details of type '%s' were not granted by the resource owner.", t)
}
