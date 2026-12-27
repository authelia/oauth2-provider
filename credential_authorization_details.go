// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/x/errorsx"
)

// OpenIDCredentialAuthorizationDetailsTypeHandler is the AuthorizationDetailsTypeHandler of the 'openid_credential'
// authorization details type of the co-located Credential Issuer. A detail names a credential configuration of
// the Credential Issuer by its 'credential_configuration_id'. Members this handler does not know are accepted and
// preserved. At the token endpoint each assigned detail carries one 'credential_identifiers' value, the
// 'credential_configuration_id' itself. It does not limit disclosure, so a JWT access token carries the details
// unfiltered.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
type OpenIDCredentialAuthorizationDetailsTypeHandler struct {
	Config interface {
		CredentialIssuerConfigProvider
		IssuerProvider
	}
}

// Type implements AuthorizationDetailsTypeHandler.
func (h *OpenIDCredentialAuthorizationDetailsTypeHandler) Type() string {
	return AuthorizationDetailsTypeOpenIDCredential
}

// Validate implements AuthorizationDetailsTypeHandler. The 'credential_configuration_id' must name a supported
// credential configuration, 'locations' when present must contain the Credential Issuer Identifier, and each
// 'claims' element must have a valid claims path pointer, no repeated or contradictory path, and a boolean 'mandatory'
// when present. Every other member is accepted.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.1
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-B.1
func (h *OpenIDCredentialAuthorizationDetailsTypeHandler) Validate(ctx context.Context, _ Requester, detail AuthorizationDetail) (err error) {
	var id string

	if id, err = openIDCredentialConfigurationID(detail); err != nil {
		return err
	}

	// ASVS v5.0.0-2.2.1: Input must be checked against an allowlist. Only a configured credential configuration can be
	// requested.
	if h.Config.GetCredentialIssuerConfig(ctx).Configuration(id) == nil {
		return fmt.Errorf("the credential configuration '%s' is not supported", id)
	}

	// ASVS v5.0.0-2.2.1: The locations of the detail, when present, must name this Credential Issuer.
	if issuer := h.Config.GetIssuer(ctx); detail.Locations != nil && !slices.Contains(detail.Locations, issuer) {
		return fmt.Errorf("the 'locations' member must contain the Credential Issuer Identifier '%s'", issuer)
	}

	if claims, ok := detail.Extra[CredentialMemberClaims]; ok {
		return validateOpenIDCredentialClaims(claims)
	}

	return nil
}

// Assign implements AuthorizationDetailsTypeHandler. It assigns the granted details whose configuration a requested
// detail names, or every granted detail when none is requested, each with 'credential_identifiers' set to its
// 'credential_configuration_id' in place of any value the client supplied. A detail derived from a scope is always
// assigned. A configuration granted by more than one detail fails, so each 'credential_identifiers' value is unique in
// the token. At the refresh token grant a detail derived from a scope is not granted unless the request is granted
// that scope.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2
func (h *OpenIDCredentialAuthorizationDetailsTypeHandler) Assign(_ context.Context, request AccessRequester, granted, requested AuthorizationDetails) (assigned AuthorizationDetails, err error) {
	// RFC 6749 Section 7 and OpenID4VCI 1.0 Section 5.1.2: a detail derived from a scope lapses with the scope.
	// ASVS v5.0.0-8.2.2: Access to data must be limited to what was granted. A detail derived from a scope is dropped
	// on refresh with that scope.
	if request != nil && request.GetGrantTypes().ExactOne(string(GrantTypeRefreshToken)) {
		scopes := request.GetGrantedScopes()

		granted = slices.DeleteFunc(slices.Clone(granted), func(detail AuthorizationDetail) bool {
			scope, ok := detail.Extra[CredentialMemberDerivedFromScope].(string)

			return ok && !scopes.Has(scope)
		})
	}

	ids := make([]string, len(granted))

	for i, detail := range granted {
		if ids[i], err = openIDCredentialConfigurationID(detail); err != nil {
			return nil, err
		}

		// OpenID4VCI 1.0 Section 6.2.
		// ASVS v5.0.0-2.2.3: Combined values must be consistent. A credential identifier can not be repeated.
		if slices.Contains(ids[:i], ids[i]) {
			return nil, errorsx.WithStack(ErrInvalidAuthorizationDetails.WithHintf("The credential configuration '%s' is granted by more than one authorization details object.", ids[i]))
		}
	}

	var selected []string

	for _, detail := range requested {
		var id string

		if id, err = openIDCredentialConfigurationID(detail); err != nil {
			return nil, err
		}

		// ASVS v5.0.0-8.2.2: Access to data must be limited to what was granted. Only an identifier which was assigned
		// to the grant can be requested.
		if !slices.Contains(ids, id) {
			return nil, fmt.Errorf("the credential configuration '%s' was not granted", id)
		}

		selected = append(selected, id)
	}

	for i, detail := range granted {
		// OpenID4VCI 1.0 Section 5.1.2: a detail derived from a scope is authorized by the scope, not the request.
		if _, derived := detail.Extra[CredentialMemberDerivedFromScope].(string); len(requested) != 0 && !derived && !slices.Contains(selected, ids[i]) {
			continue
		}

		detail = detail.Clone()

		if detail.Extra == nil {
			detail.Extra = map[string]any{}
		}

		// ASVS v5.0.0-15.3.3: A client must not set fields it does not own. The credential identifiers are always those
		// of the server.
		detail.Extra[CredentialMemberIdentifiers] = []any{ids[i]}

		assigned = append(assigned, detail)
	}

	return assigned, nil
}

// CredentialConfigurationIDs returns the distinct 'credential_configuration_id' values of the 'openid_credential'
// details, in order.
func CredentialConfigurationIDs(details AuthorizationDetails) (ids []string) {
	for _, detail := range details {
		if detail.Type != AuthorizationDetailsTypeOpenIDCredential {
			continue
		}

		if id, err := openIDCredentialConfigurationID(detail); err == nil && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}

	return ids
}

func openIDCredentialConfigurationID(detail AuthorizationDetail) (id string, err error) {
	value, ok := detail.Extra[CredentialMemberConfigurationID]
	if !ok {
		return "", errors.New("the 'credential_configuration_id' member is required")
	}

	// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. Each identifier must be a string.
	if id, ok = value.(string); !ok {
		return "", errors.New("the 'credential_configuration_id' member must be a string")
	}

	return id, nil
}

// validateOpenIDCredentialClaims applies OpenID4VCI 1.0 Section 5.1.1 and Appendix B.1 and B.3.
func validateOpenIDCredentialClaims(value any) (err error) {
	// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. The claims must be an array.
	claims, ok := value.([]any)
	if !ok || len(claims) == 0 {
		return errors.New("the 'claims' member must be a non-empty array")
	}

	paths := make([]claimspath.Pointer, 0, len(claims))

	for i, element := range claims {
		claim, ok := element.(map[string]any)
		if !ok {
			return fmt.Errorf("the 'claims' member element at index %d must be an object", i)
		}

		if mandatory, ok := claim[vciParameterClaimMandatory]; ok {
			// ASVS v5.0.0-15.3.5: Untrusted values must have the expected type. The mandatory member must be a boolean.
			if _, ok = mandatory.(bool); !ok {
				return fmt.Errorf("the 'claims' member element at index %d has a 'mandatory' member which is not a boolean", i)
			}
		}

		var data []byte

		if data, err = json.Marshal(claim[vciParameterClaimPath]); err != nil {
			return fmt.Errorf("the 'claims' member element at index %d has an invalid 'path': %w", i, err)
		}

		var path claimspath.Pointer

		if err = json.Unmarshal(data, &path); err == nil {
			err = path.Validate()
		}

		if err != nil {
			return fmt.Errorf("the 'claims' member element at index %d has an invalid 'path': %w", i, err)
		}

		// OpenID4VCI 1.0 Appendix B.3.
		for j, other := range paths {
			if isContradictoryClaimsPath(other, path) {
				return fmt.Errorf("the 'claims' member elements at index %d and %d are repeated or contradictory", j, i)
			}
		}

		paths = append(paths, path)
	}

	return nil
}
