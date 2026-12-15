// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/clientmetadata"
	"authelia.com/provider/oauth2/internal/consts"
)

// informationalMembers are the informational metadata parameters which are not members of the
// oauth2.ClientRegistrationMetadata.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.2
var informationalMembers = []string{
	consts.DiscoveryOrganizationName,
	consts.DiscoveryDisplayName,
	consts.DiscoveryDescription,
	consts.DiscoveryKeywords,
	consts.DiscoveryInformationURI,
	consts.DiscoveryOrganizationURI,
}

// responseDefaults are the metadata parameters which have a default value that a client without them has at this
// authorization server, some only in the presence of another one.
//
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
var responseDefaults = []struct {
	name  string
	value any
	with  string
}{
	{consts.ClientMetadataApplicationType, consts.ApplicationTypeWeb, ""},
	{consts.ClientMetadataIDTokenSignedResponseAlg, string(jose.RS256), ""},
	{"require_auth_time", false, ""},
	{"require_signed_request_object", false, ""},
	{"require_pushed_authorization_requests", false, ""},
	{"tls_client_certificate_bound_access_tokens", false, ""},
	{"dpop_bound_access_tokens", false, ""},
	{"backchannel_logout_session_required", false, consts.ClientMetadataBackChannelLogoutURI},
	{"frontchannel_logout_session_required", false, consts.ClientMetadataFrontChannelLogoutURI},
	{consts.ClientMetadataIDTokenEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataIDTokenEncryptedResponseAlg},
	{consts.ClientMetadataUserinfoEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataUserinfoEncryptedResponseAlg},
	{consts.ClientMetadataAuthorizationEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataAuthorizationEncryptedResponseAlg},
	{consts.ClientMetadataIntrospectionEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataIntrospectionEncryptedResponseAlg},
	{consts.ClientMetadataAccessTokenEncryptedResponseEnc, string(jose.A128CBC_HS256), consts.ClientMetadataAccessTokenEncryptedResponseAlg},
}

// respond returns the signed response for the registration, which is stored next without a change of what the response
// tells. The secret is empty for a client without one.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
func (h *RegistrationHandler) respond(ctx context.Context, e *enrollment, chain *federation.TrustChain, registration *oauth2.OpenIDFederationRegistration, secret string) (response string, err error) {
	r, id := h.config.Resolver, registration.ID

	if len(chain.Statements) < 2 {
		return "", errServer("The Trust Chain of the Federation Entity %q has no statement of a superior.", id)
	}

	now := r.now(ctx)

	// The client secret may have been made slowly.
	if !now.Before(registration.ExpiresAt) {
		return "", errExpired(id)
	}

	var registered map[string]any

	if registered, err = responseMetadata(registration, chain.Metadata[federation.EntityTypeOpenIDRelyingParty], secret); err != nil {
		return "", errServer("The metadata of the Federation Entity %q could not be encoded: %s.", id, quote(err))
	}

	// The entity compares the Entity Types with those of its request, and a superior creates none.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
	metadata := maps.Clone(chain.Metadata)
	metadata[federation.EntityTypeOpenIDRelyingParty] = registered

	statement := &federation.EntityStatement{
		Issuer:         r.config.Issuer,
		Subject:        id,
		Audience:       []string{id},
		IssuedAt:       now.Unix(),
		ExpiresAt:      registration.ExpiresAt.Unix(),
		TrustAnchor:    registration.TrustAnchor,
		AuthorityHints: []string{chain.Statements[1].Issuer},
		Metadata:       metadata,
	}

	parts := &federation.StatementSigning{}

	parts.JWKS, _ = e.request.RawClaim(consts.ClientMetadataJSONWebKeys)

	response, err = federation.SignEntityStatement(ctx, h.config.Signer, statement, federation.KindExplicitRegistrationResponse, parts, r.options(ctx))

	switch {
	case ctx.Err() != nil:
		return "", errTemporary("The response for the Federation Entity %q was not signed in time: %s.", id, quote(cmp.Or(err, ctx.Err())))
	case err != nil:
		return "", errServer("The response for the Federation Entity %q could not be signed: %s.", id, quote(err))
	default:
		return response, nil
	}
}

// responseMetadata returns the registered metadata and the credentials of the client, with the parameters of the
// resolved metadata which isRepeated. The Extra of the registered metadata may have what a Filter noted there, and is
// not read.
//
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1
func responseMetadata(registration *oauth2.OpenIDFederationRegistration, resolved map[string]any, secret string) (metadata map[string]any, err error) {
	registered := *registration.Metadata

	registered.Extra = nil

	var data []byte

	if data, err = json.Marshal(&registered); err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	if err = decoder.Decode(&metadata); err != nil {
		return nil, err
	}

	for name, value := range resolved {
		if isRepeated(name) {
			metadata[name] = value
		}
	}

	for _, parameter := range responseDefaults {
		if _, ok := metadata[parameter.name]; ok {
			continue
		}

		if _, ok := metadata[parameter.with]; ok || parameter.with == "" {
			metadata[parameter.name] = parameter.value
		}
	}

	metadata[consts.ClientRegistrationResponseClientID] = registration.ID
	metadata[consts.ClientRegistrationResponseClientIDIssuedAt] = registration.RegisteredAt.Unix()

	if secret != "" {
		metadata[consts.ClientRegistrationResponseClientSecret] = secret
		metadata[consts.ClientRegistrationResponseClientSecretExpiresAt] = registration.ExpiresAt.Unix()
	}

	return metadata, nil
}

// isRepeated reports whether the response tells the parameter although it is not a member of the registered metadata.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-14
func isRepeated(name string) (repeated bool) {
	return name == memberRegistrationTypes || name == consts.DiscoverySignedJWKSURI ||
		slices.Contains(informationalMembers, name) || clientmetadata.IsLanguageTagged(name, informationalMembers)
}

// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
// See: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1
func writeResponse(rw http.ResponseWriter, response string) {
	header := rw.Header()

	header.Set(consts.HeaderContentType, federation.MediaTypeExplicitRegistrationResponse)
	header.Set(headerContentLength, strconv.Itoa(len(response)))
	header.Set(headerCacheControl, cacheControlNoStore)
	header.Set(consts.HeaderPragma, consts.PragmaNoCache)

	rw.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(rw, response) //nolint:gosec // G705: a JWT which is written with its content type, not HTML.
}
