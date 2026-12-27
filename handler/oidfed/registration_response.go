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

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/clientmetadata"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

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
	// ASVS v5.0.0-9.2.1: a token is only used within its validity period, so no response is made for an expired
	// registration.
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

	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, which is the entity which registered.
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

	// ASVS v5.0.0-4.1.5: a sensitive message should have a signature in addition to TLS, so the response is signed.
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

	// ASVS v5.0.0-14.2.6, v5.0.0-15.3.1: only the required fields may be returned, so values which are not registered
	// metadata are removed.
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

		// See: https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
		if alg, ok := metadata[parameter.with].(string); ok && jwt.IsIntegratedEncryptionAlgStr(alg) {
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

	// ASVS v5.0.0-4.1.1: a response must have a Content-Type which matches its content.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	header.Set(consts.HeaderContentType, federation.MediaTypeExplicitRegistrationResponse)
	// ASVS v5.0.0-4.2.2: the Content-Length must match the length of the content.
	header.Set(headerContentLength, strconv.Itoa(len(response)))
	// ASVS v5.0.0-14.2.2, v5.0.0-14.3.2: sensitive responses must not be cached, and this one can have a client secret.
	header.Set(headerCacheControl, cacheControlNoStore)
	header.Set(consts.HeaderPragma, consts.PragmaNoCache)

	rw.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(rw, response) //nolint:gosec // G705: a JWT which is written with its content type, not HTML.
}
