// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/go-resilient/resilient"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/iox"
	"authelia.com/provider/oauth2/internal/slicesx"
)

type entityMetadata struct {
	client  *oauth2.ClientRegistrationMetadata
	jwks    json.RawMessage
	signed  string
	expires time.Time
}

func buildKnownMembers() (members []string) {
	members = append(slices.Clone(responseMembers), consts.DiscoverySignedJWKSURI, consts.DiscoveryTokenEndpointAuthMethodsSupported, memberRegistrationTypes)

	t := reflect.TypeFor[oauth2.ClientRegistrationMetadata]()

	for field := range t.Fields() {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			members = append(members, name)
		}
	}

	return members
}

//nolint:gocyclo
func decodeMetadata(chain *federation.TrustChain, registrationType string, scopes []string) (metadata *entityMetadata, err error) {
	parameters, ok := chain.Metadata[federation.EntityTypeOpenIDRelyingParty]
	if !ok {
		// The metadata of an Explicit Registration is that of a Relying Party.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
		if registrationType == oauth2.OpenIDFederationRegistrationTypeExplicit {
			return nil, errMetadata(nil, "The entity has no metadata of the %q entity type.", federation.EntityTypeOpenIDRelyingParty)
		}

		if parameters, ok = chain.Metadata[federation.EntityTypeOAuthClient]; !ok {
			return nil, errMetadata(nil, "The entity has no metadata of the %q or %q entity type.", federation.EntityTypeOpenIDRelyingParty, federation.EntityTypeOAuthClient)
		}
	}

	if value, ok := parameters[memberRegistrationTypes]; ok {
		if types, isStrings := stringsOf(value); !isStrings || !slices.Contains(types, registrationType) {
			text := fmt.Sprintf("The %q metadata parameter does not have the value %q.", memberRegistrationTypes, registrationType)

			return nil, errMetadata(&detailError{text: text, cause: errRegistrationType}, "%s", text)
		}
	}

	metadata = &entityMetadata{client: &oauth2.ClientRegistrationMetadata{}}

	raw := make(map[string]any, len(parameters))

	for name, value := range parameters {
		// A case variant of a known name is refused rather than ignored.
		for _, known := range knownMembers {
			// ASVS v5.0.0-1.5.3, v5.0.0-15.3.3: parsers must read the same data in the same way, so a case variant of a
			// known parameter is refused.
			if name != known && strings.EqualFold(name, known) {
				return nil, errMetadata(nil, "The metadata parameter %q is a case variant of %q.", name, known)
			}
		}

		switch {
		// ASVS v5.0.0-15.3.3: only permitted fields may be set, so parameters which this server assigns are ignored.
		case slices.Contains(responseMembers, name):
			continue
		case name == consts.ClientMetadataJSONWebKeys:
			if metadata.jwks, err = json.Marshal(value); err != nil {
				return nil, errMetadata(err, "The %q metadata parameter could not be encoded: %s.", name, quote(err))
			}

			continue
		case name == consts.DiscoverySignedJWKSURI:
			if metadata.signed, ok = value.(string); !ok || metadata.signed == "" {
				return nil, errMetadata(nil, "The %q metadata parameter is not a string with a value.", name)
			}

			continue
		case len(name) >= len(memberSuffixAlgorithm) && strings.EqualFold(name[len(name)-len(memberSuffixAlgorithm):], memberSuffixAlgorithm):
			// An automatic client has no secret, and only the digest of the secret of an explicit one is stored.
			//
			// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1
			// ASVS v5.0.0-9.1.2: only algorithms of an allowlist may be used, so those keyed with a client secret,
			// which is not stored, are refused.
			if alg, isString := value.(string); isString && isSecretAlgorithm(alg) {
				return nil, errMetadata(nil, "The %q metadata parameter has the value %q which requires a client secret.", name, alg)
			}
		}

		raw[name] = value
	}

	var data []byte

	if data, err = json.Marshal(raw); err == nil {
		err = json.Unmarshal(data, metadata.client)
	}

	if err != nil {
		return nil, errMetadata(err, "The metadata has a parameter of the wrong type: %s.", quote(err))
	}

	if _, ok = raw[consts.ClientMetadataScope]; !ok && slices.Contains(scopes, consts.ScopeOpenID) {
		metadata.client.Scope = consts.ScopeOpenID
	}

	if err = applyDefaults(metadata.client, raw); err != nil {
		return nil, err
	}

	if err = validateURIs(metadata.client); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.2: the algorithm none must not be permitted for a self-contained token.
	if registrationType == oauth2.OpenIDFederationRegistrationTypeAutomatic && metadata.client.RequestObjectSigningAlg == consts.JSONWebTokenAlgNone {
		return nil, errMetadata(nil, "The %q metadata parameter has the value %q which automatic registration does not permit.", consts.ClientMetadataRequestObjectSigningAlg, consts.JSONWebTokenAlgNone)
	}

	return metadata, nil
}

// applyDefaults sets the default of a parameter which is absent. One without a value is not absent: a metadata policy
// of a superior can leave none.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.1.5
func applyDefaults(metadata *oauth2.ClientRegistrationMetadata, parameters map[string]any) (err error) {
	if _, ok := parameters[consts.ClientMetadataGrantTypes]; !ok {
		metadata.GrantTypes = []string{consts.GrantTypeAuthorizationCode}
	}

	if _, ok := parameters[consts.ClientMetadataResponseTypes]; !ok && slices.Contains(metadata.GrantTypes, consts.GrantTypeAuthorizationCode) {
		metadata.ResponseTypes = []string{consts.ResponseTypeAuthorizationCodeFlow}
	}

	// The default of these is applied where they are used, which does not know whether they were absent.
	for name, empty := range map[string]bool{
		consts.ClientMetadataResponseModes:           len(metadata.ResponseModes) == 0,
		consts.ClientMetadataTokenEndpointAuthMethod: metadata.TokenEndpointAuthMethod == "",
	} {
		if _, ok := parameters[name]; ok && empty {
			return errMetadata(nil, "The %q metadata parameter has no value.", name)
		}
	}

	return nil
}

func stringsOf(value any) (values []string, ok bool) {
	switch v := value.(type) {
	case []string:
		return v, true
	case []any:
		for _, element := range v {
			s, isString := element.(string)
			if !isString {
				return nil, false
			}

			values = append(values, s)
		}

		return values, true
	default:
		return nil, false
	}
}

func isSecretAlgorithm(alg string) (secret bool) {
	upper := strings.ToUpper(alg)

	return strings.HasPrefix(upper, "HS") || strings.HasPrefix(upper, "PBES2-") || slicesx.ContainsFold(secretKeyWrapAlgorithms, alg)
}

func validateURIs(metadata *oauth2.ClientRegistrationMetadata) (err error) {
	for _, uri := range []struct {
		name   string
		plain  bool
		values []string
	}{
		{consts.ClientMetadataClientURI, true, []string{metadata.ClientURI}},
		{consts.ClientMetadataLogoURI, true, []string{metadata.LogoURI}},
		{consts.ClientMetadataTOSURI, true, []string{metadata.TOSURI}},
		{consts.ClientMetadataPolicyURI, true, []string{metadata.PolicyURI}},
		{consts.ClientMetadataJSONWebKeysURI, false, []string{metadata.JSONWebKeysURI}},
		{consts.ClientMetadataSectorIdentifierURI, false, []string{metadata.SectorIdentifierURI}},
		{consts.ClientMetadataInitiateLoginURI, false, []string{metadata.InitiateLoginURI}},
		{consts.ClientMetadataBackChannelLogoutURI, false, []string{metadata.BackChannelLogoutURI}},
		{consts.ClientMetadataFrontChannelLogoutURI, false, []string{metadata.FrontChannelLogoutURI}},
		{consts.ClientMetadataBackChannelClientNotificationEndpoint, false, []string{metadata.BackChannelClientNotificationEndpoint}},
		{consts.ClientMetadataRequestURIs, false, metadata.RequestURIs},
	} {
		for _, value := range uri.values {
			if value == "" {
				continue
			}

			parsed, perr := url.Parse(value)

			// ASVS v5.0.0-1.2.2, v5.0.0-10.4.7: only safe URL schemes may be registered, so a URI such as javascript:
			// or data: is refused.
			if perr != nil || parsed.Hostname() == "" || (parsed.Scheme != consts.SchemeHTTPS && (!uri.plain || parsed.Scheme != consts.SchemeHTTP)) {
				return errMetadata(nil, "The %q metadata parameter has the value %q which is not a URL with a permitted scheme.", uri.name, value)
			}
		}
	}

	return nil
}

func (r *Resolver) resolveKeys(ctx context.Context, chain *federation.TrustChain, metadata *entityMetadata) (err error) {
	client := metadata.client

	switch {
	case metadata.signed != "":
		if client.JSONWebKeys, metadata.expires, err = r.fetchSignedJWKS(ctx, chain, metadata.signed); err != nil {
			return err
		}
	case metadata.jwks != nil:
		if client.JSONWebKeys, metadata.expires, err = federation.ParseJWKS(metadata.jwks, r.options(ctx)); err != nil {
			return toRFC6749(err)
		}
	case client.JSONWebKeysURI != "":
		return nil
	case chain.IsRegistrationRequest():
		// A client with a secret needs no key, and the authentication method of any other one is refused without keys.
		return nil
	default:
		return errMetadata(nil, "The metadata has none of the parameters %q, %q and %q.", consts.DiscoverySignedJWKSURI, consts.ClientMetadataJSONWebKeys, consts.ClientMetadataJSONWebKeysURI)
	}

	client.JSONWebKeysURI = ""

	return nil
}

// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
//
//nolint:gocyclo
func (r *Resolver) fetchSignedJWKS(ctx context.Context, chain *federation.TrustChain, location string) (jwks *jose.JSONWebKeySet, expires time.Time, err error) {
	// The resilient.Client uses one which is not guarded when it has no http.Client.
	// ASVS v5.0.0-1.3.6: outbound requests need protection against SSRF, so nothing is fetched without a guarded HTTP
	// client.
	if r.config.HTTPClient == nil || r.config.HTTPClient.HTTPClient == nil {
		return nil, time.Time{}, errServer("The signed JWK Set %q was not fetched as no HTTP client is configured.", location)
	}

	parsed, perr := url.Parse(location)

	// ASVS v5.0.0-1.2.2, v5.0.0-12.3.1: only safe URL schemes are permitted and outbound connections must use TLS, so
	// the location must be an https URL.
	if perr != nil || parsed.Scheme != consts.SchemeHTTPS || parsed.Hostname() == "" || parsed.User != nil || strings.Contains(location, "#") {
		return nil, time.Time{}, errMetadata(nil, "The %q metadata parameter has the value %q which is not an 'https' URL without a fragment.", consts.DiscoverySignedJWKSURI, location)
	}

	var (
		request  *http.Request
		response *http.Response
	)

	if request, err = http.NewRequestWithContext(ctx, http.MethodGet, location, nil); err != nil {
		return nil, time.Time{}, errMetadata(err, "The request for the signed JWK Set %q could not be built: %s.", location, quote(err))
	}

	request.Header.Set(consts.HeaderAccept, federation.MediaTypeJWKSet)

	// ASVS v5.0.0-15.3.2: a backend call must not follow redirects unless that is intended, so none is followed.
	client := oauth2.HTTPClientWithoutRedirects(r.config.HTTPClient)

	client.HTTPClient.Jar = nil

	if response, err = client.Do(request); err != nil {
		// The client has a limit of its own, which a response can exceed before the one of the resolver is checked.
		if errors.Is(err, resilient.ErrBodyTooLarge) {
			return nil, time.Time{}, errMetadata(err, "The signed JWK Set %q is larger than the HTTP client permits: %s.", location, quote(err))
		}

		return nil, time.Time{}, errTemporary("The signed JWK Set %q could not be fetched: %s.", location, quote(err))
	}

	defer response.Body.Close()

	switch status := response.StatusCode; {
	case status == http.StatusOK:
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= http.StatusInternalServerError:
		return nil, time.Time{}, errTemporary("The signed JWK Set %q was served with the status code %d but 200 is required.", location, status)
	// ASVS v5.0.0-16.5.1: internal details must not reach the consumer, so the status code is only in the debug text.
	default:
		return nil, time.Time{}, errMetadata(errSignedJWKS, "The signed JWK Set %q was served with the status code %d but 200 is required.", location, status)
	}

	// ASVS v5.0.0-2.2.1: input must be validated against the expected structure, so another media type is refused.
	if mediaType, _, merr := mime.ParseMediaType(response.Header.Get(consts.HeaderContentType)); merr != nil || mediaType != federation.MediaTypeJWKSet {
		return nil, time.Time{}, errMetadata(errSignedJWKS, "The signed JWK Set %q was served with the media type %q but %q is required.", location, mediaType, federation.MediaTypeJWKSet)
	}

	var (
		body  []byte
		large bool
	)

	// A body which ends after the context may have ended with the request.
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so at most 256 KiB of the response are read.
	if body, large, err = iox.ReadLimited(response.Body, maxSignedJWKSBytes); err == nil {
		err = ctx.Err()
	}

	if errors.Is(err, resilient.ErrBodyTooLarge) {
		return nil, time.Time{}, errMetadata(err, "The signed JWK Set %q is larger than the HTTP client permits: %s.", location, quote(err))
	}

	if err != nil {
		return nil, time.Time{}, errTemporary("The signed JWK Set %q could not be read: %s.", location, quote(err))
	}

	if large {
		return nil, time.Time{}, errMetadata(errors.New("the response body is too large"), "The signed JWK Set %q is larger than %d bytes.", location, maxSignedJWKSBytes)
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, which are those of the entity
	// in its validated Trust Chain.
	if jwks, expires, err = federation.VerifySignedJWKS(string(body), chain.Subject, chain.Statements[0].JWKS, r.options(ctx)); err != nil {
		return nil, time.Time{}, toRFC6749(err)
	}

	return jwks, expires, nil
}
