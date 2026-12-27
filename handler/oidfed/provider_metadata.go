// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
)

// ProviderMetadata returns the metadata of the Entity Type 'openid_provider' for the OpenID Provider Metadata, which
// is that of oauth2.Provider.NewOpenIDConnectProviderMetadata. It has every member of the document other than
// 'signed_metadata', as the Entity Configuration is signed itself, and shares no memory with it. A number is a
// [json.Number].
//
// An error is returned when the metadata is nil, the 'issuer' is not an Entity Identifier, the 'jwks_uri' or the
// 'signed_jwks_uri' is not an 'https' URL, or federation.ParseJWKS refuses the 'jwks'. The 'issuer' MUST be the Entity
// Identifier of the Entity which publishes the metadata, which entity.New and every build of an Entity Configuration
// check.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func ProviderMetadata(metadata *oauth2.OpenIDConnectProviderMetadata) (entity map[string]any, err error) {
	if metadata == nil {
		return nil, errors.New("oidfed: the OpenID Provider metadata is nil")
	}

	if err = validateIssuer(metadata.Issuer); err != nil {
		return nil, err
	}

	return providerMetadata(metadata)
}

// AuthorizationServerMetadata returns the metadata of the Entity Type 'oauth_authorization_server' for the OAuth 2.0
// Authorization Server Metadata, which is that of oauth2.Provider.NewOAuth2AuthorizationServerMetadata, by the rules of
// ProviderMetadata.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.4
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func AuthorizationServerMetadata(metadata *oauth2.OAuth2AuthorizationServerMetadata) (entity map[string]any, err error) {
	if metadata == nil {
		return nil, errors.New("oidfed: the authorization server metadata is nil")
	}

	if err = validateIssuer(metadata.Issuer); err != nil {
		return nil, err
	}

	if err = validateKeyMembers(metadata); err != nil {
		return nil, err
	}

	document := *metadata
	document.SignedMetadata = ""

	return toParameters(document)
}

// EntityMetadata returns the Metadata of an entity.Config for an OpenID Provider: the metadata of ProviderMetadata for
// the Entity Type 'openid_provider', and the informational metadata parameters for the Entity Type
// 'federation_entity', which is absent when they are nil. They are copied when EntityMetadata is called.
//
// The provider is oauth2.Provider.NewOpenIDConnectProviderMetadata or a function which calls it. It is called for every
// build of the Entity Configuration, so that a change of the configuration is published, with the context of the build
// and not that of a request: an issuer which is derived from a request must be set by the function. It must return
// when the context ends, which is 10 seconds after the build started. The first build is that of entity.New, which a
// slow provider blocks for as long.
//
// An 'issuer' which is not the EntityID of the entity.Config is not an error of the returned function. The Entity
// compares it when the metadata has passed every other check, and entity.New returns that error.
//
// Every other failure, which is an error of the provider, no metadata without an error, or metadata which
// ProviderMetadata refuses, is an error of the returned function and fails the build. The Entity gives it to the
// OnError of its Config, serves the last Entity Configuration for a limited time and a server error otherwise, as
// entity.Entity.EntityConfiguration describes. As entity.New returns no error for such a failure, a configuration which
// is never right is found by a call of the provider when the authorization server starts.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.3
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func EntityMetadata(provider func(ctx context.Context) (metadata *oauth2.OpenIDConnectProviderMetadata, err error), informational map[string]any) (source func(ctx context.Context) (metadata federation.Metadata, err error)) {
	raw, rerr := json.Marshal(informational)

	return func(ctx context.Context) (metadata federation.Metadata, err error) {
		if provider == nil {
			return nil, errors.New("oidfed: the function which provides the OpenID Provider metadata is nil")
		}

		if rerr != nil {
			return nil, fmt.Errorf("oidfed: the informational metadata of the Entity Type '%s' could not be marshaled: %w", federation.EntityTypeFederationEntity, rerr)
		}

		document, err := provider(ctx)
		if err != nil {
			return nil, fmt.Errorf("oidfed: the OpenID Provider metadata could not be obtained: %w", err)
		}

		if document == nil {
			return nil, errors.New("oidfed: the OpenID Provider metadata is nil")
		}

		metadata = federation.Metadata{}

		if metadata[federation.EntityTypeOpenIDProvider], err = providerMetadata(document); err != nil {
			return nil, err
		}

		if informational != nil {
			if metadata[federation.EntityTypeFederationEntity], err = decodeParameters(raw); err != nil {
				return nil, err
			}
		}

		return metadata, nil
	}
}

func providerMetadata(metadata *oauth2.OpenIDConnectProviderMetadata) (entity map[string]any, err error) {
	if err = validateKeyMembers(&metadata.OAuth2AuthorizationServerMetadata); err != nil {
		return nil, err
	}

	document := *metadata
	document.SignedMetadata = ""

	return toParameters(document)
}

func validateIssuer(issuer string) (err error) {
	if err = federation.ValidateEntityIdentifier(issuer); err != nil {
		return fmt.Errorf("oidfed: the '%s' '%s' of the metadata is not an Entity Identifier: %w", consts.DiscoveryIssuer, issuer, err)
	}

	return nil
}

func validateKeyMembers(metadata *oauth2.OAuth2AuthorizationServerMetadata) (err error) {
	if err = validateKeyURL(consts.DiscoveryJWKSURI, metadata.JWKSURI); err != nil {
		return err
	}

	if metadata.OpenIDFederationMetadata == nil {
		return nil
	}

	if err = validateKeyURL(consts.DiscoverySignedJWKSURI, metadata.SignedJWKSURI); err != nil {
		return err
	}

	if metadata.JWKS == nil {
		return nil
	}

	raw, err := json.Marshal(metadata.JWKS)
	if err == nil {
		_, _, err = federation.ParseJWKS(raw, nil)
	}

	if err != nil {
		return fmt.Errorf("oidfed: the '%s' of the metadata is refused: %w", consts.DiscoveryJWKS, err)
	}

	return nil
}

func validateKeyURL(name, value string) (err error) {
	if value == "" {
		return nil
	}

	// ASVS v5.0.0-1.2.2, v5.0.0-12.2.1: only safe URL schemes are permitted and TLS must be used, so a published
	// endpoint must be an https URL.
	if u, perr := url.Parse(value); perr != nil || u.Scheme != consts.SchemeHTTPS || u.Hostname() == "" {
		return fmt.Errorf("oidfed: the '%s' '%s' of the metadata is not an 'https' URL", name, value)
	}

	return nil
}

func toParameters(document any) (parameters map[string]any, err error) {
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("oidfed: the metadata could not be marshaled: %w", err)
	}

	return decodeParameters(raw)
}

func decodeParameters(raw []byte) (parameters map[string]any, err error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(&parameters); err != nil {
		return nil, fmt.Errorf("oidfed: the metadata is not a JSON object: %w", err)
	}

	return parameters, nil
}
