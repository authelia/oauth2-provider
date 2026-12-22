// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenIDFederationRegistrationType(t *testing.T) {
	var absent *registeredPointerClient

	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		{"ShouldReturnEmptyForNil", nil, ""},
		{"ShouldReturnEmptyForAClientWithoutTheMethod", struct{}{}, ""},
		{"ShouldReturnEmptyForANilPointer", absent, ""},
		{"ShouldReturnEmptyForAClientReportingNone", registeredClient(""), ""},
		{"ShouldReturnAutomatic", registeredClient("automatic"), "automatic"},
		{"ShouldReturnExplicit", registeredClient("explicit"), "explicit"},
		{"ShouldReturnTheTypeOfAPointer", &registeredPointerClient{registration: "automatic"}, "automatic"},
		{"ShouldNotTreatADocumentClientAsRegistered", markedClient(true), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, OpenIDFederationRegistrationType(tc.have))
		})
	}
}

func TestOpenIDFederationRegistrationTypeThroughDecorators(t *testing.T) {
	const registration = "automatic"

	testCases := []struct {
		name       string
		registered Client
		plain      Client
	}{
		{"ShouldForwardThroughJAR", &decoratedJARClient{JARClient: registeredJARClient{}}, &decoratedJARClient{JARClient: markedJARClient{}}},
		{"ShouldForwardThroughIDToken", &decoratedIDTokenClient{IDTokenClient: registeredIDTokenClient{}}, &decoratedIDTokenClient{IDTokenClient: markedIDTokenClient{}}},
		{"ShouldForwardThroughJARM", &decoratedJARMClient{JARMClient: registeredJARMClient{}}, &decoratedJARMClient{JARMClient: markedJARMClient{}}},
		{"ShouldForwardThroughUserInfo", &decoratedUserInfoClient{UserInfoClient: registeredUserInfoClient{}}, &decoratedUserInfoClient{UserInfoClient: markedUserInfoClient{}}},
		{"ShouldForwardThroughJWTProfileAccessToken", &decoratedJWTProfileAccessTokenClient{JWTProfileAccessTokenClient: registeredJWTProfileAccessTokenClient{}}, &decoratedJWTProfileAccessTokenClient{JWTProfileAccessTokenClient: markedJWTProfileAccessTokenClient{}}},
		{"ShouldForwardThroughIntrospection", &decoratedIntrospectionClient{IntrospectionClient: registeredIntrospectionClient{}}, &decoratedIntrospectionClient{IntrospectionClient: markedIntrospectionClient{}}},
		{"ShouldForwardThroughSecurityEventToken", &decoratedSecurityEventTokenClient{SecurityEventTokenClient: registeredSecurityEventTokenClient{}}, &decoratedSecurityEventTokenClient{SecurityEventTokenClient: markedSecurityEventTokenClient{}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, registration, OpenIDFederationRegistrationType(tc.registered))
			assert.False(t, IsClientIDMetadataDocumentClient(tc.registered))
			assert.Empty(t, OpenIDFederationRegistrationType(tc.plain))
		})
	}

	assert.Empty(t, OpenIDFederationRegistrationType(&decoratedJARClient{}))
}

func TestClientJWKSFetcherStrategyOfAFederationClient(t *testing.T) {
	const (
		federated = "no JSON Web Key Set fetcher is configured for clients registered through OpenID Federation"
		document  = "no JSON Web Key Set fetcher is configured for clients resolved from a Client ID Metadata Document"
	)

	configured := &clientStubFetcher{}

	testCases := []struct {
		name     string
		client   any
		fetcher  JWKSFetcherStrategy
		expected string
	}{
		{"ShouldReturnTheStrategy", registeredClient("automatic"), configured, ""},
		{"ShouldFailWithoutAStrategy", registeredClient("automatic"), nil, federated},
		{"ShouldFailWithATypedNilStrategy", registeredClient("explicit"), (*countingFetcher)(nil), federated},
		{"ShouldFailForADocumentClient", markedClient(true), nil, document},
		{"ShouldNameBothForAClientWhichReportsNeither", struct{}{}, nil, document + " or registered through OpenID Federation"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fetcher := ClientJWKSFetcherStrategy(t.Context(), &fixedFetcherConfig{fetcher: tc.fetcher}, tc.client)

			if tc.expected == "" {
				assert.Same(t, configured, fetcher)

				return
			}

			jwks, err := fetcher.Resolve(t.Context(), "https://rp.example/jwks.json", false)
			require.ErrorContains(t, err, tc.expected)
			assert.Nil(t, jwks)
		})
	}
}

func TestEveryDecoratorForwardsTheOpenIDFederationRegistrationType(t *testing.T) {
	decorators := []any{
		&decoratedJARClient{},
		&decoratedIDTokenClient{},
		&decoratedJARMClient{},
		&decoratedUserInfoClient{},
		&decoratedJWTProfileAccessTokenClient{},
		&decoratedIntrospectionClient{},
		&decoratedSecurityEventTokenClient{},
	}

	names := make([]string, 0, len(decorators))

	for _, decorator := range decorators {
		_, marker := decorator.(interface{ IsClientIDMetadataDocumentClient() bool })
		_, registration := decorator.(interface{ GetOpenIDFederationRegistrationType() string })

		assert.True(t, marker, "%T", decorator)
		assert.True(t, registration, "%T", decorator)

		names = append(names, reflect.TypeOf(decorator).Elem().Name())
	}

	file, err := parser.ParseFile(token.NewFileSet(), "client.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)

	var declared []string

	for _, decl := range file.Decls {
		general, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}

		for _, spec := range general.Specs {
			if named, ok := spec.(*ast.TypeSpec); ok && strings.HasPrefix(named.Name.Name, "decorated") {
				declared = append(declared, named.Name.Name)
			}
		}
	}

	assert.ElementsMatch(t, declared, names)
}

type registeredClient string

func (r registeredClient) GetOpenIDFederationRegistrationType() string { return string(r) }

type registeredPointerClient struct{ registration string }

func (r *registeredPointerClient) GetOpenIDFederationRegistrationType() string {
	return r.registration
}

type registeredJARClient struct{ JARClient }

func (registeredJARClient) GetOpenIDFederationRegistrationType() string { return "automatic" }

type registeredIDTokenClient struct{ IDTokenClient }

func (registeredIDTokenClient) GetOpenIDFederationRegistrationType() string { return "automatic" }

type registeredJARMClient struct{ JARMClient }

func (registeredJARMClient) GetOpenIDFederationRegistrationType() string { return "automatic" }

type registeredUserInfoClient struct{ UserInfoClient }

func (registeredUserInfoClient) GetOpenIDFederationRegistrationType() string { return "automatic" }

type registeredJWTProfileAccessTokenClient struct{ JWTProfileAccessTokenClient }

func (registeredJWTProfileAccessTokenClient) GetOpenIDFederationRegistrationType() string {
	return "automatic"
}

type registeredIntrospectionClient struct{ IntrospectionClient }

func (registeredIntrospectionClient) GetOpenIDFederationRegistrationType() string { return "automatic" }

type registeredSecurityEventTokenClient struct{ SecurityEventTokenClient }

func (registeredSecurityEventTokenClient) GetOpenIDFederationRegistrationType() string {
	return "automatic"
}

type fixedFetcherConfig struct {
	fetcher JWKSFetcherStrategy
}

func (c *fixedFetcherConfig) GetJWKSFetcherStrategy(context.Context) (fetcher JWKSFetcherStrategy) {
	return nil
}

func (c *fixedFetcherConfig) GetClientJWKSFetcherStrategy(context.Context, any) (fetcher JWKSFetcherStrategy) {
	return c.fetcher
}
