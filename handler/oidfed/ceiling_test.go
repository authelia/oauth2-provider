// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

func TestCeiling(t *testing.T) {
	testCases := []struct {
		name   string
		have   map[string]any
		mutate func(e *testEnv)
		err    *oauth2.RFC6749Error
		check  func(t *testing.T, client *Client)
	}{
		{name: "ShouldDefaultToTheOpenIDScopeWithoutAScope", check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"openid"}, client.GetScopes())
		}},
		{name: "ShouldHaveNoScopeForAnEmptyScope", have: map[string]any{"scope": ""}, check: func(t *testing.T, client *Client) { assert.Empty(t, client.GetScopes()) }},
		{name: "ShouldNotDefaultToAScopeWhichIsNotPermitted", mutate: func(e *testEnv) { e.config.Scopes = []string{"profile"} }, check: func(t *testing.T, client *Client) {
			assert.Empty(t, client.GetScopes())
		}},
		{name: "ShouldIntersectScopes", have: map[string]any{"scope": "openid admin profile openid"}, mutate: func(e *testEnv) { e.config.Scopes = []string{"openid", "profile", "email"} }, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"openid", "profile"}, client.GetScopes())
		}},
		{name: "ShouldRemoveRegistrationScope", have: map[string]any{"scope": "openid " + consts.ScopeClientRegistration}, mutate: func(e *testEnv) {
			e.config.Scopes = []string{"openid", consts.ScopeClientRegistration}
		}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"openid"}, client.GetScopes())
		}},
		{name: "ShouldIntersectGrantTypesAndResponseTypes", have: map[string]any{"grant_types": []string{"implicit", "authorization_code", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"}, "response_types": []string{"token", "code", "none"}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"authorization_code"}, client.GetGrantTypes())
			assert.Equal(t, oauth2.Arguments{"code"}, client.GetResponseTypes())
		}},
		{name: "ShouldRemoveResponseTypesOfMoreThanOneValue", have: map[string]any{"response_types": []string{"code none", "code code", "code"}}, mutate: func(e *testEnv) {
			e.config.ResponseTypes = []string{"code", "none"}
		}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"code"}, client.GetResponseTypes())
		}},
		{name: "ShouldDefaultGrantTypesAndResponseTypes", have: map[string]any{"grant_types": nil, "response_types": nil}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"authorization_code"}, client.GetGrantTypes())
			assert.Equal(t, oauth2.Arguments{"code"}, client.GetResponseTypes())
		}},
		{name: "ShouldDefaultTheResponseTypeForTheAuthorizationCodeGrant", have: map[string]any{"response_types": nil}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"code"}, client.GetResponseTypes())
		}},
		{name: "ShouldNotDefaultEmptyGrantTypes", have: map[string]any{"grant_types": []string{}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldNotDefaultEmptyResponseTypes", have: map[string]any{"response_types": []string{}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldNotPermitEveryResponseModeForEmptyResponseModes", have: map[string]any{"response_modes": []string{}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldPermitEveryResponseModeWithoutResponseModes", check: func(t *testing.T, client *Client) { assert.Empty(t, client.ResponseModes) }},
		{name: "ShouldNotDefaultAnEmptyAuthMethod", have: map[string]any{"token_endpoint_auth_method": "", "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldNotSelectFromEmptyAuthMethods", have: map[string]any{"token_endpoint_auth_methods_supported": []string{}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseImplicitGrant", have: map[string]any{"grant_types": []string{"implicit"}, "response_types": []string{"token"}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseImplicitResponseType", have: map[string]any{"response_types": []string{"token"}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldClearPrivileges", have: map[string]any{
			"audience": []string{"https://api.example"}, "resource": []string{"https://api.example"},
			"authorization_details_types":         []string{"payment"},
			"token_exchange_permitted_client_ids": []string{testStranger},
		}, check: func(t *testing.T, client *Client) {
			assert.Empty(t, client.GetAudience())
			assert.Empty(t, client.GetResource())
			assert.NotNil(t, client.AuthorizationDetailsTypes)
			assert.Empty(t, client.AuthorizationDetailsTypes)
			assert.Empty(t, client.GetTokenExchangePermittedClientIDs())
			assert.False(t, client.GetTokenExchangePermitted(&oauth2.DefaultClient{ID: testStranger}, nil))
			assert.False(t, client.GetTokenExchangePermitted(nil, nil))
			assert.False(t, client.GetActorTokenExchangePermitted(&oauth2.DefaultClient{ID: testStranger}, nil))
		}},
		{name: "ShouldRefuseOmittedAuthMethod", have: map[string]any{"token_endpoint_auth_method": nil}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseClientSecretBasic", have: map[string]any{"token_endpoint_auth_method": "client_secret_basic"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseNone", have: map[string]any{"token_endpoint_auth_method": "none"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseTLSClientAuth", have: map[string]any{"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "rp.example"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSecretForIntrospection", have: map[string]any{"introspection_endpoint_auth_method": "client_secret_basic"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseNoneForRevocation", have: map[string]any{"revocation_endpoint_auth_method": "none"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldSelectPrivateKeyJWT", have: map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"client_secret_basic", "private_key_jwt"}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, "private_key_jwt", client.GetTokenEndpointAuthMethod())
		}},
		{name: "ShouldSelectFromTheListWhenTheMethodIsNotPermitted", have: map[string]any{"token_endpoint_auth_method": "client_secret_basic", "token_endpoint_auth_methods_supported": []string{"client_secret_basic", "private_key_jwt"}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, "private_key_jwt", client.GetTokenEndpointAuthMethod())
		}},
		{name: "ShouldRefuseListWithoutAPermittedMethod", have: map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseListWhichIsNotAnArray", have: map[string]any{"token_endpoint_auth_methods_supported": "private_key_jwt"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldSelectSelfSignedWithACertificate", have: map[string]any{"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testCertifiedKey(t, "a")}}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, "self_signed_tls_client_auth", client.GetTokenEndpointAuthMethod())
			assert.Len(t, client.JSONWebKeys.Keys[0].Certificates, 1)
		}},
		{name: "ShouldRefuseSelfSignedWithoutACertificate", have: map[string]any{"token_endpoint_auth_method": "self_signed_tls_client_auth"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldPassOverSelfSignedWithoutACertificate", have: map[string]any{"token_endpoint_auth_method": "self_signed_tls_client_auth", "token_endpoint_auth_methods_supported": []string{"self_signed_tls_client_auth", "private_key_jwt"}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, "private_key_jwt", client.GetTokenEndpointAuthMethod())
		}},
		{name: "ShouldPassOverPrivateKeyJWTWithoutASignatureKey", have: map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "self_signed_tls_client_auth"}, "jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testEncryptionKey(testCertifiedKey(t, "a"))}}}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, "self_signed_tls_client_auth", client.GetTokenEndpointAuthMethod())
		}},
		{name: "ShouldRefusePrivateKeyJWTWithoutASignatureKey", have: map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{testEncryptionKey(testCertifiedKey(t, "a"))}}}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseSectorIdentifier", have: map[string]any{"sector_identifier_uri": testRP + "/sector"}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldReportFailureOfAValidatorOfTheServer", mutate: func(e *testEnv) {
			e.config.Validators = []oauth2.ClientRegistrationValidator{validatorFunc(func(*oauth2.ClientRegistrationMetadata) error {
				return errorsx.WithStack(oauth2.ErrTemporarilyUnavailable.WithWrap(oauth2.ErrNotFound))
			})}
		}, err: oauth2.ErrTemporarilyUnavailable},
		{name: "ShouldKeepPrivilegesOfTheFilterWithinTheCeilings", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				metadata.Audience = []string{"https://api.example"}
				metadata.TokenExchangePermittedClientIDs = []string{"listed"}
				metadata.Scope = "openid admin"
				metadata.GrantTypes = []string{"authorization_code", "implicit"}

				return nil
			})
		}, check: func(t *testing.T, client *Client) {
			assert.Equal(t, oauth2.Arguments{"https://api.example"}, client.GetAudience())
			assert.Equal(t, oauth2.Arguments{"openid"}, client.GetScopes())
			assert.Equal(t, oauth2.Arguments{"authorization_code"}, client.GetGrantTypes())
			assert.True(t, client.GetTokenExchangePermitted(&oauth2.DefaultClient{ID: "listed"}, nil))
			assert.False(t, client.GetTokenExchangePermitted(&oauth2.DefaultClient{ID: testStranger}, nil))
		}},
		{name: "ShouldRefusePublicClientOfTheFilter", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				metadata.TokenEndpointAuthMethod = "none"

				return nil
			})
		}, err: oauth2.ErrInvalidMetadata},
		{name: "ShouldRefuseByTheFilter", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error { return oauth2.ErrInvalidClientMetadata })
		}, err: oauth2.ErrInvalidMetadata},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var mutate []func(e *testEnv)

			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}

			e := newTestEnv(t, mutate...)

			e.setMetadata(tc.have)

			client, err := e.resolve(t)

			if tc.err != nil {
				requireRefused(t, err, tc.err)
				assert.Nil(t, client)
				assert.Nil(t, e.record(t, testRP))

				return
			}

			require.NoError(t, err)
			require.IsType(t, &Client{}, client)

			tc.check(t, client.(*Client))
		})
	}

	// A policy which leaves no value has decided that there is none.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.1.5
	for _, tc := range []struct {
		name, parameter, values string
		have                    map[string]any
	}{
		{"ShouldRefuseAPolicyWithoutAPermittedGrantType", "grant_types", `["client_credentials"]`, nil},
		{"ShouldRefuseAPolicyWithoutAPermittedResponseType", "response_types", `["id_token"]`, nil},
		{"ShouldRefuseAPolicyWithoutAPermittedResponseMode", "response_modes", `["fragment"]`, map[string]any{"response_modes": []string{"query"}}},
		{"ShouldRefuseAPolicyWithoutAPermittedAuthMethod", "token_endpoint_auth_methods_supported", `["tls_client_auth"]`, map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)

			e.setMetadata(tc.have)

			policy := federation.MetadataPolicy{federation.EntityTypeOpenIDRelyingParty: {tc.parameter: {"subset_of": json.RawMessage(tc.values)}}}

			e.a.SetPolicyFor(testRP, policy)
			e.im.SetPolicyFor(testRP, policy)

			_, err := e.resolve(t)
			requireRefused(t, err, oauth2.ErrInvalidMetadata)
			assert.Nil(t, e.record(t, testRP))
		})
	}

	t.Run("ShouldPassSectorIdentifierToTheValidators", func(t *testing.T) {
		var sector string

		e := newTestEnv(t, func(e *testEnv) {
			e.config.Validators = []oauth2.ClientRegistrationValidator{validatorFunc(func(metadata *oauth2.ClientRegistrationMetadata) error {
				sector = metadata.SectorIdentifierURI

				return nil
			})}
		})

		e.setMetadata(map[string]any{"sector_identifier_uri": testRP + "/sector"})

		_, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, testRP+"/sector", sector)
	})

	t.Run("ShouldFetchASectorIdentifierWithTheHTTPClientOfTheResolver", func(t *testing.T) {
		for _, listed := range []bool{true, false} {
			var ordinary, fetched atomic.Int32

			base := retryablehttp.NewClient()
			base.Logger = nil
			base.RetryMax = 0
			base.HTTPClient = &http.Client{Transport: countingTransport(func(*http.Request) (*http.Response, error) {
				ordinary.Add(1)

				return nil, errors.New("not reached")
			})}

			validator := rfc7591.NewSectorIdentifierValidator(&oauth2.Config{HTTPClient: base, DisableSpecialUseAddressGuard: true})
			validators := []oauth2.ClientRegistrationValidator{validator}

			e := newTestEnv(t, func(e *testEnv) { e.config.Validators = validators })
			assert.Same(t, validator, validators[0])

			e.f.Handle("sector.example", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				fetched.Add(1)

				uris := []string{}

				if listed {
					uris = append(uris, testCallback)
				}

				assert.NoError(t, json.NewEncoder(rw).Encode(uris))
			}))

			e.setMetadata(map[string]any{"sector_identifier_uri": "https://sector.example/uris"})

			_, err := e.resolve(t)

			if listed {
				require.NoError(t, err)
			} else {
				requireRefused(t, err, oauth2.ErrInvalidMetadata)
			}

			assert.EqualValues(t, 1, fetched.Load())
			assert.Zero(t, ordinary.Load())
		}
	})

	t.Run("ShouldRequireTheHTTPClientForASectorIdentifierValidator", func(t *testing.T) {
		for _, client := range []*retryablehttp.Client{nil, {}} {
			e := newTestEnv(t)

			config := e.config
			config.Validators = []oauth2.ClientRegistrationValidator{rfc7591.NewSectorIdentifierValidator(&oauth2.Config{})}
			config.HTTPClient = client

			_, err := NewResolver(config)
			require.ErrorContains(t, err, "the HTTP client is required")
		}
	})

	t.Run("ShouldKeepTheErrorOfAValidatorInTheChain", func(t *testing.T) {
		e := newTestEnv(t)

		e.setMetadata(map[string]any{"redirect_uris": []string{testCallback + "#a"}})

		_, err := e.resolve(t)
		require.ErrorIs(t, err, oauth2.ErrInvalidRedirectURI)
	})

	t.Run("ShouldApplyTheBoundsToAStoredRegistration", func(t *testing.T) {
		e := newTestEnv(t, func(e *testEnv) { e.config.Scopes = []string{"openid", "profile"} })

		e.setMetadata(map[string]any{"scope": "openid profile"})

		_, err := e.resolve(t)
		require.NoError(t, err)

		narrow := func(mutate func(config *Config)) (oauth2.Client, error) {
			config := e.config

			mutate(&config)

			resolver, err := NewResolver(config)
			require.NoError(t, err)

			return resolver.ResolveOpenIDFederationClient(t.Context(), testRP)
		}

		client, err := narrow(func(config *Config) { config.Scopes = []string{"openid"} })
		require.NoError(t, err)
		assert.Equal(t, oauth2.Arguments{"openid"}, client.GetScopes())

		client, err = narrow(func(config *Config) { config.GrantTypes = []string{"authorization_code"} })
		require.NoError(t, err)
		assert.Equal(t, oauth2.Arguments{"authorization_code"}, client.GetGrantTypes())

		_, err = narrow(func(config *Config) { config.TokenEndpointAuthMethods = []string{"self_signed_tls_client_auth"} })
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
	})

	t.Run("ShouldNotShareMemoryBetweenClients", func(t *testing.T) {
		fixed := &fixedStorage{}

		e := newTestEnv(t)

		_, err := e.resolve(t)
		require.NoError(t, err)

		fixed.OpenIDFederationStorage, fixed.registration = e.store, e.record(t, testRP)

		config := e.config
		config.Storage = fixed

		resolver, err := NewResolver(config)
		require.NoError(t, err)

		for range 2 {
			client, err := resolver.ResolveOpenIDFederationClient(t.Context(), testRP)
			require.NoError(t, err)

			c := client.(*Client)

			assert.Equal(t, []string{testCallback}, c.RedirectURIs)
			assert.Equal(t, "rp", c.JSONWebKeys.Keys[0].KeyID)

			c.RedirectURIs[0], c.JSONWebKeys.Keys[0].KeyID, c.GrantTypes[0] = testStranger, "changed", "implicit"
		}
	})

	t.Run("ShouldRefuseClientOfAStrategy", func(t *testing.T) {
		build := func(mutate func(client *Client)) strategyFunc {
			return func(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error) {
				if client, err = (DefaultClientStrategy{}).NewClient(ctx, registration); err != nil {
					return nil, err
				}

				mutate(client.(*Client))

				return client, nil
			}
		}

		for name, strategy := range map[string]strategyFunc{
			"WhichIsNil": func(context.Context, *oauth2.OpenIDFederationRegistration) (oauth2.Client, error) { return nil, nil },
			"WhichIsATypedNil": func(context.Context, *oauth2.OpenIDFederationRegistration) (oauth2.Client, error) {
				return (*Client)(nil), nil
			},
			"WithAnotherIdentifier": build(func(client *Client) { client.ID = testStranger }),
			"WithAnotherType":       build(func(client *Client) { client.RegistrationType = "explicit" }),
			"WithoutTheMarker": func(context.Context, *oauth2.OpenIDFederationRegistration) (oauth2.Client, error) {
				return &oauth2.DefaultClient{ID: testRP}, nil
			},
			"WithoutAnAuthMethod": func(context.Context, *oauth2.OpenIDFederationRegistration) (oauth2.Client, error) {
				return &methodlessClient{DefaultClient: &oauth2.DefaultClient{ID: testRP}}, nil
			},
			"WhichIsPublic":                       build(func(client *Client) { client.Public = true }),
			"WithASecret":                         build(func(client *Client) { client.ClientSecret = oauth2.NewPlainTextClientSecret("secret") }),
			"WithTheImplicitGrant":                build(func(client *Client) { client.GrantTypes = append(client.GrantTypes, "implicit") }),
			"WithAnAuthMethodWhichIsNotPermitted": build(func(client *Client) { client.TokenEndpointAuthMethod = "client_secret_basic" }),
		} {
			t.Run(name, func(t *testing.T) {
				e := newTestEnv(t, func(e *testEnv) { e.config.Strategy = strategy })

				client, err := e.resolve(t)
				requireRefused(t, err, oauth2.ErrServerError)
				assert.Nil(t, client)
			})
		}
	})
}

type filterFunc func(metadata *oauth2.ClientRegistrationMetadata) error

func (f filterFunc) FilterClientRegistrationMetadata(_ context.Context, _ oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	return f(metadata)
}

type validatorFunc func(metadata *oauth2.ClientRegistrationMetadata) error

func (f validatorFunc) ValidateClientRegistrationMetadata(_ context.Context, _ oauth2.Client, metadata *oauth2.ClientRegistrationMetadata) (err error) {
	return f(metadata)
}

type strategyFunc func(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error)

func (f strategyFunc) NewClient(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (client oauth2.Client, err error) {
	return f(ctx, registration)
}

type methodlessClient struct {
	*oauth2.DefaultClient
}

func (c *methodlessClient) GetOpenIDFederationRegistrationType() (registration string) {
	return oauth2.OpenIDFederationRegistrationTypeAutomatic
}

// fixedStorage returns the same registration on every call, as a storage which shares its memory does.
type fixedStorage struct {
	oauth2.OpenIDFederationStorage

	registration *oauth2.OpenIDFederationRegistration
}

func (s *fixedStorage) GetOpenIDFederationRegistration(context.Context, string) (registration *oauth2.OpenIDFederationRegistration, err error) {
	return s.registration, nil
}

func testEncryptionKey(key jose.JSONWebKey) (encryption jose.JSONWebKey) {
	key.Use = "enc"

	return key
}

func testMembers(t *testing.T, key jose.JSONWebKey) (members map[string]any) {
	t.Helper()

	data, err := json.Marshal(key)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &members))

	return members
}

type countingTransport func(r *http.Request) (response *http.Response, err error)

func (f countingTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	return f(r)
}
