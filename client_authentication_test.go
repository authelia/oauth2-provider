// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"authelia.com/provider/jose"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/internal/gen"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/testing/mock"
	"authelia.com/provider/oauth2/token/jwt"
)

func TestAuthenticateClient(t *testing.T) {
	keyRSA := gen.MustRSAKey()

	jwksRSA := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID:     "kid-foo",
				Use:       "sig",
				Algorithm: "RS256",
				Key:       &keyRSA.PublicKey,
			},
		},
	}

	keyECDSA := gen.MustES256Key()
	jwksECDSA := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID:     "kid-foo",
				Use:       "sig",
				Algorithm: "ES256",
				Key:       &keyECDSA.PublicKey,
			},
		},
	}

	jwks := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID:     "kid-foo",
				Use:       "sig",
				Algorithm: "RS256",
				Key:       &keyRSA.PublicKey,
			},
			{
				KeyID:     "kid-foo",
				Use:       "sig",
				Algorithm: "ES256",
				Key:       &keyECDSA.PublicKey,
			},
		},
	}

	complexSecretRaw := "foo %66%6F%6F@$<~!^"

	testCases := []struct {
		name          string
		client        func(ts *httptest.Server) Client
		strategy      EndpointClientAuthStrategy
		assertionType string
		assertion     string
		r             *http.Request
		form          url.Values
		err           string
		errRegexp     *regexp.Regexp
		expectErr     error
	}{
		{
			name: "ShouldFailBecauseAuthenticationCanNotBeDetermined",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo"}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         new(http.Request),
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The Client ID was missing from the request but it is required when there is no client assertion.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientDoesNotExist",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "none"}
			},
			form: url.Values{consts.FormParameterClientID: {"bar"}},
			r:    new(http.Request),
			err:  "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Could not find the requested resource(s).",
		},
		{
			name: "ShouldPassBecauseClientIsPublicAndAuthenticationRequirementsAreMet",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "none"}
			},
			form: url.Values{consts.FormParameterClientID: {"foo"}},
			r:    new(http.Request),
		},
		{
			name: "ShouldPassBecauseClientIsPublicAndClientSecretIsEmptyInQueryParam",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "none"}
			},
			form: url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {""}},
			r:    new(http.Request),
		},
		{
			name: "ShouldPassBecauseClientIsPublicAndClientSecretIsEmptyInBasicAuthHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "none"}
			},
			form: url.Values{},
			r:    &http.Request{Header: clientBasicAuthHeader("foo", "")},
		},
		{
			// RFC 9110 Section 11.4.
			name: "ShouldPassWithRepeatedSpacesAfterTheBasicScheme",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{},
			r:    &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + "  " + base64.StdEncoding.EncodeToString([]byte("foo:bar"))}}},
		},
		{
			name:     "ShouldPassBecauseRevocationEndpointPermitsPublicClients",
			strategy: &RevocationEndpointClientAuthStrategy{},
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, RevocationEndpointAuthMethod: "none"}
			},
			form: url.Values{consts.FormParameterClientID: {"foo"}},
			r:    new(http.Request),
		},
		{
			name:     "ShouldFailBecauseIntrospectionEndpointForbidsPublicClients",
			strategy: &IntrospectionEndpointClientAuthStrategy{},
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, IntrospectionEndpointAuthMethod: "none"}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}},
			r:         new(http.Request),
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The 'introspection_endpoint_auth_method' method 'none' was determined to be used, but the introspection endpoint does not permit clients to authenticate using this method.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientRequiresBasicAuthAndClientSecretIsEmptyInBasicAuthHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{},
			r:    &http.Request{Header: clientBasicAuthHeader("foo", "")},
			err:  "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The registered client with id 'foo' is configured to only support 'token_endpoint_auth_method' method 'client_secret_basic', but the method 'none' was determined to be used. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'none' or the Relying Party will need to be configured to use 'client_secret_basic'.",
		},
		{
			name: "ShouldFailBecauseNonASCIIClientSecretPost",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {"bär"}},
			r:         new(http.Request),
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client secret in the HTTP request had an invalid character.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassWithClientCredentialsContainingSpecialCharacters",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "!foo%20bar", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form: url.Values{consts.FormParameterClientID: {"!foo%20bar"}, "client_secret": {complexSecretRaw}},
			r:    new(http.Request),
		},
		{
			name: "ShouldFailWithMultipleAuthenticationMethodsClientMethodBasic",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "abc", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{consts.FormParameterClientID: {"abc"}, "client_secret": {complexSecretRaw}},
			r:    &http.Request{Header: clientBasicAuthHeader("abc", complexSecretRaw)},
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The request uses more than one client authentication method. Client Authentication failed with more than one known authentication method included in the request which is not permitted. The registered client with id 'abc' and the authorization server policy does not permit this malformed request. The `token_endpoint_auth_method` methods determined to be used were 'client_secret_basic', 'client_secret_post'.",
		},
		{
			name: "ShouldFailWithMultipleAuthenticationMethodsClientMethodPost",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "abc", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form: url.Values{consts.FormParameterClientID: {"abc"}, "client_secret": {complexSecretRaw}},
			r:    &http.Request{Header: clientBasicAuthHeader("abc", complexSecretRaw)},
			err:  "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed. The request uses more than one client authentication method. Client Authentication failed with more than one known authentication method included in the request which is not permitted. The registered client with id 'abc' and the authorization server policy does not permit this malformed request. The `token_endpoint_auth_method` methods determined to be used were 'client_secret_basic', 'client_secret_post'.",
		},
		{
			// RFC 7521 Section 4.2.1.
			name: "ShouldFailWithAClientAssertionAndTheBasicAuthenticationMethod",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         &http.Request{Header: clientBasicAuthHeader("bar", "bar")},
			expectErr: ErrInvalidClient,
		},
		{
			// RFC 7521 Section 4.2.1.
			name: "ShouldFailWithAClientAssertionAndThePostAuthenticationMethod",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
				consts.FormParameterClientSecret:        {"bar"},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassWithMultipleAuthenticationMethods",
			client: func(ts *httptest.Server) Client {
				return &TestClientAuthenticationPolicyClient{
					&DefaultJARClient{DefaultClient: &DefaultClient{ID: "abc", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_basic"},
					true,
				}
			},
			form: url.Values{consts.FormParameterClientID: {"abc"}, "client_secret": {complexSecretRaw}},
			r:    &http.Request{Header: clientBasicAuthHeader("abc", complexSecretRaw)},
		},
		{
			name: "ShouldFailWhenBasicAndPostClientIDsDiffer",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "abc", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form:      url.Values{consts.FormParameterClientID: {"abc"}, "client_secret": {complexSecretRaw}},
			r:         &http.Request{Header: clientBasicAuthHeader("xyz", "")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The HTTP Basic Authorization header specified the 'client_id' value 'xyz' but the request body specified the 'client_id' value 'abc'. Per RFC 6749 Section 2.3 a client MUST NOT use more than one authentication method.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseAuthMethodIsNotNone",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", Public: true}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}},
			r:         new(http.Request),
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The registered client with id 'foo' is configured to only support 'token_endpoint_auth_method' method 'client_secret_basic', but the method 'none' was determined to be used. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'none' or the Relying Party will need to be configured to use 'client_secret_basic'.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassBecauseClientIsConfidentialAndIdAndSecretMatchInPostBody",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar, RotatedClientSecrets: []ClientSecret{testClientSecretBar}}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form: url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {"bar"}},
			r:    new(http.Request),
		},
		{
			name: "ShouldPassBecauseClientIsConfidentialAndIdAndRotatedSecretMatchInPostBody",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form: url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {"bar"}},
			r:    new(http.Request),
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndSecretDoesNotMatchInPostBody",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {"baz"}},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndIdDoesNotExistInPostBody",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}, "client_secret": {"bar"}},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassBecauseClientIsConfidentialAndIdAndSecretMatchInHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{},
			r:    &http.Request{Header: clientBasicAuthHeader("foo", "bar")},
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndIdAndSecretInHeaderIsNotRegistered",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: &BCryptClientSecret{}}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "bar")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request was determined to be using 'token_endpoint_auth_method' method 'client_secret_basic', however the registered client with id 'foo' has no 'client_secret' which is required to process this method.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassEscapedClientCredentials",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretComplex}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{},
			r:    &http.Request{Header: clientBasicAuthHeader("foo", "foo %66%6F%6F@$<~!^")},
		},
		{
			name: "ShouldPassBecauseClientIsConfidentialAndIdAndRotatedSecretMatchInHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretFoo, RotatedClientSecrets: []ClientSecret{testClientSecretBar}}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{},
			r:    &http.Request{Header: clientBasicAuthHeader("foo", "bar")},
		},
		{
			name: "ShouldFailBecauseAuthMethodIsNotClientSecretBasic",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "bar")},
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndSecretDoesNotMatchInHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretFoo}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "baz")},
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndNeitherSecretNorRotatedDoesMatchInHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretFoo, RotatedClientSecrets: []ClientSecret{testClientSecretFoo}}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "baz")},
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). crypto/bcrypt: hashedPassword is not the hash of the given password",
		},
		{
			name: "ShouldFailBecauseClientIdIsNotValid",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + base64.StdEncoding.EncodeToString([]byte("%%%%%%:foo"))}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client id in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientSecretIsNotValid",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + base64.StdEncoding.EncodeToString([]byte("foo:%%%%%%%"))}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client secret in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseBasicValueIsNotValid",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + base64.StdEncoding.EncodeToString([]byte("foo"))}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The basic scheme value was not separated by a colon.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseSchemeIsNotValid",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {"NotBasic " + base64.StdEncoding.EncodeToString([]byte("foo:bar"))}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The scheme 'NotBasic' is not known for client authentication.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseHeaderIsNotEncoded",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + "foo:bar"}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Error occurred performing a base64 decode: illegal base64 data at input byte 3.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseAuthorizationHeaderIsNotValid",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {"Basic" + base64.StdEncoding.EncodeToString([]byte("foo:bar"))}}},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The header value is either missing a scheme, value, or the separator between them.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseNonVSCHARClientID",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("\x19foo", "bar")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client id in the HTTP request had an invalid character.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseNonVSCHARClientSecret",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "\x19bar")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client secret in the HTTP request had an invalid character.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseNonASCIIClientID",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("föo", "bar")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client id in the HTTP request had an invalid character.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseNonASCIIClientSecret",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: clientBasicAuthHeader("foo", "bär")},
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client secret in the HTTP request had an invalid character.",
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseClientIsConfidentialAndIdDoesNotExistInHeader",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form:      url.Values{},
			r:         &http.Request{Header: http.Header{consts.HeaderAuthorization: {prefixSchemeBasic + base64.StdEncoding.EncodeToString([]byte("foo:bar"))}}},
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Could not find the requested resource(s).",
		},
		{
			name: "ShouldFailBecauseClientAssertionButClientAssertionIsMissing",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer}},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request parameter 'client_assertion' must be set when using 'client_assertion_type' of 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'.",
		},
		{
			name: "ShouldFailBecauseClientAssertionTypeIsUnknown",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "foo", ClientSecret: testClientSecretBar}, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form:      url.Values{consts.FormParameterClientID: {"foo"}, consts.FormParameterClientAssertionType: {"foobar"}},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Unknown client_assertion_type 'foobar'.",
		},
		{
			name: "ShouldPassWithProperRSAAssertionWhenJWKsAreSetWithinTheClientAndClientIdIsNotSetInTheRequest",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailWithAnRS256AssertionForAFAPI2Client",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, FAPI2SecurityProfile: true}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			errRegexp: regexp.MustCompile(`unexpected signature algorithm 'RS256'; expected \['PS256' 'ES256' 'EdDSA' 'Ed25519'\]`),
		},
		{
			name: "ShouldPassWithAnES256AssertionForAFAPI2Client",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, FAPI2SecurityProfile: true}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailWithProperRSAAssertionWhenClientIdInTheRequestDoesNotMatchTheAssertion",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"victim"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request specified the 'client_id' value 'victim' but the client assertion identifies the client 'bar'. Per RFC 7521 Section 4.2 the 'client_id' parameter MUST identify the same client as the client assertion.",
		},
		{
			name: "ShouldPassWithProperRSAAssertionWhenClientIdInTheRequestMatchesTheAssertion",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldPassWithProperECDSAAssertionWhenJWKsAreSetWithinTheClientAndClientIdIsNotSetInTheRequest",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailBecauseRSAAssertionIsUsedButECDSAAssertionIsRequired",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwks, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. OAuth 2.0 client with id 'bar' expects client assertions to be signed with the 'alg' header value 'ES256' due to the client registration 'token_endpoint_auth_signing_alg' value but the client assertion was signed with the 'alg' header value 'RS256'.",
		},
		{
			name: "ShouldFailBecauseWrongJSONWebKeyHeaderTypeValue",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwks, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "RS256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, consts.JSONWebTokenTypeAccessToken, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. OAuth 2.0 client with id 'bar' expects client assertions to be signed with the 'typ' header value 'client-authentication+jwt' or 'JWT' but the client assertion was signed with the 'typ' header value 'at+jwt'.",
		},
		{
			name: "ShouldFailBecauseMalformedAssertionUsed",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form:      url.Values{consts.FormParameterClientAssertion: {"bad.assertion"}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer}},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. OAuth 2.0 client provided a client assertion that was malformed. The client assertion does not appear to be a JWE or JWS compact serialized JWT.",
		},
		{
			name: "ShouldFailBecauseExpired",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(-time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			errRegexp: regexp.MustCompile(`^Client authentication failed \(e\.g\., unknown client, no client authentication included, or unsupported authentication method\)\. The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect\. OAuth 2\.0 client with id 'bar' provided a client assertion that was expired\. The client assertion expired at \d+\.$`),
		},
		{
			name: "ShouldFailBecauseNotBefore",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimNotBefore:      time.Now().Add(time.Minute).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			errRegexp: regexp.MustCompile(`^Client authentication failed \(e\.g\., unknown client, no client authentication included, or unsupported authentication method\)\. The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect\. OAuth 2\.0 client with id 'bar' provided a client assertion that was issued in the future\. The client assertion is not valid before \d+\.$`),
		},
		{
			name: "ShouldFailBecauseIssuedInFuture",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuedAt:       time.Now().Add(time.Minute).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			errRegexp: regexp.MustCompile(`^Client authentication failed \(e\.g\., unknown client, no client authentication included, or unsupported authentication method\)\. The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect\. OAuth 2\.0 client with id 'bar' provided a client assertion that was issued in the future\. The client assertion was issued at \d+\.$`),
		},
		{
			name: "ShouldPassBecauseIssuedWithinClockSkew",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuedAt:       time.Now().Add(time.Second * 5).Unix(),
						consts.ClaimNotBefore:      time.Now().Add(time.Second * 5).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailBecauseNoKeys",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: nil, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. OAuth 2.0 client with id 'bar' provided a client assertion that was not able to be verified. Error occurred retrieving the JSON Web Key. No JWKs have been registered for the client.",
		},
		{
			name: "ShouldFailBecauseNotBeforeAlternative",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksECDSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: "ES256"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimNotBefore:      time.Now().Add(time.Minute).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.ES256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyECDSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			errRegexp: regexp.MustCompile(`^Client authentication failed \(e\.g\., unknown client, no client authentication included, or unsupported authentication method\)\. The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect\. OAuth 2\.0 client with id 'bar' provided a client assertion that was issued in the future\. The client assertion is not valid before \d+\.$`),
		},
		{
			name: "ShouldFailBecauseTokenAuthMethodIsNotPrivateKeyJwtButClientSecretJwt",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: "client_secret_jwt"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request was determined to be using 'token_endpoint_auth_method' method 'private_key_jwt', however the registered client with id 'bar' is configured to only support 'token_endpoint_auth_method' method 'client_secret_jwt'. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'private_key_jwt' or the Relying Party will need to be configured to use 'client_secret_jwt'.",
		},
		{
			name: "ShouldFailBecauseTokenAuthMethodIsNotPrivateKeyJwtButNone",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: "none"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request was determined to be using 'token_endpoint_auth_method' method 'private_key_jwt', however the registered client with id 'bar' is configured to only support 'token_endpoint_auth_method' method 'none'. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'private_key_jwt' or the Relying Party will need to be configured to use 'none'.",
		},
		{
			name: "ShouldFailBecauseTokenAuthMethodIsNotPrivateKeyJwtButClientSecretPost",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: "client_secret_post"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request was determined to be using 'token_endpoint_auth_method' method 'private_key_jwt', however the registered client with id 'bar' is configured to only support 'token_endpoint_auth_method' method 'client_secret_post'. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'private_key_jwt' or the Relying Party will need to be configured to use 'client_secret_post'.",
		},
		{
			name: "ShouldFailBecauseTokenAuthMethodIsNotPrivateKeyJwtButClientSecretBasic",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: "client_secret_basic"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request was determined to be using 'token_endpoint_auth_method' method 'private_key_jwt', however the registered client with id 'bar' is configured to only support 'token_endpoint_auth_method' method 'client_secret_basic'. Either the Authorization Server client registration will need to have the 'token_endpoint_auth_method' updated to 'private_key_jwt' or the Relying Party will need to be configured to use 'client_secret_basic'.",
		},
		{
			name: "ShouldFailBecauseTokenAuthMethodIsNotPrivateKeyJwtButFoobar",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: "foobar"}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldPassWithProperAssertionWhenJWKsAreSetWithinTheClientAndClientIdIsNotSetInTheRequestAudienceArray",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       []string{"token-url"},
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailBecauseAudienceDoesNotMatchTokenURL",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       []string{"token-url-1", "token-url-2"},
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. OAuth 2.0 client with id 'bar' provided a client assertion that has an invalid audience. The client assertion was expected to have an 'aud' claim which matches one of the values 'token-url' but the 'aud' claim had the values 'token-url-1', 'token-url-2'.",
		},
		{
			name: "ShouldPassWithProperAssertionWhenJWKsAreSetWithinTheClient",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldPassWhenJWTAlgorithmIsHS256Permitted",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {mustGenerateClientAssertion(t, jwt.MapClaims{
					consts.ClaimSubject:        "bar",
					consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
					consts.ClaimIssuer:         "bar",
					consts.ClaimJWTID:          "12345",
					consts.ClaimAudience:       "token-url",
				}, jose.HS256, consts.JSONWebTokenTypeJWT, "", mustGenerateClientSecretJWK(t, jose.HS256, "", []byte("bar-padded-to-thirty-two-octets-min")))},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsHS256",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {mustGenerateClientAssertion(t, jwt.MapClaims{
					consts.ClaimSubject:        "bar",
					consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
					consts.ClaimIssuer:         "bar",
					consts.ClaimJWTID:          "12345",
					consts.ClaimAudience:       "token-url",
				}, jose.HS256, consts.JSONWebTokenTypeJWT, "", mustGenerateClientSecretJWK(t, jose.HS256, "", []byte("aaaa-padded-to-thirty-two-octets-min")))},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsNone",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{consts.FormParameterClientID: {"bar"}, consts.FormParameterClientAssertion: {mustGenerateNoneAssertion(t, jwt.MapClaims{
				consts.ClaimSubject:        "bar",
				consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
				consts.ClaimIssuer:         "bar",
				consts.ClaimJWTID:          "12345",
				consts.ClaimAudience:       "token-url",
			}, keyRSA, "kid-foo")}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion for the client with id 'bar' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.",
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsNoneWhenSigningAlgUnregistered",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{consts.FormParameterClientID: {"bar"}, consts.FormParameterClientAssertion: {mustGenerateNoneAssertion(t, jwt.MapClaims{
				consts.ClaimSubject:        "bar",
				consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
				consts.ClaimIssuer:         "bar",
				consts.ClaimJWTID:          "12345",
				consts.ClaimAudience:       "token-url",
			}, keyRSA, "kid-foo")}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion for the client with id 'bar' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.",
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsNoneWhenSigningAlgUnregisteredAtIntrospection",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			strategy: &IntrospectionEndpointClientAuthStrategy{},
			form: url.Values{consts.FormParameterClientID: {"bar"}, consts.FormParameterClientAssertion: {mustGenerateNoneAssertion(t, jwt.MapClaims{
				consts.ClaimSubject:        "bar",
				consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
				consts.ClaimIssuer:         "bar",
				consts.ClaimJWTID:          "12345",
				consts.ClaimAudience:       "token-url",
			}, keyRSA, "kid-foo")}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion for the client with id 'bar' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.",
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsNoneWhenSigningAlgUnregisteredAtRevocation",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			strategy: &RevocationEndpointClientAuthStrategy{},
			form: url.Values{consts.FormParameterClientID: {"bar"}, consts.FormParameterClientAssertion: {mustGenerateNoneAssertion(t, jwt.MapClaims{
				consts.ClaimSubject:        "bar",
				consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
				consts.ClaimIssuer:         "bar",
				consts.ClaimJWTID:          "12345",
				consts.ClaimAudience:       "token-url",
			}, keyRSA, "kid-foo")}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion for the client with id 'bar' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.",
		},
		{
			name: "ShouldFailBecauseJWTAlgorithmIsNoneWhenSigningAlgRegisteredAsNone",
			client: func(ts *httptest.Server) Client {
				return &DefaultRegisteredClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT, TokenEndpointAuthSigningAlg: consts.JSONWebTokenAlgNone}
			},
			form: url.Values{consts.FormParameterClientID: {"bar"}, consts.FormParameterClientAssertion: {mustGenerateNoneAssertion(t, jwt.MapClaims{
				consts.ClaimSubject:        "bar",
				consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
				consts.ClaimIssuer:         "bar",
				consts.ClaimJWTID:          "12345",
				consts.ClaimAudience:       "token-url",
			}, keyRSA, "kid-foo")}, consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion for the client with id 'bar' was signed with the 'alg' header value 'none' but client assertions must be signed or have a MAC applied.",
		},
		{
			name: "ShouldPassWithProperAssertionWhenJWKsURIIsSet",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeysURI: ts.URL, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r: new(http.Request),
		},
		{
			name: "ShouldFailBecauseClientAssertionSubDoesNotMatchClient",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "not-bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The request specified the 'client_id' value 'bar' but the client assertion identifies the client 'not-bar'. Per RFC 7521 Section 4.2 the 'client_id' parameter MUST identify the same client as the client assertion.",
		},
		{
			name: "ShouldFailBecauseClientAssertionIssDoesNotMatchClient",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "not-bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion had invalid claims. Claim 'iss' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client.",
		},
		{
			name: "ShouldFailBecauseClientAssertionJTIClaimIsNotSet",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimAudience:       "token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
			err:       "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. The client assertion had invalid claims. Claim 'jti' from 'client_assertion' must be set but is not.",
		},
		{
			name: "ShouldFailBecauseClientAssertionAudIsNotSet",
			client: func(ts *httptest.Server) Client {
				return &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar", ClientSecret: testClientSecretBar}, JSONWebKeys: jwksRSA, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}
			},
			form: url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {
					mustGenerateClientAssertion(t, jwt.MapClaims{
						consts.ClaimSubject:        "bar",
						consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
						consts.ClaimIssuer:         "bar",
						consts.ClaimJWTID:          "12345",
						consts.ClaimAudience:       "not-token-url",
					}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", keyRSA),
				},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			},
			r:         new(http.Request),
			expectErr: ErrInvalidClient,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &Config{
				JWKSFetcherStrategy:           NewDefaultJWKSFetcherStrategy(),
				Issuer:                        "token-url",
				HTTPClient:                    retryablehttp.NewClient(),
				DisableSpecialUseAddressGuard: true,
			}

			config.JWTStrategy = &jwt.DefaultStrategy{
				Config: config,
				Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(jwks),
			}

			provider := &Fosite{
				Store:  storage.NewMemoryStore(),
				Config: config,
			}

			var h http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
				require.NoError(t, json.NewEncoder(w).Encode(jwksRSA))
			}

			ts := httptest.NewServer(h)

			defer ts.Close()

			store := storage.NewMemoryStore()

			client := tc.client(ts)

			store.Clients[client.GetID()] = client
			provider.Store = store

			strategy := tc.strategy
			if strategy == nil {
				strategy = config.GetTokenEndpointClientAuthStrategy(context.Background())
			}

			actual, _, err := provider.AuthenticateClientWithAuthHandler(context.Background(), tc.r, tc.form, strategy)

			if len(tc.err) == 0 && tc.expectErr == nil && tc.errRegexp == nil {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.EqualValues(t, client, actual)

				return
			}

			if len(tc.err) != 0 {
				assert.EqualError(t, ErrorToDebugRFC6749Error(err), tc.err)
			}

			if tc.expectErr != nil {
				assert.EqualError(t, err, tc.expectErr.Error())
			}

			if tc.errRegexp != nil {
				require.Regexp(t, tc.errRegexp, ErrorToDebugRFC6749Error(err).Error())
			}
		})
	}
}

func TestAuthenticateClientTwice(t *testing.T) {
	newFixture := func(t *testing.T) (provider *Fosite, registered *DefaultJARClient, formValues url.Values) {
		key := gen.MustRSAKey()
		registered = &DefaultJARClient{
			DefaultClient: &DefaultClient{
				ID:           "bar",
				ClientSecret: testClientSecretFoo,
			},
			JSONWebKeys: &jose.JSONWebKeySet{
				Keys: []jose.JSONWebKey{
					{
						KeyID:     "kid-foo",
						Use:       consts.JSONWebTokenUseSignature,
						Algorithm: "RS256",
						Key:       &key.PublicKey,
					},
				},
			},
			TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT,
		}

		store := storage.NewMemoryStore()
		store.Clients[registered.ID] = registered

		config := &Config{
			JWKSFetcherStrategy: NewDefaultJWKSFetcherStrategy(),
			Issuer:              "token-url",
		}

		config.JWTStrategy = &jwt.DefaultStrategy{
			Config: config,
			Issuer: jwt.NewDefaultIssuerRS256Unverified(key),
		}

		provider = &Fosite{
			Store:  store,
			Config: config,
		}

		assertion := mustGenerateClientAssertion(t, jwt.MapClaims{
			consts.ClaimSubject:        "bar",
			consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
			consts.ClaimIssuer:         "bar",
			consts.ClaimJWTID:          "12345",
			consts.ClaimAudience:       "token-url",
		}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", key)

		formValues = url.Values{
			consts.FormParameterClientID:            {"bar"},
			consts.FormParameterClientAssertion:     {assertion},
			consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
		}

		return provider, registered, formValues
	}

	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldPassFirstAuthentication",
			check: func(t *testing.T) {
				provider, registered, formValues := newFixture(t)

				actual, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, registered, actual)
			},
		},
		{
			name: "ShouldFailReplayedAuthenticationDueToJTIReuse",
			check: func(t *testing.T) {
				provider, _, formValues := newFixture(t)

				_, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				actual, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
				require.Error(t, err)
				assert.EqualError(t, err, ErrInvalidClient.Error())
				assert.EqualError(t, ErrorToDebugRFC6749Error(err), "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Claim 'jti' from 'client_assertion' MUST only be used once.")
				assert.Nil(t, actual)
			},
		},
		{
			name: "ShouldPassAnotherClientReusingTheJTI",
			check: func(t *testing.T) {
				provider, registered, formValues := newFixture(t)

				_, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
				require.NoError(t, ErrorToDebugRFC6749Error(err))

				key := gen.MustRSAKey()

				other := &DefaultJARClient{
					DefaultClient: &DefaultClient{ID: "baz"},
					JSONWebKeys: &jose.JSONWebKeySet{
						Keys: []jose.JSONWebKey{
							{
								KeyID:     "kid-baz",
								Use:       consts.JSONWebTokenUseSignature,
								Algorithm: "RS256",
								Key:       &key.PublicKey,
							},
						},
					},
					TokenEndpointAuthMethod: registered.TokenEndpointAuthMethod,
				}

				provider.Store.(*storage.MemoryStore).Clients[other.ID] = other

				assertion := mustGenerateClientAssertion(t, jwt.MapClaims{
					consts.ClaimSubject:        "baz",
					consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
					consts.ClaimIssuer:         "baz",
					consts.ClaimJWTID:          "12345",
					consts.ClaimAudience:       "token-url",
				}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-baz", key)

				actual, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), url.Values{
					consts.FormParameterClientID:            {"baz"},
					consts.FormParameterClientAssertion:     {assertion},
					consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
				})
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, other, actual)
			},
		},
		{
			name: "ShouldFailReplayedAuthenticationCaughtWhenMarkingTheJTI",
			check: func(t *testing.T) {
				provider, _, formValues := newFixture(t)

				store, ok := provider.Store.(*storage.MemoryStore)
				require.True(t, ok)

				racing := &racingClientAssertionStore{MemoryStore: store}
				racing.arrived.Add(2)

				provider.Store = racing

				var (
					wg      sync.WaitGroup
					clients [2]Client
					errs    [2]error
				)

				for i := range errs {
					wg.Add(1)

					go func() {
						defer wg.Done()

						clients[i], _, errs[i] = provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
					}()
				}

				wg.Wait()

				winner, loser := 0, 1
				if errs[winner] != nil {
					winner, loser = loser, winner
				}

				require.NoError(t, ErrorToDebugRFC6749Error(errs[winner]))
				assert.NotNil(t, clients[winner])

				require.ErrorIs(t, errs[loser], ErrInvalidClient)
				assert.EqualError(t, ErrorToDebugRFC6749Error(errs[loser]), "Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method). The required credentials were not found, used an unknown method, could not be parsed, were otherwise malformed, or were otherwise incorrect. Claim 'jti' from 'client_assertion' MUST only be used once.")
				assert.Nil(t, clients[loser])
			},
		},
		{
			name: "ShouldFailWithServerErrorWhenMarkingTheJTIFails",
			check: func(t *testing.T) {
				provider, _, formValues := newFixture(t)

				store, ok := provider.Store.(*storage.MemoryStore)
				require.True(t, ok)

				provider.Store = &failingClientAssertionStore{MemoryStore: store}

				actual, _, err := provider.AuthenticateClient(t.Context(), new(http.Request), formValues)
				require.ErrorIs(t, err, ErrServerError)
				assert.NotErrorIs(t, err, ErrInvalidClient)
				assert.EqualError(t, ErrorToDebugRFC6749Error(err), "The authorization server encountered an unexpected condition that prevented it from fulfilling the request. the store is unavailable")
				assert.Nil(t, actual)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestClientAuthenticationChallenge(t *testing.T) {
	const (
		clientID  = "challenged"
		incorrect = "incorrect"
		challenge = `Basic realm="oauth2"`
	)

	authorization := basicAuth(clientID, incorrect)

	endpoints := []struct {
		name  string
		form  url.Values
		write func(t *testing.T, provider *Fosite, r *http.Request, rw http.ResponseWriter)
	}{
		{
			name: "TokenEndpoint",
			form: url.Values{consts.FormParameterGrantType: {consts.GrantTypeClientCredentials}},
			write: func(t *testing.T, provider *Fosite, r *http.Request, rw http.ResponseWriter) {
				requester, err := provider.NewAccessRequest(t.Context(), r, &DefaultSession{})
				require.ErrorIs(t, err, ErrInvalidClient)

				provider.WriteAccessError(t.Context(), rw, requester, err)
			},
		},
		{
			name: "RevocationEndpoint",
			form: url.Values{consts.FormParameterToken: {"revoked"}},
			write: func(t *testing.T, provider *Fosite, r *http.Request, rw http.ResponseWriter) {
				err := provider.NewRevocationRequest(t.Context(), r)
				require.ErrorIs(t, err, ErrInvalidClient)

				provider.WriteRevocationResponse(t.Context(), rw, err)
			},
		},
		{
			name: "PushedAuthorizationEndpoint",
			form: url.Values{consts.FormParameterResponseType: {consts.ResponseTypeAuthorizationCodeFlow}},
			write: func(t *testing.T, provider *Fosite, r *http.Request, rw http.ResponseWriter) {
				requester, err := provider.NewPushedAuthorizeRequest(t.Context(), r)
				require.ErrorIs(t, err, ErrInvalidClient)

				provider.WritePushedAuthorizeError(t.Context(), rw, requester, err)
			},
		},
	}

	testCases := []struct {
		name          string
		realm         string
		authorization string
		empty         bool
		form          url.Values
		expected      string
	}{
		{
			name:          "ShouldChallengeFailedBasicAuthenticationWithDefaultRealm",
			authorization: authorization,
			expected:      challenge,
		},
		{
			name:          "ShouldChallengeFailedBasicAuthenticationWithConfiguredRealm",
			realm:         "example.com",
			authorization: authorization,
			expected:      `Basic realm="example.com"`,
		},
		{
			name:          "ShouldEscapeRealmQuotedStringSpecials",
			realm:         `a "b" \c`,
			authorization: authorization,
			expected:      `Basic realm="a \"b\" \\c"`,
		},
		{
			name:          "ShouldRemoveRealmControlCharacters",
			realm:         "a\r\nb\x00c\td",
			authorization: authorization,
			expected:      "Basic realm=\"abc\td\"",
		},
		{
			name:          "ShouldChallengeUnknownAuthorizationScheme",
			authorization: "Digest abc",
			expected:      challenge,
		},
		{
			name:     "ShouldChallengeEmptyAuthorizationHeader",
			empty:    true,
			expected: challenge,
		},
		{
			name: "ShouldNotChallengeFailedPostAuthentication",
			form: url.Values{
				consts.FormParameterClientID:     {clientID},
				consts.FormParameterClientSecret: {incorrect},
			},
		},
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					defer ctrl.Finish()

					handler := mock.NewMockTokenEndpointHandler(ctrl)
					handler.EXPECT().CanHandleTokenEndpointRequest(gomock.Any(), gomock.Any()).Return(true).AnyTimes()
					handler.EXPECT().CanSkipClientAuth(gomock.Any(), gomock.Any()).Return(false).AnyTimes()

					store := storage.NewMemoryStore()
					store.Clients[clientID] = &DefaultClient{ID: clientID, ClientSecret: NewPlainTextClientSecret("secret")}

					provider := &Fosite{Store: store, Config: &Config{
						ClientAuthenticationRealm: tc.realm,
						TokenEndpointHandlers:     TokenEndpointHandlers{handler},
					}}

					form := url.Values{}
					maps.Copy(form, endpoint.form)
					maps.Copy(form, tc.form)

					r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
					r.Header.Set(consts.HeaderContentType, consts.ContentTypeApplicationURLEncodedForm)

					if len(tc.authorization) != 0 || tc.empty {
						r.Header.Set(consts.HeaderAuthorization, tc.authorization)
					}

					rw := httptest.NewRecorder()
					endpoint.write(t, provider, r, rw)

					// RFC 9110 Section 11.6.1: a 401 carries a challenge, so a request without one is answered with 400.
					status := http.StatusUnauthorized
					if len(tc.expected) == 0 {
						status = http.StatusBadRequest
					}

					assert.Equal(t, status, rw.Code)
					assert.Equal(t, tc.expected, rw.Header().Get(consts.HeaderWWWAuthenticate))
				})
			}
		})
	}
}

func TestClientAuthenticationChallengePreservesErrorChain(t *testing.T) {
	errPolicy := errors.New("policy")

	provider := &Fosite{Config: &Config{ClientAuthenticationStrategy: &staticClientAuthenticationStrategy{err: errors.Join(ErrInvalidClient, errPolicy)}}}

	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(consts.HeaderAuthorization, basicAuth("challenged", "incorrect"))

	_, _, err := provider.AuthenticateClient(t.Context(), r, url.Values{})
	assert.ErrorIs(t, err, ErrInvalidClient)
	assert.ErrorIs(t, err, errPolicy)

	rw := httptest.NewRecorder()
	provider.WriteAccessError(t.Context(), rw, nil, err)

	assert.Equal(t, http.StatusUnauthorized, rw.Code)
	assert.Equal(t, `Basic realm="oauth2"`, rw.Header().Get(consts.HeaderWWWAuthenticate))
}

func TestSpecialUseAddressGuardAuthenticateClientPrivateKeyJWT(t *testing.T) {
	key := gen.MustRSAKey()

	jwks := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "kid-foo", Use: "sig", Algorithm: "RS256", Key: &key.PublicKey}}}

	testCases := []struct {
		name      string
		disable   bool
		allowed   []*net.IPNet
		permitted bool
	}{
		{name: "ShouldFetchWhenDisabled", disable: true},
		{name: "ShouldRefuseByDefault"},
		{name: "ShouldFetchWhenTheNetworkIsAllowed", allowed: mustParseNetworks("127.0.0.0/8", "::1/128"), permitted: true},
		{name: "ShouldRefuseWhenOnlyAnotherNetworkIsAllowed", allowed: mustParseNetworks("10.0.0.0/8")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int64

			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				require.NoError(t, json.NewEncoder(rw).Encode(jwks))
			}))
			defer server.Close()

			config := &Config{
				JWKSFetcherStrategy:                   NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(guardTestHTTPClient())),
				Issuer:                                "token-url",
				DisableSpecialUseAddressGuard:         tc.disable,
				SpecialUseAddressGuardAllowedNetworks: tc.allowed,
			}

			config.JWTStrategy = &jwt.DefaultStrategy{Config: config, Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(jwks)}

			client := &DefaultJARClient{DefaultClient: &DefaultClient{ID: "bar"}, JSONWebKeysURI: server.URL, TokenEndpointAuthMethod: consts.ClientAuthMethodPrivateKeyJWT}

			store := storage.NewMemoryStore()
			store.Clients[client.GetID()] = client

			provider := &Fosite{Store: store, Config: config}

			form := url.Values{
				consts.FormParameterClientID: {"bar"},
				consts.FormParameterClientAssertion: {mustGenerateClientAssertion(t, jwt.MapClaims{
					consts.ClaimSubject:        "bar",
					consts.ClaimExpirationTime: time.Now().Add(time.Hour).Unix(),
					consts.ClaimIssuer:         "bar",
					consts.ClaimJWTID:          "12345",
					consts.ClaimAudience:       "token-url",
				}, jose.RS256, jwt.JSONWebTokenTypeClientAuthentication, "kid-foo", key)},
				consts.FormParameterClientAssertionType: {consts.ClientAssertionTypeJWTBearer},
			}

			_, _, err := provider.AuthenticateClientWithAuthHandler(t.Context(), new(http.Request), form, config.GetTokenEndpointClientAuthStrategy(t.Context()))

			if !tc.disable && !tc.permitted {
				assert.ErrorIs(t, err, ErrInvalidClient)
				assert.Zero(t, hits.Load())

				_, err = jwt.ClientJWKSFetcherStrategy(t.Context(), config, client).Resolve(t.Context(), server.URL, false)

				assert.ErrorIs(t, err, ErrSpecialUseAddress)
				assert.Zero(t, hits.Load())
			} else {
				require.NoError(t, ErrorToDebugRFC6749Error(err))
				assert.Equal(t, int64(1), hits.Load())
			}
		})
	}
}

func mustGenerateClientAssertion(t *testing.T, claims jwt.MapClaims, alg jose.SignatureAlgorithm, typ, kid string, key any) string {
	t.Helper()

	token := jwt.NewWithClaims(alg, claims)

	if len(kid) != 0 {
		token.Header[consts.JSONWebTokenHeaderKeyIdentifier] = kid
	}

	if len(typ) != 0 {
		token.Header[consts.JSONWebTokenHeaderType] = typ
	}

	tokenString, err := token.CompactSignedString(key)
	require.NoError(t, err)

	return tokenString
}

func mustGenerateClientSecretJWK(t *testing.T, alg jose.SignatureAlgorithm, kid string, key []byte) *jose.JSONWebKey {
	t.Helper()

	jwk, err := jwt.NewClientSecretJWK(t.Context(), key, kid, string(alg), "", consts.JSONWebTokenUseSignature)
	require.NoError(t, err)

	return jwk
}

func mustGenerateHSAssertion(t *testing.T, claims jwt.MapClaims, key []byte) string {
	jwk, err := jwt.NewClientSecretJWK(t.Context(), key, "", string(jose.HS256), "", "sig")
	require.NoError(t, err)

	token := jwt.NewWithClaims(jose.HS256, claims)
	tokenString, err := token.CompactSignedString(jwk)
	require.NoError(t, err)

	return tokenString
}

//nolint:unparam
func mustGenerateNoneAssertion(t *testing.T, claims jwt.MapClaims, key *rsa.PrivateKey, kid string) string {
	token := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	tokenString, err := token.CompactSignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	return tokenString
}

func clientBasicAuthHeader(clientID, clientSecret string) http.Header {
	creds := url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)

	return http.Header{
		consts.HeaderAuthorization: {
			prefixSchemeBasic + base64.StdEncoding.EncodeToString([]byte(creds)),
		},
	}
}

type TestClientAuthenticationPolicyClient struct {
	*DefaultJARClient

	AllowMultipleAuthenticationMethods bool
}

func (c *TestClientAuthenticationPolicyClient) GetAllowMultipleAuthenticationMethods() bool {
	return c.AllowMultipleAuthenticationMethods
}

func mustNewBCryptClientSecretPlain(rawSecret string) *BCryptClientSecret {
	if secret, err := NewBCryptClientSecretPlain(rawSecret, 4); err != nil {
		panic(err)
	} else {
		return secret
	}
}

type racingClientAssertionStore struct {
	*storage.MemoryStore

	arrived sync.WaitGroup
}

func (s *racingClientAssertionStore) ClientAssertionJWTValid(ctx context.Context, clientID, jti string) (err error) {
	err = s.MemoryStore.ClientAssertionJWTValid(ctx, clientID, jti)

	s.arrived.Done()
	s.arrived.Wait()

	return err
}

type failingClientAssertionStore struct {
	*storage.MemoryStore
}

func (s *failingClientAssertionStore) SetClientAssertionJWT(_ context.Context, _, _ string, _ time.Time) error {
	return errors.New("the store is unavailable")
}

func guardTestHTTPClient() *retryablehttp.Client {
	client := retryablehttp.NewClient()
	client.RetryMax = 0
	client.Logger = nil

	return client
}

func mustParseNetworks(cidrs ...string) (networks []*net.IPNet) {
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(err)
		}

		networks = append(networks, network)
	}

	return networks
}
