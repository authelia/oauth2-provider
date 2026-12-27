// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jarm

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/token/jwt"
)

// EncodeParameters takes the result from jarm.Generate and turns it into parameters in the form of [url.Values].
func EncodeParameters(token, _ string, tErr error) (parameters url.Values, err error) {
	if tErr != nil {
		return nil, tErr
	}

	return url.Values{consts.FormParameterResponse: []string{token}}, nil
}

// Generate generates the token and signature for a JARM response. The issuer is always the configured issuer, and
// the session argument is not used. Per JARM Section 2.1 the numeric 'expires_in' parameter is encoded as a JSON number
// and all other parameters as JSON strings. Per JARM Section 3 the signing algorithm 'none' is refused. The opts are
// passed to the jwt.Strategy ahead of the headers and the client.
//
// See: https://openid.net/specs/oauth-v2-jarm.html#section-3
//
//nolint:gocyclo
func Generate(ctx context.Context, config Configurator, client Client, _ any, parameters url.Values, opts ...jwt.StrategyOpt) (token, signature string, err error) {
	headers := map[string]any{}

	var signer any = client

	alg := client.GetAuthorizationSignedResponseAlg()

	// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted. A client which registered it gets an error and not an
	// unsigned response.
	if alg == jwt.JSONWebTokenAlgNone {
		return "", "", errSigningAlgNone(client)
	}

	if provider, ok := config.(SignedResponseAlgValuesProvider); ok {
		if permitted := provider.GetAuthorizationSignedResponseAlgValues(ctx); len(permitted) != 0 {
			c, ok := client.(jwt.JARMClient)
			if !ok {
				return "", "", fmt.Errorf("the JARM response for client '%s' must be signed with one of the permitted algorithms '%s', but the client is not a jwt.JARMClient", client.GetID(), strings.Join(permitted, "', '"))
			}

			switch {
			case alg == "":
				if alg = SignedResponseAlgDefault(ctx, config.GetJWTSecuredAuthorizeResponseModeStrategy(ctx), permitted); alg == "" {
					return "", "", fmt.Errorf("the JARM response for client '%s' must be signed with one of the permitted algorithms '%s', but the first is empty", client.GetID(), strings.Join(permitted, "', '"))
				}

				// ASVS v5.0.0-9.1.2: The 'none' algorithm is not permitted, also when it is the first of the permitted
				// algorithms.
				if alg == jwt.JSONWebTokenAlgNone {
					return "", "", errSigningAlgNone(client)
				}

				signer = &signedResponseAlgClient{JARMClient: c, alg: alg}
			// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist create a token. This applies when
			// AuthorizationSignedResponseAlgValues is set, which is not the default. The algorithm is otherwise that of
			// a key of the issuer.
			case !slices.Contains(permitted, alg):
				return "", "", fmt.Errorf("the JARM response for client '%s' would be signed with the 'alg' '%s', which is not one of the permitted algorithms '%s'", client.GetID(), alg, strings.Join(permitted, "', '"))
			}
		}
	}

	if len(alg) > 0 {
		headers[jwt.JSONWebTokenHeaderAlgorithm] = alg
	}

	if kid := client.GetAuthorizationSignedResponseKeyID(); len(kid) > 0 {
		headers[jwt.JSONWebTokenHeaderKeyIdentifier] = kid
	}

	// JARM Section 2.1: every response, including an error response issued before a session exists, carries 'iss'.
	issuer := config.GetIssuer(ctx)
	if len(issuer) == 0 {
		return "", "", errors.New("the JARM response modes require the configuration to return an issuer but it didn't")
	}

	// ASVS v5.0.0-9.2.4: A token is restricted to its audience. The response is only for the client which requested it.
	claims := jwt.NewJARMClaims(issuer, jwt.ClaimStrings{client.GetID()}, config.GetJWTSecuredAuthorizeResponseModeLifespan(ctx))

	for param, values := range parameters {
		switch len(values) {
		case 0:
			continue
		case 1:
			if param == consts.AccessResponseExpiresIn {
				if n, err := strconv.ParseInt(values[0], 10, 64); err == nil {
					claims.Extra[param] = n

					continue
				}
			}

			claims.Extra[param] = values[0]
		default:
			claims.Extra[param] = values
		}
	}

	var strategy jwt.Strategy

	if strategy = config.GetJWTSecuredAuthorizeResponseModeStrategy(ctx); strategy == nil {
		return "", "", errors.New("the JARM response modes require the JWTSecuredAuthorizeResponseModeSignerProvider to return a jwt.Strategy but it didn't")
	}

	return strategy.Encode(ctx, claims.ToMapClaims(), append(slices.Clone(opts), jwt.WithHeaders(&jwt.Headers{Extra: headers}), jwt.WithJARMClient(signer))...)
}

func errSigningAlgNone(client Client) error {
	return fmt.Errorf("the JARM response for client '%s' would be signed with the 'alg' '%s', but the algorithm '%s' is not allowed", client.GetID(), jwt.JSONWebTokenAlgNone, jwt.JSONWebTokenAlgNone)
}

type signedResponseAlgClient struct {
	jwt.JARMClient

	alg string
}

func (c *signedResponseAlgClient) GetAuthorizationSignedResponseAlg() string {
	return c.alg
}

func (c *signedResponseAlgClient) IsClientIDMetadataDocumentClient() (is bool) {
	return jwt.IsClientIDMetadataDocumentClient(c.JARMClient)
}

func (c *signedResponseAlgClient) GetOpenIDFederationRegistrationType() (registration string) {
	return jwt.OpenIDFederationRegistrationType(c.JARMClient)
}

func (c *signedResponseAlgClient) GetClientSecretExpiresAt() (expires time.Time) {
	if client, ok := c.JARMClient.(jwt.ExpiringClientSecretClient); ok {
		return client.GetClientSecretExpiresAt()
	}

	return time.Time{}
}

// SignedResponseAlgDefault returns the algorithm which signs a JARM response when the client has not registered one and
// the permitted algorithms are restricted: the first permitted algorithm the strategy signs with, or the first permitted
// algorithm when there is none. It returns an empty value when the permitted algorithms are empty.
//
// See: https://openid.net/specs/oauth-v2-jarm.html#section-3
func SignedResponseAlgDefault(ctx context.Context, strategy jwt.Strategy, permitted []string) (alg string) {
	if len(permitted) == 0 {
		return ""
	}

	if strategy != nil {
		supported := strategy.SigningAlgValues(ctx)

		for _, alg := range permitted {
			if alg != "" && slices.Contains(supported, alg) {
				return alg
			}
		}
	}

	return permitted[0]
}
