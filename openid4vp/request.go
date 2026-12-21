// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/jwt"
)

// clientMetadata is the Verifier metadata of one request. OpenID4VP 1.0 Section 5.1 and Section 11.1.
type clientMetadata struct {
	JWKS                                *jose.JSONWebKeySet        `json:"jwks,omitempty"`
	EncryptedResponseEncValuesSupported []string                   `json:"encrypted_response_enc_values_supported,omitempty"`
	VPFormatsSupported                  map[string]*formatMetadata `json:"vp_formats_supported"`
}

// formatMetadata is the dc+sd-jwt member of vp_formats_supported. OpenID4VP 1.0 Appendix B.3.4.
type formatMetadata struct {
	SDJWTAlgValues []string `json:"sd-jwt_alg_values,omitempty"`
	KBJWTAlgValues []string `json:"kb-jwt_alg_values,omitempty"`
}

// issuerAlgorithms are the Issuer-signed JWT algorithms accepted and published as sd-jwt_alg_values.
func (c *Config) issuerAlgorithms() []string {
	if len(c.Credential.SignatureAlgorithms) == 0 {
		return algorithmNames(defaultAlgorithms)
	}

	return algorithmNames(c.Credential.SignatureAlgorithms)
}

// clientMetadata builds the client_metadata of the request: the formats, and for an encrypted response both enc
// values and, when keys is set, the ephemeral public key. OpenID4VP 1.0 Section 5.1 and Section 8.3, HAIP 1.0 Section
// 5.
func (c *Config) clientMetadata(record *Transaction, keys bool) (metadata json.RawMessage, err error) {
	value := &clientMetadata{
		VPFormatsSupported: map[string]*formatMetadata{
			dcql.FormatSDJWTVC: {SDJWTAlgValues: c.issuerAlgorithms(), KBJWTAlgValues: algorithmNames(c.KeyBindingAlgs)},
		},
	}

	if !record.encrypted() {
		return json.Marshal(value)
	}

	value.EncryptedResponseEncValuesSupported = slices.Clone(responseEncryptionValues)

	if keys {
		if record.DecryptionKey == nil {
			return nil, fmt.Errorf("%w: the transaction has no decryption key", ErrRequestObject)
		}

		public := record.DecryptionKey.Public()

		if !public.Valid() {
			return nil, fmt.Errorf("%w: the transaction decryption key is invalid", ErrRequestObject)
		}

		value.JWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}
	}

	return json.Marshal(value)
}

// requestParameters are the Authorization Request parameters of the transport of the record, with dcql_query and
// client_metadata as JSON. The redirect flows add client_id, response_uri and state (OpenID4VP 1.0 Section 5.1 and
// Section 5.2). FlowDCAPI sends no response_uri and no state, and adds client_id and expected_origins only to a signed
// request (OpenID4VP 1.0 Appendix A.2 and Appendix A.3).
func (c *Config) requestParameters(record *Transaction) (parameters map[string]any, err error) {
	var query, metadata json.RawMessage

	if query, err = json.Marshal(record.Query); err != nil {
		return nil, err
	}

	if metadata, err = c.clientMetadata(record, true); err != nil {
		return nil, err
	}

	parameters = map[string]any{
		parameterResponseType:   responseTypeVPToken,
		parameterResponseMode:   record.ResponseMode,
		parameterNonce:          record.Nonce,
		parameterDCQLQuery:      query,
		parameterClientMetadata: metadata,
	}

	switch {
	case record.Flow != FlowDCAPI:
		parameters[parameterClientID] = record.ClientID
		parameters[parameterResponseURI] = c.ResponseURI
		parameters[parameterState] = record.State
	case record.Protocol == ProtocolSigned:
		parameters[parameterClientID] = record.ClientID
		parameters[parameterExpectedOrigins] = []string{record.Origin}
	}

	return parameters, nil
}

// requestClaims are the claims of the Request Object. No iss is sent (OpenID4VP 1.0 Section 5) and no redirect_uri
// (OpenID4VP 1.0 Section 8.2).
func (c *Config) requestClaims(record *Transaction, walletNonce string, now time.Time) (claims jwt.MapClaims, err error) {
	var parameters map[string]any

	if parameters, err = c.requestParameters(record); err != nil {
		return nil, err
	}

	claims = jwt.MapClaims(parameters)

	// OpenID4VP 1.0 Section 5.8.
	if c.WalletIssuer != "" {
		claims[jwt.ClaimAudience] = c.WalletIssuer
	} else {
		claims[jwt.ClaimAudience] = AudienceSelfIssuedV2
	}

	claims[jwt.ClaimIssuedAt] = now.Unix()
	claims[jwt.ClaimExpirationTime] = record.ExpiresAt.Unix()

	// OpenID4VP 1.0 Section 5.10.
	if walletNonce != "" {
		claims[parameterWalletNonce] = walletNonce
	}

	return claims, nil
}

// authorizationURI is the link to the Wallet: the request_uri reference with client_metadata for a signed request
// (HAIP 1.0 Section 5.1), otherwise every parameter by value with dcql_query and client_metadata as JSON strings
// (OpenID4VP 1.0 Section 5.1).
func (c *Config) authorizationURI(record *Transaction, signed bool) (uri string, err error) {
	values := url.Values{}

	if signed {
		var requestURI *url.URL

		if requestURI, err = url.Parse(c.RequestURI); err != nil {
			return "", fmt.Errorf("%w: the request uri is invalid", ErrInvalidConfig)
		}

		// The request handle is unpadded base64url, so it needs no escaping.
		requestURI.Path = strings.TrimSuffix(requestURI.Path, "/") + "/" + record.RequestHandle
		requestURI.RawPath = ""

		var metadata json.RawMessage

		// The link conveys the capabilities only; the ephemeral key travels in the signed Request Object.
		if metadata, err = c.clientMetadata(record, false); err != nil {
			return "", err
		}

		// OpenID4VP 1.0 Section 5.1 and Section 5.10. With request_uri_method post the Verifier SHOULD add
		// client_metadata when it has no other means to convey its capabilities. OpenID4VP 1.0 Section 5.1.
		values.Set(parameterClientID, record.ClientID)
		values.Set(parameterClientMetadata, string(metadata))
		values.Set(parameterRequestURI, requestURI.String())
		values.Set(parameterRequestURIMethod, requestURIMethodPost)
	} else {
		var parameters map[string]any

		if parameters, err = c.requestParameters(record); err != nil {
			return "", err
		}

		for name, value := range parameters {
			switch v := value.(type) {
			case string:
				values.Set(name, v)
			case json.RawMessage:
				values.Set(name, string(v))
			default:
				return "", fmt.Errorf("%w: the request parameter %s has an unsupported type", ErrRequestObject, name)
			}
		}
	}

	separator := "?"

	if strings.Contains(c.WalletScheme, "?") {
		separator = "&"
	}

	return c.WalletScheme + separator + values.Encode(), nil
}

// signRequestObject signs the Request Object with the leaf key, typ oauth-authz-req+jwt (OpenID4VP 1.0 Section 5) and
// the chain in x5c (OpenID4VP 1.0 Section 5.9.3).
func signRequestObject(ctx context.Context, identity *ClientIdentity, claims jwt.MapClaims) (token string, err error) {
	headers := &jwt.Headers{Extra: map[string]any{
		jwt.JSONWebTokenHeaderType: jwt.JSONWebTokenTypeJWTSecuredAuthorizationRequest,
		headerX5C:                  encodeChain(identity.Chain),
	}}

	if token, _, err = jwt.EncodeCompactSigned(ctx, claims, headers, identity.Key); err != nil {
		return "", fmt.Errorf("%w: %w", ErrRequestObject, err)
	}

	return token, nil
}

// encodeChain is the x5c value: standard base64 DER, leaf first. RFC 7515 Section 4.1.6.
func encodeChain(chain []*x509.Certificate) []string {
	encoded := make([]string, len(chain))

	for i, certificate := range chain {
		encoded[i] = base64.StdEncoding.EncodeToString(certificate.Raw)
	}

	return encoded
}

func algorithmNames(algorithms []jose.SignatureAlgorithm) []string {
	names := make([]string, len(algorithms))

	for i, algorithm := range algorithms {
		names[i] = string(algorithm)
	}

	return names
}
