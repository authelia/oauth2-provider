// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"bytes"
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

		// ASVS v5.0.0-14.2.3: sensitive data must not be sent to other parties, so only the public key is.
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
// request (OpenID4VP 1.0 Appendix A.2 and Appendix A.3). No client_metadata is sent with PrefixOpenIDFederation, since
// the Wallet ignores it (OpenID4VP 1.0 Section 5.9.3).
func (c *Config) requestParameters(record *Transaction) (parameters map[string]any, err error) {
	var query json.RawMessage

	if query, err = json.Marshal(record.Query); err != nil {
		return nil, err
	}

	parameters = map[string]any{
		parameterResponseType: responseTypeVPToken,
		parameterResponseMode: record.ResponseMode,
		parameterNonce:        record.Nonce,
		parameterDCQLQuery:    query,
	}

	if !record.federated() {
		var metadata json.RawMessage

		if metadata, err = c.clientMetadata(record, true); err != nil {
			return nil, err
		}

		parameters[parameterClientMetadata] = metadata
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

// requestClaims are the claims of the Request Object. No redirect_uri is sent (OpenID4VP 1.0 Section 8.2). No iss is
// sent (OpenID4VP 1.0 Section 5), except with PrefixOpenIDFederation, whose Request Object has iss as the Entity
// Identifier and a jti (OpenID4VP 1.0 Section 5.9.3, OpenID Federation 1.0 Section 12.1.1.1).
func (c *Config) requestClaims(record *Transaction, walletNonce string, now time.Time) (claims jwt.MapClaims, err error) {
	var parameters map[string]any

	if parameters, err = c.requestParameters(record); err != nil {
		return nil, err
	}

	claims = jwt.MapClaims(parameters)

	// OpenID4VP 1.0 Section 5.8.
	// ASVS v5.0.0-9.2.4: a token must be restricted to its intended audience, which is the Wallet.
	if c.WalletIssuer != "" {
		claims[jwt.ClaimAudience] = c.WalletIssuer
	} else {
		claims[jwt.ClaimAudience] = AudienceSelfIssuedV2
	}

	claims[jwt.ClaimIssuedAt] = now.Unix()
	claims[jwt.ClaimExpirationTime] = record.ExpiresAt.Unix()

	if record.federated() {
		var jti string

		if jti, err = randomValue(); err != nil {
			return nil, err
		}

		claims[jwt.ClaimIssuer] = strings.TrimPrefix(record.ClientID, string(PrefixOpenIDFederation)+clientIDSeparator)
		claims[jwt.ClaimJWTID] = jti
	}

	// OpenID4VP 1.0 Section 5.10.
	if walletNonce != "" {
		claims[parameterWalletNonce] = walletNonce
	}

	return claims, nil
}

// authorizationURI is the link to the Wallet: the request_uri reference with client_metadata for a signed request
// (HAIP 1.0 Section 5.1), without it for PrefixOpenIDFederation (OpenID4VP 1.0 Section 5.9.3), otherwise every
// parameter by value with dcql_query and client_metadata as JSON strings (OpenID4VP 1.0 Section 5.1).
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

		// OpenID4VP 1.0 Section 5.1 and Section 5.10. With request_uri_method post the Verifier SHOULD add
		// client_metadata when it has no other means to convey its capabilities. OpenID4VP 1.0 Section 5.1.
		values.Set(parameterClientID, record.ClientID)

		if !record.federated() {
			var metadata json.RawMessage

			// The link conveys the capabilities only; the ephemeral key travels in the signed Request Object.
			if metadata, err = c.clientMetadata(record, false); err != nil {
				return "", err
			}

			values.Set(parameterClientMetadata, string(metadata))
		}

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

	// ASVS v5.0.0-1.2.2: untrusted data in a URL must be encoded for its context, so the parameters are URL encoded.
	return c.WalletScheme + separator + values.Encode(), nil
}

// signRequestObject signs the Request Object with the identity key and typ oauth-authz-req+jwt (OpenID4VP 1.0 Section
// 5). The certificate chain goes in x5c, and with PrefixOpenIDFederation the Trust Chain, when set, in trust_chain
// next to the kid (OpenID4VP 1.0 Section 5.9.3, OpenID Federation 1.0 Section 4.3).
func signRequestObject(ctx context.Context, identity *ClientIdentity, claims jwt.MapClaims) (token string, err error) {
	headers := &jwt.Headers{Extra: map[string]any{
		jwt.JSONWebTokenHeaderType: jwt.JSONWebTokenTypeJWTSecuredAuthorizationRequest,
	}}

	switch {
	case identity.Prefix != PrefixOpenIDFederation:
		headers.Extra[headerX5C] = encodeChain(identity.Chain)
	case len(identity.TrustChain) != 0:
		headers.Extra[headerTrustChain] = slices.Clone(identity.TrustChain)
	}

	// ASVS v5.0.0-4.1.5: a sensitive message should have a signature in addition to TLS, so the request is signed.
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

// VerifierMetadata returns the Verifier metadata to publish with PrefixOpenIDFederation, under the Entity Type the
// application chooses in its Entity Configuration, since the Wallet takes the metadata from the Trust Chain and ignores
// client_metadata: vp_formats_supported, encrypted_response_enc_values_supported and the public form of keys as jwks.
// The keys are the Request Object signing key and the response encryption keys, each with a unique kid, a use of sig or
// enc and an alg, which is ECDH-ES or an HPKE key encryption algorithm for an encryption key. An encryption key is a key
// of its alg with a kid of at most 128 bytes, the longest which a response is accepted with. OpenID4VP 1.0 Section 5.9.3, Section 8.3 and Section
// 11.1.
func (c *Config) VerifierMetadata(keys *jose.JSONWebKeySet) (metadata map[string]any, err error) {
	config := *c
	config.applyDefaults()

	value := &clientMetadata{
		JWKS:                                &jose.JSONWebKeySet{},
		EncryptedResponseEncValuesSupported: slices.Clone(responseEncryptionValues),
		VPFormatsSupported: map[string]*formatMetadata{
			dcql.FormatSDJWTVC: {SDJWTAlgValues: config.issuerAlgorithms(), KBJWTAlgValues: algorithmNames(config.KeyBindingAlgs)},
		},
	}

	if keys != nil {
		kids := make(map[string]struct{}, len(keys.Keys))

		for _, key := range keys.Keys {
			public, err := verifierMetadataKey(key, kids)
			if err != nil {
				return nil, err
			}

			value.JWKS.Keys = append(value.JWKS.Keys, public)
		}
	}

	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err = decoder.Decode(&metadata); err != nil {
		return nil, err
	}

	return metadata, nil
}

func verifierMetadataKey(key jose.JSONWebKey, kids map[string]struct{}) (public jose.JSONWebKey, err error) {
	// ASVS v5.0.0-14.2.3: sensitive data must not be sent to other parties, so only the public key is published.
	public = key.Public()

	if !public.Valid() || public.KeyID == "" {
		return public, fmt.Errorf("%w: a verifier metadata key is not an asymmetric key with a key id", ErrInvalidConfig)
	}

	if _, ok := kids[public.KeyID]; ok {
		return public, fmt.Errorf("%w: a verifier metadata key id is not unique", ErrInvalidConfig)
	}

	kids[public.KeyID] = struct{}{}

	alg := jose.KeyAlgorithm(public.Algorithm)

	// OpenID4VP 1.0 Section 8.3: the Wallet selects the key by kty, use and alg, and alg is required.
	switch {
	case public.Algorithm == "":
		return public, fmt.Errorf("%w: a verifier metadata key has no alg", ErrInvalidConfig)
	case public.Use == keyUseSignature:
		return public, nil
	case public.Use != keyUseEncryption:
		return public, fmt.Errorf("%w: a verifier metadata key has no use of sig or enc", ErrInvalidConfig)
	case len(public.KeyID) > maxKeyIDBytes:
		return public, fmt.Errorf("%w: a verifier metadata encryption key has a key id of more than %d bytes", ErrInvalidConfig, maxKeyIDBytes)
	// ASVS v5.0.0-11.6.2: only approved algorithms may be used for key exchange, so a key for another one is refused.
	case !isResponseEncryptionAlgorithm(alg):
		return public, fmt.Errorf("%w: a verifier metadata encryption key has an alg other than ECDH-ES or an HPKE key encryption algorithm", ErrInvalidConfig)
	case !jwt.IsKeyUsableWithKeyAlgorithm(public.Key, alg):
		// RFC 7518 Section 4.6 and RFC 8037 Section 3.2: ECDH-ES requires an elliptic curve or X25519 key.
		return public, fmt.Errorf("%w: a verifier metadata encryption key is not a key of its alg", ErrInvalidConfig)
	default:
		return public, nil
	}
}

func isResponseEncryptionAlgorithm(alg jose.KeyAlgorithm) bool {
	return alg == jose.ECDH_ES || jwt.IsHPKEKeyEncryptionAlg(alg)
}

func algorithmNames(algorithms []jose.SignatureAlgorithm) []string {
	names := make([]string, len(algorithms))

	for i, algorithm := range algorithms {
		names[i] = string(algorithm)
	}

	return names
}
