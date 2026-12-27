// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

// CredentialIssuerMetadata is the unsigned Credential Issuer metadata. 'authorization_servers' is omitted as the
// authorization server is the Credential Issuer.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialIssuerMetadata struct {
	CredentialIssuer                  string                                     `json:"credential_issuer"`
	CredentialEndpoint                string                                     `json:"credential_endpoint"`
	NonceEndpoint                     string                                     `json:"nonce_endpoint,omitempty"`
	DeferredCredentialEndpoint        string                                     `json:"deferred_credential_endpoint,omitempty"`
	NotificationEndpoint              string                                     `json:"notification_endpoint,omitempty"`
	CredentialRequestEncryption       *CredentialRequestEncryptionMetadata       `json:"credential_request_encryption,omitempty"`
	CredentialResponseEncryption      *CredentialResponseEncryptionMetadata      `json:"credential_response_encryption,omitempty"`
	BatchCredentialIssuance           *CredentialBatchIssuanceMetadata           `json:"batch_credential_issuance,omitempty"`
	Display                           []CredentialIssuerDisplay                  `json:"display,omitempty"`
	CredentialConfigurationsSupported map[string]CredentialConfigurationMetadata `json:"credential_configurations_supported"`
}

// CredentialBatchIssuanceMetadata is the 'batch_credential_issuance' Credential Issuer metadata parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialBatchIssuanceMetadata struct {
	BatchSize int `json:"batch_size"`
}

// CredentialConfigurationMetadata is an entry of the 'credential_configurations_supported' Credential Issuer metadata
// parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3.2
type CredentialConfigurationMetadata struct {
	Format                               string                                  `json:"format"`
	Scope                                string                                  `json:"scope,omitempty"`
	CredentialSigningAlgValuesSupported  []string                                `json:"credential_signing_alg_values_supported,omitempty"`
	CryptographicBindingMethodsSupported []string                                `json:"cryptographic_binding_methods_supported,omitempty"`
	ProofTypesSupported                  map[string]CredentialProofTypeMetadata  `json:"proof_types_supported,omitempty"`
	VCT                                  string                                  `json:"vct,omitempty"`
	CredentialMetadata                   *CredentialConfigurationDisplayMetadata `json:"credential_metadata,omitempty"`

	// Extra is the additional parameters, which are members of the object. A key naming a parameter this type
	// defines is an error.
	Extra map[string]any `json:"-"`
}

// MarshalJSON implements [json.Marshaler]. It returns an error when a key of Extra names a parameter this type defines.
func (m CredentialConfigurationMetadata) MarshalJSON() (data []byte, err error) {
	if data, err = json.Marshal(credentialConfigurationMetadata(m)); err != nil {
		return nil, err
	}

	if len(m.Extra) == 0 {
		return data, nil
	}

	for name := range m.Extra {
		// ASVS v5.0.0-2.2.3: Combined values must be consistent. An extra parameter can not replace a defined one.
		if isCredentialConfigurationMetadataParameter(name) {
			return nil, fmt.Errorf("the credential configuration metadata extra parameter '%s' collides with a defined parameter", name)
		}
	}

	var extra []byte

	if extra, err = json.Marshal(m.Extra); err != nil {
		return nil, err
	}

	data = append(data[:len(data)-1], ',')

	return append(data, extra[1:]...), nil
}

// CredentialProofTypeMetadata is an entry of the 'proof_types_supported' credential configuration parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialProofTypeMetadata struct {
	ProofSigningAlgValuesSupported []string                                   `json:"proof_signing_alg_values_supported"`
	KeyAttestationsRequired        *CredentialKeyAttestationsRequiredMetadata `json:"key_attestations_required,omitempty"`
}

// CredentialKeyAttestationsRequiredMetadata is the 'key_attestations_required' proof type parameter. It is an empty
// object when a key attestation is required without constraints.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialKeyAttestationsRequiredMetadata struct {
	KeyStorage         []string `json:"key_storage,omitempty"`
	UserAuthentication []string `json:"user_authentication,omitempty"`
}

// CredentialConfigurationDisplayMetadata is the 'credential_metadata' credential configuration parameter.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
type CredentialConfigurationDisplayMetadata struct {
	Display []CredentialDisplay          `json:"display,omitempty"`
	Claims  []CredentialClaimDescription `json:"claims,omitempty"`
}

// NewCredentialIssuerMetadata validates the Credential Issuer configuration and returns its unsigned metadata, with
// the authorization server issuer identifier as the Credential Issuer identifier. The 'nonce_endpoint' is present if
// and only if a credential configuration requires cryptographic key binding, the 'notification_endpoint' if and
// only if notifications are enabled, and 'credential_request_encryption' and 'credential_response_encryption' if and
// only if encryption is configured.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
// See: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-4.1
func (f *Fosite) NewCredentialIssuerMetadata(ctx context.Context) (metadata *CredentialIssuerMetadata, err error) {
	var config *CredentialIssuerConfig

	if provider, ok := f.Config.(CredentialIssuerConfigProvider); ok {
		config = provider.GetCredentialIssuerConfig(ctx)
	}

	issuer := f.Config.GetIssuer(ctx)

	if err = ValidateCredentialIssuerConfig(issuer, config); err != nil {
		return nil, err
	}

	metadata = &CredentialIssuerMetadata{
		CredentialIssuer:                  issuer,
		CredentialEndpoint:                config.CredentialEndpoint,
		DeferredCredentialEndpoint:        config.DeferredCredentialEndpoint,
		Display:                           slices.Clone(config.Display),
		CredentialConfigurationsSupported: make(map[string]CredentialConfigurationMetadata, len(config.Configurations)),
	}

	// OpenID4VCI 1.0 Section 12.2.4.
	if _, ok := f.credentialNotificationStorage(config); ok {
		metadata.NotificationEndpoint = config.NotificationEndpoint
	}

	// OpenID4VCI 1.0 Section 8.2: request and response encryption are advertised together.
	if config.Encryption != nil {
		metadata.CredentialRequestEncryption, metadata.CredentialResponseEncryption = config.Encryption.metadata()
	}

	if config.BatchSize != 0 {
		metadata.BatchCredentialIssuance = &CredentialBatchIssuanceMetadata{BatchSize: config.BatchSize}
	}

	for _, configuration := range config.Configurations {
		entry := CredentialConfigurationMetadata{
			Format:                              configuration.Format,
			Scope:                               configuration.Scope,
			CredentialSigningAlgValuesSupported: slices.Clone(configuration.CredentialSigningAlgValuesSupported),
			VCT:                                 configuration.VCT,
			Extra:                               maps.Clone(configuration.Extra),
		}

		if configuration.RequiresBinding() {
			metadata.NonceEndpoint = config.NonceEndpoint

			entry.CryptographicBindingMethodsSupported = slices.Clone(configuration.CryptographicBindingMethodsSupported)

			if entry.ProofTypesSupported, err = f.credentialProofTypesMetadata(ctx, configuration); err != nil {
				return nil, err
			}
		}

		if len(configuration.Display) != 0 || len(configuration.Claims) != 0 {
			entry.CredentialMetadata = &CredentialConfigurationDisplayMetadata{
				Display: slices.Clone(configuration.Display),
				Claims:  slices.Clone(configuration.Claims),
			}
		}

		metadata.CredentialConfigurationsSupported[configuration.ID] = entry
	}

	return metadata, nil
}

// Parameters returns the metadata as the JSON object of its parameters, numbers as [json.Number]: the claims of the
// signed metadata, and the openid_credential_issuer metadata a Credential Issuer publishes in its OpenID Federation 1.0
// Entity Configuration. Errors wrap ErrServerError.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
// See: https://openid.net/specs/openid-federation-wallet-1_0.html#section-6.3.1
func (m *CredentialIssuerMetadata) Parameters() (parameters map[string]any, err error) {
	var data []byte

	if data, err = json.Marshal(m); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The Credential Issuer metadata could not be marshaled."))
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	if err = decoder.Decode(&parameters); err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug("The Credential Issuer metadata could not be decoded."))
	}

	return parameters, nil
}

// WriteCredentialIssuerMetadata writes the Credential Issuer metadata as a 200 response with 'Cache-Control: no-store'
// and 'Vary: Accept', or a 500 without a body when it is nil or cannot be marshaled or signed. The response is the
// metadata signed by CredentialIssuerConfig.SignedMetadata as 'application/jwt' when it is configured and the 'Accept'
// header of r gives 'application/jwt' a weight strictly greater than 'application/json'; otherwise it is JSON. The
// 'Accept-Language' header is ignored.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.3
func (f *Fosite) WriteCredentialIssuerMetadata(ctx context.Context, rw http.ResponseWriter, r *http.Request, metadata *CredentialIssuerMetadata) {
	rw.Header().Set(consts.HeaderCacheControl, consts.CacheControlNoStore)

	if metadata == nil {
		// ASVS v5.0.0-16.5.1: Unexpected errors must not expose internal data. The response has a status and no detail.
		rw.WriteHeader(http.StatusInternalServerError)

		return
	}

	var (
		body        []byte
		contentType string
		err         error
	)

	if signer := f.credentialIssuerMetadataSigner(ctx); signer != nil && r != nil && credentialIssuerMetadataPrefersJWT(r.Header.Values(consts.HeaderAccept)) {
		var token string

		token, err = signer.sign(ctx, GetClock(ctx, f.Config).NowUTC(), metadata)
		body, contentType = []byte(token), consts.ContentTypeApplicationJWT
	} else {
		body, err = json.Marshal(metadata)
		contentType = "application/json;charset=UTF-8"
	}

	if err != nil {
		// ASVS v5.0.0-16.5.1: Unexpected errors must not expose internal data. The response has a status and no detail.
		rw.WriteHeader(http.StatusInternalServerError)

		return
	}

	// OpenID4VCI 1.0 Section 12.2.2.
	rw.Header().Add(consts.HeaderVary, consts.HeaderAccept)
	// ASVS v5.0.0-4.1.1: A response with a body must have the matching Content-Type, here JSON or a JWT.
	// MISS ASVS v5.0.0-3.4.4: every response must have 'X-Content-Type-Options: nosniff' so that its type is not
	// guessed, and this one does not unless the application adds it.
	rw.Header().Set(consts.HeaderContentType, contentType)
	rw.WriteHeader(http.StatusOK)

	_, _ = rw.Write(body)
}

func (f *Fosite) credentialIssuerMetadataSigner(ctx context.Context) *CredentialIssuerMetadataSigner {
	provider, ok := f.Config.(CredentialIssuerConfigProvider)
	if !ok {
		return nil
	}

	if config := provider.GetCredentialIssuerConfig(ctx); config != nil {
		return config.SignedMetadata
	}

	return nil
}

// CredentialIssuerMetadataURL returns the Credential Issuer metadata URL of the Credential Issuer identifier, with the
// well-known URI suffix inserted between the host and the path, or an empty string when the identifier is not an
// absolute URL.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2
func CredentialIssuerMetadataURL(issuer string) string {
	location, err := WellKnownURLInsert(issuer, WellKnownOpenIDCredentialIssuer)
	if err != nil {
		return ""
	}

	return location
}

// credentialProofTypesMetadata returns the 'proof_types_supported' of a configuration which requires binding: 'jwt',
// and 'attestation' when it has attestation proof signing algorithms, each with the key attestation requirement.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4
func (f *Fosite) credentialProofTypesMetadata(ctx context.Context, configuration *CredentialConfiguration) (types map[string]CredentialProofTypeMetadata, err error) {
	var required *CredentialKeyAttestationsRequiredMetadata

	if requirement := configuration.KeyAttestationsRequired; requirement != nil {
		required = &CredentialKeyAttestationsRequiredMetadata{
			KeyStorage:         slices.Clone(requirement.KeyStorage),
			UserAuthentication: slices.Clone(requirement.UserAuthentication),
		}
	}

	types = map[string]CredentialProofTypeMetadata{}

	for _, proofType := range []struct {
		name, label string
		algs        []jose.SignatureAlgorithm
	}{
		{CredentialProofTypeJWT, "", configuration.ProofSigningAlgValuesSupported},
		{CredentialProofTypeAttestation, "attestation ", configuration.AttestationProofSigningAlgValuesSupported},
	} {
		if len(proofType.algs) == 0 {
			continue
		}

		algs := make([]string, len(proofType.algs))

		for i, alg := range proofType.algs {
			algs[i] = string(alg)
		}

		// ASVS v5.0.0-9.1.2: Only allowlisted algorithms may be used. Those the security profile does not permit are
		// not advertised.
		if algs = FilterSecurityProfileSigningAlgValues(ctx, f.Config, nil, algs); len(algs) == 0 {
			return nil, errorsx.WithStack(ErrServerError.WithDebugf("The credential configuration '%s' has no %sproof signing algorithm the security profile permits.", configuration.ID, proofType.label))
		}

		types[proofType.name] = CredentialProofTypeMetadata{ProofSigningAlgValuesSupported: algs, KeyAttestationsRequired: required}
	}

	return types, nil
}

type credentialConfigurationMetadata CredentialConfigurationMetadata

func isCredentialConfigurationMetadataParameter(name string) bool {
	switch name {
	case vciParameterFormat, vciParameterScope,
		vciParameterSigningAlgValuesSupported,
		vciParameterBindingMethodsSupported,
		vciParameterProofTypesSupported, vciParameterVCT,
		vciParameterMetadata:
		return true
	default:
		return false
	}
}
