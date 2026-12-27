// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/openid4vp/dcql"
)

// walletMetadata are the members of a posted wallet_metadata which can rule out the request. Unrecognized members
// are ignored (OpenID4VP 1.0 Section 10.1), and so is jwks, since the Request Object is never encrypted. An absent
// member places no constraint. OpenID4VP 1.0 Section 5.10.
type walletMetadata struct {
	VPFormatsSupported                        map[string]*formatMetadata `json:"vp_formats_supported"`
	RequestObjectSigningAlgValuesSupported    []string                   `json:"request_object_signing_alg_values_supported"`
	ClientIDPrefixesSupported                 []string                   `json:"client_id_prefixes_supported"`
	AuthorizationEncryptionAlgValuesSupported []string                   `json:"authorization_encryption_alg_values_supported"`
	AuthorizationEncryptionEncValuesSupported []string                   `json:"authorization_encryption_enc_values_supported"`
}

// parseWalletMetadata decodes the wallet_metadata parameter, a string containing a JSON object. OpenID4VP 1.0 Section
// 5.10.
func parseWalletMetadata(value string) (metadata *walletMetadata, err error) {
	var members map[string]json.RawMessage

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal([]byte(value), &members); err != nil || members == nil {
		return nil, fmt.Errorf("%w: the wallet metadata is not a json object", ErrRequestObject)
	}

	metadata = &walletMetadata{}

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely, so the members are decoded strictly to
	// their defined types.
	if err = strictjson.Unmarshal([]byte(value), metadata); err != nil {
		return nil, fmt.Errorf("%w: the wallet metadata has a member of the wrong type", ErrRequestObject)
	}

	return metadata, nil
}

// check refuses metadata under which the Wallet could not process the request of record. OpenID4VP 1.0 Section 5.10.
func (m *walletMetadata) check(config *Config, record *Transaction) (err error) {
	if m.VPFormatsSupported != nil {
		format := m.VPFormatsSupported[dcql.FormatSDJWTVC]

		// OpenID4VP 1.0 Section 10.1 and Appendix B.3.4.
		switch {
		case format == nil:
			return fmt.Errorf("%w: the wallet does not support the dc+sd-jwt format", ErrWalletCapabilities)
		case format.SDJWTAlgValues != nil && !intersects(format.SDJWTAlgValues, config.issuerAlgorithms()):
			return fmt.Errorf("%w: the wallet supports no accepted issuer-signed jwt algorithm", ErrWalletCapabilities)
		case format.KBJWTAlgValues != nil && !intersects(format.KBJWTAlgValues, algorithmNames(config.KeyBindingAlgs)):
			return fmt.Errorf("%w: the wallet supports no accepted key binding jwt algorithm", ErrWalletCapabilities)
		}
	}

	prefix, _, _ := strings.Cut(record.ClientID, clientIDSeparator)

	// OpenID4VP 1.0 Section 10.1.
	if m.ClientIDPrefixesSupported != nil && !slices.Contains(m.ClientIDPrefixesSupported, prefix) {
		return fmt.Errorf("%w: the wallet does not support the client identifier prefix", ErrWalletCapabilities)
	}

	if record.ResponseMode != ResponseModeDirectPostJWT {
		return nil
	}

	// OpenID4VP 1.0 Section 5.10 and Section 8.3, HAIP 1.0 Section 5.
	switch {
	case m.AuthorizationEncryptionAlgValuesSupported != nil && !slices.ContainsFunc(m.AuthorizationEncryptionAlgValuesSupported, record.permitsResponseEncryptionAlgorithm):
		return fmt.Errorf("%w: the wallet does not support the response encryption algorithm", ErrWalletCapabilities)
	case m.AuthorizationEncryptionEncValuesSupported != nil && !intersects(m.AuthorizationEncryptionEncValuesSupported, responseEncryptionValues):
		return fmt.Errorf("%w: the wallet supports no accepted response content encryption", ErrWalletCapabilities)
	}

	return nil
}

// checkSigningAlgorithm refuses metadata which does not list the Request Object signing algorithm. OpenID4VP 1.0
// Section 5.10.
func (m *walletMetadata) checkSigningAlgorithm(algorithm string) (err error) {
	if m.RequestObjectSigningAlgValuesSupported != nil && !slices.Contains(m.RequestObjectSigningAlgValuesSupported, algorithm) {
		return fmt.Errorf("%w: the wallet does not support the request object signing algorithm", ErrWalletCapabilities)
	}

	return nil
}

func intersects(a, b []string) bool {
	for _, value := range a {
		if slices.Contains(b, value) {
			return true
		}
	}

	return false
}
