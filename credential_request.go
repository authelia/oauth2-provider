// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"authelia.com/provider/jose"
)

// CredentialRequester is an authorized Credential Request.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2
type CredentialRequester interface {
	// GetAccessRequester returns the introspected access token.
	GetAccessRequester() (requester AccessRequester)

	// GetClient returns the current registration of the client the access token was issued to.
	GetClient() (client Client)

	// GetConfiguration returns the requested credential configuration.
	GetConfiguration() (configuration *CredentialConfiguration)

	// GetCredentialIdentifier returns the 'credential_identifier' of the request, or an empty string when the request
	// used 'credential_configuration_id'.
	GetCredentialIdentifier() (identifier string)

	// GetRequestedClaims returns the 'claims' member of the granted 'openid_credential' detail the
	// 'credential_identifier' names, or nil.
	GetRequestedClaims() (claims []any)

	// GetHolderKeys returns the validated public keys of the key proofs, in proof order, or nil when the
	// configuration does not require binding.
	GetHolderKeys() (keys []*jose.JSONWebKey)

	// GetKeyAttestations returns the key attestation of each holder key, with the length of GetHolderKeys: the entry
	// at an index is nil when that key is not attested.
	GetKeyAttestations() (attestations []*KeyAttestation)
}

// CredentialRequest is the default CredentialRequester.
type CredentialRequest struct {
	AccessRequester      AccessRequester
	Client               Client
	Configuration        *CredentialConfiguration
	CredentialIdentifier string
	RequestedClaims      []any
	HolderKeys           []*jose.JSONWebKey
	KeyAttestations      []*KeyAttestation
	ResponseEncryption   *CredentialResponseEncryption
}

// GetAccessRequester implements CredentialRequester.
func (r *CredentialRequest) GetAccessRequester() (requester AccessRequester) {
	return r.AccessRequester
}

// GetClient implements CredentialRequester.
func (r *CredentialRequest) GetClient() (client Client) { return r.Client }

// GetConfiguration implements CredentialRequester.
func (r *CredentialRequest) GetConfiguration() (configuration *CredentialConfiguration) {
	return r.Configuration
}

// GetCredentialIdentifier implements CredentialRequester.
func (r *CredentialRequest) GetCredentialIdentifier() (identifier string) {
	return r.CredentialIdentifier
}

// GetRequestedClaims implements CredentialRequester.
func (r *CredentialRequest) GetRequestedClaims() (claims []any) { return r.RequestedClaims }

// GetHolderKeys implements CredentialRequester.
func (r *CredentialRequest) GetHolderKeys() (keys []*jose.JSONWebKey) { return r.HolderKeys }

// GetKeyAttestations implements CredentialRequester.
func (r *CredentialRequest) GetKeyAttestations() (attestations []*KeyAttestation) {
	return r.KeyAttestations
}

// GetResponseEncryption implements CredentialResponseEncryptionRequester.
func (r *CredentialRequest) GetResponseEncryption() (encryption *CredentialResponseEncryption) {
	return r.ResponseEncryption
}

var (
	_ CredentialRequester                   = (*CredentialRequest)(nil)
	_ CredentialResponseEncryptionRequester = (*CredentialRequest)(nil)
)
