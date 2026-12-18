// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"crypto/sha256"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

const (
	statelessNonceSecretMinLength      = 32
	statelessNonceVersion         byte = 1
	statelessNonceKeyInfo              = "authelia.com/provider/oauth2 openid4vci c_nonce"
	statelessNonceKeyLength            = 32
	statelessNonceTimeLength           = 8
	statelessNonceLength               = 1 + statelessNonceTimeLength + sha256.Size

	defaultNonceLifespan = 5 * time.Minute

	// credentialProofRSAMinimumKeySize is the smallest accepted modulus for an RSA key proof key, per RFC 7518
	// Sections 3.3 and 3.5.
	credentialProofRSAMinimumKeySize = 2048
)

// credentialProofRefusedHeaders is the key proof headers refused because only 'jwk' identifies the holder key.
var credentialProofRefusedHeaders = []string{consts.JSONWebTokenHeaderKeyIdentifier, "x5c", "key_attestation", "trust_chain"}

var (
	_ oauth2.AuthorizeEndpointHandler = (*AuthorizeHandler)(nil)
	_ oauth2.CredentialIssuerStrategy = (*DefaultStrategy)(nil)
)
