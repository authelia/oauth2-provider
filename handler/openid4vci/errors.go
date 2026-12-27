// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import (
	"errors"

	"authelia.com/provider/oauth2"
)

var errFederationNoChainResolver = errors.New("the federation helper has no chain resolver")

// errInvalidIssuerState is the error for an 'issuer_state' which is unknown, expired or used.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-5.1.3
var errInvalidIssuerState = oauth2.ErrInvalidRequest.WithHint("The 'issuer_state' parameter is invalid, expired, or has already been used.")

// errInvalidPreAuthorizedCode is the error for a pre-authorized code which is unknown, expired or used, or which was
// offered to another client.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
var errInvalidPreAuthorizedCode = oauth2.ErrInvalidGrant.WithHint("The pre-authorized code is invalid, expired, or has already been used.")

// errInvalidTxCode is the error for a wrong 'tx_code'.
//
// See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.3
var errInvalidTxCode = oauth2.ErrInvalidGrant.WithHint("The 'tx_code' is invalid, or it was wrong too many times.")
