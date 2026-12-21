// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vci

import "errors"

var errTestOfferHandle = errors.New("offer handle failure")

var (
	testNonceSecretA = []byte("0123456789abcdef0123456789abcdef")
	testNonceSecretB = []byte("fedcba9876543210fedcba9876543210")
)

const (
	testTxCode                  = "123456"
	testKeyAttestationStatusURI = "https://status.example.com/statuslists/1"
	testPreAuthorizedGrantType  = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
	testPreAuthorizedRequestID  = "pre-authorized-request"
)
