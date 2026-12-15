// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc9449

import "authelia.com/provider/jose"

const (
	testBackChannelURL      = "https://as.example.com/bc-authorize"
	testBackChannelAliasURL = "https://mtls.as.example.com/bc-authorize"
)

const testAuthorizeJKT = "kM1FTfCFVzO9tGKBVBEAWCVoWZ2WcOK1EbSPxNjQfSw"

const resourceURL = "https://rs.example.com/userinfo"

var testAlgs = []jose.SignatureAlgorithm{jose.ES256}
