// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"encoding/base64"

	"authelia.com/provider/oauth2/internal/gen"
)

const (
	idjagSubject        = "peter"
	idjagClientID       = "my-client"
	idjagIssuer         = "https://as.example.com"
	idjagSubjectToken   = "subject"
	idjagSubjectType    = "urn:spec:jwt"
	idjagScope          = "chat.read"
	idjagAudience       = "https://rs.example.com/"
	idjagOtherClient    = "some-other-client"
	idjagOtherOwner     = "custom-lifespan-client"
	idjagOtherScope     = "chat.history"
	idjagOtherAudience  = "https://other.example.com/"
	idjagResource       = "https://rs.example.com/api"
	idjagOtherResource  = "https://other.example.com/api"
	idjagACR            = "urn:example:acr:mfa"
	idjagAMR            = "otp"
	idjagActionInitiate = "initiate"
	idjagActionStatus   = "status"
)

const (
	bindingJKT      = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
	bindingJKTOther = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	bindingX5T      = "A4DtL2JmUMhAsvJj5tAtEqYFn7uHnaMbNKmoNcE7dnE"
)

var key = gen.MustRSAKey()

const (
	grantIssuer = "https://as.a.example/auth"
	grantTarget = "https://as.b.example/auth"
	grantOther  = "https://as.c.example/auth"

	grantPartnerType = "urn:example:token-type:partner-jwt"
)

const (
	customJWTConsumeGrantType    = "urn:spec:grant"
	customJWTConsumeUnissuedType = "urn:spec:unissued"
)

const (
	grantExchangeID          = "Zm9vYmFyZm9vYmFyZm9vYmFy"
	grantExchangeClientID    = "grant-exchange-client"
	grantExchangeSecret      = "foobarfoobarfoobarfoobarfoobar12"
	grantExchangeRedirectURI = "https://client.example.com/cb"
)

const (
	refreshOpenIDExchanger = "refresh-openid-exchanger"
	refreshOpenIDSecret    = "foobarfoobarfoobarfoobarfoobar12"
)

const specIDTokenIssuer = "https://op.example.com"

const (
	txnJWTType   = "urn:txn:jwt"
	txnJWTIssuer = "https://idp.example"
)

const txnSecondWorkload = "txn-client-2"

const txnTrustDomain = "trust-domain.example"

const txnInternalScope = "orders.write"

const (
	txnIdentifier = "https://tts.example"
	txnKeyID      = "workload-key"
	txnClientID   = "txn-client"
)

const txnClientSecret = "a-client-secret-of-sufficient-length-for-hs256"

const txnOtherTrustDomain = "domain-b.example"

var fixtureAudience = []string{"my-client", "requester", "chaining-client", "exchange-client", "exchange-refresh-client"}

var compactJWTValue = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`)) + "." +
	base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + "." +
	base64.RawURLEncoding.EncodeToString([]byte("signature"))
