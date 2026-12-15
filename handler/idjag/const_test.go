// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package idjag_test

import "errors"

const (
	issueSubject     = "peter"
	issueMapped      = "U019488227"
	issueClient      = "my-client"
	issueFiles       = "https://api.chat.example/files"
	issueAudienceURN = "urn:example:chat"
	issueEmail       = "person@example.com"
	issueACRGold     = "urn:acr:gold"
	issueACRSilver   = "urn:acr:silver"
	issueACRBronze   = "urn:acr:bronze"
	issueAMRMFA      = "mfa"
	issueAMRPassword = "pwd"

	issueAudienceTyped = "urn:example:typed"
	issueAudienceNone  = "urn:example:none"
	issueOtherType     = "other_type"
	issueForeignType   = "chat_read"

	issueMemberFormat       = "format"
	issueMemberNameIDFormat = "nameid_format"
	issueNameIDFormat       = "saml-nameid"
	issueNameIDTransient    = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
)

const (
	redeemSubject  = "U019488227"
	redeemClient   = "f53f191f9311af35"
	redeemResource = "https://api.chat.example/"
	redeemOther    = "https://other.example/"
	redeemEvil     = "https://evil.example/"
	redeemKeyID    = "idp"
	redeemOffline  = "offline_access"
	redeemNoGrant  = "no-grant"
	redeemPublic   = "public"

	redeemCertificateHeader = "X-Client-Certificate"
	redeemDPoP              = "dpop"
	redeemOtherJKT          = "other-thumbprint"
	redeemAlice             = "alice"
	redeemRead              = "chat.read"
	redeemHistory           = "chat.history"
	redeemAdmin             = "chat.admin"
	redeemIssuer            = "https://idp.example/"
	redeemAudience          = "https://chat.example/"
	redeemJKT               = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
	redeemJWKSURI           = "https://idp.example/jwks"
	redeemEndpoint          = "https://chat.example/token"

	redeemActionInitiate = "initiate"
	redeemActionRead     = "read"
	redeemMemberType     = "type"
	redeemMemberActions  = "actions"
	redeemMalformed      = "not-an-array"
)

const (
	boundEndpoint = "https://idp.example.com/token"
	boundIssuer   = "https://assertions.example.com"
	boundClient   = "bound-client"
	boundSecret   = "foobarfoobarfoobarfoobarfoobar12"
)

const issueAudienceUnrestricted = "urn:example:unrestricted"

var errNoTransaction = errors.New("no transaction")
