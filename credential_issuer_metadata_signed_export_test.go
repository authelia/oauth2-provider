// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

func CredentialIssuerMetadataClaimsCollisionForTest(claims map[string]any) error {
	return checkCredentialIssuerMetadataClaims(claims)
}
