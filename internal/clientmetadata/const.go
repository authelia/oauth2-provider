// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package clientmetadata

import (
	"authelia.com/provider/oauth2/internal/consts"
)

var humanReadable = []string{
	consts.ClientMetadataClientName,
	consts.ClientMetadataClientURI,
	consts.ClientMetadataLogoURI,
	consts.ClientMetadataPolicyURI,
	consts.ClientMetadataTOSURI,
}
