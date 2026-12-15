// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package urls

import "authelia.com/provider/oauth2/internal/consts"

const upperhex = "0123456789ABCDEF"

var defaultPorts = map[string]string{
	"ftp":              "21",
	consts.SchemeHTTP:  "80",
	consts.SchemeHTTPS: "443",
	"ldap":             "389",
}
