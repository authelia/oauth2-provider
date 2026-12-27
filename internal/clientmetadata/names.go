// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package clientmetadata

import (
	"slices"
	"strings"
)

// IsLanguageTagged reports whether the name is that of a human-readable client metadata parameter, or of one of the
// others, with a language tag.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2.2
// See: https://openid.net/specs/openid-connect-registration-1_0.html#LanguagesAndScripts
func IsLanguageTagged(name string, others []string) (tagged bool) {
	base, tag, ok := strings.Cut(name, "#")

	return ok && tag != "" && (slices.Contains(humanReadable, base) || slices.Contains(others, base))
}
