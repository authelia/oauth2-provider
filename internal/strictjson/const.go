// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package strictjson

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
)

var (
	options = json.JoinOptions(
		jsonv1.DefaultOptionsV1(),
		// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: JSON is parsed safely and consistently. Repeated names and invalid UTF-8 are
		// errors, and a member only matches its exact name.
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
		json.MatchCaseInsensitiveNames(false),
	)

	numberUnmarshaler     = json.UnmarshalFromFunc(unmarshalNumber)
	intOrFloatUnmarshaler = json.UnmarshalFromFunc(unmarshalIntOrFloat)
)
