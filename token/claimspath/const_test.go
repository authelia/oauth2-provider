// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package claimspath

const (
	testCredential = `{
  "name": "Arthur Dent",
  "address": {
    "street_address": "42 Market Street",
    "locality": "Milliways",
    "postal_code": "12345"
  },
  "degrees": [
    {
      "type": "Bachelor of Science",
      "university": "University of Betelgeuse"
    },
    {
      "type": "Master of Science",
      "university": "University of Betelgeuse"
    }
  ],
  "nationalities": ["British", "Betelgeusian"]
}`

	testCredentialMixedDegrees = `{"degrees": [{"type": "Bachelor of Science"}, "Master of Science"]}`

	testCredentialPartialDegrees = `{"degrees": [{"type": "Bachelor of Science"}, {"university": "University of Betelgeuse"}, {"type": "Master of Science"}]}`
)
