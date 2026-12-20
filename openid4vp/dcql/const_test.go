// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dcql

const (
	testCredentialClaims = `{"given_name":"Erika","age":34,"over_18":true,"address":{"country":"DE"},"nationalities":["DE","FR"]}`

	testQueryTemplate = `{"credentials":[%s]}`

	testCredentialQueryTemplate = `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}%s}`

	testVCT = "urn:pid"
)
