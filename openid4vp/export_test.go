// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"time"
)

func (i *ClientIdentity) ValidateForTest(now time.Time) error {
	return i.validate(now)
}

func DecryptResponseForTest(record *Transaction, token string) ([]byte, error) {
	return decryptResponse(record, token)
}
