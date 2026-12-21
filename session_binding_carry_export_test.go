// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

func CarrySessionBindingForTest(restored, session Session) {
	carrySessionBinding(restored, session)
}

func ValidateSessionBindingCarryForTest(restored, session Session) error {
	return validateSessionBindingCarry(restored, session)
}
