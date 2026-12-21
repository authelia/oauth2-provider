// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

// newWalletError builds the stored form of a Wallet error response. The values are Wallet-controlled and may be
// logged, so the code is kept only when it is 1 to 64 characters of the RFC 6749 Section 4.1.2.1 set and is otherwise
// WalletErrorUnknown, and the description keeps only characters of that set, at most 512 bytes. OpenID4VP 1.0
// Section 8.5.
func newWalletError(code, description string) *WalletError {
	return &WalletError{Code: walletErrorCode(code), Description: walletErrorDescription(description)}
}

func walletErrorCode(code string) string {
	if len(code) == 0 || len(code) > maxWalletErrorCodeBytes {
		return WalletErrorUnknown
	}

	for i := range len(code) {
		if !isErrorCharacter(code[i]) {
			return WalletErrorUnknown
		}
	}

	return code
}

func walletErrorDescription(description string) string {
	kept := make([]byte, 0, min(len(description), maxWalletErrorDescriptionBytes))

	for i := 0; i < len(description) && len(kept) < maxWalletErrorDescriptionBytes; i++ {
		if isErrorCharacter(description[i]) {
			kept = append(kept, description[i])
		}
	}

	return string(kept)
}

// isErrorCharacter reports whether c is in %x20-21 / %x23-5B / %x5D-7E. RFC 6749 Section 4.1.2.1.
func isErrorCharacter(c byte) bool {
	return c >= 0x20 && c <= 0x7E && c != '"' && c != '\\'
}
