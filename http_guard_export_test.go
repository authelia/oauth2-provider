// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"syscall"

	"authelia.com/provider/oauth2/internal/httpguard"
)

const addressDialDelay = httpguard.AddressDialDelay

func (g *specialUseAddressGuard) control(network, address string, conn syscall.RawConn) (err error) {
	return g.guard().Check(network, address, conn)
}
