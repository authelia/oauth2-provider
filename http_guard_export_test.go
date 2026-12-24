// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"syscall"
)

func (g *specialUseAddressGuard) control(network, address string, conn syscall.RawConn) (err error) {
	return g.guard().Check(network, address, conn)
}
