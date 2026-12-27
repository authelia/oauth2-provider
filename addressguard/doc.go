// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package addressguard makes HTTP clients which refuse to connect to a special-use address, such as a loopback, private
// or link-local one. They are for a request to a URL which a user or another party chose: without the guard that party
// reaches the internal network of the application through it.
//
// The guard is that of the root package of this module, which exports it with other names and the same
// ErrSpecialUseAddress. This package imports no other public package of the module, so that an application which is not
// an authorization server does not import one for it.
//
//	client := addressguard.NewHTTPClient()
//
// See: https://www.rfc-editor.org/rfc/rfc6890
// See: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10#section-3.10
package addressguard
