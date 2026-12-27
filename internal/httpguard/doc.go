// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package httpguard refuses the connections of an HTTP client to a special-use address, and finds a client which
// evidently does not refuse them. The root package and package addressguard export the guard.
package httpguard
