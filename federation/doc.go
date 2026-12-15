// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package federation implements the parts of OpenID Federation 1.0 which do not depend on a protocol or a role, for
// the packages which implement an OpenID Provider, a Relying Party or a federation endpoint to share.
//
// The package does not import the root package of this module, its handlers, compose or storage.
//
// # OpenID Federation 1.1
//
// OpenID Federation 1.1 (F1.1) and OpenID Federation for OpenID Connect 1.1 (C1.1) together are equivalent to OpenID
// Federation 1.0 (Section 17.6). The comments of this package cite the sections of 1.0. A section which is not listed
// below has the same number in F1.1.
//
//	1.0                                                      1.1
//	3.1.4, 3.1.5 (explicit registration claims)              C1.1 3.1.1, 3.1.2
//	3.2 steps 26 and 27 ('aud', 'trust_anchor')              C1.1 3.2 steps 1 and 2
//	5.1.2 to 5.1.6 (OpenID Connect and OAuth Entity Types)   C1.1 5.1.1 to 5.1.5
//	12 and all of its subsections                            C1.1 12, same subsection numbers
//	15.8 (explicit registration response media type)         C1.1 15.1
//	17.6 (related specifications)                            absent
//	18.1 (registration half)                                 C1.1 18.1
//	Appendix A                                               C1.1 Appendix A
//
// See: https://openid.net/specs/openid-federation-1_0.html
// See: https://openid.net/specs/openid-federation-1_0.html#section-17.6
package federation
