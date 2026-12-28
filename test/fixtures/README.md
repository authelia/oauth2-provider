<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: Apache-2.0
-->

# Examples from the specifications

Each file is an example or a test vector from the specification its directory is named after, for tests to use. The
values are those of the specification, and only what the tables say was changed.

## OpenID Federation 1.0

The figures of [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), numbered as in the
specification. They are licensed by the OpenID Foundation, the source of the material: see
[LicenseRef-OpenID-Foundation](../../LICENSES/LicenseRef-OpenID-Foundation.txt).

> Copyright (c) 2026 The OpenID Foundation.

| File                                           | Change                                       |
| ---------------------------------------------- | -------------------------------------------- |
| `policy_figure10.json`, `policy_figure13.json` | In an object, as the figure is only a member |

## OpenID for Verifiable Presentations 1.0

The DCQL queries of Section 7.4 and Appendix D of
[OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), under
the same license. The query in `mixed` has a format which this library does not implement.

> Copyright (c) 2025 The OpenID Foundation.

## Token Status List

The test vectors of Appendix C of
[Token Status List](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-22), which are the same in
`draft-21` and `draft-22`. The IETF Trust licenses the code components of a document under the Revised BSD License: see
[BSD-3-Clause](../../LICENSES/BSD-3-Clause.txt).

> Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.

The `lst` and the statuses of each vector are put together in one JSON object, without the line breaks in the strings.
