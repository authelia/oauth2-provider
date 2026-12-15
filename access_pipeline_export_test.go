// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
)

func (f *Fosite) IssueInternalAccessResponseForTest(ctx context.Context, requester *AccessRequest) (AccessResponder, error) {
	return f.issueInternalAccessResponse(ctx, requester)
}
