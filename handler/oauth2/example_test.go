// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"errors"
	"fmt"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/storage"
)

// ExampleTokenRevocationStorage shows the tokens of a login session revoked when it ends. The application recorded the
// GetID of each authorization request against the session when the user granted consent.
func ExampleTokenRevocationStorage() {
	ctx := context.Background()

	var store hoauth2.TokenRevocationStorage = storage.NewMemoryStore()

	requestIDs := []string{"request-1", "request-2"}

	for _, id := range requestIDs {
		if err := store.RevokeRefreshToken(ctx, id); err != nil && !errors.Is(err, oauth2.ErrNotFound) {
			fmt.Println(err)
		}

		if err := store.RevokeAccessToken(ctx, id); err != nil && !errors.Is(err, oauth2.ErrNotFound) {
			fmt.Println(err)
		}
	}

	fmt.Println("revoked")

	// Output: revoked
}
