// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "authelia.com/provider/oauth2"
)

type testRequestedAtClock struct {
	now time.Time
}

func (c testRequestedAtClock) Now() time.Time {
	return c.now
}

func (c testRequestedAtClock) NowUTC() time.Time {
	return c.now.UTC()
}

func TestRequestedAtUsesConfiguredClock(t *testing.T) {
	now := time.Date(2001, time.February, 3, 4, 5, 6, 0, time.FixedZone("test", 3600))
	provider := &Fosite{Config: &Config{Clock: testRequestedAtClock{now: now}}}

	testCases := []struct {
		name string
		have func(ctx context.Context, r *http.Request) (Requester, error)
	}{
		{"ShouldSetDeviceAuthorizeRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewRFC862DeviceAuthorizeRequest(ctx, r)
		}},
		{"ShouldSetUserAuthorizeRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewRFC8628UserAuthorizeRequest(ctx, r, &DefaultSession{})
		}},
		{"ShouldSetAccessRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewAccessRequest(ctx, r, &DefaultSession{})
		}},
		{"ShouldSetPushedAuthorizeRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewPushedAuthorizeRequest(ctx, r)
		}},
		{"ShouldSetBackChannelAuthenticationRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewBackChannelAuthenticationRequest(ctx, r, &DefaultSession{})
		}},
		{"ShouldSetClientRegistrationRequest", func(ctx context.Context, r *http.Request) (Requester, error) {
			return provider.NewRFC7591ClientRegistrationRequest(ctx, r)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requester, _ := tc.have(t.Context(), httptest.NewRequest(http.MethodPut, "/", nil))

			require.NotNil(t, requester)
			assert.Equal(t, now.UTC(), requester.GetRequestedAt())
			assert.Equal(t, time.UTC, requester.GetRequestedAt().Location())
		})
	}
}
