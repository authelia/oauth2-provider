// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"time"
)

// KeptProvider returns the OpenID Provider which the Client keeps with the key, expired or not, or nil.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (c *Client) KeptProvider(key string) (provider *Provider) {
	provider, _ = c.providers.get(key)

	return provider
}

// ExpireWhenKept sets the clock of the Client, before it is used, to the expiration time of the OpenID Provider which
// is kept with the key from the time at which one is: the time moves between the resolution and its return.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (c *Client) ExpireWhenKept(key string) {
	fallback := c.clock

	c.clock = testClockFunc(func() time.Time {
		if provider, ok := c.providers.get(key); ok {
			return provider.ExpiresAt
		}

		return fallback.Now()
	})
}

// OnJoin sets the function which is called, before the Client is used, for each call which joins a resolution that
// is in progress.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (c *Client) OnJoin(joined func()) {
	c.joined = joined
}

// KeptProviders returns the number of OpenID Providers which the Client keeps.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.3
func (c *Client) KeptProviders() (n int) {
	c.providers.mu.Lock()
	defer c.providers.mu.Unlock()

	return c.providers.order.Len()
}

type testClockFunc func() time.Time

func (f testClockFunc) Now() (now time.Time) {
	return f()
}

func (f testClockFunc) NowUTC() (now time.Time) {
	return f().UTC()
}
