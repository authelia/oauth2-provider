// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/storage"
)

// Example_securityHeaders shows the headers RFC 9700 Sections 4.16 and 4.2.4 expect on the authorization endpoint and
// the login, consent and error pages it leads to.
func Example_securityHeaders() {
	secure := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
			rw.Header().Set("X-Frame-Options", "DENY")
			rw.Header().Set("Referrer-Policy", "no-referrer")

			next.ServeHTTP(rw, r)
		})
	}

	authorize := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})

	rw := httptest.NewRecorder()

	secure(authorize).ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/authorize", nil))

	fmt.Println(rw.Header().Get("Content-Security-Policy"))
	fmt.Println(rw.Header().Get("X-Frame-Options"))
	fmt.Println(rw.Header().Get("Referrer-Policy"))

	// Output:
	// frame-ancestors 'none'
	// DENY
	// no-referrer
}

type staticClientRedirectPolicy struct {
	clients map[string]bool
}

func (p staticClientRedirectPolicy) TrustAuthorizeErrorRedirectURI(_ context.Context, request oauth2.AuthorizeRequester, _ error) (trusted bool) {
	return p.clients[request.GetClient().GetID()]
}

// ExampleAuthorizeErrorRedirectPolicy shows a policy which redirects authorization errors automatically only to the
// clients the operator configured, so a dynamically registered client's error is written by the
// AuthorizeErrorFieldResponseStrategy instead.
func ExampleAuthorizeErrorRedirectPolicy() {
	config := &oauth2.Config{
		AuthorizeErrorRedirectPolicy: staticClientRedirectPolicy{
			clients: map[string]bool{"portal": true},
		},
	}

	fmt.Println(config.GetAuthorizeErrorRedirectPolicy(context.Background()) != nil)

	// Output: true
}

type userCodeFailures struct {
	count int
	start time.Time
}

type userCodeLimiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	now      func() time.Time
	failures map[string]*userCodeFailures
}

func (l *userCodeLimiter) source(ctx context.Context) (source string) {
	r := oauth2.RequestFromContext(ctx)
	if r == nil {
		return ""
	}

	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}

	return r.RemoteAddr
}

func (l *userCodeLimiter) current(source string) (failures *userCodeFailures) {
	now := l.now()

	if failures = l.failures[source]; failures == nil || now.Sub(failures.start) >= l.window {
		failures = &userCodeFailures{start: now}
		l.failures[source] = failures
	}

	return failures
}

func (l *userCodeLimiter) AllowRFC8628UserCodeAttempt(ctx context.Context, _ oauth2.DeviceAuthorizeRequester) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.current(l.source(ctx)).count >= l.limit {
		return oauth2.ErrTooManyRequests
	}

	return nil
}

func (l *userCodeLimiter) Record(ctx context.Context, err error) {
	switch {
	case errors.Is(err, oauth2.ErrUserCodeUnknown), errors.Is(err, oauth2.ErrUserCodeExpired),
		errors.Is(err, oauth2.ErrUserCodeDecided), errors.Is(err, oauth2.ErrUserCodeClaimed):
		l.mu.Lock()
		l.current(l.source(ctx)).count++
		l.mu.Unlock()
	}
}

// ExampleRFC8628UserCodeRateLimiter shows a limiter which refuses user code attempts from a source address once it has
// made too many which failed within a window, until the window ends. The refusal is bounded so a source shared by many
// users is not locked out. The application records the outcome of each attempt from the error
// NewRFC8628UserAuthorizeRequest returns.
func ExampleRFC8628UserCodeRateLimiter() {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	limiter := &userCodeLimiter{
		limit:    5,
		window:   time.Minute,
		now:      func() time.Time { return now },
		failures: map[string]*userCodeFailures{},
	}

	config := &oauth2.Config{
		RFC8628UserCodeRateLimiter: limiter,
	}

	r := httptest.NewRequest(http.MethodPost, "/device/verify", nil)
	ctx := context.WithValue(r.Context(), oauth2.RequestContextKey, r)

	for range 5 {
		limiter.Record(ctx, fmt.Errorf("verifying the user code: %w", oauth2.ErrUserCodeUnknown))
	}

	err := config.GetRFC8628UserCodeRateLimiter(ctx).AllowRFC8628UserCodeAttempt(ctx, nil)

	fmt.Println(errors.Is(err, oauth2.ErrTooManyRequests))

	now = now.Add(time.Minute)

	err = config.GetRFC8628UserCodeRateLimiter(ctx).AllowRFC8628UserCodeAttempt(ctx, nil)

	fmt.Println(errors.Is(err, oauth2.ErrTooManyRequests))

	// Output:
	// true
	// false
}

// ExampleModifyGrant shows the resource owner removing a scope from a grant at the authorization server. ModifyGrant
// retries when the grant changes concurrently, and RemovePermissions ensures an authorization approved before the
// removal cannot restore the scope.
func ExampleModifyGrant() {
	ctx := context.Background()
	clock := oauth2.RealClock{}
	store := storage.NewMemoryStore()

	_ = store.CreateGrant(ctx, &oauth2.Grant{
		ID:       "grant-1",
		ClientID: "portal",
		Permissions: oauth2.GrantPermissions{
			Scopes: []oauth2.GrantScope{{Scope: "openid profile payments", Resource: []string{"https://api.example.com"}}},
		},
	})

	grant, err := oauth2.ModifyGrant(ctx, clock, store, "grant-1", func(grant *oauth2.Grant) (changed bool, err error) {
		remaining := oauth2.GrantPermissions{
			Claims:               grant.Permissions.Claims,
			AuthorizationDetails: grant.Permissions.AuthorizationDetails,
		}

		for _, entry := range grant.Permissions.Scopes {
			values := strings.Fields(entry.Scope)
			kept := slices.DeleteFunc(slices.Clone(values), func(value string) bool { return value == "payments" })

			if len(kept) != len(values) {
				changed = true
			}

			if len(kept) != 0 {
				remaining.Scopes = append(remaining.Scopes, oauth2.GrantScope{Scope: strings.Join(kept, " "), Resource: entry.Resource, Audience: entry.Audience})
			}
		}

		if changed {
			grant.RemovePermissions(remaining, clock)
		}

		return changed, nil
	})
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(grant.Permissions.ScopeValues())

	// Output: [openid profile]
}
