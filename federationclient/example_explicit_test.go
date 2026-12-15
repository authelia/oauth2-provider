// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sync"
	"time"

	"authelia.com/provider/oauth2/federationclient"
)

const (
	// registrationLease is longer than a call of Client.Register takes with the default MaxDuration.
	registrationLease = 3 * time.Minute

	registrationRenewal  = 10 * time.Minute
	registrationWait     = 30 * time.Second
	registrationLongWait = time.Hour
)

// Example_explicitRegistration is a Relying Party which registers before its first request. The type relyingParty is
// that of the example for Automatic Registration, made with "explicit".
func Example_explicitRegistration() {
	var (
		base *relyingParty
		lock lockFunc // A lock which the instances of the application share, such as one of its database.
	)

	rp := &explicitRelyingParty{relyingParty: base, lock: lock}

	location, pending, err := rp.signIn(context.Background(), "https://op.example")
	if err != nil {
		log.Fatal(err)
	}

	log.Print(location, pending.state)

	// A job of the application renews the registrations, so that no user waits. One instance runs it: each one
	// keeps the times of renew by itself, and would register by them.
	for range time.Tick(time.Minute) {
		if err = rp.renew(context.Background(), "https://op.example"); err != nil {
			log.Print(err)
		}
	}
}

// lockFunc waits until it has the lock, which ends after the lease when unlock is not called.
type lockFunc func(ctx context.Context, name string, lease time.Duration) (unlock func(), err error)

type explicitRelyingParty struct {
	*relyingParty

	lock lockFunc

	mu       sync.Mutex
	waits    map[string]registrationPause
	renewals map[string]time.Time
}

type registrationPause struct {
	last  time.Duration
	until time.Time
}

func (rp *explicitRelyingParty) signIn(ctx context.Context, id string) (location string, pending *login, err error) {
	provider, err := rp.client.Provider(ctx, id)
	if err != nil {
		return "", nil, err
	}

	registration, err := rp.client.Registration(ctx, provider)

	if errors.Is(err, federationclient.ErrNotRegistered) {
		registration, err = rp.register(ctx, provider, nil)
	}

	if err != nil {
		return "", nil, err
	}

	location, pending, err = rp.authorize(ctx, provider, registration, redirectURIOf(id))
	if !errors.Is(err, errInvalidClient) {
		return location, pending, err
	}

	// The provider no longer has the registration.
	if registration, err = rp.register(ctx, provider, registration); err != nil {
		return "", nil, err
	}

	return rp.authorize(ctx, provider, registration, redirectURIOf(id))
}

// signedIn gets the URL of the request to the callback endpoint, which is everything below the path of callback.
func (rp *explicitRelyingParty) signedIn(ctx context.Context, pending *login, received *url.URL) (idToken string, err error) {
	if entityID+received.Path != pending.redirectURI {
		return "", errors.New("the response is not that of the provider which was asked")
	}

	if err = pending.check(received.Query()); err != nil {
		return "", err
	}

	provider, err := rp.client.Provider(ctx, pending.provider)
	if err != nil {
		return "", err
	}

	registration, err := rp.client.Registration(ctx, provider)

	switch {
	case err != nil:
		return "", err
	case registration.ClientID != pending.clientID:
		return "", errors.New("the registration was replaced and the user has to sign in again")
	}

	idToken, err = rp.exchange(ctx, provider, registration, pending, received.Query())

	if errors.Is(err, errInvalidClient) {
		// The code was issued to the former client, so that the user signs in again with the new registration.
		_, failure := rp.register(ctx, provider, registration)

		return "", errors.Join(err, failure)
	}

	return idToken, err
}

func (rp *explicitRelyingParty) renew(ctx context.Context, id string) (err error) {
	provider, err := rp.client.Provider(ctx, id)
	if err != nil {
		return err
	}

	registration, err := rp.client.Registration(ctx, provider)

	switch {
	case errors.Is(err, federationclient.ErrNotRegistered) && !rp.renewal(id).IsZero():
		// The registration which was made here is expired.
	case err != nil || time.Until(registration.ExpiresAt) > registrationRenewal || time.Now().Before(rp.renewal(id)):
		return err
	}

	_, err = rp.register(ctx, provider, registration)

	return err
}

func (rp *explicitRelyingParty) renewal(id string) (next time.Time) {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	return rp.renewals[id]
}

// renewable keeps the time before which a renewal gains too little. Each registration ends the former one, and a
// provider whose registrations expire at a fixed time, or within registrationRenewal, would get one with each run.
func (rp *explicitRelyingParty) renewable(replaces, registration *federationclient.Registration) {
	next := time.Now().Add(time.Until(registration.ExpiresAt) / 2)

	// A renewal gained nothing: the next registration is the one after this one is expired.
	if replaces != nil && time.Until(replaces.ExpiresAt) <= registrationRenewal && !registration.ExpiresAt.After(replaces.ExpiresAt) {
		next = registration.ExpiresAt
	}

	rp.mu.Lock()
	defer rp.mu.Unlock()

	if rp.renewals == nil {
		rp.renewals = map[string]time.Time{}
	}

	rp.renewals[registration.Provider] = next
}

// register registers the Relying Party, in place of the registration which it replaces when there is one.
func (rp *explicitRelyingParty) register(ctx context.Context, provider *federationclient.Provider, replaces *federationclient.Registration) (registration *federationclient.Registration, err error) {
	// A user who goes away does not end a registration which the provider may have made already.
	ctx = context.WithoutCancel(ctx)

	// After a failure a call does not wait for the lock to learn that it is too early.
	if rp.failed(provider.EntityID) {
		if err = rp.waiting(provider.EntityID); err != nil {
			return nil, err
		}
	}

	unlock, err := rp.lock(ctx, provider.EntityID, registrationLease)
	if err != nil {
		return nil, err
	}

	defer unlock()

	// Another call may have registered, or failed, while this one waited for the lock.
	registration, err = rp.client.Registration(ctx, provider)
	if err == nil && (replaces == nil || registration.Response != replaces.Response) {
		return registration, nil
	}

	if err = rp.waiting(provider.EntityID); err != nil {
		return nil, err
	}

	registration, err = rp.client.Register(ctx, provider, federationclient.RegistrationRequest{
		Metadata: map[string]any{
			"redirect_uris":  []string{redirectURIOf(provider.EntityID)},
			"response_types": []string{"code"},
			"grant_types":    []string{"authorization_code"},
			"jwks":           rp.jwks,
		},
		AuthorityHints: []string{superior},
		Replaces:       replaces,
	})

	rp.wait(provider.EntityID, err != nil)

	if err == nil {
		rp.renewable(replaces, registration)
	}

	return registration, err
}

func (rp *explicitRelyingParty) failed(id string) (failed bool) {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	return rp.waits[id].last != 0
}

func (rp *explicitRelyingParty) waiting(id string) (err error) {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	if until := rp.waits[id].until; time.Now().Before(until) {
		return fmt.Errorf("the next registration at %q is not tried before %s", id, until)
	}

	return nil
}

// wait is called after a registration which succeeded too: one which is refused at once is not refused for its age.
func (rp *explicitRelyingParty) wait(id string, failed bool) {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	pause := registrationPause{until: time.Now().Add(registrationWait)}

	if failed {
		pause.last = min(max(2*rp.waits[id].last, registrationWait), registrationLongWait)
		pause.until = time.Now().Add(pause.last)
	}

	if rp.waits == nil {
		rp.waits = map[string]registrationPause{}
	}

	rp.waits[id] = pause
}

// redirectURIOf returns a redirect URI which only this provider has, so that it tells which one answered.
func redirectURIOf(id string) (redirectURI string) {
	sum := sha256.Sum256([]byte(id))

	return callback + "/" + hex.EncodeToString(sum[:])
}
