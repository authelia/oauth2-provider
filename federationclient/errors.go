// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient

import (
	"errors"
)

var errNotMade = errors.New("federationclient: the client was not made by New")

var errChainExpired = errors.New("federationclient: the Trust Chain is expired")

// ErrMayBeRegistered is in the error of Register when the OpenID Provider may have registered the Relying Party: its
// response was refused, it failed or did not answer, or the context ended while a registration was in progress. The
// former registration and its client secret may then no longer be valid. The application calls Register again with the
// same RegistrationRequest, after 30 seconds and a limited number of times: a response which was refused for its
// content does not improve by itself. The Client makes that request although it has the former Registration.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.5
var ErrMayBeRegistered = errors.New("federationclient: the provider may have registered the Relying Party")

var errExpiredRegistration = errors.New("federationclient: the registration is expired")

var errNoProvider = errors.New("federationclient: the provider is nil")

// ErrNotRegistered is the error of a Storage which has nothing stored for the key, and of Client.Registration without a
// usable Registration. It is not federation.ErrNotFound, the 'not_found' error of Section 8.9.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.6
var ErrNotRegistered = errors.New("federationclient: not registered")
