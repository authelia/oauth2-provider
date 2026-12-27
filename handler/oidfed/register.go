// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/internal/consts"
	"authelia.com/provider/oauth2/x/errorsx"
)

type admission struct {
	keys             bool
	chain            *federation.TrustChain
	registrationType string
	methods          []string
	supplied         *federation.EntityStatement
	lost             *[]error

	// secret makes a client secret and returns its digest.
	secret func(ctx context.Context) (digest string, err error)

	// respond makes the response for the registration, which is complete except for its Version. Nothing is stored when it
	// fails.
	respond func(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (err error)

	// check returns why the registration must not replace the current one, which is nil when none is stored.
	check func(current *oauth2.OpenIDFederationRegistration) (err error)
}

func (r *Resolver) lose(ctx context.Context, a *admission, err error) {
	if a.lost == nil {
		r.report(ctx, err)

		return
	}

	*a.lost = append(*a.lost, err)
}

//nolint:gocyclo
func (r *Resolver) register(ctx context.Context, a *admission) (registration *oauth2.OpenIDFederationRegistration, err error) {
	chain, registrationType := a.chain, a.registrationType

	if chain == nil || len(chain.Statements) == 0 {
		return nil, errServer("The registration has no Trust Chain.")
	}

	if registrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic && registrationType != oauth2.OpenIDFederationRegistrationTypeExplicit {
		return nil, errServer("The registration type %q is not known.", registrationType)
	}

	var (
		metadata *entityMetadata
		marks    []*federation.TrustMark
		until    time.Time
	)

	if metadata, err = decodeMetadata(chain, registrationType, r.config.Scopes); err != nil {
		return nil, err
	}

	if marks, until, err = r.validateTrustMarks(ctx, a); err != nil {
		return nil, err
	}

	if r.config.Policy != nil {
		if err = r.config.Policy(ctx, chain, marks); err != nil {
			return nil, errHook(err, oauth2.ErrInvalidTrustChain, "The Federation Entity %q was refused by the policy", chain.Subject)
		}
	}

	if err = r.resolveKeys(ctx, chain, metadata); err != nil {
		return nil, err
	}

	if err = r.applyMetadataPolicy(ctx, chain.Subject, metadata.client, a.methods); err != nil {
		return nil, err
	}

	now := r.now(ctx)

	expires := chain.ExpiresAt

	for _, bound := range []time.Time{now.Add(r.config.MaxLifespan), metadata.expires, until} {
		if !bound.IsZero() && bound.Before(expires) {
			expires = bound
		}
	}

	// The entity is told the time, in seconds.
	if registrationType == oauth2.OpenIDFederationRegistrationTypeExplicit {
		expires = time.Unix(expires.Unix(), 0)
	}

	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period.
	if !now.Before(expires) {
		return nil, errExpired(chain.Subject)
	}

	registration = &oauth2.OpenIDFederationRegistration{
		ID:               chain.Subject,
		RegistrationType: registrationType,
		TrustAnchor:      chain.TrustAnchor,
		TrustChain:       chain.Raw(),
		Metadata:         metadata.client,
		Domain:           registrableDomain(chain.Subject),
		IssuedAt:         time.Unix(chain.Statements[0].IssuedAt, 0).UTC(),
		RegisteredAt:     now.UTC(),
		ExpiresAt:        expires.UTC(),
	}

	if registrationType == oauth2.OpenIDFederationRegistrationTypeExplicit {
		registration.RequestedAt = registration.IssuedAt
	}

	if a.secret != nil && hasSecretMethod(metadata.client) {
		if registration.ClientSecretDigest, err = a.secret(ctx); err != nil {
			return nil, err
		}
	}

	// The response is made before the registration has its place in the storage, for which every other one would wait.
	if a.respond != nil {
		if err = a.respond(ctx, registration); err != nil {
			return nil, err
		}
	}

	return r.store(ctx, a, registration)
}

func errExpired(id string) error {
	return errorsx.WithStack(oauth2.ErrInvalidTrustChain.WithHint(hintEntity).WithDebugf("The Trust Chain, the keys or the Trust Mark of the Federation Entity %q are expired.", id))
}

func (r *Resolver) applyMetadataPolicy(ctx context.Context, id string, metadata *oauth2.ClientRegistrationMetadata, methods []string) (err error) {
	if err = r.applyCeiling(ctx, metadata, methods); err != nil {
		return err
	}

	if r.config.Filter != nil {
		if err = r.config.Filter.FilterClientRegistrationMetadata(ctx, nil, metadata); err != nil {
			return errHook(err, oauth2.ErrInvalidMetadata, "The metadata of the Federation Entity %q was refused by the filter", id)
		}

		if err = r.applyBounds(ctx, metadata); err != nil {
			return err
		}

		if err = checkAuthMethods(metadata, methods); err != nil {
			return err
		}
	}

	for _, validator := range r.config.Validators {
		// ASVS v5.0.0-10.4.7: the metadata of a client which registers itself, such as its URIs, must be validated.
		if err = validator.ValidateClientRegistrationMetadata(ctx, nil, metadata); err != nil {
			// ASVS v5.0.0-16.5.1: internal details must not reach the consumer, so what the sector identifier host
			// answered is withheld.
			if _, ok := validator.(*rfc7591.SectorIdentifierValidator); ok {
				err = &withheldError{cause: err}
			}

			return errHook(err, oauth2.ErrInvalidMetadata, "The metadata of the Federation Entity %q was refused by a validator", id)
		}
	}

	return nil
}

// withheldError is a cause with the answer of a server which the entity chose, which the entity must not read.
type withheldError struct {
	cause error
}

func (e *withheldError) Error() (message string) {
	return e.cause.Error()
}

func (e *withheldError) Unwrap() (cause error) {
	return e.cause
}

//nolint:gocyclo
func (r *Resolver) validateTrustMarks(ctx context.Context, a *admission) (marks []*federation.TrustMark, until time.Time, err error) {
	chain := a.chain

	required := r.config.RequiredTrustMarks

	if r.config.TrustMarks == nil || (len(required) == 0 && r.config.Policy == nil) {
		return nil, time.Time{}, nil
	}

	entries, seen := make([]federation.TrustMarkEntry, 0, len(chain.Statements[0].TrustMarks)), map[string]struct{}{}

	for _, entry := range chain.Statements[0].TrustMarks {
		if _, ok := seen[entry.TrustMark]; ok {
			continue
		}

		seen[entry.TrustMark] = struct{}{}

		entries = append(entries, entry)
	}

	isRequired := func(entry federation.TrustMarkEntry) bool { return slices.Contains(required, entry.Type) }

	slices.SortStableFunc(entries, func(a, b federation.TrustMarkEntry) int {
		switch x, y := isRequired(a), isRequired(b); {
		case x == y:
			return 0
		case x:
			return -1
		default:
			return 1
		}
	})

	var (
		anchor    *federation.EntityStatement
		transient error
	)

	for i, entry := range entries {
		// ASVS v5.0.0-15.2.2: resource demanding work must be bounded, so the number of Trust Marks which are validated
		// is limited.
		if i == r.config.MaxTrustMarks || (r.config.Policy == nil && (!isRequired(entry) || !until.IsZero())) {
			break
		}

		if anchor == nil {
			if anchor, err = r.trustAnchor(ctx, chain); err != nil {
				return nil, time.Time{}, err
			}
		}

		validator := *r.config.TrustMarks

		validator.AcceptUnlistedTypes = validator.AcceptUnlistedTypes && !isRequired(entry)

		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature of a token must be verified with trusted keys, so a Trust Mark
		// is validated against the Trust Anchor.
		mark, merr := validator.Validate(ctx, entry.TrustMark, chain.Subject, anchor, federation.WithTrustMarkClock(r.provided(ctx)))

		switch {
		case merr == nil:
		case errors.Is(merr, federation.ErrInvalidTrustChain):
			r.lose(ctx, a, errMark(chain.Subject, entry.Type, merr))

			continue
		case errors.Is(merr, federation.ErrTemporarilyUnavailable) && ctx.Err() == nil:
			if isRequired(entry) {
				transient = merr
			}

			r.lose(ctx, a, errMark(chain.Subject, entry.Type, merr))

			continue
		default:
			return nil, time.Time{}, refused(chain.Subject, merr)
		}

		marks = append(marks, mark)

		// A Trust Mark which does not expire is only as good as the answer about its status.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-7.3
		if slices.Contains(required, mark.Type) && (mark.ExpiresAt != 0 || validator.Status != nil) && mark.ValidUntil.After(until) {
			until = mark.ValidUntil
		}
	}

	if len(required) == 0 || !until.IsZero() {
		return marks, until, nil
	}

	if transient != nil {
		return nil, time.Time{}, errTemporary("A required Trust Mark of the Federation Entity %q could not be validated at this time: %s.", chain.Subject, quote(transient))
	}

	// ASVS v5.0.0-16.5.3: a failed validation must not fail open, so an entity without a valid required Trust Mark is
	// refused.
	return nil, time.Time{}, errorsx.WithStack(oauth2.ErrInvalidTrustChain.WithHint(hintEntity).WithDebugf("The Federation Entity %q has no valid Trust Mark of a required type.", chain.Subject))
}

func errMark(id, markType string, err error) error {
	return fmt.Errorf("oidfed: the Trust Mark of the type %q of the Federation Entity %q is not valid or could not be validated: %w", markType, id, &quotedError{cause: err})
}

func (r *Resolver) trustAnchor(ctx context.Context, chain *federation.TrustChain) (anchor *federation.EntityStatement, err error) {
	if last := chain.Statements[len(chain.Statements)-1]; last.Issuer == chain.TrustAnchor && last.Subject == chain.TrustAnchor {
		return last, nil
	}

	var own *federation.TrustChain

	if own, err = r.config.Chains.Resolve(ctx, chain.TrustAnchor, federation.WithTrustAnchors(chain.TrustAnchor), federation.WithFreshStatements(), federation.WithClock(r.provided(ctx))); err != nil {
		return nil, refused(chain.Subject, err)
	}

	return own.Statements[0], nil
}

func (r *Resolver) store(ctx context.Context, a *admission, registration *oauth2.OpenIDFederationRegistration) (stored *oauth2.OpenIDFederationRegistration, err error) {
	// ASVS v5.0.0-15.2.2: resource use must be bounded, so the number of concurrent writes to the storage is limited.
	select {
	case r.stores <- struct{}{}:
		defer func() { <-r.stores }()
	case <-ctx.Done():
		return nil, errTemporary("The registration of the Federation Entity %q was not stored in time.", registration.ID)
	}

	// Another instance may store a registration between the read and the write, for which both are done again.
	for range storeAttempts {
		if stored, err = r.replace(ctx, a, registration); !oauth2.IsOutermostError(err, oauth2.ErrSerializationFailure) {
			return stored, err
		}
	}

	return nil, errTemporaryCause(errChanged, "The registration of the Federation Entity %q was not stored as other requests stored one each time.", registration.ID)
}

func (r *Resolver) replace(ctx context.Context, a *admission, registration *oauth2.OpenIDFederationRegistration) (stored *oauth2.OpenIDFederationRegistration, err error) {
	var current *oauth2.OpenIDFederationRegistration

	if current, err = r.load(ctx, registration.ID); err != nil {
		return nil, err
	}

	var kept bool

	if kept, err = r.isKept(ctx, a, registration, current); err != nil {
		return nil, err
	} else if kept {
		return current, nil
	}

	registration.Version = 0

	// ASVS v5.0.0-2.3.4, v5.0.0-15.4.2: a check and the action which depends on it must be atomic, so the version which
	// was read is the one which the storage must replace.
	if current != nil {
		registration.Version = current.Version

		// An old request is recognized by it, also after an automatic registration replaced the explicit one. The
		// IssuedAt of an explicit registration is the time of its request, which a storage may have alone.
		//
		// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
		if registration.RegistrationType == oauth2.OpenIDFederationRegistrationTypeAutomatic {
			registration.RequestedAt = current.RequestedAt

			if current.RegistrationType == oauth2.OpenIDFederationRegistrationTypeExplicit && current.IssuedAt.After(current.RequestedAt) {
				registration.RequestedAt = current.IssuedAt
			}
		}
	} else if err = r.checkDomainLimit(ctx, registration.ID); err != nil {
		return nil, err
	}

	// A storage may not look at the context, and the caller was told that the registration failed.
	if ctx.Err() != nil {
		return nil, errTemporary("The registration of the Federation Entity %q was not stored in time.", registration.ID)
	}

	// A registration which expired while it waited for the storage is not stored.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.3
	// ASVS v5.0.0-9.2.1: a token is only accepted within its validity period, so it is checked again before it is
	// stored.
	if !r.now(ctx).Before(registration.ExpiresAt) {
		return nil, errExpired(registration.ID)
	}

	if err = r.config.Storage.SetOpenIDFederationRegistration(ctx, registration); err != nil {
		if oauth2.IsOutermostError(err, oauth2.ErrSerializationFailure) {
			return nil, err
		}

		return nil, errStorage(ctx, err, registration.ID, "written")
	}

	return registration, nil
}

func (r *Resolver) isKept(ctx context.Context, a *admission, registration, current *oauth2.OpenIDFederationRegistration) (kept bool, err error) {
	if a.check != nil {
		if err = a.check(current); err != nil {
			return false, err
		}
	}

	if current == nil || registration.RegistrationType != oauth2.OpenIDFederationRegistrationTypeAutomatic {
		return false, nil
	}

	// A resolution for an unknown 'kid' which obtained what is stored writes nothing.
	if a.keys && r.isSameKeys(ctx, registration, current) {
		return true, nil
	}

	issued := registration.IssuedAt

	// The statements of the superiors are as old as the Entity Configuration which came with them.
	if a.supplied != nil {
		issued = time.Unix(a.supplied.IssuedAt, 0)
	}

	older := compareIssued(issued, current) < 0

	if (older && a.supplied == nil || current.RegistrationType != registration.RegistrationType) && r.isUsable(ctx, current, registration.ID) {
		return true, nil
	}

	if a.supplied != nil && (older || !r.config.RequireTrustChain) {
		return false, errTemporaryCause(errChanged, "The Federation Entity %q was registered by another request.", registration.ID)
	}

	return false, nil
}

func isPermittedResponseType(responseType string) (permitted bool) {
	return isUsableResponseType(responseType, []string{consts.GrantTypeAuthorizationCode})
}
