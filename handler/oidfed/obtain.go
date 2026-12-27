// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/internal/consts"
)

// obtain returns the Trust Chain of the registration. The time of the Entity Configuration of the request is returned
// as well when the statements of the superiors are those of the request.
func (r *Resolver) obtain(ctx context.Context, id string, h hints, lost *[]error) (chain *federation.TrustChain, supplied *federation.EntityStatement, err error) {
	if supplied = h.supplied(); supplied == nil {
		var compact string

		if compact, err = r.entityConfiguration(ctx, id); err != nil {
			return nil, nil, err
		}

		if chain, err = r.resolveChain(ctx, id, compact, h); err != nil {
			return nil, nil, refused(id, err)
		}

		return chain, nil, nil
	}

	var configurations []*federation.EntityStatement

	if configurations, err = r.configurations(ctx, id, supplied, h, lost); err != nil {
		return nil, nil, err
	}

	if h.chain != nil {
		for _, configuration := range configurations {
			if chain, err = r.confirmChain(ctx, h.chain, configuration); err == nil {
				return chain, supplied, nil
			}

			if !r.config.RequireTrustChain {
				break
			}
		}

		if r.config.RequireTrustChain {
			return nil, nil, err
		}

		*lost = append(*lost, errIgnored(id, quote(err)))

		h.anchor = h.chain.TrustAnchor
	}

	for i, configuration := range configurations {
		if chain, err = r.resolveChain(ctx, id, configuration.Compact(), h); err == nil {
			return chain, nil, nil
		}

		// No superior vouches for this one, such as one with a key which the superiors do not know yet.
		if i == len(configurations)-1 || !errors.Is(err, federation.ErrInvalidTrustChain) {
			break
		}

		*lost = append(*lost, fmt.Errorf("oidfed: the Entity Configuration which the Federation Entity %q publishes has no Trust Chain and the one of the 'trust_chain' is used: %w", id, &quotedError{cause: err}))
	}

	return nil, nil, refused(id, err)
}

// configurations returns the Entity Configurations which the entity vouches for at its own location, in the order they
// are used. A 'trust_chain' never registers an entity which publishes none. While the location gives no valid answer,
// the supplied one is used only when a key of the stored registration signed it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.1.1.1.2
func (r *Resolver) configurations(ctx context.Context, id string, supplied *federation.EntityStatement, h hints, lost *[]error) (configurations []*federation.EntityStatement, err error) {
	published, perr := r.published(ctx, id)
	if perr == nil {
		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, which are those the entity
		// publishes at its own location.
		if supplied.VerifySignature(published.JWKS) != nil {
			// Anyone can make a later Entity Configuration, and the entity publishes nothing which is not registered.
			if h.replaces && !h.issued.IsZero() && !time.Unix(published.IssuedAt, 0).After(h.issued) {
				return nil, errTemporary("No key which the Federation Entity %q publishes signed the Entity Configuration of the 'trust_chain', and the one which it publishes is not later than that of the stored registration.", id)
			}

			*lost = append(*lost, errIgnored(id, "no key which the entity publishes signed its Entity Configuration"))

			return []*federation.EntityStatement{published}, nil
		}

		switch {
		case published.IssuedAt < supplied.IssuedAt, published.Compact() == supplied.Compact():
			return []*federation.EntityStatement{supplied}, nil
		default:
			return []*federation.EntityStatement{published, supplied}, nil
		}
	}

	invalid := oauth2.IsOutermostError(perr, oauth2.ErrInvalidTrustChain)

	switch {
	case oauth2.IsOutermostError(perr, oauth2.ErrServerError):
		return nil, perr
	case oauth2.IsOutermostError(perr, oauth2.ErrNotFound):
		return nil, errUnknown(id, true, true, "it publishes no Entity Configuration, without which a 'trust_chain' is not used: "+quote(perr))
	case !invalid && r.hasDocument(ctx, id):
		return nil, errUnknown(id, false, true, "it may be that of a Client ID Metadata Document, and its own Entity Configuration was not obtained: "+quote(perr))
	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, which are those of the earlier
	// registration.
	case h.stored != nil && supplied.VerifySignature(h.stored) == nil:
		*lost = append(*lost, fmt.Errorf("oidfed: the Entity Configuration which the Federation Entity %q publishes could not be used and the one of the 'trust_chain' is used: %w", id, &quotedError{cause: perr}))

		return []*federation.EntityStatement{supplied}, nil
	case invalid:
		return nil, perr
	default:
		return nil, errUnknown(id, false, true, "its own Entity Configuration was not obtained, without which a 'trust_chain' is not used: "+quote(perr))
	}
}

// published returns the Entity Configuration which the entity publishes. The error is ErrNotFound when it publishes
// none, ErrInvalidTrustChain when it publishes one which is not valid, and ErrTemporarilyUnavailable when neither is
// known.
func (r *Resolver) published(ctx context.Context, id string) (statement *federation.EntityStatement, err error) {
	// The superiors are asked after an entity which does not answer.
	// ASVS v5.0.0-15.2.2: a slow dependency must not exhaust resources, so the request has a timeout.
	ctx, cancel := context.WithTimeout(ctx, r.config.ResolutionTimeout/2)
	defer cancel()

	var compact string

	if compact, err = r.config.Chains.EntityConfiguration(ctx, id); err != nil {
		return nil, toRFC6749(err)
	}

	// ASVS v5.0.0-9.2.1, v5.0.0-9.2.2: a token must be within its validity period and of the expected type.
	if statement, err = federation.ParseEntityStatement(compact, federation.KindEntityStatement, r.options(ctx)); err != nil {
		return nil, errPublished(id, quote(err))
	}

	// ASVS v5.0.0-2.2.3: related data must be consistent, so the document must be the Entity Configuration of the
	// entity which was asked.
	if statement.Issuer != id || statement.Subject != id {
		return nil, errPublished(id, "it is not an Entity Configuration of the entity")
	}

	// ASVS v5.0.0-9.1.1: the signature must be verified before the content of a token is used.
	if err = statement.VerifySignature(statement.JWKS); err != nil {
		return nil, errPublished(id, quote(err))
	}

	return statement, nil
}

// confirmChain returns the Trust Chain with the configuration as its first statement. Anyone below a Trust Anchor can
// make a statement about an Intermediate Entity, so each one has to confirm at its own location that it signed its
// statement and that the issuer of the statement about it is its superior.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-10.1
func (r *Resolver) confirmChain(ctx context.Context, supplied *federation.TrustChain, configuration *federation.EntityStatement) (chain *federation.TrustChain, err error) {
	chain = supplied

	if raw := supplied.Raw(); raw[0] != configuration.Compact() {
		raw[0] = configuration.Compact()

		if chain, err = r.config.Chains.ValidateTrustChain(raw, federation.WithClock(r.provided(ctx))); err != nil {
			return nil, refused(supplied.Subject, err)
		}
	}

	for j := 1; j < len(chain.Statements) && chain.Statements[j].Issuer != chain.TrustAnchor; j++ {
		var (
			statement    = chain.Statements[j]
			intermediate *federation.EntityStatement
		)

		if intermediate, err = r.published(ctx, statement.Issuer); err != nil && !oauth2.IsOutermostError(err, oauth2.ErrNotFound) {
			return nil, err
		}

		// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with trusted keys, which are those each
		// Intermediate Entity publishes itself.
		if err != nil || statement.VerifySignature(intermediate.JWKS) != nil || !slices.Contains(intermediate.AuthorityHints, chain.Statements[j+1].Issuer) {
			return nil, errChain(chain.Subject, "The Intermediate Entity %q does not confirm its part of the 'trust_chain'.", statement.Issuer)
		}
	}

	return chain, nil
}

// hasDocument returns whether oauth2.GetClient resolves id as a Client ID Metadata Document when it is not a Federation
// Entity.
func (r *Resolver) hasDocument(ctx context.Context, id string) (applies bool) {
	if !oauth2.IsClientIdentifierURL(id) {
		return false
	}

	if provider, ok := r.config.RegistrationTypes.(oauth2.ClientIDMetadataDocumentConfigProvider); ok {
		return provider.GetClientIDMetadataDocumentResolver(ctx) != nil && isDomainAllowed(id, provider.GetClientIDMetadataDocumentAllowedDomainSuffixes(ctx))
	}

	// Less than the configuration of oauth2.GetClient does not tell.
	_, complete := r.config.RegistrationTypes.(oauth2.OpenIDFederationConfigProvider)

	return !complete
}

// storedKeys returns the keys of the statement which registered the entity which have not expired, until 24 hours after
// the registration expired, also when the storage still has it after that. A key without an 'exp' which the entity has
// replaced since is returned until then, as nothing which is stored tells that it was.
func (r *Resolver) storedKeys(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (keys *jose.JSONWebKeySet) {
	if len(registration.TrustChain) == 0 || !r.now(ctx).Before(r.expiry(registration).Add(evidenceLifespan)) {
		return nil
	}

	kind := federation.KindEntityStatement

	if registration.RegistrationType == oauth2.OpenIDFederationRegistrationTypeExplicit {
		kind = federation.KindExplicitRegistrationRequest
	}

	opts := r.config.Chains.Options()

	opts.Clock = fixedClock{now: registration.RegisteredAt}

	statement, err := federation.ParseEntityStatement(registration.TrustChain[0], kind, opts)
	// ASVS v5.0.0-9.1.1: the signature must be verified before the content of a token is used, also for one which was
	// stored.
	if err != nil || statement.Subject != registration.ID || statement.VerifySignature(statement.JWKS) != nil {
		return nil
	}

	raw, _ := statement.RawClaim(consts.ClientMetadataJSONWebKeys)

	return unexpiredKeys(statement.JWKS, raw, r.now(ctx))
}

// unexpiredKeys returns the keys without those whose 'exp' member in the raw JWK Set is not a number after the current
// time.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.2.1
func unexpiredKeys(keys *jose.JSONWebKeySet, raw json.RawMessage, now time.Time) (unexpired *jose.JSONWebKeySet) {
	var members struct {
		Keys []struct {
			KeyID     string          `json:"kid"`
			ExpiresAt json.RawMessage `json:"exp"`
		} `json:"keys"`
	}

	if err := json.Unmarshal(raw, &members); err != nil {
		return nil
	}

	unexpired = &jose.JSONWebKeySet{Keys: slices.Clone(keys.Keys)}

	for _, member := range members.Keys {
		if member.ExpiresAt == nil {
			continue
		}

		var expires *float64

		// ASVS v5.0.0-9.2.1: key material is only used within its validity period, so a key without a valid exp in the
		// future is not used.
		if err := json.Unmarshal(member.ExpiresAt, &expires); err == nil && expires != nil && *expires > float64(now.Unix()) {
			continue
		}

		unexpired.Keys = slices.DeleteFunc(unexpired.Keys, func(key jose.JSONWebKey) bool { return key.KeyID == member.KeyID })
	}

	return unexpired
}

func errPublished(id, reason string) error {
	return errChain(id, "The Entity Configuration which it publishes is not valid: %s.", reason)
}
