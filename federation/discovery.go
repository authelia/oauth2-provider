// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"authelia.com/provider/jose"
)

const (
	sourceNone = iota
	sourceSupplied
	sourceCached
	sourceFetched
)

type discovery struct {
	r        *ChainResolver
	opts     *Options
	ctx      context.Context
	within   context.Context
	subject  string
	anchors  []TrustAnchor
	index    map[string]*TrustAnchor
	all      bool
	fresh    bool
	supplied *string
	kind     StatementKind

	fetches   int
	stop      error
	expired   bool
	transient bool

	cached      bool
	statements  map[statementKey]*obtained
	verified    map[verification]error
	root        *branch
	branches    int
	validations int
	hit         bool
	undone      bool
	capped      bool
	dropped     bool
	refused     error
	conflict    error
	found       []*discovered
}

type obtained struct {
	statement *EntityStatement
	err       error
	source    int
	pending   bool
	absent    bool
	stored    bool
	endpoint  string
}

type verification struct {
	statement *EntityStatement
	keys      *jose.JSONWebKeySet
}

type discovered struct {
	chain *TrustChain
	used  []*obtained
}

type branch struct {
	parent        *branch
	id            string
	depth         int
	configuration *obtained
	failed        bool
	hints         []string
	anchors       []*TrustAnchor
	children      []*branch
}

func (d *discovery) run() (chains []*TrustChain, err error) {
	d.index, d.verified = make(map[string]*TrustAnchor, len(d.anchors)), map[verification]error{}

	for i := range d.anchors {
		d.index[d.anchors[i].EntityID] = &d.anchors[i]
	}

	d.attempt(!d.fresh)

	if len(d.found) == 0 && d.hit && !d.halted() {
		d.attempt(false)
	}

	if d.halted() && d.stop != nil {
		return nil, d.stop
	}

	if len(d.found) == 0 {
		return nil, d.failure()
	}

	slices.SortStableFunc(d.found, func(a, b *discovered) int {
		return cmp.Or(cmp.Compare(a.chain.intermediates(), b.chain.intermediates()), b.chain.ExpiresAt.Compare(a.chain.ExpiresAt))
	})

	for _, found := range d.found {
		d.store(found)

		chains = append(chains, found.chain)
	}

	return chains, nil
}

func (d *discovery) attempt(cached bool) {
	kept := map[statementKey]*obtained{}

	d.transient = false

	for key, o := range d.statements {
		if !o.pending && (o.source == sourceFetched || o.source == sourceSupplied) {
			kept[key] = o
		}
	}

	d.cached, d.statements = cached, kept
	d.branches, d.validations = 0, 0
	d.hit, d.undone, d.capped, d.dropped, d.refused, d.conflict = false, false, false, false, nil, nil

	if key := (statementKey{d.subject, d.subject}); d.supplied != nil && kept[key] == nil {
		o := &obtained{source: sourceSupplied}

		o.statement, o.err = d.parse(key, *d.supplied, d.kind)

		kept[key] = o
	}

	d.walk()
}

func (d *discovery) failure() (err error) {
	root := d.root.configuration

	switch {
	case d.expired:
		return ErrTemporarilyUnavailable.WithDescription("The Entity Statements of a Trust Chain of the subject could not be fetched within the time which is permitted.").WithCause(withoutCode(d.refused))
	case d.transient || d.undone:
		return ErrTemporarilyUnavailable.WithDescription("The Entity Statements of a Trust Chain of the subject could not be fetched at this time.").WithCause(withoutCode(d.refused))
	case root.err != nil && root.absent && errors.Is(root.err, ErrNotFound):
		return ErrNotFound.WithDescription("The subject does not publish an Entity Configuration.").WithCause(withoutCode(root.err))
	case root.err != nil && d.supplied != nil:
		return ErrInvalidTrustChain.WithDescription("The Entity Configuration which was supplied is not a valid Entity Configuration of the subject.").WithCause(withoutCode(root.err))
	case root.err != nil:
		return ErrInvalidTrustChain.WithDescription("The Entity Configuration which the subject publishes is not a valid Entity Configuration of the subject.").WithCause(withoutCode(root.err))
	case d.conflict != nil:
		return ErrInvalidMetadata.WithDescription("The metadata of the subject does not comply with the metadata policies of a Trust Chain to a Trust Anchor which is trusted, and the subject has no valid Trust Chain.").WithCause(withoutCode(d.conflict))
	case d.capped:
		return ErrInvalidTrustChain.WithDescription("The subject has more candidate Trust Chains than are inspected, and none of those which were inspected is valid.").WithCause(withoutCode(d.refused))
	case d.dropped:
		return ErrInvalidTrustChain.WithDescription("The subject has no valid Trust Chain to a Trust Anchor which is trusted, and an Entity Configuration has more 'authority_hints' values than are followed.").WithCause(withoutCode(d.refused))
	default:
		return ErrInvalidTrustChain.WithDescription("The subject has no valid Trust Chain to a Trust Anchor which is trusted.").WithCause(withoutCode(d.refused))
	}
}

func (d *discovery) store(found *discovered) {
	if d.r.cache == nil {
		return
	}

	for _, o := range found.used {
		if o.source != sourceFetched || o.stored {
			continue
		}

		o.stored = true

		d.r.cache.Set(d.ctx, o.statement.Issuer, o.statement.Subject, o.statement.Compact(), time.Unix(o.statement.ExpiresAt, 0))
	}
}

func (d *discovery) halted() (halted bool) {
	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A discovery stops when its
	// caller is gone or its maximum duration is reached.
	switch {
	case d.stop != nil || d.expired:
		return true
	case d.ctx.Err() != nil:
		d.stop = contextError(d.ctx)

		return true
	case d.within.Err() != nil:
		d.expired = true

		return true
	}

	return false
}

func (d *discovery) walk() {
	d.root = &branch{id: d.subject}

	for level := []*branch{d.root}; len(level) != 0; level = d.root.level(level[0].depth + 1) {
		if !d.inspect(level) {
			d.undone = true
		}

		// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. No path is followed
		// beyond the maximum number of Intermediate Entities.
		if d.halted() || (len(d.found) != 0 && !d.all) || level[0].depth == d.r.maxPath {
			return
		}

		d.extend(level)
	}
}

func (b *branch) level(depth int) (level []*branch) {
	if b.depth == depth {
		return []*branch{b}
	}

	below := make([][]*branch, len(b.children))

	for i, child := range b.children {
		below[i] = child.level(depth)
	}

	for turn, more := 0, true; more; turn++ {
		more = false

		for _, nodes := range below {
			if turn < len(nodes) {
				level, more = append(level, nodes[turn]), true
			}
		}
	}

	return level
}

func (d *discovery) inspect(level []*branch) (complete bool) {
	complete = true

	for _, b := range level {
		if !d.configure(b) {
			complete = false
		}
	}

	for _, b := range level {
		for _, anchor := range b.anchors {
			if !d.candidate(b, anchor) {
				complete = false
			}
		}
	}

	return complete
}

func (d *discovery) extend(level []*branch) {
	for _, b := range level {
		for _, hint := range b.hints {
			// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The number of paths
			// of one attempt is bounded.
			if d.branches >= d.r.maxFetches*d.r.maxHints {
				d.capped = true

				return
			}

			d.branches++

			b.children = append(b.children, &branch{parent: b, id: hint, depth: b.depth + 1})
		}
	}
}

func (d *discovery) reserve(b *branch) (requests int) {
	if b.parent == nil {
		return 0
	}

	for i := range d.anchors {
		needed := 0

		if !d.holds(d.anchors[i].EntityID, d.anchors[i].EntityID) {
			needed++
		}

		if !d.holds(d.anchors[i].EntityID, b.id) {
			needed++
		}

		if i == 0 || needed < requests {
			requests = needed
		}
	}

	for a := b; a.parent != nil; a = a.parent {
		if !d.holds(a.id, a.parent.id) {
			requests++
		}
	}

	return requests
}

func (d *discovery) holds(issuer, subject string) (holds bool) {
	o := d.statements[statementKey{issuer, subject}]

	return o != nil && !o.pending
}

func (d *discovery) configure(b *branch) (ok bool) {
	var o *obtained

	if o, ok = d.entity(b.id, d.reserve(b)); !ok {
		return false
	}

	b.configuration, b.failed = o, o.err != nil

	if b.failed {
		return true
	}

	if b.parent != nil {
		if _, err := fetchEndpoint(o.statement); err != nil {
			b.failed = true

			return true
		}
	} else if anchor := d.index[b.id]; anchor != nil {
		b.anchors = []*TrustAnchor{anchor}

		return true
	}

	seen := make(map[string]struct{}, len(o.statement.AuthorityHints))

	for _, hint := range o.statement.AuthorityHints {
		if _, ok := seen[hint]; ok {
			continue
		}

		seen[hint] = struct{}{}

		switch anchor := d.index[hint]; {
		case anchor != nil:
			b.anchors = append(b.anchors, anchor)
		// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. A hint which names an
		// Entity of its own path is not followed, which prevents an endless loop.
		case b.names(hint):
		// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The superiors of one
		// Entity which are followed are bounded.
		case len(b.hints) == d.r.maxHints:
			d.dropped = true
		default:
			b.hints = append(b.hints, hint)
		}
	}

	return true
}

func (b *branch) names(id string) (names bool) {
	for a := b; a != nil; a = a.parent {
		if a.id == id {
			return true
		}
	}

	return false
}

func (b *branch) path() (path []*obtained) {
	path = make([]*obtained, b.depth+1)

	for a := b; a != nil; a = a.parent {
		path[a.depth] = a.configuration
	}

	return path
}

func (d *discovery) candidate(b *branch, anchor *TrustAnchor) (done bool) {
	if d.halted() {
		return false
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. The number of chains whose
	// signatures one attempt verifies is bounded.
	if d.validations >= d.r.maxFetches {
		d.capped = true

		return true
	}

	raw, used, ok, err := d.assemble(b, anchor)
	if !ok {
		return false
	}

	d.validations++

	var (
		chain    *TrustChain
		conflict error
	)

	if err == nil {
		if chain, err = validateTrustChain(raw, d.anchors, d.opts, d.kind); errors.Is(err, ErrInvalidMetadata) {
			conflict = err
		}
	}

	if err == nil {
		err = d.r.accepts(chain, d.subject)
	}

	if err == nil && (chain.TrustAnchor != anchor.EntityID || chain.intermediates() != b.depth) {
		err = ErrInvalidTrustChain.WithDescription("The Trust Chain is not the Trust Chain of the path which was discovered.")
	}

	switch {
	case err == nil:
		d.found = append(d.found, &discovered{chain: chain, used: used})
	case errors.Is(err, ErrServerError):
		d.stop = err
	default:
		if d.refused = err; d.conflict == nil {
			d.conflict = conflict
		}
	}

	return true
}

func (d *discovery) assemble(b *branch, anchor *TrustAnchor) (raw []string, used []*obtained, ok bool, err error) {
	path := b.path()

	if b.id == anchor.EntityID {
		return []string{path[0].statement.Compact()}, path, true, nil
	}

	var superior *obtained

	if superior, ok = d.entity(anchor.EntityID, 0); !ok || superior.err != nil {
		return nil, nil, ok, cmp.Or(superior, &obtained{}).err
	}

	keys := anchor.Keys

	raw = make([]string, len(path)+2)
	used = []*obtained{superior}

	raw[0], raw[len(path)+1] = path[0].statement.Compact(), superior.statement.Compact()

	for i, p := range slices.Backward(path) {
		var subordinate *obtained

		if subordinate, ok, err = d.subordinate(superior, p, keys); !ok || err != nil {
			return nil, nil, ok, err
		}

		raw[i+1] = subordinate.statement.Compact()
		used = append(used, subordinate, p)

		superior, keys = p, subordinate.statement.JWKS
	}

	return raw, used, true, nil
}

func (d *discovery) subordinate(superior, subject *obtained, keys *jose.JSONWebKeySet) (subordinate *obtained, ok bool, err error) {
	var endpoint string

	if endpoint, err = fetchEndpoint(superior.statement); err != nil {
		return nil, true, err
	}

	issuer, id := superior.statement.Subject, subject.statement.Subject

	key := statementKey{issuer, id}

	// A failure of another fetch endpoint than the one which the superior publishes is not a failure of the superior.
	//
	// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.1
	if held := d.statements[key]; held != nil && held.source == sourceFetched && held.err != nil && held.endpoint != endpoint {
		delete(d.statements, key)
	}

	subordinate, ok = d.obtain(key, 0, func() (string, error) {
		return d.r.fetcher.SubordinateStatement(d.within, issuer, endpoint, id)
	})

	if ok && subordinate.source == sourceFetched && subordinate.endpoint == "" {
		subordinate.endpoint = endpoint
	}

	if !ok || subordinate.err != nil {
		return nil, ok, cmp.Or(subordinate, &obtained{}).err
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature with keys of a
	// trusted source, before their contents are used. The Subordinate Statement is verified with the keys of its
	// superior.
	if err = d.verify(subordinate.statement, keys); err != nil {
		return nil, true, err
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: Self-contained tokens are validated by their digital signature with keys of a
	// trusted source. The Entity Configuration is verified with the keys which its superior states, before an endpoint
	// in it is requested.
	if err = d.verify(subject.statement, subordinate.statement.JWKS); err != nil {
		return nil, true, err
	}

	return subordinate, true, nil
}

func (d *discovery) entity(id string, reserve int) (o *obtained, ok bool) {
	o, ok = d.obtain(statementKey{id, id}, reserve, func() (string, error) {
		return d.r.fetcher.EntityConfiguration(d.within, id)
	})

	if !ok || o.err != nil {
		return o, ok
	}

	// ASVS v5.0.0-9.1.1: Self-contained tokens are validated by their digital signature. An Entity Configuration is
	// verified with its own keys before its 'authority_hints' are followed.
	if o.err = d.verify(o.statement, o.statement.JWKS); o.err != nil {
		return o, true
	}

	if anchor := d.index[id]; anchor != nil {
		// ASVS v5.0.0-9.1.3: Tokens are verified with key material of preconfigured sources. The Entity Configuration
		// of a Trust Anchor is verified with the keys of the configuration as well.
		o.err = d.verify(o.statement, anchor.Keys)
	}

	return o, true
}

func (d *discovery) verify(statement *EntityStatement, keys *jose.JSONWebKeySet) (err error) {
	key := verification{statement, keys}

	if err, ok := d.verified[key]; ok {
		return err
	}

	err = statement.VerifySignature(keys)

	d.verified[key] = err

	return err
}

func (d *discovery) obtain(key statementKey, reserve int, fetch func() (string, error)) (o *obtained, ok bool) {
	if o = d.statements[key]; o == nil {
		o = &obtained{pending: true}

		d.statements[key] = o

		if d.cached && d.r.cache != nil {
			if compact, hit := d.r.cache.Get(d.ctx, key.issuer, key.subject); hit {
				// ASVS v5.0.0-9.2.1: A token is accepted only within its validity time span. A statement of the cache
				// is parsed again and its times are compared with the time of this call.
				if statement, err := d.parse(key, compact, KindEntityStatement); err == nil {
					o.statement, o.source, o.pending, d.hit = statement, sourceCached, false, true
				}
			}
		}
	}

	if !o.pending {
		if o.absent && errors.Is(o.err, ErrTemporarilyUnavailable) {
			d.transient = true
		}

		return o, true
	}

	// ASVS v5.0.0-15.2.2: Demanding functionality is defended against loss of availability. No request is made beyond
	// the maximum of the call.
	if d.halted() || d.r.maxFetches-d.fetches <= reserve {
		return nil, false
	}

	o.pending, o.source = false, sourceFetched

	d.fetches++

	var compact string

	if compact, o.err = fetch(); o.err != nil {
		o.absent = true

		if errors.Is(o.err, ErrTemporarilyUnavailable) {
			d.transient = true
		}

		return o, true
	}

	o.statement, o.err = d.parse(key, compact, KindEntityStatement)

	return o, true
}

func (d *discovery) parse(key statementKey, compact string, kind StatementKind) (statement *EntityStatement, err error) {
	if statement, err = ParseEntityStatement(compact, kind, d.opts); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.3: Tokens are bound to the trusted source of their issuer. A statement is refused unless its
	// 'iss' and 'sub' are exactly the ones which were requested.
	if statement.Issuer != key.issuer || statement.Subject != key.subject {
		return nil, ErrInvalidTrustChain.WithDescription("The Entity Statement does not have the 'iss' and 'sub' Claims which were requested.").WithCause(fmt.Errorf("federation: the Entity Statement of %s about %s was requested", quoteName(key.issuer), quoteName(key.subject)))
	}

	return statement, nil
}

func fetchEndpoint(configuration *EntityStatement) (endpoint string, err error) {
	endpoint, ok := configuration.Metadata[EntityTypeFederationEntity][MetadataFetchEndpoint].(string)
	if !ok {
		return "", ErrInvalidTrustChain.WithDescription("The Entity Configuration of a superior has no 'federation_fetch_endpoint'.")
	}

	// ASVS v5.0.0-1.3.6: Server-side request forgery is prevented by validating untrusted URLs before they are
	// requested. The fetch endpoint which another Entity publishes is an https URL without userinfo, in its canonical
	// form.
	if _, err = parseEndpoint(endpoint, fetchParameters); err != nil {
		return "", ErrInvalidTrustChain.WithDescription("The 'federation_fetch_endpoint' of a superior is not a URL which is requested.").WithCause(withoutCode(err))
	}

	return endpoint, nil
}
