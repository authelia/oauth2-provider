// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationtest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/federation"
)

// FetchPath is the path which follows the Entity Identifier of an Entity in its fetch endpoint.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1
const FetchPath = "/federation_fetch"

// DefaultLifetime is the time between the 'iat' Claim and the 'exp' Claim of the Entity Statements of an Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
const DefaultLifetime = time.Hour

// Federation is a set of Entities which one TLS test server serves.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type Federation struct {
	t        testing.TB
	server   *httptest.Server
	sessions tls.ClientSessionCache

	mu       sync.Mutex
	now      time.Time
	entities map[string]*Entity
	handlers map[string]http.Handler
	failures map[string]int
	requests map[string]int
	total    int
}

// Entity is an Entity of a Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
type Entity struct {
	f  *Federation
	id string

	generation  int
	signing     int
	oldest      int
	removed     []string
	signer      *federation.StaticSigner
	superiors   []string
	hints       []string
	hinted      bool
	metadata    federation.Metadata
	policies    map[string]federation.MetadataPolicy
	constraints map[string]*federation.Constraints
	endpoint    string
	lifetime    time.Duration
	extra       map[string]any
}

// New returns a Federation without an Entity, with a server which is closed when the test ends. The time of the
// Federation is the time at which it was made, in whole seconds, and does not advance.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
func New(t testing.TB) (f *Federation) {
	t.Helper()

	f = &Federation{
		t:        t,
		now:      time.Now().Truncate(time.Second),
		entities: map[string]*Entity{},
		handlers: map[string]http.Handler{},
		failures: map[string]int{},
		requests: map[string]int{},
		sessions: tls.NewLRUClientSessionCache(0),
	}

	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))

	t.Cleanup(f.server.Close)

	return f
}

// AddEntity adds the Entity with the Entity Identifier, which is served at the host of the identifier, and returns
// it. Its keys are derived from the identifier. The superiors are the Entity Identifiers of its Immediate Superiors:
// they are the 'authority_hints' Claim of its Entity Configuration, and each of them which is an Entity of the
// Federation, whenever it was added, issues a Subordinate Statement about the Entity and publishes a fetch endpoint.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (f *Federation) AddEntity(id string, superiors ...string) (entity *Entity) {
	f.t.Helper()

	if !federation.IsEntityIdentifier(id) {
		f.t.Fatalf("federationtest: '%s' is not an Entity Identifier", id)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.entities[id]; ok {
		f.t.Fatalf("federationtest: the Entity '%s' was already added", id)
	}

	entity = &Entity{
		f:           f,
		id:          id,
		superiors:   slices.Clone(superiors),
		policies:    map[string]federation.MetadataPolicy{},
		constraints: map[string]*federation.Constraints{},
		lifetime:    DefaultLifetime,
	}

	f.entities[id] = entity

	return entity
}

// Entity returns the Entity with the Entity Identifier, which was added.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func (f *Federation) Entity(id string) (entity *Entity) {
	f.t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	entity, ok := f.entities[id]
	if !ok {
		f.t.Fatalf("federationtest: the Entity '%s' was not added", id)
	}

	return entity
}

// HTTPClient returns a new client which connects to the server of the Federation for every host, over one connection
// where it is able, trusts its certificate, does not retry and has no timeout.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.1
func (f *Federation) HTTPClient() (client *retryablehttp.Client) {
	address := f.server.Listener.Addr().String()

	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12, ClientSessionCache: f.sessions},
	}

	f.t.Cleanup(transport.CloseIdleConnections)

	return &retryablehttp.Client{
		HTTPClient: &http.Client{Transport: &oneHost{transport: transport, address: address}},
		CheckRetry: retryablehttp.DefaultRetryPolicy,
		Backoff:    retryablehttp.DefaultBackoff,
	}
}

// Requests returns the number of requests which the server received for the host, which has the port when the Entity
// Identifier has it. The empty host returns the number of all requests.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-18.1
func (f *Federation) Requests(host string) (requests int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if host == "" {
		return f.total
	}

	return f.requests[host]
}

// Fail makes every request for the host receive the status with an error response as its body. The status 0 serves
// the host again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (f *Federation) Fail(host string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if status == 0 {
		delete(f.failures, host)

		return
	}

	f.failures[host] = status
}

// FailEndpoint makes every request for the URL, which is compared without its query component, receive the status
// with an error response as its body. The status 0 serves the URL again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.9
func (f *Federation) FailEndpoint(location string, status int) {
	f.Fail(location, status)
}

// Handle makes the handler answer every request for the host in place of the Federation, which still counts them. A
// nil handler serves the host again.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.2
func (f *Federation) Handle(host string, handler http.Handler) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if handler == nil {
		delete(f.handlers, host)

		return
	}

	f.handlers[host] = handler
}

// Now returns the time of the Federation, which is the 'iat' Claim of every Entity Statement it signs.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (f *Federation) Now() (now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

// NowUTC returns the time of the Federation in UTC.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (f *Federation) NowUTC() (now time.Time) {
	return f.Now().UTC()
}

// SetNow sets the time of the Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (f *Federation) SetNow(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = now.Truncate(time.Second)
}

// Options returns the options of a validation at the time of the Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.2
func (f *Federation) Options() (opts *federation.Options) {
	return &federation.Options{Clock: f}
}

// ID returns the Entity Identifier of the Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func (e *Entity) ID() (id string) {
	return e.id
}

// SetMetadata sets the 'metadata' Claim of the Entity Configuration of the Entity. An Entity which has a fetch
// endpoint publishes it in the 'federation_entity' metadata unless the metadata has the parameter.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5
func (e *Entity) SetMetadata(metadata federation.Metadata) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.metadata = metadata
}

// SetPolicyFor sets the 'metadata_policy' Claim of the Subordinate Statement which the Entity issues about the
// subordinate.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.1
func (e *Entity) SetPolicyFor(subordinate string, policy federation.MetadataPolicy) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.policies[subordinate] = policy
}

// SetConstraintsFor sets the 'constraints' Claim of the Subordinate Statement which the Entity issues about the
// subordinate.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-6.2
func (e *Entity) SetConstraintsFor(subordinate string, c *federation.Constraints) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.constraints[subordinate] = c
}

// SetAuthorityHints sets the 'authority_hints' Claim of the Entity Configuration of the Entity, which is absent
// without a hint, and does not change which Entities issue a Subordinate Statement about the Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (e *Entity) SetAuthorityHints(hints ...string) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.hints, e.hinted = slices.Clone(hints), true
}

// SetFetchEndpoint sets the 'federation_fetch_endpoint' which the Entity publishes, whether or not it has a
// Subordinate. The Federation does not serve the endpoint unless it is the one the Entity has without this.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-5.1.1
func (e *Entity) SetFetchEndpoint(endpoint string) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.endpoint = endpoint
}

// SetClaim sets a Claim of the Entity Configuration of the Entity, in place of the Claim of that name which the Entity
// has without this, such as 'trust_marks', 'trust_mark_issuers' or 'trust_mark_owners'. A nil value removes the Claim
// which was set.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.2
func (e *Entity) SetClaim(name string, value any) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	if value == nil {
		delete(e.extra, name)

		return
	}

	if e.extra == nil {
		e.extra = map[string]any{}
	}

	e.extra[name] = value
}

// SetLifetime sets the time between the 'iat' Claim and the 'exp' Claim of the Entity Statements which the Entity
// issues.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-3.1.1
func (e *Entity) SetLifetime(lifetime time.Duration) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.lifetime = lifetime
}

// RotateKey replaces the Federation Entity Key of the Entity with the next key which is derived from its Entity
// Identifier. The key it replaces is no longer published.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-11.1
func (e *Entity) RotateKey() {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.generation++

	e.signing, e.oldest = e.generation, e.generation

	e.signer = nil
}

// AddKey publishes the next key which is derived from the Entity Identifier of the Entity beside the keys which are
// published. The Entity signs with the key it signed with before.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-11.2
func (e *Entity) AddKey() {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.generation++

	e.signer = nil
}

// SignWithNewKey makes the Entity sign with the key which AddKey published last. The keys which are published do not
// change.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-11.2
func (e *Entity) SignWithNewKey() {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.signing = e.generation

	e.signer = nil
}

// RemoveOldKeys makes the Entity publish only the key it signs with and the keys which AddKey published after it.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-11.2
func (e *Entity) RemoveOldKeys() {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.oldest = e.signing

	e.signer = nil
}

// RemoveSubordinate makes the Entity answer a request for a Subordinate Statement about the subordinate as one about
// an Entity it does not know, whether or not the subordinate names the Entity as a superior.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.2
func (e *Entity) RemoveSubordinate(subordinate string) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	e.removed = append(e.removed, subordinate)
}

// Signer returns the Federation Entity Keys of the Entity.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-1.2
func (e *Entity) Signer() (signer federation.Signer) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	return e.keys()
}

// TrustAnchor returns the Entity as a Trust Anchor with its public Federation Entity Keys.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
func (e *Entity) TrustAnchor() (anchor federation.TrustAnchor) {
	e.f.t.Helper()

	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	return federation.TrustAnchor{EntityID: e.id, Keys: e.public()}
}

// Configuration returns the Entity Configuration of the Entity at the time of the Federation.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9.2
func (e *Entity) Configuration() (compact string) {
	e.f.t.Helper()

	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	compact, err := e.configuration()
	if err != nil {
		e.f.t.Fatalf("federationtest: %v", err)
	}

	return compact
}

// SubordinateStatement returns the Subordinate Statement which the Entity issues about the subject at the time of the
// Federation, whether or not the Entity is a superior of the subject.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-8.1.2
func (e *Entity) SubordinateStatement(subject string) (compact string) {
	e.f.t.Helper()

	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	compact, err := e.subordinate(subject)
	if err != nil {
		e.f.t.Fatalf("federationtest: %v", err)
	}

	return compact
}

// Chain returns the Trust Chain from the Entity to the anchor through the first superiors which lead to it: the
// Entity Configuration of the Entity, the Subordinate Statements, and the Entity Configuration of the anchor.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-4
func (e *Entity) Chain(anchor string) (raw []string) {
	e.f.t.Helper()

	e.f.mu.Lock()
	defer e.f.mu.Unlock()

	path := e.f.path([]string{e.id}, anchor)
	if path == nil {
		e.f.t.Fatalf("federationtest: the Entity '%s' has no path to '%s'", e.id, anchor)
	}

	compact, err := e.configuration()
	if err != nil {
		e.f.t.Fatalf("federationtest: %v", err)
	}

	raw = append(raw, compact)

	for i := 1; i < len(path); i++ {
		if compact, err = e.f.entities[path[i]].subordinate(path[i-1]); err != nil {
			e.f.t.Fatalf("federationtest: %v", err)
		}

		raw = append(raw, compact)
	}

	if len(path) == 1 {
		return raw
	}

	if compact, err = e.f.entities[anchor].configuration(); err != nil {
		e.f.t.Fatalf("federationtest: %v", err)
	}

	return append(raw, compact)
}

func (f *Federation) path(path []string, anchor string) (found []string) {
	last := path[len(path)-1]

	if last == anchor {
		return path
	}

	for _, superior := range f.entities[last].superiors {
		if _, ok := f.entities[superior]; !ok || slices.Contains(path, superior) {
			continue
		}

		if found = f.path(append(slices.Clone(path), superior), anchor); found != nil {
			return found
		}
	}

	return nil
}

func (f *Federation) serve(rw http.ResponseWriter, r *http.Request) {
	f.mu.Lock()

	f.total++
	f.requests[r.Host]++

	status, handler := f.failures[r.Host], f.handlers[r.Host]

	if endpoint := f.failures["https://"+r.Host+r.URL.EscapedPath()]; endpoint != 0 {
		status = endpoint
	}

	f.mu.Unlock()

	switch {
	case status != 0:
		writeError(rw, status, "temporarily_unavailable")
	case handler != nil:
		handler.ServeHTTP(rw, r)
	case r.Method != http.MethodGet:
		writeError(rw, http.StatusMethodNotAllowed, "invalid_request")
	default:
		f.statement(rw, r)
	}
}

func (f *Federation) statement(rw http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var (
		compact string
		err     error
	)

	location := "https://" + r.Host + r.URL.EscapedPath()

	for _, id := range slices.Sorted(maps.Keys(f.entities)) {
		entity := f.entities[id]

		switch location {
		case entity.base() + federation.WellKnownPath:
			compact, err = entity.configuration()
		case entity.base() + FetchPath:
			subject := r.URL.Query().Get("sub")

			if subordinate, ok := f.entities[subject]; !ok || !slices.Contains(subordinate.superiors, id) || slices.Contains(entity.removed, subject) {
				writeError(rw, http.StatusNotFound, "not_found")

				return
			}

			compact, err = entity.subordinate(subject)
		default:
			continue
		}

		if err != nil {
			f.t.Errorf("federationtest: %v", err)

			writeError(rw, http.StatusInternalServerError, "server_error")

			return
		}

		rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

		_, _ = rw.Write([]byte(compact)) //nolint:gosec // G705: the body is a signed JWT which is served with its own content type.

		return
	}

	writeError(rw, http.StatusNotFound, "not_found")
}

type oneHost struct {
	transport *http.Transport
	address   string
}

func (h *oneHost) RoundTrip(r *http.Request) (response *http.Response, err error) {
	if r.URL == nil || r.URL.Scheme != "https" {
		return h.transport.RoundTrip(r)
	}

	served := r.Clone(r.Context())

	if served.Host == "" {
		served.Host = r.URL.Host
	}

	served.URL.Host = h.address

	if response, err = h.transport.RoundTrip(served); err != nil {
		return nil, err
	}

	response.Request = r

	return response, nil
}

func writeError(rw http.ResponseWriter, status int, code string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)

	_, _ = fmt.Fprintf(rw, `{"error":%q,"error_description":"The request could not be served."}`, code)
}

func (e *Entity) keys() (signer *federation.StaticSigner) {
	if e.signer != nil {
		return e.signer
	}

	key := func(generation int) jose.JSONWebKey {
		seed := sha256.Sum256(fmt.Appendf(nil, "federationtest %d %s", generation, e.id))

		return jose.JSONWebKey{Key: ed25519.NewKeyFromSeed(seed[:])}
	}

	var published []jose.JSONWebKey

	for generation := e.oldest; generation <= e.generation; generation++ {
		if generation != e.signing {
			published = append(published, key(generation))
		}
	}

	signer, err := federation.NewStaticSigner(key(e.signing), published...)
	if err != nil {
		e.f.t.Fatalf("federationtest: the key of '%s' could not be used: %v", e.id, err)
	}

	e.signer = signer

	return signer
}

func (e *Entity) base() (base string) {
	return strings.TrimSuffix(e.id, "/")
}

func (e *Entity) public() (keys *jose.JSONWebKeySet) {
	keys, err := e.keys().PublicKeys(context.Background())
	if err != nil {
		e.f.t.Errorf("federationtest: the keys of '%s' could not be read: %v", e.id, err)
	}

	return keys
}

func (e *Entity) superior() (superior bool) {
	for _, other := range e.f.entities {
		if slices.Contains(other.superiors, e.id) {
			return true
		}
	}

	return false
}

func (e *Entity) claims(subject string) (claims map[string]any) {
	now := e.f.now

	return map[string]any{
		"iss": e.id,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(e.lifetime).Unix(),
	}
}

func (e *Entity) configuration() (compact string, err error) {
	claims := e.claims(e.id)

	claims["jwks"] = e.public()

	hints := e.superiors

	if e.hinted {
		hints = e.hints
	}

	if len(hints) != 0 {
		claims["authority_hints"] = hints
	}

	metadata := federation.Metadata{}

	for entityType, parameters := range e.metadata {
		metadata[entityType] = maps.Clone(parameters)
	}

	endpoint := e.endpoint

	if endpoint == "" && e.superior() {
		endpoint = e.base() + FetchPath
	}

	if endpoint != "" {
		if metadata[federation.EntityTypeFederationEntity] == nil {
			metadata[federation.EntityTypeFederationEntity] = map[string]any{}
		}

		if _, ok := metadata[federation.EntityTypeFederationEntity][federation.MetadataFetchEndpoint]; !ok {
			metadata[federation.EntityTypeFederationEntity][federation.MetadataFetchEndpoint] = endpoint
		}
	}

	if len(metadata) != 0 {
		claims["metadata"] = metadata
	}

	maps.Copy(claims, e.extra)

	return federation.Sign(context.Background(), e.keys(), federation.TypeEntityStatement, claims, nil)
}

func (e *Entity) subordinate(subject string) (compact string, err error) {
	subordinate, ok := e.f.entities[subject]
	if !ok {
		return "", fmt.Errorf("the Entity '%s' was not added", subject)
	}

	claims := e.claims(subject)

	claims["jwks"] = subordinate.public()

	if policy, ok := e.policies[subject]; ok {
		claims["metadata_policy"] = policy
	}

	if c := e.constraints[subject]; c != nil {
		claims["constraints"] = c
	}

	return federation.Sign(context.Background(), e.keys(), federation.TypeEntityStatement, claims, nil)
}
