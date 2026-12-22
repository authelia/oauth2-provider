// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package federationclient_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"golang.org/x/oauth2"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/addressguard"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/entity"
	"authelia.com/provider/oauth2/federationclient"
)

const (
	entityID = "https://rp.example"
	superior = "https://im.example"
	callback = entityID + "/callback"
)

// Example_automaticRegistration is a Relying Party which an OpenID Provider registers when it gets the first request.
func Example_automaticRegistration() {
	var (
		signer federation.Signer      // The Federation Entity Keys, such as of federation.NewStaticSigner.
		key    *jose.JSONWebKey       // The protocol key, which is another one.
		anchor federation.TrustAnchor // From the operator of the federation, with its keys.
		verify verifyIDToken          // From the OpenID Connect library of the application.
	)

	outbound, err := newOutbound()
	if err != nil {
		log.Fatal(err)
	}

	rp, err := newRelyingParty(signer, key, anchor, verify, outbound, &federation.Options{ClockSkew: 5 * time.Second}, "automatic")
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc(federation.WellKnownPath, rp.entity.ServeEntityConfiguration)

	// The login endpoint of the application calls signIn and redirects the user, and its callback endpoint calls signedIn.
	location, pending, err := rp.signIn(context.Background(), "https://op.example")
	if err != nil {
		log.Fatal(err)
	}

	log.Print(location, pending.state)
}

// verifyIDToken checks the signature of the ID Token with the JWK Set, and that its 'iss' is the issuer, its 'aud' the
// Client ID, its 'nonce' the nonce and its 'exp' later than now.
type verifyIDToken func(idToken string, jwks []byte, issuer, clientID, nonce string) (err error)

type relyingParty struct {
	entity   *entity.Entity
	client   *federationclient.Client
	outbound *http.Client
	verify   verifyIDToken
	jwks     *jose.JSONWebKeySet
}

// login is what the application keeps for one request, by its state and bound to the browser of the user.
type login struct {
	provider, clientID, redirectURI, state, nonce, verifier string

	// sendsIssuer is what the provider supported when the request was sent, as its metadata can change until the response.
	sendsIssuer bool
}

// newOutbound returns a client which refuses a special-use address, follows no redirect, and waits for an OpenID
// Provider which resolves the Relying Party before it answers.
func newOutbound() (client *retryablehttp.Client, err error) {
	return addressguard.GuardHTTPClient(&retryablehttp.Client{HTTPClient: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}})
}

func newRelyingParty(signer federation.Signer, key *jose.JSONWebKey, anchor federation.TrustAnchor, verify verifyIDToken, outbound *retryablehttp.Client, opts *federation.Options, registration string) (rp *relyingParty, err error) {
	rp = &relyingParty{verify: verify, outbound: outbound.HTTPClient, jwks: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}}}

	// What the Relying Party publishes. After a change of its metadata or keys the application calls Refresh.
	rp.entity, err = entity.New(entity.Config{
		EntityID:       entityID,
		Signer:         signer,
		AuthorityHints: func(context.Context) ([]string, error) { return []string{superior}, nil },
		Metadata: func(context.Context) (federation.Metadata, error) {
			return federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {
				"client_registration_types":  []string{registration},
				"redirect_uris":              []string{callback},
				"response_types":             []string{"code"},
				"grant_types":                []string{"authorization_code"},
				"token_endpoint_auth_method": "private_key_jwt",
				"jwks":                       rp.jwks,
			}}, nil
		},
		Options: opts,
	})
	if err != nil {
		return nil, err
	}

	chains, err := federation.NewChainResolver(federation.ChainResolverConfig{
		Fetcher:      &federation.HTTPFetcher{Client: outbound},
		TrustAnchors: []federation.TrustAnchor{anchor},
		Options:      opts,
	})
	if err != nil {
		return nil, err
	}

	rp.client, err = federationclient.New(federationclient.Config{
		EntityID:     entityID,
		Signer:       signer,
		ProtocolKeys: func(context.Context, federationclient.ProtocolKeyRequest) (*jose.JSONWebKey, error) { return key, nil },
		Chains:       chains,
		HTTPClient:   outbound,
		Storage:      federationclient.NewMemoryStorage(),
		OnError:      func(_ context.Context, err error) { log.Print(err) },
	})

	return rp, err
}

// signIn returns where the browser of the user is sent. The application decided before that it accepts the id.
func (rp *relyingParty) signIn(ctx context.Context, id string) (location string, pending *login, err error) {
	provider, err := rp.client.Provider(ctx, id)
	if err != nil {
		return "", nil, err
	}

	// Each OpenID Provider has the same redirect URI, so that only the 'iss' parameter tells which one answered.
	if !sendsIssuer(provider) {
		return "", nil, errors.New("the provider does not support the 'iss' response parameter")
	}

	return rp.authorize(ctx, provider, nil, callback)
}

// authorize pushes the Authentication Request. The registration is nil with Automatic Registration.
func (rp *relyingParty) authorize(ctx context.Context, provider *federationclient.Provider, registration *federationclient.Registration, redirectURI string) (location string, pending *login, err error) {
	opts := federationclient.RequestObjectOptions{Registration: registration}
	pending = &login{provider: provider.EntityID, clientID: entityID, redirectURI: redirectURI, state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(), sendsIssuer: sendsIssuer(provider)}

	if registration != nil {
		pending.clientID = registration.ClientID
	} else if opts.TrustChain, err = rp.client.TrustChain(ctx, provider.TrustAnchor); err != nil {
		// The Trust Chain is optional: without it the provider resolves the Relying Party by itself.
		log.Print(err)
	}

	opts.Claims = map[string]any{
		"response_type":         "code",
		"scope":                 "openid",
		"redirect_uri":          redirectURI,
		"state":                 pending.state,
		"nonce":                 pending.nonce,
		"code_challenge":        oauth2.S256ChallengeFromVerifier(pending.verifier),
		"code_challenge_method": "S256",
	}

	request, err := rp.client.RequestObject(ctx, provider, opts)
	if err != nil {
		return "", nil, err
	}

	// RFC 9126 Section 2.2: the response has the status code 201 and the 'request_uri'.
	pushed, err := rp.send(ctx, provider, registration, "pushed_authorization_request_endpoint", http.StatusCreated, url.Values{"request": {request}})

	switch {
	case err != nil:
		return "", nil, err
	case pushed.RequestURI == "":
		return "", nil, errors.New("the provider returned no 'request_uri'")
	}

	endpoint, _ := provider.Metadata["authorization_endpoint"].(string)

	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return "", nil, errors.New("the provider has no valid 'authorization_endpoint'")
	}

	query := u.Query()
	query.Set("client_id", pending.clientID)
	query.Set("request_uri", pushed.RequestURI)
	u.RawQuery = query.Encode()

	return u.String(), pending, nil
}

// signedIn returns the ID Token. The response is the query of the callback endpoint, whose state found the pending
// login, which is used once.
func (rp *relyingParty) signedIn(ctx context.Context, pending *login, response url.Values) (idToken string, err error) {
	if err = pending.check(response); err != nil {
		return "", err
	}

	provider, err := rp.client.Provider(ctx, pending.provider)
	if err != nil {
		return "", err
	}

	return rp.exchange(ctx, provider, nil, pending, response)
}

// check refuses a response which has no code for the provider. It is called before everything else.
func (pending *login) check(response url.Values) (err error) {
	// Another OpenID Provider may have sent the response.
	if (response.Has("iss") || pending.sendsIssuer) && response.Get("iss") != pending.provider {
		return errors.New("the response is not that of the provider which was asked")
	}

	// Anyone can send the user here with an error: nothing is registered or resolved again for it.
	if code := response.Get("error"); code != "" {
		return fmt.Errorf("the provider refused the request: %q", code)
	}

	// RFC 6749 Section 4.1.2.
	if response.Get("code") == "" {
		return errors.New("the response has no code")
	}

	return nil
}

// exchange gets the ID Token for the code of a response which check accepted.
func (rp *relyingParty) exchange(ctx context.Context, provider *federationclient.Provider, registration *federationclient.Registration, pending *login, response url.Values) (idToken string, err error) {
	tokens, err := rp.send(ctx, provider, registration, "token_endpoint", http.StatusOK, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {response.Get("code")},
		"redirect_uri":  {pending.redirectURI},
		"code_verifier": {pending.verifier},
	})

	switch {
	case err != nil:
		return "", err
	case tokens.IDToken == "":
		return "", errors.New("the provider returned no 'id_token'")
	}

	jwks, err := rp.keys(ctx, provider)
	if err != nil {
		return "", err
	}

	return tokens.IDToken, rp.verify(tokens.IDToken, jwks, pending.provider, pending.clientID, pending.nonce)
}

func sendsIssuer(provider *federationclient.Provider) (sends bool) {
	sends, _ = provider.Metadata["authorization_response_iss_parameter_supported"].(bool)

	return sends
}

// keys returns the JWK Set which signs the ID Tokens. An application keeps it, and requests it again for a new 'kid'.
func (rp *relyingParty) keys(ctx context.Context, provider *federationclient.Provider) (jwks []byte, err error) {
	if embedded, ok := provider.Metadata["jwks"]; ok {
		return json.Marshal(embedded)
	}

	status, jwks, err := rp.do(ctx, http.MethodGet, provider, "jwks_uri", nil)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("the provider answered with the status code %d", status)
	}

	return jwks, err
}

type answer struct {
	RequestURI string `json:"request_uri"`
	IDToken    string `json:"id_token"`
	Error      string `json:"error"`
}

var errInvalidClient = errors.New("the provider does not know the client")

// send sends the form to an endpoint of the provider, with client authentication. The expected status code is that of
// its successful response.
func (rp *relyingParty) send(ctx context.Context, provider *federationclient.Provider, registration *federationclient.Registration, endpoint string, expected int, form url.Values) (response *answer, err error) {
	assertion, err := rp.client.ClientAssertion(ctx, provider, federationclient.ClientAssertionOptions{Registration: registration})
	if err != nil {
		return nil, err
	}

	form = maps.Clone(form)
	form.Set("client_id", entityID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)

	if registration != nil {
		form.Set("client_id", registration.ClientID)
	}

	status, body, err := rp.do(ctx, http.MethodPost, provider, endpoint, form)
	if err != nil {
		return nil, err
	}

	response = &answer{}

	switch err = json.Unmarshal(body, response); {
	// RFC 6749 Section 5.2: the error is that of a response with the status code 400 or 401.
	case err == nil && response.Error == "invalid_client" && (status == http.StatusBadRequest || status == http.StatusUnauthorized):
		return nil, errInvalidClient
	case err != nil, status != expected, response.Error != "":
		return nil, fmt.Errorf("the provider answered with the status code %d and the error %q", status, response.Error)
	}

	return response, nil
}

// do makes a request to a URL which the provider chose: only with https, the guarded client and no redirect.
func (rp *relyingParty) do(ctx context.Context, method string, provider *federationclient.Provider, parameter string, form url.Values) (status int, body []byte, err error) {
	location, _ := provider.Metadata[parameter].(string)

	if !strings.HasPrefix(location, "https://") {
		return 0, nil, fmt.Errorf("the provider has no valid '%s'", parameter)
	}

	request, err := http.NewRequestWithContext(ctx, method, location, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}

	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	response, err := rp.outbound.Do(request)
	if err != nil {
		return 0, nil, err
	}

	defer response.Body.Close()

	body, err = io.ReadAll(io.LimitReader(response.Body, 1<<20))

	return response.StatusCode, body, err
}
