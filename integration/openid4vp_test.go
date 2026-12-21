// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestOpenID4VPSameDevice(t *testing.T) {
	stores := map[string]func() openid4vp.Storage{
		"MemoryStore": func() openid4vp.Storage {
			store := storage.NewMemoryStore()
			store.Clock = func() time.Time { return openid4vpTestNow }

			return store
		},
		"HydratingMemoryStore": func() openid4vp.Storage {
			store := storage.NewHydratingMemoryStore()
			store.Clock = func() time.Time { return openid4vpTestNow }

			return store
		},
	}

	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			verifierPKI := newOpenID4VPTestPKI(t, "rp.example")
			issuerPKI := newOpenID4VPTestPKI(t, "issuer.example")
			holderKey := newOpenID4VPTestKey(t)

			verifier := &openid4vp.Verifier{Store: newStore()}

			requestServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = verifier.HandleRequestObject(w, r)
			}))
			t.Cleanup(requestServer.Close)

			responseServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = verifier.HandleResponse(w, r)
			}))
			t.Cleanup(responseServer.Close)

			verifier.Config = openid4vp.Config{
				Identity: openid4vpTestIdentity{identity: &openid4vp.ClientIdentity{
					Prefix: openid4vp.PrefixX509Hash,
					Key:    &jose.JSONWebKey{Key: verifierPKI.leafKey, Algorithm: string(jose.ES256), Use: "sig"},
					Chain:  []*x509.Certificate{verifierPKI.leaf, verifierPKI.intermediate},
				}},
				Anchors:     openid4vpTestAnchors{issuerPKI.root},
				Policy:      openid4vpTestPolicy{},
				Clock:       openid4vpTestClock{},
				RequestURI:  requestServer.URL + "/request",
				ResponseURI: responseServer.URL + "/response",
			}

			handle, err := verifier.NewTransaction(t.Context(), &openid4vp.TransactionParams{
				Query: &dcql.Query{Credentials: []dcql.CredentialQuery{{
					ID:     "pid",
					Format: dcql.FormatSDJWTVC,
					Meta:   map[string]any{"vct_values": []any{"urn:eudi:pid:1"}},
					Claims: []dcql.ClaimsQuery{{Path: claimspath.Pointer{claimspath.Key("given_name")}}},
				}}},
				RedirectURI: "https://rp.example/cb",
			})
			require.NoError(t, err)

			link, err := url.Parse(handle.AuthorizationURI)
			require.NoError(t, err)
			require.Equal(t, "post", link.Query().Get("request_uri_method"))

			requestObject := postOpenID4VPForm(t, requestServer.Client(), link.Query().Get("request_uri"), url.Values{"wallet_nonce": {"wallet-nonce-1"}})

			chain, err := x5c.ChainFromCompactJWS(requestObject)
			require.NoError(t, err)

			validated, err := x5c.Verify(t.Context(), chain, &x5c.Policy{Anchors: openid4vpTestAnchors{verifierPKI.root}, Clock: openid4vpTestClock{}})
			require.NoError(t, err)

			signed, err := jose.ParseSignedCompact(requestObject, []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)

			payload, err := signed.Verify(validated.Leaf.PublicKey)
			require.NoError(t, err)

			var claims struct {
				ClientID       string `json:"client_id"`
				Nonce          string `json:"nonce"`
				State          string `json:"state"`
				ResponseURI    string `json:"response_uri"`
				WalletNonce    string `json:"wallet_nonce"`
				ClientMetadata struct {
					JWKS jose.JSONWebKeySet `json:"jwks"`
				} `json:"client_metadata"`
			}

			require.NoError(t, json.Unmarshal(payload, &claims))
			require.Len(t, claims.ClientMetadata.JWKS.Keys, 1)

			digest := sha256.Sum256(validated.Leaf.Raw)

			issued, err := sdjwtvc.Issue(t.Context(), openid4vpTestIssuer{pki: issuerPKI}, &sdjwtvc.Credential{
				Type:        "urn:eudi:pid:1",
				Claims:      map[string]any{"given_name": "Erika", "family_name": "Mustermann"},
				Disclosable: []claimspath.Pointer{{claimspath.Key("given_name")}, {claimspath.Key("family_name")}},
				HolderKey:   &jose.JSONWebKey{Key: holderKey.Public(), Algorithm: string(jose.ES256)},
				Clock:       openid4vpTestClock{},
			})
			require.NoError(t, err)

			var selected []*sdjwt.Disclosure

			for _, disclosure := range issued.Disclosures {
				if disclosure.Name == "given_name" {
					selected = append(selected, disclosure)
				}
			}

			presentation, err := issued.Present(selected, &sdjwt.KeyBindingOptions{
				Key:       holderKey,
				Algorithm: jose.ES256,
				Audience:  claims.ClientID,
				Nonce:     claims.Nonce,
				IssuedAt:  openid4vpTestNow,
			})
			require.NoError(t, err)

			plaintext, err := json.Marshal(map[string]any{"vp_token": map[string][]string{"pid": {presentation}}, "state": claims.State})
			require.NoError(t, err)

			response, err := jwt.EncryptCompactJWK(plaintext, &claims.ClientMetadata.JWKS.Keys[0], jose.A256GCM)
			require.NoError(t, err)

			var answer struct {
				RedirectURI string `json:"redirect_uri"`
			}

			require.NoError(t, json.Unmarshal([]byte(postOpenID4VPForm(t, responseServer.Client(), claims.ResponseURI, url.Values{"response": {response}})), &answer))

			redirect, err := url.Parse(answer.RedirectURI)
			require.NoError(t, err)

			result, err := verifier.Complete(t.Context(), handle.TransactionID, redirect.Query().Get("response_code"))
			require.NoError(t, err)
			require.Len(t, result.Presentations["pid"], 1)

			assert.Equal(t, link.Query().Get("client_id"), claims.ClientID)
			assert.Equal(t, "x509_hash:"+base64.RawURLEncoding.EncodeToString(digest[:]), claims.ClientID)
			assert.Equal(t, "wallet-nonce-1", claims.WalletNonce)
			assert.Equal(t, responseServer.URL+"/response", claims.ResponseURI)
			assert.Equal(t, "https", redirect.Scheme)
			assert.Equal(t, "rp.example", redirect.Host)
			assert.Equal(t, "/cb", redirect.Path)
			assert.Equal(t, "Erika", result.Presentations["pid"][0].Claims["given_name"])
			assert.NotContains(t, result.Presentations["pid"][0].Claims, "family_name")
			assert.Equal(t, [][]byte{issuerPKI.leaf.Raw, issuerPKI.intermediate.Raw}, result.Presentations["pid"][0].IssuerCertificates)
		})
	}
}

type openid4vpTestClock struct{}

func (openid4vpTestClock) Now() time.Time {
	return openid4vpTestNow
}

func (openid4vpTestClock) NowUTC() time.Time {
	return openid4vpTestNow
}

func (c openid4vpTestClock) GetClock(_ context.Context) clock.Clock {
	return c
}

type openid4vpTestIdentity struct {
	identity *openid4vp.ClientIdentity
}

func (p openid4vpTestIdentity) GetVerifierIdentity(_ context.Context) (*openid4vp.ClientIdentity, error) {
	return p.identity, nil
}

type openid4vpTestAnchors []*x509.Certificate

func (a openid4vpTestAnchors) GetTrustAnchors(_ context.Context, _ *x5c.AnchorRequest) ([]*x509.Certificate, error) {
	return slices.Clone(a), nil
}

type openid4vpTestPolicy struct{}

func (openid4vpTestPolicy) CheckPresentation(_ context.Context, _ *openid4vp.Transaction, _ *openid4vp.Presentation) error {
	return nil
}

type openid4vpTestIssuer struct {
	pki *openid4vpTestPKI
}

func (i openid4vpTestIssuer) GetCredentialSigningKey(_ context.Context, _ string) (any, jose.SignatureAlgorithm, []*x509.Certificate, error) {
	return i.pki.leafKey, jose.ES256, []*x509.Certificate{i.pki.leaf, i.pki.intermediate}, nil
}

type openid4vpTestPKI struct {
	root         *x509.Certificate
	intermediate *x509.Certificate
	leaf         *x509.Certificate
	leafKey      *ecdsa.PrivateKey
}

func newOpenID4VPTestPKI(t *testing.T, dnsName string) *openid4vpTestPKI {
	t.Helper()

	rootKey, intermediateKey, leafKey := newOpenID4VPTestKey(t), newOpenID4VPTestKey(t), newOpenID4VPTestKey(t)

	root := newOpenID4VPTestCertificate(t, rootKey, "Root", "", true, nil, nil)
	intermediate := newOpenID4VPTestCertificate(t, intermediateKey, "Intermediate", "", true, root, rootKey)
	leaf := newOpenID4VPTestCertificate(t, leafKey, dnsName, dnsName, false, intermediate, intermediateKey)

	return &openid4vpTestPKI{root: root, intermediate: intermediate, leaf: leaf, leafKey: leafKey}
}

func newOpenID4VPTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func newOpenID4VPTestCertificate(t *testing.T, key crypto.Signer, name, dnsName string, ca bool, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             openid4vpTestNow.Add(-time.Hour),
		NotAfter:              openid4vpTestNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}

	if dnsName != "" {
		template.DNSNames = []string{dnsName}
	}

	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}

	if parent == nil {
		parent, parentKey = template, key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

func postOpenID4VPForm(t *testing.T, client *http.Client, target string, values url.Values) string {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(values.Encode()))
	require.NoError(t, err)

	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := client.Do(request)
	require.NoError(t, err)

	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode, string(body))
	require.Equal(t, "no-store", response.Header.Get("Cache-Control"))

	return string(body)
}
