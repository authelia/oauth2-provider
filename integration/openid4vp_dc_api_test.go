// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

import (
	"crypto/x509"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/jwt"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestOpenID4VPDigitalCredentialsAPI(t *testing.T) {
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

	const origin = "https://rp.example"

	for name, newStore := range stores {
		for _, signed := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "Unsigned", true: "Signed"}[signed], func(t *testing.T) {
				verifierPKI := newOpenID4VPTestPKI(t, "rp.example")
				issuerPKI := newOpenID4VPTestPKI(t, "issuer.example")
				holderKey := newOpenID4VPTestKey(t)

				verifier := &openid4vp.Verifier{
					Store: newStore(),
					Config: openid4vp.Config{
						Identity: openid4vpTestIdentity{identity: &openid4vp.ClientIdentity{
							Prefix: openid4vp.PrefixX509Hash,
							Key:    &jose.JSONWebKey{Key: verifierPKI.leafKey, Algorithm: string(jose.ES256), Use: "sig"},
							Chain:  []*x509.Certificate{verifierPKI.leaf, verifierPKI.intermediate},
						}},
						Anchors: openid4vpTestAnchors{issuerPKI.root},
						Policy:  openid4vpTestPolicy{},
						Clock:   openid4vpTestClock{},
						Origins: []string{origin},
					},
				}

				handle, err := verifier.NewDCAPITransaction(t.Context(), &openid4vp.DCAPIParams{
					Query: &dcql.Query{Credentials: []dcql.CredentialQuery{{
						ID:     "pid",
						Format: dcql.FormatSDJWTVC,
						Meta:   map[string]any{"vct_values": []any{"urn:eudi:pid:1"}},
						Claims: []dcql.ClaimsQuery{{Path: claimspath.Pointer{claimspath.Key("given_name")}}},
					}}},
					Origin: origin,
					Signed: signed,
				})
				require.NoError(t, err)

				var request struct {
					Request         string   `json:"request"`
					ClientID        string   `json:"client_id"`
					ExpectedOrigins []string `json:"expected_origins"`
					ResponseMode    string   `json:"response_mode"`
					Nonce           string   `json:"nonce"`
					ClientMetadata  struct {
						JWKS jose.JSONWebKeySet `json:"jwks"`
					} `json:"client_metadata"`
				}

				require.NoError(t, json.Unmarshal(handle.Data, &request))

				if signed {
					require.Equal(t, openid4vp.ProtocolSigned, handle.Protocol)

					chain, err := x5c.ChainFromCompactJWS(request.Request)
					require.NoError(t, err)

					validated, err := x5c.Verify(t.Context(), chain, &x5c.Policy{Anchors: openid4vpTestAnchors{verifierPKI.root}, Clock: openid4vpTestClock{}})
					require.NoError(t, err)

					object, err := jose.ParseSignedCompact(request.Request, []jose.SignatureAlgorithm{jose.ES256})
					require.NoError(t, err)

					payload, err := object.Verify(validated.Leaf.PublicKey)
					require.NoError(t, err)

					require.NoError(t, json.Unmarshal(payload, &request))
					require.True(t, slices.Contains(request.ExpectedOrigins, origin))
				} else {
					require.Equal(t, openid4vp.ProtocolUnsigned, handle.Protocol)
					require.Empty(t, request.ClientID)
					require.Empty(t, request.ExpectedOrigins)
				}

				require.Equal(t, openid4vp.ResponseModeDCAPIJWT, request.ResponseMode)
				require.Len(t, request.ClientMetadata.JWKS.Keys, 1)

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
					Audience:  "origin:" + origin,
					Nonce:     request.Nonce,
					IssuedAt:  openid4vpTestNow,
				})
				require.NoError(t, err)

				plaintext, err := json.Marshal(map[string]any{"vp_token": map[string][]string{"pid": {presentation}}})
				require.NoError(t, err)

				response, err := jwt.EncryptCompactJWK(plaintext, &request.ClientMetadata.JWKS.Keys[0], jose.A256GCM)
				require.NoError(t, err)

				data, err := json.Marshal(map[string]string{"response": response})
				require.NoError(t, err)

				result, err := verifier.CompleteDCAPI(t.Context(), handle.TransactionID, data)
				require.NoError(t, err)
				require.Len(t, result.Presentations["pid"], 1)

				assert.Equal(t, "Erika", result.Presentations["pid"][0].Claims["given_name"])
				assert.NotContains(t, result.Presentations["pid"][0].Claims, "family_name")
				assert.True(t, result.Presentations["pid"][0].HolderBound)
				assert.Equal(t, [][]byte{issuerPKI.leaf.Raw, issuerPKI.intermediate.Raw}, result.Presentations["pid"][0].IssuerCertificates)
			})
		}
	}
}
