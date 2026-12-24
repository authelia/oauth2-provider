// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2/openid4vp"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/statuslist"
	"authelia.com/provider/oauth2/token/x5c"
)

func TestValidateVPToken(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			policy := &recordingPolicy{}
			fixture := newTokenFixture(t, store, func(config *openid4vp.Config) { config.Policy = policy }, newPIDQuery())

			presentation := fixture.Wallet.PresentPID(t, fixture.Transaction)

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

			require.NoError(t, err)
			require.Len(t, outcome.Presentations["pid"], 1)
			require.Len(t, policy.credentials, 1)

			accepted := outcome.Presentations["pid"][0]

			assert.Empty(t, outcome.Discarded)
			assert.Empty(t, outcome.Rejected)
			assert.Equal(t, "pid", accepted.QueryID)
			assert.Equal(t, dcql.FormatSDJWTVC, accepted.Format)
			assert.Equal(t, testPIDType, accepted.Type)
			assert.True(t, accepted.HolderBound)
			assert.Equal(t, sdjwtvc.MechanismX5C, accepted.IssuerMechanism)
			assert.Equal(t, [][]byte{fixture.Wallet.Issuer.Leaf.Raw, fixture.Wallet.Issuer.Intermediate.Raw}, accepted.IssuerCertificates)
			assert.Equal(t, "Erika", accepted.Claims["given_name"])
			assert.Equal(t, map[string]any{"country": "DE", "locality": "Berlin"}, accepted.Claims["address"])
			require.NotNil(t, accepted.HolderKey)
			assert.True(t, accepted.HolderKey.IsPublic())
			assert.Equal(t, -1, accepted.Match.ClaimSet)
			assert.Empty(t, accepted.Unrequested)
			assert.Nil(t, accepted.Credential)
			assert.NotNil(t, policy.credentials[0])
			assert.Equal(t, fixture.Transaction.ClientID, policy.credentials[0].KeyBinding["aud"])
			assert.Equal(t, fixture.Transaction.Nonce, policy.credentials[0].KeyBinding["nonce"])
			assert.True(t, strings.HasPrefix(fixture.Transaction.ClientID, "x509_hash:"))
			assert.False(t, accepted.IssuerBound)
			require.Len(t, policy.transactions, 1)
			assert.Nil(t, policy.transactions[0].DecryptionKey)
			assert.Equal(t, fixture.Transaction.State, policy.transactions[0].State)
			assert.Equal(t, fixture.Transaction.Nonce, policy.transactions[0].Nonce)
			assert.NotNil(t, fixture.Transaction.DecryptionKey)
		})
	}
}

func TestValidateVPToken_IssuerBound(t *testing.T) {
	testCases := []struct {
		name      string
		issuer    string
		config    func(config *openid4vp.Config, wallet *testWallet)
		mechanism string
		expected  bool
	}{
		{"ShouldNotBindX5CWithoutBinder", "https://issuer.example", nil, sdjwtvc.MechanismX5C, false},
		{"ShouldBindX5CWithBinder", "https://issuer.example", func(config *openid4vp.Config, _ *testWallet) { config.Binder = testBinder{} }, sdjwtvc.MechanismX5C, true},
		{"ShouldNotBindWithoutIssuer", "", func(config *openid4vp.Config, _ *testWallet) { config.Binder = testBinder{} }, sdjwtvc.MechanismX5C, false},
		{"ShouldNotBindResolverWithoutBinder", "https://issuer.example", func(config *openid4vp.Config, wallet *testWallet) {
			config.Resolver = testResolver{key: wallet.Issuer.LeafKey.Public()}
			config.Credential.UseResolver = func(_, _ map[string]any) bool { return true }
		}, "metadata", false},
		{"ShouldBindResolverWithBinder", "https://issuer.example", func(config *openid4vp.Config, wallet *testWallet) {
			config.Resolver = testResolver{key: wallet.Issuer.LeafKey.Public()}
			config.Credential.UseResolver = func(_, _ map[string]any) bool { return true }
			config.Binder = testBinder{}
		}, "metadata", true},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newTokenFixtureWithWallet(t, store, func(config *openid4vp.Config, wallet *testWallet) {
						if tc.config != nil {
							tc.config(config, wallet)
						}
					}, newPIDQuery())

					credential := fixture.Wallet.PID()

					if tc.issuer != "" {
						credential.Claims["iss"] = tc.issuer
					}

					presentation := fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

					require.NoError(t, err)
					require.Len(t, outcome.Presentations["pid"], 1)

					accepted := outcome.Presentations["pid"][0]

					assert.Equal(t, tc.issuer, accepted.ClaimedIssuer)
					assert.Equal(t, tc.mechanism, accepted.IssuerMechanism)
					assert.Equal(t, tc.expected, accepted.IssuerBound)
				})
			}
		})
	}
}

func TestValidateVPToken_Format(t *testing.T) {
	seventeen := make([]string, 17)

	for i := range seventeen {
		seventeen[i] = `"a"`
	}

	testCases := []struct {
		name  string
		token string
	}{
		{"NotAnObject", `["a"]`},
		{"String", `"a"`},
		{"Invalid", `{"pid":`},
		{"TrailingData", `{"pid":["a"]} {}`},
		{"UnknownQueryID", `{"zzunknown":["a"]}`},
		{"NotAnArray", `{"pid":"a"}`},
		{"EmptyArray", `{"pid":[]}`},
		{"NotAString", `{"pid":[1]}`},
		{"ObjectElement", `{"pid":[{"a":"b"}]}`},
		{"TwoWithoutMultiple", `{"pid":["a","b"]}`},
		{"RepeatedKeyWithEscape", `{"pid":["a"],"\u0070id":["a"]}`},
		{"InvalidUTF8", "{\"pid\":[\"\xff\"]}"},
		{"UnpairedSurrogate", `{"pid":["\ud800"]}`},
		{"TooMany", `{"many":[` + strings.Join(seventeen, ",") + `]}`},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					query := newPIDQuery()
					query.Credentials = append(query.Credentials, dcql.CredentialQuery{ID: "many", Format: dcql.FormatSDJWTVC, Multiple: true, Meta: map[string]any{"vct_values": []any{testPIDType}}})
					query.CredentialSets = []dcql.CredentialSetQuery{{Options: [][]string{{"pid"}, {"many"}}}}

					fixture := newTokenFixture(t, store, nil, query)

					outcome, err := fixture.Verifier.ValidateVPToken(t.Context(), fixture.Transaction, []byte(tc.token))

					require.ErrorIs(t, err, openid4vp.ErrVPTokenFormat)
					require.NotNil(t, outcome)

					assert.Nil(t, outcome.Presentations)
					assert.Equal(t, openid4vp.ErrVPTokenFormat.Error(), outcome.Rejected)
					assert.NotContains(t, err.Error(), "zzunknown")
				})
			}
		})
	}
}

func TestValidateVPToken_DuplicateKey(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newTokenFixture(t, store, nil, newPIDQuery())

			presentation := fixture.Wallet.PresentPID(t, fixture.Transaction)

			_, err := fixture.Verifier.ValidateVPToken(t.Context(), fixture.Transaction, []byte(`{"pid":["a"],"pid":["`+presentation+`"]}`))

			assert.ErrorIs(t, err, openid4vp.ErrVPTokenFormat)
		})
	}
}

func TestValidateVPToken_NonceMismatch(t *testing.T) {
	other := newTestWallet(t)

	present := func(t *testing.T, wallet *testWallet, credential *sdjwtvc.Credential, kb *sdjwt.KeyBindingOptions) string {
		kb.Nonce = "another-nonce"

		return wallet.Present(t, wallet.Issue(t, credential), []string{"given_name", "address", "country"}, kb)
	}

	testCases := []struct {
		name    string
		valid   string
		present func(t *testing.T, fixture *tokenFixture) string
	}{
		{"ShouldRejectAlone", "", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, fixture.Wallet, fixture.Wallet.PID(), fixture.Wallet.KeyBinding(fixture.Transaction))
		}},
		{"ShouldRejectBeforeValid", "after", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, fixture.Wallet, fixture.Wallet.PID(), fixture.Wallet.KeyBinding(fixture.Transaction))
		}},
		{"ShouldRejectAfterValid", "before", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, fixture.Wallet, fixture.Wallet.PID(), fixture.Wallet.KeyBinding(fixture.Transaction))
		}},
		{"ShouldRejectStaleAlone", "", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, fixture.Wallet, fixture.Wallet.PID(), fixture.Wallet.StaleKeyBinding(fixture.Transaction, 6*time.Minute))
		}},
		{"ShouldRejectStaleWithValid", "after", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, fixture.Wallet, fixture.Wallet.PID(), fixture.Wallet.StaleKeyBinding(fixture.Transaction, 6*time.Minute))
		}},
		{"ShouldRejectExpiredCredentialWithValid", "before", func(t *testing.T, fixture *tokenFixture) string {
			credential := fixture.Wallet.PID()
			credential.Claims["exp"] = testNow.Add(-time.Hour).Unix()

			return present(t, fixture.Wallet, credential, fixture.Wallet.KeyBinding(fixture.Transaction))
		}},
		{"ShouldRejectUntrustedIssuerWithValid", "before", func(t *testing.T, fixture *tokenFixture) string {
			return present(t, other, other.PID(), other.KeyBinding(fixture.Transaction))
		}},
		{"ShouldRejectKeyBindingSignatureWithValid", "before", func(t *testing.T, fixture *tokenFixture) string {
			kb := fixture.Wallet.KeyBinding(fixture.Transaction)
			kb.Key = newTestKey(t)

			return present(t, fixture.Wallet, fixture.Wallet.PID(), kb)
		}},
		{"ShouldRejectMissingNonceWithValid", "before", func(t *testing.T, fixture *tokenFixture) string {
			presentation := fixture.Wallet.PresentPID(t, fixture.Transaction)
			index := strings.LastIndex(presentation, "~")
			parts := strings.Split(presentation[index+1:], ".")
			payload := base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"` + fixture.Transaction.ClientID + `"}`))

			return presentation[:index+1] + parts[0] + "." + payload + "." + parts[2]
		}},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					policy := &recordingPolicy{}
					query := newPIDQuery()
					query.Credentials[0].Multiple = true

					fixture := newTokenFixture(t, store, func(config *openid4vp.Config) { config.Policy = policy }, query)

					presentations := []string{tc.present(t, fixture)}

					switch tc.valid {
					case "before":
						presentations = append([]string{fixture.Wallet.PresentPID(t, fixture.Transaction)}, presentations...)
					case "after":
						presentations = append(presentations, fixture.Wallet.PresentPID(t, fixture.Transaction))
					}

					outcome, err := fixture.Validate(t, map[string][]string{"pid": presentations})

					require.ErrorIs(t, err, openid4vp.ErrNonceMismatch)
					require.NotNil(t, outcome)

					assert.Nil(t, outcome.Presentations)
					assert.Equal(t, openid4vp.ErrNonceMismatch.Error(), outcome.Rejected)
					assert.Empty(t, policy.credentials)
				})
			}
		})
	}
}

func TestValidateVPToken_Discards(t *testing.T) {
	other := newTestPKI(t)

	testCases := []struct {
		name    string
		config  func(config *openid4vp.Config, wallet *testWallet)
		query   func(query *dcql.Query)
		present func(t *testing.T, fixture *tokenFixture) string
		reason  error
	}{
		{
			name: "KeyBindingAudience",
			present: func(t *testing.T, fixture *tokenFixture) string {
				kb := fixture.Wallet.KeyBinding(fixture.Transaction)
				kb.Audience = "x509_hash:another-client"

				return fixture.Wallet.Present(t, fixture.Wallet.Issue(t, fixture.Wallet.PID()), []string{"given_name", "address", "country"}, kb)
			},
			reason: sdjwt.ErrKeyBindingInvalid,
		},
		{
			name: "KeyBindingStale",
			present: func(t *testing.T, fixture *tokenFixture) string {
				return fixture.Wallet.Present(t, fixture.Wallet.Issue(t, fixture.Wallet.PID()), []string{"given_name", "address", "country"}, fixture.Wallet.StaleKeyBinding(fixture.Transaction, 6*time.Minute))
			},
			reason: sdjwt.ErrKeyBindingInvalid,
		},
		{
			name: "UnknownAnchor",
			config: func(config *openid4vp.Config, _ *testWallet) {
				config.Anchors = testAnchors{anchors: []*x509.Certificate{other.Root}}
			},
			present: presentPID,
			reason:  x5c.ErrChainInvalid,
		},
		{
			name: "TypeNotRequested",
			present: func(t *testing.T, fixture *tokenFixture) string {
				credential := fixture.Wallet.PID()
				credential.Type = "urn:other:1"

				return fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))
			},
			reason: dcql.ErrTypeMismatch,
		},
		{
			name: "ClaimNotDisclosed",
			present: func(t *testing.T, fixture *tokenFixture) string {
				return fixture.Wallet.PresentPID(t, fixture.Transaction, "given_name")
			},
			reason: dcql.ErrClaimMissing,
		},
		{
			name: "PolicyRefused",
			config: func(config *openid4vp.Config, _ *testWallet) {
				config.Policy = &recordingPolicy{err: errors.New("Erika is refused")}
			},
			present: presentPID,
			reason:  openid4vp.ErrPolicy,
		},
		{
			name: "TooLarge",
			present: func(_ *testing.T, _ *tokenFixture) string {
				return strings.Repeat("a", openid4vp.DefaultMaxPresentationBytes+1)
			},
			reason: openid4vp.ErrPresentationTooLarge,
		},
		{
			name: "AuthorityKeyIdentifier",
			query: func(query *dcql.Query) {
				query.Credentials[0].TrustedAuthorities = []dcql.TrustedAuthoritiesQuery{{Type: dcql.AuthorityTypeAKI, Values: []string{base64.RawURLEncoding.EncodeToString([]byte("another authority"))}}}
			},
			present: presentPID,
			reason:  dcql.ErrAuthorityMismatch,
		},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					query := newPIDQuery()

					if tc.query != nil {
						tc.query(query)
					}

					fixture := newTokenFixtureWithWallet(t, store, func(config *openid4vp.Config, w *testWallet) {
						if tc.config != nil {
							tc.config(config, w)
						}
					}, query)

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {tc.present(t, fixture)}})

					require.ErrorIs(t, err, dcql.ErrNotSatisfied)
					require.NotNil(t, outcome)
					require.Len(t, outcome.Discarded, 1)

					assert.Nil(t, outcome.Presentations)
					assert.Equal(t, dcql.ErrNotSatisfied.Error(), outcome.Rejected)
					assert.Equal(t, "pid", outcome.Discarded[0].QueryID)
					assert.Equal(t, 0, outcome.Discarded[0].Index)
					assert.Contains(t, outcome.Discarded[0].Reason, tc.reason.Error())
					assert.NotContains(t, outcome.Discarded[0].Reason, "Erika")
					assert.NotContains(t, outcome.Discarded[0].Reason, "another")
				})
			}
		})
	}
}

func TestValidateVPToken_OptionalSet(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, badPID := range []bool{false, true} {
				t.Run(map[bool]string{false: "BadLoyalty", true: "BadPID"}[badPID], func(t *testing.T) {
					query := newPIDQuery()
					query.Credentials = append(query.Credentials, dcql.CredentialQuery{ID: "loyalty", Format: dcql.FormatSDJWTVC, Meta: map[string]any{"vct_values": []any{"urn:loyalty:1"}}})
					query.CredentialSets = []dcql.CredentialSetQuery{{Options: [][]string{{"pid"}}}, {Options: [][]string{{"loyalty"}}, Required: new(false)}}

					fixture := newTokenFixture(t, store, nil, query)

					loyalty := fixture.Wallet.PID()
					loyalty.Type = "urn:loyalty:1"

					loyaltyKB := fixture.Wallet.KeyBinding(fixture.Transaction)
					pid := fixture.Wallet.PresentPID(t, fixture.Transaction)

					if badPID {
						pid = fixture.Wallet.PresentPID(t, fixture.Transaction, "given_name")
					} else {
						loyaltyKB.Audience = "x509_hash:another-client"
					}

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {pid}, "loyalty": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, loyalty), nil, loyaltyKB)}})

					require.NotNil(t, outcome)
					require.Len(t, outcome.Discarded, 1)

					if badPID {
						assert.ErrorIs(t, err, dcql.ErrNotSatisfied)
						assert.Equal(t, "pid", outcome.Discarded[0].QueryID)
						assert.Nil(t, outcome.Presentations)

						return
					}

					assert.NoError(t, err)
					assert.Equal(t, "loyalty", outcome.Discarded[0].QueryID)
					assert.Len(t, outcome.Presentations["pid"], 1)
					assert.NotContains(t, outcome.Presentations, "loyalty")
				})
			}
		})
	}
}

func TestValidateVPToken_HolderBindingNotRequired(t *testing.T) {
	testCases := []struct {
		name    string
		allow   bool
		holder  bool
		kb      func(kb *sdjwt.KeyBindingOptions)
		bound   bool
		reason  error
		err     error
		without bool
	}{
		{name: "KeyBinding", holder: true, bound: true},
		{name: "KeyBindingAudience", holder: true, kb: func(kb *sdjwt.KeyBindingOptions) { kb.Audience = "x509_hash:another-client" }, reason: sdjwt.ErrKeyBindingInvalid, err: dcql.ErrNotSatisfied},
		{name: "KeyBindingNonce", holder: true, kb: func(kb *sdjwt.KeyBindingOptions) { kb.Nonce = "another-nonce" }, err: openid4vp.ErrNonceMismatch},
		{name: "HolderKeyWithoutKeyBinding", holder: true, without: true, reason: openid4vp.ErrUnboundPresentation, err: dcql.ErrNotSatisfied},
		{name: "HolderKeyWithoutKeyBindingAllowed", allow: true, holder: true, without: true},
		{name: "NoHolderKey", without: true},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					query := newPIDQuery()
					query.Credentials[0].RequireCryptographicHolderBinding = new(false)

					fixture := newTokenFixture(t, store, func(config *openid4vp.Config) { config.AllowUnboundPresentation = tc.allow }, query)

					credential := fixture.Wallet.PID()

					if !tc.holder {
						credential.HolderKey = nil
					}

					var kb *sdjwt.KeyBindingOptions

					if !tc.without {
						kb = fixture.Wallet.KeyBinding(fixture.Transaction)

						if tc.kb != nil {
							tc.kb(kb)
						}
					}

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, kb)}})

					require.NotNil(t, outcome)

					if tc.err != nil {
						assert.ErrorIs(t, err, tc.err)

						if tc.reason != nil {
							require.Len(t, outcome.Discarded, 1)
							assert.Contains(t, outcome.Discarded[0].Reason, tc.reason.Error())
						}

						return
					}

					require.NoError(t, err)
					require.Len(t, outcome.Presentations["pid"], 1)

					assert.Equal(t, tc.bound, outcome.Presentations["pid"][0].HolderBound)
					assert.Equal(t, tc.bound, outcome.Presentations["pid"][0].HolderKey != nil)
				})
			}
		})
	}
}

func TestValidateVPToken_Multiple(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			query := newPIDQuery()
			query.Credentials[0].Multiple = true

			fixture := newTokenFixture(t, store, nil, query)

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.PresentPID(t, fixture.Transaction), fixture.Wallet.PresentPID(t, fixture.Transaction)}})

			require.NoError(t, err)

			assert.Len(t, outcome.Presentations["pid"], 2)
			assert.Empty(t, outcome.Discarded)
		})
	}
}

func TestValidateVPToken_Unrequested(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newTokenFixture(t, store, nil, newPIDQuery())

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.PresentPID(t, fixture.Transaction, "given_name", "address", "country", "birthdate")}})

			require.NoError(t, err)
			require.Len(t, outcome.Presentations["pid"], 1)

			assert.Equal(t, []claimspath.Pointer{{claimspath.Key("birthdate")}}, outcome.Presentations["pid"][0].Unrequested)
		})
	}
}

func TestValidateVPToken_UnrequestedArrayElement(t *testing.T) {
	testCases := []struct {
		name        string
		path        claimspath.Pointer
		unrequested []claimspath.Pointer
	}{
		{"Index", claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(2)}, []claimspath.Pointer{{claimspath.Key("nationalities"), claimspath.Index(0)}}},
		{"Wildcard", claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Wildcard()}, nil},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					query := newPIDQuery()
					query.Credentials[0].Claims = append(query.Credentials[0].Claims, dcql.ClaimsQuery{Path: tc.path})

					fixture := newTokenFixture(t, store, nil, query)

					credential := fixture.Wallet.PID()
					credential.Claims["nationalities"] = []any{"DE", "FR", "IT"}
					credential.Disclosable = append(credential.Disclosable, claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(0)}, claimspath.Pointer{claimspath.Key("nationalities"), claimspath.Index(2)})
					credential.Decoys = sdjwt.DecoyPolicy{Min: 2, Max: 2}

					issued := fixture.Wallet.Issue(t, credential)

					presentation, err := issued.Present(issued.Disclosures, fixture.Wallet.KeyBinding(fixture.Transaction))
					require.NoError(t, err)

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

					require.NoError(t, err)
					require.Len(t, outcome.Presentations["pid"], 1)

					assert.Equal(t, append([]claimspath.Pointer{{claimspath.Key("birthdate")}, {claimspath.Key("family_name")}}, tc.unrequested...), outcome.Presentations["pid"][0].Unrequested)
				})
			}
		})
	}
}

func TestValidateVPToken_AKAVCTs(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			fixture := newTokenFixture(t, store, nil, newPIDQuery())

			credential := fixture.Wallet.PID()
			credential.Type = "urn:x"
			credential.AlsoKnownAs = []string{testPIDType}

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))}})

			require.NoError(t, err)
			require.Len(t, outcome.Presentations["pid"], 1)

			assert.Equal(t, "urn:x", outcome.Presentations["pid"][0].Type)
			assert.Equal(t, []string{testPIDType}, outcome.Presentations["pid"][0].AlsoKnownAs)
		})
	}
}

func TestValidateVPToken_TrustedAuthorities(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			var wallet *testWallet

			fixture := newTokenFixtureWithWallet(t, store, func(_ *openid4vp.Config, w *testWallet) { wallet = w }, newPIDQuery())

			fixture.Transaction.Query.Credentials[0].TrustedAuthorities = []dcql.TrustedAuthoritiesQuery{{Type: dcql.AuthorityTypeAKI, Values: []string{base64.RawURLEncoding.EncodeToString(wallet.Issuer.Root.SubjectKeyId)}}}

			outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.PresentPID(t, fixture.Transaction)}})

			require.NoError(t, err)

			assert.Len(t, outcome.Presentations["pid"], 1)
		})
	}
}

func TestValidateVPToken_ClaimValues(t *testing.T) {
	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, value := range []string{"1984", "1985"} {
				t.Run(value, func(t *testing.T) {
					query := newPIDQuery()
					query.Credentials[0].Claims = append(query.Credentials[0].Claims, dcql.ClaimsQuery{Path: claimspath.Pointer{claimspath.Key("age_birth_year")}, Values: []any{json.Number(value)}})

					fixture := newTokenFixture(t, store, nil, query)

					credential := fixture.Wallet.PID()
					credential.Claims["age_birth_year"] = 1984

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))}})

					if value == "1985" {
						assert.ErrorIs(t, err, dcql.ErrNotSatisfied)

						return
					}

					require.NoError(t, err)

					assert.Equal(t, json.Number("1984"), outcome.Presentations["pid"][0].Claims["age_birth_year"])
				})
			}
		})
	}
}

func TestValidateVPToken_Status(t *testing.T) {
	errCause := errors.New("lookup https://status.example.com/statuslists/1: unreachable")

	testCases := []struct {
		name    string
		checker *testStatusChecker
		config  func(config *openid4vp.Config)
		reason  error
		value   uint8
		checked bool
	}{
		{name: "ShouldDiscardInvalid", checker: &testStatusChecker{status: 0x01}, reason: sdjwtvc.ErrStatusNotAccepted},
		{name: "ShouldAcceptValid", checker: &testStatusChecker{}, checked: true},
		{name: "ShouldDiscardUnchecked", reason: sdjwtvc.ErrStatusUnchecked},
		{name: "ShouldAcceptUncheckedWithOptIn", config: func(config *openid4vp.Config) { config.Credential.AllowUncheckedStatus = true }},
		{name: "ShouldDiscardUnresolved", checker: &testStatusChecker{err: errCause}, reason: sdjwtvc.ErrStatusUnresolved},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					var checker *testStatusChecker

					if tc.checker != nil {
						checker = &testStatusChecker{status: tc.checker.status, err: tc.checker.err}
					}

					fixture := newTokenFixture(t, store, func(config *openid4vp.Config) {
						if checker != nil {
							config.Status = checker
						}

						if tc.config != nil {
							tc.config(config)
						}
					}, newPIDQuery())

					credential := fixture.Wallet.PID()
					credential.Claims["status"] = map[string]any{"status_list": map[string]any{"idx": 3, "uri": testStatusURI}}

					presentation := fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), []string{"given_name", "address", "country"}, fixture.Wallet.KeyBinding(fixture.Transaction))

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

					if checker != nil {
						require.Len(t, checker.references, 1)
						assert.Equal(t, &statuslist.Reference{URI: testStatusURI, Index: 3}, checker.references[0])
					}

					if tc.reason != nil {
						require.ErrorIs(t, err, dcql.ErrNotSatisfied)
						require.NotNil(t, outcome)
						require.Len(t, outcome.Discarded, 1)
						assert.Nil(t, outcome.Presentations)
						assert.Equal(t, tc.reason.Error(), outcome.Discarded[0].Reason)
						assert.NotContains(t, outcome.Discarded[0].Reason, "status.example.com")

						return
					}

					require.NoError(t, err)
					require.Len(t, outcome.Presentations["pid"], 1)

					accepted := outcome.Presentations["pid"][0]

					assert.Equal(t, tc.checked, accepted.StatusChecked)
					assert.Equal(t, tc.value, accepted.StatusValue)
					assert.Equal(t, map[string]any{"idx": json.Number("3"), "uri": testStatusURI}, accepted.Status["status_list"])
				})
			}
		})
	}
}

func TestValidateVPToken_StatusAfterQuery(t *testing.T) {
	testCases := []struct {
		name     string
		vct      string
		disclose []string
		calls    int
	}{
		{name: "ShouldNotCheckACredentialOfAnotherType", vct: "urn:other:1", disclose: []string{"given_name", "address", "country"}},
		{name: "ShouldNotCheckACredentialMissingAClaim", disclose: []string{"given_name"}},
		{name: "ShouldCheckAMatchingCredential", disclose: []string{"given_name", "address", "country"}, calls: 1},
	}

	for name, store := range testStores() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					checker := &testStatusChecker{}
					policy := &recordingPolicy{}

					fixture := newTokenFixture(t, store, func(config *openid4vp.Config) {
						config.Status = checker
						config.Policy = policy
					}, newPIDQuery())

					credential := fixture.Wallet.PID()
					credential.Claims["status"] = map[string]any{"status_list": map[string]any{"idx": 3, "uri": testStatusURI}}

					if tc.vct != "" {
						credential.Type = tc.vct
					}

					presentation := fixture.Wallet.Present(t, fixture.Wallet.Issue(t, credential), tc.disclose, fixture.Wallet.KeyBinding(fixture.Transaction))

					outcome, err := fixture.Validate(t, map[string][]string{"pid": {presentation}})

					assert.Len(t, checker.references, tc.calls)

					if tc.calls == 0 {
						require.ErrorIs(t, err, dcql.ErrNotSatisfied)
						assert.Empty(t, policy.credentials)

						return
					}

					require.NoError(t, err)
					require.Len(t, policy.credentials, 1)
					assert.True(t, policy.credentials[0].StatusChecked)
					require.Len(t, outcome.Presentations["pid"], 1)
					assert.True(t, outcome.Presentations["pid"][0].StatusChecked)
				})
			}
		})
	}
}

type recordingPolicy struct {
	err          error
	credentials  []*sdjwtvc.VerifiedCredential
	transactions []*openid4vp.Transaction
}

type testStatusChecker struct {
	status     uint8
	err        error
	references []*statuslist.Reference
}

func (c *testStatusChecker) CheckStatus(_ context.Context, reference *statuslist.Reference) (uint8, error) {
	c.references = append(c.references, reference)

	return c.status, c.err
}

type testBinder struct{}

func (testBinder) BindIssuer(_ context.Context, _ *sdjwtvc.IssuerIdentity, _ map[string]any) error {
	return nil
}

type testResolver struct {
	key any
}

func (r testResolver) ResolveIssuerKey(_ context.Context, _, _ map[string]any) (*sdjwtvc.IssuerIdentity, error) {
	return &sdjwtvc.IssuerIdentity{Mechanism: "metadata", Key: r.key}, nil
}

func (p *recordingPolicy) CheckPresentation(_ context.Context, transaction *openid4vp.Transaction, presentation *openid4vp.Presentation) error {
	p.credentials = append(p.credentials, presentation.Credential)
	p.transactions = append(p.transactions, transaction)

	return p.err
}

type tokenFixture struct {
	Wallet      *testWallet
	Verifier    *openid4vp.Verifier
	Transaction *openid4vp.Transaction
}

func newTokenFixture(t *testing.T, store openid4vp.Storage, mutateConfig func(config *openid4vp.Config), query *dcql.Query) *tokenFixture {
	t.Helper()

	return newTokenFixtureWithWallet(t, store, func(config *openid4vp.Config, _ *testWallet) {
		if mutateConfig != nil {
			mutateConfig(config)
		}
	}, query)
}

func newTokenFixtureWithWallet(t *testing.T, store openid4vp.Storage, mutateConfig func(config *openid4vp.Config, wallet *testWallet), query *dcql.Query) *tokenFixture {
	t.Helper()

	wallet := newTestWallet(t)

	request := newRequestFixture(t, store, func(config *openid4vp.Config) {
		config.Anchors = wallet.Anchors()

		mutateConfig(config, wallet)
	}, func(params *openid4vp.TransactionParams) {
		params.Query = query
	})

	transaction, err := store.GetVPTransaction(t.Context(), request.IDSignature)
	require.NoError(t, err)

	return &tokenFixture{Wallet: wallet, Verifier: request.Verifier, Transaction: transaction}
}

func (f *tokenFixture) Validate(t *testing.T, token map[string][]string) (*openid4vp.Outcome, error) {
	t.Helper()

	raw, err := json.Marshal(token)
	require.NoError(t, err)

	return f.Verifier.ValidateVPToken(t.Context(), f.Transaction, raw)
}

func presentPID(t *testing.T, fixture *tokenFixture) string {
	t.Helper()

	return fixture.Wallet.PresentPID(t, fixture.Transaction)
}

func newPIDQuery() *dcql.Query {
	return &dcql.Query{
		Credentials: []dcql.CredentialQuery{
			{
				ID:     "pid",
				Format: dcql.FormatSDJWTVC,
				Meta:   map[string]any{"vct_values": []any{testPIDType}},
				Claims: []dcql.ClaimsQuery{
					{Path: claimspath.Pointer{claimspath.Key("given_name")}},
					{Path: claimspath.Pointer{claimspath.Key("address"), claimspath.Key("country")}},
				},
			},
		},
	}
}
