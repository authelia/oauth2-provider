// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oidfed

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/federation"
	"authelia.com/provider/oauth2/federation/federationtest"
	"authelia.com/provider/oauth2/handler/cimd"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/storage"
)

const (
	testTailored = testRP + "/tailored"
	testEndpoint = testOP + "/federation/register"
)

// TestExplicitRegistrationRequest processes the requests of Section 12.2.1.
func TestExplicitRegistrationRequest(t *testing.T) {
	chain := func(anchor string) func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
		return func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
			return e.body(t, append([]string{e.request(t, e.rp, nil, nil)}, e.rp.Chain(anchor)[1:]...))
		}
	}

	claims := func(mutate func(claims map[string]any)) func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
		return func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, mutate, nil))
		}
	}

	header := func(values func(e *explicitEnv) map[string]any) func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
		return func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, values(e)))
		}
	}

	metadata := func(overrides map[string]any) func(t *testing.T, e *explicitEnv) (contentType string, body []byte) {
		return claims(func(claims map[string]any) {
			members := claims["metadata"].(map[string]any)["openid_relying_party"].(map[string]any)

			for name, value := range overrides {
				if value == nil {
					delete(members, name)
				} else {
					members[name] = value
				}
			}
		})
	}

	testCases := []struct {
		name     string
		mutate   func(e *testEnv)
		setup    func(e *explicitEnv)
		have     func(t *testing.T, e *explicitEnv) (contentType string, body []byte)
		err      string
		detail   string
		anchor   string
		requests int
		// cheap is a refusal before a row is read.
		cheap bool
	}{
		{name: "ShouldDiscoverFromTheAuthorityHintsOfTheRequest", have: claims(nil), anchor: testA, requests: 3},
		{name: "ShouldAcceptParameterOfMediaType", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return "Application/Entity-Statement+JWT; charset=utf-8", []byte(e.request(t, e.rp, nil, nil))
		}, anchor: testA, requests: 3},
		{name: "ShouldUseOnlyTheAuthorityHintsOfTheRequest", have: claims(func(claims map[string]any) { claims["authority_hints"] = []string{testIM} }), anchor: testB, requests: 5},
		{name: "ShouldConfirmAChainBodyWithTheEntity", have: chain(testA), anchor: testA, requests: 1},
		{name: "ShouldConfirmAChainBodyWithTheIntermediate", have: chain(testB), anchor: testB, requests: 2},
		{name: "ShouldConfirmAChainHeaderWithTheEntity", have: header(func(e *explicitEnv) map[string]any { return map[string]any{"trust_chain": e.rp.Chain(testA)} }), anchor: testA, requests: 1},
		{
			name: "ShouldDiscoverToTheSameAnchorWhenTheChainBodyIsNotValid",
			have: func(t *testing.T, e *explicitEnv) (string, []byte) {
				raw := append([]string{e.request(t, e.rp, nil, nil)}, e.rp.Chain(testB)[1:]...)
				raw[1] = e.im.SubordinateStatement(testOP)

				return e.body(t, raw)
			},
			anchor: testB, requests: 6,
		},
		{name: "ShouldNotUseAChainHeaderOfAnotherEntity", have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": append([]string{e.op.Configuration()}, e.rp.Chain(testA)[1:]...)}
		}), anchor: testA, requests: 3},
		{name: "ShouldNotUseAChainHeaderWhichBeginsWithASubordinateStatement", have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": append([]string{e.a.SubordinateStatement(testRP)}, e.rp.Chain(testA)[1:]...)}
		}), anchor: testA, requests: 3},
		{name: "ShouldNotUseAChainHeaderWhichBeginsWithGarbage", have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": append([]string{"a.b.c"}, e.rp.Chain(testA)[1:]...)}
		}), anchor: testA, requests: 3},
		{name: "ShouldNotUseAChainHeaderWhoseConfigurationHasAnotherSignature", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			claims := e.claims(t, e.rp, func(claims map[string]any) { delete(claims, "aud") })

			return federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, map[string]any{"trust_chain": append([]string{e.sign(t, e.op, claims, nil)}, e.rp.Chain(testA)[1:]...)}))
		}, anchor: testA, requests: 3},
		{name: "ShouldRefuseARequiredChainHeaderOfAnotherEntity", mutate: func(e *testEnv) { e.config.RequireTrustChain = true }, have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": append([]string{e.op.Configuration()}, e.rp.Chain(testA)[1:]...)}
		}), err: "invalid_trust_chain", detail: "is not valid", cheap: true},
		{name: "ShouldRefuseARequiredTrustChainWhichIsNotValid", mutate: func(e *testEnv) { e.config.RequireTrustChain = true }, have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return e.body(t, append([]string{e.request(t, e.rp, nil, nil), e.a.SubordinateStatement(testOP)}, e.rp.Chain(testA)[2:]...))
		}, err: "invalid_trust_chain", detail: "is not valid", cheap: true},
		{
			name: "ShouldRefuseAChainToAnAnchorWhichIsNotConfigured",
			have: func(t *testing.T, e *explicitEnv) (string, []byte) {
				e.f.AddEntity("https://other.example")

				return e.body(t, append([]string{e.request(t, e.rp, nil, nil)}, e.f.AddEntity("https://x.example", "https://other.example").Chain("https://other.example")[1:]...))
			},
			err: "invalid_trust_anchor", cheap: true,
		},

		{name: "ShouldRefuseAnotherMediaType", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return "application/json", []byte(e.request(t, e.rp, nil, nil))
		}, err: "invalid_request", detail: "content type", cheap: true},
		{name: "ShouldRefuseAbsentMediaType", have: func(t *testing.T, e *explicitEnv) (string, []byte) { return "", []byte(e.request(t, e.rp, nil, nil)) }, err: "invalid_request", cheap: true},
		{name: "ShouldRefuseBodyOverTheCap", have: func(*testing.T, *explicitEnv) (string, []byte) {
			return federation.MediaTypeEntityStatement, bytes.Repeat([]byte("a"), DefaultMaxBodyBytes+1)
		}, err: "invalid_request", detail: "larger than 262144 bytes", cheap: true},
		{name: "ShouldRefuseEmptyBody", have: func(*testing.T, *explicitEnv) (string, []byte) { return federation.MediaTypeEntityStatement, nil }, err: "invalid_request", cheap: true},
		{name: "ShouldRefuseChainBodyWhichIsNotAnArray", have: func(*testing.T, *explicitEnv) (string, []byte) {
			return federation.MediaTypeTrustChain, []byte(`{"a":1}`)
		}, err: "invalid_request", cheap: true},
		{name: "ShouldRefuseEmptyChainBody", have: func(*testing.T, *explicitEnv) (string, []byte) { return federation.MediaTypeTrustChain, []byte(`[]`) }, err: "invalid_request", cheap: true},
		{name: "ShouldRefuseChainBodyWhichBeginsWithThePublishedConfiguration", have: func(t *testing.T, e *explicitEnv) (string, []byte) { return e.body(t, e.rp.Chain(testA)) }, err: "invalid_request", detail: "'aud' is absent", cheap: true},

		{name: "ShouldRefuseAbsentAudience", have: claims(func(claims map[string]any) { delete(claims, "aud") }), err: "invalid_request", detail: "'aud' is absent", cheap: true},
		{name: "ShouldRefuseAnotherAudience", have: claims(func(claims map[string]any) { claims["aud"] = "https://op2.example" }), err: "invalid_request", detail: "'aud'", cheap: true},
		{name: "ShouldRefuseTwoAudiences", have: claims(func(claims map[string]any) { claims["aud"] = []string{testOP, "https://op2.example"} }), err: "invalid_request", detail: "'aud'", cheap: true},
		{name: "ShouldRefuseAnotherIssuer", have: claims(func(claims map[string]any) { claims["iss"] = testStranger }), err: "invalid_request", cheap: true},
		{name: "ShouldRefuseAbsentAuthorityHints", have: claims(func(claims map[string]any) { delete(claims, "authority_hints") }), err: "invalid_request", detail: "'authority_hints' is absent", cheap: true},
		{name: "ShouldRefuseAbsentMetadata", have: claims(func(claims map[string]any) { delete(claims, "metadata") }), err: "invalid_request", detail: "'metadata' is absent", cheap: true},
		{name: "ShouldRefuseMetadataOfAnotherEntityType", have: claims(func(claims map[string]any) {
			claims["metadata"] = map[string]any{"oauth_client": testObject(claims["metadata"])["openid_relying_party"]}
		}), err: "invalid_request", detail: "openid_relying_party", cheap: true},
		{name: "ShouldRefuseExpiredRequest", have: claims(func(claims map[string]any) { claims["exp"] = claims["iat"] }), err: "invalid_request", detail: "'exp'", cheap: true},
		{name: "ShouldRefuseRequestIssuedInTheFuture", have: claims(func(claims map[string]any) { claims["iat"] = claims["exp"].(float64) - 1 }), err: "invalid_request", detail: "'iat'", cheap: true},
		{name: "ShouldRefuseRequestIssuedADayAgo", have: claims(func(claims map[string]any) { claims["iat"] = claims["iat"].(float64) - 86400 }), err: "invalid_request", detail: "24 hours", cheap: true},
		{name: "ShouldRefuseSignatureOfAKeyWhichIsNotItsOwn", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.sign(t, e.op, e.claims(t, e.rp, nil), nil))
		}, err: "invalid_request", cheap: true},
		{name: "ShouldRefuseChangedSignature", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			request, other := e.request(t, e.rp, nil, nil), e.request(t, e.rp, func(claims map[string]any) { claims["x"] = 1 }, nil)

			return federation.MediaTypeEntityStatement, []byte(request[:strings.LastIndexByte(request, '.')] + other[strings.LastIndexByte(other, '.'):])
		}, err: "invalid_request", cheap: true},

		{name: "ShouldRefuseWhenExplicitRegistrationIsNotSupported", mutate: func(e *testEnv) { e.types = []string{"automatic"} }, have: claims(nil), err: "invalid_request", detail: "not supported", cheap: true},

		{name: "ShouldRefuseAHostWhichIsNotPermitted", mutate: func(e *testEnv) { e.config.AllowedDomainSuffixes = []string{"other.example"} }, have: claims(nil), err: "invalid_client", cheap: true},
		{name: "ShouldRefuseTheIdentifierOfATrustAnchor", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, e.a, func(claims map[string]any) {
				claims["authority_hints"], claims["metadata"] = []string{testB}, map[string]any{"openid_relying_party": map[string]any{}}
			}, nil))
		}, err: "invalid_client", cheap: true},
		{name: "ShouldRefuseTheIdentifierOfThisServer", mutate: func(e *testEnv) { e.config.RegistrationTypes = testExplicitTypes{} }, have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, e.op, func(claims map[string]any) {
				claims["metadata"] = map[string]any{"openid_relying_party": map[string]any{}}
			}, nil))
		}, err: "invalid_client", cheap: true},
		{name: "ShouldRefuseAReservedIdentifier", mutate: func(e *testEnv) { e.provider.OpenIDFederationReservedIdentifiers = []string{"https://RP.example:443"} }, have: claims(nil), err: "invalid_client", cheap: true},

		{name: "ShouldRefuseAPeerChainWithAChainBody", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return e.body(t, append([]string{e.request(t, e.rp, nil, map[string]any{"peer_trust_chain": e.op.Chain(testA)})}, e.rp.Chain(testA)[1:]...))
		}, err: "invalid_request", detail: "peer_trust_chain", cheap: true},
		{name: "ShouldRefuseAChainHeaderWithAChainBody", have: func(t *testing.T, e *explicitEnv) (string, []byte) {
			return e.body(t, append([]string{e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testA)})}, e.rp.Chain(testA)[1:]...))
		}, err: "invalid_request", detail: "trust_chain", cheap: true},
		{name: "ShouldRefuseAPeerChainOfAnotherEntity", have: header(func(e *explicitEnv) map[string]any { return map[string]any{"peer_trust_chain": e.rp.Chain(testA)} }), err: "invalid_trust_chain", detail: "does not begin at", cheap: true},
		{name: "ShouldRefuseAPeerChainWhichIsNotValid", have: header(func(e *explicitEnv) map[string]any { return map[string]any{"peer_trust_chain": e.op.Chain(testA)[:1]} }), err: "invalid_trust_chain", cheap: true},
		{name: "ShouldRefuseAPeerChainToAnotherAnchorThanTheChain", have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": e.rp.Chain(testA), "peer_trust_chain": e.op.Chain(testB)}
		}), err: "invalid_trust_chain", detail: "different Trust Anchors", cheap: true},
		{name: "ShouldRefuseAPeerChainToAnAnchorWhichIsNotConfigured", mutate: func(e *testEnv) {
			e.config.Chains = e.onlyA
		}, have: header(func(e *explicitEnv) map[string]any { return map[string]any{"peer_trust_chain": e.op.Chain(testB)} }), err: "invalid_trust_anchor", cheap: true},
		{name: "ShouldRefuseAPeerChainWhoseMetadataPolicyFails", setup: func(e *explicitEnv) {
			e.refuseProvider()
		}, have: header(func(e *explicitEnv) map[string]any { return map[string]any{"peer_trust_chain": e.op.Chain(testA)} }), err: "invalid_metadata", cheap: true},
		{name: "ShouldUseTheAnchorOfAPeerChain", have: header(func(e *explicitEnv) map[string]any { return map[string]any{"peer_trust_chain": e.op.Chain(testB)} }), anchor: testB, requests: 6},
		{name: "ShouldAcceptBothChains", have: header(func(e *explicitEnv) map[string]any {
			return map[string]any{"trust_chain": e.rp.Chain(testB), "peer_trust_chain": e.op.Chain(testB)}
		}), anchor: testB, requests: 2},

		{name: "ShouldRefuseWithoutAPathToAnAnchor", have: claims(func(claims map[string]any) { claims["authority_hints"] = []string{testLeaf} }), err: "invalid_trust_chain", requests: 2},
		{name: "ShouldRefuseAnEntityWhichItsSuperiorRemoved", setup: func(e *explicitEnv) { e.a.RemoveSubordinate(testRP) }, have: claims(func(claims map[string]any) { claims["authority_hints"] = []string{testA} }), err: "invalid_trust_chain", requests: 3},
		{name: "ShouldRefuseMetadataWhichThePoliciesConflictWith", setup: func(e *explicitEnv) {
			e.a.SetPolicyFor(testRP, federation.MetadataPolicy{"openid_relying_party": {"token_endpoint_auth_method": {"one_of": json.RawMessage(`["client_secret_post"]`)}}})
		}, have: claims(func(claims map[string]any) { claims["authority_hints"] = []string{testA} }), err: "invalid_metadata", requests: 3},
		{name: "ShouldNotBlameTheEntityForARedirectURIOfASuperior", setup: func(e *explicitEnv) {
			e.a.SetPolicyFor(testRP, federation.MetadataPolicy{"openid_relying_party": {"redirect_uris": {"value": json.RawMessage(`["http://rp.example/callback"]`)}}})
		}, have: claims(nil), err: "invalid_metadata", requests: 3},
		{name: "ShouldNotBlameTheEntityForAMemberOfASuperior", setup: func(e *explicitEnv) {
			e.a.SetPolicyFor(testRP, federation.MetadataPolicy{"openid_relying_party": {"token_endpoint_auth_method": {"value": json.RawMessage(`"client_secret_basic"`)}}})
		}, have: claims(nil), err: "invalid_metadata", requests: 3},
		{name: "ShouldBlameTheEntityForItsRedirectURI", setup: func(e *explicitEnv) {
			e.a.SetPolicyFor(testRP, federation.MetadataPolicy{"openid_relying_party": {"client_name": {"value": json.RawMessage(`"RP"`)}}})
		}, have: metadata(map[string]any{"redirect_uris": []string{"http://rp.example/callback"}}), err: "invalid_redirect_uri", requests: 3},

		{name: "ShouldRefuseRedirectURI", have: metadata(map[string]any{"redirect_uris": []string{"https://rp.example/callback#fragment"}}), err: "invalid_redirect_uri", detail: "fragment", requests: 3},
		{name: "ShouldRefuseAnotherMember", have: metadata(map[string]any{"subject_type": "other"}), err: "invalid_client_metadata", requests: 3},
		{name: "ShouldRefuseMemberOfTheWrongType", have: metadata(map[string]any{"client_name": 1}), err: "invalid_client_metadata", requests: 3},
		{name: "ShouldRefuseAutomaticRegistrationOnly", have: metadata(map[string]any{"client_registration_types": []string{"automatic"}}), err: "invalid_client_metadata", detail: "client_registration_types", requests: 3},
		{name: "ShouldAcceptExplicitRegistrationType", have: metadata(map[string]any{"client_registration_types": []string{"explicit"}}), anchor: testA, requests: 3},
		{name: "ShouldRefuseAClientSecret", have: metadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"}), err: "invalid_client_metadata", detail: "token_endpoint_auth_method", requests: 3},
		{name: "ShouldRefuseTheDefaultMethodWhichIsAClientSecret", have: metadata(map[string]any{"token_endpoint_auth_method": nil}), err: "invalid_client_metadata", detail: "token_endpoint_auth_method", requests: 3},
		{name: "ShouldRefuseAPublicClient", have: metadata(map[string]any{"token_endpoint_auth_method": "none"}), err: "invalid_client_metadata", requests: 3},
		{name: "ShouldRefuseAPrivateKeyMethodWithoutKeys", have: metadata(map[string]any{"jwks": nil}), err: "invalid_client_metadata", detail: "keys of the client", requests: 3},

		{name: "ShouldReportASuperiorWhichDoesNotAnswerAsTemporary", setup: func(e *explicitEnv) { e.f.Fail(testHostA, http.StatusServiceUnavailable) }, have: claims(func(claims map[string]any) { claims["authority_hints"] = []string{testA} }), err: "temporarily_unavailable", requests: 2},
		{name: "ShouldReportALimitAsTemporary", setup: func(e *explicitEnv) { e.resolver.explicit.active = DefaultMaxConcurrentResolutions }, have: claims(nil), err: "temporarily_unavailable"},
		{name: "ShouldReportTheLimitOfADomainAsTemporary", mutate: func(e *testEnv) { e.config.MaxRegistrationsPerDomain = 1 }, setup: func(e *explicitEnv) {
			e.fill("rp.example")
		}, have: claims(nil), err: "temporarily_unavailable"},
		{name: "ShouldReportAStorageWhichFails", mutate: func(e *testEnv) { e.fault("get", errors.New("storage hidden")) }, have: claims(nil), err: "server_error"},
		{name: "ShouldReportAWriteWhichFails", mutate: func(e *testEnv) { e.fault("set", errors.New("storage hidden")) }, have: claims(nil), err: "server_error", requests: 3},

		{name: "ShouldRefuseByThePolicy", mutate: func(e *testEnv) { e.refuse = errors.New("policy hidden") }, have: claims(nil), err: "invalid_trust_chain", requests: 3},
		{name: "ShouldRefuseByTheFilter", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error { return errors.New("filter hidden") })
		}, have: claims(nil), err: "invalid_client_metadata", requests: 3},
		{name: "ShouldSurviveAHookWhichPanics", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error { panic("panic hidden") })
		}, have: claims(nil), err: "server_error", requests: 3},

		{name: "ShouldSurviveAHookWhichEndsTheGoroutine", mutate: func(e *testEnv) {
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error {
				runtime.Goexit()

				return nil
			})
		}, have: claims(nil), err: "server_error", requests: 3},

		{name: "ShouldRequireATrustChain", mutate: func(e *testEnv) { e.config.RequireTrustChain = true }, have: claims(nil), err: "invalid_trust_chain", detail: "Trust Chain is required", cheap: true},
		{name: "ShouldAcceptARequiredTrustChain", mutate: func(e *testEnv) { e.config.RequireTrustChain = true }, have: chain(testA), anchor: testA, requests: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.onlyA = e.chains(t, e.a)

				if tc.mutate != nil {
					tc.mutate(e)
				}
			})

			if tc.setup != nil {
				tc.setup(e)
			}

			contentType, body := tc.have(t, e)

			registration, request, secret, err := e.process(t.Context(), e.handler, contentType, body)

			assert.Equal(t, tc.requests, e.f.Requests(""))
			assert.Empty(t, secret)

			if e.resolver.explicit.active != DefaultMaxConcurrentResolutions {
				assert.Zero(t, e.active())
			}

			if tc.cheap {
				assert.Zero(t, e.reads())
			}

			if tc.err != "" {
				requireFederationError(t, err, tc.err, tc.detail)
				assert.Nil(t, registration)
				assert.Nil(t, request)
				assert.Nil(t, e.record(t, testRP))

				return
			}

			require.NoError(t, err)
			assert.Equal(t, testRP, request.Subject)
			assert.Equal(t, "explicit", registration.RegistrationType)
			assert.Equal(t, tc.anchor, registration.TrustAnchor)
			assert.Equal(t, request.Compact(), registration.TrustChain[0])
			assert.Empty(t, registration.ClientSecretDigest)
			assert.True(t, registration.RequestedAt.Equal(e.f.Now()))

			client, err := e.resolve(t)
			require.NoError(t, err)
			assert.Equal(t, "explicit", client.(*Client).RegistrationType)
			assert.Equal(t, tc.requests, e.f.Requests(""))
		})
	}

	// Step 5 of Section 12.2.2.
	t.Run("ShouldRegisterTheMetadataOfTheRequest", func(t *testing.T) {
		e := newExplicitEnv(t)

		published := e.rp.Chain(testA)

		_, _, _, err := e.post(t, e.request(t, e.rp, redirect(testTailored), map[string]any{"trust_chain": published}))
		require.NoError(t, err)
		assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
	})
}

// TestExplicitRegistrationOfAnEntity is the table of who may register or replace a client.
//
//nolint:gocyclo
func TestExplicitRegistrationOfAnEntity(t *testing.T) {
	stores := map[string]func() testStore{
		"Memory":          func() testStore { return storage.NewMemoryStore() },
		"HydratingMemory": func() testStore { return storage.NewHydratingMemoryStore() },
	}

	published := func(e *explicitEnv) http.HandlerFunc {
		compact := e.rp.Configuration()

		return func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, compact) }
	}

	locations := []struct {
		name  string
		serve func(e *explicitEnv) http.HandlerFunc
		// The error for another key whose superior is not trusted, whatever is stored.
		want string
		// Whether a key of the stored registration confirms the request.
		stored bool
	}{
		{"WhichPublishesItsKey", published, "invalid_trust_chain", false},
		{"WhichPublishesNothing", func(*explicitEnv) http.HandlerFunc { return http.NotFound }, "invalid_trust_chain", false},
		{"WhichIsGone", func(*explicitEnv) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusGone) }
		}, "invalid_trust_chain", false},
		{"WhichDoesNotAnswer", func(*explicitEnv) http.HandlerFunc { return testAbort }, "temporarily_unavailable", true},
		{"WhichFails", func(*explicitEnv) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusInternalServerError) }
		}, "temporarily_unavailable", true},
		{"WhichPublishesGarbage", func(*explicitEnv) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, "a.b.c") }
		}, "invalid_trust_chain", true},
	}

	// The attacker is a leaf of A which made itself the superior of the RP.
	forms := map[string]func(t *testing.T, e *explicitEnv, rogue *federationtest.Entity) (contentType string, body []byte){
		"Discovery": func(t *testing.T, e *explicitEnv, rogue *federationtest.Entity) (string, []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, rogue, nil, nil))
		},
		"Header": func(t *testing.T, e *explicitEnv, rogue *federationtest.Entity) (string, []byte) {
			return federation.MediaTypeEntityStatement, []byte(e.request(t, rogue, nil, map[string]any{"trust_chain": rogue.Chain(testA)}))
		},
		"Body": func(t *testing.T, e *explicitEnv, rogue *federationtest.Entity) (string, []byte) {
			return e.body(t, append([]string{e.request(t, rogue, nil, nil)}, rogue.Chain(testA)[1:]...))
		},
	}

	for store, newStore := range stores {
		for _, location := range locations {
			for form, build := range forms {
				for _, tc := range []struct {
					name   string
					stored string
					age    time.Duration
				}{
					{"NothingStored", "", 0},
					{"AutomaticRegistration", "automatic", 0},
					{"ExplicitRegistration", "explicit", 0},
					{"ExpiredAutomaticRegistration", "automatic", 2 * time.Hour},
					{"ExpiredExplicitRegistration", "explicit", 2 * time.Hour},
				} {
					t.Run(strings.Join([]string{store, location.name, form, tc.name}, "/"), func(t *testing.T) {
						e := newExplicitEnv(t, func(e *testEnv) {
							e.store, e.types, e.config.MaxLifespan = newStore(), []string{"automatic", "explicit"}, time.Hour
						})

						switch tc.stored {
						case "automatic":
							_, err := e.resolve(t)
							require.NoError(t, err)
						case "explicit":
							_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
							require.NoError(t, err)
						}

						e.f.SetNow(e.f.Now().Add(time.Minute + tc.age))

						rogue := e.rogue(t, testRP)
						e.f.Handle(testHostRP, location.serve(e))

						contentType, body := build(t, e, rogue)

						_, _, _, err := e.process(t.Context(), e.handler, contentType, body)

						requireFederationError(t, err, location.want)

						// Another party does not learn what is stored or published.
						if location.want == "invalid_trust_chain" {
							requireFederationError(t, err, location.want, "The entity does not confirm the key which signed the request.")
						}

						if tc.stored == "" {
							assert.Nil(t, e.record(t, testRP))
						} else {
							assert.Equal(t, tc.stored, e.record(t, testRP).RegistrationType)
							assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
						}
					})
				}
			}

			for _, stored := range []string{"automatic", "explicit"} {
				t.Run(strings.Join([]string{store, location.name, "ShouldReplaceWithTheKeyOfTheRegistration", stored}, "/"), func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.store, e.types = newStore(), []string{"automatic", "explicit"} })

					if stored == "automatic" {
						_, err := e.resolve(t)
						require.NoError(t, err)
					} else {
						_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
						require.NoError(t, err)
					}

					e.f.Handle(testHostRP, location.serve(e))
					e.f.SetNow(e.f.Now().Add(time.Minute))

					before := e.f.Requests("")

					_, _, _, err := e.post(t, e.request(t, e.rp, redirect(testTailored), map[string]any{"trust_chain": e.rp.Chain(testA)}))
					require.NoError(t, err)

					// The superiors are asked anew.
					assert.Equal(t, before+3, e.f.Requests(""))
					assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
					assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	}

	// The registration ended because its first statement did.
	for _, location := range locations {
		for _, stored := range []string{"automatic", "explicit"} {
			t.Run(strings.Join([]string{"ShouldReplaceAfterTheStatementExpired", location.name, stored}, "/"), func(t *testing.T) {
				e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })
				e.rp.SetLifetime(time.Minute)

				if stored == "automatic" {
					_, err := e.resolve(t)
					require.NoError(t, err)
				} else {
					_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
					require.NoError(t, err)
				}

				require.True(t, e.record(t, testRP).ExpiresAt.Equal(e.f.Now().Add(time.Minute)))

				e.f.SetNow(e.f.Now().Add(time.Hour))
				e.f.Handle(testHostRP, location.serve(e))

				_, _, _, err := e.post(t, e.request(t, e.rp, redirect(testTailored), nil))
				require.NoError(t, err)
				assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
				assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
			})
		}
	}

	// The request names the Trust Anchor B, below which the Intermediate Entity is not trusted.
	for _, tc := range endedKeys {
		for _, location := range locations {
			if !location.stored {
				continue
			}

			for _, stored := range []string{"automatic", "explicit"} {
				t.Run(strings.Join([]string{tc.name, location.name, stored}, "/"), func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })
					tc.before(t, e.testEnv)

					if stored == "automatic" {
						_, err := e.resolve(t)
						require.NoError(t, err)
					} else {
						_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
						require.NoError(t, err)
					}

					e.f.SetNow(e.f.Now().Add(tc.after))
					e.rp.SetClaim("jwks", nil)
					e.f.Handle(testHostRP, location.serve(e))

					_, _, _, err := e.post(t, e.request(t, e.rp, redirect(testTailored), map[string]any{"trust_chain": e.rp.Chain(testB)}))

					if tc.known {
						require.NoError(t, err)
						assert.Equal(t, testB, e.record(t, testRP).TrustAnchor)
					} else {
						requireFederationError(t, err, location.want)
						assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
					}
				})
			}
		}
	}

	// The entity replaced its key, and its superiors still have the former one, which signs the request.
	t.Run("ShouldNotAcceptAKeyOfTheRegistrationWhichTheEntityNoLongerPublishes", func(t *testing.T) {
		e := newExplicitEnv(t)

		former, claims := e.rp.Signer(), e.claims(t, e.rp, redirect(testAttacker))

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)

		e.rp.AddKey()
		e.rp.SignWithNewKey()

		for host, superior := range map[string]*federationtest.Entity{testHostA: e.a, testHostIM: e.im} {
			e.f.Handle(host, testSuperior(superior.Configuration(), superior.SubordinateStatement(testRP)))
		}

		e.rp.RemoveOldKeys()

		e.f.SetNow(e.f.Now().Add(10 * time.Second))

		claims["iat"], claims["exp"] = e.f.Now().Unix(), e.f.Now().Add(time.Hour).Unix()

		request, err := federation.Sign(t.Context(), former, federation.TypeEntityStatement, claims, nil)
		require.NoError(t, err)

		// The superiors vouch for the key, and the registration has it.
		_, err = e.config.Chains.Resolve(t.Context(), testRP, federation.WithRegistrationRequest(request), federation.WithFreshStatements())
		require.NoError(t, err)
		require.True(t, e.resolver.isSignedByStoredKey(t.Context(), e.parseRequest(t, request), e.record(t, testRP)))

		_, _, _, err = e.post(t, request)
		requireFederationError(t, err, "invalid_trust_chain")
		assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

		// The request which the new key signed is accepted.
		_, _, _, err = e.post(t, e.request(t, e.rp, redirect(testTailored), nil))
		require.NoError(t, err)
		assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
	})

	t.Run("ShouldAskTheSuperiorsAboutAKnownEntity", func(t *testing.T) {
		e := newExplicitEnv(t)

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)

		chain := e.rp.Chain(testA)

		e.f.SetNow(e.f.Now().Add(time.Second))
		e.a.RemoveSubordinate(testRP)

		_, _, _, err = e.post(t, e.request(t, e.rp, nil, map[string]any{"trust_chain": chain}))
		requireFederationError(t, err, "invalid_trust_chain")
	})

	t.Run("ShouldNotUseAStatementOfTheCache", func(t *testing.T) {
		e := newExplicitEnv(t)

		e.cached(t, func(*Config) {})
		e.handler.config.Resolver = e.resolver

		_, err := e.config.Chains.Resolve(t.Context(), testRP)
		require.NoError(t, err)

		before := e.f.Requests("")

		_, _, _, err = e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)
		assert.Equal(t, before+3, e.f.Requests(""))
	})

	t.Run("ShouldNotUseAnIntermediateWhichDoesNotConfirmTheChain", func(t *testing.T) {
		e := newExplicitEnv(t)

		chain := e.rp.Chain(testB)

		e.im.SetAuthorityHints(testA)

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, map[string]any{"trust_chain": chain}))
		requireFederationError(t, err, "invalid_trust_chain")
	})

	// A chain which was valid for the registration of an identifier of a Client ID Metadata Document would take its
	// place in oauth2.GetClient.
	for _, tc := range []struct {
		name     string
		location http.HandlerFunc
		want     string
	}{
		{"ShouldNotTakeADocumentClientWhichPublishesNothing", http.NotFound, "invalid_trust_chain"},
		{"ShouldNotTakeADocumentClientWhichDoesNotAnswer", testAbort, "temporarily_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExplicitEnv(t)
			e.documents(t, tc.location)

			_, _, _, err := e.post(t, e.request(t, e.rogue(t, testDocument), nil, nil))
			requireFederationError(t, err, tc.want)
			assert.Nil(t, e.record(t, testDocument))
		})
	}

	t.Run("ShouldRegisterADocumentClientWhichPublishesItsKey", func(t *testing.T) {
		e := newExplicitEnv(t)

		rp := e.f.AddEntity(testDocument, testA)
		rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		compact := rp.Configuration()

		e.documents(t, func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, compact) })

		_, _, _, err := e.post(t, e.request(t, rp, nil, nil))
		require.NoError(t, err)
		assert.NotNil(t, e.record(t, testDocument))
	})

	t.Run("ShouldRefuseAnOrdinaryClient", func(t *testing.T) {
		e := newExplicitEnv(t)

		e.store.(*storage.MemoryStore).Clients[testRP] = &oauth2.DefaultClient{ID: testRP}

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		requireFederationError(t, err, "invalid_client")
		assert.Nil(t, e.record(t, testRP))

		// Another party does not learn that there is one.
		_, _, _, err = e.post(t, e.request(t, e.rogue(t, testRP), nil, nil))
		requireFederationError(t, err, "invalid_trust_chain")
	})

	t.Run("ShouldReportAFailureOfTheClients", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.Clients = faultyClients{}

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		requireFederationError(t, err, "server_error")
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldReserveResolutionsForTheKeyOfTheRegistration", func(t *testing.T) {
		e := newExplicitEnv(t)

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(time.Second))

		rogue := e.rogue(t, testRP)

		defer e.occupy(t)()

		e.resolver.explicit.active = DefaultMaxConcurrentResolutions

		before := e.f.Requests("")

		_, _, _, err = e.post(t, e.request(t, rogue, nil, nil))
		requireFederationError(t, err, "temporarily_unavailable")
		assert.Equal(t, before, e.f.Requests(""))

		_, _, _, err = e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)
	})
}

// TestExplicitRegistrationSuperiors has requests of entities which do not confirm their key at their own location.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func TestExplicitRegistrationSuperiors(t *testing.T) {
	locations := []struct {
		name    string
		serve   http.HandlerFunc
		refusal string
	}{
		{"WhichPublishesNothing", http.NotFound, "invalid_trust_chain"},
		{"WhichDoesNotAnswer", testAbort, "temporarily_unavailable"},
		{"WhichFails", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusServiceUnavailable) }, "temporarily_unavailable"},
	}

	// The Intermediate Entity is the superior of the RP in the Trust Chain to the Trust Anchor B.
	testCases := []struct {
		name     string
		anchor   string
		trusted  []string
		accepted bool
	}{
		{"ShouldRegisterBelowATrustAnchor", testA, nil, true},
		{"ShouldRefuseBelowAnIntermediateWhichIsNotTrusted", testB, nil, false},
		{"ShouldRefuseBelowAnIntermediateWhenAnotherOneIsTrusted", testB, []string{testLeaf, testA, testB}, false},
		{"ShouldRegisterBelowATrustedIntermediate", testB, []string{testLeaf, testIM}, true},
		{"ShouldCompareATrustedIntermediateWithItsPath", testB, []string{testIM + "/"}, false},
		{"ShouldCompareATrustedIntermediateWithItsPort", testB, []string{testIM + ":443"}, false},
		{"ShouldCompareATrustedIntermediateWithItsCase", testB, []string{"https://IM.example"}, false},
		{"ShouldCompareATrustedIntermediateAsAWhole", testB, []string{testIM + "/im", "https://sub." + testHostIM}, false},
	}

	// The Trust Chain is discovered up to the Trust Anchor of the 'peer_trust_chain', or is that of the request.
	forms := map[string]func(e *explicitEnv, anchor string) (header map[string]any){
		"Discovery": func(e *explicitEnv, anchor string) map[string]any {
			return map[string]any{"peer_trust_chain": e.op.Chain(anchor)}
		},
		"Header": func(e *explicitEnv, anchor string) map[string]any {
			return map[string]any{"trust_chain": e.rp.Chain(anchor)}
		},
	}

	for _, tc := range testCases {
		for _, location := range locations {
			for form, build := range forms {
				t.Run(strings.Join([]string{tc.name, location.name, form}, "/"), func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = tc.trusted })

					e.f.Handle(testHostRP, location.serve)

					_, _, _, err := e.post(t, e.request(t, e.rp, nil, build(e, tc.anchor)))

					if !tc.accepted {
						requireFederationError(t, err, location.refusal)
						assert.Nil(t, e.record(t, testRP))

						return
					}

					require.NoError(t, err)
					assert.Equal(t, tc.anchor, e.record(t, testRP).TrustAnchor)
					assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	}

	t.Run("ShouldRefuseATrustedIntermediateWhichIsNotAnEntityIdentifier", func(t *testing.T) {
		for _, id := range []string{"", testHostIM, "http://" + testHostIM, testIM + "?a=b", testIM + "#a"} {
			e := newExplicitEnv(t)

			e.config.TrustedIntermediates = []string{testIM, id}

			_, err := NewResolver(e.config)
			assert.ErrorContains(t, err, "trusted intermediate")
		}
	})

	// The operator trusts the leaf, which made itself the superior of the RP.
	t.Run("ShouldRegisterWhatATrustedIntermediateVouchesForOnlyWhileTheEntityDoesNotConfirm", func(t *testing.T) {
		for _, published := range []bool{true, false} {
			e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = []string{testLeaf} })

			rogue := e.rogue(t, testRP)

			if !published {
				e.f.Handle(testHostRP, http.NotFoundHandler())
			}

			_, _, _, err := e.post(t, e.request(t, rogue, nil, map[string]any{"trust_chain": rogue.Chain(testA)}))

			if published {
				requireFederationError(t, err, "invalid_trust_chain", "The entity does not confirm the key which signed the request.")
				assert.Nil(t, e.record(t, testRP))

				continue
			}

			require.NoError(t, err)
			assert.Equal(t, []string{testAttacker}, e.record(t, testRP).Metadata.RedirectURIs)
		}
	})

	// The Trust Anchor vouches for the request, and the entity for another key.
	t.Run("ShouldRefuseAKeyWhichAnEntityBelowATrustAnchorDoesNotPublish", func(t *testing.T) {
		e := newExplicitEnv(t)

		published := e.rp.Configuration()

		e.f.Handle(testHostRP, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { testWriteStatement(rw, published) }))
		e.rp.RotateKey()

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testA)}))
		requireFederationError(t, err, "invalid_trust_chain", "The entity does not confirm the key which signed the request.")
		assert.Nil(t, e.record(t, testRP))
	})

	// The registration was made while the entity published, below the Intermediate Entity which is not trusted.
	t.Run("ShouldRenewBelowAnIntermediateWhichIsNotTrustedOnlyWithTheKeyOfTheRegistration", func(t *testing.T) {
		for _, location := range locations {
			for _, stored := range []string{"automatic", "explicit"} {
				t.Run(location.name+"/"+stored, func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })

					if stored == "automatic" {
						_, err := e.resolveWith(t, e.rp.Chain(testB))
						require.NoError(t, err)
					} else {
						_, _, _, err := e.post(t, e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testB)}))
						require.NoError(t, err)
					}

					e.f.SetNow(e.f.Now().Add(time.Minute))
					e.f.Handle(testHostRP, location.serve)

					rogue := e.rogue(t, testRP)

					_, _, _, err := e.post(t, e.request(t, rogue, nil, map[string]any{"trust_chain": rogue.Chain(testA)}))
					requireFederationError(t, err, location.refusal)
					assert.Equal(t, stored, e.record(t, testRP).RegistrationType)
					assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

					_, _, _, err = e.post(t, e.request(t, e.rp, redirect(testTailored), map[string]any{"trust_chain": e.rp.Chain(testB)}))

					// An entity which publishes nothing is not one which does not answer.
					if location.refusal == "invalid_trust_chain" {
						requireFederationError(t, err, location.refusal)
						assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

						return
					}

					require.NoError(t, err)
					assert.Equal(t, "explicit", e.record(t, testRP).RegistrationType)
					assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	})

	// A domain has no place left when it has 100 registrations.
	t.Run("ShouldNotFillTheDomainOfAnEntityWithMadeUpNames", func(t *testing.T) {
		e := newExplicitEnv(t)

		for i := range DefaultMaxRegistrationsPerDomain {
			host := strings.Repeat("n", i/10+1) + strings.Repeat("m", i%10) + "." + testHostRP

			entity := e.f.AddEntity("https://"+host, testLeaf)
			entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

			request := e.request(t, entity, nil, map[string]any{"trust_chain": entity.Chain(testA)})

			e.f.Fail(host, http.StatusNotFound)

			_, _, _, err := e.post(t, request)
			requireFederationError(t, err, "invalid_trust_chain", "The entity does not confirm the key which signed the request.")

			e.f.SetNow(e.f.Now().Add(time.Second))
		}

		count, err := e.store.CountOpenIDFederationRegistrations(t.Context(), testHostRP)
		require.NoError(t, err)
		assert.Zero(t, count)

		_, _, _, err = e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)
	})
}

// TestExplicitRegistrationTrustedSuperiors has requests which only the superiors of the entity vouch for.
//
// See: https://openid.net/specs/openid-federation-1_0.html#section-9
// See: https://openid.net/specs/openid-federation-1_0.html#section-12.2.2
func TestExplicitRegistrationTrustedSuperiors(t *testing.T) {
	locations := []struct {
		name    string
		serve   http.HandlerFunc
		refusal string
	}{
		{"WhichPublishesNothing", http.NotFound, "invalid_trust_chain"},
		{"WhichDoesNotAnswer", testAbort, "temporarily_unavailable"},
		{"WhichFails", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusServiceUnavailable) }, "temporarily_unavailable"},
	}

	// The leaf made the keys of the Intermediate Entity which is trusted, and that host confirms them.
	t.Run("ShouldRefuseATrustedIntermediateBelowAMemberWhichIsNotTrusted", func(t *testing.T) {
		for _, location := range locations {
			e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = []string{testIM} })

			g := e.foreign(t)
			g.AddEntity(testIM, testLeaf).RotateKey()

			rp := g.AddEntity(testRP, testIM)
			rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(map[string]any{"redirect_uris": []string{testAttacker}})})

			e.f.Handle(testHostIM, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				response, err := g.HTTPClient().Get(testIM + r.URL.RequestURI())
				if err != nil {
					rw.WriteHeader(http.StatusInternalServerError)

					return
				}

				defer response.Body.Close()

				rw.Header().Set("Content-Type", response.Header.Get("Content-Type"))
				rw.WriteHeader(response.StatusCode)

				_, _ = io.Copy(rw, response.Body)
			}))
			e.f.Handle(testHostRP, location.serve)

			chain := rp.Chain(testA)
			require.Len(t, chain, 5)

			for form, header := range map[string]map[string]any{"Header": {"trust_chain": chain}, "Discovery": nil} {
				_, _, _, err := e.post(t, e.request(t, rp, nil, header))
				requireFederationError(t, err, location.refusal)
				assert.Nil(t, e.record(t, testRP), form)
			}
		}
	})

	// The Trust Chain has two Intermediate Entities below the Trust Anchor B.
	t.Run("ShouldRefuseWhenOneOfTwoIntermediatesIsNotTrusted", func(t *testing.T) {
		const second, deep = "https://second.example", "https://deep.example"

		for _, tc := range []struct {
			trusted  []string
			accepted bool
		}{{[]string{second}, false}, {[]string{testIM}, false}, {[]string{testIM, second}, true}} {
			for _, location := range locations {
				e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = tc.trusted })

				e.f.AddEntity(second, testIM)

				rp := e.f.AddEntity(deep, second)
				rp.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

				chain := rp.Chain(testB)
				require.Len(t, chain, 5)

				request := e.request(t, rp, nil, map[string]any{"trust_chain": chain})

				e.f.Handle("deep.example", location.serve)

				_, _, _, err := e.post(t, request)

				if tc.accepted {
					require.NoError(t, err)
					assert.Equal(t, testB, e.record(t, deep).TrustAnchor)

					continue
				}

				requireFederationError(t, err, location.refusal)
				assert.Nil(t, e.record(t, deep))
			}
		}
	})

	// The stored registration has the keys which the entity published, and the request has others.
	t.Run("ShouldReplaceARegistrationWithOtherKeysBelowTrustedSuperiors", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			trusted []string
			entity  func(t *testing.T, e *explicitEnv) *federationtest.Entity
			want    string
		}{
			{"TrustAnchor", nil, func(_ *testing.T, e *explicitEnv) *federationtest.Entity {
				e.rp.RotateKey()
				e.rp.RemoveOldKeys()

				return e.rp
			}, testCallback},
			{"TrustedIntermediate", []string{testLeaf}, func(t *testing.T, e *explicitEnv) *federationtest.Entity { return e.rogue(t, testRP) }, testAttacker},
		} {
			for _, location := range locations {
				t.Run(tc.name+"/"+location.name, func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = tc.trusted })

					_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
					require.NoError(t, err)

					stored := e.record(t, testRP)

					e.f.SetNow(e.f.Now().Add(time.Minute))
					e.f.Handle(testHostRP, location.serve)

					entity := tc.entity(t, e)

					request, err := federation.ParseEntityStatement(e.request(t, entity, nil, nil), federation.KindExplicitRegistrationRequest, e.f.Options())
					require.NoError(t, err)
					require.False(t, e.resolver.isSignedByStoredKey(t.Context(), request, stored))

					_, _, _, err = e.post(t, e.request(t, entity, nil, map[string]any{"trust_chain": entity.Chain(testA)}))
					require.NoError(t, err)

					assert.NotEqual(t, stored.TrustChain, e.record(t, testRP).TrustChain)
					assert.Equal(t, []string{tc.want}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	})

	// Anyone can send a request which names an entity that does not answer, and the hosts of a Trust Chain.
	t.Run("ShouldAskNoSuperiorOfATrustChainWhichIsNotTrusted", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			trusted []string
			asked   int
		}{{"NotTrusted", nil, 0}, {"Trusted", []string{testLeaf}, 1}} {
			for _, location := range locations {
				t.Run(tc.name+"/"+location.name, func(t *testing.T) {
					e := newExplicitEnv(t, func(e *testEnv) { e.config.TrustedIntermediates = tc.trusted })

					rogue := e.rogue(t, testRP)
					request := e.request(t, rogue, nil, map[string]any{"trust_chain": rogue.Chain(testA)})

					e.f.Handle(testHostRP, location.serve)

					before := e.f.Requests("")

					_, _, _, err := e.post(t, request)

					// The entity is asked, and a superior which is trusted for its Entity Configuration.
					assert.Equal(t, tc.asked, e.f.Requests(testHostLeaf))
					assert.Equal(t, before+1+tc.asked, e.f.Requests(""))

					if tc.asked == 0 {
						requireFederationError(t, err, location.refusal)
						assert.Nil(t, e.record(t, testRP))

						return
					}

					require.NoError(t, err)
					assert.Equal(t, []string{testAttacker}, e.record(t, testRP).Metadata.RedirectURIs)
				})
			}
		}
	})
}

// TestExplicitRegistrationReplay sends requests which were seen before.
func TestExplicitRegistrationReplay(t *testing.T) {
	t.Run("ShouldRefuseARequestWhichIsNotLater", func(t *testing.T) {
		e := newExplicitEnv(t)

		old := e.request(t, e.rp, redirect("https://rp.example/old"), nil)

		e.f.SetNow(e.f.Now().Add(time.Second))

		request := e.request(t, e.rp, nil, nil)

		_, _, _, err := e.post(t, request)
		require.NoError(t, err)

		before := e.f.Requests("")

		for _, compact := range []string{old, request, e.request(t, e.rp, redirect(testTailored), nil)} {
			_, _, _, err = e.post(t, compact)
			requireFederationError(t, err, "invalid_request", "not issued later")
		}

		// It is refused before anything is fetched.
		assert.Equal(t, before, e.f.Requests(""))
		assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)

		// The clock of the RP went back: its registration stays.
		_, err = e.resolve(t)
		require.NoError(t, err)
	})

	// Anyone can have the Entity Configuration of an automatic registration renewed, which is no request.
	t.Run("ShouldAcceptAFirstRequestWhichIsOlderThanAnAutomaticRegistration", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })

		_, err := e.resolve(t)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(10 * time.Second))

		requested, request := e.f.Now(), e.request(t, e.rp, redirect(testTailored), nil)

		e.f.SetNow(e.f.Now().Add(time.Second))

		_, err = e.resolveWith(t, e.rp.Chain(testA))
		require.NoError(t, err)

		record := e.record(t, testRP)
		require.Equal(t, "automatic", record.RegistrationType)
		require.True(t, record.IssuedAt.After(requested))
		require.True(t, record.RequestedAt.IsZero())

		_, _, _, err = e.post(t, request)
		require.NoError(t, err)

		record = e.record(t, testRP)
		assert.Equal(t, "explicit", record.RegistrationType)
		assert.Equal(t, []string{testTailored}, record.Metadata.RedirectURIs)

		// It is the last request from then on.
		_, _, _, err = e.post(t, request)
		requireFederationError(t, err, "invalid_request", "not issued later")
	})

	// The Entity Configuration is often made for the answer, and is no request.
	t.Run("ShouldAcceptARequestOfTheSecondOfAnAutomaticRegistration", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })

		_, err := e.resolve(t)
		require.NoError(t, err)

		_, _, _, err = e.post(t, e.request(t, e.rp, redirect(testTailored), nil))
		require.NoError(t, err)

		record := e.record(t, testRP)
		assert.Equal(t, "explicit", record.RegistrationType)
		assert.Equal(t, []string{testTailored}, record.Metadata.RedirectURIs)

		// Another request of that second is not later than the one which registered the entity.
		_, _, _, err = e.post(t, e.request(t, e.rp, nil, nil))
		requireFederationError(t, err, "invalid_request", "not issued later")
	})

	// The caller was told that nothing was registered.
	t.Run("ShouldNotStoreAfterTheRequestEnded", func(t *testing.T) {
		e := newExplicitEnv(t)

		ctx, cancel := context.WithCancel(t.Context())

		config := e.config
		config.Storage = &endingStorage{OpenIDFederationStorage: e.config.Storage, end: cancel}

		var err error

		e.resolver, err = NewResolver(config)
		require.NoError(t, err)

		e.handler.config.Resolver = e.resolver

		_, _, _, err = e.process(ctx, e.handler, federation.MediaTypeEntityStatement, []byte(e.request(t, e.rp, nil, nil)))
		requireFederationError(t, err, "temporarily_unavailable")
		require.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldNotTellAnotherPartyAboutTheRegistration", func(t *testing.T) {
		e := newExplicitEnv(t)

		_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, err)

		_, _, _, err = e.post(t, e.request(t, e.rogue(t, testRP), nil, nil))
		requireFederationError(t, err, "invalid_trust_chain")
	})

	t.Run("ShouldRefuseAReplayAfterTheRegistrationExpired", func(t *testing.T) {
		for _, types := range [][]string{{"explicit"}, {"automatic", "explicit"}} {
			e := newExplicitEnv(t, func(e *testEnv) { e.types, e.config.MaxLifespan = types, time.Minute })

			request := e.request(t, e.rp, redirect(testTailored), nil)

			_, _, _, err := e.post(t, request)
			require.NoError(t, err)

			e.f.SetNow(e.f.Now().Add(2 * time.Minute))

			if len(types) == 2 {
				client, err := e.resolve(t)
				require.NoError(t, err)
				require.Equal(t, "automatic", client.(*Client).RegistrationType)
				require.Equal(t, "automatic", e.record(t, testRP).RegistrationType)
			}

			_, _, _, err = e.post(t, request)
			requireFederationError(t, err, "invalid_request")

			e.f.SetNow(e.f.Now().Add(time.Second))

			_, _, _, err = e.post(t, e.request(t, e.rp, nil, nil))
			require.NoError(t, err)
		}
	})

	// The automatic registration which replaced the explicit one has an Entity Configuration which is older than the
	// request.
	t.Run("ShouldRefuseAReplayAfterTheClockOfTheEntityWentBack", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) {
			e.types, e.config.MaxLifespan = []string{"automatic", "explicit"}, time.Minute
		})

		request := e.request(t, e.rp, redirect(testTailored), nil)

		_, _, _, err := e.post(t, request)
		require.NoError(t, err)

		e.rp.SetClaim("iat", e.f.Now().Add(-time.Hour).Unix())
		e.f.SetNow(e.f.Now().Add(2 * time.Minute))

		_, err = e.resolve(t)
		require.NoError(t, err)

		record := e.record(t, testRP)
		require.Equal(t, "automatic", record.RegistrationType)
		require.True(t, record.IssuedAt.Before(record.RequestedAt))

		_, _, _, err = e.post(t, request)
		requireFederationError(t, err, "invalid_request", "not issued later")
	})

	t.Run("ShouldRefuseAReplayAfterTheRegistrationWasRemoved", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.MaxLifespan = time.Minute })

		e.rp.SetLifetime(30 * 24 * time.Hour)
		e.a.SetLifetime(30 * 24 * time.Hour)

		request := e.request(t, e.rp, nil, nil)

		_, _, _, err := e.post(t, request)
		require.NoError(t, err)

		e.f.SetNow(e.f.Now().Add(24*time.Hour + time.Minute + time.Second))
		require.NoError(t, e.store.DeleteExpiredOpenIDFederationRegistrations(t.Context(), e.f.Now().Add(-evidenceLifespan)))
		require.Nil(t, e.record(t, testRP))

		_, _, _, err = e.post(t, request)
		requireFederationError(t, err, "invalid_request", "24 hours")
	})

	// With two instances and one store, the second request is processed while the first one is about to be stored.
	for _, tc := range []struct {
		name          string
		first, second time.Duration
		refused       bool
		want          string
	}{
		{"ShouldNotPutAnOlderRequestOverALaterOne", 0, time.Second, true, "https://rp.example/second"},
		{"ShouldRefuseTheSecondOfTwoAtTheSameTime", 0, 0, true, "https://rp.example/second"},
		{"ShouldPutALaterRequestOverAnOlderOne", time.Second, 0, false, "https://rp.example/first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExplicitEnv(t)

			at := e.f.Now()

			issued := func(uri string, after time.Duration) (compact string) {
				return e.request(t, e.rp, func(claims map[string]any) {
					redirect(uri)(claims)

					claims["iat"] = at.Add(after).Unix()
				}, nil)
			}

			first, second := issued("https://rp.example/first", tc.first), issued("https://rp.example/second", tc.second)

			e.f.SetNow(at.Add(time.Second))

			var once sync.Once

			other := *e.handler
			other.config.Resolver = e.instance(t, func() {
				once.Do(func() {
					_, _, _, err := e.post(t, second)
					assert.NoError(t, err)
				})
			})

			_, _, _, err := e.process(t.Context(), &other, federation.MediaTypeEntityStatement, []byte(first))

			if tc.refused {
				requireFederationError(t, err, "invalid_request")
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, []string{tc.want}, e.record(t, testRP).Metadata.RedirectURIs)
		})
	}

	// The entity does not answer, so that only the stored registration tells its key, and a request of its new key
	// which the Trust Anchor vouches for is registered in the meantime.
	t.Run("ShouldNotReplaceARegistrationWhichWasMadeInTheMeantime", func(t *testing.T) {
		e := newExplicitEnv(t)

		former, claims := e.rp.Signer(), e.claims(t, e.rp, redirect(testAttacker))

		_, _, _, first := e.post(t, e.request(t, e.rp, nil, nil))
		require.NoError(t, first)

		e.rp.AddKey()
		e.rp.SignWithNewKey()

		for host, superior := range map[string]*federationtest.Entity{testHostA: e.a, testHostIM: e.im} {
			e.f.Handle(host, testSuperior(superior.Configuration(), superior.SubordinateStatement(testRP)))
		}

		e.rp.RemoveOldKeys()

		e.f.SetNow(e.f.Now().Add(time.Second))

		request := e.request(t, e.rp, nil, map[string]any{"trust_chain": e.rp.Chain(testA)})

		e.f.SetNow(e.f.Now().Add(time.Second))

		claims["iat"], claims["exp"] = e.f.Now().Unix(), e.f.Now().Add(time.Hour).Unix()

		// The key of the stored registration signs the later request.
		attack, signed := federation.Sign(t.Context(), former, federation.TypeEntityStatement, claims, nil)
		require.NoError(t, signed)

		e.f.Fail(testHostRP, http.StatusServiceUnavailable)

		var once sync.Once

		other := *e.handler
		other.config.Resolver = e.instance(t, func() {
			once.Do(func() {
				_, _, _, err := e.post(t, request)
				assert.NoError(t, err)
			})
		})

		_, _, _, err := e.process(t.Context(), &other, federation.MediaTypeEntityStatement, []byte(attack))
		requireFederationError(t, err, "temporarily_unavailable")
		assert.ErrorIs(t, err, errChanged)
		assert.Equal(t, []string{testCallback}, e.record(t, testRP).Metadata.RedirectURIs)
	})

	// An earlier request of the same entity was stored in the meantime, and tells the key as well.
	t.Run("ShouldRegisterTheLatestRequestOfAnEntityWhichPublishesNothing", func(t *testing.T) {
		for _, stored := range []bool{false, true} {
			e := newExplicitEnv(t)

			e.f.Handle(testHostRP, http.NotFoundHandler())

			if stored {
				_, _, _, err := e.post(t, e.request(t, e.rp, nil, nil))
				require.NoError(t, err)
			}

			e.f.SetNow(e.f.Now().Add(time.Second))

			earlier := e.request(t, e.rp, nil, nil)

			e.f.SetNow(e.f.Now().Add(time.Second))

			latest := e.request(t, e.rp, redirect(testTailored), nil)

			var once sync.Once

			other := *e.handler
			other.config.Resolver = e.instance(t, func() {
				once.Do(func() {
					_, _, _, err := e.post(t, earlier)
					assert.NoError(t, err)
				})
			})

			_, _, _, err := e.process(t.Context(), &other, federation.MediaTypeEntityStatement, []byte(latest))
			require.NoError(t, err)
			assert.Equal(t, []string{testTailored}, e.record(t, testRP).Metadata.RedirectURIs)
		}
	})

	t.Run("ShouldRegisterOnceForRequestsInParallel", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.MaxConcurrentResolutionsPerDomain = 16 })

		request := e.request(t, e.rp, nil, nil)

		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			accepted int
		)

		for range 8 {
			wg.Go(func() {
				_, _, _, err := e.post(t, request)
				if err != nil {
					assert.ErrorIs(t, err, federation.ErrInvalidRequest)

					return
				}

				mu.Lock()
				defer mu.Unlock()

				accepted++
			})
		}

		wg.Wait()

		assert.Equal(t, 1, accepted)
	})
}

// TestExplicitRegistrationCeiling compares what an explicit client may have with an automatic one.
func TestExplicitRegistrationCeiling(t *testing.T) {
	register := func(t *testing.T, e *explicitEnv, overrides map[string]any) (registration *oauth2.OpenIDFederationRegistration, secret string, err error) {
		t.Helper()

		e.setMetadata(overrides)

		registration, _, secret, err = e.post(t, e.request(t, e.rp, nil, nil))

		return registration, secret, err
	}

	// The URL is one which the entity chose, so that the answer would tell it what this server reaches.
	t.Run("ShouldNotTellWhatASectorIdentifierAnswered", func(t *testing.T) {
		for _, serve := range []http.HandlerFunc{
			http.NotFound,
			testAbort,
			func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("hidden")) },
			func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte("[]")) },
		} {
			e := newExplicitEnv(t, func(e *testEnv) {
				e.config.Validators = []oauth2.ClientRegistrationValidator{rfc7591.NewSectorIdentifierValidator(&oauth2.Config{})}
			})
			e.f.Handle("sector.example", serve)

			_, _, err := register(t, e, map[string]any{"sector_identifier_uri": "https://sector.example/uris"})
			requireFederationError(t, err, "invalid_client_metadata")

			var refused *federation.Error

			require.ErrorAs(t, err, &refused)
			assert.Equal(t, errInvalidClientMetadata.Description, refused.Description)
		}
	})

	t.Run("ShouldNotGrantAPrivilege", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.Scopes = []string{"openid", "profile"} })

		registration, _, err := register(t, e, map[string]any{
			"scope":                               "openid admin urn:ietf:params:oauth:scope:client-registration",
			"grant_types":                         []string{"authorization_code", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"},
			"audience":                            []string{"https://api.example"},
			"resource":                            []string{"https://api.example"},
			"authorization_details_types":         []string{"payment"},
			"token_exchange_permitted_client_ids": []string{"my-client"},
			"client_id":                           "my-client",
			"client_secret":                       "chosen",
		})
		require.NoError(t, err)

		metadata := registration.Metadata

		assert.Equal(t, "openid", metadata.Scope)
		assert.Equal(t, []string{"authorization_code"}, metadata.GrantTypes)
		assert.Empty(t, metadata.Audience)
		assert.Empty(t, metadata.Resource)
		assert.Empty(t, metadata.AuthorizationDetailsTypes)
		assert.Empty(t, metadata.TokenExchangePermittedClientIDs)
		assert.Equal(t, testRP, registration.ID)
		assert.Empty(t, registration.ClientSecretDigest)

		client, err := e.resolve(t)
		require.NoError(t, err)
		assert.Equal(t, testRP, client.GetID())
		assert.Nil(t, client.GetClientSecret())
		assert.NotNil(t, client.(*Client).AuthorizationDetailsTypes)
		assert.False(t, client.(*Client).GetTokenExchangePermitted(&oauth2.DefaultClient{ID: "my-client"}, nil))
	})

	t.Run("ShouldNotOutliveTheTrustChainOrTheMaxLifespan", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.a.SetLifetime(time.Minute)

		registration, _, err := register(t, e, nil)
		require.NoError(t, err)
		assert.True(t, registration.ExpiresAt.Equal(e.f.Now().Add(time.Minute)))

		e = newExplicitEnv(t, func(e *testEnv) { e.config.MaxLifespan = time.Second })

		registration, _, err = register(t, e, nil)
		require.NoError(t, err)
		assert.True(t, registration.ExpiresAt.Equal(e.f.Now().Add(time.Second)))
	})

	t.Run("ShouldLimitTheRateOfADomain", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.ResolutionBurstPerDomain, e.config.ResolutionRatePerDomain = 1, 0.001 })

		e.rp.SetAuthorityHints(testA)
		e.f.Fail(testHostA, http.StatusServiceUnavailable)

		_, _, err := register(t, e, nil)
		requireFederationError(t, err, "temporarily_unavailable")

		before := e.f.Requests("")
		require.NotZero(t, before)

		_, _, err = register(t, e, nil)
		requireFederationError(t, err, "temporarily_unavailable")
		assert.Equal(t, before, e.f.Requests(""))
	})

	t.Run("ShouldEndWhenAHookDoesNotReturn", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)

		e := newExplicitEnv(t, func(e *testEnv) {
			e.config.ResolutionTimeout = 50 * time.Millisecond
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error {
				<-release

				return nil
			})
		})

		_, _, err := register(t, e, nil)
		requireFederationError(t, err, "temporarily_unavailable")
	})

	t.Run("ShouldEndWithTheRequestWhileAHookIgnoresItsContext", func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		end := sync.OnceFunc(func() { close(release) })

		defer end()

		e := newExplicitEnv(t, func(e *testEnv) {
			e.config.Filter = filterFunc(func(*oauth2.ClientRegistrationMetadata) error {
				close(started)

				<-release

				return nil
			})
		})

		e.setMetadata(nil)

		compact := e.request(t, e.rp, nil, nil)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		answered := make(chan *httptest.ResponseRecorder, 1)

		go func() { answered <- e.sendWith(ctx, federation.MediaTypeEntityStatement, compact) }()

		select {
		case <-started:
		case recorder := <-answered:
			t.Fatalf("the request was answered before the hook was called: %d %s", recorder.Code, recorder.Body.String())
		case <-time.After(5 * time.Second):
			t.Fatal("the hook was not called")
		}

		cancel()

		select {
		case recorder := <-answered:
			assert.Equal(t, http.StatusServiceUnavailable, recorder.Code, recorder.Body.String())
			assert.Contains(t, recorder.Body.String(), "temporarily_unavailable")
		case <-time.After(5 * time.Second):
			t.Fatal("the request did not end")
		}

		// The place is kept until the hook returns.
		assert.Equal(t, 1, e.active())

		end()

		assert.Eventually(t, func() bool { return e.active() == 0 }, 5*time.Second, time.Millisecond)
		assert.Nil(t, e.record(t, testRP))
	})

	t.Run("ShouldNotPrintTheSecret", func(t *testing.T) {
		secret := GeneratedClientSecret{Digest: "hidden", Plain: "hidden"}

		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			for _, value := range []any{secret, &secret, struct{ Secret GeneratedClientSecret }{secret}} {
				text := fmt.Sprintf(format, value)
				assert.NotContains(t, text, "hidden")
				assert.NotContains(t, text, fmt.Sprintf("%x", "hidden"))
			}
		}
	})

	t.Run("ShouldNotEncodeOrLogTheSecret", func(t *testing.T) {
		secret := GeneratedClientSecret{Digest: "hidden", Plain: "hidden"}

		for _, value := range []any{secret, &secret, struct{ Secret GeneratedClientSecret }{secret}, map[string]any{"secret": &secret}} {
			encoded, err := json.Marshal(value)
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), "hidden")
			assert.True(t, json.Valid(encoded))

			for _, handler := range []func(w io.Writer) slog.Handler{
				func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
				func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
			} {
				var logged bytes.Buffer

				slog.New(handler(&logged)).Info("made", "secret", value)

				assert.NotContains(t, logged.String(), "hidden")
				assert.NotEmpty(t, logged.String())
			}
		}

		assert.Equal(t, slog.KindString, secret.LogValue().Kind())
	})

	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run("ShouldMakeASecretFor/"+method, func(t *testing.T) {
			e := newExplicitEnv(t)
			e.handler.config.AllowClientSecret = true

			registration, secret, err := register(t, e, map[string]any{"token_endpoint_auth_method": method, "jwks": nil})
			require.NoError(t, err)
			assert.Len(t, secret, 43)

			stored := e.record(t, testRP)
			assert.Equal(t, registration.ClientSecretDigest, stored.ClientSecretDigest)
			assert.True(t, strings.HasPrefix(stored.ClientSecretDigest, "$2a$04$"))

			data, err := json.Marshal(stored)
			require.NoError(t, err)
			assert.NotContains(t, string(data), secret)

			client, err := e.resolve(t)
			require.NoError(t, err)
			require.NotNil(t, client.GetClientSecret())
			assert.False(t, client.GetClientSecret().IsPlainText())
			assert.NoError(t, client.GetClientSecret().Compare(t.Context(), []byte(secret)))
			assert.Error(t, client.GetClientSecret().Compare(t.Context(), []byte("other")))

			e.f.SetNow(e.f.Now().Add(time.Second))

			_, next, err := register(t, e, map[string]any{"token_endpoint_auth_method": method})
			require.NoError(t, err)
			assert.NotEqual(t, secret, next)

			client, err = e.resolve(t)
			require.NoError(t, err)
			assert.Error(t, client.GetClientSecret().Compare(t.Context(), []byte(secret)))
		})
	}

	t.Run("ShouldMakeASecretForTheDefaultMethod", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.AllowClientSecret = true

		registration, secret, err := register(t, e, map[string]any{"token_endpoint_auth_method": nil})
		require.NoError(t, err)
		assert.NotEmpty(t, secret)
		assert.Equal(t, "client_secret_basic", registration.Metadata.TokenEndpointAuthMethod)
	})

	t.Run("ShouldMakeNoSecretForAnotherMethod", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.AllowClientSecret = true

		registration, secret, err := register(t, e, nil)
		require.NoError(t, err)
		assert.Empty(t, secret)
		assert.Empty(t, registration.ClientSecretDigest)
	})

	t.Run("ShouldRefuseWhatNeedsTheSecretItself", func(t *testing.T) {
		for _, tc := range []struct {
			overrides map[string]any
			detail    string
		}{
			{map[string]any{"token_endpoint_auth_method": "client_secret_jwt"}, "'client_secret_jwt' which this authorization server does not permit"},
			{map[string]any{"token_endpoint_auth_method": "client_secret_basic", "id_token_signed_response_alg": "HS256"}, "'HS256' which requires a client secret"},
			{map[string]any{"token_endpoint_auth_method": "client_secret_basic", "introspection_signed_response_alg": "HS512"}, "'HS512' which requires a client secret"},
			{map[string]any{"token_endpoint_auth_method": "none"}, "'none'"},
			{map[string]any{"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": testHostRP}, "'tls_client_auth' which this authorization server does not permit"},
		} {
			e := newExplicitEnv(t)
			e.handler.config.AllowClientSecret = true

			_, _, err := register(t, e, tc.overrides)
			requireFederationError(t, err, "invalid_client_metadata", tc.detail)
		}
	})

	t.Run("ShouldRefuseASecretWhichTheServerDoesNotSupport", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.provider.TokenEndpointAuthMethods = []string{"private_key_jwt"} })
		e.handler.config.AllowClientSecret = true

		_, _, err := register(t, e, map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
		requireFederationError(t, err, "invalid_client_metadata", "'client_secret_basic' which this authorization server does not permit")
	})

	t.Run("ShouldNotMakeASecretForAnAutomaticClient", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.types = []string{"automatic", "explicit"} })
		e.handler.config.AllowClientSecret = true
		e.setMetadata(map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

		_, err := e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
	})

	t.Run("ShouldNotServeAMethodWhichIsNoLongerPermitted", func(t *testing.T) {
		e := newExplicitEnv(t)

		_, _, err := register(t, e, nil)
		require.NoError(t, err)

		e.config.TokenEndpointAuthMethods = []string{"self_signed_tls_client_auth"}
		e.renew(t)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrInvalidMetadata)
	})

	t.Run("ShouldNotServeAClientWhoseStrategyIgnoresTheSecret", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.AllowClientSecret = true

		_, _, err := register(t, e, map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
		require.NoError(t, err)

		e.config.Strategy = strategyFunc(func(ctx context.Context, registration *oauth2.OpenIDFederationRegistration) (oauth2.Client, error) {
			registration.ClientSecretDigest = ""

			return DefaultClientStrategy{}.NewClient(ctx, registration)
		})
		e.renew(t)

		_, err = e.resolve(t)
		requireRefused(t, err, oauth2.ErrServerError)
	})

	t.Run("ShouldUseTheSecretStrategy", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			digest, plain string
			err           error
			want          string
		}{
			{"Accept", "digest", "plain", nil, ""},
			{"RefuseAnError", "digest", "plain", errors.New("failed"), "server_error"},
			{"RefuseAPlainDigest", "plain", "plain", nil, "server_error"},
			{"RefuseNoDigest", "", "plain", nil, "server_error"},
			{"RefuseNoSecret", "digest", "", nil, "server_error"},
			{"AcceptEveryPermittedCharacter", "digest", testVisible, nil, ""},
			{"RefuseAControlCharacter", "digest", "plain\x1f", nil, "server_error"},
			{"RefuseALineFeed", "digest", "plain\n", nil, "server_error"},
			{"RefuseDelete", "digest", "\x7fplain", nil, "server_error"},
			{"RefuseAnotherScript", "digest", "pl\u00e4in", nil, "server_error"},
			{"RefuseBytes", "digest", "plain\xff", nil, "server_error"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newExplicitEnv(t)
				e.handler.config.AllowClientSecret = true
				e.handler.config.SecretStrategy = func(context.Context) (secret GeneratedClientSecret, err error) {
					return GeneratedClientSecret{Digest: tc.digest, Plain: tc.plain}, tc.err
				}

				registration, secret, err := register(t, e, map[string]any{"token_endpoint_auth_method": "client_secret_basic"})

				if tc.want != "" {
					requireFederationError(t, err, tc.want)
					assert.NotContains(t, oauth2.ErrorToDebugRFC6749Error(err).Error(), "plain")
					assert.NotContains(t, err.Error(), "plain")
					assert.Nil(t, e.record(t, testRP))

					return
				}

				require.NoError(t, err)
				assert.Equal(t, "digest", registration.ClientSecretDigest)
				assert.Equal(t, tc.plain, secret)
			})
		}
	})
}

// testVisible has every character of a client secret.
//
// See: https://www.rfc-editor.org/rfc/rfc6749#appendix-A.2
const testVisible = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"

func TestExplicitRegistrationEvidence(t *testing.T) {
	const host = "client.example"

	// setup returns a client which publishes a document and the Entity Configuration.
	setup := func(t *testing.T, configuration func(entity *federationtest.Entity) string, mutate ...func(e *testEnv)) (e *explicitEnv, entity *federationtest.Entity) {
		t.Helper()

		e = newExplicitEnv(t, mutate...)

		documents, err := cimd.NewResolver(cimd.Config{Storage: storage.NewMemoryStore(), HTTPClient: e.f.HTTPClient(), Validators: []oauth2.ClientRegistrationValidator{}})
		require.NoError(t, err)

		e.provider.ClientIDMetadataDocumentResolver = documents
		e.provider.OpenIDFederationClientResolver = e.resolver

		entity = e.f.AddEntity("https://"+host+"/client", testLeaf)
		entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: e.metadata(nil)})

		published := configuration(entity)

		e.f.Handle(host, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/client" {
				rw.Header().Set("Content-Type", federation.MediaTypeEntityStatement)

				_, _ = rw.Write([]byte(published))

				return
			}

			rw.Header().Set("Content-Type", "application/json")

			_ = json.NewEncoder(rw).Encode(map[string]any{"client_id": entity.ID(), "redirect_uris": []string{"https://" + host + "/callback"}})
		}))

		return e, entity
	}

	lookup := func(t *testing.T, e *explicitEnv, id string) (client oauth2.Client) {
		t.Helper()

		client, err := oauth2.GetClient(t.Context(), e.provider, e.store, id)
		require.NoError(t, err)

		return client
	}

	for name, configuration := range map[string]func(entity *federationtest.Entity) string{
		"Valid":   (*federationtest.Entity).Configuration,
		"Invalid": func(*federationtest.Entity) string { return "a.b.c" },
	} {
		t.Run("ShouldLeaveNoneForARequestWhichAnotherPartySigned/"+name, func(t *testing.T) {
			e, entity := setup(t, configuration)

			before := lookup(t, e, entity.ID())

			entity.RotateKey()
			entity.RotateKey()

			e.refused(t, e.request(t, entity, nil, nil), http.StatusBadRequest, "invalid_trust_chain")

			assert.Equal(t, before, lookup(t, e, entity.ID()))
		})
	}

	automatic := func(e *testEnv) { e.types = []string{"automatic"} }
	required := func(e *testEnv) { e.config.RequireTrustChain = true }

	// refuse sends a lookup with the Trust Chain, which is refused.
	refuse := func(t *testing.T, e *explicitEnv, id string, chain []string, expected *oauth2.RFC6749Error) {
		t.Helper()

		_, err := e.config.Chains.ValidateTrustChain(chain)
		require.NoError(t, err)

		_, err = oauth2.GetClient(oauth2.WithOpenIDFederationTrustChain(t.Context(), chain, nil), e.provider, e.store, id)
		requireRefused(t, err, expected)
		assert.Nil(t, e.record(t, id))
	}

	for name, configuration := range map[string]func(entity *federationtest.Entity) string{
		"Valid":   (*federationtest.Entity).Configuration,
		"Invalid": func(*federationtest.Entity) string { return "a.b.c" },
	} {
		t.Run("ShouldLeaveNoneForATrustChainOfAnotherParty/"+name, func(t *testing.T) {
			e, entity := setup(t, configuration, automatic, required)

			before := lookup(t, e, entity.ID())

			entity.RotateKey()
			entity.RotateKey()

			refuse(t, e, entity.ID(), entity.Chain(testA), oauth2.ErrInvalidTrustChain)

			assert.Equal(t, before, lookup(t, e, entity.ID()))
		})

		// The lookup without a Trust Chain does not ask again for what was not published a moment ago.
		t.Run("ShouldLeaveNoneForATrustChainOfAnotherPartyWhichIsNotRequired/"+name, func(t *testing.T) {
			e, entity := setup(t, configuration, automatic)

			location := entity.ID() + "/.well-known/openid-federation"

			e.f.FailEndpoint(location, http.StatusNotFound)

			before := lookup(t, e, entity.ID())

			e.f.FailEndpoint(location, 0)

			entity.RotateKey()
			entity.RotateKey()

			refuse(t, e, entity.ID(), entity.Chain(testA), oauth2.ErrInvalidTrustChain)

			assert.Equal(t, before, lookup(t, e, entity.ID()))
		})
	}

	// Anyone can obtain the statements of the Trust Chain of an entity.
	t.Run("ShouldLeaveNoneForTheTrustChainOfTheEntity", func(t *testing.T) {
		e, entity := setup(t, func(entity *federationtest.Entity) string {
			entity.SetMetadata(federation.Metadata{federation.EntityTypeOpenIDRelyingParty: {"client_registration_types": []string{"explicit"}}})

			return entity.Configuration()
		}, automatic, required)

		before := lookup(t, e, entity.ID())

		refuse(t, e, entity.ID(), entity.Chain(testA), oauth2.ErrInvalidMetadata)

		assert.Equal(t, before, lookup(t, e, entity.ID()))
	})

	t.Run("ShouldLeaveOneForARequestWhichTheEntitySigned", func(t *testing.T) {
		e, entity := setup(t, (*federationtest.Entity).Configuration)

		lookup(t, e, entity.ID())

		e.f.Entity(testLeaf).RemoveSubordinate(entity.ID())

		e.refused(t, e.request(t, entity, nil, nil), http.StatusBadRequest, "invalid_trust_chain")

		_, err := oauth2.GetClient(t.Context(), e.provider, e.store, entity.ID())
		requireUnregistered(t, err)
	})
}

// TestExplicitRegistrationEndpoint sends requests with HTTP.
func TestExplicitRegistrationEndpoint(t *testing.T) {
	serve := func(t *testing.T, e *explicitEnv, method, contentType string, body io.Reader) (response *httptest.ResponseRecorder) {
		t.Helper()

		r := httptest.NewRequestWithContext(t.Context(), method, "https://op.example/federation/register", body)
		r.Header.Set("Content-Type", contentType)

		response = httptest.NewRecorder()

		e.handler.ServeHTTP(response, r)

		return response
	}

	requireError := func(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
		t.Helper()

		var members map[string]string

		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &members), response.Body.String())
		assert.Equal(t, code, members["error"])
		assert.NotEmpty(t, members["error_description"])
		assert.Len(t, members, 2)
		assert.Equal(t, status, response.Code)
		assert.Equal(t, "application/json", response.Header().Get("Content-Type"))
		assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	}

	t.Run("ShouldRefuseAnotherMethod", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
			e := newExplicitEnv(t)

			response := serve(t, e, method, federation.MediaTypeEntityStatement, http.NoBody)
			requireError(t, response, http.StatusMethodNotAllowed, "invalid_request")
			assert.Equal(t, http.MethodPost, response.Header().Get("Allow"))
		}
	})

	t.Run("ShouldReadNoMoreThanTheCap", func(t *testing.T) {
		e := newExplicitEnv(t)
		e.handler.config.MaxBodyBytes = 100

		body := &countingReader{}

		requireError(t, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, body), http.StatusRequestEntityTooLarge, "invalid_request")
		assert.Equal(t, 101, body.read)

		// The body is not read when the content type is not accepted.
		body = &countingReader{}

		requireError(t, serve(t, e, http.MethodPost, "text/plain", body), http.StatusBadRequest, "invalid_request")
		assert.Zero(t, body.read)
	})

	t.Run("ShouldRefuseABodyWhichCanNotBeRead", func(t *testing.T) {
		e := newExplicitEnv(t)

		requireError(t, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, io.MultiReader(strings.NewReader("a"), failingReader{})), http.StatusBadRequest, "invalid_request")
	})

	// The metadata of the authorization server can not be built without the URL, which nobody could find.
	t.Run("ShouldRegisterNothingWithoutTheURLOfTheEndpoint", func(t *testing.T) {
		l := &testErrors{}

		e := newExplicitEnv(t, func(e *testEnv) { e.config.OnError = l.add })
		e.provider.EndpointURLs.FederationRegistration = ""

		request := e.request(t, e.rp, nil, nil)

		body := &countingReader{}

		requireError(t, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, body), http.StatusInternalServerError, "server_error")
		assert.Zero(t, body.read)

		response := serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, strings.NewReader(request))
		requireError(t, response, http.StatusInternalServerError, "server_error")
		assert.NotContains(t, response.Body.String(), "URL")

		reports := l.take()
		require.Len(t, reports, 2)
		assert.Contains(t, errors.Unwrap(reports[0]).Error(), "URL of the federation registration endpoint")

		assert.Nil(t, e.record(t, testRP))
		assert.Zero(t, e.reads())
		assert.Zero(t, e.f.Requests(""))

		// Explicit Registration which is not configured is no failure of the configuration.
		e.provider.OpenIDFederationClientRegistrationTypes = []string{"automatic"}
		requireError(t, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, strings.NewReader(request)), http.StatusBadRequest, "invalid_request")
		assert.Empty(t, l.take())

		e.provider.OpenIDFederationClientRegistrationTypes = []string{"explicit"}
		e.provider.EndpointURLs.FederationRegistration = testEndpoint
		assert.Equal(t, http.StatusOK, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, strings.NewReader(request)).Code)
	})

	t.Run("ShouldRegisterWhenTheConfigurationDoesNotTellTheURLs", func(t *testing.T) {
		e := newExplicitEnv(t, func(e *testEnv) { e.config.RegistrationTypes = testExplicitTypes{} })
		e.provider.EndpointURLs.FederationRegistration = ""

		// Such a configuration also does not tell whether an identifier may be that of a Client ID Metadata Document.
		assert.Equal(t, http.StatusOK, serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, strings.NewReader(e.request(t, e.rp, nil, nil))).Code)
	})

	t.Run("ShouldAnswerTheErrors", func(t *testing.T) {
		for _, tc := range []struct {
			code    string
			status  int
			reports int
			setup   func(e *explicitEnv)
		}{
			{"invalid_trust_chain", http.StatusBadRequest, 0, func(e *explicitEnv) { e.rp.SetAuthorityHints(testLeaf) }},
			{"invalid_client_metadata", http.StatusBadRequest, 0, func(e *explicitEnv) { e.setMetadata(map[string]any{"subject_type": "other"}) }},
			{"invalid_redirect_uri", http.StatusBadRequest, 0, func(e *explicitEnv) { e.setMetadata(map[string]any{"redirect_uris": []string{"http://rp.example/"}}) }},
			{"invalid_client", http.StatusBadRequest, 0, func(e *explicitEnv) { e.provider.OpenIDFederationReservedIdentifiers = []string{testRP} }},
			{"temporarily_unavailable", http.StatusServiceUnavailable, 0, func(e *explicitEnv) {
				e.rp.SetAuthorityHints(testA)
				e.f.Fail(testHostA, http.StatusServiceUnavailable)
			}},
			{"server_error", http.StatusInternalServerError, 1, func(e *explicitEnv) { e.fault("get", errors.New("storage hidden")) }},
		} {
			t.Run(tc.code, func(t *testing.T) {
				l := &testErrors{}

				e := newExplicitEnv(t, func(e *testEnv) { e.config.OnError = l.add })
				tc.setup(e)

				response := serve(t, e, http.MethodPost, federation.MediaTypeEntityStatement, strings.NewReader(e.request(t, e.rp, nil, nil)))
				requireError(t, response, tc.status, tc.code)
				assert.Empty(t, response.Header().Values("WWW-Authenticate"))
				assert.NotContains(t, response.Body.String(), "hidden")
				assert.Len(t, l.take(), tc.reports)
			})
		}
	})
}

func TestNewRegistrationHandler(t *testing.T) {
	e := newExplicitEnv(t)

	for _, tc := range []struct {
		name   string
		mutate func(config *RegistrationConfig)
		err    string
	}{
		{"ShouldAccept", func(*RegistrationConfig) {}, ""},
		{"ShouldRequireResolver", func(c *RegistrationConfig) { c.Resolver = nil }, "resolver"},
		{"ShouldRequireResolverWhichWasMade", func(c *RegistrationConfig) { c.Resolver = &Resolver{} }, "resolver"},
		{"ShouldRequireSigner", func(c *RegistrationConfig) { c.Signer = nil }, "signer"},
		{"ShouldRequireSignerWhichIsNotNil", func(c *RegistrationConfig) { c.Signer = (*federation.StaticSigner)(nil) }, "signer"},
		{"ShouldRequireClients", func(c *RegistrationConfig) { c.Clients = nil }, "clients"},
		{"ShouldRefuseNegativeCap", func(c *RegistrationConfig) { c.MaxBodyBytes = -1 }, "MaxBodyBytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := RegistrationConfig{Resolver: e.resolver, Signer: e.op.Signer(), Clients: e.store}

			tc.mutate(&config)

			handler, err := NewRegistrationHandler(config)

			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, int64(262144), handler.config.MaxBodyBytes)

				return
			}

			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, handler)
		})
	}
}

type explicitEnv struct {
	*testEnv

	handler *RegistrationHandler
}

func newExplicitEnv(t *testing.T, mutate ...func(e *testEnv)) (e *explicitEnv) {
	t.Helper()

	defaults := func(e *testEnv) {
		e.types = []string{"explicit"}
		e.provider.HashCost = 4
		e.provider.EndpointURLs.FederationRegistration = testEndpoint
	}

	e = &explicitEnv{testEnv: newTestEnv(t, append([]func(e *testEnv){defaults}, mutate...)...)}

	var err error

	e.handler, err = NewRegistrationHandler(RegistrationConfig{Resolver: e.resolver, Signer: e.op.Signer(), Clients: e.store})
	require.NoError(t, err)

	return e
}

func (e *explicitEnv) renew(t *testing.T) {
	t.Helper()

	e.testEnv.renew(t)

	e.handler.config.Resolver = e.resolver
}

// active returns the number of pools which are not empty.
func (e *explicitEnv) active() (active int) {
	for _, l := range []*limiter{e.resolver.limits, e.resolver.explicit} {
		l.mu.Lock()

		if l.active != 0 || len(l.domains) != 0 {
			active++
		}

		l.mu.Unlock()
	}

	return active
}

func (e *explicitEnv) reads() (reads int64) {
	s := e.config.Storage.(*faultyStorage)

	return s.gets.Load() + s.counts.Load()
}

// fill stores a registration of another entity of the domain.
func (e *explicitEnv) fill(domain string) {
	if err := e.store.SetOpenIDFederationRegistration(context.Background(), &oauth2.OpenIDFederationRegistration{ID: "https://other." + domain, Domain: domain, ExpiresAt: e.f.Now().Add(time.Hour)}); err != nil {
		panic(err)
	}
}

func (e *explicitEnv) post(t *testing.T, compact string) (registration *oauth2.OpenIDFederationRegistration, request *federation.EntityStatement, secret string, err error) {
	t.Helper()

	return e.process(t.Context(), e.handler, federation.MediaTypeEntityStatement, []byte(compact))
}

// process returns the stored registration, the request and the client secret of the response.
func (e *explicitEnv) process(ctx context.Context, handler *RegistrationHandler, contentType string, body []byte) (registration *oauth2.OpenIDFederationRegistration, request *federation.EntityStatement, secret string, err error) {
	var compact string

	if compact, err = handler.process(ctx, contentType, body); err != nil {
		return nil, nil, "", err
	}

	response, err := federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationResponse, e.f.Options())
	if err != nil {
		return nil, nil, "", err
	}

	if registration, err = e.store.GetOpenIDFederationRegistration(ctx, response.Subject); err != nil {
		return nil, nil, "", err
	}

	if request, err = federation.ParseEntityStatement(registration.TrustChain[0], federation.KindExplicitRegistrationRequest, e.f.Options()); err != nil {
		return nil, nil, "", err
	}

	secret, _ = response.Metadata[federation.EntityTypeOpenIDRelyingParty]["client_secret"].(string)

	return registration, request, secret, nil
}

func (e *explicitEnv) body(t *testing.T, raw []string) (contentType string, body []byte) {
	t.Helper()

	body, err := json.Marshal(raw)
	require.NoError(t, err)

	return federation.MediaTypeTrustChain, body
}

// request returns the Explicit Registration request of the entity, which has the claims of its Entity Configuration.
func (e *explicitEnv) request(t *testing.T, entity *federationtest.Entity, mutate func(claims map[string]any), header map[string]any) (compact string) {
	t.Helper()

	return e.sign(t, entity, e.claims(t, entity, mutate), header)
}

func (e *explicitEnv) claims(t *testing.T, entity *federationtest.Entity, mutate func(claims map[string]any)) (claims map[string]any) {
	t.Helper()

	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(entity.Configuration(), ".")[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &claims))

	claims["aud"] = testOP

	if mutate != nil {
		mutate(claims)
	}

	return claims
}

func (e *explicitEnv) sign(t *testing.T, entity *federationtest.Entity, claims, header map[string]any) (compact string) {
	t.Helper()

	compact, err := federation.Sign(t.Context(), entity.Signer(), federation.TypeEntityStatement, claims, header)
	require.NoError(t, err)

	return compact
}

func (e *explicitEnv) parseRequest(t *testing.T, compact string) (request *federation.EntityStatement) {
	t.Helper()

	request, err := federation.ParseEntityStatement(compact, federation.KindExplicitRegistrationRequest, e.f.Options())
	require.NoError(t, err)

	return request
}

func redirect(uri string) (mutate func(claims map[string]any)) {
	return func(claims map[string]any) {
		testObject(testObject(claims["metadata"])["openid_relying_party"])["redirect_uris"] = []string{uri}
	}
}

func testObject(value any) (members map[string]any) {
	members, _ = value.(map[string]any)

	return members
}

// requireFederationError requires the error an anonymous caller is answered with, which has the detail and nothing that
// is hidden.
func requireFederationError(t *testing.T, err error, code string, detail ...string) {
	t.Helper()

	var refused *federation.Error

	require.Error(t, err)
	require.ErrorAs(t, err, &refused)
	require.Equal(t, code, refused.Code, "%v", err)
	require.NotEmpty(t, refused.Description)
	assert.NotContains(t, refused.Description, "hidden")

	for _, text := range detail {
		assert.Contains(t, refused.Description, text)
	}
}

// endingStorage ends the request after the second count, which is the last query before the write.
type endingStorage struct {
	oauth2.OpenIDFederationStorage

	counts atomic.Int32
	end    func()
}

func (s *endingStorage) CountOpenIDFederationRegistrations(ctx context.Context, domain string) (count int, err error) {
	if s.counts.Add(1) == 2 {
		defer s.end()
	}

	return s.OpenIDFederationStorage.CountOpenIDFederationRegistrations(ctx, domain)
}

type faultyClients struct{}

func (faultyClients) GetClient(context.Context, string) (client oauth2.Client, err error) {
	return nil, errors.New("storage hidden")
}

type testExplicitTypes struct{}

func (testExplicitTypes) GetOpenIDFederationClientRegistrationTypes(context.Context) (types []string) {
	return []string{oauth2.OpenIDFederationRegistrationTypeExplicit}
}

type countingReader struct {
	read int
}

func (r *countingReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = 'a'
	}

	r.read += len(p)

	return len(p), nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (n int, err error) {
	return 0, io.ErrUnexpectedEOF
}
