// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"encoding/json"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	. "authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/consts"
)

func TestNewRequest(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T, actual *Request)
	}{
		{
			name: "ShouldInitializeAllFields",
			check: func(t *testing.T, actual *Request) {
				assert.NotNil(t, actual.Client)
				assert.NotNil(t, actual.RequestedScope)
				assert.NotNil(t, actual.RequestedAudience)
				assert.NotNil(t, actual.GrantedScope)
				assert.NotNil(t, actual.GrantedAudience)
				assert.NotNil(t, actual.Form)
				assert.False(t, actual.RequestedAt.IsZero())
			},
		},
		{
			name: "ShouldReturnEmptyArguments",
			check: func(t *testing.T, actual *Request) {
				assert.Empty(t, actual.RequestedScope)
				assert.Empty(t, actual.RequestedAudience)
				assert.Empty(t, actual.GrantedScope)
				assert.Empty(t, actual.GrantedAudience)
				assert.Empty(t, actual.Form)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := NewRequest()
			tc.check(t, actual)
		})
	}
}

func TestRequestGetters(t *testing.T) {
	requestedAt := time.Now().UTC()
	session := &DefaultSession{Subject: "alice"}
	client := &DefaultClient{ID: "client-id"}

	r := &Request{
		RequestedAt:       requestedAt,
		Client:            client,
		RequestedScope:    Arguments{"req-scope"},
		GrantedScope:      Arguments{"granted-scope"},
		RequestedAudience: Arguments{"req-aud"},
		GrantedAudience:   Arguments{"granted-aud"},
		Form:              url.Values{"foo": []string{"bar"}},
		Session:           session,
		Lang:              language.German,
	}

	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldReturnRequestedAt",
			check: func(t *testing.T) {
				assert.Equal(t, requestedAt, r.GetRequestedAt())
			},
		},
		{
			name: "ShouldReturnClient",
			check: func(t *testing.T) {
				assert.Equal(t, client, r.GetClient())
			},
		},
		{
			name: "ShouldReturnGrantedScopes",
			check: func(t *testing.T) {
				assert.Equal(t, Arguments{"granted-scope"}, r.GetGrantedScopes())
			},
		},
		{
			name: "ShouldReturnRequestedScopes",
			check: func(t *testing.T) {
				assert.Equal(t, Arguments{"req-scope"}, r.GetRequestedScopes())
			},
		},
		{
			name: "ShouldReturnGrantedAudience",
			check: func(t *testing.T) {
				assert.Equal(t, Arguments{"granted-aud"}, r.GetGrantedAudience())
			},
		},
		{
			name: "ShouldReturnRequestedAudience",
			check: func(t *testing.T) {
				assert.Equal(t, Arguments{"req-aud"}, r.GetRequestedAudience())
			},
		},
		{
			name: "ShouldReturnForm",
			check: func(t *testing.T) {
				assert.Equal(t, url.Values{"foo": []string{"bar"}}, r.GetRequestForm())
			},
		},
		{
			name: "ShouldReturnSession",
			check: func(t *testing.T) {
				assert.Equal(t, session, r.GetSession())
			},
		},
		{
			name: "ShouldReturnLang",
			check: func(t *testing.T) {
				assert.Equal(t, language.German, r.GetLang())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestRequestSetters(t *testing.T) {
	testCases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "ShouldSetID",
			check: func(t *testing.T) {
				r := &Request{}
				r.SetID("abc")
				assert.Equal(t, "abc", r.GetID())
			},
		},
		{
			name: "ShouldGenerateIDWhenUnset",
			check: func(t *testing.T) {
				r := &Request{}
				actual := r.GetID()
				assert.NotEmpty(t, actual)
				assert.Equal(t, actual, r.GetID())
			},
		},
		{
			name: "ShouldSetRequestedAt",
			check: func(t *testing.T) {
				r := &Request{}
				now := time.Now().UTC()
				r.SetRequestedAt(now)
				assert.Equal(t, now, r.GetRequestedAt())
			},
		},
		{
			name: "ShouldSetSession",
			check: func(t *testing.T) {
				r := &Request{}
				session := &DefaultSession{Subject: "bob"}
				r.SetSession(session)
				assert.Equal(t, session, r.GetSession())
			},
		},
		{
			name: "ShouldSetRequestedScopes",
			check: func(t *testing.T) {
				r := &Request{RequestedScope: Arguments{"existing"}}
				r.SetRequestedScopes(Arguments{"one", "two"})
				assert.Equal(t, Arguments{"one", "two"}, r.GetRequestedScopes())
			},
		},
		{
			name: "ShouldSetRequestedScopesDeduplicating",
			check: func(t *testing.T) {
				r := &Request{}
				r.SetRequestedScopes(Arguments{"one", "two", "one"})
				assert.Equal(t, Arguments{"one", "two"}, r.GetRequestedScopes())
			},
		},
		{
			name: "ShouldSetRequestedAudience",
			check: func(t *testing.T) {
				r := &Request{RequestedAudience: Arguments{"existing"}}
				r.SetRequestedAudience(Arguments{"aud-1", "aud-2"})
				assert.Equal(t, Arguments{"aud-1", "aud-2"}, r.GetRequestedAudience())
			},
		},
		{
			name: "ShouldSetRequestedAudienceDeduplicating",
			check: func(t *testing.T) {
				r := &Request{}
				r.SetRequestedAudience(Arguments{"aud-1", "aud-2", "aud-1"})
				assert.Equal(t, Arguments{"aud-1", "aud-2"}, r.GetRequestedAudience())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, tc.check)
	}
}

func TestRequestSettersDeduplicateInLinearTime(t *testing.T) {
	values := make(Arguments, 0, 200000)

	for i := range 200000 {
		values = append(values, strconv.Itoa(i))
	}

	testCases := []struct {
		name string
		have func(r *Request) Arguments
	}{
		{
			name: "ShouldSetRequestedScopes",
			have: func(r *Request) Arguments {
				r.SetRequestedScopes(values)

				return r.GetRequestedScopes()
			},
		},
		{
			name: "ShouldSetRequestedAudience",
			have: func(r *Request) Arguments {
				r.SetRequestedAudience(values)

				return r.GetRequestedAudience()
			},
		},
		{
			name: "ShouldSetRequestedResource",
			have: func(r *Request) Arguments {
				r.SetRequestedResource(values)

				return r.GetRequestedResource()
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			have := tc.have(NewRequest())

			assert.Less(t, time.Since(start), 5*time.Second)
			assert.Equal(t, values, have)
		})
	}
}

func TestRequestSetRequestedResource(t *testing.T) {
	testCases := []struct {
		name     string
		have     Arguments
		expected Arguments
	}{
		{"ShouldKeepTheFirstOccurrenceInOrder", Arguments{"b", "a", "b", "c", "a"}, Arguments{"b", "a", "c"}},
		{"ShouldLeaveNilForEmpty", Arguments{}, nil},
		{"ShouldLeaveNilForNil", nil, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRequest()
			r.RequestedResource = Arguments{"stale"}

			r.SetRequestedResource(tc.have)

			assert.Equal(t, tc.expected, r.GetRequestedResource())
		})
	}
}

func TestRequestAddArguments(t *testing.T) {
	accessors := []struct {
		name string
		set  func(r *Request, values Arguments)
		add  func(r *Request, value string)
		get  func(r *Request) Arguments
	}{
		{
			name: "AppendRequestedScope",
			set:  func(r *Request, values Arguments) { r.RequestedScope = values },
			add:  func(r *Request, value string) { r.AppendRequestedScope(value) },
			get:  func(r *Request) Arguments { return r.GetRequestedScopes() },
		},
		{
			name: "AppendRequestedAudience",
			set:  func(r *Request, values Arguments) { r.RequestedAudience = values },
			add:  func(r *Request, value string) { r.AppendRequestedAudience(value) },
			get:  func(r *Request) Arguments { return r.GetRequestedAudience() },
		},
		{
			name: "GrantScope",
			set:  func(r *Request, values Arguments) { r.GrantedScope = values },
			add:  func(r *Request, value string) { r.GrantScope(value) },
			get:  func(r *Request) Arguments { return r.GetGrantedScopes() },
		},
		{
			name: "GrantAudience",
			set:  func(r *Request, values Arguments) { r.GrantedAudience = values },
			add:  func(r *Request, value string) { r.GrantAudience(value) },
			get:  func(r *Request) Arguments { return r.GetGrantedAudience() },
		},
	}

	testCases := []struct {
		name     string
		initial  Arguments
		adds     []string
		expected Arguments
	}{
		{
			name:     "ShouldAddToEmpty",
			initial:  nil,
			adds:     []string{"read"},
			expected: Arguments{"read"},
		},
		{
			name:     "ShouldAddMultiple",
			initial:  Arguments{"read"},
			adds:     []string{"write", "delete"},
			expected: Arguments{"read", "write", "delete"},
		},
		{
			name:     "ShouldNotAddDuplicate",
			initial:  Arguments{"read"},
			adds:     []string{"read"},
			expected: Arguments{"read"},
		},
		{
			name:     "ShouldNotAddDuplicateWithExisting",
			initial:  Arguments{"read", "write"},
			adds:     []string{"write"},
			expected: Arguments{"read", "write"},
		},
	}

	for _, accessor := range accessors {
		for _, tc := range testCases {
			t.Run(accessor.name+"/"+tc.name, func(t *testing.T) {
				r := &Request{}
				accessor.set(r, tc.initial)

				for _, value := range tc.adds {
					accessor.add(r, value)
				}

				assert.Equal(t, tc.expected, accessor.get(r))
			})
		}
	}
}

func TestRequestMerge(t *testing.T) {
	testCases := []struct {
		name  string
		setup func() (target *Request, source *Request)
		check func(t *testing.T, target *Request, source *Request)
	}{
		{
			name: "ShouldMergeAllFieldsFromSource",
			setup: func() (*Request, *Request) {
				source := &Request{
					ID:                "123",
					RequestedAt:       time.Now().UTC(),
					Client:            &DefaultClient{ID: "123"},
					RequestedScope:    Arguments{"scope-3", "scope-4"},
					RequestedAudience: Arguments{"aud-3", "aud-4"},
					GrantedScope:      Arguments{"scope-1", "scope-2"},
					GrantedAudience:   Arguments{"aud-1", "aud-2"},
					Form:              url.Values{"foo": []string{"fasdf"}},
					Session:           new(DefaultSession),
				}
				target := &Request{
					RequestedAt:    time.Now().UTC(),
					Client:         &DefaultClient{},
					RequestedScope: Arguments{},
					GrantedScope:   Arguments{},
					Form:           url.Values{},
					Session:        new(DefaultSession),
				}

				return target, source
			},
			check: func(t *testing.T, target *Request, source *Request) {
				assert.EqualValues(t, source.RequestedAt, target.RequestedAt)
				assert.EqualValues(t, source.Client, target.Client)
				assert.EqualValues(t, source.RequestedScope, target.RequestedScope)
				assert.EqualValues(t, source.RequestedAudience, target.RequestedAudience)
				assert.EqualValues(t, source.GrantedScope, target.GrantedScope)
				assert.EqualValues(t, source.GrantedAudience, target.GrantedAudience)
				assert.EqualValues(t, source.Form, target.Form)
				assert.EqualValues(t, source.Session, target.Session)
				assert.EqualValues(t, source.ID, target.ID)
			},
		},
		{
			name: "ShouldNotDuplicateExistingScopes",
			setup: func() (*Request, *Request) {
				source := &Request{
					ID:             "123",
					Client:         &DefaultClient{},
					RequestedScope: Arguments{"scope-1", "scope-2"},
					GrantedScope:   Arguments{"granted-1"},
					Form:           url.Values{},
					Session:        new(DefaultSession),
				}
				target := &Request{
					RequestedScope: Arguments{"scope-1"},
					GrantedScope:   Arguments{"granted-1"},
					Form:           url.Values{},
				}

				return target, source
			},
			check: func(t *testing.T, target *Request, source *Request) {
				assert.ElementsMatch(t, Arguments{"scope-1", "scope-2"}, target.RequestedScope)
				assert.ElementsMatch(t, Arguments{"granted-1"}, target.GrantedScope)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			target, source := tc.setup()
			target.Merge(source)
			tc.check(t, target, source)
		})
	}
}

func TestRequestSanitize(t *testing.T) {
	build := func() *Request {
		return &Request{
			RequestedAt:    time.Now().UTC(),
			Client:         &DefaultClient{ID: "123"},
			RequestedScope: Arguments{"asdff"},
			GrantedScope:   Arguments{"asdf"},
			Form: url.Values{
				"foo": []string{"fasdf"},
				"bar": []string{"fasdf", "faaaa"},
				"baz": []string{"fasdf"},

				consts.FormParameterGrantType:    []string{consts.GrantTypeAuthorizationCode},
				consts.FormParameterResponseType: []string{consts.ResponseTypeImplicitFlowIDToken},
				consts.FormParameterClientID:     []string{"1234"},
				consts.FormParameterScope:        []string{"read"},
			},
			Session: new(DefaultSession),
		}
	}

	testCases := []struct {
		name  string
		check func(t *testing.T, a *Request)
	}{
		{
			name: "ShouldPreserveAllowedParameters",
			check: func(t *testing.T, a *Request) {
				b := a.Sanitize([]string{"bar", "baz"})

				assert.NotEqual(t, a.Form.Encode(), b.GetRequestForm().Encode())

				assert.Empty(t, b.GetRequestForm().Get("foo"))
				assert.Equal(t, "fasdf", b.GetRequestForm().Get("bar"))
				assert.Equal(t, []string{"fasdf", "faaaa"}, b.GetRequestForm()["bar"])
				assert.Equal(t, "fasdf", b.GetRequestForm().Get("baz"))
			},
		},
		{
			name: "ShouldNotMutateOriginal",
			check: func(t *testing.T, a *Request) {
				_ = a.Sanitize([]string{"bar", "baz"})

				assert.Equal(t, "fasdf", a.GetRequestForm().Get("foo"))
				assert.Equal(t, "fasdf", a.GetRequestForm().Get("bar"))
				assert.Equal(t, []string{"fasdf", "faaaa"}, a.GetRequestForm()["bar"])
				assert.Equal(t, "fasdf", a.GetRequestForm().Get("baz"))
				assert.Equal(t, consts.GrantTypeAuthorizationCode, a.GetRequestForm().Get(consts.FormParameterGrantType))
				assert.Equal(t, consts.ResponseTypeImplicitFlowIDToken, a.GetRequestForm().Get(consts.FormParameterResponseType))
				assert.Equal(t, "1234", a.GetRequestForm().Get(consts.FormParameterClientID))
				assert.Equal(t, "read", a.GetRequestForm().Get(consts.FormParameterScope))
			},
		},
		{
			name: "ShouldAlwaysPreserveStandardParameters",
			check: func(t *testing.T, a *Request) {
				b := a.Sanitize(nil)

				assert.Equal(t, consts.GrantTypeAuthorizationCode, b.GetRequestForm().Get(consts.FormParameterGrantType))
				assert.Equal(t, consts.ResponseTypeImplicitFlowIDToken, b.GetRequestForm().Get(consts.FormParameterResponseType))
				assert.Equal(t, "1234", b.GetRequestForm().Get(consts.FormParameterClientID))
				assert.Equal(t, "read", b.GetRequestForm().Get(consts.FormParameterScope))
				assert.Empty(t, b.GetRequestForm().Get("foo"))
				assert.Empty(t, b.GetRequestForm().Get("bar"))
				assert.Empty(t, b.GetRequestForm().Get("baz"))
			},
		},
		{
			name: "ShouldPreserveIDInSanitizedCopy",
			check: func(t *testing.T, a *Request) {
				a.ID = "request-id"
				b := a.Sanitize(nil)

				assert.Equal(t, "request-id", b.GetID())
			},
		},
		{
			name: "ShouldGenerateIDIfMissing",
			check: func(t *testing.T, a *Request) {
				b := a.Sanitize(nil)
				b.GetID()
				assert.NotEmpty(t, b.GetID())
				assert.Equal(t, a.ID, b.GetID())
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t, build())
		})
	}
}

func TestRequestAuthorizationDetailsSettersCopy(t *testing.T) {
	details := AuthorizationDetails{{Type: "a", Actions: []string{"read"}}}

	r := NewRequest()
	r.SetRequestedAuthorizationDetails(details)
	r.SetGrantedAuthorizationDetails(details)

	details[0].Actions[0] = "write"

	assert.Equal(t, "read", r.GetRequestedAuthorizationDetails()[0].Actions[0])
	assert.Equal(t, "read", r.GetGrantedAuthorizationDetails()[0].Actions[0])
}

func TestRequestMergeAuthorizationDetails(t *testing.T) {
	source := NewRequest()
	source.SetRequestedAuthorizationDetails(AuthorizationDetails{{Type: "a", Actions: []string{"read"}}})
	source.SetGrantedAuthorizationDetails(AuthorizationDetails{{Type: "a", Actions: []string{"read"}, Identifier: new("enriched")}})

	target := NewRequest()
	target.Merge(source)

	assert.Equal(t, source.GetRequestedAuthorizationDetails(), target.GetRequestedAuthorizationDetails())
	assert.Equal(t, source.GetGrantedAuthorizationDetails(), target.GetGrantedAuthorizationDetails())

	target.GetGrantedAuthorizationDetails()[0].Actions[0] = "write"
	assert.Equal(t, "read", source.GetGrantedAuthorizationDetails()[0].Actions[0])

	empty := NewRequest()
	target.Merge(empty)
	assert.Len(t, target.GetGrantedAuthorizationDetails(), 1)
}

func TestRequestAuthorizationDetailsJSONPersistence(t *testing.T) {
	r := NewRequest()
	r.SetRequestedAuthorizationDetails(AuthorizationDetails{{Type: "a", Extra: map[string]any{"k": "v"}}})
	r.SetGrantedAuthorizationDetails(AuthorizationDetails{{Type: "a", Identifier: new("x"), Extra: map[string]any{"k": "v"}}})

	data, err := json.Marshal(r)
	require.NoError(t, err)

	assert.Contains(t, string(data), `"authorizationDetails":[{`)
	assert.Contains(t, string(data), `"grantedAuthorizationDetails":[{`)

	decoded := &Request{}
	require.NoError(t, json.Unmarshal(data, decoded))

	assert.Equal(t, r.GetRequestedAuthorizationDetails(), decoded.GetRequestedAuthorizationDetails())
	assert.Equal(t, r.GetGrantedAuthorizationDetails(), decoded.GetGrantedAuthorizationDetails())
}

func TestRequestSanitizeKeepsAuthorizationDetails(t *testing.T) {
	r := NewRequest()
	r.SetGrantedAuthorizationDetails(AuthorizationDetails{{Type: "a"}})

	assert.Equal(t, r.GetGrantedAuthorizationDetails(), r.Sanitize(nil).GetGrantedAuthorizationDetails())
}

func TestRequestClaimsSetterCopies(t *testing.T) {
	claims := &ClaimsRequest{IDToken: map[string]*ClaimRequest{"acr": {Essential: true, Values: []any{"gold"}}}}

	r := NewRequest()
	r.SetClaims(claims)

	claims.IDToken["acr"].Values[0] = "silver"

	assert.Equal(t, "gold", r.GetClaims().IDToken["acr"].Values[0])

	r.SetClaims(nil)
	assert.Nil(t, r.GetClaims())
}

func TestRequestMergeClaims(t *testing.T) {
	source := NewRequest()
	source.SetClaims(&ClaimsRequest{IDToken: map[string]*ClaimRequest{"acr": {Essential: true, Values: []any{"gold"}}}})

	target := NewRequest()
	target.Merge(source)

	require.Equal(t, source.GetClaims(), target.GetClaims())

	target.GetClaims().IDToken["acr"].Values[0] = "silver"
	assert.Equal(t, "gold", source.GetClaims().IDToken["acr"].Values[0])

	target.Merge(NewRequest())
	assert.NotNil(t, target.GetClaims())
}

func TestRequestClaimsJSONPersistence(t *testing.T) {
	r := NewRequest()
	r.SetClaims(&ClaimsRequest{
		IDToken:  map[string]*ClaimRequest{"acr": {Essential: true, Values: []any{"gold"}}, "auth_time": nil},
		UserInfo: map[string]*ClaimRequest{},
	})

	data, err := json.Marshal(r)
	require.NoError(t, err)

	assert.Contains(t, string(data), `"claims":{`)
	assert.Contains(t, string(data), `"auth_time":null`)
	assert.Contains(t, string(data), `"userinfo":{}`)

	decoded := &Request{}
	require.NoError(t, json.Unmarshal(data, decoded))

	assert.Equal(t, r.GetClaims(), decoded.GetClaims())
	assert.NotNil(t, decoded.GetClaims().UserInfo)
	assert.Contains(t, decoded.GetClaims().IDToken, "auth_time")

	empty, err := json.Marshal(NewRequest())
	require.NoError(t, err)
	assert.NotContains(t, string(empty), `"claims"`)
}

func TestRequestSanitizeKeepsClaims(t *testing.T) {
	r := NewRequest()
	r.SetClaims(&ClaimsRequest{UserInfo: map[string]*ClaimRequest{"email": nil}})

	sanitized, ok := r.Sanitize(nil).(ClaimsRequester)
	require.True(t, ok)

	assert.Equal(t, r.GetClaims(), sanitized.GetClaims())
}

func TestClaimsRequesterInterfaces(t *testing.T) {
	var (
		_ ClaimsRequester    = (*Request)(nil)
		_ AuthorizeRequester = (*AuthorizeRequest)(nil)
		_ AccessRequester    = (*AccessRequest)(nil)
	)

	var authorize AuthorizeRequester = NewAuthorizeRequest()

	authorize.SetClaims(&ClaimsRequest{})
	assert.NotNil(t, authorize.GetClaims())

	var access AccessRequester = NewAccessRequest(nil)

	access.SetClaims(&ClaimsRequest{})
	assert.NotNil(t, access.GetClaims())
}
