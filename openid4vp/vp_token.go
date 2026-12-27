// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package openid4vp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"authelia.com/provider/oauth2/clock"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/openid4vp/dcql"
	"authelia.com/provider/oauth2/token/claimspath"
	"authelia.com/provider/oauth2/token/sdjwt"
	"authelia.com/provider/oauth2/token/sdjwtvc"
	"authelia.com/provider/oauth2/token/x5c"
)

// ValidateVPToken validates the vp_token JSON object of a response against the transaction. OpenID4VP 1.0 Section
// 8.6.
//
// Entries are processed in query order. Each presentation is verified as an SD-JWT VC, its Key Binding JWT is bound
// to the transaction nonce and to the full Client Identifier, or for FlowDCAPI to the transaction Origin prefixed with
// origin:, with or without one trailing slash (OpenID4VP 1.0 Appendix A.4), it is matched against its Credential
// Query and then passed to the PresentationPolicy. A presentation which fails is discarded with a Reason made of
// fixed sentinel text; the accepted ones must still satisfy the query.
//
// A returned error means the VP Token is rejected and wraps ErrVPTokenFormat, ErrNonceMismatch or dcql.ErrNotSatisfied.
// The outcome returned with it has no presentations, Rejected set to the text of that sentinel, and for
// dcql.ErrNotSatisfied the discards which caused it. An invalid configuration or transaction returns no outcome.
func (v *Verifier) ValidateVPToken(ctx context.Context, transaction *Transaction, token []byte) (outcome *Outcome, err error) {
	config := v.Config

	if err = config.Validate(); err != nil {
		return nil, err
	}

	if transaction == nil || transaction.Query == nil {
		return nil, fmt.Errorf("%w: the transaction or its query is missing", ErrInvalidParams)
	}

	// ASVS v5.0.0-16.5.3: a missing value must not fail open, so there is no validation without the origin which the
	// audience is made of.
	if transaction.Flow == FlowDCAPI && transaction.Origin == "" {
		return nil, fmt.Errorf("%w: the digital credentials api transaction has no origin", ErrInvalidParams)
	}

	var entries map[string][]string

	if entries, err = decodeVPToken(token, transaction.Query, config.MaxPresentations); err != nil {
		return rejected(nil, ErrVPTokenFormat, err)
	}

	validator := newPresentationValidator(ctx, &config, transaction)

	var results []*presentationResult

	for i := range transaction.Query.Credentials {
		query := &transaction.Query.Credentials[i]

		for index, raw := range entries[query.ID] {
			result := validator.validate(ctx, query, index, raw)

			// OpenID4VP 1.0 Section 14.1.2.
			// ASVS v5.0.0-10.5.1: a replayed token must be refused, so another nonce refuses the entire response.
			if errors.Is(result.err, sdjwt.ErrKeyBindingNonce) {
				return rejected(nil, ErrNonceMismatch, fmt.Errorf("%w: %w", ErrNonceMismatch, sdjwt.ErrKeyBindingNonce))
			}

			results = append(results, result)
		}
	}

	outcome = &Outcome{Presentations: map[string][]*Presentation{}}
	presented := map[string]int{}

	for _, result := range results {
		if result.err == nil {
			result.err = validator.check(ctx, result)
		}

		if result.err != nil {
			outcome.Discarded = append(outcome.Discarded, &Discarded{QueryID: result.queryID, Index: result.index, Reason: discardReason(result.err)})

			continue
		}

		outcome.Presentations[result.queryID] = append(outcome.Presentations[result.queryID], result.presentation)
		presented[result.queryID]++
	}

	// OpenID4VP 1.0 Section 8.6 step 3.
	// ASVS v5.0.0-2.2.3: related data must be consistent, so the accepted presentations must satisfy the query.
	if err = transaction.Query.Satisfied(presented); err != nil {
		return rejected(outcome, dcql.ErrNotSatisfied, err)
	}

	return outcome, nil
}

type presentationResult struct {
	queryID      string
	index        int
	presentation *Presentation
	credential   *sdjwtvc.VerifiedCredential
	err          error
}

type presentationValidator struct {
	config      *Config
	transaction *Transaction
	policyView  *Transaction
	verifier    *sdjwtvc.Verifier
	options     *dcql.MatchOptions
}

func newPresentationValidator(ctx context.Context, config *Config, transaction *Transaction) *presentationValidator {
	// The PresentationPolicy never receives the private decryption key.
	policyView := new(*transaction)
	// ASVS v5.0.0-15.3.1: only the required fields may be returned, so the policy never gets the private key.
	policyView.DecryptionKey = nil

	// The status is checked by validate once the credential matched its query. Token Status List Section 8.3.
	credential := config.Credential
	credential.AllowUncheckedStatus = true

	return &presentationValidator{
		config:      config,
		transaction: transaction,
		policyView:  policyView,
		verifier: &sdjwtvc.Verifier{
			Anchors:    config.Anchors,
			Resolver:   config.Resolver,
			Binder:     config.Binder,
			Revocation: config.Revocation,
			Policy:     credential,
			Clock:      clock.GetClock(ctx, config.Clock),
		},
		options: &dcql.MatchOptions{
			Formats:     []dcql.Format{dcql.SDJWTVC},
			Authorities: config.Authorities,
			Types:       config.Types,
		},
	}
}

// validate verifies one presentation and matches it against its Credential Query. OpenID4VP 1.0 Section 8.6 step 2.a
// to 2.d.
func (p *presentationValidator) validate(ctx context.Context, query *dcql.CredentialQuery, index int, raw string) (result *presentationResult) {
	result = &presentationResult{queryID: query.ID, index: index}

	// ASVS v5.0.0-15.2.2: resource use must be bounded, so a presentation larger than MaxPresentationBytes is not
	// parsed.
	if len(raw) > p.config.MaxPresentationBytes {
		result.err = ErrPresentationTooLarge

		return result
	}

	parsed, err := sdjwt.Parse(raw)
	if err != nil {
		result.err = err

		return result
	}

	// A presentation carrying another nonce rejects the response whichever other check fails. OpenID4VP 1.0 Section
	// 14.1.2.
	// ASVS v5.0.0-10.5.1: a replayed token must be refused, so the nonce must be that of the transaction.
	if parsed.KeyBindingJWT != "" && keyBindingNonceMismatch(parsed.KeyBindingJWT, p.transaction.Nonce) {
		result.err = fmt.Errorf("%w: %w", sdjwt.ErrKeyBindingInvalid, sdjwt.ErrKeyBindingNonce)

		return result
	}

	// OpenID4VP 1.0 Section 5.9.1, Section 14.1.2 and Appendix B.3.6.
	// ASVS v5.0.0-9.1.2, v5.0.0-9.2.1, v5.0.0-10.5.1: a token must have an algorithm of the allowlist, a limited age
	// and the nonce of the transaction.
	kb := &sdjwt.KeyBindingPolicy{
		Nonce:               p.transaction.Nonce,
		SignatureAlgorithms: p.config.KeyBindingAlgs,
		MaxAge:              p.config.KeyBindingMaxAge,
	}

	// OpenID4VP 1.0 Appendix A.4.
	if p.transaction.Flow == FlowDCAPI {
		// ASVS v5.0.0-9.2.3: a service must only accept tokens for its own audience, which is the origin of the page.
		kb.Audiences = []string{audiencePrefixOrigin + p.transaction.Origin, audiencePrefixOrigin + p.transaction.Origin + "/"}
	} else {
		// ASVS v5.0.0-9.2.3: a service must only accept tokens for its own audience, which is the Client Identifier.
		kb.Audience = p.transaction.ClientID
	}

	// A Key Binding JWT is required unless the query waives Cryptographic Holder Binding, and is always verified when
	// present. OpenID4VP 1.0 Section 6.1 and Section 8.6 step 2.c.
	if !query.HolderBindingRequired() && parsed.KeyBindingJWT == "" {
		kb = nil
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature must be verified with a key from a trusted source, which are the
	// configured anchors or resolver.
	if result.credential, err = p.verifier.Verify(ctx, raw, kb); err != nil {
		result.err = err

		return result
	}

	// HAIP 1.0 Section 6.1.1.1.
	// ASVS v5.0.0-9.1.1: possession of the holder key must be proven by a signature, unless AllowUnboundPresentation is
	// on, which is not the default.
	if _, bound := result.credential.Payload[claimConfirmation]; bound && kb == nil && !p.config.AllowUnboundPresentation {
		result.err = ErrUnboundPresentation

		return result
	}

	if result.presentation, result.err = p.view(ctx, query, parsed, result.credential); result.err != nil {
		return result
	}

	// Token Status List Section 8.3: the status is checked only for a credential found valid and matching its query.
	// ASVS v5.0.0-16.5.3: a failed check must not fail open, so a status which is not accepted or unknown discards the
	// credential unless configured otherwise.
	if result.credential.StatusValue, result.credential.StatusChecked, result.err = sdjwtvc.CheckStatus(ctx, p.config.Status, result.credential.Status, p.config.Credential); result.err != nil {
		result.presentation = nil

		return result
	}

	result.presentation.StatusChecked = result.credential.StatusChecked
	result.presentation.StatusValue = result.credential.StatusValue

	return result
}

// keyBindingNonceMismatch reports whether the unverified payload of a decodable Key Binding JWT lacks the nonce. An
// undecodable Key Binding JWT is left to verification.
func keyBindingNonceMismatch(kbjwt, nonce string) bool {
	parts := strings.Split(kbjwt, ".")
	if len(parts) != compactJWSParts {
		return false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}

	var claims map[string]any

	// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
	// members are refused.
	if err = strictjson.Unmarshal(payload, &claims); err != nil {
		return false
	}

	value, ok := claims[claimNonce].(string)

	return !ok || value != nonce
}

// view matches the verified credential against its Credential Query and builds the serializable Presentation.
// OpenID4VP 1.0 Section 8.6 step 2.b and Section 14.9.
func (p *presentationValidator) view(ctx context.Context, query *dcql.CredentialQuery, parsed *sdjwt.SDJWT, credential *sdjwtvc.VerifiedCredential) (presentation *Presentation, err error) {
	var chain []*x509.Certificate

	// The chain matched against trusted_authorities is the one in the credential, without the anchor. OpenID4VP 1.0
	// Section 6.1.1.1.
	if credential.Issuer.Mechanism == sdjwtvc.MechanismX5C {
		if chain, err = x5c.ChainFromCompactJWS(parsed.IssuerSignedJWT); err != nil {
			return nil, err
		}
	}

	view := &dcql.Credential{
		Format:       dcql.FormatSDJWTVC,
		Types:        append([]string{credential.Type}, credential.AlsoKnownAs...),
		Claims:       credential.Payload,
		Certificates: chain,
		HolderBound:  credential.HolderKey != nil,
		Issuer:       credential.Issuer.ClaimedIssuer,
		IssuerKey:    credential.Issuer.Key,
	}

	var match *dcql.Match

	if match, err = query.Match(ctx, view, p.options); err != nil {
		return nil, err
	}

	presentation = &Presentation{
		QueryID:            query.ID,
		Format:             dcql.FormatSDJWTVC,
		Type:               credential.Type,
		AlsoKnownAs:        credential.AlsoKnownAs,
		Claims:             credential.Payload,
		Status:             credential.Status,
		IssuerMechanism:    credential.Issuer.Mechanism,
		IssuerCertificates: make([][]byte, 0, len(chain)),
		ClaimedIssuer:      credential.Issuer.ClaimedIssuer,
		IssuerBound:        p.issuerBound(credential.Issuer),
		HolderBound:        view.HolderBound,
		Match:              match,
	}

	for _, certificate := range chain {
		presentation.IssuerCertificates = append(presentation.IssuerCertificates, certificate.Raw)
	}

	if credential.HolderKey != nil {
		public := credential.HolderKey.Public()
		presentation.HolderKey = &public
	}

	presentation.Unrequested = unrequested(query, match, credential.Disclosures)

	return presentation, nil
}

// issuerBound reports whether iss is authenticated: it is set and the Binder, which runs for every mechanism,
// accepted the credential. Neither x5c nor a resolver authenticates iss alone. SD-JWT VC Section 2.5, OpenID4VP 1.0
// Section 14.4.
func (p *presentationValidator) issuerBound(identity *sdjwtvc.IssuerIdentity) bool {
	return identity.ClaimedIssuer != "" && p.config.Binder != nil
}

// check passes a verified presentation to the PresentationPolicy. OpenID4VP 1.0 Section 8.6 step 2.e.
func (p *presentationValidator) check(ctx context.Context, result *presentationResult) (err error) {
	result.presentation.Credential = result.credential

	defer func() {
		result.presentation.Credential = nil
	}()

	// ASVS v5.0.0-16.5.3: a failed check must not fail open, so any error of the policy discards the presentation.
	if err = p.config.Policy.CheckPresentation(ctx, p.policyView, result.presentation); err != nil {
		return ErrPolicy
	}

	return nil
}

// decodeVPToken decodes the VP Token with a token stream so that a repeated key is refused and the presentations are
// limited as they are read. Invalid UTF-8 is refused. OpenID4VP 1.0 Section 8.1.
func decodeVPToken(token []byte, query *dcql.Query, limit int) (entries map[string][]string, err error) {
	decoder := jsontext.NewDecoder(bytes.NewBuffer(token))

	if !nextDelim(decoder, '{') {
		return nil, fmt.Errorf("%w: the vp token is not a json object", ErrVPTokenFormat)
	}

	queries := make(map[string]*dcql.CredentialQuery, len(query.Credentials))

	for i := range query.Credentials {
		queries[query.Credentials[i].ID] = &query.Credentials[i]
	}

	entries = map[string][]string{}
	total := 0

	for decoder.PeekKind() != '}' {
		name, err := decoder.ReadToken()

		switch {
		// ASVS v5.0.0-1.5.2, v5.0.0-1.5.3: untrusted data must be decoded safely and by consistent parsers, so repeated
		// members are refused.
		case errors.Is(err, jsontext.ErrDuplicateName):
			return nil, fmt.Errorf("%w: a key is repeated", ErrVPTokenFormat)
		case err != nil:
			return nil, fmt.Errorf("%w: the vp token is not a json object", ErrVPTokenFormat)
		}

		key := name.String()

		credential, ok := queries[key]
		// ASVS v5.0.0-2.2.1: input must be validated against an allowlist, so only the identifiers of the query are
		// accepted.
		if !ok {
			return nil, fmt.Errorf("%w: a key is not the id of a credential query", ErrVPTokenFormat)
		}

		if entries[key], err = decodeVPTokenEntry(decoder, credential, &total, limit); err != nil {
			return nil, err
		}
	}

	if !nextDelim(decoder, '}') {
		return nil, fmt.Errorf("%w: the vp token is not a json object", ErrVPTokenFormat)
	}

	if _, err = decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the vp token has trailing data", ErrVPTokenFormat)
	}

	return entries, nil
}

// decodeVPTokenEntry decodes the array of one Credential Query: non-empty, of strings, and of one element unless
// multiple is set. OpenID4VP 1.0 Section 8.1.
func decodeVPTokenEntry(decoder *jsontext.Decoder, credential *dcql.CredentialQuery, total *int, limit int) (presentations []string, err error) {
	if !nextDelim(decoder, '[') {
		return nil, fmt.Errorf("%w: a value is not an array", ErrVPTokenFormat)
	}

	for decoder.PeekKind() != ']' {
		presentation, err := decoder.ReadToken()
		if err != nil || presentation.Kind() != '"' {
			return nil, fmt.Errorf("%w: a presentation is not a string", ErrVPTokenFormat)
		}

		// ASVS v5.0.0-15.2.2: resource use must be bounded, so the number of presentations is limited as they are read.
		if *total++; *total > limit {
			return nil, fmt.Errorf("%w: the vp token holds more presentations than permitted", ErrVPTokenFormat)
		}

		presentations = append(presentations, presentation.String())
	}

	switch {
	case !nextDelim(decoder, ']'):
		return nil, fmt.Errorf("%w: a value is not an array", ErrVPTokenFormat)
	case len(presentations) == 0:
		return nil, fmt.Errorf("%w: a value is an empty array", ErrVPTokenFormat)
	// ASVS v5.0.0-2.2.3: related data must be consistent, so a query which permits one presentation gets no more.
	case len(presentations) > 1 && !credential.Multiple:
		return nil, fmt.Errorf("%w: a credential query without multiple has more than one presentation", ErrVPTokenFormat)
	}

	return presentations, nil
}

func nextDelim(decoder *jsontext.Decoder, delim jsontext.Kind) bool {
	token, err := decoder.ReadToken()

	return err == nil && token.Kind() == delim
}

// rejected returns the outcome of a rejected VP Token, which keeps the discards and no presentation.
func rejected(outcome *Outcome, sentinel, cause error) (*Outcome, error) {
	if outcome == nil {
		outcome = &Outcome{}
	}

	outcome.Presentations = nil
	outcome.Rejected = sentinel.Error()

	return outcome, cause
}

// discardReason joins the text of every known sentinel err wraps, so no presentation content reaches the outcome.
func discardReason(err error) string {
	var parts []string

	// ASVS v5.0.0-16.5.1: an error must not expose sensitive data, so a reason is only made of fixed texts.
	for _, sentinel := range discardReasons {
		if errors.Is(err, sentinel) {
			parts = append(parts, sentinel.Error())
		}
	}

	if len(parts) == 0 {
		return reasonUnknown
	}

	return strings.Join(parts, ": ")
}

// unrequested returns the paths of the disclosed claims that no claim of the matched set selects, neither as the
// claim, inside it, nor as a parent on the way to it. OpenID4VP 1.0 Section 6.4.1.
func unrequested(query *dcql.CredentialQuery, match *dcql.Match, disclosures []*sdjwt.Disclosure) (paths []claimspath.Pointer) {
	var requested []claimspath.Pointer

	for _, claim := range query.Claims {
		if match.ClaimSet < 0 || slices.Contains(match.ClaimIDs, claim.ID) {
			requested = append(requested, claim.Path)
		}
	}

	for _, disclosure := range disclosures {
		if !slices.ContainsFunc(requested, func(pointer claimspath.Pointer) bool { return covers(pointer, disclosure.Path) }) {
			paths = append(paths, disclosure.Path)
		}
	}

	slices.SortFunc(paths, func(a, b claimspath.Pointer) int { return strings.Compare(a.String(), b.String()) })

	return paths
}

// covers reports whether the concrete path lies on the selection of the pointer: every component both have in common
// matches, a wildcard matching any index. OpenID4VP 1.0 Section 7.1.
func covers(pointer, path claimspath.Pointer) bool {
	for i := range min(len(pointer), len(path)) {
		component, concrete := pointer[i], path[i]

		switch {
		case component.IsKey():
			if !concrete.IsKey() || component.KeyName() != concrete.KeyName() {
				return false
			}
		case component.IsIndex():
			if !concrete.IsIndex() || component.IndexValue() != concrete.IndexValue() {
				return false
			}
		case component.IsWildcard():
			if !concrete.IsIndex() {
				return false
			}
		}
	}

	return true
}
