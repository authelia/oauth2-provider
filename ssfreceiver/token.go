// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package ssfreceiver

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/internal/strictjson"
	"authelia.com/provider/oauth2/token/jwt"
)

// reject returns a copy of the fixed error, so a caller can not change it.
func reject(fixed *SetError) (event *ReceivedEvent, serr *SetError, err error) {
	c := *fixed

	return nil, &c, nil
}

// validate returns the event of a SET received on the stream of the record, which the caller looked up from the
// request and never from the SET. A SET that is refused gives the SetError to report to the Transmitter. The err is a
// failure that is not a fault of the SET, such as the keys of the Transmitter being unreachable, which the Transmitter
// is not told is a SET error so that it delivers the SET again.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2.4
// See: https://www.rfc-editor.org/rfc/rfc8417#section-5.1
// See: https://openid.net/specs/openid-sharedsignals-framework-1_0.html#section-4.1
//
//nolint:gocyclo
func (r *Receiver) validate(ctx context.Context, record *StreamRecord, token string) (event *ReceivedEvent, serr *SetError, err error) {
	switch {
	case record == nil || record.Issuer == "":
		return nil, nil, errors.New("ssfreceiver: the stream record has no issuer")
	case r.Config.Strategy == nil:
		return nil, nil, errors.New("ssfreceiver: the strategy is not configured")
	}

	var (
		jwe       *jose.JSONWebEncryption
		signed    = token
		encrypted = jwt.IsEncryptedJWT(token)
		keyAlgs   = asymmetricKeyAlgorithms(ctx, r.Config.Strategy)
	)

	if encrypted {
		// RFC 8417 Section 5.1: no secret is shared with a Transmitter, so only an asymmetric key management
		// algorithm is accepted.
		// ASVS v5.0.0-9.1.2: Only permitted algorithms are used. The key management algorithm is checked before
		// anything is decrypted.
		if alg, ok := compactAlgorithm(token); !ok {
			return reject(errSetMalformed)
		} else if !slices.Contains(keyAlgs, jose.KeyAlgorithm(alg)) {
			return reject(errSetKeyAlgorithm)
		}

		if signed, _, jwe, err = r.Config.Strategy.Decrypt(ctx, token, jwt.WithKeyAlgorithm(keyAlgs...)); err != nil {
			if serr, err = decryptFault(err); err != nil {
				return nil, nil, err
			}

			return reject(serr)
		}

		// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: Unsigned assertions are refused. An encrypted SET must nest a signed one.
		if !jwt.IsSignedJWT(signed) {
			return reject(errSetNotNested)
		}
	} else if !jwt.IsSignedJWT(token) {
		// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: Unsigned assertions are refused.
		return reject(errSetNotCompact)
	}

	algs := r.signingAlgs()

	// The algorithm is read here only to tell an algorithm that is not allowed from a SET that is malformed. The
	// strategy is given the same algorithms, and enforces them.
	// ASVS v5.0.0-9.1.2: Only permitted algorithms verify a token. The algorithm is checked before a key is fetched.
	if alg, ok := compactAlgorithm(signed); !ok {
		return reject(errSetMalformed)
	} else if !slices.Contains(algs, jose.SignatureAlgorithm(alg)) {
		return reject(errSetSigningAlgorithm)
	}

	var decoded *jwt.Token

	// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1: The signature is verified before the content is used, with a key of the
	// Transmitter.
	if decoded, err = r.Config.Strategy.Decode(ctx, signed, jwt.WithKeyFunc(r.keyFunc(record)), jwt.WithSigAlgorithm(algs...), jwt.WithKeyAlgorithm(keyAlgs...)); err != nil {
		if serr, err = decodeFault(err); err != nil {
			return nil, nil, err
		}

		return reject(serr)
	}

	// The strategy returns no error for a token it did not verify, such as one with an 'alg' of 'none'.
	// ASVS v5.0.0-9.1.1, v5.0.0-16.5.3: Failures do not fail open. A token whose signature was not verified is refused.
	if decoded == nil || !decoded.IsSignatureValid() {
		return reject(errSetSignature)
	}

	decoded.AssignJWE(jwe)

	// SSF Section 4.1.1, RFC 8417 Section 2.3: the SET is explicitly typed.
	// ASVS v5.0.0-9.2.2: A token must be of the correct type. The 'typ' must be 'secevent+jwt'.
	if err = decoded.Valid(jwt.ValidateTypes(jwt.JSONWebTokenTypeSecurityEventToken)); err != nil {
		return reject(errSetHeader)
	}

	var (
		payload []byte
		claims  *jwt.SecurityEventTokenClaims
	)

	// The claims are parsed from the payload of the verified JWS, which keeps the numbers and the subject members the
	// claims of the decoded token lose.
	// ASVS v5.0.0-9.1.1: Only signed content is used. The claims are read again from the payload which was verified.
	if payload, err = base64.RawURLEncoding.DecodeString(strings.Split(signed, ".")[1]); err != nil {
		return reject(errSetMalformed)
	}

	if claims, err = jwt.ParseSecurityEventTokenClaims(payload); err != nil {
		return reject(errSetClaims)
	}

	now := r.time()

	var faults uint32

	// SSF Section 4.1.6: the 'iss' is the issuer of the stream and of the metadata, both the Issuer of the record. SSF
	// Section 4.1.8, RFC 8935 Section 2: the 'aud' has a value of the stream audience.
	if err = claims.Valid(
		// ASVS v5.0.0-9.1.3: The token must be from the expected issuer. The 'iss' must be the issuer whose keys
		// verified the signature.
		jwt.ValidateIssuer(record.Issuer),
		// ASVS v5.0.0-9.2.3: Only tokens for this service are accepted. The 'aud' must have a value of the stream
		// record.
		jwt.ValidateAudienceAny(record.Audience...),
		jwt.ValidateTimeFunc(func() time.Time { return now }),
		// ASVS v5.0.0-9.2.2: A token must be meant for this purpose. A SET with a 'sub' or 'exp' claim, or without
		// exactly one event, is refused.
		jwt.ValidateSecurityEventReceiver(),
	); err != nil {
		fault, ok := errors.AsType[*jwt.ValidationError](err)
		if !ok {
			return reject(errSetClaims)
		}

		faults = fault.Errors
	}

	// RFC 8417 Section 2.2: the 'iat' is the time the SET was issued, and no specification has a Receiver refuse one
	// for being ahead of its clock.
	if claims.IssuedAt != nil && claims.IssuedAt.Unix() > now.Unix() {
		faults &^= jwt.ValidationErrorIssuedAt
	}

	// A record without an audience has no value an 'aud' could match.
	// ASVS v5.0.0-9.2.3, v5.0.0-16.5.3: Failures do not fail open. A record without an audience accepts no token.
	if len(record.Audience) == 0 {
		faults |= jwt.ValidationErrorAudience
	}

	// The issuer is reported first, then the audience, then the rest.
	switch {
	case faults&jwt.ValidationErrorIssuer != 0:
		return reject(errSetIssuer)
	case faults&jwt.ValidationErrorAudience != 0:
		return reject(errSetAudience)
	case faults != 0:
		return reject(errSetClaims)
	}

	// A SET older than the time its 'jti' is remembered for could be replayed, so it is refused. A SET is accepted
	// until its 'iat' is that old, so one issued too far ahead to be remembered until then is refused too.
	if age, ok := r.maxTokenAge(); ok {
		// ASVS v5.0.0-2.3.2: Limits of the flow are enforced. A SET has no 'exp', so an old 'iat' is refused. A
		// negative MaxTokenAge disables this.
		if now.Sub(claims.GetIssuedAtSafe()) > age {
			return reject(errSetTooOld)
		}

		// ASVS v5.0.0-2.3.2: Limits of the flow are enforced. An 'iat' too far in the future is refused. A negative
		// MaxTokenAhead disables this.
		if ahead, bounded := r.maxTokenAhead(); bounded && claims.GetIssuedAtSafe().After(now.Add(ahead)) {
			return reject(errSetTooFarAhead)
		}
	}

	event = &ReceivedEvent{
		Stream:    record.Clone(),
		Claims:    claims,
		Token:     signed,
		Encrypted: encrypted,
		validated: now,
	}

	// The secrets of the stream are not handed to the application.
	// ASVS v5.0.0-13.3.2: Secrets are shared only where needed. The push secrets are removed from the record given to
	// the handler.
	event.Stream.Delivery.AuthorizationHeader, event.Stream.PendingAuthorizationHeader = "", ""

	// The claims have exactly one event, and its payload is an object.
	for uri, value := range claims.Events {
		event.Type = uri
		event.Payload, _ = value.(map[string]any)

		if event.Event, err = jwt.DecodeSecurityEvent(uri, event.Payload); err != nil {
			return reject(errSetEvent)
		}
	}

	return event, nil, nil
}

// deduplicate calls dispatch for an event whose SET was not received before on its stream, and then remembers the
// SET. A SET that is known is acknowledged again and not dispatched. An error of dispatch is returned as it is and the
// SET is not remembered, so the Transmitter can deliver it again. A crash between dispatch and the mark, or a
// concurrent delivery of the same SET, can repeat the dispatch, so dispatch must be idempotent on the issuer and the
// 'jti'.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2
// See: https://www.rfc-editor.org/rfc/rfc8936#section-2.4
func (r *Receiver) deduplicate(ctx context.Context, event *ReceivedEvent, dispatch func(ctx context.Context) error) (known bool, err error) {
	// MISS ASVS v5.0.0-15.4.2: A check and the action it guards are one atomic operation. A SET delivered twice at the
	// same time can pass this check and be handled twice, as it is marked only after it is handled so that a failure is
	// retried. The handler must be idempotent.
	if known, err = r.isTokenKnown(ctx, event); err != nil || known {
		return known, err
	}

	if err = dispatch(ctx); err != nil {
		return false, err
	}

	return false, r.markTokenReceived(ctx, event)
}

// accept dispatches a validated event once, and maps the outcome for the Transmitter, the same for push and for poll.
// Without a SetError or an error the SET is acknowledged, and handed is the copy of the event the EventHandler
// accepted, which is nil for a SET received before and for an event it was not handed. A SetError is reported to the
// Transmitter. An error is a failure that is not a fault of the SET, which includes a *SetError without an 'err'
// value: the SET is not acknowledged and is not reported, so the Transmitter delivers it again. With an error handed
// is the event the EventHandler accepted before the SET could not be remembered, and nil otherwise.
//
// See: https://www.rfc-editor.org/rfc/rfc8935#section-2
// See: https://www.rfc-editor.org/rfc/rfc8936#section-2
// See: https://www.rfc-editor.org/rfc/rfc8936#section-2.4
func (r *Receiver) accept(ctx context.Context, event *ReceivedEvent) (handed *ReceivedEvent, serr *SetError, err error) {
	var perr error

	if _, err = r.deduplicate(ctx, event, func(ctx context.Context) error {
		if handed, perr = r.process(ctx, event); perr != nil {
			handed = nil
		}

		return perr
	}); err == nil {
		return handed, nil, nil
	}

	// Only the EventHandler reports a fault of the SET: an error of the store is never one, whatever it wraps.
	if perr == nil {
		return handed, nil, err
	}

	err = handlerFault(perr)

	if fault, ok := errors.AsType[*SetError](err); ok {
		return nil, fault, nil
	}

	return nil, nil, err
}

// isTokenKnown returns true when the SET of the event was received before on its stream.
//
// See: https://www.rfc-editor.org/rfc/rfc8417#section-2.2
func (r *Receiver) isTokenKnown(ctx context.Context, event *ReceivedEvent) (known bool, err error) {
	if err = r.checkTokenStorage(event); err != nil {
		return false, err
	}

	if known, err = r.Store.IsSSFReceiverTokenKnown(ctx, event.Stream.Issuer, event.Stream.StreamID, event.Claims.JTI); err != nil {
		return false, fmt.Errorf("ssfreceiver: the security event token could not be looked up: %w", err)
	}

	return known, nil
}

// markTokenReceived remembers the SET of the event until the later of Config.TokenRetention from now and the time its
// 'iat' is older than Config.MaxTokenAge, so a SET is refused by age before it is forgotten. That time is never later
// than Config.MaxTokenAhead and Config.MaxTokenAge from the later of the validation of the SET and now, which is the
// latest one of a SET that is accepted, so a clock which steps back after the validation does not shorten it. A SET
// another delivery marked in the meantime is not an error.
//
// See: https://www.rfc-editor.org/rfc/rfc8417#section-2.2
func (r *Receiver) markTokenReceived(ctx context.Context, event *ReceivedEvent) (err error) {
	if err = r.checkTokenStorage(event); err != nil {
		return err
	}

	now := r.time()

	expires := now.Add(r.tokenRetention())

	if validated := event.validated.Round(0); validated.After(now.Round(0)) {
		now = validated
	}

	if age, ok := r.maxTokenAge(); ok {
		refused := event.Claims.GetIssuedAtSafe().Add(age)

		if ahead, bounded := r.maxTokenAhead(); bounded {
			if latest := now.Add(ahead).Add(age); refused.After(latest) {
				refused = latest
			}
		}

		if refused.After(expires) {
			expires = refused
		}
	}

	// ASVS v5.0.0-2.3.4: A SET which was handled is not handled again. Its 'jti' is remembered for as long as its 'iat'
	// would be accepted.
	if err = r.Store.MarkSSFReceiverTokenReceived(ctx, event.Stream.Issuer, event.Stream.StreamID, event.Claims.JTI, expires); err != nil && !errors.Is(err, oauth2.ErrJTIKnown) {
		return fmt.Errorf("ssfreceiver: the security event token could not be marked as received: %w", err)
	}

	return nil
}

func (r *Receiver) checkTokenStorage(event *ReceivedEvent) (err error) {
	switch {
	case r.Store == nil:
		return errors.New("ssfreceiver: the storage is not configured")
	case event == nil || event.Stream == nil || event.Claims == nil || event.Claims.JTI == "":
		return errors.New("ssfreceiver: the event has no stream or no 'jti'")
	default:
		return nil
	}
}

// compactAlgorithm returns the 'alg' of the header of a compact serialized JWS or JWE.
func compactAlgorithm(token string) (alg string, ok bool) {
	segment, _, _ := strings.Cut(token, ".")

	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return "", false
	}

	header := struct {
		Algorithm string `json:"alg"`
	}{}

	// ASVS v5.0.0-1.5.3: JSON is parsed in one consistent way. The header is decoded strictly.
	if err = strictjson.Unmarshal(data, &header); err != nil {
		return "", false
	}

	return header.Algorithm, true
}

// decryptFault returns the SetError for an encrypted SET the strategy did not decrypt, or the error when the key of
// the Receiver could not be looked up for a reason that is not a fault of the SET.
func decryptFault(cause error) (serr *SetError, err error) {
	fault, ok := errors.AsType[*jwt.ValidationError](cause)
	if !ok {
		return nil, fmt.Errorf("ssfreceiver: the security event token could not be decrypted: %w", cause)
	}

	if !fault.Has(jwt.ValidationErrorUnverifiable) {
		// ASVS v5.0.0-11.2.5, v5.0.0-16.5.1: Cryptographic failures do not help an attacker. Every decryption failure
		// has the same answer, so there is no padding oracle.
		return errSetNotDecrypted, nil
	}

	// The key provider of the Receiver failed, which is not a fault of the SET.
	if _, ok = errors.AsType[*jwt.IssuerKeyError](fault.Inner); ok {
		return nil, fmt.Errorf("ssfreceiver: the decryption key of the receiver could not be resolved: %w", fault.Inner)
	}

	// The Receiver has no key for the 'kid' and 'alg'.
	if _, ok = errors.AsType[*jwt.JWKLookupError](fault.Inner); ok {
		return errSetDecryptionKey, nil
	}

	// The strategy has no issuer, or its key provider failed.
	if fault.Inner != nil {
		return nil, fmt.Errorf("ssfreceiver: the decryption key of the receiver could not be resolved: %w", fault.Inner)
	}

	return nil, fmt.Errorf("ssfreceiver: the decryption key of the receiver could not be resolved: %w", cause)
}

// decodeFault returns the SetError for a signed SET the strategy did not decode, or the error when the key could not
// be resolved for a reason that is not a fault of the SET.
func decodeFault(cause error) (serr *SetError, err error) {
	fault, ok := errors.AsType[*jwt.ValidationError](cause)
	if !ok {
		return nil, fmt.Errorf("ssfreceiver: the security event token could not be decoded: %w", cause)
	}

	switch {
	case fault.Has(jwt.ValidationErrorUnverifiable):
		if errors.Is(fault.Inner, ErrSigningKey) {
			return errSetSigningKey, nil
		}

		// The metadata or the keys of the Transmitter could not be retrieved.
		if fault.Inner != nil {
			return nil, fmt.Errorf("ssfreceiver: the signing key of the transmitter could not be resolved: %w", fault.Inner)
		}

		return nil, fmt.Errorf("ssfreceiver: the signing key of the transmitter could not be resolved: %w", cause)
	case fault.Has(jwt.ValidationErrorSignatureInvalid):
		return errSetSignature, nil
	default:
		return errSetMalformed, nil
	}
}

// asymmetricKeyAlgorithms returns the JWE key management algorithms that use a key pair of the Receiver. The
// HPKE algorithms are those of a key of the strategy, which refuses them unless its configuration permits them.
//
// See: https://www.rfc-editor.org/rfc/rfc8417#section-5.1
func asymmetricKeyAlgorithms(ctx context.Context, strategy jwt.Strategy) (algs []jose.KeyAlgorithm) {
	for _, alg := range jwt.EncryptionKeyAlgorithms {
		// ASVS v5.0.0-9.1.2: Only permitted algorithms are used. Key management with a shared secret is left out.
		if !jwt.IsEncryptedJWTClientSecretAlg(alg) {
			algs = append(algs, alg)
		}
	}

	for _, value := range strategy.DecryptionAlgValues(ctx) {
		if alg := jose.KeyAlgorithm(value); jwt.IsHPKEKeyEncryptionAlg(alg) || jwt.IsIntegratedEncryptionAlgStr(value) {
			algs = append(algs, alg)
		}
	}

	return algs
}

// signingAlgs returns the allowed SET signature algorithms, which are never 'none' or symmetric, and are RS256 alone
// under the CAEP Interoperability Profile whatever Config.SigningAlgs is.
//
// See: https://www.rfc-editor.org/rfc/rfc8417#section-5.1
// See: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html#section-2.6
func (r *Receiver) signingAlgs() (algs []jose.SignatureAlgorithm) {
	// Profile Section 2.6: every event is signed using RS256.
	if r.Config.EnforceCAEPInteroperabilityProfile {
		// MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used. The CAEP Interoperability Profile,
		// which is opt-in, requires RS256, an RSASSA-PKCS1-v1_5 signature which ASVS disallows.
		return []jose.SignatureAlgorithm{jose.RS256}
	}

	if len(r.Config.SigningAlgs) == 0 {
		// DEFAULT MISS ASVS v5.0.0-11.6.1: Only approved signature algorithms are used. The default has RS256, RS384
		// and RS512, which use RSASSA-PKCS1-v1_5 and which ASVS disallows, as Transmitters commonly use RS256.
		// SigningAlgs can leave them out.
		// ASVS v5.0.0-9.1.2: Only permitted algorithms verify a token. The default has no symmetric algorithm and not
		// 'none'.
		return []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}
	}

	// ASVS v5.0.0-9.1.2: Only permitted algorithms verify a token. A symmetric algorithm or 'none' in SigningAlgs is
	// dropped.
	return jwt.ToAsymmetricSignatureAlgorithms(r.Config.SigningAlgs)
}

func (r *Receiver) tokenRetention() (retention time.Duration) {
	if r.Config.TokenRetention > 0 {
		return r.Config.TokenRetention
	}

	return DefaultTokenRetention
}

// maxTokenAge returns the oldest 'iat' accepted, which is the retention when Config.MaxTokenAge is zero, and false when
// a negative Config.MaxTokenAge disables the check.
func (r *Receiver) maxTokenAge() (age time.Duration, ok bool) {
	switch {
	case r.Config.MaxTokenAge < 0:
		return 0, false
	case r.Config.MaxTokenAge == 0:
		return r.tokenRetention(), true
	default:
		return r.Config.MaxTokenAge, true
	}
}

func (r *Receiver) maxTokenAhead() (ahead time.Duration, ok bool) {
	switch {
	case r.Config.MaxTokenAhead < 0:
		return 0, false
	case r.Config.MaxTokenAhead == 0:
		return DefaultMaxTokenAhead, true
	default:
		return r.Config.MaxTokenAhead, true
	}
}

// time returns the current time of the Receiver.
func (r *Receiver) time() time.Time {
	return r.metadata.time()
}
