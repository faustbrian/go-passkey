//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const passkeyCaptchaTestToken = "synthetic-native-passkey-captcha-response"

type passkeyCaptchaNativeFixture struct {
	*signinFixture
	config   SigninCaptchaConfig
	mfa      *SigninMFAConfig
	calls    atomic.Int32
	expected risk.FlowContextInput
	mode     string
}

// Enrollment, signature verification, original cookie, evidence issuance and
// protected effects are native. Only the bounded provider observation is the
// controlled trust edge; no provider network request runs in this test.
func newPasskeyCaptchaNativeFixture(t *testing.T, discovery, mfa bool, mode string) *passkeyCaptchaNativeFixture {
	t.Helper()
	f := &passkeyCaptchaNativeFixture{mode: mode}
	if mfa {
		var selected SigninMFAConfig
		f.signinFixture, selected = selectedSigninMFAFixture(t, discovery)
		f.mfa = &selected
	} else {
		f.signinFixture = newSigninFixtureFlagsProfile(t, 0x45, discovery)
	}
	apply := func(source migrations.Source, lastOnly bool) {
		t.Helper()
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("CAPTCHA fixture history", err)
		}
		if lastOnly {
			steps = steps[len(steps)-1:]
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("CAPTCHA fixture migration", step.Name(), err)
			}
		}
	}
	if mfa {
		preparation := kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 16}
		admission := kernel.AdmissionPreparationMigrationSource{Base: preparation, Version: 17}
		apply(admission, true)
		apply(kernel.CounterPreparationMigrationSource{Base: admission, Version: 18}, true)
	}
	for _, source := range []migrations.Source{
		riskpg.CaptchaMigrationSource{Schema: "passkey_risk", Version: 6},
		riskpg.CaptchaScopeMigrationSource{Schema: "passkey_risk", Version: 7},
		riskpg.CaptchaUseMigrationSource{Schema: "passkey_risk", Version: 8},
	} {
		apply(source, false)
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 1, PasskeyDiscovery: discovery, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, EvidenceTTL: 5 * time.Minute, ThresholdAction: risk.Throttle, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err = policy.WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(2, bytes.Repeat([]byte{61}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: f.pool, Schema: "passkey_admission", Namespace: "signin-captcha", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{62}, 32), Tenants: []string{"01ARZ3NDEKTSV4RRFFQ69G5FAV"}, MaximumRecords: 1000, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: []risk.CounterDigestKey{key}, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pid, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(pid), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, loss risk.DecisionDelivery) error {
		_, err := sink.Append(ctx, loss.Record())
		return err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	c := f.signin.config()
	c.Risk.Evaluation = evaluation
	c.Risk.ConfigurationID = "passkey-signin-captcha-native"
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "passkey-site", APIProfile: "siteverify/v0", ConfigurationVersion: "passkey-signin-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	issuer := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true}, Hostnames: []string{"identity.example"}, ExpectedAction: "passkey-signin", Lifetime: time.Minute, Timeout: time.Second, Clock: time.Now, Keys: c.Risk.Keys, Verify: f.verify}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: "passkey_risk", PolicyVersion: 1, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"captcha": bytes.Repeat([]byte{72}, 32)}, CurrentEnvelopeKey: "captcha", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	f.config = SigninCaptchaConfig{ConfigurationID: "passkey-signin-captcha-v1", Repository: repository, Issuer: issuer}
	if mfa {
		f.signin, err = NewMFASigninServiceWithCaptcha(f.pool, c, *f.mfa, f.config)
	} else {
		f.signin, err = NewSigninServiceWithCaptcha(f.pool, c, f.config)
	}
	if err != nil {
		t.Fatal("selected native CAPTCHA composition", err)
	}
	return f
}

func (f *passkeyCaptchaNativeFixture) verify(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
	f.calls.Add(1)
	flow, err := request.Flow.Bindings()
	_, bounded := ctx.Deadline()
	if err != nil || !bounded || ctx.Err() != nil || flow != f.expected || request.CommandID == "" || !bytes.Equal(request.Token, []byte(passkeyCaptchaTestToken)) {
		return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
	}
	if f.mode == "provider-unavailable" {
		return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
	}
	now := time.Now().UTC()
	observation := risk.CaptchaObservation{Flow: request.Flow, CommandID: request.CommandID, Provider: "turnstile", Site: "passkey-site", APIProfile: "siteverify/v0", ConfigurationVersion: "passkey-signin-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "identity.example"}, Action: risk.CaptchaString{Available: true, Value: "passkey-signin"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
	switch f.mode {
	case "provider-rejected":
		observation.Outcome = risk.CaptchaRejected
	case "foreign-action":
		observation.Action.Value = "signup"
	case "expired-observation":
		observation.ExpiresAt = now
	}
	return observation, nil
}

func (f *passkeyCaptchaNativeFixture) completion(t *testing.T, discovery bool) (SigninCompletion, func([]byte) (SigninResult, error)) {
	t.Helper()
	var request SigninCompletion
	var invoke func([]byte) (SigninResult, error)
	if discovery {
		r, _ := f.discoverablePending(t)
		request = SigninCompletion{SigninRequest: discoverableSigninRequest(r.DiscoverableSigninRequest), CeremonyID: r.CeremonyID, Response: r.Response}
		invoke = func(token []byte) (SigninResult, error) {
			return f.signin.DiscoverableSigninWithCaptcha(f.ctx, r, token)
		}
	} else {
		request, _ = f.pending(t)
		invoke = func(token []byte) (SigninResult, error) { return f.signin.SigninWithCaptcha(f.ctx, request, token) }
	}
	// Independent test oracle: the verifier must commit the exact signed bytes,
	// not a normalized/reconstructed JSON representation or options command.
	digest := sha256.Sum256(request.Response)
	f.expected = risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(f.signin.config().Protocol.TenantID), Operation: "identity.passkey.signin-verify", AnonymousFlow: string(request.FlowID), PreAuthTransaction: string(request.FlowID), ChallengeID: request.CeremonyID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(digest[:])}
	return request, invoke
}

type passkeyCaptchaEvidenceSnapshot struct {
	State                            string
	IssuedAt, ExpiresAt, ReservedAt  time.Time
	TerminalAt                       time.Time
	Issuance, Consumer, Fingerprint  string
	Signature, UserID, AnonymousFlow string
	Generation                       string
}

func passkeyCaptchaSnapshot(t *testing.T, f *passkeyCaptchaNativeFixture) passkeyCaptchaEvidenceSnapshot {
	t.Helper()
	var record passkeyCaptchaEvidenceSnapshot
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,issued_at,expires_at,reserved_at,terminal_at,encode(command_id,'hex'),encode(consumer_command_id,'hex'),encode(consumer_fingerprint,'hex'),encode(consumer_signature,'hex'),user_id,anonymous_flow_id,consumer_generation::text FROM passkey_risk.captcha_issued_evidence`).Scan(&record.State, &record.IssuedAt, &record.ExpiresAt, &record.ReservedAt, &record.TerminalAt, &record.Issuance, &record.Consumer, &record.Fingerprint, &record.Signature, &record.UserID, &record.AnonymousFlow, &record.Generation); err != nil {
		t.Fatal("actual original CAPTCHA use", err)
	}
	return record
}

func passkeyCaptchaNoAuthentication(t *testing.T, result SigninResult) {
	t.Helper()
	if result.Session.Token != (session.Token{}) || result.Session.Session != (session.Session{}) || result.Session.Cookie.Value != "" || result.CSRF != (session.CSRFToken{}) || result.Challenge != nil && result.Challenge.Proof != (capability.Proof{}) {
		t.Fatal("denied/ambiguous completion disclosed authentication")
	}
}

func passkeyCaptchaActualSession(t *testing.T, f *signinFixture, request SigninCompletion, result SigninResult) {
	t.Helper()
	spec, err := result.Session.Session.Bindings()
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || spec.SessionID != string(request.CommandID) || spec.SessionID == "session-a" || spec.UserID != "01ARZ3NDEKTSV4RRFFQ69G5FAW" || spec.Authentication.Proof.Method != "passkey" || spec.Authentication.Proof.Subject != string(spec.UserID) {
		t.Fatal("genuine assertion did not issue a new native session", err)
	}
	wire, err := result.Session.Token.Reveal()
	if err != nil || wire == "" {
		t.Fatal("new native bearer withheld", err)
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(f.lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	repository, err := sessionpg.NewRepository(f.pool, f.signin.config().Repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Lookup(f.ctx, spec.TenantID, digest); err != nil {
		t.Fatal("revealed new bearer did not select the committed native session", err)
	}
	if _, err := result.CSRF.Reveal(); err != nil {
		t.Fatal("committed synchronizer missing", err)
	}
}

func TestPasskeySigninCaptchaActualSessionAndOriginalOneUse(t *testing.T) {
	for _, discovery := range []bool{false, true} {
		t.Run(map[bool]string{false: "identified", true: "discoverable"}[discovery], func(t *testing.T) {
			f := newPasskeyCaptchaNativeFixture(t, discovery, false, "")
			if discovery {
				if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity.identifiers WHERE identifier_id='signin-email'`); err != nil {
					t.Fatal(err)
				}
			}
			request, invoke := f.completion(t, discovery)
			if result, err := f.signin.Signin(f.ctx, request); err == nil {
				t.Fatal("selected service admitted ordinary completion")
			} else {
				passkeyCaptchaNoAuthentication(t, result)
			}
			if f.calls.Load() != 0 {
				t.Fatal("ordinary path invoked selected provider")
			}
			result, err := invoke([]byte(passkeyCaptchaTestToken))
			if err != nil || f.calls.Load() != 1 {
				t.Fatal("genuine selected CAPTCHA signin", err, f.calls.Load())
			}
			passkeyCaptchaActualSession(t, f.signinFixture, request, result)
			original := passkeyCaptchaSnapshot(t, f)
			if original.State != "finalized" || original.UserID != "" || original.AnonymousFlow != string(request.FlowID) || original.Consumer == original.Issuance || original.Fingerprint == "" || original.Signature == "" || original.Generation != "1" || !original.TerminalAt.Before(original.ExpiresAt) {
				t.Fatal("original anonymous evidence did not finalize once with the human command")
			}
			var sessions, protocol, consumed, auditCount, outbox, winners, aliases int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id=$1),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.signin-verify'),(SELECT count(*) FROM public.outbox_messages WHERE topic='session.created.v1'),(SELECT count(*) FROM passkey_risk.captcha_replay_winners),(SELECT count(*) FROM passkey_risk.captcha_replay_aliases)`, string(request.CommandID)).Scan(&sessions, &protocol, &consumed, &auditCount, &outbox, &winners, &aliases); err != nil || sessions != 1 || protocol != 1 || consumed != 1 || auditCount != 1 || outbox != 1 || winners != 1 || aliases != 1 {
				t.Fatal("session/one-use effects were not coherent", err, sessions, protocol, consumed, auditCount, outbox, winners, aliases)
			}
			if duplicate, err := invoke([]byte(passkeyCaptchaTestToken)); err == nil {
				t.Fatal("consumed original authenticated twice")
			} else {
				passkeyCaptchaNoAuthentication(t, duplicate)
			}
			restarted, err := NewSigninServiceWithCaptcha(f.pool, f.signin.config(), f.config)
			if err != nil {
				t.Fatal(err)
			}
			passkeyCaptchaRecover(t, f, restarted, request.CommandID)
			if f.calls.Load() != 1 || passkeyCaptchaSnapshot(t, f) != original {
				t.Fatal("duplicate/recovery repeated provider work or renewed original use")
			}
		})
	}
}

func passkeyCaptchaRecover(t *testing.T, f *passkeyCaptchaNativeFixture, service *SigninService, command identity.CommandID) {
	t.Helper()
	query := identity.RecoveryQuery{CommandID: command, TenantID: service.config().Protocol.TenantID, UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", ActorID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", ActorKind: authorization.SubjectUser, OperationID: "identity.passkey.signin-verify", RecordID: string(command)}
	caller := authorization.DecisionContext{PolicyRevision: 1, CorrelationID: "passkey-signin", Request: authorization.Request{Subject: authorization.Subject{ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Kind: authorization.SubjectUser}, Tenant: authorization.TenantID(query.TenantID), Action: authorization.Action(query.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(query.UserID)}}}
	if result, err := service.RecoverSignin(f.ctx, query, caller); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native metadata recovery lost committed original", err)
	}
}

func TestPasskeySigninCaptchaRefusalRetainsNoProtectedEffects(t *testing.T) {
	for _, mode := range []string{"missing-token", "foreign-cookie", "signature", "provider-rejected", "provider-unavailable", "foreign-action", "expired-observation"} {
		t.Run(mode, func(t *testing.T) {
			f := newPasskeyCaptchaNativeFixture(t, false, false, mode)
			request, _ := f.completion(t, false)
			token := []byte(passkeyCaptchaTestToken)
			switch mode {
			case "missing-token":
				token = nil
			case "foreign-cookie":
				var err error
				request.Cookie, err = session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
			case "signature":
				request.Response = bytes.Replace(request.Response, []byte(`"signature":"`), []byte(`"signature":"A`), 1)
			}
			result, err := f.signin.SigninWithCaptcha(f.ctx, request, token)
			if err == nil {
				t.Fatal("refused CAPTCHA/browser/assertion authenticated")
			}
			passkeyCaptchaNoAuthentication(t, result)
			wantCalls := int32(1)
			if mode == "missing-token" || mode == "foreign-cookie" || mode == "signature" {
				wantCalls = 0
			}
			if f.calls.Load() != wantCalls {
				t.Fatal("provider was repeated or reached before original browser/signature validation", f.calls.Load())
			}
			var sessions, protocol, consumed, evidence int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id<>'session-a'),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM passkey_risk.captcha_issued_evidence)`).Scan(&sessions, &protocol, &consumed, &evidence); err != nil || sessions != 0 || protocol != 0 || consumed != 0 || evidence != 0 {
				t.Fatal("refusal retained protected or positive CAPTCHA effects", err, sessions, protocol, consumed, evidence)
			}
		})
	}
}

func TestPasskeySigninCaptchaRequiredEffectRollbackReleasesExactUse(t *testing.T) {
	f := newPasskeyCaptchaNativeFixture(t, false, false, "")
	_, invoke := f.completion(t, false)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.reject_captcha_signin_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.topic='session.created.v1' THEN RAISE EXCEPTION 'controlled failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_captcha_signin_outbox BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.reject_captcha_signin_outbox()`); err != nil {
		t.Fatal(err)
	}
	result, err := invoke([]byte(passkeyCaptchaTestToken))
	if err == nil || f.calls.Load() != 1 {
		t.Fatal("required-effect failure did not reach actual CAPTCHA/session work", err)
	}
	passkeyCaptchaNoAuthentication(t, result)
	var sessions, protocol, consumed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id<>'session-a'),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed')`).Scan(&sessions, &protocol, &consumed); err != nil || sessions != 0 || protocol != 0 || consumed != 0 {
		t.Fatal("required-effect rollback retained protected effects", err)
	}
	if original := passkeyCaptchaSnapshot(t, f); original.State != "released" {
		t.Fatal("proven native rollback did not terminally release exact CAPTCHA use", original.State)
	}
}

func TestPasskeySigninCaptchaNativeMFAGeneratesOnlyOriginalChild(t *testing.T) {
	for _, discovery := range []bool{false, true} {
		t.Run(map[bool]string{false: "identified", true: "discoverable"}[discovery], func(t *testing.T) {
			// The existing fixture's confirmed-factor row selects the native MFA
			// arm. This proves generated-child custody, not TOTP activation/use.
			f := newPasskeyCaptchaNativeFixture(t, discovery, true, "")
			request, invoke := f.completion(t, discovery)
			result, err := invoke([]byte(passkeyCaptchaTestToken))
			if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Replayed || result.Challenge == nil || result.Challenge.Proof == (capability.Proof{}) || f.calls.Load() != 1 {
				t.Fatal("genuine CAPTCHA primary did not commit generated MFA child", err, result.Receipt.Outcome)
			}
			noMFAChallengeSession(t, result)
			grant, origin, _, err := f.signin.mfa.issuer.ReadIssuanceOrigin(f.ctx, f.pool, result.Challenge.Proof, "identity.mfa.complete")
			if err != nil || origin != request.CommandID {
				t.Fatal("actual child capability lost original assertion origin", err)
			}
			reader, err := mfapg.NewContinuationReader(f.pool, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			continuation, err := reader.Read(f.ctx, grant, f.signin.mfa.issuerURL)
			if err != nil {
				t.Fatal("committed generated continuation missing", err)
			}
			child, err := continuation.Bindings()
			if err != nil || child.PasskeyCommandID != request.CommandID || child.SourcePreAuthID != request.FlowID {
				t.Fatal("generated child substituted original browser or primary", err)
			}
			var sessions, effects, children, consumed int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id<>'session-a'),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM identity_mfa.continuations WHERE origin_purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed')`).Scan(&sessions, &effects, &children, &consumed); err != nil || sessions != 0 || effects != 1 || children != 1 || consumed != 0 {
				t.Fatal("generated MFA child mixed primary/continuation/session effects", err, sessions, effects, children, consumed)
			}
			original := passkeyCaptchaSnapshot(t, f)
			if original.State != "finalized" || original.UserID != "" || original.AnonymousFlow != string(request.FlowID) {
				t.Fatal("MFA primary lost exact original anonymous CAPTCHA use")
			}
			if replay, err := invoke([]byte(passkeyCaptchaTestToken)); err == nil {
				t.Fatal("original MFA primary replay created another child")
			} else {
				passkeyCaptchaNoAuthentication(t, replay)
			}
			restarted, err := NewMFASigninServiceWithCaptcha(f.pool, f.signin.config(), *f.mfa, f.config)
			if err != nil {
				t.Fatal(err)
			}
			passkeyCaptchaRecover(t, f, restarted, request.CommandID)
			if f.calls.Load() != 1 || passkeyCaptchaSnapshot(t, f) != original {
				t.Fatal("MFA replay/recovery repeated CAPTCHA or renewed original custody")
			}
		})
	}
}

func TestPasskeySigninCaptchaKeepsUnselectedNativeControl(t *testing.T) {
	f := newSigninFixture(t)
	request, _ := f.pending(t)
	if result, err := f.signin.SigninWithCaptcha(f.ctx, request, []byte(passkeyCaptchaTestToken)); err == nil {
		t.Fatal("unselected native owner accepted selected CAPTCHA path")
	} else {
		passkeyCaptchaNoAuthentication(t, result)
	}
	result, err := f.signin.Signin(f.ctx, request)
	if err != nil {
		t.Fatal("unselected original signin changed", err)
	}
	passkeyCaptchaActualSession(t, f, request, result)
}
