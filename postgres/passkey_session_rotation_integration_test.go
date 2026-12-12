//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Every authority comparison delegates to the actual passkey/MFA owner. Only
// after its final comparison and real provisional persistence does this owned
// fault deny commitment; it cannot grant authentication or replace an epoch.
type rotationFinalRollbackAuthority struct {
	real   *SessionAuthority
	calls  atomic.Int32
	staged atomic.Bool
}

func (a *rotationFinalRollbackAuthority) ObservePasskeySession(ctx context.Context, namespace string, record session.Session) (sessionpg.PasskeySessionAuthorityObservation, error) {
	return a.real.ObservePasskeySession(ctx, namespace, record)
}

func (a *rotationFinalRollbackAuthority) RequirePasskeySession(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, namespace string, record session.Session) error {
	if err := a.real.RequirePasskeySession(ctx, w, owner, namespace, record); err != nil {
		return err
	}
	if a.calls.Add(1) != 2 {
		return nil
	}
	b, feature, life, err := w.FeatureScope(owner)
	s, recordErr := record.Bindings()
	if err != nil || recordErr != nil || feature.Operation != session.RotateOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}) || b.RecordID != s.SessionID || life != (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1}) {
		return identity.ForbiddenError{}
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT (SELECT count(*) FROM session_store.session_rotations WHERE command_id=$1),(SELECT count(*) FROM session_store.retired_tokens WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),(SELECT version::text FROM session_store.sessions WHERE tenant_id=$2 AND session_id=$3)`, id, string(b.TenantID), b.RecordID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var rotations, retired, audits, events int
	var version string
	if !rows.Next() || rows.Scan(&rotations, &retired, &audits, &events, &version) != nil || rows.Next() || rows.Err() != nil || rotations != 1 || retired != 1 || audits != 1 || events != 1 || version != strconv.FormatUint(s.Version+1, 10) {
		return identity.UnavailableError{}
	}
	a.staged.Store(true)
	return identity.ForbiddenError{}
}

func TestPasskeySessionRotationWithNativeOwners(t *testing.T) {
	f := newSigninFixture(t)
	// Extend only this fixture's operation budget for the real refresh floor.
	// Native issuance, proof, authority and admission clocks remain unchanged.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	completion, _ := f.pending(t)
	issued, err := f.signin.Signin(ctx, completion)
	if err != nil || issued.Session.CommitOutcome != identity.CommitOutcomeCommitted || issued.Session.Replayed || issued.Session.Token == (session.Token{}) || issued.Session.Cookie.Name == "" || issued.Session.Cookie.Value != "" {
		t.Fatal("genuine identified assertion did not issue an original browser session", err)
	}
	reader, readerConfig, authority, input := passkeyJourneyReader(t, f, issued)
	accepted, err := reader.Get(ctx, input)
	if err != nil || !accepted.Authenticated || accepted.NeedsRefresh {
		t.Fatal("original passkey cookie did not authenticate before refresh eligibility", err)
	}
	source, _ := accepted.Session.Bindings()
	beforeAuthority, _ := source.Authority.Bindings()
	if source.Remember.Choice() != session.BrowserSession || source.Authentication.Proof.Method != "passkey" || source.Authentication.Proof.Assurance != auth.AssurancePhishingResistant || !beforeAuthority.Passkey.Present || !beforeAuthority.Factor.Present || accepted.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("genuine signin did not retain identified single-factor UV authority")
	}
	if err := accepted.Session.CSRFState().Check(session.CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}, issued.CSRF, f.csrf); err != nil {
		t.Fatal("original browser synchronizer does not bind the genuine session", err)
	}
	c := f.signin.config()
	history, err := (sessionpg.RotationMigrationSource{Schema: c.Repository.Schema, Version: 30}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("native rotation history", err)
		}
	}
	execution := sessionpg.IssueExecutorConfig{Repository: c.Repository, Profile: sessionpg.IssueAdmissionConfig{GlobalAuthorityID: c.Profile.GlobalAuthorityID, PolicyNamespace: c.Profile.PolicyNamespace, Audience: c.Profile.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Coordinator: c.Coordinator, Authorization: c.Authorization, Clock: c.Clock, PolicyID: c.Flow.PolicyID, PolicyVersion: c.Flow.PolicyVersion, AuditRetentionVersion: 1}
	selected := sessionpg.PasskeySessionAdmission{Profile: c.Profile, Authority: authority}
	executor, err := sessionpg.NewPasskeyRotationExecutor(f.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}, selected)
	if err != nil {
		t.Fatal("real native passkey rotation composition", err)
	}
	rotationConfig := session.RotationConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 5 * time.Second, LookupKey: f.lookup, TokenSize: 32, Cookie: c.Session.Cookie}
	rotator, err := session.NewSessionRotatorWithCSRF(reader, executor, rotationConfig, f.csrf)
	if err != nil {
		t.Fatal(err)
	}
	deferredID, _ := identity.NewCommandID()
	if deferred, err := rotator.Prepare(accepted, deferredID, "passkey-rotation-deferred"); err != session.ErrRotationDeferred || deferred != (session.PreparedRotation{}) {
		t.Fatal("newly issued passkey session bypassed original refresh eligibility", err)
	}
	remember, _ := source.Remember.Bindings()
	wait := time.NewTimer(time.Until(source.LastActivityAt.Add(remember.RefreshAfter + 10*time.Millisecond)))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("actual passkey refresh threshold", ctx.Err())
	case <-wait.C:
	}
	prepare := func(t *testing.T, owner *session.SessionRotator) session.PreparedRotation {
		t.Helper()
		live, err := reader.Get(ctx, input)
		if err != nil || !live.Authenticated || !live.NeedsRefresh {
			t.Fatal("genuine original cookie did not become refresh-due", err)
		}
		id, _ := identity.NewCommandID()
		prepared, err := owner.Prepare(live, id, "passkey-rotation")
		if err != nil {
			t.Fatal("native passkey successor preparation", err)
		}
		return prepared
	}
	assertNoRotationEffects := func(t *testing.T, prepared session.PreparedRotation) {
		t.Helper()
		request, _ := prepared.Request()
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		id, _ := base64.RawURLEncoding.Strict().DecodeString(string(rotation.Binding.CommandID))
		var effects int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_rotations WHERE command_id=$1)+(SELECT count(*) FROM session_store.retired_tokens WHERE command_id=$1)+(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, id).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("failed passkey rotation retained durable effects", err)
		}
		if _, err := prepared.CSRFToken(); err == nil {
			t.Fatal("failed passkey rotation disclosed successor CSRF")
		}
	}
	if !t.Run("actual-final-owner-rollback", func(t *testing.T) {
		fault := &rotationFinalRollbackAuthority{real: authority}
		faultSelection := selected
		faultSelection.Authority = fault
		faultExecutor, err := sessionpg.NewPasskeyRotationExecutor(f.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}, faultSelection)
		if err != nil {
			t.Fatal(err)
		}
		faultRotator, err := session.NewSessionRotatorWithCSRF(reader, faultExecutor, rotationConfig, f.csrf)
		if err != nil {
			t.Fatal(err)
		}
		prepared := prepare(t, faultRotator)
		result, err := faultRotator.Rotate(ctx, prepared)
		if err == nil || result.CommitOutcome != identity.CommitOutcomeNotCommitted || result.Token != (session.Token{}) || result.Cookie.Name != "" || result.Cookie.Value != "" || !fault.staged.Load() || fault.calls.Load() != 2 {
			t.Fatal("actual final owner denial did not roll back staged rotation", err, result.CommitOutcome)
		}
		assertNoRotationEffects(t, prepared)
		live, err := reader.Get(ctx, input)
		original, originalErr := live.Session.Bindings()
		originalAuthority, _ := original.Authority.Bindings()
		if err != nil || originalErr != nil || !live.Authenticated || original.Version != source.Version || original.Lookup != source.Lookup || original.Authentication != source.Authentication || originalAuthority != beforeAuthority || !original.LastActivityAt.Equal(source.LastActivityAt) {
			t.Fatal("late rollback retired or changed the original authenticated session", err, originalErr)
		}
	}) {
		return
	}
	prepared, competing := prepare(t, rotator), prepare(t, rotator)
	request, _ := prepared.Request()
	result, err := rotator.Rotate(ctx, prepared)
	if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed || result.Token == (session.Token{}) || result.Cookie.Name != issued.Session.Cookie.Name || result.Cookie.Value != "" || result.Cookie.MaxAge != 0 || !result.Cookie.Expires.IsZero() {
		t.Fatal("actual native passkey rotation did not deliver the committed browser successor", err)
	}
	after, _ := result.Session.Bindings()
	afterAuthority, _ := after.Authority.Bindings()
	expectedAuthority := beforeAuthority
	expectedAuthority.Session.Version++
	beforeLifetime, _ := accepted.Session.Lifetime(time.Now())
	afterLifetime, _ := result.Session.Lifetime(time.Now())
	if after.Version != source.Version+1 || after.TenantID != source.TenantID || after.UserID != source.UserID || after.SessionID != source.SessionID || after.FamilyID != source.FamilyID || after.FamilyVersion != source.FamilyVersion || after.Lookup == source.Lookup || after.Authentication != source.Authentication || after.Remember != source.Remember || !after.IssuedAt.Equal(source.IssuedAt) || !afterLifetime.AbsoluteExpiresAt.Equal(beforeLifetime.AbsoluteExpiresAt) || afterAuthority != expectedAuthority {
		t.Fatal("rotation changed original UV/proof, owner epochs, lifetime, remember or exact scope")
	}
	csrf, err := prepared.CSRFToken()
	csrfBinding := session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}
	if err != nil || result.Session.CSRFState().Check(csrfBinding, csrf, f.csrf) != nil || result.Session.CSRFState().Check(csrfBinding, issued.CSRF, f.csrf) == nil {
		t.Fatal("passkey successor did not replace the exact-version browser synchronizer", err)
	}
	if _, err := csrf.Reveal(); err != nil {
		t.Fatal("original committed CSRF custody unavailable", err)
	}
	if _, err := csrf.Reveal(); err == nil {
		t.Fatal("committed successor CSRF delivered twice")
	}
	if old, err := reader.Get(ctx, input); err != nil || old.Authenticated {
		t.Fatal("retired passkey cookie still authenticated", err)
	}
	wire, err := result.Token.Reveal()
	if err != nil {
		t.Fatal("original committed successor bearer unavailable", err)
	}
	if _, err := result.Token.Reveal(); err == nil {
		t.Fatal("committed successor bearer delivered twice")
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	if live, err := reader.Get(ctx, session.GetRequest{TenantID: after.TenantID, Credential: credential}); err != nil || !live.Authenticated {
		t.Fatal("real native successor failed current passkey/factor admission", err)
	}
	if denied, err := rotator.Rotate(ctx, competing); err == nil || denied.CommitOutcome == identity.CommitOutcomeCommitted || denied.Token != (session.Token{}) || denied.Cookie.Name != "" || denied.Cookie.Value != "" {
		t.Fatal("same-source CAS created a second passkey successor", err)
	}
	assertNoRotationEffects(t, competing)
	if replay, err := executor.ExecuteRotation(ctx, request); err != nil || replay.Receipt.Outcome != identity.CommitOutcomeCommitted || !replay.Replayed {
		t.Fatal("exact native retry lost the original committed receipt", err)
	}
	if replay, err := rotator.Rotate(ctx, prepared); err == nil || replay.Token != (session.Token{}) || replay.Cookie.Name != "" || replay.Cookie.Value != "" {
		t.Fatal("same preparation delivered transport custody twice", err)
	}
	if recovered, err := rotator.Recover(ctx, request); err != nil || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Token != (session.Token{}) || recovered.Cookie.Name != "" || recovered.Cookie.Value != "" {
		t.Fatal("safe request recovery reminted passkey credentials", err)
	}
	restartedAuthority, err := NewSessionAuthority(f.pool, SessionAuthorityConfig{TenantID: source.TenantID, RPNamespace: c.Profile.RPNamespace, RPID: c.Protocol.RelyingParty.ID, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	readerConfig.Authority = restartedAuthority
	restartedReader, err := sessionpg.NewPasskeySessionService(f.pool, readerConfig)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := sessionpg.NewPasskeyRotationExecutor(f.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: restartedReader}, sessionpg.PasskeySessionAdmission{Profile: c.Profile, Authority: restartedAuthority})
	if err != nil {
		t.Fatal(err)
	}
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	b := rotation.Binding
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID, LinkMode: b.LinkMode}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(execution.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)}, Tenant: authorization.TenantID(b.TenantID), Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
	if recovered, err := restarted.RecoverRotationCommand(ctx, query, caller); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding != b {
		t.Fatal("credential-free restart recovery lost the exact original receipt", err)
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	var rotations, retired, audits, events, assertions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_rotations WHERE command_id=$1),(SELECT count(*) FROM session_store.retired_tokens WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify')`, id).Scan(&rotations, &retired, &audits, &events, &assertions); err != nil || rotations != 1 || retired != 1 || audits != 1 || events != 1 || assertions != 1 {
		t.Fatal("native rotation/recovery duplicated effects or manufactured another assertion", err, rotations, retired, audits, events, assertions)
	}
}
