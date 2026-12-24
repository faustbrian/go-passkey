//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

const (
	anonymizeTenant = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	anonymizeUser   = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
)

// The real signin writer records last use and leaves a pending signin
// context; only the label and lifecycle admission are fixture-owned.
func TestUserAnonymizeErasesPasskeyMetadataAndAcknowledgesOnce(t *testing.T) {
	f := newSigninFixture(t)
	ctx, pool := f.ctx, f.pool
	original := compromiseCompletion(t, f, 1)
	if _, err := f.signin.Signin(ctx, original); err != nil {
		t.Fatal("genuine signin", err)
	}
	if _, err := f.signin.AuthenticationOptions(ctx, f.request(t, session.BrowserSession)); err != nil {
		t.Fatal("pending signin context", err)
	}
	anonymizeExec(t, ctx, pool, `UPDATE identity_passkey.credentials SET display_label='Work laptop' WHERE tenant_id='`+anonymizeTenant+`'`)
	anonymizeExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('`+anonymizeTenant+`','01ARZ3NDEKTSV4RRFFQ69G5FAX','active',1)`)
	installPasskeyAnonymize(t, ctx, pool)
	config := passkeyAnonymizeConfig(t)
	scope := passkeyAnonymizeAdmission(t, ctx, pool, anonymizeUser, original.CommandID, config)
	worker, err := NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := worker.Contribute(ctx, scope, 1); err != nil || held.State != UserAnonymizePending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("held anonymization did not stay pending", held.State, err)
	}
	if label, contexts := passkeyAnonymizeState(t, ctx, pool); label != 1 || contexts == 0 {
		t.Fatal("held anonymization erased state", label, contexts)
	}
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='`+anonymizeTenant+`' AND user_id='`+anonymizeUser+`'`)
	var result UserAnonymizeResult
	calls := 0
	for result.State != UserAnonymizeApplied {
		if calls++; calls > 16 {
			t.Fatal("erasure did not converge", result.State)
		}
		result, err = worker.Contribute(ctx, scope, 1)
		if err != nil || (result.State != UserAnonymizePending && result.State != UserAnonymizeApplied) || result.Held {
			t.Fatal("bounded erasure batch", result.State, err)
		}
		if result.State == UserAnonymizePending && result.Acknowledgement.Valid() {
			t.Fatal("partial erasure disclosed an acknowledgement")
		}
	}
	if calls < 2 {
		t.Fatal("batches did not bound the erasure", calls)
	}
	if label, contexts := passkeyAnonymizeState(t, ctx, pool); label != 0 || contexts != 0 {
		t.Fatal("erasure left personal state", label, contexts)
	}
	var mappings, handles int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_passkey.user_handles WHERE tenant_id=$1 AND user_id=$2)`, anonymizeTenant, anonymizeUser).Scan(&mappings, &handles); err != nil || mappings == 0 || handles == 0 {
		t.Fatal("erasure dropped the pseudonymous tombstones", mappings, handles, err)
	}
	wire, _ := result.Acknowledgement.MarshalBinary()
	replay, err := worker.Contribute(ctx, scope, 1)
	replayWire, _ := replay.Acknowledgement.MarshalBinary()
	if err != nil || replay.State != UserAnonymizeApplied || !bytes.Equal(wire, replayWire) {
		t.Fatal("retry did not return the original acknowledgement", err)
	}
	status, err := worker.Status(ctx, scope)
	statusWire, _ := status.MarshalBinary()
	if err != nil || !bytes.Equal(wire, statusWire) {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizePasskeyCompletion(ctx, tx, scope)
	readWire, _ := read.MarshalBinary()
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(wire, readWire) {
		t.Fatal("completion source did not read the original acknowledgement", err)
	}
	if r := result.Acknowledgement.Record(); r.ConsumerID != "passkey" || r.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("acknowledgement shape", r.ConsumerID, r.Status)
	}
	foreign := scope
	foreign.UserID = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
	if _, err := worker.Status(ctx, foreign); !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("foreign scope read another checkpoint", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_passkey.user_anonymizations SET erased=erased+1`); err == nil {
		t.Fatal("completed checkpoint was rewritten")
	}
	// A user with no passkey rows acknowledges not-applicable, never silence.
	empty := passkeyAnonymizeAdmission(t, ctx, pool, "01ARZ3NDEKTSV4RRFFQ69G5FAX", original.CommandID, config)
	anonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='`+anonymizeTenant+`' AND user_id='01ARZ3NDEKTSV4RRFFQ69G5FAX'`)
	none, err := worker.Contribute(ctx, empty, 8)
	if err != nil || none.State != UserAnonymizeNotApplicable || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("absent state did not acknowledge not-applicable", none.State, err)
	}
}

func anonymizeExec(t *testing.T, ctx context.Context, pool *database.Pool, sql string) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
}

// passkeyAnonymizeState counts personal mapping metadata and pending contexts.
func passkeyAnonymizeState(t *testing.T, ctx context.Context, pool *database.Pool) (labeled, contexts int) {
	t.Helper()
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND (display_label IS NOT NULL OR last_used_at IS NOT NULL)),
 (SELECT count(*) FROM identity_passkey.signin_contexts WHERE tenant_id=$1 AND user_id=$2)+
 (SELECT count(*) FROM identity_passkey.enrollment_contexts WHERE tenant_id=$1 AND user_id=$2)`, anonymizeTenant, anonymizeUser).Scan(&labeled, &contexts); err != nil {
		t.Fatal(err)
	}
	return labeled, contexts
}

func installPasskeyAnonymize(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 500 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("anonymization kernel migration", step.Name(), err)
			}
		}
	}
	steps, err := (UserAnonymizeMigrationSource{CheckpointVersion: 600, EnrollmentSubjectVersion: 601, SigninSubjectVersion: 602}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("passkey anonymization migration", step.Name(), err)
		}
	}
}

func passkeyAnonymizeConfig(t *testing.T) UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizeConfig{MaximumDuration: 3 * time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{43}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// passkeyAnonymizeAdmission seeds the native pending cascade for user, held
// under a lawful hold, by copying the committed original command's journal.
func passkeyAnonymizeAdmission(t *testing.T, ctx context.Context, pool *database.Pool, user string, original identity.CommandID, config UserAnonymizeConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	id, _ := identity.NewCommandID()
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	prior, _ := base64.RawURLEncoding.DecodeString(string(original))
	cascade, _ := identity.NewCascadeID()
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, prior}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, prior}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id=$1 AND user_id=$2`, []any{anonymizeTenant, user}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{anonymizeTenant, user, string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'passkey',1,$3)`, []any{anonymizeTenant, string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: anonymizeTenant, UserID: identity.UserID(user), CascadeID: cascade, Generation: 1}
}
