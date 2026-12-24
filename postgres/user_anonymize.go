package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeConsumer is the frozen v1 anonymization consumer ID of this
// store (LIFECYCLE_CONSUMERS.md identity_anonymize row and its passkey/postgres
// persistence binding).
const userAnonymizeConsumer = "passkey"

// ErrUserAnonymizeCheckpointAbsent means no completed checkpoint is retained
// for the exact scope; it proves neither absence nor erased data.
var ErrUserAnonymizeCheckpointAbsent = errors.New("passkey/postgres: anonymization checkpoint absent")

// ErrUserAnonymizeOutcomeUnknown requires Status or an exact retry before the
// attempted batch is treated as committed or rolled back.
var ErrUserAnonymizeOutcomeUnknown = errors.New("passkey/postgres: anonymization outcome unknown")

// UserAnonymizeState is this consumer's result, not account closure.
type UserAnonymizeState string

const (
	// UserAnonymizeApplied carries the original durable checkpoint.
	UserAnonymizeApplied UserAnonymizeState = "applied"
	// UserAnonymizeNotApplicable proves the target had no passkey handle and
	// no enrollment context (nor, with Signup, a signup context naming it) when
	// erasure was admitted.
	UserAnonymizeNotApplicable UserAnonymizeState = "not-applicable"
	// UserAnonymizePending retains a hold or unfinished erasure batches.
	UserAnonymizePending UserAnonymizeState = "pending"
	// UserAnonymizeOutcomeUnknown never carries an acknowledgement.
	UserAnonymizeOutcomeUnknown UserAnonymizeState = "outcome-unknown"
)

// UserAnonymizeResult exposes evidence only after a known commit. Held is
// meaningful only for pending results.
type UserAnonymizeResult struct {
	State           UserAnonymizeState
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format withholds the acknowledgement.
func (UserAnonymizeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passkeypostgres.UserAnonymizeResult(redacted)"))
}

// UserAnonymizeConfig is trusted composition input. The frozen manifest must
// select this exact contract and retention revision. Keep original evidence
// keys while their checkpoints remain readable. MaximumDuration is 1ms..5s.
type UserAnonymizeConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// Signup selects erasure of passkey-first signup contexts. Set it exactly
	// when SignupMigrationSource is installed: Contribute and Ready refuse a
	// mismatch, so signup residue cannot be skipped by misconfiguration.
	Signup bool
}

// Format withholds evidence keys.
func (UserAnonymizeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passkeypostgres.UserAnonymizeConfig(redacted)"))
}

// UserAnonymizeContributor erases one anonymization target's passkey mapping
// state on the same primary as the passkey services. It owns no background
// work or resources; the native identity admission lock serializes each
// subject.
//
// Erasure follows the W2 set recorded for this consumer: every mapping of the
// user loses its display label and last-used time; every enrollment and signin
// context of the user is deleted; and every passkey-first signup context whose
// admission names the user, which signup later created, is deleted. The opaque user handle, the
// mapping rows and their reference and credential IDs stay as pseudonymous
// tombstones, because handle and credential-ID uniqueness across the RP
// namespace must survive (goals/passkey-postgres.md), and
// AdvanceUserAnonymizePasskey has already fenced the passkey authorities.
type UserAnonymizeContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
	signup            bool
}

// NewUserAnonymizeContributor copies the immutable contract and key selection
// without I/O. Install UserAnonymizeMigrationSource after the passkey mapping,
// signin and UserAnonymizeAuthorityMigrationSource schemas and the kernel
// anonymization-cascade schema before enabling it.
func NewUserAnonymizeContributor(pool *database.Pool, config UserAnonymizeConfig) (*UserAnonymizeContributor, error) {
	invalid := identity.InvalidInputError{Field: "passkey_user_anonymize"}
	if pool == nil || pool.Raw() == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalid
		}
		// A sealed inert sample proves the map key is the key's real version
		// without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalid
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalid
	}
	return &UserAnonymizeContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, signup: config.Signup,
		commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute erases at most limit (1..1024) of the admitted target's passkey
// rows. Every call locks the actual pending native admission and current lawful
// hold. Partial work commits only progress; the final batch and the sole
// passkey acknowledgement commit in the same transaction. Exact retries
// return the original authenticated evidence. An unknown commit discloses no
// acknowledgement and requires reconciliation.
func (s *UserAnonymizeContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "passkey_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if result.Held {
		return result, nil
	}
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return UserAnonymizeResult{State: UserAnonymizeOutcomeUnknown}, ErrUserAnonymizeOutcomeUnknown
	}
	return result, nil
}

func validUserAnonymizeScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if err := s.requireSignupSelection(ctx, tx); err != nil {
		return zero, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeResult{State: UserAnonymizePending, Held: true}, nil
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return completedUserAnonymizeResult(prior), nil
	}
	if !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, err
	}
	changed, err := s.eraseBatch(ctx, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if changed != 0 {
		tag, err := tx.Exec(ctx, advanceUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
			strconv.FormatUint(progress.erased, 10), strconv.FormatInt(changed, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return zero, userAnonymizeFailure(ctx)
		}
		progress.erased += uint64(changed) // #nosec G115 -- eraseBatch bounds changed to 1..limit (at most 1024).
	}
	var remaining bool
	if err := tx.QueryRow(ctx, s.selectSQL(userAnonymizeRemainingSQL, userAnonymizeRemainingSignupSQL), string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	if remaining {
		return UserAnonymizeResult{State: UserAnonymizePending}, nil
	}
	if !progress.present && progress.erased != 0 {
		// Erasure of rows that were absent at admission is not a proven
		// checkpoint.
		return zero, identity.UnavailableError{}
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

type userAnonymizeProgress struct {
	erased  uint64
	present bool
}

func (s *UserAnonymizeContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (userAnonymizeProgress, error) {
	var progress userAnonymizeProgress
	var erased string
	err := tx.QueryRow(ctx, lockUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&erased, &progress.present)
	if err == nil {
		progress.erased, err = strconv.ParseUint(erased, 10, 64)
		if err != nil || progress.erased == math.MaxUint64 || (!progress.present && progress.erased != 0) {
			return userAnonymizeProgress{}, identity.UnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, userAnonymizeFailure(ctx)
	}
	if err := tx.QueryRow(ctx, s.selectSQL(userAnonymizePresentSQL, userAnonymizePresentSignupSQL), string(scope.TenantID), string(scope.UserID)).Scan(&progress.present); err != nil {
		return progress, userAnonymizeFailure(ctx)
	}
	if _, err := tx.Exec(ctx, insertUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10), progress.present); err != nil {
		return userAnonymizeProgress{}, userAnonymizeFailure(ctx)
	}
	return progress, nil
}

// eraseBatch erases enrollment contexts first, then signin and signup
// contexts, then mapping metadata, each in canonical key order, never more
// than limit rows.
func (s *UserAnonymizeContributor) eraseBatch(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (int64, error) {
	var total int64
	for _, step := range []struct {
		sql  string
		args func(remaining int64) []any
	}{
		{eraseUserAnonymizeEnrollmentsSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
		{eraseUserAnonymizeSigninsSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
		{s.selectSQL("", eraseUserAnonymizeSignupsSQL), func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
		{eraseUserAnonymizeMappingsSQL, func(n int64) []any { return []any{string(scope.TenantID), string(scope.UserID), n} }},
	} {
		remaining := int64(limit) - total
		if remaining == 0 {
			break
		}
		if step.sql == "" {
			continue
		}
		tag, err := tx.Exec(ctx, step.sql, step.args(remaining)...)
		if err != nil || tag.RowsAffected() < 0 || tag.RowsAffected() > remaining {
			return 0, userAnonymizeFailure(ctx)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

// Ready refuses a contributor whose Signup selection disagrees with the
// installed schema: an installed signup context table with Signup off would
// silently keep signup residue that names anonymized users.
func (s *UserAnonymizeContributor) Ready(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return identity.InvalidInputError{Field: "passkey_user_anonymize"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.requireSignupSelection(call, s.pool.Raw())
}

func (s *UserAnonymizeContributor) requireSignupSelection(ctx context.Context, reader userAnonymizeReader) error {
	var installed, indexed bool
	if err := reader.QueryRow(ctx, userAnonymizeSignupReadySQL).Scan(&installed, &indexed); err != nil {
		return userAnonymizeFailure(ctx)
	}
	// With Signup on, the subject index must be valid and ready too, so
	// erasure never seq-scans every tenant's signup contexts.
	if installed != s.signup || s.signup && !indexed {
		return identity.UnavailableError{}
	}
	return nil
}

// selectSQL picks the signup variant when signup contexts are selected.
func (s *UserAnonymizeContributor) selectSQL(plain, signup string) string {
	if s.signup {
		return signup
	}
	return plain
}

func (s *UserAnonymizeContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress userAnonymizeProgress) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	status := identity.LifecycleAcknowledgementApplied
	if !progress.present {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	checkpoint := progress.erased + 1
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, completeUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	return completedUserAnonymizeResult(ack), nil
}

func completedUserAnonymizeResult(ack identity.LifecycleAcknowledgementV1) UserAnonymizeResult {
	return UserAnonymizeResult{State: UserAnonymizeState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission. It performs no mutation and grants
// no current authority; held or partial work has no usable checkpoint.
func (s *UserAnonymizeContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "passkey_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizePasskeyCompletion authenticates the retained checkpoint
// for the exact original scope inside the caller's transaction. The trusted
// identity owner must use the same primary, hold the original pending
// admission lock and own the transaction's complete lifetime; this method
// never begins, commits, rolls back or retains it.
// ErrUserAnonymizeCheckpointAbsent proves neither absent nor erased data; here
// it is wrapped in kernel.ErrUserAnonymizeCompletionPending so callers retry.
func (s *UserAnonymizeContributor) ReadUserAnonymizePasskeyCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || tx == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "passkey_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}

type userAnonymizeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeContributor) read(ctx context.Context, reader userAnonymizeReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, contractFingerprint, commandKey []byte
	var commandID, manifest, status, erased, event string
	var keyVersion, contractVersion int64
	var eventSchema uint16
	var occurred time.Time
	var present bool
	err := reader.QueryRow(ctx, readUserAnonymizeCheckpointSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &status, &erased, &present, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &contractFingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrUserAnonymizeCheckpointAbsent
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	count, countErr := strconv.ParseUint(erased, 10, 64)
	command, commandErr := identity.ParseCommandID(commandID)
	if countErr != nil || count == math.MaxUint64 || (!present && count != 0) || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(keyVersion)]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	want := identity.LifecycleAcknowledgementApplied
	if !present {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != count+1 || r.MutationVersion != count+1 || r.Status != want || status != string(want) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func userAnonymizeFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

// A mapping is erased when it keeps no display label or last-used time.
const userAnonymizeMappingLive = `(m.display_label IS NOT NULL OR m.last_used_at IS NOT NULL)`

// userAnonymizeSignupSubject selects passkey-first signup contexts whose
// admission names the user.
const userAnonymizeSignupSubject = `(u.tenant_id=$1 AND identity_passkey.signup_context_user(u.admission)=$2)`

const userAnonymizePresentSQL = `SELECT EXISTS(SELECT 1 FROM identity_passkey.user_handles h WHERE h.tenant_id=$1 AND h.user_id=$2)
 OR EXISTS(SELECT 1 FROM identity_passkey.enrollment_contexts e WHERE e.tenant_id=$1 AND e.user_id=$2)`

const userAnonymizePresentSignupSQL = userAnonymizePresentSQL + `
 OR EXISTS(SELECT 1 FROM identity_passkey.signup_contexts u WHERE ` + userAnonymizeSignupSubject + `)`

const userAnonymizeRemainingSQL = `SELECT EXISTS(SELECT 1 FROM identity_passkey.enrollment_contexts e WHERE e.tenant_id=$1 AND e.user_id=$2)
 OR EXISTS(SELECT 1 FROM identity_passkey.signin_contexts s WHERE s.tenant_id=$1 AND s.user_id=$2)
 OR EXISTS(SELECT 1 FROM identity_passkey.credentials m WHERE m.tenant_id=$1 AND m.user_id=$2 AND ` + userAnonymizeMappingLive + `)`

const userAnonymizeRemainingSignupSQL = userAnonymizeRemainingSQL + `
 OR EXISTS(SELECT 1 FROM identity_passkey.signup_contexts u WHERE ` + userAnonymizeSignupSubject + `)`

const eraseUserAnonymizeEnrollmentsSQL = `DELETE FROM identity_passkey.enrollment_contexts WHERE (rp_namespace,ceremony_id) IN (
 SELECT e.rp_namespace,e.ceremony_id FROM identity_passkey.enrollment_contexts e WHERE e.tenant_id=$1 AND e.user_id=$2
 ORDER BY e.rp_namespace,e.ceremony_id LIMIT $3 FOR UPDATE)`

const eraseUserAnonymizeSigninsSQL = `DELETE FROM identity_passkey.signin_contexts WHERE (rp_namespace,ceremony_id) IN (
 SELECT s.rp_namespace,s.ceremony_id FROM identity_passkey.signin_contexts s WHERE s.tenant_id=$1 AND s.user_id=$2
 ORDER BY s.rp_namespace,s.ceremony_id LIMIT $3 FOR UPDATE)`

const eraseUserAnonymizeSignupsSQL = `DELETE FROM identity_passkey.signup_contexts WHERE (rp_namespace,ceremony_id) IN (
 SELECT u.rp_namespace,u.ceremony_id FROM identity_passkey.signup_contexts u WHERE ` + userAnonymizeSignupSubject + `
 ORDER BY u.rp_namespace,u.ceremony_id LIMIT $3 FOR UPDATE)`

const eraseUserAnonymizeMappingsSQL = `UPDATE identity_passkey.credentials SET display_label=NULL,last_used_at=NULL,metadata_version=metadata_version+1
 WHERE (rp_namespace,credential_id) IN (SELECT m.rp_namespace,m.credential_id FROM identity_passkey.credentials m WHERE m.tenant_id=$1 AND m.user_id=$2 AND ` + userAnonymizeMappingLive + `
 ORDER BY m.rp_namespace,m.credential_id LIMIT $3 FOR UPDATE)`

const lockUserAnonymizeProgressSQL = `SELECT erased::text,passkey_present FROM identity_passkey.user_anonymizations
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND user_id=$4 AND command_id=$5 AND manifest_version=$6
 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizeProgressSQL = `INSERT INTO identity_passkey.user_anonymizations(tenant_id,user_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,passkey_present,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,$8,'pending')`

const advanceUserAnonymizeSQL = `UPDATE identity_passkey.user_anonymizations SET erased=erased+$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND erased=$4::text::numeric AND state='pending'`

const completeUserAnonymizeSQL = `UPDATE identity_passkey.user_anonymizations SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizeCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.erased::text,a.passkey_present,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_passkey.user_anonymizations a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='passkey' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`

// userAnonymizeSignupReadySQL reports the signup table and whether its
// subject index is installed, valid and ready.
const userAnonymizeSignupReadySQL = `SELECT to_regclass('identity_passkey.signup_contexts') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=i.relnamespace
 WHERE n.nspname='identity_passkey' AND i.relname='identity_passkey_signup_contexts_subject_idx' AND x.indisvalid AND x.indisready)`
