package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMigrationSource adds the passkey anonymization checkpoint and
// the subject indexes its bounded erasure batches read. Install every phase
// after the mapping, signin, signup and UserAnonymizeAuthorityMigrationSource
// schemas
// and the kernel UserAnonymizeCascadeMigrationSource, before selecting
// UserAnonymizeContributor. The checkpoint phase only adds a table; each index
// builds concurrently outside a transaction, so ordinary writers keep running.
// There is no data-loss down migration.
type UserAnonymizeMigrationSource struct {
	CheckpointVersion        migrations.Version
	EnrollmentSubjectVersion migrations.Version
	SigninSubjectVersion     migrations.Version
	// SignupSubjectVersion, when set, adds the signup context subject index;
	// set it exactly when SignupMigrationSource is installed.
	SignupSubjectVersion migrations.Version
}

// Load returns the ordered phases without I/O. The composition owns the
// permanent version allocations.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.CheckpointVersion == 0 || s.EnrollmentSubjectVersion <= s.CheckpointVersion || s.SigninSubjectVersion <= s.EnrollmentSubjectVersion ||
		(s.SignupSubjectVersion != 0 && s.SignupSubjectVersion <= s.SigninSubjectVersion) || s.SigninSubjectVersion > migrations.Version(math.MaxInt64) ||
		s.SignupSubjectVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "passkey_user_anonymize_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var result []migrations.Migration
	for _, phase := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.CheckpointVersion, "identity_passkey_user_anonymize_checkpoint", migrations.TransactionModeDefault, userAnonymizeCheckpointSQL},
		{s.EnrollmentSubjectVersion, "identity_passkey_user_anonymize_enrollment_index", migrations.TransactionModeNone, userAnonymizeEnrollmentIndexSQL},
		{s.SigninSubjectVersion, "identity_passkey_user_anonymize_signin_index", migrations.TransactionModeNone, userAnonymizeSigninIndexSQL},
		{s.SignupSubjectVersion, "identity_passkey_user_anonymize_signup_index", migrations.TransactionModeNone, userAnonymizeSignupIndexSQL},
	} {
		if phase.version == 0 {
			continue
		}
		migration, err := migrations.NewMigration(phase.version, phase.name, phase.mode, phase.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, migration)
	}
	return result, nil
}

const userAnonymizeCheckpointSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_passkey.user_anonymizations (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'passkey' CHECK(consumer_id='passkey'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 passkey_present boolean NOT NULL,
 erased numeric NOT NULL DEFAULT 0 CHECK(erased>=0 AND erased<18446744073709551615 AND scale(erased)=0),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR (NOT passkey_present AND erased=0)),
 CHECK(passkey_present OR erased=0)
);
CREATE FUNCTION identity_passkey.keep_user_anonymization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'passkey anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.erased<OLD.erased OR
    (to_jsonb(NEW)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['erased','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'passkey anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymization_guard BEFORE UPDATE OR DELETE
 ON identity_passkey.user_anonymizations FOR EACH ROW
 EXECUTE FUNCTION identity_passkey.keep_user_anonymization();
-- The signup admission is UTF-8 JSON written by this owner. IMMUTABLE is
-- justified because the result depends only on the bytes: convert_from names
-- UTF8 explicitly instead of the client or database encoding, search_path is
-- pinned to pg_catalog and every cast and operator is schema-qualified, and
-- no GUC, time, table or session state is read. Malformed bytes yield NULL, so
-- they can never fail an index build or an ordinary signup insert; NULL never
-- matches an anonymization target. The exception handler makes the function
-- parallel restricted rather than safe.
CREATE FUNCTION identity_passkey.signup_context_user(admission bytea) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL RESTRICTED SET search_path=pg_catalog AS $user$
BEGIN
 RETURN pg_catalog.convert_from(admission,'UTF8')::pg_catalog.jsonb OPERATOR(pg_catalog.->>) 'User';
EXCEPTION WHEN invalid_text_representation OR character_not_in_repertoire OR untranslatable_character THEN
 RETURN NULL;
END;
$user$;`

const userAnonymizeEnrollmentIndexSQL = `CREATE INDEX CONCURRENTLY identity_passkey_enrollment_contexts_subject_idx
 ON identity_passkey.enrollment_contexts(tenant_id,user_id,rp_namespace,ceremony_id)`

const userAnonymizeSigninIndexSQL = `CREATE INDEX CONCURRENTLY identity_passkey_signin_contexts_subject_idx
 ON identity_passkey.signin_contexts(tenant_id,user_id,rp_namespace,ceremony_id) WHERE user_id IS NOT NULL`

const userAnonymizeSignupIndexSQL = `CREATE INDEX CONCURRENTLY identity_passkey_signup_contexts_subject_idx
 ON identity_passkey.signup_contexts(tenant_id,identity_passkey.signup_context_user(admission),rp_namespace,ceremony_id)`
