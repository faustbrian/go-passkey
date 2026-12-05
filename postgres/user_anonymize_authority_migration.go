package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeAuthorityMigrationSource supplies one separately allocated,
// forward-only subject index after the installed native passkey mapping history.
// Version must be a free slot greater than one and every selected predecessor;
// the combined owner runner validates allocation. Existing SQL is unchanged.
//
// Install this suffix before enabling AdvanceUserAnonymizePasskey. Its single
// CONCURRENTLY statement runs outside a transaction under the runner's bounded
// context. It can wait for older transactions and consumes build I/O/storage.
// An interrupted build can leave an invalid index: inspect pg_index.indisvalid
// and explicitly recover the migration, dropping an invalid index concurrently
// before retrying. Neither its name nor IF NOT EXISTS proves completion. The
// additive index can remain after a code rollback; no down migration is offered.
// Load performs no IO and owns no runner, connection or background process.
type UserAnonymizeAuthorityMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = UserAnonymizeAuthorityMigrationSource{}

// Load returns a fresh single nontransactional suffix, or no partial history
// for invalid allocation, missing context or cancellation.
func (s UserAnonymizeAuthorityMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= 1 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "passkey_user_anonymize_authority_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_passkey_subject_authority", migrations.TransactionModeNone, userAnonymizePasskeySubjectIndexMigrationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const userAnonymizePasskeySubjectIndexMigrationSQL = `CREATE INDEX CONCURRENTLY user_handles_subject_authority ON identity_passkey.user_handles(tenant_id,user_id,rp_namespace);`
