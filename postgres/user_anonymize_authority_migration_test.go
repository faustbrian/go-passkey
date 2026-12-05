package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasskeyMigrationRequiresAllocatedVersionAndContext(t *testing.T) {
	for _, version := range []migrations.Version{0, 1, migrations.Version(math.MaxInt64) + 1} {
		var invalid identity.InvalidInputError
		if history, err := (UserAnonymizeAuthorityMigrationSource{Version: version}).Load(context.Background()); history != nil || !errors.As(err, &invalid) {
			t.Fatal("invalid suffix allocation returned history", err)
		}
	}
	source := UserAnonymizeAuthorityMigrationSource{Version: 4}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); history != nil || !errors.As(err, &invalid) { //nolint:staticcheck // SA1012: nil is the rejected input under test.
		t.Fatal("nil context returned history", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation returned a partial suffix", err)
	}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 1 || history[0].Version() != 4 || history[0].TransactionMode() != migrations.TransactionModeNone || history[0].DownSQL() != "" {
		t.Fatal("concurrent suffix lost its allocated forward-only identity", err)
	}
	if history[0].UpSQL() != userAnonymizePasskeySubjectIndexMigrationSQL {
		t.Fatal("suffix does not install the actual native subject index")
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(context.Background())
	if err != nil || len(reloaded) != 1 || reloaded[0].Version() != 4 {
		t.Fatal("source aliases caller-owned history", err)
	}
}
