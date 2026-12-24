package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func TestPasskeyUserAnonymizeMigrationSourceRequiresOrderedPhases(t *testing.T) {
	if history, err := (UserAnonymizeMigrationSource{CheckpointVersion: 1, EnrollmentSubjectVersion: 2, SigninSubjectVersion: 3, SignupSubjectVersion: 4}).Load(context.Background()); err != nil || len(history) != 4 {
		t.Fatal("signup phase not selected", err)
	}
	ok := UserAnonymizeMigrationSource{CheckpointVersion: 1, EnrollmentSubjectVersion: 2, SigninSubjectVersion: 3}
	history, err := ok.Load(context.Background())
	if err != nil || len(history) != 3 || history[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("ordered phases", err, len(history))
	}
	for _, step := range history[1:] {
		if step.TransactionMode() != migrations.TransactionModeNone {
			t.Fatal("index phase must build outside a transaction", step.Name())
		}
	}
	for name, bad := range map[string]UserAnonymizeMigrationSource{
		"zero":      {},
		"unordered": {CheckpointVersion: 1, EnrollmentSubjectVersion: 3, SigninSubjectVersion: 2},
		"repeated":  {CheckpointVersion: 1, EnrollmentSubjectVersion: 1, SigninSubjectVersion: 2},
		"signup":    {CheckpointVersion: 1, EnrollmentSubjectVersion: 2, SigninSubjectVersion: 3, SignupSubjectVersion: 3},
	} {
		if _, err := bad.Load(context.Background()); err == nil {
			t.Fatal("accepted invalid migration versions", name)
		}
	}
}

func TestPasskeyUserAnonymizeContributorRejectsIncompleteConfig(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeConfig{MaximumDuration: time.Second, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
		RetentionPolicyVersion: 1, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	if _, err := NewUserAnonymizeContributor(pool, valid); err != nil {
		t.Fatal("refused a valid config", err)
	}
	if _, err := NewUserAnonymizeContributor(nil, valid); err == nil {
		t.Fatal("accepted a nil pool")
	}
	for name, change := range map[string]func(*UserAnonymizeConfig){
		"duration":    func(c *UserAnonymizeConfig) { c.MaximumDuration = 6 * time.Second },
		"contract":    func(c *UserAnonymizeConfig) { c.ConsumerContract = kernel.StatusConsumerContract{} },
		"retention":   func(c *UserAnonymizeConfig) { c.RetentionPolicyVersion = 0 },
		"current key": func(c *UserAnonymizeConfig) { c.CurrentKeyVersion = 6 },
		"key version": func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
			c.CurrentKeyVersion = 7
		},
	} {
		c := valid
		change(&c)
		if _, err := NewUserAnonymizeContributor(pool, c); err == nil {
			t.Fatal("accepted invalid config", name)
		}
	}
}
