package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestMFAPasskeySessionScopeAdmitsOnlyExactAuditExport(t *testing.T) {
	for _, variant := range []struct {
		name  string
		allow bool
		edit  func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan)
	}{
		{name: "original investigator", allow: true},
		{name: "foreign tenant", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = "other-tenant"
		}},
		{name: "foreign user", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID, b.ActorID = "other-user", "other-user"
		}},
		{name: "foreign actor", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "other-user"
		}},
		{name: "API key actor", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectAPIKey
		}},
		{name: "service actor", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		}},
		{name: "anonymous flow", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.AnonymousFlowID = "other-flow"
		}},
		{name: "missing user", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = ""
		}},
		{name: "missing investigation", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		}},
		{name: "invalid investigation", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "invalid investigation"
		}},
		{name: "foreign correlation", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CorrelationID = "other-correlation"
		}},
		{name: "invalid command", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = "invalid-command"
			b.CorrelationID = string(b.CommandID)
		}},
		{name: "unversioned policy", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyVersion = 0
		}},
		{name: "binding operation", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.audit.search"
		}},
		{name: "binding schema", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "identity-audit-search-v1"
		}},
		{name: "binding schema version", edit: func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion++
		}},
		{name: "operation owner", edit: func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "other"
		}},
		{name: "operation ID", edit: func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.audit.search"
			b.OperationID = f.Operation.OperationID
		}},
		{name: "operation schema", edit: func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "identity-audit-search-v1"
			b.SchemaID = f.Operation.SchemaID
		}},
		{name: "operation schema version", edit: func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion++
			b.SchemaVersion = f.Operation.SchemaVersion
		}},
		{name: "record free operation", edit: func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
			b.RecordID = ""
		}},
		{name: "anonymous operation", edit: func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			b.UserID, b.AnonymousFlowID = "", "other-flow"
		}},
		{name: "version policy", edit: func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = 0
		}},
		{name: "contributor owner", edit: func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "other/postgres"
		}},
		{name: "contributor contract", edit: func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.other_audit"
		}},
		{name: "contributor version", edit: func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		}},
		{name: "lifecycle event", edit: func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventType = "session.created.v1"
		}},
		{name: "lifecycle index", edit: func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.EventIndex = 1
		}},
		{name: "lifecycle before version", edit: func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.BeforeVersion = 1
		}},
		{name: "lifecycle after version", edit: func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, life *kernel.LifecyclePlan) {
			life.AfterVersion = 1
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			registration := kernel.AuditExportRegistration()
			binding := identity.CommandBinding{
				CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a",
				ActorID: "user-a", ActorKind: authorization.SubjectUser,
				OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID,
				SchemaVersion: registration.Operation.SchemaVersion, PolicyID: "audit-export", PolicyVersion: 1,
				RecordID: "Investigation-1", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ",
			}
			if err := binding.ValidateFor(registration.Operation); err != nil {
				t.Fatal("invalid original export fixture", err)
			}
			var lifecycle kernel.LifecyclePlan
			if variant.edit != nil {
				variant.edit(&binding, &registration, &lifecycle)
			}
			// This projection exercises only admission after mfaRecord has
			// validated the original completed-passkey shape; it grants no MFA proof.
			spec := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a"}
			err := requireMFAPasskeySessionScope(binding, registration, lifecycle, nil, session.Session{}, spec)
			if variant.allow {
				if err != nil {
					t.Fatal("original investigator's exact audited-only export was denied", err)
				}
				return
			}
			if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden {
				t.Fatal("altered export scope did not fail closed", err)
			}
		})
	}
}
