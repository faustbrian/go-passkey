package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// markCompromisedAudit is the v1 security-event audit action of a passkey
// compromise; passkey.compromised.v1 is its lifecycle event.
const (
	markCompromisedAudit = "identity.passkey.mark_compromised"
	compromisedEvent     = "passkey.compromised.v1"
)

// signinCompromiseOperation is the kernel credential-compromise command that
// records a WebAuthn clone verdict for the asserted credential. It shares the
// signin command ID so the verdict and its ceremony consumption commit
// together, never a session.
func signinCompromiseOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.mark-compromised", SchemaID: "identity.passkey.mark-compromised.clone-verdict-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// compromiseIntent is the kernel intent for the verified reference: the
// kernel disables it and advances the user version and credential epoch it
// was admitted under, so every session bound to that epoch ends.
func (p *signinInvocation) compromiseIntent() kernel.CredentialCompromiseIntent {
	return kernel.CredentialCompromiseIntent{Credential: p.reference, ExpectedUserVersion: p.user().Version, ExpectedAuthorityVersion: p.userAuthority().CredentialAuthorityVersion}
}

// CredentialCompromise maps the frozen verdict command to its kernel intent.
// Only the compromise command has one.
func (p *signinInvocation) CredentialCompromise(c identity.Command) (kernel.CredentialCompromiseIntent, error) {
	if !p.compromise || c != p.command || p.finalization == nil {
		return kernel.CredentialCompromiseIntent{}, identity.ForbiddenError{}
	}
	return p.compromiseIntent(), nil
}

// finalizeCompromise runs the compromise command for an admitted clone
// verdict. Its actor is the credential holder; it has no session and no
// authorization callback, because the verified verdict plus the kernel's
// reference, epoch and directory fences are its authority. Recovery and
// last-key rules do not apply: a compromised key retires even if it is the
// only one. The caller answers the ordinary generic signin denial.
func (p *signinInvocation) finalizeCompromise(ctx context.Context, final *webauthnpg.AssertionFinalization) (webauthn.Credential, identity.CommitOutcome, error) {
	p.compromise, p.operation = true, signinCompromiseOperation()
	fields, err := final.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	reference, err := kernel.CredentialCompromiseFields(p.compromiseIntent())
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	// The verdict's evidence travels in the command bound to its audit: a
	// genuinely signed assertion that did not advance this stored counter on a
	// credential that is not backup eligible.
	fields = append(fields, reference...)
	fields = append(fields, identity.FeatureField{Name: "passkey.clone-verdict.stored-counter", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.mutation.Before.Counter)}}, identity.FeatureField{Name: "passkey.clone-verdict.backup-eligible", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: p.mutation.Before.BackupEligible}})
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(), Operation: p.operation, Fields: fields})
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	p.result, err = p.executeCompromise(ctx)
	if err != nil {
		return webauthn.Credential{}, p.result.Outcome, err
	}
	if p.result.Outcome != identity.CommitOutcomeCommitted || !p.applied {
		return webauthn.Credential{}, p.result.Outcome, identity.ForbiddenError{}
	}
	credential, err := final.Result(p.result)
	return credential, p.result.Outcome, err
}

func (p *signinInvocation) executeCompromise(ctx context.Context) (identity.CommandResult, error) {
	b := p.binding()
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return identity.CommandResult{}, err
	}
	l, err := identityoutbox.NewContributor()
	if err != nil {
		return identity.CommandResult{}, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{p.service.directory, a, l, p})
	if err != nil {
		return identity.CommandResult{}, err
	}
	coordinator, err := kernel.NewCoordinator(p.service.pool, registry, p.service.config().Coordinator)
	if err != nil {
		return identity.CommandResult{}, err
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return identity.CommandResult{}, err
	}
	before, after := strconv.FormatUint(p.reference.Version, 10), strconv.FormatUint(p.reference.Version+1, 10)
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: markCompromisedAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "credential", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "credential", "aggregate.id": b.RecordID, "aggregate.before_version": before, "aggregate.after_version": after, "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, p.operation, "credential", seed)
	if err != nil {
		return identity.CommandResult{}, err
	}
	plan, err := coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "credential", Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation}, Lifecycle: &kernel.LifecyclePlan{EventType: compromisedEvent, BeforeVersion: p.reference.Version, AfterVersion: p.reference.Version + 1}, Audits: []kernel.AuditPlan{{EventType: markCompromisedAudit, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	abortCoordinator, abortWork := coordinator, w
	defer func() { _, _ = abortCoordinator.Abort(abortWork, identity.UnavailableError{}) }()
	result, err = coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, result)
}

// applyCompromise consumes the ceremony and records the protocol verdict,
// marks the mapping compromised and advances the RP/user passkey generation,
// which ends every passkey session. The kernel then disables the reference
// and advances the user version and credential epoch in the same Work.
func (p *signinInvocation) applyCompromise(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if c != p.command || p.finalization == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, kernel.DirectoryAuthorityAdmission{Query: p.directory.Query, GlobalVersion: p.directory.GlobalVersion, TenantVersion: p.directory.TenantVersion}); err != nil {
		return identity.FeatureReceipt{}, err
	}
	metadata, err := p.compromiseMapping(ctx, w, false)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.finalization.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	cfg := p.service.config()
	n, err := w.Exec(ctx, `UPDATE identity_passkey.credentials SET state='compromised',version=$1,metadata_version=$2 WHERE rp_namespace=$3 AND tenant_id=$4 AND user_id=$5 AND reference_id=$6 AND version=$7 AND metadata_version=$8 AND state='active'`, p.reference.Version+1, metadata+1, cfg.Profile.RPNamespace, string(p.user().TenantID), string(p.user().ID), string(p.reference.ID), p.reference.Version, metadata)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	n, err = w.Exec(ctx, `UPDATE identity_passkey.user_handles SET authority_version=$1 WHERE rp_namespace=$2 AND tenant_id=$3 AND user_id=$4 AND authority_version=$5`, p.passkey+1, cfg.Profile.RPNamespace, string(p.user().TenantID), string(p.user().ID), p.passkey)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: p.operation, BeforeVersion: p.reference.Version, AfterVersion: p.reference.Version + 1}, nil
}

func (p *signinInvocation) checkCompromise(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command || p.finalization == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, kernel.DirectoryAuthorityAdmission{Query: p.directory.Query, GlobalVersion: p.directory.GlobalVersion, TenantVersion: p.directory.TenantVersion}); err != nil {
		return err
	}
	if _, err := p.compromiseMapping(ctx, w, true); err != nil {
		return err
	}
	return p.finalization.Check(ctx, w, p, c)
}

// compromiseMapping locks the exact mapping and passkey generation. Before the
// transition it requires the live verified reference and returns its metadata
// version; afterwards it requires the compromised successor.
func (p *signinInvocation) compromiseMapping(ctx context.Context, w kernel.Work, compromised bool) (uint64, error) {
	cfg := p.service.config()
	rows, err := w.Query(ctx, `SELECT c.version::text,c.metadata_version::text,c.state,h.authority_version::text FROM identity_passkey.relying_parties r JOIN identity_passkey.user_handles h USING(rp_namespace) JOIN identity_passkey.credentials c USING(rp_namespace,tenant_id,user_id) WHERE r.rp_namespace=$1 AND r.rp_id=$2 AND c.tenant_id=$3 AND c.user_id=$4 AND c.reference_id=$5 AND c.credential_id=$6 FOR UPDATE OF r,h,c`, cfg.Profile.RPNamespace, cfg.Protocol.RelyingParty.ID, string(p.user().TenantID), string(p.user().ID), string(p.reference.ID), p.mutation.Before.ID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, identity.ForbiddenError{}
	}
	var version, metadata, state, authority string
	if err := rows.Scan(&version, &metadata, &state, &authority); err != nil {
		return 0, err
	}
	if rows.Next() || rows.Err() != nil {
		return 0, identity.UnavailableError{}
	}
	m, err := strconv.ParseUint(metadata, 10, 64)
	if err != nil || m == 0 || m == ^uint64(0) || strconv.FormatUint(m, 10) != metadata {
		return 0, identity.UnavailableError{}
	}
	wantVersion, wantState, wantAuthority := p.reference.Version, "active", p.passkey
	if compromised {
		wantVersion, wantState, wantAuthority = wantVersion+1, "compromised", wantAuthority+1
	}
	if version != strconv.FormatUint(wantVersion, 10) || state != wantState || authority != strconv.FormatUint(wantAuthority, 10) {
		return 0, identity.ConflictError{}
	}
	return m, ctx.Err()
}
