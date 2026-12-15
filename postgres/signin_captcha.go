package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SigninCaptchaConfig explicitly selects native one-use CAPTCHA for signin
// completion, never options or enrollment. ConfigurationID versions verifier
// semantics and is bound into original options admission. Repository must have
// its existing evidence/use histories and retain the same issuer custody.
// Issuer.Executor must be nil: the native service supplies its real executor.
// The risk policy must select WithPasskeySigninCaptcha (and PasskeyDiscovery
// for identifier-free signin). Borrowed callbacks must honor cancellation and
// support concurrent calls. No provider, clock, entropy or IO runs at startup.
type SigninCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpg.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

func (SigninCaptchaConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("passkeypostgres.SigninCaptchaConfig(redacted)"))
}

// MarshalJSON denies automatic verifier configuration disclosure.
func (SigninCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies automatic verifier configuration disclosure.
func (SigninCaptchaConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type signinCaptchaComposition struct {
	config  SigninCaptchaConfig
	custody risk.CaptchaEvidenceCustody
}

type signinCaptchaState struct {
	token     []byte
	flow      risk.FlowContext
	use       risk.CaptchaEvidenceUse
	assertion webauthn.AssertionTransition
	plan      *kernel.CaptchaEvidencePlan
}

// NewSigninServiceWithCaptcha selects known-empty-factor native signin with
// mandatory CAPTCHA completion. Ordinary Signin and DiscoverableSignin deny on
// this service; use the WithCaptcha methods. Options, current authority, genuine
// assertion verification and reveal-once session/CSRF keep their existing owners.
func NewSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	s, err := NewSigninService(pool, c)
	if err != nil {
		return nil, err
	}
	return configureSigninCaptcha(s, captcha)
}

// NewMFASigninServiceWithCaptcha selects the existing TOTP challenge composition
// with mandatory CAPTCHA on the genuine passkey primary. Enrolled accounts
// receive only the original committed challenge, never a session or CSRF token.
// CAPTCHA is finalized with that primary; it is not an independent MFA factor.
func NewMFASigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, m SigninMFAConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	s, err := NewMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return configureSigninCaptcha(s, captcha)
}

func configureSigninCaptcha(s *SigninService, c SigninCaptchaConfig) (*SigninService, error) {
	if s == nil || !signinCaptchaConfigurationID(c.ConfigurationID) || c.Repository == nil || c.Issuer.Executor != nil || c.Issuer.Verify == nil || c.Issuer.Clock == nil || !slices.Contains(c.Repository.FeatureOperations(), riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow)) {
		return nil, identity.InvalidInputError{Field: "passkey_signin_captcha"}
	}
	custody, err := risk.NewCaptchaEvidenceCustody(c.Issuer)
	if err != nil {
		return nil, err
	}
	c.Issuer.Hostnames, c.Issuer.Origins = slices.Clone(c.Issuer.Hostnames), slices.Clone(c.Issuer.Origins)
	c.Issuer.Keys = slices.Clone(c.Issuer.Keys)
	if c.Issuer.ScoreThreshold != nil {
		threshold := *c.Issuer.ScoreThreshold
		c.Issuer.ScoreThreshold = &threshold
	}
	s.captcha = &signinCaptchaComposition{config: c, custody: custody}
	return s, nil
}

func signinCaptchaConfigurationID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// SigninWithCaptcha borrows an opaque, unnormalized UTF-8 provider response for
// this bounded call only. Original pre-auth possession and signature verification
// precede selected risk/provider work; reservation and all protected effects use
// the same native command. Denial never falls back to ordinary completion.
func (s *SigninService) SigninWithCaptcha(ctx context.Context, r SigninCompletion, token []byte) (SigninResult, error) {
	if s == nil || s.captcha == nil || !validSigninCaptchaToken(token) {
		return SigninResult{}, identity.InvalidInputError{Field: "passkey_signin_captcha"}
	}
	owned := bytes.Clone(token)
	defer clear(owned)
	return s.completeSignin(ctx, r, false, owned)
}

// DiscoverableSigninWithCaptcha selects identifier-free completion with exactly
// the same original browser, signed resident assertion and atomic evidence use.
// No identifier is invented and no target is trusted before root verification.
func (s *SigninService) DiscoverableSigninWithCaptcha(ctx context.Context, r DiscoverableSigninCompletion, token []byte) (SigninResult, error) {
	if s == nil || s.captcha == nil || !validSigninCaptchaToken(token) {
		return SigninResult{}, identity.InvalidInputError{Field: "passkey_signin_captcha"}
	}
	owned := bytes.Clone(token)
	defer clear(owned)
	completion := SigninCompletion{SigninRequest: discoverableSigninRequest(r.DiscoverableSigninRequest), CeremonyID: r.CeremonyID, Response: r.Response}
	return s.completeSignin(ctx, completion, true, owned)
}

func validSigninCaptchaToken(token []byte) bool {
	return len(token) > 0 && len(token) <= 8192 && utf8.Valid(token)
}

func (s *SigninService) signinContext(original []byte) ([]byte, error) {
	if s.captcha != nil {
		digest := sha256.Sum256([]byte("passkey-signin-captcha-profile-v1\x00" + s.captcha.config.ConfigurationID))
		wire, err := json.Marshal(struct {
			Original json.RawMessage
			Captcha  [32]byte
		}{original, digest})
		if err != nil {
			return nil, err
		}
		original = wire
	}
	return s.signinMFAContext(original)
}

// Only the root-issued opaque transition supplies the response commitment and
// actual ceremony. The browser request never provides a trusted digest or user.
func (p *signinInvocation) prepareSigninCaptcha(ctx context.Context, verified webauthn.AssertionTransition) error {
	if p == nil || p.captcha == nil || p.service.captcha == nil || p.finalization == nil {
		return identity.ForbiddenError{}
	}
	m, err := verified.Mutation()
	if err != nil || m.Context != p.ceremonyContext() || m.Before.UserID != p.user().ID || m.Ceremony.ID != p.ceremonyID || m.ResponseDigest == ([32]byte{}) {
		return identity.ForbiddenError{}
	}
	original, err := p.flow.Bindings()
	if err != nil || original.Binding.ID != p.request.FlowID || original.Binding.Intent.TenantID != m.Context.TenantID || original.Binding.Intent.Action != p.operation.OperationID {
		return identity.ForbiddenError{}
	}
	input := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(m.Context.TenantID), Operation: risk.Action(p.operation.OperationID), AnonymousFlow: string(original.Binding.ID), PreAuthTransaction: string(original.Binding.ID), ChallengeID: m.Ceremony.ID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(m.ResponseDigest[:])}
	flow, err := risk.NewFlowContext(input)
	if err != nil {
		return err
	}
	p.captcha.flow, p.captcha.assertion = flow, verified
	c, r := p.service.config(), p.request
	subject := risk.Subject{Network: r.Network, Device: r.Device, IdentifierDigest: p.identifier}
	scope := risk.Context{Tenant: string(c.Protocol.TenantID), Operation: risk.Action(p.operation.OperationID), Attempt: string(r.CommandID)}
	evaluated, err := c.Risk.Evaluation.EvaluatePasskeySigninWithCaptcha(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing, Subject: subject, Attribution: &risk.DecisionAttribution{CommandID: r.CommandID, CorrelationID: r.CommandID, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(r.CommandID)}}, flow, func(call context.Context, requested risk.Context) (risk.CaptchaEvidenceUse, error) {
		if requested.Tenant != scope.Tenant || requested.Operation != scope.Operation || requested.Attempt != scope.Attempt {
			return risk.CaptchaEvidenceUse{}, risk.ErrInvalidEvidenceRequest
		}
		use, err := p.issueSigninCaptchaUse(call, input)
		if err == nil {
			p.captcha.use = use
		}
		return use, err
	})
	if err != nil {
		return err
	}
	p.risk, err = p.service.risk.Prepare(ctx, evaluated, scope, subject)
	return err
}

func signinCaptchaIssuanceID(tenant identity.TenantID, command identity.CommandID) (identity.CommandID, error) {
	if _, err := identity.ParseCommandID(string(command)); err != nil || tenant == "" {
		return "", identity.ForbiddenError{}
	}
	digest := sha256.Sum256([]byte("identity-passkey-signin-captcha-issuance-v1\x00" + string(tenant) + "\x00" + string(command)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == command {
		return "", identity.ForbiddenError{}
	}
	return id, nil
}

func (p *signinInvocation) issueSigninCaptchaUse(ctx context.Context, input risk.FlowContextInput) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	c, selected := p.service.config(), p.service.captcha.config
	id, err := signinCaptchaIssuanceID(c.Protocol.TenantID, p.request.CommandID)
	if err != nil {
		return zero, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, err
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.Flow.PolicyVersion), CorrelationID: p.request.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(c.Flow.ActorID), Kind: authorization.SubjectServiceAccount}, Tenant: authorization.TenantID(c.Protocol.TenantID), Action: authorization.Action(riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID), Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(input.AnonymousFlow)}}}
	executor, err := riskpg.NewCaptchaExecutor(riskpg.CaptchaExecutorConfig{Executor: riskpg.ExecutorConfig{Pool: p.service.pool, Repository: selected.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: c.Coordinator, Caller: caller, PolicyID: c.Flow.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		return zero, err
	}
	config := selected.Issuer
	config.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(config)
	if err != nil {
		return zero, err
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(id), Flow: p.captcha.flow}, p.captcha.token)
	if err != nil {
		return zero, err
	}
	issued, err := issuer.Issue(ctx, intent, p.captcha.token)
	if err != nil {
		return zero, err
	}
	if issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}) {
		return zero, risk.ErrEvidenceUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(p.request.CommandID), Actor: string(c.Flow.ActorID), Flow: p.captcha.flow, Reference: issued.Evidence.Reference})
}

func (p *signinInvocation) bindSigninCaptcha(base identity.Command) (identity.Command, error) {
	if p.captcha == nil {
		return base, nil
	}
	bridge, err := p.service.captcha.custody.BindPasskeySigninCaptcha(p.captcha.use, p.captcha.flow, base, p.captcha.assertion)
	if err != nil {
		return identity.Command{}, err
	}
	command, plan, err := riskpg.MapCaptchaUsePasskeySignin(bridge, base)
	if err != nil {
		return identity.Command{}, err
	}
	p.captcha.plan = &plan
	return command, nil
}

func (p *signinInvocation) signinCaptchaPlan() *kernel.CaptchaEvidencePlan {
	if p.captcha == nil || p.captcha.plan == nil {
		return nil
	}
	plan := *p.captcha.plan
	return &plan
}

func (p *signinInvocation) validateSigninCaptcha(command identity.Command, plan *kernel.CaptchaEvidencePlan) error {
	if p.captcha == nil {
		if plan != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	want := p.signinCaptchaPlan()
	if want == nil || plan == nil || *want != *plan || p.service.captcha.config.Repository.ValidateCaptchaUseCommand(command, *plan) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// Generated MFA output may extend the base before its first evidence reservation.
// Authenticate the original attachment before removing only its fixed field;
// the regenerated bridge must bind the complete extended native command.
func (p *signinInvocation) extendSigninCaptcha(spec identity.FeatureCommandSpec) (identity.FeatureCommandSpec, error) {
	if p.captcha == nil {
		return spec, nil
	}
	baseFields := make([]identity.FeatureField, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if field.Name == "captcha.passkey-bridge" {
			continue
		}
		if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
			return identity.FeatureCommandSpec{}, identity.ForbiddenError{}
		}
		baseFields = append(baseFields, field)
	}
	spec.Fields = baseFields
	base, err := identity.NewFeatureCommand(spec)
	if err != nil {
		return identity.FeatureCommandSpec{}, err
	}
	command, err := p.bindSigninCaptcha(base)
	if err != nil {
		return identity.FeatureCommandSpec{}, err
	}
	mapped, _ := command.Feature()
	return mapped, nil
}
