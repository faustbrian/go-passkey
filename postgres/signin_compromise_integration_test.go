//go:build integration

package postgres

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
)

// compromiseCompletion opens a genuine identified ceremony and signs it with
// the fixture key at counter, as a cloned authenticator would.
func compromiseCompletion(t *testing.T, f *signinFixture, counter uint32) SigninCompletion {
	t.Helper()
	request := f.request(t, session.BrowserSession)
	options, err := f.signin.AuthenticationOptions(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("assertion ceremony absent")
	}
	challenge := signinChallenge(t, f.ctx, options.TransferJSON)
	request.CommandID, _ = identity.NewCommandID()
	return SigninCompletion{SigninRequest: request, CeremonyID: ceremony.ID, Response: f.assertion(t, challenge, counter)}
}

// ageProducingCeremony moves the stored counter's producing ceremony into the
// past, in both retained copies, as if the counter committed long ago.
func ageProducingCeremony(t *testing.T, f *signinFixture) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH aged AS (SELECT to_jsonb(to_char((clock_timestamp()-interval '1 hour') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) AS at), producing AS (SELECT ceremony_id FROM webauthn.effects WHERE before_credential IS NOT NULL), ceremonies AS (UPDATE webauthn.ceremonies SET record=jsonb_set(record,'{ExpiresAt}',(SELECT at FROM aged)),expires_at=clock_timestamp()-interval '1 hour' WHERE ceremony_id IN (SELECT ceremony_id FROM producing) RETURNING 1) UPDATE webauthn.effects SET ceremony=jsonb_set(ceremony,'{ExpiresAt}',(SELECT at FROM aged)) WHERE ceremony_id IN (SELECT ceremony_id FROM producing)`); err != nil {
		t.Fatal(err)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	v, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// installCredentialCompromise adds the kernel's credential-compromise table,
// which the passkey compromise command requires, to the signin fixture.
func installCredentialCompromise(t *testing.T, f *signinFixture) {
	t.Helper()
	history, err := (kernel.CredentialCompromiseMigrationSource{Base: kernel.MigrationSource{}, Version: 999}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("credential compromise migration", err)
	}
}

type compromiseState struct {
	mapping                                     string
	reference, enabled, authority, compromised  string
	events, audits, consumed, sessions, credVer int
	userVersion, credentialEpoch                int
}

func readCompromiseState(t *testing.T, f *signinFixture) compromiseState {
	t.Helper()
	var s compromiseState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.state,c.version::text,c.enabled::text,h.authority_version::text,COALESCE(w.record->>'Compromised','false'),(SELECT count(*) FROM public.outbox_messages WHERE topic='passkey.compromised.v1'),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.mark_compromised'),(SELECT count(*) FROM webauthn.ceremonies WHERE consumed_by IS NOT NULL),(SELECT count(*) FROM session_store.sessions),w.version::integer,u.version::integer,u.credential_version::integer FROM identity_passkey.credentials m JOIN identity.users u ON u.tenant_id=m.tenant_id AND u.user_id=m.user_id JOIN identity.credential_references c ON c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.reference_id JOIN identity_passkey.user_handles h ON h.rp_namespace=m.rp_namespace AND h.tenant_id=m.tenant_id AND h.user_id=m.user_id JOIN webauthn.credentials w ON w.credential_id=m.credential_id`).Scan(&s.mapping, &s.reference, &s.enabled, &s.authority, &s.compromised, &s.events, &s.audits, &s.consumed, &s.sessions, &s.credVer, &s.userVersion, &s.credentialEpoch); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPasskeySigninCloneVerdictMarksCompromised(t *testing.T) {
	f := newSigninFixture(t)
	installCredentialCompromise(t, f)
	issued, err := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 1))
	if err != nil {
		t.Fatal("genuine signin", err)
	}
	reader, _, _, access := passkeyJourneyReader(t, f, issued)
	if got, err := reader.Get(f.ctx, access); err != nil || !got.Authenticated {
		t.Fatal("original passkey session", err)
	}
	// Within the producing ceremony's lifetime an equal counter could be an
	// out-of-order answer, so it is a plain denial with no effect.
	early := readCompromiseState(t, f)
	_, earlyErr := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 1))
	if !errors.As(earlyErr, new(identity.ForbiddenError)) || readCompromiseState(t, f) != early {
		t.Fatal("too-early regression recorded a verdict", earlyErr)
	}
	ageProducingCeremony(t, f)
	// A forged signature is an ordinary failure: the reference denial.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original := f.key
	f.key = other
	forged := compromiseCompletion(t, f, 1)
	f.key = original
	before := readCompromiseState(t, f)
	ordinary, ordinaryErr := f.signin.Signin(f.ctx, forged)
	if ordinaryErr == nil || readCompromiseState(t, f) != before {
		t.Fatal("forged assertion changed state", ordinaryErr)
	}
	clone := compromiseCompletion(t, f, 1)
	before = readCompromiseState(t, f)
	result, err := f.signin.Signin(f.ctx, clone)
	// Byte-identical with the ordinary denial: the same error and result.
	var denied, reference identity.ForbiddenError
	if !errors.As(err, &denied) || !errors.As(ordinaryErr, &reference) || err.Error() != ordinaryErr.Error() || errors.As(err, new(webauthn.CloneDetected)) || result.Challenge != nil || ordinary.Challenge != nil || result.CounterRisk != ordinary.CounterRisk {
		t.Fatal("clone verdict was distinguishable from an ordinary denial", err, ordinaryErr)
	}
	after := readCompromiseState(t, f)
	if after.mapping != "compromised" || after.enabled != "false" || after.compromised != "true" || after.events != before.events+1 || after.audits != before.audits+1 || after.consumed != before.consumed+1 || after.sessions != before.sessions || after.credVer != before.credVer+1 {
		t.Fatalf("verdict did not commit exactly once: %+v -> %+v", before, after)
	}
	// v1 compromise bumps both the passkey authority and the credential
	// authority: the passkey generation moves by exactly one here.
	if after.reference == before.reference || after.authority != strconv.Itoa(mustAtoi(t, before.authority)+1) {
		t.Fatal("verdict did not advance the reference and passkey authority", before.authority, after.authority)
	}
	// The kernel credential-compromise path advances the user version and
	// credential epoch, which denies every session bound to the old epoch.
	if after.userVersion != before.userVersion+1 || after.credentialEpoch != before.credentialEpoch+1 {
		t.Fatalf("verdict did not advance the user and credential epochs: %+v -> %+v", before, after)
	}
	if got, err := reader.Get(f.ctx, access); err == nil && got.Authenticated {
		t.Fatal("passkey session survived the compromise")
	}
	// Same command retry and a later advancing assertion record nothing.
	if _, err := f.signin.Signin(f.ctx, clone); err == nil {
		t.Fatal("retry authenticated")
	}
	if _, err := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 9)); err == nil {
		t.Fatal("compromised key authenticated")
	}
	if readCompromiseState(t, f) != after {
		t.Fatal("retry or later assertion changed a compromised key")
	}
}

func TestPasskeySigninConcurrentClonesRecordOneVerdict(t *testing.T) {
	f := newSigninFixture(t)
	installCredentialCompromise(t, f)
	if _, err := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 1)); err != nil {
		t.Fatal("genuine signin", err)
	}
	ageProducingCeremony(t, f)
	completions := []SigninCompletion{compromiseCompletion(t, f, 1), compromiseCompletion(t, f, 1)}
	before := readCompromiseState(t, f)
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]SigninResult, len(completions))
	errs := make([]error, len(completions))
	for i, c := range completions {
		wg.Add(1)
		go func(i int, c SigninCompletion) {
			defer wg.Done()
			<-start
			results[i], errs[i] = f.signin.Signin(f.ctx, c)
		}(i, c)
	}
	close(start)
	wg.Wait()
	// Neither caller signs in: the winner gets the ordinary denial and the
	// loser an ordinary concurrent signin error.
	for i := range completions {
		if errs[i] == nil || results[i].Session.Token != (session.Token{}) || results[i].Challenge != nil {
			t.Fatal("a concurrent clone produced a signin result", i, errs[i])
		}
	}
	after := readCompromiseState(t, f)
	if after.sessions != before.sessions {
		t.Fatalf("concurrent clones changed sessions: %+v -> %+v", before, after)
	}
	if after.events != before.events+1 || after.audits != before.audits+1 || after.mapping != "compromised" || after.credVer != before.credVer+1 || after.authority != strconv.Itoa(mustAtoi(t, before.authority)+1) || after.credentialEpoch != before.credentialEpoch+1 {
		t.Fatalf("concurrent clones did not record exactly one verdict: %+v -> %+v", before, after)
	}
}

// discoverableCompromiseCompletion opens a genuine identifier-free ceremony
// and signs it with the fixture key at counter, as a cloned authenticator
// would.
func discoverableCompromiseCompletion(t *testing.T, f *signinFixture, counter uint32) DiscoverableSigninCompletion {
	t.Helper()
	r := discoverableRequest(f.request(t, session.BrowserSession))
	options, err := f.signin.DiscoverableAuthenticationOptions(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("assertion ceremony absent")
	}
	challenge := signinChallenge(t, f.ctx, options.TransferJSON)
	r.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return DiscoverableSigninCompletion{DiscoverableSigninRequest: r, CeremonyID: ceremony.ID, Response: f.assertion(t, challenge, counter)}
}

// The identifier-free path records the same verdict with the same deltas.
func TestPasskeyDiscoverableSigninCloneVerdictMarksCompromised(t *testing.T) {
	f := newDiscoverableSigninFixture(t)
	installCredentialCompromise(t, f)
	if _, err := f.signin.DiscoverableSignin(f.ctx, discoverableCompromiseCompletion(t, f, 1)); err != nil {
		t.Fatal("genuine discoverable signin", err)
	}
	ageProducingCeremony(t, f)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original := f.key
	f.key = other
	forged := discoverableCompromiseCompletion(t, f, 1)
	f.key = original
	_, ordinaryErr := f.signin.DiscoverableSignin(f.ctx, forged)
	before := readCompromiseState(t, f)
	result, err := f.signin.DiscoverableSignin(f.ctx, discoverableCompromiseCompletion(t, f, 1))
	if !errors.As(err, new(identity.ForbiddenError)) || ordinaryErr == nil || err.Error() != ordinaryErr.Error() || errors.As(err, new(webauthn.CloneDetected)) || result.Session.Token != (session.Token{}) {
		t.Fatal("discoverable clone verdict was distinguishable from an ordinary denial", err, ordinaryErr)
	}
	after := readCompromiseState(t, f)
	if after.mapping != "compromised" || after.enabled != "false" || after.compromised != "true" || after.events != before.events+1 || after.audits != before.audits+1 || after.consumed != before.consumed+1 || after.sessions != before.sessions || after.credVer != before.credVer+1 || after.authority != strconv.Itoa(mustAtoi(t, before.authority)+1) || after.userVersion != before.userVersion+1 || after.credentialEpoch != before.credentialEpoch+1 {
		t.Fatalf("discoverable verdict did not commit exactly once: %+v -> %+v", before, after)
	}
}

func TestPasskeySigninBackupEligibleRegressionStaysCounterRisk(t *testing.T) {
	f := newSigninFixtureFlags(t, 0x5d)
	installCredentialCompromise(t, f)
	if _, err := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 3)); err != nil {
		t.Fatal("genuine synced signin", err)
	}
	ageProducingCeremony(t, f)
	before := readCompromiseState(t, f)
	issued, err := f.signin.Signin(f.ctx, compromiseCompletion(t, f, 3))
	if err != nil || !issued.CounterRisk {
		t.Fatal("synced regression did not stay counter risk", err)
	}
	after := readCompromiseState(t, f)
	if after.mapping != "active" || after.compromised != "false" || after.events != before.events {
		t.Fatal("synced regression recorded a verdict")
	}
}
