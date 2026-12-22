//go:build integration

package postgres

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
)

// All credentials and sessions below come from actual native registration,
// assertion and issuance. Controlled authenticators replace only browser crypto.
func sessionDeletionTwoKeys(t *testing.T) (*sessionManagementTestFixture, *ecdsa.PrivateKey, []byte, passkey.CredentialMetadata) {
	t.Helper()
	f, enrollment, intent, authorization := pendingSessionEnrollmentAuthorization(t, false)
	options, err := enrollment.RegistrationOptions(f.ctx, passkey.NewSessionEnrollmentAuthorization(authorization))
	if err != nil {
		t.Fatal("genuine authorization for independent recovery key", err)
	}
	ceremony, ok := options.Options.Ceremony()
	if !ok {
		t.Fatal("independent registration ceremony absent")
	}
	challenge := signinChallenge(t, f.ctx, options.Options.TransferJSON)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	intent.Caller = intent.Caller.Clone()
	intent.Caller.Request.Action = "identity.passkey.register-verify"
	registered, err := enrollment.Register(f.ctx, passkey.NewSessionEnrollmentCompletion(passkey.SessionEnrollmentCompletionSpec{SessionEnrollmentRequest: passkey.NewSessionEnrollmentRequest(intent), CommandID: command, CeremonyID: ceremony.ID, Response: residentRegistrationResponse(t, key, id, challenge)}))
	if err != nil {
		t.Fatal("independent recovery key registration", err)
	}
	result, err := registered.Bindings()
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Credential == nil {
		t.Fatal("independent key not committed", err)
	}
	return f, key, id, *result.Credential
}

func sessionDeletionSignin(t *testing.T, f *signinFixture, count uint32) SigninResult {
	t.Helper()
	r := f.request(t, session.BrowserSession)
	options, err := f.signin.AuthenticationOptions(f.ctx, r)
	if err != nil {
		t.Fatal("remaining-key signin options", err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("remaining-key signin options absent")
	}
	challenge := signinChallenge(t, f.ctx, options.TransferJSON)
	r.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	issued, err := f.signin.Signin(f.ctx, SigninCompletion{SigninRequest: r, CeremonyID: ceremony.ID, Response: f.assertion(t, challenge, count)})
	if err != nil {
		t.Fatal("remaining independently usable key no longer signs in", err)
	}
	return issued
}

func TestPasskeySessionRemovalPreservesIndependentKeyAndRevokesSessions(t *testing.T) {
	for _, self := range []bool{true, false} {
		t.Run(map[bool]string{true: "authenticating-target", false: "sibling-target"}[self], func(t *testing.T) {
			f, key, id, additional := sessionDeletionTwoKeys(t)
			sibling := *f.signinFixture
			sibling.key, sibling.id = key, id
			second := sessionDeletionSignin(t, &sibling, 1)
			wire, err := second.Session.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			token, err := session.ParseToken(wire)
			if err != nil {
				t.Fatal(err)
			}
			secondCredential, err := session.NewCredential(session.CredentialBearer, token)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewSessionDeletionService(f.pool, SessionDeletionConfig(f.manager.config()))
			if err != nil {
				t.Fatal("native current-session removal", err)
			}
			caller := f.request.Caller.Clone()
			caller.Request.Action = "identity.passkey.delete"
			r := passkey.SessionDeleteRequestSpec{Credential: f.request.Credential, Caller: caller, ReferenceID: f.request.ReferenceID, ExpectedVersion: f.request.ExpectedVersion, Origin: f.request.Origin, Network: f.request.Network}
			remaining, remainingCount, label := &sibling, uint32(2), additional.Label
			if !self {
				r.ReferenceID, r.ExpectedVersion = identity.CredentialID(additional.ReferenceID), additional.Version
				remaining, remainingCount, label = f.signinFixture, 4, "Signin key"
			}
			request := passkey.NewSessionDeleteRequest(r)
			options, err := service.DeleteOptions(f.ctx, passkey.SessionDeleteOptionsRequest{SessionDeleteRequest: request, IdempotencyKey: optionsKey(t, "session-delete-options")})
			if err != nil {
				t.Fatal("original removal UV options", err)
			}
			ceremony, ok := options.Options.Ceremony()
			if !ok {
				t.Fatal("genuine removal ceremony withheld")
			}
			challenge := signinChallenge(t, f.ctx, options.Options.TransferJSON)
			completion := passkey.NewSessionDeleteCompletion(passkey.SessionDeleteCompletionSpec{SessionDeleteRequest: request, IdempotencyKey: optionsKey(t, "session-delete-complete"), CeremonyID: ceremony.ID, Response: f.assertion(t, challenge, 3)})
			result, err := service.Delete(f.ctx, completion)
			if err != nil {
				t.Fatal("genuine action-bound removal", err)
			}
			out, err := result.Bindings()
			if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed {
				t.Fatal("removal acknowledgement lost original outcome", err)
			}
			for _, credential := range []session.Credential{r.Credential, secondCredential} {
				got, err := f.manager.sessions.Get(f.ctx, session.GetRequest{TenantID: f.manager.config().Protocol.TenantID, Credential: credential})
				if err == nil && got.Authenticated {
					t.Fatal("affected original passkey session remains usable")
				}
			}
			if _, err := service.Delete(f.ctx, completion); err == nil {
				t.Fatal("invalidated source session obtained a new acknowledgement")
			}
			var erased, disabled, revoked, events int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM webauthn.credentials WHERE record->'PublicKey'='null'::jsonb),(SELECT count(*) FROM identity.credential_references WHERE owner='passkey' AND NOT enabled),(SELECT count(*) FROM identity_passkey.credentials WHERE state='revoked'),(SELECT count(*) FROM public.outbox_messages WHERE topic='identity.passkey.remove_credential')`).Scan(&erased, &disabled, &revoked, &events); err != nil || erased != 1 || disabled != 1 || revoked != 1 || events != 1 {
				t.Fatal("removal lost atomic protocol/reference/mapping/lifecycle effects", err)
			}
			next := sessionDeletionSignin(t, remaining, remainingCount)
			nextWire, err := next.Session.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			nextToken, err := session.ParseToken(nextWire)
			if err != nil {
				t.Fatal(err)
			}
			next.Session.Token = nextToken
			current, err := session.NewCredential(session.CredentialBearer, nextToken)
			if err != nil {
				t.Fatal(err)
			}
			recovery := r
			recovery.Credential = current
			b := out.Receipt.Binding
			query := identity.RecoveryQuery{CommandID: out.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
			recovered, err := service.RecoverDelete(f.ctx, passkey.NewSessionDeleteRequest(recovery), query)
			metadata, projection := recovered.Bindings()
			if err != nil || projection != nil || metadata.CommandID != out.CommandID || !metadata.Replayed || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.Receipt.Validate() != nil {
				t.Fatal("new genuine remaining-key session cannot recover original metadata", err)
			}
			if _, err := service.RecoverDelete(f.ctx, request, query); err == nil {
				t.Fatal("revoked original source obtained standalone recovery metadata")
			}
			active := passkey.SessionDeleteRequestSpec{ReferenceID: identity.CredentialID(additional.ReferenceID), ExpectedVersion: additional.Version}
			if !self {
				active.ReferenceID, active.ExpectedVersion = f.request.ReferenceID, f.request.ExpectedVersion
			}
			proveSessionRemovalAlreadyDeleted(t, f, service, r, recovery, active.ReferenceID, active.ExpectedVersion)
			passkeyJourneyReadInventoryLogout(t, remaining, next, label)
		})
	}
}

func TestPasskeySessionRemovalDeniesLastUsableKey(t *testing.T) {
	f := newSessionManagementTestFixture(t)
	s, err := NewSessionDeletionService(f.pool, SessionDeletionConfig(f.manager.config()))
	if err != nil {
		t.Fatal(err)
	}
	caller := f.request.Caller.Clone()
	caller.Request.Action = "identity.passkey.delete"
	r := passkey.NewSessionDeleteRequest(passkey.SessionDeleteRequestSpec{Credential: f.request.Credential, Caller: caller, ReferenceID: f.request.ReferenceID, ExpectedVersion: f.request.ExpectedVersion, Origin: f.request.Origin, Network: f.request.Network})
	options, err := s.DeleteOptions(f.ctx, passkey.SessionDeleteOptionsRequest{SessionDeleteRequest: r, IdempotencyKey: optionsKey(t, "last-key-options")})
	if err != nil {
		// Early recovery denial is permitted; it must preserve all authority.
		passkeyJourneyReadInventoryLogout(t, f.signinFixture, f.issued, "Signin key")
		return
	}
	ceremony, ok := options.Options.Ceremony()
	if !ok {
		t.Fatal("last-key options omitted without denial")
	}
	challenge := signinChallenge(t, f.ctx, options.Options.TransferJSON)
	completion := passkey.NewSessionDeleteCompletion(passkey.SessionDeleteCompletionSpec{SessionDeleteRequest: r, IdempotencyKey: optionsKey(t, "last-key-complete"), CeremonyID: ceremony.ID, Response: f.assertion(t, challenge, 2)})
	if out, err := s.Delete(f.ctx, completion); err == nil {
		metadata, _ := out.Bindings()
		if metadata.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("last usable key was removed")
		}
		t.Fatal("last-key denial returned no error")
	}
	passkeyJourneyReadInventoryLogout(t, f.signinFixture, f.issued, "Signin key")
}

// A fresh key for the caller's own removed reference reports the repeat
// semantic state before admission: no command, ceremony or effect is created.
// Only an authenticated caller's own revoked row qualifies: another user's or
// another tenant's revoked row, an unknown reference, a compromised or active
// own row, an invalidated session and the completion phase keep their paths.
func proveSessionRemovalAlreadyDeleted(t *testing.T, f *sessionManagementTestFixture, service *SessionDeletionService, original, current passkey.SessionDeleteRequestSpec, activeReference identity.CredentialID, activeVersion uint64) {
	t.Helper()
	options := func(spec passkey.SessionDeleteRequestSpec, key string) (passkey.KeyedAssertionOptionsResult, error) {
		t.Helper()
		return service.DeleteOptions(f.ctx, passkey.SessionDeleteOptionsRequest{SessionDeleteRequest: passkey.NewSessionDeleteRequest(spec), IdempotencyKey: optionsKey(t, key)})
	}
	counts := func() [4]int {
		t.Helper()
		var c [4]int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM webauthn.ceremonies),(SELECT count(*) FROM public.outbox_messages)`).Scan(&c[0], &c[1], &c[2], &c[3]); err != nil {
			t.Fatal(err)
		}
		return c
	}
	before := counts()
	// The original options key, retried after its own completion revoked the
	// target, reports the same state because the check precedes admission.
	for _, attempt := range []struct {
		key     string
		version uint64
	}{{"session-delete-repeat", current.ExpectedVersion}, {"session-delete-repeat", current.ExpectedVersion + 1}, {"session-delete-options", current.ExpectedVersion}} {
		repeat := current
		repeat.ExpectedVersion = attempt.version
		out, err := options(repeat, attempt.key)
		if !errors.Is(err, passkey.ErrAlreadyDeleted) || out.CommandID != "" || out.Replayed {
			t.Fatal("own removed reference did not report already-deleted", attempt.key, err)
		}
		if _, ok := out.Options.Ceremony(); ok {
			t.Fatal("already-deleted revealed a removal ceremony")
		}
	}
	if counts() != before {
		t.Fatal("already-deleted created a command, key mapping, ceremony or effect")
	}
	// Authentication precedes disclosure: the invalidated original session
	// cannot learn the state of its own removed reference.
	stale := original
	stale.ReferenceID = current.ReferenceID
	if _, err := options(stale, "session-delete-stale-session"); err == nil || errors.Is(err, passkey.ErrAlreadyDeleted) {
		t.Fatal("invalidated session learned removal state", err)
	}
	// Completion never reports the repeat state; only options does.
	ceremony, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	completion := passkey.NewSessionDeleteCompletion(passkey.SessionDeleteCompletionSpec{SessionDeleteRequest: passkey.NewSessionDeleteRequest(current), IdempotencyKey: optionsKey(t, "session-delete-repeat-complete"), CeremonyID: string(ceremony), Response: []byte(`{}`)})
	if _, err := service.Delete(f.ctx, completion); err == nil || errors.Is(err, passkey.ErrAlreadyDeleted) {
		t.Fatal("removal completion reported already-deleted", err)
	}
	// The caller's own active reference keeps the normal native path; as the
	// last usable key it is denied there, never reported as already deleted.
	own := current
	own.ReferenceID, own.ExpectedVersion = activeReference, activeVersion
	if _, err := options(own, "session-delete-own-active"); err == nil || errors.Is(err, passkey.ErrAlreadyDeleted) {
		t.Fatal("own active reference left the normal removal path", err)
	}
	unowned, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	unknown := current
	unknown.ReferenceID = identity.CredentialID(unowned)
	_, unknownErr := options(unknown, "session-delete-unknown")
	var generic identity.ForbiddenError
	if !errors.As(unknownErr, &generic) {
		t.Fatal("unknown reference left the generic denial", unknownErr)
	}
	spec, err := f.issued.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	tenant, user := string(spec.TenantID), string(spec.UserID)
	otherUser := seedSessionRemovalRow(t, f, tenant, user, string(current.ReferenceID), tenant, user+"-peer", "revoked")
	otherTenant := seedSessionRemovalRow(t, f, tenant, user, string(current.ReferenceID), tenant+"-peer", user, "revoked")
	compromised := seedSessionRemovalRow(t, f, tenant, user, string(current.ReferenceID), tenant, user, "compromised")
	for _, target := range []struct {
		name string
		id   string
	}{{"another user's revoked", otherUser}, {"another tenant's revoked", otherTenant}, {"own compromised", compromised}} {
		denied := current
		denied.ReferenceID = identity.CredentialID(target.id)
		_, err := options(denied, "session-delete-"+target.id)
		if errors.Is(err, passkey.ErrAlreadyDeleted) || !errors.As(err, &generic) {
			t.Fatal(target.name+" reference did not take the generic denial", err)
		}
	}
	unseedSessionRemovalRows(t, f, otherUser, otherTenant, compromised)
}

// seedSessionRemovalRow copies the caller's genuinely removed rows into a
// new reference for the given tenant/user/state with SQL, as the enrollment
// fixture seeds its account. Missing tenant and user rows are copied too.
func seedSessionRemovalRow(t *testing.T, f *sessionManagementTestFixture, tenant, user, reference, toTenant, toUser, state string) string {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	handle, credential := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(credential); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	copyRow := func(table, where, set string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(f.ctx, `DROP TABLE IF EXISTS seed_row; CREATE TEMP TABLE seed_row ON COMMIT DROP AS SELECT * FROM `+table+` WHERE false`); err != nil {
			t.Fatal(table, err)
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO seed_row SELECT * FROM `+table+` WHERE `+where, args[:2]...); err != nil {
			t.Fatal(table, err)
		}
		if _, err := tx.Exec(f.ctx, `UPDATE seed_row SET `+set, args[2:]...); err != nil {
			t.Fatal(table, err)
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO `+table+` SELECT * FROM seed_row ON CONFLICT DO NOTHING`); err != nil {
			t.Fatal(table, err)
		}
	}
	copyRow("identity.users", "tenant_id=$1 AND user_id=$2", "tenant_id=$1, user_id=$2", tenant, user, toTenant, toUser)
	copyRow("identity.credential_references", "tenant_id=$1 AND credential_id=$2", "tenant_id=$1, user_id=$2, credential_id=$3", tenant, reference, toTenant, toUser, string(id))
	copyRow("identity_passkey.user_handles", "tenant_id=$1 AND user_id=$2", "tenant_id=$1, user_id=$2, user_handle=$3", tenant, user, toTenant, toUser, handle)
	copyRow("identity_passkey.credentials", "tenant_id=$1 AND reference_id=$2", "tenant_id=$1, user_id=$2, reference_id=$3, credential_id=$4, state=$5", tenant, reference, toTenant, toUser, string(id), credential, state)
	var seeded string
	if err := tx.QueryRow(f.ctx, `SELECT state FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND reference_id=$3`, toTenant, toUser, string(id)).Scan(&seeded); err != nil || seeded != state {
		t.Fatal("seeded removal row absent", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return string(id)
}

func unseedSessionRemovalRows(t *testing.T, f *sessionManagementTestFixture, references ...string) {
	t.Helper()
	for _, statement := range []string{`DELETE FROM identity_passkey.credentials WHERE reference_id=ANY($1)`, `DELETE FROM identity.credential_references WHERE credential_id=ANY($1)`} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, references); err != nil {
			t.Fatal(err)
		}
	}
}
