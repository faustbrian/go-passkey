//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestPackedSelfNativeEnrollmentAndSignin(t *testing.T) {
	f := newEnrollmentFixture(t)
	c := f.service.config()
	c.Protocol.Attestation = webauthn.PackedSelfAttestation
	c.Protocol.RelyingParty.Version++
	c.OptionsRequests = keyedFixtureConfig(t, f, *c.Coordinator.QueryPolicy)
	var err error
	f.service, err = NewEnrollmentService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	r := f.request(t, false)
	r.Primary.CommandID = ""
	request := KeyedRegistrationOptionsRequest{RegistrationRequest: r, IdempotencyKey: optionsKey(t, "packed-self-options")}
	first, err := f.service.KeyedRegistrationOptions(f.ctx, request)
	if err != nil || first.Replayed || first.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected packed-self options did not commit", err)
	}
	ceremony, ok := first.Options.Ceremony()
	if !ok {
		t.Fatal("original ceremony unavailable")
	}
	var wire struct {
		PublicKey struct {
			Challenge   string `json:"challenge"`
			Attestation string `json:"attestation"`
		} `json:"publicKey"`
	}
	if err := first.Options.TransferJSON(f.ctx, func(_ context.Context, data []byte) error { return json.Unmarshal(data, &wire) }); err != nil || wire.PublicKey.Attestation != "direct" || wire.PublicKey.Challenge == "" {
		t.Fatal("packed-self was not requested from the real protocol owner", err)
	}
	noneConfig := c
	noneConfig.Protocol.Attestation = webauthn.NoneAttestation
	none, err := NewEnrollmentService(f.pool, noneConfig)
	if err != nil {
		t.Fatal(err)
	}
	if adopted, err := none.KeyedRegistrationOptions(f.ctx, request); err == nil || adopted.CommandID != "" {
		t.Fatal("none policy adopted the original packed-self keyed request")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := bytes.Repeat([]byte{93}, 32)
	completion := RegistrationCompletion{RegistrationRequest: f.request(t, true), CeremonyID: ceremony.ID, Response: residentRegistrationResponse(t, key, id, wire.PublicKey.Challenge), Label: "Packed self key"}
	if _, err := f.service.Register(f.ctx, completion); err == nil {
		t.Fatal("packed-self policy accepted a none downgrade")
	}
	var credentials, mappings, references int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM webauthn.credentials),(SELECT count(*) FROM identity_passkey.credentials),(SELECT count(*) FROM identity.credential_references WHERE owner='passkey')`).Scan(&credentials, &mappings, &references); err != nil || credentials != 0 || mappings != 0 || references != 0 {
		t.Fatal("downgrade denial left credential effects", err)
	}
	completion.Response = packedSelfRegistration(t, key, id, wire.PublicKey.Challenge)
	result, err := f.service.Register(f.ctx, completion)
	if _, ok := result.Credential(); err != nil || !ok {
		t.Fatal("genuine ES256 packed-self enrollment failed", err)
	}
	assertEnrollment := func() {
		t.Helper()
		var audits, events int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM webauthn.credentials),(SELECT count(*) FROM identity_passkey.credentials),(SELECT count(*) FROM identity.credential_references WHERE owner='passkey'),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.create_credential'),(SELECT count(*) FROM public.outbox_messages WHERE topic='identity.passkey.create_credential')`).Scan(&credentials, &mappings, &references, &audits, &events); err != nil || credentials != 1 || mappings != 1 || references != 1 || audits != 1 || events != 1 {
			t.Fatal("packed-self enrollment did not commit its original owners once", err)
		}
	}
	assertEnrollment()
	if _, err := f.service.Register(f.ctx, completion); err == nil {
		t.Fatal("enrollment replay disclosed another credential")
	}
	if replay, err := f.service.KeyedRegistrationOptions(f.ctx, request); err != nil || !replay.Replayed || replay.CommandID != first.CommandID {
		t.Fatal("original options lost metadata-only reconciliation", err)
	} else if _, ok := replay.Options.Ceremony(); ok {
		t.Fatal("options replay disclosed the challenge")
	}
	assertEnrollment()

	s := newSigninFixtureForEnrolledAccount(t, f)
	s.key, s.id, s.assertionFlags = key, id, 0x05
	assertion, _ := s.pending(t)
	foreign := assertion
	foreign.Origin = "https://foreign.example"
	if denied, err := s.signin.Signin(f.ctx, foreign); err == nil || denied.Session.Token != (session.Token{}) {
		t.Fatal("foreign browser obtained a session")
	}
	signedIn, err := s.signin.Signin(f.ctx, assertion)
	if err != nil || signedIn.Session.CommitOutcome != identity.CommitOutcomeCommitted || signedIn.Session.Replayed {
		t.Fatal("enrolled packed-self key could not sign in", err)
	}
	bindings, err := signedIn.Session.Session.Bindings()
	if err != nil || bindings.Authentication.Proof.Method != "passkey" || bindings.UserID != "01ARZ3NDEKTSV4RRFFQ69G5FAW" {
		t.Fatal("session lost actual passkey provenance", err)
	}
	token, err := signedIn.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := session.ParseToken(token)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := parsed.Digest(s.lookup, string(bindings.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	repository, err := sessionpg.NewRepository(f.pool, s.signin.config().Repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Lookup(f.ctx, bindings.TenantID, digest); err != nil {
		t.Fatal("actual session reader rejected committed authentication", err)
	}
	if replay, err := s.signin.Signin(f.ctx, assertion); err == nil || replay.Session.Token != (session.Token{}) {
		t.Fatal("assertion replay issued another session")
	}
	var sessions, effects, consumed, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id=$1),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.signin-verify'),(SELECT count(*) FROM public.outbox_messages WHERE topic='session.created.v1')`, bindings.SessionID).Scan(&sessions, &effects, &consumed, &audits, &events); err != nil || sessions != 1 || effects != 1 || consumed != 1 || audits != 1 || events != 1 {
		t.Fatal("signin denial or replay duplicated original effects", err)
	}
}

// Test-only ES256 authenticator; the public WebAuthn owner verifies the statement.
func packedSelfRegistration(t *testing.T, key *ecdsa.PrivateKey, id []byte, challenge string) []byte {
	t.Helper()
	bstr := func(value []byte) []byte {
		if len(value) < 24 {
			return append([]byte{0x40 | byte(len(value))}, value...)
		}
		if len(value) < 256 {
			return append([]byte{0x58, byte(len(value))}, value...)
		}
		return append(binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(value))), value...)
	}
	cose := []byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21}
	cose = append(cose, bstr(key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, bstr(key.Y.FillBytes(make([]byte, 32)))...)
	rp := sha256.Sum256([]byte("identity.example"))
	data := binary.BigEndian.AppendUint32(append(bytes.Clone(rp[:]), 0x45), 0)
	data = append(data, make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(id)))
	data = append(append(data, id...), cose...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": "https://identity.example", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(client)
	message := sha256.Sum256(append(bytes.Clone(data), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, message[:])
	if err != nil {
		t.Fatal(err)
	}
	att := []byte{0xa3, 0x63, 'f', 'm', 't', 0x66, 'p', 'a', 'c', 'k', 'e', 'd', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa2, 0x63, 'a', 'l', 'g', 0x26, 0x63, 's', 'i', 'g'}
	att = append(att, bstr(sig)...)
	att = append(att, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a')
	att = append(att, bstr(data)...)
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)}, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
