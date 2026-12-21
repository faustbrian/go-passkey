//go:build integration

package postgres

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// Test-only authenticator wire generation. The public WebAuthn owner performs
// all key, signature, policy, counter and persistence decisions.
func rsaResidentRegistrationResponse(t *testing.T, key *rsa.PrivateKey, id []byte, challenge string) []byte {
	t.Helper()
	bstr := func(value []byte) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(value))), value...)
	}
	cose := []byte{0xa4, 1, 3, 3, 0x39, 1, 0, 0x20}
	cose = append(cose, bstr(key.N.Bytes())...)
	cose = append(cose, 0x21, 0x43, 1, 0, 1)
	rp := sha256.Sum256([]byte("identity.example"))
	auth := binary.BigEndian.AppendUint32(append(bytes.Clone(rp[:]), 0x45), 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(append(auth, id...), cose...)
	att := []byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'}
	att = append(att, bstr(auth)...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": "https://identity.example", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)}, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func rsaPasskeyAssertion(t *testing.T, key *rsa.PrivateKey, id, handle []byte, challenge string, count uint32) []byte {
	t.Helper()
	client, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": "https://identity.example", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("identity.example"))
	auth := binary.BigEndian.AppendUint32(append(bytes.Clone(rp[:]), 0x05), count)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(auth), hash[:]...))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(signature), "userHandle": b64(handle)}, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPasskeyRS256PasswordProofEnrollmentAndSignin(t *testing.T) {
	f := newEnrollmentFixture(t)
	c := f.service.config()
	c.Protocol.Algorithms = []webauthn.Algorithm{webauthn.RS256}
	var err error
	f.service, err = NewEnrollmentService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	options, err := f.service.RegistrationOptions(f.ctx, f.request(t, false))
	if err != nil {
		t.Fatal(err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("genuine RSA registration absent")
	}
	a := newAlgorithmAuthenticator(t, webauthn.RS256)
	a.handle = bytes.Clone(ceremony.Intent.UserHandle)
	challenge := signinChallenge(t, f.ctx, options.TransferJSON)
	if _, err := f.service.Register(f.ctx, RegistrationCompletion{RegistrationRequest: f.request(t, true), CeremonyID: ceremony.ID, Response: a.registration(t, challenge), Label: "Signin key"}); err != nil {
		t.Fatal("genuine password-proof RSA enrollment", err)
	}
	login := newSigninFixtureForEnrolledAccountProfile(t, f, true)
	j := &algorithmJourney{f: login}
	issued := j.signin(t, a)
	passkeyJourneyReadInventoryLogout(t, login, issued)
}

func TestPasskeyRS256SigninDoesNotWidenDefaultProfile(t *testing.T) {
	j := newAlgorithmJourney(t, []webauthn.Algorithm{webauthn.RS256, webauthn.ES256}, webauthn.RS256, webauthn.ES256)
	f := j.f
	c := f.signin.config()
	c.Protocol.Algorithms = nil
	defaultService, err := NewSigninService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	r := discoverableRequest(f.request(t, session.BrowserSession))
	options, err := defaultService.DiscoverableAuthenticationOptions(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("default assertion ceremony absent")
	}
	challenge := signinChallenge(t, f.ctx, options.TransferJSON)
	r.CommandID, _ = identity.NewCommandID()
	var sessionsBefore int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM session_store.sessions`).Scan(&sessionsBefore); err != nil {
		t.Fatal(err)
	}
	if denied, err := defaultService.DiscoverableSignin(f.ctx, DiscoverableSigninCompletion{DiscoverableSigninRequest: r, CeremonyID: ceremony.ID, Response: j.first.assertion(t, challenge)}); err == nil || denied.Session.Token != (session.Token{}) {
		t.Fatal("default ES256 profile accepted an RSA assertion")
	}
	var sessionsAfter, consumed, compromised int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$1 AND consumed_by IS NOT NULL),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.mark_compromised')`, ceremony.ID).Scan(&sessionsAfter, &consumed, &compromised); err != nil || sessionsAfter != sessionsBefore || consumed != 0 || compromised != 0 {
		t.Fatal("unselected assertion committed authentication or compromise effects", err)
	}
	issued := j.signin(t, j.first)
	passkeyJourneyReadInventoryLogout(t, f, issued, "Original selected key", "Additional selected key")
}

func TestPasskeyRS256RenameRetainsOriginalProfileOrder(t *testing.T) {
	j := newAlgorithmJourney(t, []webauthn.Algorithm{webauthn.RS256, webauthn.ES256}, webauthn.RS256, webauthn.ES256)
	caller := j.caller.Clone()
	caller.Request.Action = "identity.passkey.update"
	r := passkey.SessionUpdateRequest{Credential: j.credential, Caller: caller, ReferenceID: identity.CredentialID(j.firstMetadata.ReferenceID), ExpectedVersion: j.firstMetadata.Version, Name: "Original RSA profile rename", Origin: "https://identity.example", Network: "127.0.0.1"}
	options, err := j.manager.UpdateOptions(j.f.ctx, passkey.SessionUpdateOptionsRequest{SessionUpdateRequest: r, IdempotencyKey: optionsKey(t, "rsa-profile-A")})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, ok := options.Options.Ceremony()
	if !ok {
		t.Fatal("original RSA profile ceremony absent")
	}
	challenge := signinChallenge(t, j.f.ctx, options.Options.TransferJSON)
	response := j.first.assertion(t, challenge)
	c := j.manager.config()
	c.Protocol.Algorithms = []webauthn.Algorithm{webauthn.ES256, webauthn.RS256}
	changed, err := NewSessionManagementService(j.f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	completion := passkey.SessionUpdateCompletion{SessionUpdateRequest: r, IdempotencyKey: optionsKey(t, "rsa-profile-changed"), CeremonyID: ceremony.ID, Response: response}
	if _, err := changed.Update(j.f.ctx, completion); err == nil {
		t.Fatal("reordered RSA profile adopted original ceremony")
	}
	completion.IdempotencyKey = optionsKey(t, "rsa-profile-original")
	if result, err := j.manager.Update(j.f.ctx, completion); err != nil || result.Credential == nil || result.Credential.Label != r.Name {
		t.Fatal("profile-change denial consumed original RSA authority", err)
	}
}
