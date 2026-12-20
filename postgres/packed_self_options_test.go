package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestPackedSelfOptionsIntentIsDistinctAndNoneRemainsCompatible(t *testing.T) {
	c := webauthn.Config{TenantID: "tenant", RelyingParty: webauthn.RelyingParty{ID: "identity.example", Name: "Identity", Origins: []string{"https://identity.example"}, Version: 1}}
	none, err := optionsProtocolFields(c, "passkeys", "enrollment", 1)
	if err != nil {
		t.Fatal(err)
	}
	// This is the deployed pre-attestation frame, not serialization of the new
	// policy field. Zero/default selection must preserve original request identity.
	legacy, err := json.Marshal(struct {
		Tenant            identity.TenantID
		RP                webauthn.RelyingParty
		Extensions        webauthn.ExtensionRequestSet
		Algorithms        []webauthn.Algorithm
		Development       bool
		Namespace, Policy string
		Version           uint64
	}{c.TenantID, c.RelyingParty, c.Extensions, c.Algorithms, c.DevelopmentLocalhostHTTP, "passkeys", "enrollment", 1})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(legacy)
	if len(none) != 1 || none[0].Name != "passkey.options.profile" || !bytes.Equal(none[0].Value.Bytes, digest[:]) {
		t.Fatal("none policy changed original keyed-options intent")
	}
	c.Attestation = webauthn.PackedSelfAttestation
	packed, err := optionsProtocolFields(c, "passkeys", "enrollment", 1)
	if err != nil || len(packed) != 1 {
		t.Fatal(err)
	}
	if bytes.Equal(packed[0].Value.Bytes, none[0].Value.Bytes) {
		t.Fatal("packed-self policy aliases none keyed-options custody")
	}
}
