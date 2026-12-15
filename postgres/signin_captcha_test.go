package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

var _ interface {
	SigninWithCaptcha(context.Context, SigninCompletion, []byte) (SigninResult, error)
	DiscoverableSigninWithCaptcha(context.Context, DiscoverableSigninCompletion, []byte) (SigninResult, error)
} = (*SigninService)(nil)

func TestSigninCaptchaRequiresExplicitNativeComposition(t *testing.T) {
	var nilService *SigninService
	for _, service := range []*SigninService{nilService, {}} {
		if out, err := service.SigninWithCaptcha(t.Context(), SigninCompletion{}, []byte("response")); err == nil || out.Session.Token != (session.Token{}) {
			t.Fatal("unselected service disclosed identified signin")
		}
		if out, err := service.DiscoverableSigninWithCaptcha(t.Context(), DiscoverableSigninCompletion{}, []byte("response")); err == nil || out.Session.Token != (session.Token{}) {
			t.Fatal("unselected service disclosed discoverable signin")
		}
	}
	if service, err := NewSigninServiceWithCaptcha(nil, SigninConfig{}, SigninCaptchaConfig{}); err == nil || service != nil {
		t.Fatal("missing native owners accepted")
	}
	if service, err := NewMFASigninServiceWithCaptcha(nil, SigninConfig{}, SigninMFAConfig{}, SigninCaptchaConfig{}); err == nil || service != nil {
		t.Fatal("missing native MFA owners accepted")
	}
}

func TestSigninCaptchaSelectedServiceCannotUseOrdinaryCompletion(t *testing.T) {
	service := &SigninService{captcha: &signinCaptchaComposition{}, config: func() SigninConfig {
		return SigninConfig{Protocol: webauthn.Config{MaximumDuration: time.Second}}
	}}
	request := SigninCompletion{CeremonyID: strings.Repeat("a", 22), Response: []byte("signed-response")}
	if out, err := service.Signin(t.Context(), request); err == nil || out.Session.Token != (session.Token{}) {
		t.Fatal("selected service bypassed CAPTCHA through ordinary identified completion")
	}
	discoverable := DiscoverableSigninCompletion{CeremonyID: request.CeremonyID, Response: request.Response}
	if out, err := service.DiscoverableSignin(t.Context(), discoverable); err == nil || out.Session.Token != (session.Token{}) {
		t.Fatal("selected service bypassed CAPTCHA through ordinary discoverable completion")
	}
}

func TestSigninCaptchaOpaqueTokenBoundsAndBorrowing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token []byte
		valid bool
	}{
		{"missing", nil, false},
		{"one byte", []byte("a"), true},
		{"unnormalized", []byte("  opaque-É-token  "), true},
		{"maximum UTF8", []byte(strings.Repeat("é", 4096)), true},
		{"oversized UTF8", []byte(strings.Repeat("é", 4097)), false},
		{"invalid UTF8", []byte{0xff}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validSigninCaptchaToken(tc.token) != tc.valid {
				t.Fatal("unexpected opaque token admission")
			}
			before := bytes.Clone(tc.token)
			service := &SigninService{captcha: &signinCaptchaComposition{}}
			if _, err := service.SigninWithCaptcha(t.Context(), SigninCompletion{}, tc.token); err == nil {
				t.Fatal("invalid original completion accepted")
			}
			if _, err := service.DiscoverableSigninWithCaptcha(t.Context(), DiscoverableSigninCompletion{}, tc.token); err == nil {
				t.Fatal("invalid original discoverable completion accepted")
			}
			if !bytes.Equal(before, tc.token) {
				t.Fatal("borrowed caller token changed")
			}
		})
	}
}

func TestSigninCaptchaRejectsZeroVerifierProvenanceBeforeProvider(t *testing.T) {
	called := 0
	service := &SigninService{captcha: &signinCaptchaComposition{config: SigninCaptchaConfig{Issuer: risk.CaptchaEvidenceIssuerConfig{Verify: func(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		called++
		return risk.CaptchaObservation{}, nil
	}}}}}
	invocation := &signinInvocation{service: service, captcha: &signinCaptchaState{token: []byte("opaque-response")}, finalization: &webauthnpg.AssertionFinalization{}}
	if err := invocation.prepareSigninCaptcha(t.Context(), webauthn.AssertionTransition{}); err == nil {
		t.Fatal("zero root assertion established CAPTCHA custody")
	}
	if called != 0 || invocation.captcha.use.Prepared().Signature != ([32]byte{}) || invocation.captcha.plan != nil {
		t.Fatal("invalid provenance reached provider or established native use")
	}
}

func TestSigninCaptchaOriginalContextSelectsProfileWithoutChangingDefaultBytes(t *testing.T) {
	original := []byte(`{"original":"admission"}`)
	plain := &SigninService{}
	wire, err := plain.signinContext(original)
	if err != nil || !bytes.Equal(wire, original) {
		t.Fatal("unselected original context changed", err)
	}
	selected := &SigninService{captcha: &signinCaptchaComposition{config: SigninCaptchaConfig{ConfigurationID: "verifier-v1"}}}
	first, err := selected.signinContext(original)
	if err != nil || bytes.Equal(first, original) {
		t.Fatal("selected original context omitted verifier profile", err)
	}
	selected.captcha.config.ConfigurationID = "verifier-v2"
	second, err := selected.signinContext(original)
	if err != nil || bytes.Equal(first, second) {
		t.Fatal("changed verifier semantics reused original admission", err)
	}
}

func TestSigninCaptchaIssuanceIdentityIsStableAndDistinct(t *testing.T) {
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	first, err := signinCaptchaIssuanceID("tenant-a", command)
	if err != nil || first == command {
		t.Fatal("invalid independent issuance identity", err)
	}
	second, err := signinCaptchaIssuanceID("tenant-a", command)
	if err != nil || first != second {
		t.Fatal("retry changed original issuance identity", err)
	}
	foreign, err := signinCaptchaIssuanceID("tenant-b", command)
	if err != nil || foreign == first {
		t.Fatal("foreign tenant reused original issuance identity", err)
	}
}

func TestSigninCaptchaConfigRedactsAndRejectsSerialization(t *testing.T) {
	config := SigninCaptchaConfig{ConfigurationID: "private-verifier"}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, config), "private-verifier") {
			t.Fatal("verifier configuration disclosed")
		}
	}
	if wire, err := json.Marshal(config); !errors.Is(err, session.ErrSecretSerialization) || len(wire) != 0 {
		t.Fatal("verifier configuration implicitly serialized")
	}
}
