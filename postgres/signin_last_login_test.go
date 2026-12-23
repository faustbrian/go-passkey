package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestSigninLastLoginSelectionRequiresAllowedSigninMethod(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "passkey"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		config SigninConfig
		signup bool
		want   bool
	}{
		"unselected":        {SigninConfig{}, false, true},
		"selected signin":   {SigninConfig{LastLoginMethod: &policy, LastLoginMethodID: "passkey"}, false, true},
		"method only":       {SigninConfig{LastLoginMethodID: "passkey"}, false, false},
		"policy only":       {SigninConfig{LastLoginMethod: &policy}, false, false},
		"disallowed method": {SigninConfig{LastLoginMethod: &policy, LastLoginMethodID: "email-otp"}, false, false},
		"zero policy":       {SigninConfig{LastLoginMethod: &session.LastLoginMethodPolicy{}, LastLoginMethodID: "passkey"}, false, false},
		"signup":            {SigninConfig{LastLoginMethod: &policy, LastLoginMethodID: "passkey"}, true, false},
		"signup unselected": {SigninConfig{}, true, true},
	} {
		if got := validLastLoginSelection(tc.config, tc.signup); got != tc.want {
			t.Fatal(name, got)
		}
	}
}

// The TOTP challenge profile refuses any last-login selection, through both
// the plain and the CAPTCHA constructors, before other validation.
func TestMFASigninRefusesLastLoginSelection(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "passkey"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]SigninConfig{
		"selected":    {LastLoginMethod: &policy, LastLoginMethodID: "passkey"},
		"method only": {LastLoginMethodID: "passkey"},
		"policy only": {LastLoginMethod: &policy},
	} {
		var field identity.InvalidInputError
		if s, err := NewMFASigninService(nil, c, SigninMFAConfig{}); s != nil || !errors.As(err, &field) || field.Field != "passkey_last_login_method" {
			t.Fatal("MFA signin accepted a last-login selection", name, err)
		}
		if s, err := NewMFASigninServiceWithCaptcha(nil, c, SigninMFAConfig{}, SigninCaptchaConfig{}); s != nil || !errors.As(err, &field) || field.Field != "passkey_last_login_method" {
			t.Fatal("CAPTCHA MFA signin accepted a last-login selection", name, err)
		}
	}
	if !validMFALastLoginSelection(SigninConfig{}) {
		t.Fatal("unselected MFA signin refused")
	}
}
