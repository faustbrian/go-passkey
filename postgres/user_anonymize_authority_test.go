package postgres

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePasskeyRejectsMissingRegisteredWork(t *testing.T) {
	if err := AdvanceUserAnonymizePasskey(context.Background(), kernel.UserAnonymizeAuthorityWork{}); err == nil {
		t.Fatal("zero Work granted passkey authority")
	}
	if err := AdvanceUserAnonymizePasskey(nil, kernel.UserAnonymizeAuthorityWork{}); err == nil { //nolint:staticcheck // SA1012: nil is the rejected input under test.
		t.Fatal("nil context granted passkey authority")
	}
}

func TestUserAnonymizePasskeyValidatesCompleteCanonicalRPSet(t *testing.T) {
	for _, count := range []int{0, 1, userAnonymizePasskeyMaxHandles} {
		t.Run(fmt.Sprintf("complete-%d", count), func(t *testing.T) {
			selected := make([]userAnonymizePasskeyAuthority, count)
			want := make([]string, count)
			for i := range selected {
				want[i] = fmt.Sprintf("rp-%03d", i)
				selected[i] = userAnonymizePasskeyAuthority{namespace: want[i], epoch: "18446744073709551614"}
			}
			actual, err := userAnonymizePasskeyNamespaces(selected)
			if err != nil || !slices.Equal(actual, want) {
				t.Fatal("complete ordered RP set was changed or rejected", err)
			}
		})
	}
	for _, test := range []struct {
		name string
		rows []userAnonymizePasskeyAuthority
	}{
		{"empty-namespace", []userAnonymizePasskeyAuthority{{namespace: "", epoch: "1"}}},
		{"invalid-namespace", []userAnonymizePasskeyAuthority{{namespace: "rp a", epoch: "1"}}},
		{"oversized-namespace", []userAnonymizePasskeyAuthority{{namespace: strings.Repeat("r", 129), epoch: "1"}}},
		{"duplicate-namespace", []userAnonymizePasskeyAuthority{{namespace: "rp-a", epoch: "1"}, {namespace: "rp-a", epoch: "2"}}},
		{"reverse-order", []userAnonymizePasskeyAuthority{{namespace: "rp-b", epoch: "1"}, {namespace: "rp-a", epoch: "2"}}},
		{"late-saturation", []userAnonymizePasskeyAuthority{{namespace: "rp-a", epoch: "1"}, {namespace: "rp-z", epoch: "18446744073709551615"}}},
		{"overflow-partition", make([]userAnonymizePasskeyAuthority, userAnonymizePasskeyMaxHandles+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if actual, err := userAnonymizePasskeyNamespaces(test.rows); err == nil || actual != nil {
				t.Fatal("invalid partition returned a usable subset", err)
			}
		})
	}
}

func TestUserAnonymizePasskeyRejectsCorruptAndSaturatedEpochs(t *testing.T) {
	for _, epoch := range []string{"", "0", "00", "01", "+1", "-1", " 1", "1 ", "1.0", "1e0", "NaN", "18446744073709551615", "18446744073709551616"} {
		t.Run(epoch, func(t *testing.T) {
			selected := []userAnonymizePasskeyAuthority{{namespace: "rp-a", epoch: "1"}, {namespace: "rp-b", epoch: epoch}}
			if actual, err := userAnonymizePasskeyNamespaces(selected); err == nil || actual != nil {
				t.Fatal("corrupt epoch returned a usable RP subset", err)
			}
		})
	}
}
