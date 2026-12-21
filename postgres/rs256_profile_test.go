package postgres

import (
	"slices"
	"testing"

	webauthn "github.com/faustbrian/go-webauthn"
)

func TestPasskeyRS256ProfileSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		algorithms []webauthn.Algorithm
		valid      bool
	}{
		{"default", nil, true},
		{"RSA", []webauthn.Algorithm{webauthn.RS256}, true},
		{"RSA-first", []webauthn.Algorithm{webauthn.RS256, webauthn.ES256}, true},
		{"RSA-last", []webauthn.Algorithm{webauthn.EdDSA, webauthn.ES256, webauthn.RS256}, true},
		{"RSA-middle", []webauthn.Algorithm{webauthn.EdDSA, webauthn.RS256, webauthn.ES256}, true},
		{"empty", []webauthn.Algorithm{}, false},
		{"RSA-duplicate", []webauthn.Algorithm{webauthn.RS256, webauthn.RS256}, false},
		{"mixed-duplicate", []webauthn.Algorithm{webauthn.ES256, webauthn.RS256, webauthn.ES256}, false},
		{"unknown", []webauthn.Algorithm{webauthn.RS256, -999}, false},
		{"too-many", []webauthn.Algorithm{webauthn.RS256, webauthn.EdDSA, webauthn.ES256, webauthn.RS256}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.algorithms)
			if got := validPasskeyAlgorithms(tc.algorithms); got != tc.valid {
				t.Fatalf("profile admitted=%v, want %v", got, tc.valid)
			}
			if !slices.Equal(tc.algorithms, before) || (tc.algorithms == nil) != (before == nil) {
				t.Fatal("profile validation changed original order or default representation")
			}
			if !tc.valid {
				return
			}
			for _, algorithm := range []webauthn.Algorithm{webauthn.ES256, webauthn.EdDSA, webauthn.RS256, -999} {
				want := tc.algorithms == nil && algorithm == webauthn.ES256 || slices.Contains(tc.algorithms, algorithm)
				if selectedPasskeyAlgorithm(tc.algorithms, int32(algorithm)) != want {
					t.Fatalf("algorithm %d was not limited to the exact selected profile", algorithm)
				}
			}
		})
	}
}
