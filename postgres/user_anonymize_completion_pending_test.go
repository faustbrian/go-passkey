package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeCompletionSourceWrapsPending(t *testing.T) {
	absent := userAnonymizeCompletionPending(ErrUserAnonymizeCheckpointAbsent)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("an absent passkey checkpoint must read as retryable pending and keep its own sentinel")
	}
	for _, other := range []error{nil, identity.UnavailableError{}, identity.InvalidInputError{Field: "x"}, identity.ConflictError{}} {
		if got := userAnonymizeCompletionPending(other); got != other || got != nil && errors.Is(got, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent outcome must pass unchanged", other)
		}
	}
}
