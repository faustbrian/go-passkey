package postgres

import (
	"errors"
	"fmt"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// userAnonymizeCompletionPending marks an absent passkey checkpoint as the
// kernel's retryable kernel.ErrUserAnonymizeCompletionPending class for the
// completion source, keeping ErrUserAnonymizeCheckpointAbsent in the chain.
// Other errors pass unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return err
}
