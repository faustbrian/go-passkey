package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const privacyPasskeyExportOwner = "passkey"

// PasskeyPrivacyExportConfig bounds the native complete-subject metadata read.
// MaximumDuration must be positive and at most one minute. Adoption requires
// lifecycle tracking on every native passkey writer in every RP containing the
// subject's retained mappings; it does not qualify previously untracked history.
type PasskeyPrivacyExportConfig struct {
	MaximumDuration time.Duration
}

// PasskeyPrivacyExportContributor stages only retained identity-facing device
// metadata in the original subject-locked request transaction. It borrows Work
// serially, owns no connection or background process, and is safe to reuse
// concurrently across independent invocations. It grants no export admission,
// worker or download authority and never reads cryptographic WebAuthn records.
type PasskeyPrivacyExportContributor struct {
	maximumDuration time.Duration
}

var _ kernel.PrivacyExportStagedContributor = (*PasskeyPrivacyExportContributor)(nil)

// NewPasskeyPrivacyExportContributor selects the native passkey staged owner.
// No IO occurs. Only fully tracked native writer cohorts are supported; direct
// SQL writers or untracked coordinators invalidate the complete-subject cut.
func NewPasskeyPrivacyExportContributor(config PasskeyPrivacyExportConfig) (*PasskeyPrivacyExportContributor, error) {
	if config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "passkey_privacy_export"}
	}
	return &PasskeyPrivacyExportContributor{maximumDuration: config.MaximumDuration}, nil
}

// Descriptor identifies the fixed V1 passkey projection. The zero value and a
// nil receiver are invalid and cannot be registered as a contributor.
func (p *PasskeyPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || p.maximumDuration <= 0 || p.maximumDuration > time.Minute {
		return kernel.ContributorDescriptor{}
	}
	return kernel.ContributorDescriptor{Owner: privacyPasskeyExportOwner, ContractID: privacyPasskeyExportOwner + "/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads the positive subject lifecycle frontier inside
// the original registered and tracking-enabled Work, never a current-state or
// wall-clock approximation. Cancellation and the original deadline are retained.
func (p *PasskeyPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p.Descriptor().Owner == "" || ctx == nil {
		return 0, identity.InvalidInputError{Field: "passkey_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	return w.ReadTrackedLifecyclePosition(bounded, p)
}

// CapturePrivacyExportFragment stages canonical V1 device metadata at the exact
// captured subject frontier. It includes all retained RPs and mapping states,
// including revoked/compromised mappings. Only an exactly empty indexed subject
// partition is not-applicable. Read errors, malformed metadata, overflow and
// changed checkpoints fail without returning partial or substitute data.
func (p *PasskeyPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p.Descriptor().Owner == "" || ctx == nil {
		return zero, identity.InvalidInputError{Field: "passkey_privacy_export"}
	}
	tenant, subject, _, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	position, err := w.ReadTrackedLifecyclePosition(bounded, p)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(bounded, p, privacyPasskeyExportSQL, string(tenant), string(subject), int32(privacyPasskeyExportMaxRows+1))
	if err != nil {
		return zero, err
	}
	selected, err := readPrivacyPasskeyExportRows(rows)
	if err != nil {
		return zero, err
	}
	data, err := encodePrivacyPasskeyExportRows(selected)
	if err != nil {
		return zero, err
	}
	defer clear(data)
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(data) == 0 {
		return result, nil
	}
	if err := w.Stage(bounded, p, data); err != nil {
		return zero, err
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}

// Mapping migration 1 supplies UNIQUE(tenant_id,user_id,reference_id) with the
// identity.directory_id C collation. Its ordered subject range spans every RP;
// an RP/state filter would silently omit retained data. Extract exact numeric
// UTC microseconds instead of locale/DateStyle-dependent timestamp text. The
// mapping's supported UTC years 1..9999 fit int64 without rounding. Credential IDs,
// handles, counters, raw keys and complete record envelopes are never selected.
const privacyPasskeyExportSQL = `SELECT reference_id,(extract(epoch FROM created_at)*1000000)::bigint,
 display_label,(extract(epoch FROM last_used_at)*1000000)::bigint
 FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2
 ORDER BY reference_id LIMIT $3::integer`

func readPrivacyPasskeyExportRows(rows *kernel.WorkRows) ([]privacyPasskeyExportRow, error) {
	defer rows.Close()
	var selected []privacyPasskeyExportRow
	for rows.Next() {
		if len(selected) == privacyPasskeyExportMaxRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyPasskeyExportRow
		var createdAt int64
		var lastUsedAt *int64
		if err := rows.Scan(&row.id, &createdAt, &row.name, &lastUsedAt); err != nil {
			return nil, err
		}
		row.createdAt = time.UnixMicro(createdAt).UTC()
		if lastUsedAt != nil {
			at := time.UnixMicro(*lastUsedAt).UTC()
			row.lastUsedAt = &at
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}
