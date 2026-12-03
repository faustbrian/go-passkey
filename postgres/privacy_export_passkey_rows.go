package postgres

import (
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
	passkey "github.com/faustbrian/go-passkey"
)

// Native WorkRows admits at most 256 rows. Reserve its last row for overflow
// detection so a retained partition is complete or fails, never truncated.
// Native 128-byte ID/label bounds keep 255 canonical rows below one Stage chunk,
// including JSON's maximum six-byte escaping per input byte.
const privacyPasskeyExportMaxRows = 255

type privacyPasskeyExportRow struct {
	id         string
	createdAt  time.Time
	name       *string
	lastUsedAt *time.Time
}

func encodePrivacyPasskeyExportRows(rows []privacyPasskeyExportRow) ([]byte, error) {
	if len(rows) > privacyPasskeyExportMaxRows {
		return nil, identity.UnavailableError{}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	type portableRow struct {
		ID         string `json:"id"`
		Kind       string `json:"kind"`
		CreatedAt  string `json:"created_at"`
		Name       string `json:"name,omitempty"`
		LastUsedAt string `json:"last_used_at,omitempty"`
	}
	projected := make([]portableRow, 0, len(rows))
	previousID := ""
	for _, row := range rows {
		if _, err := identity.ParseIdentifierID(row.id); err != nil || row.id <= previousID || !validPrivacyPasskeyExportTime(row.createdAt) {
			return nil, identity.UnavailableError{}
		}
		output := portableRow{ID: row.id, Kind: "passkey", CreatedAt: row.createdAt.UTC().Format(time.RFC3339Nano)}
		if row.name != nil {
			if _, err := passkey.NewDeviceLabel(*row.name); err != nil {
				return nil, identity.UnavailableError{}
			}
			output.Name = *row.name
		}
		if row.lastUsedAt != nil {
			if !validPrivacyPasskeyExportTime(*row.lastUsedAt) || row.lastUsedAt.Before(row.createdAt) {
				return nil, identity.UnavailableError{}
			}
			output.LastUsedAt = row.lastUsedAt.UTC().Format(time.RFC3339Nano)
		}
		projected = append(projected, output)
		previousID = row.id
	}
	data, err := json.Marshal(projected)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return data, nil
}

func validPrivacyPasskeyExportTime(at time.Time) bool {
	utc := at.UTC()
	return utc.Year() >= 1 && utc.Year() <= 9999 && utc.Nanosecond()%1000 == 0
}
