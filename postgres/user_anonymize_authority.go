package postgres

import (
	"context"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// WorkRows permits 256 rows. Reserve the last row to detect overflow before
// changing any authority; a larger RP partition must never be partly advanced.
const userAnonymizePasskeyMaxHandles = 255

// AdvanceUserAnonymizePasskey advances every existing native passkey authority
// for the selected anonymization target, across all RP namespaces. It borrows
// the original registered Work serially; it owns no transaction or resource
// lifetime and accepts no caller-selected tenant, user or RP scope. Install
// UserAnonymizeAuthorityMigrationSource before enabling this participant.
//
// The selected password phase holds the target user FOR UPDATE through this
// stage. The native handle FK to identity.users prevents new handles entering
// the locked partition, so an exactly empty partition is legitimate. Every
// existing handle is locked in canonical RP order and validated before the
// sole UPDATE. More than 255 handles, malformed or saturated epochs, missing
// indexed composition and count mismatches abort the original command. This
// changes authority versions only; it does not erase credentials or handles.
func AdvanceUserAnonymizePasskey(ctx context.Context, w kernel.UserAnonymizeAuthorityWork) error {
	if ctx == nil {
		return identity.InvalidInputError{Field: "user_anonymize_passkey"}
	}
	spec, err := w.TargetFor("passkey")
	if err != nil {
		return err
	}
	if err := requireUserAnonymizePasskeySubjectIndex(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, userAnonymizePasskeySelectSQL, string(spec.Binding.TenantID), string(spec.Binding.UserID), int32(userAnonymizePasskeyMaxHandles+1))
	if err != nil {
		return err
	}
	selected, err := readUserAnonymizePasskeyAuthorities(rows)
	if err != nil {
		return err
	}
	namespaces, err := userAnonymizePasskeyNamespaces(selected)
	if err != nil {
		return err
	}
	if len(selected) == 0 {
		return nil
	}
	// Work accepts only closed scalar bindings, not driver-specific arrays. A
	// bounded JSON text scalar retains the exact validated RP set in one UPDATE.
	encoded, err := json.Marshal(namespaces)
	if err != nil {
		return identity.UnavailableError{}
	}
	count, err := w.Exec(ctx, userAnonymizePasskeyUpdateSQL, string(spec.Binding.TenantID), string(spec.Binding.UserID), string(encoded))
	if err != nil {
		return err
	}
	if count != int64(len(selected)) {
		return identity.UnavailableError{}
	}
	return nil
}

type userAnonymizePasskeyAuthority struct {
	namespace string
	epoch     string
}

func readUserAnonymizePasskeyAuthorities(rows *kernel.WorkRows) ([]userAnonymizePasskeyAuthority, error) {
	defer rows.Close()
	var selected []userAnonymizePasskeyAuthority
	for rows.Next() {
		if len(selected) == userAnonymizePasskeyMaxHandles {
			return nil, identity.UnavailableError{}
		}
		var authority userAnonymizePasskeyAuthority
		if err := rows.Scan(&authority.namespace, &authority.epoch); err != nil {
			return nil, err
		}
		selected = append(selected, authority)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

func userAnonymizePasskeyNamespaces(selected []userAnonymizePasskeyAuthority) ([]string, error) {
	if len(selected) > userAnonymizePasskeyMaxHandles {
		return nil, identity.UnavailableError{}
	}
	namespaces := make([]string, 0, len(selected))
	previous := ""
	for _, authority := range selected {
		if _, err := identity.ParseIdentifierID(authority.namespace); err != nil || authority.namespace <= previous {
			return nil, identity.UnavailableError{}
		}
		epoch, err := strconv.ParseUint(authority.epoch, 10, 64)
		if err != nil || epoch == 0 || epoch == ^uint64(0) || authority.epoch != strconv.FormatUint(epoch, 10) {
			return nil, identity.UnavailableError{}
		}
		namespaces = append(namespaces, authority.namespace)
		previous = authority.namespace
	}
	return namespaces, nil
}

func requireUserAnonymizePasskeySubjectIndex(ctx context.Context, w kernel.UserAnonymizeAuthorityWork) error {
	rows, err := w.Query(ctx, userAnonymizePasskeySubjectIndexSQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	var valid bool
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	if err := rows.Scan(&valid); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !valid {
		return identity.UnavailableError{}
	}
	return nil
}

// Mapping migration 1 fixes these three key columns and their C collations.
// Its RP-leading primary key cannot bound an all-RP subject read. Require the
// independently installed subject-leading index to be valid and ready before
// touching the partition; an interrupted concurrent build is not activation.
const userAnonymizePasskeySubjectIndexSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_passkey.user_handles_subject_authority')
 AND i.indrelid='identity_passkey.user_handles'::pg_catalog.regclass
 AND i.indisvalid AND i.indisready AND i.indislive
 AND a.amname='btree' AND i.indnkeyatts=3 AND i.indnatts=3
 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND i.indkey[0]=2 AND i.indkey[1]=3 AND i.indkey[2]=1
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]='pg_catalog."C"'::pg_catalog.regcollation
)`

const userAnonymizePasskeySelectSQL = `SELECT rp_namespace,authority_version::text
 FROM identity_passkey.user_handles WHERE tenant_id=$1 AND user_id=$2
 ORDER BY rp_namespace LIMIT $3::integer FOR UPDATE`

const userAnonymizePasskeyUpdateSQL = `UPDATE identity_passkey.user_handles
 SET authority_version=authority_version+1
 WHERE tenant_id=$1 AND user_id=$2
 AND rp_namespace IN (SELECT value COLLATE "C" FROM pg_catalog.jsonb_array_elements_text($3::jsonb))`
