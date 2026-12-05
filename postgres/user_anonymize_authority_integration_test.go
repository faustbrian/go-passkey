//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// This fixture measures the native statements with the Work binary scalar
// profile; it does not mint registered Work or prove password-phase admission.
func TestUserAnonymizePasskeyNativeSQLAndPlans(t *testing.T) {
	ctx, db := mappingDatabase(t)
	dependencies := kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}
	history, err := dependencies.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install real identity ownership and domains", err)
		}
	}
	mapping, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, mapping[0].UpSQL()); err != nil {
		t.Fatal("install unchanged native handle and credential schema", err)
	}
	var ready bool
	if err := db.QueryRow(ctx, userAnonymizePasskeySubjectIndexSQL).Scan(&ready); err != nil || ready {
		t.Fatal("mapping primary key incorrectly qualified the all-RP subject read", ready, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'plan-a','background-'||lpad(g::text,3,'0'),'active',1 FROM generate_series(0,99) g
 UNION ALL SELECT tenant_id,user_id,'active',1 FROM (VALUES
 ('plan-a','dense'),('plan-a','boundary'),('plan-a','sparse'),('plan-b','dense')) u(tenant_id,user_id);
INSERT INTO identity_passkey.relying_parties(rp_namespace,rp_id)
 SELECT 'rp-'||lpad(g::text,6,'0'),'rp-'||g::text||'.example' FROM generate_series(1,19900) g;
WITH corpus AS (
 SELECT CASE WHEN g<=19900 THEN 'plan-a' ELSE 'plan-b' END AS tenant_id,
        CASE WHEN g<=19000 OR g>19900 THEN 'dense'
             ELSE 'background-'||lpad((g%100)::text,3,'0') END AS user_id,
        CASE WHEN g>19900 THEN g-19900 ELSE g END AS ordinal
 FROM generate_series(1,20000) g
 UNION ALL SELECT 'plan-a',user_id,g
 FROM (VALUES ('boundary',255),('sparse',3)) u(user_id,n)
 CROSS JOIN LATERAL generate_series(1,n) g
)
INSERT INTO identity_passkey.user_handles(rp_namespace,tenant_id,user_id,user_handle,authority_version)
 SELECT 'rp-'||lpad(ordinal::text,6,'0'),tenant_id,user_id,
 sha256(convert_to(tenant_id||':'||user_id||':'||ordinal::text,'UTF8')),
 CASE WHEN user_id='sparse' AND ordinal=3 THEN 18446744073709551613 ELSE 7 END
 FROM corpus;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT 'plan-a','sparse','key-'||g::text,2,'passkey',1,true FROM generate_series(1,3) g;
INSERT INTO identity_passkey.credentials(rp_namespace,tenant_id,user_id,reference_id,credential_id,version,state,display_label,created_at)
 SELECT 'rp-'||lpad(g::text,6,'0'),'plan-a','sparse','key-'||g::text,
 sha256(convert_to('credential-'||g::text,'UTF8')),1,
 CASE g WHEN 1 THEN 'active' WHEN 2 THEN 'revoked' ELSE 'compromised' END,
 'Retained device','2020-01-02T03:04:05.123456Z'::timestamptz FROM generate_series(1,3) g;
ANALYZE identity_passkey.user_handles`); err != nil {
		t.Fatal("seed actual FK-owned native-width skewed RP partitions", err)
	}
	// This separate source appends to populated storage without rewriting the
	// published mapping/signin bytes or taking a transaction-wide build lock.
	suffix, err := (UserAnonymizeAuthorityMigrationSource{Version: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, suffix[0].UpSQL()); err != nil {
		t.Fatal("build separately supplied concurrent subject index", err)
	}
	if err := db.QueryRow(ctx, userAnonymizePasskeySubjectIndexSQL).Scan(&ready); err != nil || !ready {
		t.Fatal("installed native subject index did not qualify activation", ready, err)
	}
	var total, dense, boundary, sparse, foreign int
	var averageBytes float64
	var engine, indexes, retainedCredentials string
	if err := db.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='dense'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='boundary'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='sparse'),
 count(*) FILTER (WHERE tenant_id='plan-b' AND user_id='dense'),avg(pg_column_size(h))
 FROM identity_passkey.user_handles h`).Scan(&total, &dense, &boundary, &sparse, &foreign, &averageBytes); err != nil || total != 20258 || dense != 19000 || boundary != 255 || sparse != 3 || foreign != 100 {
		t.Fatal("unexpected actual handle corpus", total, dense, boundary, sparse, foreign, err)
	}
	if err := db.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(pg_get_indexdef(indexrelid)||' valid='||indisvalid::text||' ready='||indisready::text,E'\n' ORDER BY indexrelid)
 FROM pg_index WHERE indrelid='identity_passkey.user_handles'::regclass),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY reference_id)::text FROM identity_passkey.credentials c)`).Scan(&engine, &indexes, &retainedCredentials); err != nil {
		t.Fatal("inspect engine, usable indexes and retained native credential records", err)
	}
	t.Logf("engine=%s; native FK-owned handles=%d dense=%d exact_cap=%d sparse=%d foreign_same_user=%d background_users=100 background_handles=900 average_row_bytes=%.1f; indexes:\n%s", engine, total, dense, boundary, sparse, foreign, averageBytes, indexes)
	t.Log("New statements have no predecessor baseline. This measures the incremental catalog guard, ordered subject SELECT and exact-RP subject UPDATE with native Work text/text/int4 and text/text/text binary bindings. Actual identity.directory_id C-collated domains, identity.version numeric domain, FKs and indexes are installed. Normal planner, fresh statistics, one discarded warmup and two warm samples; no forced scan settings. SELECT locks at most 256 handles; only complete partitions of at most 255 can update. The owning adapter uses three statements, or two on an empty partition; EXPLAIN and verification reads here are excluded. Target directory locking, password admission, pool acquisition, complete command latency, production distribution, cold cache and concurrent churn remain outside this fixture.")
	for _, test := range []struct {
		name, tenant, user string
		want               int
	}{
		{"dense-overflow-sentinel", "plan-a", "dense", 256},
		{"exact-cap", "plan-a", "boundary", 255},
		{"sparse-all-RPs", "plan-a", "sparse", 3},
		{"same-user-foreign-tenant", "plan-b", "dense", 100},
		{"missing-user", "plan-a", "absent", 0},
		{"missing-tenant", "absent", "dense", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			for sample := 0; sample < 3; sample++ {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback owned native plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					bindings := []any{test.tenant, test.user, int32(userAnonymizePasskeyMaxHandles + 1)}
					started := time.Now()
					rows, err := userAnonymizePasskeyPlanQuery(ctx, tx, userAnonymizePasskeySelectSQL, bindings...)
					if err != nil {
						t.Fatal("execute exact ordered Work handle read", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (userAnonymizePasskeyAuthority, error) {
						var authority userAnonymizePasskeyAuthority
						err := row.Scan(&authority.namespace, &authority.epoch)
						return authority, err
					})
					readDuration := time.Since(started)
					if err != nil || len(selected) != test.want {
						t.Fatal("ordered read changed target/RP cardinality", len(selected), test.want, err)
					}
					namespaces, validation := userAnonymizePasskeyNamespaces(selected)
					if (test.want > userAnonymizePasskeyMaxHandles) != (validation != nil) {
						t.Fatal("overflow was truncated or a complete native partition failed", validation)
					}
					readPlan := userAnonymizePasskeyExplain(t, ctx, tx, userAnonymizePasskeySelectSQL, test.want, bindings...)
					if validation != nil || test.want == 0 {
						if sample != 0 {
							t.Logf("warm_sample=%d select_sql=%s typed_bindings=[%T %T %T] returned=%d read_client=%s read_plan=%s; update_not_applicable=true", sample, userAnonymizePasskeySelectSQL, bindings[0], bindings[1], bindings[2], len(selected), readDuration, readPlan)
						}
						return
					}
					encoded, err := json.Marshal(namespaces)
					if err != nil {
						t.Fatal(err)
					}
					updateBindings := []any{test.tenant, test.user, string(encoded)}
					started = time.Now()
					updated, err := userAnonymizePasskeyPlanQuery(ctx, tx, userAnonymizePasskeyUpdateSQL, updateBindings...)
					if err != nil {
						t.Fatal("execute exact selected-RP subject UPDATE", err)
					}
					for updated.Next() {
					}
					updateDuration := time.Since(started)
					if err := updated.Err(); err != nil || updated.CommandTag().RowsAffected() != int64(test.want) {
						t.Fatal("UPDATE did not advance every selected RP exactly once", updated.CommandTag().RowsAffected(), err)
					}
					var unchanged string
					if err := tx.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(c) ORDER BY reference_id)::text FROM identity_passkey.credentials c`).Scan(&unchanged); err != nil || unchanged != retainedCredentials {
						t.Fatal("authority-only update changed retained credential records", err)
					}
					currentRows, err := userAnonymizePasskeyPlanQuery(ctx, tx, userAnonymizePasskeySelectSQL, bindings...)
					if err != nil {
						t.Fatal(err)
					}
					current, err := pgx.CollectRows(currentRows, func(row pgx.CollectableRow) (userAnonymizePasskeyAuthority, error) {
						var authority userAnonymizePasskeyAuthority
						err := row.Scan(&authority.namespace, &authority.epoch)
						return authority, err
					})
					if err != nil || len(current) != len(selected) {
						t.Fatal("native authority partition changed after the update", err)
					}
					for i, authority := range selected {
						before, err := strconv.ParseUint(authority.epoch, 10, 64)
						if err != nil || current[i].namespace != authority.namespace || current[i].epoch != strconv.FormatUint(before+1, 10) {
							t.Fatal("native numeric authority lost an exact increment", err)
						}
					}
					updatePlan := userAnonymizePasskeyExplain(t, ctx, tx, userAnonymizePasskeyUpdateSQL, test.want, updateBindings...)
					if sample != 0 {
						t.Logf("warm_sample=%d select_sql=%s read_types=[%T %T %T] returned=%d read_client=%s read_plan=%s; update_sql=%s update_types=[%T %T %T] updated=%d update_client=%s update_plan=%s", sample, userAnonymizePasskeySelectSQL, bindings[0], bindings[1], bindings[2], len(selected), readDuration, readPlan, userAnonymizePasskeyUpdateSQL, updateBindings[0], updateBindings[1], updateBindings[2], test.want, updateDuration, updatePlan)
					}
				}()
			}
		})
	}
}

func userAnonymizePasskeyExplain(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, maximum int, args ...any) []byte {
	t.Helper()
	rows, err := userAnonymizePasskeyPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...)
	if err != nil {
		t.Fatal("measure exact Work statement", err)
	}
	wire, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) ([]byte, error) {
		var data []byte
		err := row.Scan(&data)
		return data, err
	})
	if err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan userAnonymizePasskeyQueryPlan
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native statement plan", err)
	}
	var scopedIndex bool
	var inspect func(userAnonymizePasskeyQueryPlan)
	inspect = func(node userAnonymizePasskeyQueryPlan) {
		if node.Index != "" && strings.Contains(node.Condition, "tenant_id") && strings.Contains(node.Condition, "user_id") {
			scopedIndex = true
		}
		if node.Relation == "user_handles" && strings.Contains(node.Kind, "Scan") {
			work := (node.Rows + node.Filtered + node.Rechecked) * node.Loops
			if strings.Contains(node.Kind, "Seq Scan") || work > float64(maximum) {
				t.Errorf("native statement scanned outside its bounded subject: kind=%s examined=%g maximum=%d plan=%s", node.Kind, work, maximum, wire)
			}
		}
		// At the exact cap the normal planner may fetch through a scoped
		// bitmap then sort only those rows. Leaf checks above still reject
		// an unbounded scan even if a top-N sort returns few rows.
		if strings.HasPrefix(sql, "SELECT") && strings.Contains(node.Kind, "Sort") &&
			(node.Rows*node.Loops > float64(maximum) || node.SortSpaceType != "Memory") {
			t.Errorf("canonical RP lock ordering exceeded the in-memory subject bound: %s", wire)
		}
		for _, child := range node.Children {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if !scopedIndex {
		t.Errorf("missing tenant/user index condition: %s", wire)
	}
	return wire
}

type userAnonymizePasskeyQueryPlan struct {
	Kind          string                          `json:"Node Type"`
	Relation      string                          `json:"Relation Name"`
	Index         string                          `json:"Index Name"`
	Condition     string                          `json:"Index Cond"`
	Rows          float64                         `json:"Actual Rows"`
	Loops         float64                         `json:"Actual Loops"`
	Filtered      float64                         `json:"Rows Removed by Filter"`
	Rechecked     float64                         `json:"Rows Removed by Index Recheck"`
	SortSpaceType string                          `json:"Sort Space Type"`
	Children      []userAnonymizePasskeyQueryPlan `json:"Plans"`
}

func userAnonymizePasskeyPlanQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	for i, arg := range args {
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case int32:
			oids[i] = pgtype.Int4OID
		default:
			return nil, fmt.Errorf("unsupported anonymize Work binding type %T", arg)
		}
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}
