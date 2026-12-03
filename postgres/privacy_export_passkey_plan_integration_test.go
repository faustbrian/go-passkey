//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyPasskeyExportQueryPlan(t *testing.T) {
	ctx, db := mappingDatabase(t)
	base := kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install real identity domains and credential mapping dependencies", err)
		}
	}
	history, err = (MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install actual retained passkey mapping storage", err)
		}
	}
	// LIKE retains the actual domain collations, constraints and all indexes.
	// Omitted foreign keys do not affect this four-column SELECT; this does not
	// measure enrollment, WebAuthn, credential-reference or user-handle work.
	if _, err := db.Exec(ctx, `CREATE SCHEMA privacy_passkey_export_plan;
CREATE TABLE privacy_passkey_export_plan.credentials (LIKE identity_passkey.credentials INCLUDING ALL);
WITH corpus AS (
 SELECT CASE WHEN g<=19900 THEN 'plan-a' ELSE 'plan-b' END AS tenant_id,
        CASE WHEN g<=19000 OR g>19900 THEN 'dense'
             ELSE 'background-'||lpad((g%100)::text,3,'0') END AS user_id,
        CASE WHEN g>19900 THEN g-19900 ELSE g END AS ordinal
 FROM generate_series(1,20000) g
 UNION ALL
 SELECT 'plan-a',user_id,g
 FROM (VALUES ('boundary',255),('sparse',3)) u(user_id,n)
 CROSS JOIN LATERAL generate_series(1,n) g
 UNION ALL
 SELECT 'plan-a','native-time',g FROM generate_series(1,3) g
), mappings AS (
 SELECT tenant_id,user_id,ordinal,user_id||'-key-'||lpad(ordinal::text,6,'0') AS reference_id
 FROM corpus
)
INSERT INTO privacy_passkey_export_plan.credentials
 (rp_namespace,tenant_id,user_id,reference_id,credential_id,version,state,display_label,created_at,last_used_at)
SELECT CASE WHEN ordinal%2=0 THEN 'rp-b' ELSE 'rp-a' END,
       tenant_id,user_id,reference_id,
       sha256(convert_to(tenant_id||':'||reference_id,'UTF8'))||decode(repeat('01',32),'hex'),1,
       CASE ordinal%3 WHEN 0 THEN 'revoked' WHEN 1 THEN 'active' ELSE 'compromised' END,
       repeat('N',128),
       CASE WHEN user_id='native-time' THEN
         CASE ordinal WHEN 1 THEN '0001-01-01T00:00:00Z'::timestamptz
                      WHEN 2 THEN '1969-12-31T23:59:59.999999Z'::timestamptz
                      ELSE '9999-12-31T23:59:59.999999Z'::timestamptz END
            ELSE '2020-01-02T03:04:05.123456Z'::timestamptz END,
       CASE WHEN user_id='native-time' THEN '9999-12-31T23:59:59.999999Z'::timestamptz
            WHEN ordinal%2=0 THEN '2026-01-02T03:04:05.1234Z'::timestamptz ELSE NULL END
FROM mappings;
ANALYZE privacy_passkey_export_plan.credentials`); err != nil {
		t.Fatal("seed native-width retained passkeys across subjects, tenants, RPs and states", err)
	}
	var total, dense, boundary, sparse, foreign, rps, states int
	var averageRowBytes float64
	if err := db.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='dense'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='boundary'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='sparse'),
 count(*) FILTER (WHERE tenant_id='plan-b' AND user_id='dense'),
 count(DISTINCT rp_namespace),count(DISTINCT state),avg(pg_column_size(c))
 FROM privacy_passkey_export_plan.credentials c`).Scan(&total, &dense, &boundary, &sparse, &foreign, &rps, &states, &averageRowBytes); err != nil || total != 20261 || dense != 19000 || boundary != 255 || sparse != 3 || foreign != 100 || rps != 2 || states != 3 {
		t.Fatal("wrong retained passkey distribution", total, dense, boundary, sparse, foreign, rps, states, err)
	}
	var engine, columns, indexes string
	if err := db.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(a.attname||' '||format_type(a.atttypid,a.atttypmod)||
   CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,
   E'\n' ORDER BY a.attnum)
  FROM pg_attribute a WHERE a.attrelid='privacy_passkey_export_plan.credentials'::regclass
   AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text||
   ' ready='||i.indisready::text,E'\n' ORDER BY i.indexrelid)
  FROM pg_index i WHERE i.indrelid='privacy_passkey_export_plan.credentials'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect measured engine, native column types and indexes", err)
	}
	t.Logf("engine=%s; synthetic mappings=%d dense=%d boundary=%d sparse=%d foreign_same_subject=%d RPs=%d states=%d background_users=100 background_mappings=900 average_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, total, dense, boundary, sparse, foreign, rps, states, averageRowBytes, columns, indexes)
	t.Log("New query has no predecessor baseline. This measures the incremental complete-subject SELECT, with unchanged production SQL except the LIKE-cloned relation name and native Work binary text/text/int4 OIDs. Four allowlisted columns are selected, with exact epoch-microsecond extraction; there is no RP, state, expiry or protocol-profile filter. Non-ISO DateStyle and non-UTC timezone exercise timestamp independence. Normal planner, fresh statistics, one discarded warmup and three warmed client/EXPLAIN samples. Lifecycle-position read, row encoding, encryption/staging, pool acquisition and complete contributor latency are excluded. This synthetic native-width corpus does not prove cold-cache, concurrency, churn or production-distribution performance.")
	query := strings.Replace(privacyPasskeyExportSQL, "identity_passkey.credentials", "privacy_passkey_export_plan.credentials", 1)
	for _, test := range []struct {
		name, tenant, user string
		want               int
	}{
		{"dense-overflow-sentinel", "plan-a", "dense", privacyPasskeyExportMaxRows + 1},
		{"exact-export-cap", "plan-a", "boundary", privacyPasskeyExportMaxRows},
		{"sparse-all-RPs-and-states", "plan-a", "sparse", 3},
		{"timestamp-range-and-before-epoch", "plan-a", "native-time", 3},
		{"same-subject-foreign-tenant", "plan-b", "dense", 100},
		{"missing-subject", "plan-a", "absent", 0},
		{"missing-tenant", "absent", "dense", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			bindings := []any{test.tenant, test.user, int32(privacyPasskeyExportMaxRows + 1)}
			t.Logf("SQL=%s; native_go_types=[%T %T %T]; synthetic_bindings=[tenant=%s user=%s limit=%d]; expected_returned=%d", query, bindings[0], bindings[1], bindings[2], test.tenant, test.user, bindings[2], test.want)
			for sample := 0; sample <= 3; sample++ {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback bounded passkey plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'; SET LOCAL TIME ZONE 'Pacific/Honolulu'; SET LOCAL DateStyle='SQL, DMY'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := privacyPasskeyExportPlanQuery(ctx, tx, query, bindings...)
					if err != nil {
						t.Fatal("execute exact passkey export SQL", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (privacyPasskeyExportRow, error) {
						var selected privacyPasskeyExportRow
						var createdAt int64
						var lastUsedAt *int64
						err := row.Scan(&selected.id, &createdAt, &selected.name, &lastUsedAt)
						selected.createdAt = time.UnixMicro(createdAt).UTC()
						if lastUsedAt != nil {
							at := time.UnixMicro(*lastUsedAt).UTC()
							selected.lastUsedAt = &at
						}
						return selected, err
					})
					clientQuery := time.Since(started)
					if err != nil || len(selected) != test.want {
						t.Fatal("incorrect complete subject cardinality", len(selected), test.want, err)
					}
					for i, row := range selected {
						createdAt := time.Date(2020, 1, 2, 3, 4, 5, 123456000, time.UTC)
						lastUsedAt := time.Date(2026, 1, 2, 3, 4, 5, 123400000, time.UTC)
						wantLastUsed := (i+1)%2 == 0
						if test.user == "native-time" {
							createdAt = []time.Time{time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.UnixMicro(-1).UTC(), time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)}[i]
							lastUsedAt, wantLastUsed = time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC), true
						}
						if row.id != fmt.Sprintf("%s-key-%06d", test.user, i+1) || row.name == nil || *row.name != strings.Repeat("N", 128) || !row.createdAt.Equal(createdAt) || (row.lastUsedAt != nil) != wantLastUsed {
							t.Fatal("native metadata projection, nullability or bytewise ordering changed")
						}
						if row.lastUsedAt != nil && !row.lastUsedAt.Equal(lastUsedAt) {
							t.Fatal("native last-use timestamp lost exact microseconds")
						}
					}
					if test.want <= privacyPasskeyExportMaxRows {
						if _, err := encodePrivacyPasskeyExportRows(selected); err != nil {
							t.Fatal("actual timestamp extraction is incompatible with row encoding", err)
						}
					}
					started = time.Now()
					explained, err := privacyPasskeyExportPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, bindings...)
					if err != nil {
						t.Fatal("measure passkey export SQL with native Work bindings", err)
					}
					encoded, err := pgx.CollectExactlyOneRow(explained, func(row pgx.CollectableRow) ([]byte, error) {
						var wire []byte
						err := row.Scan(&wire)
						return wire, err
					})
					if err != nil {
						t.Fatal("read exact passkey export plan", err)
					}
					clientExplain := time.Since(started)
					var plans []struct {
						Plan          privacyPasskeyExportQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode passkey export plan", err)
					}
					plan := plans[0]
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.want) {
						t.Fatal("instrumented query returned another cardinality")
					}
					var scopedIndex bool
					var examined float64
					var inspect func(privacyPasskeyExportQueryPlan)
					inspect = func(node privacyPasskeyExportQueryPlan) {
						if strings.Contains(node.NodeType, "Sort") {
							t.Errorf("complete-subject reference order required a sort: %s", encoded)
						}
						if node.Relation == "credentials" && strings.Contains(node.NodeType, "Scan") {
							work := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							examined += work
							if strings.Contains(node.NodeType, "Seq Scan") || work > float64(test.want) {
								t.Errorf("export scanned outside the finite subject range: type=%s examined=%g returned=%d", node.NodeType, work, test.want)
							}
							if node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id") {
								scopedIndex = true
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan.Plan)
					if !scopedIndex {
						t.Errorf("missing indexed access constrained by tenant and subject: %s", encoded)
					}
					if sample != 0 {
						t.Logf("warm_sample=%d returned=%d examined_mapping_rows=%g planning_ms=%g execution_ms=%g client_query=%s client_explain=%s root_shared_hit=%g root_shared_read=%g; buffers are inclusive and counted only at root", sample, len(selected), examined, plan.PlanningTime, plan.ExecutionTime, clientQuery, clientExplain, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
						t.Logf("warm_sample=%d exact_json_plan=%s", sample, encoded)
					}
				}()
			}
		})
	}
}

type privacyPasskeyExportQueryPlan struct {
	NodeType         string                          `json:"Node Type"`
	Relation         string                          `json:"Relation Name"`
	Index            string                          `json:"Index Name"`
	IndexCondition   string                          `json:"Index Cond"`
	ActualRows       float64                         `json:"Actual Rows"`
	ActualLoops      float64                         `json:"Actual Loops"`
	RemovedFilter    float64                         `json:"Rows Removed by Filter"`
	RemovedRecheck   float64                         `json:"Rows Removed by Index Recheck"`
	SharedHitBlocks  float64                         `json:"Shared Hit Blocks"`
	SharedReadBlocks float64                         `json:"Shared Read Blocks"`
	Plans            []privacyPasskeyExportQueryPlan `json:"Plans"`
}

func privacyPasskeyExportPlanQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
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
			return nil, fmt.Errorf("unsupported passkey export Work parameter type %T", arg)
		}
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}
