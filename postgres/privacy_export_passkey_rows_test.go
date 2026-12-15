package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrivacyPasskeyExportRequiresOriginalNativeWork(t *testing.T) {
	for _, duration := range []time.Duration{0, -time.Second, time.Minute + time.Nanosecond} {
		if owner, err := NewPasskeyPrivacyExportContributor(PasskeyPrivacyExportConfig{MaximumDuration: duration}); err == nil || owner != nil {
			t.Fatal("invalid bounded passkey projection configuration was accepted")
		}
	}
	owner, err := NewPasskeyPrivacyExportContributor(PasskeyPrivacyExportConfig{MaximumDuration: time.Second})
	if err != nil || owner == nil || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "passkey", ContractID: "passkey/privacy-cut-v1", Version: 1}) {
		t.Fatal("wrong native passkey owner", err)
	}
	for _, p := range []*PasskeyPrivacyExportContributor{nil, {}, owner} {
		if position, err := p.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
			t.Fatal("passkey contributor captured a cut outside the original Work")
		}
		if fragment, err := p.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("passkey contributor staged output outside the original Work")
		}
	}
	if position, err := owner.CapturePrivacyExportCut(nilContext, kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("nil capture context was accepted")
	}
	if fragment, err := owner.CapturePrivacyExportFragment(nilContext, kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("nil fragment context was accepted")
	}
}

func privacyPasskeyExportFixture(id string) privacyPasskeyExportRow {
	return privacyPasskeyExportRow{id: id, createdAt: time.Date(2026, 12, 3, 10, 11, 12, 123456000, time.UTC)}
}

func TestPrivacyPasskeyExportRowsPreserveClosedOrderedDeviceBytes(t *testing.T) {
	label := "  Laptop <&> / Käyttö  "
	lastUsed := time.Date(2026, 12, 3, 11, 12, 13, 123400000, time.FixedZone("native-zone", 3600))
	first := privacyPasskeyExportFixture(`Key/opaque:"\`)
	first.name, first.lastUsedAt = &label, &lastUsed
	rows := []privacyPasskeyExportRow{first, privacyPasskeyExportFixture("key-010"), privacyPasskeyExportFixture("key-2")}
	before := append([]privacyPasskeyExportRow(nil), rows...)
	got, err := encodePrivacyPasskeyExportRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"Key/opaque:\"\\","kind":"passkey","created_at":"2026-12-03T10:11:12.123456Z","name":"  Laptop \u003c\u0026\u003e / Käyttö  ","last_used_at":"2026-12-03T10:12:13.1234Z"},{"id":"key-010","kind":"passkey","created_at":"2026-12-03T10:11:12.123456Z"},{"id":"key-2","kind":"passkey","created_at":"2026-12-03T10:11:12.123456Z"}]`
	if string(got) != want || !reflect.DeepEqual(rows, before) {
		t.Fatal("projection changed canonical bytes, label, precision, order or selected input")
	}
	spec, sources := privacyPasskeyPortableFixture(t, got)
	var archive bytes.Buffer
	result, err := identity.WritePrivacyExportPortableFragmentsV1(t.Context(), &archive, spec, sources)
	if err != nil || result.Digest != sha256.Sum256(archive.Bytes()) || result.ByteLength != uint64(archive.Len()) {
		t.Fatal("native passkey bytes are incompatible with the actual portable consumer", err)
	}
	var portable struct {
		Devices json.RawMessage `json:"devices"`
	}
	if err := json.Unmarshal(archive.Bytes(), &portable); err != nil || !bytes.Equal(portable.Devices, got) {
		t.Fatal("portable consumer changed or omitted native passkey fields", err)
	}
}

func privacyPasskeyPortableFixture(t *testing.T, data []byte) (identity.PrivacyExportPortableSpecV1, []io.Reader) {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	spec := identity.PrivacyExportSnapshotSpecV1{
		ExportID: id, TenantID: id, SubjectID: id, CommandID: id,
		IdentityVersion: 1, PrivacyEpoch: 1, LifecycleSequence: 1,
		RequestedAtMicroseconds: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixMicro(),
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{
			ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1, CheckpointPosition: 1,
		})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	record := snapshot.Record()
	coreIdentity := []byte(`[{"id":"` + string(record.SubjectID) + `","status":"active"}]`)
	portable := identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, MaximumBytes: 1 << 20}
	var sources []io.Reader
	for _, binding := range record.Contributors {
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		var content []byte
		switch binding.ContributorID {
		case "identity":
			content = coreIdentity
		case "passkey":
			content = data
		}
		var source io.Reader
		if len(content) > 0 {
			fragment.Classification = identity.PrivacyExportFragmentData
			fragment.ContentLength, fragment.ContentDigest = uint64(len(content)), sha256.Sum256(content)
			source = bytes.NewReader(content)
		}
		portable.Fragments = append(portable.Fragments, fragment)
		sources = append(sources, source)
	}
	return portable, sources
}

func TestPrivacyPasskeyExportRowsExactAbsenceAndFiniteBound(t *testing.T) {
	for _, rows := range [][]privacyPasskeyExportRow{nil, {}} {
		if got, err := encodePrivacyPasskeyExportRows(rows); err != nil || got != nil {
			t.Fatal("exact absence emitted a marker or failure", err)
		}
	}
	rows := make([]privacyPasskeyExportRow, privacyPasskeyExportMaxRows+1)
	for i := range rows {
		rows[i] = privacyPasskeyExportFixture(fmt.Sprintf("key-%04d", i))
	}
	if got, err := encodePrivacyPasskeyExportRows(rows[:privacyPasskeyExportMaxRows]); err != nil || len(got) == 0 {
		t.Fatal("complete maximum partition was rejected", err)
	}
	assertPrivacyPasskeyExportInvalid(t, rows)
}

func TestPrivacyPasskeyExportRowsRejectInvalidOrderingAndMetadata(t *testing.T) {
	for name, ids := range map[string][]string{
		"empty": {""}, "space": {"key id"}, "control": {"key\n"}, "delete": {"key\x7f"},
		"invalid UTF-8": {string([]byte{0xff})}, "oversized": {strings.Repeat("x", 129)},
		"duplicate": {"key-a", "key-a"}, "decreasing": {"key-b", "key-a"},
		"numeric order": {"key-2", "key-010"}, "case-folded order": {"key-a", "Key-z"},
	} {
		t.Run(name, func(t *testing.T) {
			rows := make([]privacyPasskeyExportRow, len(ids))
			for i, id := range ids {
				rows[i] = privacyPasskeyExportFixture(id)
			}
			assertPrivacyPasskeyExportInvalid(t, rows)
		})
	}
	for name, mutate := range map[string]func(*privacyPasskeyExportRow){
		"empty label":                   func(r *privacyPasskeyExportRow) { value := ""; r.name = &value },
		"oversized label":               func(r *privacyPasskeyExportRow) { value := strings.Repeat("x", 129); r.name = &value },
		"control label":                 func(r *privacyPasskeyExportRow) { value := "label\n"; r.name = &value },
		"invalid UTF-8 label":           func(r *privacyPasskeyExportRow) { value := string([]byte{0xff}); r.name = &value },
		"out-of-range creation":         func(r *privacyPasskeyExportRow) { r.createdAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"creation before year one":      func(r *privacyPasskeyExportRow) { r.createdAt = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) },
		"non-native creation precision": func(r *privacyPasskeyExportRow) { r.createdAt = r.createdAt.Add(time.Nanosecond) },
		"last use before creation":      func(r *privacyPasskeyExportRow) { value := r.createdAt.Add(-time.Microsecond); r.lastUsedAt = &value },
		"out-of-range last use": func(r *privacyPasskeyExportRow) {
			value := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			r.lastUsedAt = &value
		},
		"non-native last use precision": func(r *privacyPasskeyExportRow) { value := r.createdAt.Add(time.Nanosecond); r.lastUsedAt = &value },
	} {
		t.Run(name, func(t *testing.T) {
			row := privacyPasskeyExportFixture("key-a")
			mutate(&row)
			assertPrivacyPasskeyExportInvalid(t, []privacyPasskeyExportRow{row})
		})
	}
}

func TestPrivacyPasskeyExportRowsPreserveNativeBoundaryValues(t *testing.T) {
	label := strings.Repeat("<", 128)
	created := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
	lastUsed := time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)
	rows := []privacyPasskeyExportRow{{id: strings.Repeat("x", 128), createdAt: created, name: &label, lastUsedAt: &lastUsed}}
	got, err := encodePrivacyPasskeyExportRows(rows)
	if err != nil {
		t.Fatal("native bounded metadata was rejected", err)
	}
	spec, sources := privacyPasskeyPortableFixture(t, got)
	if _, err := identity.WritePrivacyExportPortableFragmentsV1(t.Context(), io.Discard, spec, sources); err != nil {
		t.Fatal("native boundary metadata is incompatible with the portable consumer", err)
	}
}

func assertPrivacyPasskeyExportInvalid(t *testing.T, rows []privacyPasskeyExportRow) {
	t.Helper()
	before := append([]privacyPasskeyExportRow(nil), rows...)
	got, err := encodePrivacyPasskeyExportRows(rows)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || got != nil || err.Error() != (identity.UnavailableError{}).Error() {
		t.Fatal("invalid native projection produced bytes or a non-redacted failure")
	}
	if !reflect.DeepEqual(rows, before) {
		t.Fatal("invalid retained metadata was sorted or repaired")
	}
}
