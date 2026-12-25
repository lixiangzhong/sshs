package hoststore_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func mustStore(t *testing.T) *hoststore.Store {
	t.Helper()
	store, err := hoststore.Create(context.Background(), hoststore.CreateOptions{
		Path: t.TempDir() + "/hosts.db", MasterKey: "master",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func assertWriteSnapshotMatches(t *testing.T, store *hoststore.Store, result hoststore.WriteResult) {
	t.Helper()
	if result.Revision == 0 {
		t.Fatal("write result has zero revision")
	}
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if result.Snapshot.Revision != result.Revision || snapshot.Revision != result.Revision {
		t.Fatalf("revisions = write %d snapshot %d live %d", result.Revision, result.Snapshot.Revision, snapshot.Revision)
	}
	assertSnapshotsEqual(t, "write result vs Snapshot", result.Snapshot, snapshot)
}

func assertSnapshotsEqual(t *testing.T, label string, got, want hoststore.TreeSnapshot) {
	t.Helper()
	if got.InstanceID != want.InstanceID || got.Revision != want.Revision || got.ImportedFrom != want.ImportedFrom {
		t.Fatalf("%s: metadata differs: got %+v want %+v", label, got, want)
	}
	assertEntriesEqual(t, label, got.Entries, want.Entries)
}

func assertEntriesEqual(t *testing.T, label string, got, want []hoststore.TreeEntry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: entry count = %d, want %d (got %+v want %+v)", label, len(got), len(want), got, want)
	}
	for index := range got {
		left, right := got[index], want[index]
		if left.ID != right.ID || left.ParentID != right.ParentID || left.Name != right.Name ||
			left.Host != right.Host || left.User != right.User || left.Port != right.Port ||
			left.KeyPath != right.KeyPath || left.IsGroup != right.IsGroup ||
			left.RowVersion != right.RowVersion || left.JumperID != right.JumperID ||
			left.HasPassword != right.HasPassword || left.HasPassphrase != right.HasPassphrase ||
			!slices.Equal(left.Tags, right.Tags) || !slices.Equal(left.JumperChain, right.JumperChain) {
			t.Fatalf("%s: entry %d differs:\n got %+v\nwant %+v", label, index, left, right)
		}
		assertEntriesEqual(t, label, left.Children, right.Children)
	}
}

func TestWriteWithSnapshotMatchesLiveSnapshot(t *testing.T) {
	ctx := context.Background()
	store := mustStore(t)

	group, err := store.UpsertGroupWithSnapshot(ctx, 1, hoststore.GroupEdit{Name: "team"})
	if err != nil {
		t.Fatalf("UpsertGroupWithSnapshot: %v", err)
	}
	if group.Revision != 2 || len(group.Snapshot.Entries) != 1 || !group.Snapshot.Entries[0].IsGroup {
		t.Fatalf("group write result = %+v", group)
	}
	assertWriteSnapshotMatches(t, store, group)

	jumper, err := store.UpsertHostWithSnapshot(ctx, group.Revision, hoststore.HostEdit{
		Name: "jump", Host: "10.0.0.9", Port: 22, PasswordEnc: "ENC(jump)", Tags: []string{"hop"},
	})
	if err != nil {
		t.Fatalf("UpsertHostWithSnapshot jumper: %v", err)
	}
	assertWriteSnapshotMatches(t, store, jumper)
	jumpID := findIDByName(jumper.Snapshot.Entries, "jump")

	added, err := store.AddHostAtPathWithSnapshot(ctx, hoststore.AddHostOptions{
		ExpectedRevision: jumper.Revision,
		GroupPath:        "team/sub",
		CreateParents:    true,
		Name:             "web",
		Host:             "10.0.0.1",
		User:             "ops",
		Port:             2222,
		KeyPath:          "/keys/web",
		PasswordEnc:      "ENC(web)",
		PassphraseEnc:    "ENC(phrase)",
		Tags:             []string{"web", "prod"},
		JumperID:         jumpID,
	})
	if err != nil {
		t.Fatalf("AddHostAtPathWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, added)
	webID := findIDByName(added.Snapshot.Entries, "web")
	if webID == "" || findIDByName(added.Snapshot.Entries, "sub") == "" {
		t.Fatalf("added snapshot missing web/created group: %+v", added.Snapshot.Entries)
	}

	// Updating a jumper connection field cascades row_version bumps to its
	// dependents; the write snapshot must reflect both.
	jumpEntry := findEntry(added.Snapshot.Entries, jumpID)
	updatedJumper, err := store.UpdateHostByRowVersionWithSnapshot(ctx, jumpID, jumpEntry.RowVersion, hoststore.HostPatch{
		Host: stringPointer("10.0.0.10"),
	})
	if err != nil {
		t.Fatalf("UpdateHostByRowVersionWithSnapshot jumper: %v", err)
	}
	assertWriteSnapshotMatches(t, store, updatedJumper)
	if updated := findEntry(updatedJumper.Snapshot.Entries, jumpID); updated == nil || updated.RowVersion != 2 {
		t.Fatalf("updated jumper entry = %+v", updated)
	}
	if dependent := findEntry(updatedJumper.Snapshot.Entries, webID); dependent == nil || dependent.RowVersion != 2 {
		t.Fatalf("dependent entry after jumper update = %+v", dependent)
	}
	if chain := findEntry(updatedJumper.Snapshot.Entries, webID).JumperChain; len(chain) != 1 || chain[0].Host != "10.0.0.10" || chain[0].RowVersion != 2 {
		t.Fatalf("dependent jumper chain = %+v", chain)
	}

	webRecord, err := store.GetHost(ctx, webID)
	if err != nil {
		t.Fatal(err)
	}
	updatedWeb, err := store.UpdateHostByRowVersionWithSnapshot(ctx, webID, webRecord.RowVersion, hoststore.HostPatch{
		Name: stringPointer("web-2"),
		Tags: tagsPointer("renamed"),
	})
	if err != nil {
		t.Fatalf("UpdateHostByRowVersionWithSnapshot web: %v", err)
	}
	assertWriteSnapshotMatches(t, store, updatedWeb)
	renamed := findEntry(updatedWeb.Snapshot.Entries, webID)
	if renamed == nil || renamed.Name != "web-2" || renamed.RowVersion != 3 || !slices.Equal(renamed.Tags, []string{"renamed"}) {
		t.Fatalf("updated entry = %+v", renamed)
	}

	subID := findIDByName(updatedWeb.Snapshot.Entries, "sub")
	reordered, err := store.ReorderHostWithSnapshot(ctx, updatedWeb.Revision, subID, webID, 0)
	if err != nil {
		t.Fatalf("ReorderHostWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, reordered)

	reorderedGroup, err := store.ReorderGroupWithSnapshot(ctx, reordered.Revision, "", subID, 0)
	if err != nil {
		t.Fatalf("ReorderGroupWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, reorderedGroup)
	moved := findEntry(reorderedGroup.Snapshot.Entries, subID)
	if moved == nil || moved.ParentID != "" || len(moved.Children) != 1 || moved.Children[0].Name != "web-2" {
		t.Fatalf("moved group entry = %+v", moved)
	}

	deleted, err := store.DeleteHostByRowVersionWithSnapshot(ctx, webID, moved.Children[0].RowVersion)
	if err != nil {
		t.Fatalf("DeleteHostByRowVersionWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, deleted)
	if findEntry(deleted.Snapshot.Entries, webID) != nil {
		t.Fatal("deleted host still present in write snapshot")
	}

	deletedGroup, err := store.DeleteGroupWithSnapshot(ctx, deleted.Revision, subID)
	if err != nil {
		t.Fatalf("DeleteGroupWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, deletedGroup)

	// Revision guards keep their existing errors.
	if _, err := store.UpsertHostWithSnapshot(ctx, deletedGroup.Revision-1, hoststore.HostEdit{Name: "x", Host: "10.0.0.50"}); !errors.Is(err, hoststore.ErrConflict) {
		t.Fatalf("stale snapshot write error = %v, want ErrConflict", err)
	}
}

func TestWriteWithSnapshotCoversDeleteHostAndSharedImport(t *testing.T) {
	ctx := context.Background()
	store := mustStore(t)

	added, err := store.UpsertHostWithSnapshot(ctx, 1, hoststore.HostEdit{
		Name: "jump", Host: "10.0.0.9", Port: 22, PasswordEnc: "ENC(jump)",
	})
	if err != nil {
		t.Fatal(err)
	}
	addedHost, err := store.AddHostAtPathWithSnapshot(ctx, hoststore.AddHostOptions{
		ExpectedRevision: added.Revision,
		Name:             "web",
		Host:             "10.0.0.1",
		PasswordEnc:      "ENC(web)",
	})
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := store.DeleteHostWithSnapshot(ctx, addedHost.Revision, findIDByName(addedHost.Snapshot.Entries, "jump"))
	if err != nil {
		t.Fatalf("DeleteHostWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, deleted)

	sharedJumper := hoststore.SharedHostInput{
		Name: "share-jump", Host: "10.0.0.8", Port: 22, Password: "jump-secret",
	}
	target := hoststore.SharedHostInput{
		Name: "shared-web", Host: "10.0.0.2", Port: 22, User: "ops", Password: "web-secret",
		Jumper: &sharedJumper,
	}
	imported, importResult, err := store.ImportSharedHostWithSnapshot(ctx, hoststore.SharedHostImportOptions{
		ExpectedRevision: deleted.Revision,
		Target:           target,
		Codec:            fakeCodec{},
		Tags:             []string{"shared"},
	})
	if err != nil {
		t.Fatalf("ImportSharedHostWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, imported)
	if importResult.HostID == "" || len(importResult.CreatedJumperIDs) != 1 {
		t.Fatalf("shared import result = %+v", importResult)
	}
	hostEntry := findEntry(imported.Snapshot.Entries, importResult.HostID)
	if hostEntry == nil || hostEntry.Name != "shared-web" || len(hostEntry.JumperChain) != 1 || hostEntry.JumperChain[0].Name != "share-jump" {
		t.Fatalf("shared host entry = %+v", hostEntry)
	}
	if _, err := store.DeleteHostByRowVersionWithSnapshot(ctx, importResult.JumperHostIDs[0], 1); !errors.Is(err, hoststore.ErrJumperReferenced) {
		t.Fatalf("deleting referenced jumper = %v, want ErrJumperReferenced", err)
	}

	options := hoststore.ReplaceOptions{
		ExpectedRevision: imported.Revision,
		Import: hoststore.ImportPayload{
			Codec: fakeCodec{},
			Nodes: []hoststore.ImportNode{{Name: "replaced", Host: "10.0.0.3", Port: 22, Password: "p"}},
		},
	}
	replaced, err := store.ReplaceAllWithSnapshot(ctx, options)
	if err != nil {
		t.Fatalf("ReplaceAllWithSnapshot: %v", err)
	}
	assertWriteSnapshotMatches(t, store, replaced)
	if replaced.Snapshot.InstanceID == imported.Snapshot.InstanceID {
		t.Fatal("ReplaceAllWithSnapshot kept the old instance identity")
	}
	if len(replaced.Snapshot.Entries) != 1 || replaced.Snapshot.Entries[0].Name != "replaced" {
		t.Fatalf("replaced snapshot entries = %+v", replaced.Snapshot.Entries)
	}
}

func TestSnapshotWithSecretsMatchesPerHostReads(t *testing.T) {
	ctx := context.Background()
	store := mustStore(t)
	seeded, err := store.UpsertHostWithSnapshot(ctx, 1, hoststore.HostEdit{
		Name: "jump", Host: "10.0.0.9", Port: 22, User: "root", PasswordEnc: "ENC(jump)", Tags: []string{"hop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	jumpID := findIDByName(seeded.Snapshot.Entries, "jump")
	added, err := store.AddHostAtPathWithSnapshot(ctx, hoststore.AddHostOptions{
		ExpectedRevision: seeded.Revision,
		GroupPath:        "infra/prod",
		CreateParents:    true,
		Name:             "web",
		Host:             "10.0.0.1",
		User:             "ops",
		Port:             2222,
		KeyPath:          "/keys/web",
		PasswordEnc:      "ENC(web)",
		PassphraseEnc:    "ENC(phrase)",
		Tags:             []string{"web", "prod"},
		JumperID:         jumpID,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := store.SnapshotWithSecrets(ctx)
	if err != nil {
		t.Fatalf("SnapshotWithSecrets: %v", err)
	}
	assertSnapshotsEqual(t, "SnapshotWithSecrets vs write snapshot", data.Snapshot, added.Snapshot)
	webID := findIDByName(data.Snapshot.Entries, "web")
	if len(data.Hosts) != 2 {
		t.Fatalf("SnapshotWithSecrets hosts = %d, want 2", len(data.Hosts))
	}
	for _, id := range []string{webID, jumpID} {
		record, err := store.GetHost(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := data.Hosts[id]
		if !ok {
			t.Fatalf("SnapshotWithSecrets missing host %s", id)
		}
		if got.ID != record.ID || got.GroupID != record.GroupID || got.Name != record.Name ||
			got.Host != record.Host || got.User != record.User || got.Port != record.Port ||
			got.KeyPath != record.KeyPath || got.PasswordEnc != record.PasswordEnc ||
			got.PassphraseEnc != record.PassphraseEnc || got.JumperID != record.JumperID ||
			got.SortOrder != record.SortOrder || got.RowVersion != record.RowVersion ||
			got.CreatedAt != record.CreatedAt || got.UpdatedAt != record.UpdatedAt ||
			!slices.Equal(got.Tags, record.Tags) {
			t.Fatalf("SnapshotWithSecrets host %s = %+v, want %+v", id, got, record)
		}
	}
}

func setSchemaVersion(t *testing.T, dbPath string, version int, dirty bool) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_migrations(version, dirty) VALUES (?, ?)`, version, dirty); err != nil {
		t.Fatal(err)
	}
}

func TestOpenReusesPreflightOnlyWhileFilesUnchanged(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	seed, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	preflight, err := hoststore.PreflightInspect(ctx, dbPath)
	if err != nil || !preflight.Result.Exists || preflight.Result.Dirty || preflight.Result.LatestSchemaVersion != hoststore.LatestSchemaVersion() {
		t.Fatalf("PreflightInspect = %+v, %v", preflight, err)
	}
	store, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true, Preflight: &preflight})
	if err != nil {
		t.Fatalf("Open with fresh preflight: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// An external dirty marker changes the file fingerprint; Open must not
	// trust the stale preflight and must fail closed with ErrSchemaDirty.
	setSchemaVersion(t, dbPath, hoststore.LatestSchemaVersion(), true)
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true, Preflight: &preflight}); !errors.Is(err, hoststore.ErrSchemaDirty) {
		t.Fatalf("Open with stale preflight after dirty = %v, want ErrSchemaDirty", err)
	}
	// A preflight observed while dirty still fails closed.
	dirtyPreflight, err := hoststore.PreflightInspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("PreflightInspect dirty: %v", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true, Preflight: &dirtyPreflight}); !errors.Is(err, hoststore.ErrSchemaDirty) {
		t.Fatalf("Open with dirty preflight = %v, want ErrSchemaDirty", err)
	}

	// A schema newer than the binary is likewise rejected from a matching preflight.
	setSchemaVersion(t, dbPath, hoststore.LatestSchemaVersion()+1, false)
	newerPreflight, err := hoststore.PreflightInspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("PreflightInspect too new: %v", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", Preflight: &newerPreflight}); !errors.Is(err, hoststore.ErrSchemaTooNew) {
		t.Fatalf("Open with newer preflight = %v, want ErrSchemaTooNew", err)
	}
}

func TestOpenFallsBackWhenPreflightFingerprintIsMissingOrStale(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	seed, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	// A preflight without a fingerprint must not skip Inspect.
	noFingerprint := hoststore.InspectPreflight{Result: hoststore.InspectResult{
		Exists: true, SchemaVersion: hoststore.LatestSchemaVersion(), LatestSchemaVersion: hoststore.LatestSchemaVersion(),
	}}
	store, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true, Preflight: &noFingerprint})
	if err != nil {
		t.Fatalf("Open with fingerprint-less preflight fell back to Inspect: %v", err)
	}
	_ = store.Close()

	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: filepath.Join(dir, "missing.db"), MasterKey: "master", Preflight: &noFingerprint}); !errors.Is(err, hoststore.ErrNotFound) {
		t.Fatalf("Open missing with preflight = %v, want ErrNotFound", err)
	}

	// Corrupting the file in place invalidates the fingerprint; Inspect fails.
	preflight, err := hoststore.PreflightInspect(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", Preflight: &preflight}); !errors.Is(err, hoststore.ErrCorruptDatabase) {
		t.Fatalf("Open corrupted db with stale preflight = %v, want ErrCorruptDatabase", err)
	}
}
