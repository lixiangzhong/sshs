package hoststore_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func TestOnlineBackupSnapshotAndRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev, hostID := createHost(t, store, 1, hoststore.HostEdit{Name: "web", Host: "10.0.0.1", Port: 22})
	backupDir := filepath.Join(dir, "backups")
	var latest string
	for i := 0; i < 4; i++ {
		path, err := store.OnlineBackup(ctx, backupDir, 3)
		if err != nil {
			t.Fatalf("OnlineBackup %d: %v", i, err)
		}
		if !filepath.IsAbs(path) {
			t.Fatalf("backup path not absolute: %s", path)
		}
		if !strings.HasPrefix(filepath.Base(path), "hosts.") || !strings.HasSuffix(path, ".db") {
			t.Fatalf("unexpected backup name: %s", path)
		}
		latest = path
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %o, want 0600", info.Mode().Perm())
		}
		if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: path, MasterKey: "master", ReadOnly: true}); err != nil {
			t.Fatalf("backup is not a valid hoststore database: %v", err)
		}
	}
	dirInfo, err := os.Stat(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("backup count = %d, want 3 (%v)", len(entries), names)
	}
	backupStore, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: latest, MasterKey: "master", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := backupStore.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if findEntry(snapshot.Entries, hostID) == nil {
		t.Fatal("backup snapshot missing host")
	}
	_ = backupStore.Close()
	if current := mustSnapshot(t, store); current.Revision != rev {
		t.Fatalf("OnlineBackup changed revision: %d != %d", current.Revision, rev)
	}

	blockedDir := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockedDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OnlineBackup(ctx, blockedDir, 3); err == nil {
		t.Fatal("OnlineBackup succeeded with a file as backup dir")
	}
}

func TestInspectAndOpenSchemaGuards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	setSchema := func(version int, dirty bool) {
		t.Helper()
		if _, err := raw.Exec(`DELETE FROM schema_migrations`); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, dirty) VALUES (?, ?)`, version, dirty); err != nil {
			t.Fatal(err)
		}
	}

	setSchema(1, true)
	inspect, err := hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("Inspect dirty: %v", err)
	}
	if !inspect.Dirty || !inspect.Exists || inspect.SchemaVersion != 1 {
		t.Fatalf("dirty inspect = %+v", inspect)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master"}); !errors.Is(err, hoststore.ErrSchemaDirty) {
		t.Fatalf("Open dirty = %v, want ErrSchemaDirty", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true}); !errors.Is(err, hoststore.ErrSchemaDirty) {
		t.Fatalf("Open ro dirty = %v, want ErrSchemaDirty", err)
	}

	setSchema(hoststore.LatestSchemaVersion()+1, false)
	inspect, err = hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("Inspect too new: %v", err)
	}
	if inspect.NeedsMigration || inspect.SchemaVersion != hoststore.LatestSchemaVersion()+1 {
		t.Fatalf("too-new inspect = %+v", inspect)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master"}); !errors.Is(err, hoststore.ErrSchemaTooNew) {
		t.Fatalf("Open too new = %v, want ErrSchemaTooNew", err)
	}

	setSchema(0, false)
	inspect, err = hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("Inspect old: %v", err)
	}
	if !inspect.NeedsMigration || inspect.SchemaVersion != 0 {
		t.Fatalf("old inspect = %+v", inspect)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master", ReadOnly: true}); !errors.Is(err, hoststore.ErrSchemaTooOld) {
		t.Fatalf("Open ro old = %v, want ErrSchemaTooOld", err)
	}

	setSchema(hoststore.LatestSchemaVersion(), false)
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "wrong"}); !errors.Is(err, hoststore.ErrInvalidMasterKey) {
		t.Fatalf("Open wrong key = %v, want ErrInvalidMasterKey", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "master"}); err != nil {
		t.Fatalf("Open restored: %v", err)
	}

	if _, err := raw.Exec(`DROP TABLE master_key_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := hoststore.Inspect(ctx, dbPath); !errors.Is(err, hoststore.ErrCorruptDatabase) {
		t.Fatalf("Inspect missing master_key_check = %v, want ErrCorruptDatabase", err)
	}

	garbage := filepath.Join(dir, "garbage.db")
	if err := os.WriteFile(garbage, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hoststore.Inspect(ctx, garbage); !errors.Is(err, hoststore.ErrCorruptDatabase) {
		t.Fatalf("Inspect garbage = %v, want ErrCorruptDatabase", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: garbage, MasterKey: "master"}); !errors.Is(err, hoststore.ErrCorruptDatabase) {
		t.Fatalf("Open garbage = %v, want ErrCorruptDatabase", err)
	}
	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: filepath.Join(dir, "missing.db"), MasterKey: "master"}); !errors.Is(err, hoststore.ErrNotFound) {
		t.Fatalf("Open missing = %v, want ErrNotFound", err)
	}
}

func TestDoctorReportsReadOnlyHealth(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := hoststore.Doctor(ctx, dbPath, "master")
	if err != nil || !report.OK || !report.Exists || !report.MasterKeyValid || !report.QuickCheckOK || report.SchemaVersion != hoststore.LatestSchemaVersion() {
		t.Fatalf("healthy doctor = %+v, %v", report, err)
	}
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := hoststore.Doctor(ctx, dbPath, "wrong")
	if err != nil || wrong.OK || wrong.MasterKeyValid {
		t.Fatalf("wrong master doctor = %+v, %v", wrong, err)
	}
	missing, err := hoststore.Doctor(ctx, filepath.Join(dir, "missing.db"), "master")
	if err != nil || missing.OK || missing.Exists {
		t.Fatalf("missing doctor = %+v, %v", missing, err)
	}
	after, err := os.ReadFile(dbPath)
	if err != nil || string(after) != string(before) {
		t.Fatal("Doctor modified the database file")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); !os.IsNotExist(err) {
		t.Fatal("Doctor created the missing database")
	}
}
