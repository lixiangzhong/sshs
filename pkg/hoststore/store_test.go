package hoststore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func TestCreateOpenMasterKeyAndInspect(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")

	inspect, err := hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("Inspect missing: %v", err)
	}
	if inspect.Exists {
		t.Fatal("missing database reported as existing")
	}

	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat created DB: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("created DB mode = %o, want 0600", info.Mode().Perm())
	}
	snapshot, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snapshot.InstanceID == "" || snapshot.Revision != 1 || len(snapshot.Entries) != 0 {
		t.Fatalf("unexpected fresh snapshot: %+v", snapshot)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "wrong-key"}); !errors.Is(err, hoststore.ErrInvalidMasterKey) {
		t.Fatalf("Open wrong key error = %v, want ErrInvalidMasterKey", err)
	}

	original, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	readonly, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "correct-horse-battery", ReadOnly: true})
	if err != nil {
		t.Fatalf("Open read-only: %v", err)
	}
	readonlySnapshot, err := readonly.Snapshot(ctx)
	if err != nil {
		t.Fatalf("read-only Snapshot: %v", err)
	}
	if readonlySnapshot.Revision != 1 || readonlySnapshot.InstanceID != snapshot.InstanceID {
		t.Fatalf("read-only snapshot = %+v", readonlySnapshot)
	}
	if err := readonly.Close(); err != nil {
		t.Fatalf("read-only Close: %v", err)
	}
	afterRead, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRead) != string(original) {
		t.Fatal("read-only open modified the database bytes")
	}

	rw, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("Open read-write: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("read-write Close: %v", err)
	}

	inspect, err = hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatalf("Inspect existing: %v", err)
	}
	if !inspect.Exists || inspect.SchemaVersion != inspect.LatestSchemaVersion || inspect.Dirty || inspect.NeedsMigration {
		t.Fatalf("unexpected inspect result: %+v", inspect)
	}
}

func TestCreateRequiresMasterKeyAndRefusesExistingPath(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")

	if _, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath}); err == nil {
		t.Fatal("Create accepted an empty master key")
	}
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: "master"}); err == nil {
		t.Fatal("Create overwrote an existing database")
	}
}
