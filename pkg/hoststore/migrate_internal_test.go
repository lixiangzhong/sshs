package hoststore

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createPreMigrationDatabase(t *testing.T, path string, version int64, dirty bool) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE schema_migrations (version uint64, dirty boolean)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE master_key_check (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations(version, dirty) VALUES (?, ?)`, version, dirty); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeDatabaseTakesBackupBeforeMigrationFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	backupDir := filepath.Join(dir, "backups")
	// A version-0 schema is not a valid golang-migrate starting point, so this
	// exercises a migration failure after the pre-migration backup is written.
	createPreMigrationDatabase(t, dbPath, 0, false)

	beforeInspect, err := Inspect(ctx, dbPath)
	if err != nil || beforeInspect.SchemaVersion != 0 || !beforeInspect.NeedsMigration {
		t.Fatalf("pre-migration inspect = %+v, %v", beforeInspect, err)
	}
	err = upgradeDatabase(ctx, dbPath, backupDir, 20)
	if err == nil {
		t.Fatal("invalid pre-migration schema unexpectedly migrated")
	}
	entries, readErr := os.ReadDir(backupDir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 1 {
		t.Fatalf("pre-migration backups = %d, want 1", len(entries))
	}
	backupPath := filepath.Join(backupDir, entries[0].Name())
	if !strings.Contains(err.Error(), backupPath) {
		t.Fatalf("migration failure does not reference backup path: %v", err)
	}
	if info, statErr := os.Stat(backupPath); statErr != nil || info.Mode().Perm() != privateFileMode {
		t.Fatalf("pre-migration backup = %v, %v", info, statErr)
	}
	backupInspect, inspectErr := Inspect(ctx, backupPath)
	if inspectErr != nil || backupInspect.SchemaVersion != 0 {
		t.Fatalf("backup inspect = %+v, %v", backupInspect, inspectErr)
	}
	after, inspectErr := Inspect(ctx, dbPath)
	if inspectErr != nil || after.SchemaVersion != 0 {
		t.Fatalf("failed migration changed schema: %+v, %v", after, inspectErr)
	}
}

func TestUpgradeDatabaseFailsClosedWithoutBackupOnDirty(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	backupDir := filepath.Join(dir, "backups")
	createPreMigrationDatabase(t, dbPath, 0, true)
	if err := upgradeDatabase(ctx, dbPath, backupDir, 20); err == nil {
		t.Fatal("dirty migration succeeded")
	}
	if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
		t.Fatalf("dirty migration created a backup dir: %v", err)
	}
	after, err := Inspect(ctx, dbPath)
	if err != nil || !after.Dirty || after.SchemaVersion != 0 {
		t.Fatalf("dirty DB changed: %+v, %v", after, err)
	}
}

func TestUpgradeDatabaseBlockedWhenBackupFails(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	blocked := filepath.Join(dir, "not-a-directory")
	createPreMigrationDatabase(t, dbPath, 0, false)
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := upgradeDatabase(ctx, dbPath, filepath.Join(blocked, "backups"), 20); err == nil {
		t.Fatal("migration proceeded without a backup")
	}
	after, err := Inspect(ctx, dbPath)
	if err != nil || after.SchemaVersion != 0 {
		t.Fatalf("failed backup mutated schema: %+v, %v", after, err)
	}
}
