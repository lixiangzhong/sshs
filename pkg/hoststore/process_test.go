package hoststore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const helperEnv = "SSHS_HOSTSTORE_TEST_HELPER"

// TestHostStoreHelperProcess is re-executed as a child by the cross-process
// tests; it is skipped in normal runs.
func TestHostStoreHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) == "" {
		t.Skip("helper process only")
	}
	ctx := context.Background()
	switch os.Getenv("SSHS_HELPER_MODE") {
	case "hold-write":
		path, master := os.Getenv("SSHS_HELPER_PATH"), os.Getenv("SSHS_HELPER_MASTER")
		expected, _ := strconv.ParseInt(os.Getenv("SSHS_HELPER_REVISION"), 10, 64)
		hold := os.Getenv("SSHS_HELPER_READY")
		store, err := Open(ctx, OpenOptions{Path: path, MasterKey: master})
		if err != nil {
			t.Fatalf("helper open: %v", err)
		}
		defer store.Close()
		_, err = store.writeTx(ctx, expected, func(_ *sql.Tx, _ string) error {
			file, err := os.Create(hold)
			if err != nil {
				return err
			}
			_ = file.Close()
			time.Sleep(800 * time.Millisecond)
			return nil
		})
		if err != nil {
			t.Fatalf("helper write: %v", err)
		}
	case "hold-migration-lock":
		lockPath := os.Getenv("SSHS_HELPER_LOCK")
		hold := os.Getenv("SSHS_HELPER_READY")
		unlock, err := acquireMigrationLock(ctx, lockPath)
		if err != nil {
			t.Fatalf("helper acquire lock: %v", err)
		}
		defer unlock()
		file, err := os.Create(hold)
		if err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
		time.Sleep(400 * time.Millisecond)
	default:
		t.Fatalf("unknown helper mode %q", os.Getenv("SSHS_HELPER_MODE"))
	}
}

func startHostStoreHelper(t *testing.T, mode string, env map[string]string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHostStoreHelperProcess$")
	cmd.Env = append(os.Environ(), helperEnv+"=1", "SSHS_HELPER_MODE="+mode)
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	return cmd
}

func waitFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper did not signal readiness at %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCrossProcessWriteSerializesAndReaderDoesNotBlock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, master := filepath.Join(dir, "hosts.db"), "cross-process-master"
	store, err := Create(ctx, CreateOptions{Path: path, MasterKey: master})
	if err != nil {
		t.Fatal(err)
	}
	revision, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "helper-ready")
	cmd := startHostStoreHelper(t, "hold-write", map[string]string{
		"SSHS_HELPER_PATH":     path,
		"SSHS_HELPER_MASTER":   master,
		"SSHS_HELPER_REVISION": strconv.FormatInt(revision, 10),
		"SSHS_HELPER_READY":    ready,
	})
	waitFile(t, ready, 5*time.Second)

	// A read-only opener and snapshot run while the writer holds its write lock.
	readerStart := time.Now()
	reader, err := Open(ctx, OpenOptions{Path: path, MasterKey: master, ReadOnly: true})
	if err != nil {
		t.Fatalf("concurrent read-only open: %v", err)
	}
	snapshot, err := reader.Snapshot(ctx)
	_ = reader.Close()
	if err != nil || snapshot.Revision != revision || time.Since(readerStart) > 450*time.Millisecond {
		t.Fatalf("reader during write = %+v after %v, %v", snapshot, time.Since(readerStart), err)
	}

	// A second writer blocks on the immediate transaction, then sees the updated
	// revision and reports a normal conflict instead of SQLITE_BUSY.
	writer, err := Open(ctx, OpenOptions{Path: path, MasterKey: master})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	conflictStart := time.Now()
	_, err = writer.UpsertGroup(ctx, revision, GroupEdit{Name: "blocked"})
	elapsed := time.Since(conflictStart)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting writer error = %v, want ErrConflict", err)
	}
	if elapsed < 100*time.Millisecond || elapsed > 4*time.Second {
		t.Fatalf("second writer did not block until first commit: %v", elapsed)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper write: %v", err)
	}
	after, err := writer.CurrentRevision(ctx)
	if err != nil || after != revision+1 {
		t.Fatalf("revision after helper = %d, %v", after, err)
	}
}

func TestCrossProcessMigrationLockSerializes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "hosts.db.migrate.lock")
	ready := filepath.Join(dir, "lock-ready")
	cmd := startHostStoreHelper(t, "hold-migration-lock", map[string]string{
		"SSHS_HELPER_LOCK":  lockPath,
		"SSHS_HELPER_READY": ready,
	})
	waitFile(t, ready, 5*time.Second)

	start := time.Now()
	unlock, err := acquireMigrationLock(ctx, lockPath)
	if err != nil {
		t.Fatalf("second process lock: %v", err)
	}
	elapsed := time.Since(start)
	unlock()
	if elapsed < 150*time.Millisecond {
		t.Fatalf("migration lock did not serialize across processes: %v", elapsed)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper lock: %v", err)
	}

	// Cancellation while waiting returns the caller's context error promptly.
	ready2 := filepath.Join(dir, "lock-ready-2")
	cmd2 := startHostStoreHelper(t, "hold-migration-lock", map[string]string{
		"SSHS_HELPER_LOCK":  lockPath,
		"SSHS_HELPER_READY": ready2,
	})
	waitFile(t, ready2, 5*time.Second)
	waitCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := acquireMigrationLock(waitCtx, lockPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled lock wait error = %v", err)
	}
	if err := cmd2.Wait(); err != nil {
		t.Fatalf("helper lock 2: %v", err)
	}
}

func TestCreateLeavesNoTemporaryFilesAndCloseReleasesHandles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.db")
	store, err := Create(ctx, CreateOptions{Path: path, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".hosts.db.migrating-") || strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") {
			t.Fatalf("temporary SQLite file left after Close: %s", name)
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("closed database directory could not be removed: %v", err)
	}
}
