package hoststore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"modernc.org/sqlite"
)

const (
	backupPrefix      = "hosts."
	backupSuffix      = ".db"
	defaultBackupKeep = 20
)

// OnlineBackup writes a self-contained SQLite snapshot into backupDir, retains
// the newest maxKeep backups and returns the absolute backup path.
func (s *Store) OnlineBackup(ctx context.Context, backupDir string, maxKeep int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return backupOpenDB(ctx, s.db, backupDir, maxKeep)
}

func backupFile(ctx context.Context, dbPath, backupDir string, maxKeep int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	params := url.Values{}
	params.Set("mode", "rw")
	params.Add("_pragma", "busy_timeout(5000)")
	db, err := sql.Open("sqlite", dsn(dbPath, params))
	if err != nil {
		return "", err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	return backupOpenDB(ctx, db, backupDir, maxKeep)
}

func backupOpenDB(ctx context.Context, db *sql.DB, backupDir string, maxKeep int) (string, error) {
	if strings.TrimSpace(backupDir) == "" {
		return "", fmt.Errorf("备份目录不能为空")
	}
	absDir, err := filepath.Abs(backupDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absDir, privateDirMode); err != nil {
		return "", err
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("备份路径不是目录: %s", absDir)
	}
	if err := os.Chmod(absDir, privateDirMode); err != nil {
		return "", err
	}
	if maxKeep <= 0 {
		maxKeep = defaultBackupKeep
	}
	dstPath, err := createBackupDestination(absDir)
	if err != nil {
		return "", err
	}
	cleanupOnError := true
	defer func() {
		if cleanupOnError {
			_ = os.Remove(dstPath)
		}
	}()
	if err := copyDatabaseOnline(ctx, db, dstPath); err != nil {
		return "", err
	}
	if err := finalizeBackupFile(ctx, dstPath); err != nil {
		return "", err
	}
	if err := os.Chmod(dstPath, privateFileMode); err != nil {
		return "", err
	}
	cleanupOnError = false
	if err := pruneBackups(absDir, maxKeep); err != nil {
		return dstPath, err
	}
	return dstPath, nil
}

// finalizeBackupFile converts the snapshot to rollback-journal mode so a
// backup is always one self-contained file without -wal/-shm siblings.
func finalizeBackupFile(ctx context.Context, dstPath string) error {
	params := url.Values{}
	params.Set("mode", "rw")
	params.Add("_pragma", "busy_timeout(5000)")
	db, err := sql.Open("sqlite", dsn(dstPath, params))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = DELETE"); err != nil {
		_ = db.Close()
		return err
	}
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dstPath + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func createBackupDestination(dir string) (string, error) {
	for attempt := 0; attempt < 8; attempt++ {
		random := make([]byte, 4)
		if _, err := rand.Read(random); err != nil {
			return "", err
		}
		name := "hosts." + time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(random) + backupSuffix
		path := filepath.Join(dir, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, privateFileMode)
		if err == nil {
			if err := file.Close(); err != nil {
				_ = os.Remove(path)
				return "", err
			}
			return path, nil
		}
		if !os.IsExist(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("无法生成唯一备份文件名")
}

func copyDatabaseOnline(ctx context.Context, db *sql.DB, dstPath string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return mapSQLiteError(err)
	}
	defer conn.Close()
	dstURI := dsn(dstPath, nil)
	return conn.Raw(func(driverConn any) error {
		backuper, ok := driverConn.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return fmt.Errorf("SQLite 驱动不支持在线备份")
		}
		backup, err := backuper.NewBackup(dstURI)
		if err != nil {
			return mapSQLiteError(err)
		}
		finished := false
		defer func() {
			if !finished {
				_ = backup.Finish()
			}
		}()
		for {
			more, err := backup.Step(-1)
			if err != nil {
				return mapSQLiteError(err)
			}
			if !more {
				break
			}
		}
		finished = true
		return backup.Finish()
	})
}

func pruneBackups(dir string, maxKeep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, backupPrefix) && strings.HasSuffix(name, backupSuffix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for len(names) > maxKeep {
		oldest := filepath.Join(dir, names[0])
		if err := os.Remove(oldest); err != nil && !os.IsNotExist(err) {
			return err
		}
		names = names[1:]
	}
	return nil
}
