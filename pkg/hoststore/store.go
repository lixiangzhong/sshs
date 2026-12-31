// Package hoststore owns the shared SQLite host database used by sshs CLI and
// sshes desktop: schema migrations, master-key verification, transactions,
// versioning, online backups and host-key trust data.
package hoststore

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"uuid"

	_ "modernc.org/sqlite"
)

const (
	// MigrationTable is the golang-migrate bookkeeping table.
	MigrationTable = "schema_migrations"
	// KDFName identifies the verifier derivation stored in master_key_check.
	KDFName = "pbkdf2-sha256+hmac-sha256"
	// MinRounds keeps the verifier cost aligned with credential encryption.
	MinRounds = 100000
	// verifierRounds is the iteration count written for new vaults.
	verifierRounds = MinRounds
	// verifierSaltBytes is the random salt length stored with the verifier.
	verifierSaltBytes = 16
	// verifierKeyBytes is the derived key length before HMAC domain separation.
	verifierKeyBytes = 32
	// revisionKey stores the global configuration revision in store_meta.
	revisionKey = "revision"
	// instanceKey stores the vault instance UUID in store_meta.
	instanceKey = "instance_id"
	// privateDirMode and privateFileMode keep the database and backups private.
	privateDirMode  = 0o700
	privateFileMode = 0o600
	// tempPattern is created beside the target database before atomic placement.
	tempPattern = ".hosts.db.migrating-*.tmp"
	// busyTimeoutMS bounds cross-process write contention.
	busyTimeoutMS = 5000
)

var (
	// ErrInvalidMasterKey means the supplied master key failed verification.
	ErrInvalidMasterKey = errors.New("invalid master key")
	// ErrCorruptDatabase means the SQLite file failed integrity checks or lacks schema tables.
	ErrCorruptDatabase = errors.New("database integrity check failed")
	// ErrSchemaDirty means an interrupted schema migration left a dirty marker.
	ErrSchemaDirty = errors.New("schema migration dirty")
	// ErrSchemaTooNew means the database was created by a newer binary.
	ErrSchemaTooNew = errors.New("database schema newer than binary")
	// ErrSchemaTooOld means the database needs newer embedded migrations first.
	ErrSchemaTooOld = errors.New("database schema requires upgrade")
	// ErrNotFound means a referenced row does not exist.
	ErrNotFound = errors.New("entry not found")
	// ErrAlreadyExists means Create would overwrite an existing database.
	ErrAlreadyExists = errors.New("database already exists")
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// latestSchemaVersion is the highest embedded migration version.
var latestSchemaVersion = mustLatestSchemaVersion()

// mustLatestSchemaVersion derives the supported schema version from embedded filenames.
func mustLatestSchemaVersion() int {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		panic(fmt.Sprintf("hoststore: read embedded migrations: %v", err))
	}
	highest := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".up.sql") {
			continue
		}
		prefix, _, ok := strings.Cut(name, "_")
		if !ok {
			continue
		}
		version, err := strconv.Atoi(prefix)
		if err != nil {
			continue
		}
		if version > highest {
			highest = version
		}
	}
	if highest == 0 {
		panic("hoststore: no embedded migrations found")
	}
	return highest
}

// LatestSchemaVersion reports the highest migration version compiled into this binary.
func LatestSchemaVersion() int { return latestSchemaVersion }

// CreateOptions configures first-time database creation.
type CreateOptions struct {
	Path              string
	MasterKey         string
	Import            *ImportPayload
	ImportedFrom      *ImportedFrom
	HostKeysByAddress map[string][]HostKeyRecord
}

// OpenOptions configures opening an existing database.
type OpenOptions struct {
	Path       string
	MasterKey  string
	ReadOnly   bool
	BackupDir  string
	BackupKeep int
	// Preflight, when supplied, reuses a completed Inspect as long as the
	// database files still match its fingerprint; otherwise Open re-inspects.
	Preflight *InspectPreflight
}

// InspectResult describes the on-disk schema state without requiring the master key.
type InspectResult struct {
	Exists              bool
	SchemaVersion       int
	LatestSchemaVersion int
	Dirty               bool
	NeedsMigration      bool
}

// InspectPreflight pairs a completed Inspect with the fingerprint of the
// database files observed right after it finished.
type InspectPreflight struct {
	Result      InspectResult
	Fingerprint string
}

// PreflightInspect runs Inspect and captures the file fingerprint after the
// probe completes. Passing the result to OpenOptions.Preflight lets Open skip
// a duplicate quick_check while the files are unchanged.
func PreflightInspect(ctx context.Context, path string) (InspectPreflight, error) {
	preflight := InspectPreflight{}
	if err := ctx.Err(); err != nil {
		return preflight, err
	}
	result, err := Inspect(ctx, path)
	preflight.Result = result
	if err != nil {
		return preflight, err
	}
	preflight.Fingerprint = DatabaseFingerprint(path)
	return preflight, nil
}

// DatabaseFingerprint captures the main database plus WAL/SHM sidecars so a
// completed Inspect is reused only while those files are unchanged.
func DatabaseFingerprint(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	var fingerprint strings.Builder
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(candidate)
		if err != nil {
			fmt.Fprintf(&fingerprint, "%s:missing;", filepath.Base(candidate))
			continue
		}
		fmt.Fprintf(&fingerprint, "%s:%d:%d:%s;", filepath.Base(candidate), info.Size(), info.ModTime().UnixNano(), info.Mode())
	}
	return fingerprint.String()
}

// JumperHop is one already-resolved jump hop in outer-to-inner dial order.
type JumperHop struct {
	HostID        string
	Name          string
	Host          string
	User          string
	Port          int
	KeyPath       string
	HasPassword   bool
	HasPassphrase bool
	RowVersion    int64
}

// TreeEntry is one group or host node in the ordered configuration tree.
type TreeEntry struct {
	ID            string
	ParentID      string
	Name          string
	Host          string
	User          string
	Port          int
	KeyPath       string
	IsGroup       bool
	RowVersion    int64
	Tags          []string
	Icon          string
	IconColor     string
	JumperID      string
	JumperChain   []JumperHop
	Children      []TreeEntry
	HasPassword   bool
	HasPassphrase bool
}

// TreeSnapshot is a credential-free, revision-pinned view of the host tree.
type TreeSnapshot struct {
	InstanceID   string
	Revision     int64
	ImportedFrom string
	Entries      []TreeEntry
}

// Store is an open host database connection pool.
type Store struct {
	db       *sql.DB
	path     string
	master   string
	readOnly bool
}

// Inspect checks database presence, integrity and schema state using read-only queries.
func Inspect(ctx context.Context, path string) (InspectResult, error) {
	result := InspectResult{LatestSchemaVersion: latestSchemaVersion, SchemaVersion: -1}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() {
		return result, errors.New("host database path must be a regular file")
	}
	result.Exists = true
	db, err := sql.Open("sqlite", dsn(path, url.Values{
		"mode":    []string{"ro"},
		"_pragma": []string{"busy_timeout(5000)", "query_only(ON)"},
	}))
	if err != nil {
		return result, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()

	if err := quickCheck(ctx, db); err != nil {
		if errors.Is(err, ErrCorruptDatabase) {
			return result, err
		}
		return result, fmt.Errorf("%w: %v", ErrCorruptDatabase, err)
	}
	hasMigrations, err := tableExists(ctx, db, "sqlite_master", MigrationTable)
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrCorruptDatabase, err)
	}
	hasMasterKey, err := tableExists(ctx, db, "sqlite_master", "master_key_check")
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrCorruptDatabase, err)
	}
	if !hasMigrations || !hasMasterKey {
		return result, ErrCorruptDatabase
	}
	version, dirty, err := readSchemaVersion(ctx, db)
	if err != nil {
		return result, err
	}
	result.SchemaVersion, result.Dirty = version, dirty
	result.NeedsMigration = version < latestSchemaVersion
	return result, nil
}

// Create builds the initial database in a temporary sibling file and moves it
// into place only after integrity checks succeed.
func Create(ctx context.Context, options CreateOptions) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(options.MasterKey) == "" {
		return nil, errors.New("master key cannot be empty")
	}
	path, err := filepath.Abs(options.Path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, ErrAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), privateDirMode); err != nil {
		return nil, err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), tempPattern)
	if err != nil {
		return nil, err
	}
	tempPath := temp.Name()
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return nil, err
	}
	if err := os.Chmod(tempPath, privateFileMode); err != nil {
		_ = os.Remove(tempPath)
		return nil, err
	}
	var prepared *preparedImport
	if options.Import != nil {
		prepared, err = prepareImport(*options.Import, options.HostKeysByAddress)
		if err != nil {
			_ = os.Remove(tempPath)
			return nil, err
		}
	} else {
		prepared = &preparedImport{}
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := initializeDatabase(ctx, tempPath, options.MasterKey, prepared, options.ImportedFrom); err != nil {
		return nil, err
	}
	// Serialize initial placement with any migration or concurrent creator.
	unlock, err := acquireMigrationLock(ctx, path+".migrate.lock")
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		unlock()
		return nil, ErrAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		unlock()
		return nil, err
	}
	if err := os.Rename(tempPath, path); err != nil {
		unlock()
		return nil, err
	}
	cleanup = false
	unlock()
	return Open(ctx, OpenOptions{Path: path, MasterKey: options.MasterKey})
}

// initializeDatabase creates schema v1, seeds meta and verifier, enables WAL and
// checkpoints so the standalone file is self-contained before placement.
func initializeDatabase(ctx context.Context, path, master string, prepared *preparedImport, importedFrom *ImportedFrom) error {
	db, err := openPool(path, false)
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
		_ = db.Close()
		return err
	}
	if err := runMigrationsAndClose(ctx, db); err != nil {
		return err
	}
	db, err = openPool(path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO store_meta(key, value) VALUES (?, ?), (?, ?)`,
		instanceKey, newUUIDv7(), revisionKey, "1"); err != nil {
		return err
	}
	if err := setImportedFrom(ctx, tx, importedFrom); err != nil {
		return err
	}
	salt := make([]byte, verifierSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	verifier, err := computeVerifier(master, salt, verifierRounds)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO master_key_check(id, kdf, salt, rounds, verifier, created_at) VALUES (1, ?, ?, ?, ?, ?)`,
		KDFName, salt, verifierRounds, verifier, now); err != nil {
		return err
	}
	if prepared != nil {
		if err := insertPreparedImport(ctx, tx, prepared, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := quickCheck(ctx, db); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return err
	}
	return nil
}

// Open verifies the master key and schema state, then returns a usable pool.
func Open(ctx context.Context, options OpenOptions) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(options.MasterKey) == "" {
		return nil, ErrInvalidMasterKey
	}
	path, err := filepath.Abs(options.Path)
	if err != nil {
		return nil, err
	}
	inspect, err := openInspect(ctx, path, options.Preflight)
	if err != nil {
		return nil, err
	}
	if !inspect.Exists {
		return nil, ErrNotFound
	}
	if inspect.Dirty {
		return nil, ErrSchemaDirty
	}
	if inspect.SchemaVersion > latestSchemaVersion {
		return nil, ErrSchemaTooNew
	}
	if options.ReadOnly && inspect.SchemaVersion < latestSchemaVersion {
		return nil, ErrSchemaTooOld
	}
	db, err := openPool(path, options.ReadOnly)
	if err != nil {
		return nil, err
	}
	if err := verifyMasterKey(ctx, db, options.MasterKey); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !options.ReadOnly && inspect.SchemaVersion < latestSchemaVersion {
		if err := db.Close(); err != nil {
			return nil, err
		}
		backupDir := options.BackupDir
		if backupDir == "" {
			backupDir = filepath.Join(filepath.Dir(path), "backups")
		}
		if err := upgradeDatabase(ctx, path, backupDir, options.BackupKeep); err != nil {
			return nil, err
		}
		db, err = openPool(path, false)
		if err != nil {
			return nil, err
		}
		if err := verifyMasterKey(ctx, db, options.MasterKey); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return &Store{db: db, path: path, master: options.MasterKey, readOnly: options.ReadOnly}, nil
}

// openInspect reuses a preflight Inspect only while the database files still
// match its fingerprint; any change falls back to a fresh Inspect/quick_check.
func openInspect(ctx context.Context, path string, preflight *InspectPreflight) (InspectResult, error) {
	if preflight != nil && preflight.Fingerprint != "" &&
		preflight.Result.LatestSchemaVersion == latestSchemaVersion &&
		preflight.Fingerprint == DatabaseFingerprint(path) {
		return preflight.Result, nil
	}
	return Inspect(ctx, path)
}

// Close releases the pool; the master key copy is cleared on a best-effort basis.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.master = ""
	return err
}

func openPool(path string, readOnly bool) (*sql.DB, error) {
	params := url.Values{}
	params.Add("_pragma", "busy_timeout(5000)")
	if readOnly {
		params.Set("mode", "ro")
		params.Add("_pragma", "query_only(ON)")
	} else {
		params.Set("_txlock", "immediate")
		params.Add("_pragma", "foreign_keys(ON)")
		params.Add("_pragma", "synchronous(FULL)")
	}
	db, err := sql.Open("sqlite", dsn(path, params))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func dsn(path string, params url.Values) string {
	slash := filepath.ToSlash(path)
	// Windows drive paths need a leading slash so the file URI is absolute
	// (file:///C:/...) instead of being parsed as an opaque relative path.
	if runtime.GOOS == "windows" && len(slash) >= 2 && slash[1] == ':' {
		slash = "/" + slash
	}
	u := &url.URL{Scheme: "file", Path: slash, RawQuery: params.Encode()}
	return u.String()
}

func quickCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA quick_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if line != "ok" {
			return ErrCorruptDatabase
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}

func tableExists(ctx context.Context, db *sql.DB, schema, name string) (bool, error) {
	var count int
	query := fmt.Sprintf(`SELECT count(*) FROM %s WHERE type IN ('table','view') AND name = ?`, schema)
	if err := db.QueryRowContext(ctx, query, name).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func readSchemaVersion(ctx context.Context, db *sql.DB) (int, bool, error) {
	var version int
	var dirty bool
	err := db.QueryRowContext(ctx, "SELECT version, dirty FROM "+MigrationTable+" LIMIT 1").Scan(&version, &dirty)
	if errors.Is(err, sql.ErrNoRows) {
		return -1, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return version, dirty, nil
}

func verifyMasterKey(ctx context.Context, db *sql.DB, master string) error {
	var kdf string
	var salt, verifier []byte
	var rounds int
	err := db.QueryRowContext(ctx, `SELECT kdf, salt, rounds, verifier FROM master_key_check WHERE id = 1`).Scan(&kdf, &salt, &rounds, &verifier)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCorruptDatabase
	}
	if err != nil {
		return err
	}
	if kdf != KDFName || rounds < MinRounds || len(salt) < verifierSaltBytes || len(verifier) == 0 {
		return ErrCorruptDatabase
	}
	computed, err := computeVerifier(master, salt, rounds)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(computed, verifier) != 1 {
		return ErrInvalidMasterKey
	}
	return nil
}

func computeVerifier(master string, salt []byte, rounds int) ([]byte, error) {
	key, err := pbkdf2.Key(sha256.New, master, salt, rounds, verifierKeyBytes)
	if err != nil {
		return nil, err
	}
	mac := newVerifierMAC(key)
	return mac, nil
}

func newVerifierMAC(key []byte) []byte {
	// Domain-separated digest over the derived key; never store a bare password hash.
	digest := sha256.New()
	digest.Write([]byte("sshs-hoststore-master-key-check\x00"))
	digest.Write(key)
	return digest.Sum(nil)
}

func newUUIDv7() string {
	return uuid.NewV7().String()
}

// DoctorReport summarizes read-only database diagnostics without modifying it.
type DoctorReport struct {
	OK                  bool
	Exists              bool
	SchemaVersion       int
	LatestSchemaVersion int
	Dirty               bool
	QuickCheckOK        bool
	MasterKeyValid      bool
	Problems            []string
}

// Doctor inspects a host database and verifies masterKey when supplied. It
// never writes, migrates or creates the database.
func Doctor(ctx context.Context, dbPath, masterKey string) (DoctorReport, error) {
	report := DoctorReport{SchemaVersion: -1, LatestSchemaVersion: latestSchemaVersion}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	inspect, err := Inspect(ctx, dbPath)
	if inspect.Exists {
		report.Exists = true
		report.QuickCheckOK = true
		report.SchemaVersion = inspect.SchemaVersion
		report.Dirty = inspect.Dirty
	}
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report, nil
	}
	if !inspect.Exists {
		report.Problems = append(report.Problems, "主机数据库不存在")
		return report, nil
	}
	if inspect.Dirty {
		report.Problems = append(report.Problems, "schema 迁移标记为 dirty，请从备份恢复")
	}
	if inspect.SchemaVersion > latestSchemaVersion {
		report.Problems = append(report.Problems, "schema 版本高于当前二进制支持版本")
	} else if inspect.SchemaVersion < latestSchemaVersion {
		report.Problems = append(report.Problems, "schema 版本需要新版桌面端迁移")
	}
	if info, statErr := os.Stat(dbPath); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		report.Problems = append(report.Problems, "数据库文件权限过宽，应为 0600")
	}
	if masterKey != "" && !inspect.Dirty && inspect.SchemaVersion == latestSchemaVersion {
		store, openErr := Open(ctx, OpenOptions{Path: dbPath, MasterKey: masterKey, ReadOnly: true})
		if openErr != nil {
			if errors.Is(openErr, ErrInvalidMasterKey) {
				report.Problems = append(report.Problems, "主密码校验失败")
			} else {
				report.Problems = append(report.Problems, openErr.Error())
			}
		} else {
			report.MasterKeyValid = true
			_, snapErr := store.Snapshot(ctx)
			_ = store.Close()
			if snapErr != nil {
				report.Problems = append(report.Problems, snapErr.Error())
			}
		}
	}
	report.OK = len(report.Problems) == 0
	return report, nil
}
