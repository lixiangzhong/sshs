package hoststore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"

	migrate "github.com/golang-migrate/migrate/v4"
	sqlitemigrate "github.com/golang-migrate/migrate/v4/database/sqlite"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

// runMigrationsAndClose upgrades db to the embedded latest version and closes
// the handle (golang-migrate's sqlite driver owns the passed *sql.DB).
func runMigrationsAndClose(ctx context.Context, db *sql.DB) error {
	return runMigrationsFSAndClose(ctx, db, migrationsFS)
}

func runMigrationsFSAndClose(ctx context.Context, db *sql.DB, migrations fs.FS) error {
	if err := ctx.Err(); err != nil {
		_ = db.Close()
		return err
	}
	driver, err := sqlitemigrate.WithInstance(db, &sqlitemigrate.Config{MigrationsTable: MigrationTable})
	if err != nil {
		_ = db.Close()
		return mapSQLiteError(err)
	}
	source, err := iofs.New(migrations, "migrations")
	if err != nil {
		_ = driver.Close()
		return err
	}
	migrator, err := migrate.NewWithInstance("iofs", source, "sqlite", driver)
	if err != nil {
		_ = driver.Close()
		return err
	}
	upErr := migrator.Up()
	if upErr != nil && !errors.Is(upErr, migrate.ErrNoChange) {
		_, _ = migrator.Close()
		return mapSQLiteError(upErr)
	}
	sourceErr, dbErr := migrator.Close()
	if dbErr != nil {
		return mapSQLiteError(dbErr)
	}
	if sourceErr != nil {
		return sourceErr
	}
	return nil
}

// upgradeDatabase serializes schema upgrades across processes, guards against
// dirty/newer schemas and takes an online backup before running migrations.
func upgradeDatabase(ctx context.Context, path, backupDir string, backupKeep int) error {
	lockPath := path + ".migrate.lock"
	unlock, err := acquireMigrationLock(ctx, lockPath)
	if err != nil {
		return err
	}
	defer unlock()

	inspect, err := Inspect(ctx, path)
	if err != nil {
		return err
	}
	if !inspect.Exists {
		return ErrNotFound
	}
	if inspect.Dirty {
		return ErrSchemaDirty
	}
	if inspect.SchemaVersion > latestSchemaVersion {
		return ErrSchemaTooNew
	}
	if inspect.SchemaVersion == latestSchemaVersion {
		return nil
	}
	backupPath, err := backupFile(ctx, path, backupDir, backupKeep)
	if err != nil {
		return fmt.Errorf("数据库迁移前备份失败: %w", err)
	}
	params := url.Values{}
	params.Set("mode", "rw")
	params.Set("_txlock", "immediate")
	params.Add("_pragma", "busy_timeout(5000)")
	params.Add("_pragma", "foreign_keys(ON)")
	db, err := sql.Open("sqlite", dsn(path, params))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := runMigrationsAndClose(ctx, db); err != nil {
		return fmt.Errorf("数据库迁移失败（可用迁移前备份 %s 恢复）: %w", backupPath, err)
	}
	after, err := Inspect(ctx, path)
	if err != nil {
		return fmt.Errorf("数据库迁移后校验失败（备份: %s）: %w", backupPath, err)
	}
	if after.Dirty || after.SchemaVersion != latestSchemaVersion {
		return fmt.Errorf("数据库迁移未达到预期版本（当前 %d，期望 %d，备份: %s）", after.SchemaVersion, latestSchemaVersion, backupPath)
	}
	return nil
}
