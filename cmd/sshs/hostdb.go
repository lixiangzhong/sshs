package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

// hostDBPathResolver returns the fixed ~/.sshs/hosts.db path; tests override it.
var hostDBPathResolver = defaultHostDBPath

func defaultHostDBPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".sshs", "hosts.db"), nil
}

func hostDBPath() (string, error) {
	if hostDBPathResolver != nil {
		return hostDBPathResolver()
	}
	return defaultHostDBPath()
}

// hostDatabaseMode reports whether the shared SQLite host database exists.
func hostDatabaseMode() (bool, string, error) {
	path, err := hostDBPath()
	if err != nil {
		return false, "", err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, path, nil
	}
	if err != nil {
		return false, path, err
	}
	if !info.Mode().IsRegular() {
		return false, path, fmt.Errorf("host database path is not a regular file: %s", path)
	}
	return true, path, nil
}

// loadHostDatabaseConfig reads the read-only SQLite host database as CLI Config nodes.
func loadHostDatabaseConfig() ([]Config, string, error) {
	path, err := hostDBPath()
	if err != nil {
		return nil, "", err
	}
	masterKey := getCachedMasterKey()
	if masterKey == "" {
		if loaded, _ := LoadMasterKey(); loaded != "" {
			masterKey = loaded
			setCachedMasterKey(masterKey)
		}
	}
	if masterKey == "" {
		return nil, path, errors.New("host database requires the sshs master key: run 'sshs master-key set' or provide SSHS_MASTER_KEY / SSHS_MASTER_KEY_FILE")
	}
	ctx := context.Background()
	store, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: path, MasterKey: masterKey, ReadOnly: true})
	if err != nil {
		return nil, path, describeHostDatabaseError(err, path)
	}
	defer store.Close()
	data, err := store.SnapshotWithSecrets(ctx)
	if err != nil {
		return nil, path, describeHostDatabaseError(err, path)
	}
	configs, err := configsFromSnapshot(data.Snapshot.Entries, data.Hosts)
	if err != nil {
		return nil, path, describeHostDatabaseError(err, path)
	}
	return configs, path, nil
}

func describeHostDatabaseError(err error, path string) error {
	switch {
	case errors.Is(err, hoststore.ErrInvalidMasterKey):
		return fmt.Errorf("host database master key mismatch: ensure the sshs master key matches the desktop key (sshs master-key set / SSHS_MASTER_KEY): %s", path)
	case errors.Is(err, hoststore.ErrSchemaTooOld):
		return fmt.Errorf("host database schema is too old for this sshs binary: open the updated SSHS Desktop to migrate %s first", path)
	case errors.Is(err, hoststore.ErrSchemaTooNew):
		return fmt.Errorf("host database schema is newer than this sshs binary: upgrade sshs (%s)", path)
	case errors.Is(err, hoststore.ErrSchemaDirty):
		return fmt.Errorf("host database schema migration is dirty: restore %s from ~/.sshs/backups/ or the original YAML", path)
	case errors.Is(err, hoststore.ErrCorruptDatabase):
		return fmt.Errorf("host database integrity check failed: restore %s from ~/.sshs/backups/ or the original YAML: %v", path, err)
	default:
		return err
	}
}

func configsFromSnapshot(entries []hoststore.TreeEntry, hosts map[string]hoststore.HostRecord) ([]Config, error) {
	configs := make([]Config, 0, len(entries))
	for _, entry := range entries {
		if entry.IsGroup {
			children, err := configsFromSnapshot(entry.Children, hosts)
			if err != nil {
				return nil, err
			}
			if len(children) == 0 {
				// Empty groups are skipped in CLI lists/selectors.
				continue
			}
			configs = append(configs, Config{Name: entry.Name, Icon: entry.Icon, IconColor: entry.IconColor, Children: children})
			continue
		}
		record, ok := hosts[entry.ID]
		if !ok {
			return nil, fmt.Errorf("%w: host %s missing from snapshot", hoststore.ErrCorruptDatabase, entry.ID)
		}
		chain := make([]hoststore.HostRecord, 0, len(entry.JumperChain))
		for _, hop := range entry.JumperChain {
			hopRecord, ok := hosts[hop.HostID]
			if !ok {
				return nil, fmt.Errorf("%w: jumper %s missing from snapshot", hoststore.ErrCorruptDatabase, hop.HostID)
			}
			chain = append(chain, hopRecord)
		}
		configs = append(configs, Config{
			Name:       entry.Name,
			Host:       entry.Host,
			User:       entry.User,
			Port:       entry.Port,
			KeyPath:    entry.KeyPath,
			Passphrase: record.PassphraseEnc,
			Password:   record.PasswordEnc,
			Icon:       entry.Icon,
			IconColor:  entry.IconColor,
			Jumper:     jumperConfigChain(chain),
		})
	}
	return configs, nil
}

func jumperConfigChain(hops []hoststore.HostRecord) *Config {
	var next *Config
	for index := len(hops) - 1; index >= 0; index-- {
		hop := hops[index]
		next = &Config{
			Name:       hop.Name,
			Host:       hop.Host,
			User:       hop.User,
			Port:       hop.Port,
			KeyPath:    hop.KeyPath,
			Passphrase: hop.PassphraseEnc,
			Password:   hop.PasswordEnc,
			Jumper:     next,
		}
	}
	return next
}
