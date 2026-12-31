package hoststore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"
)

// SecretCodec encrypts/decrypts stored credential strings during YAML imports.
type SecretCodec interface {
	Encrypt(plain string) (string, error)
	Decrypt(stored string) (string, error)
}

// ImportedFrom records the source of the most recent YAML import.
type ImportedFrom struct {
	Path          string `json:"path"`
	CanonicalPath string `json:"canonicalPath"`
	SHA256        string `json:"sha256"`
	ImportedAt    string `json:"importedAt"`
}

// ImportNode is one node of the legacy YAML host tree.
type ImportNode struct {
	IsGroup    bool
	Name       string
	Host       string
	User       string
	Port       int
	KeyPath    string
	Password   string
	Passphrase string
	Tags       []string
	Icon       string
	IconColor  string
	Children   []ImportNode
	Jumper     *ImportNode
}

// ImportPayload is a parsed legacy YAML tree plus the codec used for secrets.
type ImportPayload struct {
	Nodes []ImportNode
	Codec SecretCodec
}

type validationCodec struct{}

func (validationCodec) Encrypt(value string) (string, error) { return value, nil }
func (validationCodec) Decrypt(value string) (string, error) { return value, nil }

// ValidateImport checks node names, hosts, ports, tags and jumper chains without
// writing anything. Credentials are checked later with the real master codec.
func ValidateImport(payload ImportPayload) error {
	payload.Codec = validationCodec{}
	_, err := prepareImport(payload, nil)
	return err
}

// ReplaceOptions describes a whole-database replacement import.
type ReplaceOptions struct {
	ExpectedRevision  int64
	Import            ImportPayload
	ImportedFrom      *ImportedFrom
	HostKeysByAddress map[string][]HostKeyRecord
}

// HostKeyRecord is the legacy name for one host_keys row used by import maps.
type HostKeyRecord = HostKey

// NormalizeHostAddress returns the OpenSSH normalized address for host:port.
func NormalizeHostAddress(host string, port int) string {
	if port <= 0 {
		port = DefaultPort
	}
	return knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
}

type preparedGroup struct {
	ID        string
	ParentID  string
	Name      string
	Icon      string
	IconColor string
	SortOrder int64
}

type preparedHost struct {
	ID            string
	GroupID       string
	Name          string
	Host          string
	User          string
	Port          int
	KeyPath       string
	PasswordEnc   string
	PassphraseEnc string
	JumperID      string
	Icon          string
	IconColor     string
	SortOrder     int64
	RowVersion    int64
	Tags          []string
}

type preparedHostKey struct {
	HostID      string
	KeyType     string
	PublicKey   string
	Fingerprint string
}

type preparedImport struct {
	Groups   []preparedGroup
	Hosts    []preparedHost
	HostKeys []preparedHostKey
}

type importHostSeed struct {
	name            string
	host            string
	user            string
	port            int
	keyPath         string
	passwordPlain   string
	passwordEnc     string
	passphrasePlain string
	passphraseEnc   string
	tags            []string
	icon            string
	iconColor       string
}

type pendingChain struct {
	hostIndex int
	jumper    *ImportNode
}

type importBuilder struct {
	prepared     *preparedImport
	states       []hostSeedMatch
	pending      []pendingChain
	rootHostNext int64
}

func prepareImport(payload ImportPayload, hostKeysByAddress map[string][]HostKeyRecord) (*preparedImport, error) {
	builder := &importBuilder{prepared: &preparedImport{}, rootHostNext: 0}
	if err := builder.walk(payload.Nodes, "", 0, payload.Codec); err != nil {
		return nil, err
	}
	builder.rootHostNext = 0
	for _, host := range builder.prepared.Hosts {
		if host.GroupID == "" {
			builder.rootHostNext++
		}
	}
	for _, pending := range builder.pending {
		prevID := ""
		for hop := pending.jumper; hop != nil; hop = hop.Jumper {
			seed, err := prepareImportHost(*hop, payload.Codec, false)
			if err != nil {
				return nil, err
			}
			if match := findHostSeedMatch(builder.states, seed, prevID, builder.prepared.Hosts[pending.hostIndex].ID); match >= 0 {
				prevID = builder.states[match].ID
				continue
			}
			newID := newUUIDv7()
			sortOrder := builder.rootHostNext
			builder.rootHostNext++
			builder.prepared.Hosts = append(builder.prepared.Hosts, preparedHost{
				ID:            newID,
				Name:          seed.name,
				Host:          seed.host,
				User:          seed.user,
				Port:          seed.port,
				KeyPath:       seed.keyPath,
				PasswordEnc:   seed.passwordEnc,
				PassphraseEnc: seed.passphraseEnc,
				JumperID:      prevID,
				Icon:          seed.icon,
				IconColor:     seed.iconColor,
				SortOrder:     sortOrder,
				RowVersion:    1,
			})
			builder.states = append(builder.states, hostSeedMatch{
				ID:              newID,
				JumperID:        prevID,
				Name:            seed.name,
				Host:            seed.host,
				User:            seed.user,
				Port:            seed.port,
				KeyPath:         seed.keyPath,
				PasswordPlain:   seed.passwordPlain,
				PassphrasePlain: seed.passphrasePlain,
			})
			prevID = newID
		}
		builder.prepared.Hosts[pending.hostIndex].JumperID = prevID
		builder.states[pending.hostIndex].JumperID = prevID
	}
	if err := builder.validateGraph(); err != nil {
		return nil, err
	}
	if err := builder.attachHostKeys(hostKeysByAddress); err != nil {
		return nil, err
	}
	return builder.prepared, nil
}

func (b *importBuilder) walk(nodes []ImportNode, groupID string, depth int, codec SecretCodec) error {
	if depth > MaxGroupDepth {
		return ErrGroupDepth
	}
	var groupOrder, hostOrder int64
	for index := range nodes {
		node := nodes[index]
		if node.IsGroup {
			groupName, err := normalizeGroupName(node.Name)
			if err != nil {
				return err
			}
			icon, err := NormalizeIcon(node.Icon)
			if err != nil {
				return err
			}
			iconColor, err := NormalizeIconColor(node.IconColor)
			if err != nil {
				return err
			}
			newGroupID := newUUIDv7()
			b.prepared.Groups = append(b.prepared.Groups, preparedGroup{
				ID:        newGroupID,
				ParentID:  groupID,
				Name:      groupName,
				Icon:      icon,
				IconColor: iconColor,
				SortOrder: groupOrder,
			})
			groupOrder++
			if err := b.walk(node.Children, newGroupID, depth+1, codec); err != nil {
				return err
			}
			continue
		}
		seed, err := prepareImportHost(node, codec, true)
		if err != nil {
			return err
		}
		hostID := newUUIDv7()
		b.prepared.Hosts = append(b.prepared.Hosts, preparedHost{
			ID:            hostID,
			GroupID:       groupID,
			Name:          seed.name,
			Host:          seed.host,
			User:          seed.user,
			Port:          seed.port,
			KeyPath:       seed.keyPath,
			PasswordEnc:   seed.passwordEnc,
			PassphraseEnc: seed.passphraseEnc,
			Icon:          seed.icon,
			IconColor:     seed.iconColor,
			SortOrder:     hostOrder,
			RowVersion:    1,
			Tags:          seed.tags,
		})
		b.states = append(b.states, hostSeedMatch{
			ID:              hostID,
			Name:            seed.name,
			Host:            seed.host,
			User:            seed.user,
			Port:            seed.port,
			KeyPath:         seed.keyPath,
			PasswordPlain:   seed.passwordPlain,
			PassphrasePlain: seed.passphrasePlain,
		})
		if node.Jumper != nil {
			hop := *node.Jumper
			b.pending = append(b.pending, pendingChain{hostIndex: len(b.prepared.Hosts) - 1, jumper: &hop})
		}
		hostOrder++
	}
	return nil
}

func prepareImportHost(node ImportNode, codec SecretCodec, includeTags bool) (importHostSeed, error) {
	tags := []string(nil)
	if includeTags {
		tags = node.Tags
	}
	normalized, err := NormalizeHostEdit(HostEdit{
		Name:      node.Name,
		Host:      node.Host,
		User:      node.User,
		Port:      node.Port,
		KeyPath:   node.KeyPath,
		Tags:      tags,
		Icon:      node.Icon,
		IconColor: node.IconColor,
	})
	if err != nil {
		return importHostSeed{}, err
	}
	seed := importHostSeed{
		name:      normalized.Name,
		host:      normalized.Host,
		user:      normalized.User,
		port:      normalized.Port,
		keyPath:   normalized.KeyPath,
		tags:      normalized.Tags,
		icon:      normalized.Icon,
		iconColor: normalized.IconColor,
	}
	passwordPlain, passwordEnc, err := sealImportSecret(codec, node.Password)
	if err != nil {
		return seed, err
	}
	passphrasePlain, passphraseEnc, err := sealImportSecret(codec, node.Passphrase)
	if err != nil {
		return seed, err
	}
	seed.passwordPlain, seed.passwordEnc = passwordPlain, passwordEnc
	seed.passphrasePlain, seed.passphraseEnc = passphrasePlain, passphraseEnc
	return seed, nil
}

func sealImportSecret(codec SecretCodec, raw string) (plain, encrypted string, err error) {
	if raw == "" {
		return "", "", nil
	}
	if codec == nil {
		return "", "", errors.New("导入凭据需要主密钥编解码器")
	}
	plain, err = codec.Decrypt(raw)
	if err != nil {
		return "", "", fmt.Errorf("解密导入凭据失败: %w", err)
	}
	if plain == "" {
		return "", "", nil
	}
	encrypted, err = codec.Encrypt(plain)
	if err != nil {
		return "", "", fmt.Errorf("加密导入凭据失败: %w", err)
	}
	return plain, encrypted, nil
}

func (b *importBuilder) validateGraph() error {
	jumpers := make(map[string]string, len(b.prepared.Hosts))
	for _, host := range b.prepared.Hosts {
		jumpers[host.ID] = host.JumperID
	}
	for start := range jumpers {
		seen := map[string]bool{start: true}
		current := start
		hops := 0
		for {
			next := jumpers[current]
			if next == "" {
				break
			}
			if _, ok := jumpers[next]; !ok {
				return ErrCorruptDatabase
			}
			if seen[next] {
				return ErrJumperCycle
			}
			seen[next] = true
			hops++
			if hops > MaxJumperDepth {
				return ErrJumperDepth
			}
			current = next
		}
	}
	return nil
}

func (b *importBuilder) attachHostKeys(hostKeysByAddress map[string][]HostKeyRecord) error {
	if len(hostKeysByAddress) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	for _, host := range b.prepared.Hosts {
		address := NormalizeHostAddress(host.Host, host.Port)
		for _, record := range hostKeysByAddress[address] {
			normalized, err := normalizeHostKey(record.KeyType, record.PublicKey, record.Fingerprint)
			if err != nil {
				return fmt.Errorf("迁移主机密钥记录无效: %w", err)
			}
			key := host.ID + "\x00" + normalized.keyType + "\x00" + normalized.publicKey
			if seen[key] {
				continue
			}
			seen[key] = true
			b.prepared.HostKeys = append(b.prepared.HostKeys, preparedHostKey{
				HostID:      host.ID,
				KeyType:     normalized.keyType,
				PublicKey:   normalized.publicKey,
				Fingerprint: normalized.fingerprint,
			})
		}
	}
	return nil
}

// ReplaceAll replaces the whole host tree, host keys and instance identity in
// one transaction; callers must back up the database before invoking it.
func (s *Store) ReplaceAll(ctx context.Context, options ReplaceOptions) (int64, error) {
	result, err := s.replaceAll(ctx, options, false)
	return result.Revision, err
}

// ReplaceAllWithSnapshot is ReplaceAll plus the committed post-write tree.
func (s *Store) ReplaceAllWithSnapshot(ctx context.Context, options ReplaceOptions) (WriteResult, error) {
	return s.replaceAll(ctx, options, true)
}

func (s *Store) replaceAll(ctx context.Context, options ReplaceOptions, withSnapshot bool) (WriteResult, error) {
	prepared, err := prepareImport(options.Import, options.HostKeysByAddress)
	if err != nil {
		return WriteResult{}, err
	}
	return s.runWrite(ctx, &options.ExpectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_tags`); err != nil {
			return mapSQLiteError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_keys`); err != nil {
			return mapSQLiteError(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET jumper_id = NULL`); err != nil {
			return mapSQLiteError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM hosts`); err != nil {
			return mapSQLiteError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM groups`); err != nil {
			return mapSQLiteError(err)
		}
		if err := insertPreparedImport(ctx, tx, prepared, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE store_meta SET value = ? WHERE key = ?`, newUUIDv7(), instanceKey); err != nil {
			return mapSQLiteError(err)
		}
		if err := setImportedFrom(ctx, tx, options.ImportedFrom); err != nil {
			return err
		}
		return nil
	})
}

func insertPreparedImport(ctx context.Context, q queryer, prepared *preparedImport, now string) error {
	for _, group := range prepared.Groups {
		if _, err := q.ExecContext(ctx, `INSERT INTO groups(id, parent_id, name, icon, icon_color, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			group.ID, nullableString(group.ParentID), group.Name, group.Icon, group.IconColor, group.SortOrder, now, now); err != nil {
			return mapSQLiteError(err)
		}
	}
	for _, host := range prepared.Hosts {
		if _, err := q.ExecContext(ctx, `INSERT INTO hosts(id, group_id, name, host, user, port, keypath, password_enc, passphrase_enc, jumper_id, icon, icon_color, sort_order, row_version, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)`,
			host.ID, nullableString(host.GroupID), host.Name, host.Host, host.User, host.Port, host.KeyPath,
			host.PasswordEnc, host.PassphraseEnc, host.Icon, host.IconColor, host.SortOrder, host.RowVersion, now, now); err != nil {
			return mapSQLiteError(err)
		}
		for position, tag := range host.Tags {
			if _, err := q.ExecContext(ctx, `INSERT INTO host_tags(host_id, tag, position) VALUES (?, ?, ?)`, host.ID, tag, position); err != nil {
				return mapSQLiteError(err)
			}
		}
	}
	for _, host := range prepared.Hosts {
		if host.JumperID == "" {
			continue
		}
		if _, err := q.ExecContext(ctx, `UPDATE hosts SET jumper_id = ? WHERE id = ?`, host.JumperID, host.ID); err != nil {
			return mapSQLiteError(err)
		}
	}
	for _, record := range prepared.HostKeys {
		if _, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO host_keys(host_id, key_type, public_key, fingerprint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
			record.HostID, record.KeyType, record.PublicKey, record.Fingerprint, now, now); err != nil {
			return mapSQLiteError(err)
		}
	}
	return nil
}

func setImportedFrom(ctx context.Context, q queryer, meta *ImportedFrom) error {
	if meta == nil {
		_, err := q.ExecContext(ctx, `DELETE FROM store_meta WHERE key = ?`, "imported_from")
		return err
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `INSERT INTO store_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, "imported_from", string(data))
	return err
}

// timestampNow is kept for tests that need the same RFC3339 format.
func timestampNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }
