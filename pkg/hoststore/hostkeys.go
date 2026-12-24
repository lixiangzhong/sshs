package hoststore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyStatus is the trust decision for a presented host public key.
type HostKeyStatus int

const (
	// HostKeyUnknown means no trusted key exists for the host/address.
	HostKeyUnknown HostKeyStatus = iota
	// HostKeyMatched means a stored key matches the presented key.
	HostKeyMatched
	// HostKeyMismatch means stored keys exist but none matches.
	HostKeyMismatch
)

// HostKey is one trusted public key row bound to a host entry.
type HostKey struct {
	HostID      string
	KeyType     string
	PublicKey   string
	Fingerprint string
}

// HostKeyCheckResult reports the check verdict and stored keys on mismatch.
type HostKeyCheckResult struct {
	Status HostKeyStatus
	Stored []HostKey
}

type normalizedHostKey struct {
	keyType     string
	publicKey   string
	fingerprint string
}

func normalizeHostKey(keyType, publicKeyBase64, fingerprint string) (normalizedHostKey, error) {
	var result normalizedHostKey
	decoded, err := base64.StdEncoding.DecodeString(publicKeyBase64)
	if err != nil {
		return result, errors.New("主机公钥不是有效的 base64")
	}
	key, err := ssh.ParsePublicKey(decoded)
	if err != nil {
		return result, errors.New("主机公钥格式无效")
	}
	if key.Type() != keyType {
		return result, errors.New("主机公钥类型与 key_type 不一致")
	}
	computed := ssh.FingerprintSHA256(key)
	if fingerprint != "" && fingerprint != computed {
		return result, errors.New("主机公钥指纹与公钥不一致")
	}
	return normalizedHostKey{
		keyType:     key.Type(),
		publicKey:   base64.StdEncoding.EncodeToString(key.Marshal()),
		fingerprint: computed,
	}, nil
}

func validateStoredHostKey(record HostKey) error {
	normalized, err := normalizeHostKey(record.KeyType, record.PublicKey, record.Fingerprint)
	if err != nil {
		return ErrHostKeyCorrupt
	}
	if normalized.keyType != record.KeyType || normalized.publicKey != record.PublicKey || normalized.fingerprint != record.Fingerprint {
		return ErrHostKeyCorrupt
	}
	return nil
}

func checkHostKeyRows(presented normalizedHostKey, rows []HostKey) (HostKeyCheckResult, error) {
	if len(rows) == 0 {
		return HostKeyCheckResult{Status: HostKeyUnknown}, nil
	}
	matched := false
	for index := range rows {
		if err := validateStoredHostKey(rows[index]); err != nil {
			return HostKeyCheckResult{}, err
		}
		if rows[index].KeyType == presented.keyType && rows[index].PublicKey == presented.publicKey {
			matched = true
		}
	}
	if matched {
		return HostKeyCheckResult{Status: HostKeyMatched}, nil
	}
	return HostKeyCheckResult{Status: HostKeyMismatch, Stored: rows}, nil
}

// CheckHostKey verifies a presented public key against all rows stored for hostID.
func (s *Store) CheckHostKey(ctx context.Context, hostID, keyType, publicKeyBase64, fingerprint string) (HostKeyCheckResult, error) {
	if err := ctx.Err(); err != nil {
		return HostKeyCheckResult{}, err
	}
	presented, err := normalizeHostKey(keyType, publicKeyBase64, fingerprint)
	if err != nil {
		return HostKeyCheckResult{}, err
	}
	rows, err := s.hostKeyRows(ctx, hostID)
	if err != nil {
		return HostKeyCheckResult{}, err
	}
	return checkHostKeyRows(presented, rows)
}

// CheckHostKeyByAddress verifies a presented key against keys of all hosts at
// host:effectivePort; it exists for unsaved draft test-connection probes.
func (s *Store) CheckHostKeyByAddress(ctx context.Context, host string, effectivePort int, keyType, publicKeyBase64, fingerprint string) (HostKeyCheckResult, error) {
	if err := ctx.Err(); err != nil {
		return HostKeyCheckResult{}, err
	}
	presented, err := normalizeHostKey(keyType, publicKeyBase64, fingerprint)
	if err != nil {
		return HostKeyCheckResult{}, err
	}
	if effectivePort <= 0 {
		effectivePort = defaultPort
	}
	if effectivePort > maxPort {
		return HostKeyCheckResult{}, errors.New("端口超出范围")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT k.host_id, k.key_type, k.public_key, k.fingerprint
		FROM hosts h JOIN host_keys k ON k.host_id = h.id
		WHERE h.host = ? AND (CASE WHEN h.port <= 0 THEN 22 ELSE h.port END) = ?
		ORDER BY h.id, k.key_type, k.public_key`, host, effectivePort)
	if err != nil {
		return HostKeyCheckResult{}, err
	}
	defer rows.Close()
	var stored []HostKey
	for rows.Next() {
		var record HostKey
		if err := rows.Scan(&record.HostID, &record.KeyType, &record.PublicKey, &record.Fingerprint); err != nil {
			return HostKeyCheckResult{}, err
		}
		stored = append(stored, record)
	}
	if err := rows.Err(); err != nil {
		return HostKeyCheckResult{}, err
	}
	return checkHostKeyRows(presented, stored)
}

func (s *Store) hostKeyRows(ctx context.Context, hostID string) ([]HostKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, key_type, public_key, fingerprint FROM host_keys WHERE host_id = ? ORDER BY key_type, public_key`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stored []HostKey
	for rows.Next() {
		var record HostKey
		if err := rows.Scan(&record.HostID, &record.KeyType, &record.PublicKey, &record.Fingerprint); err != nil {
			return nil, err
		}
		stored = append(stored, record)
	}
	return stored, rows.Err()
}

// TrustHostKey records the first key for hostID; identical retries are
// idempotent while a different existing key returns ErrHostKeyChanged.
func (s *Store) TrustHostKey(ctx context.Context, hostID, keyType, publicKeyBase64, fingerprint string) error {
	if s.readOnly {
		return ErrReadOnly
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	presented, err := normalizeHostKey(keyType, publicKeyBase64, fingerprint)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapSQLiteError(err)
	}
	defer tx.Rollback()
	if err := ensureHostExists(ctx, tx, hostID); err != nil {
		return err
	}
	existing, err := hostKeyRowsWith(ctx, tx, hostID)
	if err != nil {
		return err
	}
	result, err := checkHostKeyRows(presented, existing)
	if err != nil {
		return err
	}
	if result.Status == HostKeyMatched {
		return nil
	}
	if len(existing) > 0 {
		return ErrHostKeyChanged
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_keys(host_id, key_type, public_key, fingerprint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		hostID, presented.keyType, presented.publicKey, presented.fingerprint, now, now); err != nil {
		return mapSQLiteError(err)
	}
	if err := tx.Commit(); err != nil {
		return mapSQLiteError(err)
	}
	return nil
}

// ReplaceHostKey replaces all trusted keys for hostID with the presented key.
func (s *Store) ReplaceHostKey(ctx context.Context, hostID, keyType, publicKeyBase64, fingerprint string) error {
	if s.readOnly {
		return ErrReadOnly
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	presented, err := normalizeHostKey(keyType, publicKeyBase64, fingerprint)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapSQLiteError(err)
	}
	defer tx.Rollback()
	if err := ensureHostExists(ctx, tx, hostID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_keys WHERE host_id = ?`, hostID); err != nil {
		return mapSQLiteError(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_keys(host_id, key_type, public_key, fingerprint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		hostID, presented.keyType, presented.publicKey, presented.fingerprint, now, now); err != nil {
		return mapSQLiteError(err)
	}
	if err := tx.Commit(); err != nil {
		return mapSQLiteError(err)
	}
	return nil
}

func hostKeyRowsWith(ctx context.Context, q queryer, hostID string) ([]HostKey, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, key_type, public_key, fingerprint FROM host_keys WHERE host_id = ? ORDER BY key_type, public_key`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stored []HostKey
	for rows.Next() {
		var record HostKey
		if err := rows.Scan(&record.HostID, &record.KeyType, &record.PublicKey, &record.Fingerprint); err != nil {
			return nil, err
		}
		stored = append(stored, record)
	}
	return stored, rows.Err()
}

var _ = sql.ErrNoRows
