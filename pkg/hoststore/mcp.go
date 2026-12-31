package hoststore

import (
	"context"
	"database/sql"
	"strings"
)

// AddHostOptions configures a path-based MCP host creation.
type AddHostOptions struct {
	ExpectedRevision int64
	GroupPath        string
	CreateParents    bool
	Name             string
	Host             string
	User             string
	Port             int
	KeyPath          string
	PasswordEnc      string
	PassphraseEnc    string
	Tags             []string
	Icon             string
	IconColor        string
	JumperID         string
	JumperRowVersion int64
}

// HostPatch carries optional MCP host updates; nil fields keep existing values.
type HostPatch struct {
	Name             *string
	Host             *string
	User             *string
	Port             *int
	KeyPath          *string
	PasswordEnc      *string
	PassphraseEnc    *string
	Tags             *[]string
	Icon             *string
	IconColor        *string
	GroupPath        *string
	CreateParents    bool
	JumperID         *string
	JumperRowVersion int64
}

// AddHostAtPath creates one host under groupPath, optionally creating missing groups.
func (s *Store) AddHostAtPath(ctx context.Context, options AddHostOptions) (int64, error) {
	result, err := s.addHostAtPath(ctx, options, false)
	return result.Revision, err
}

// AddHostAtPathWithSnapshot is AddHostAtPath plus the committed post-write tree.
func (s *Store) AddHostAtPathWithSnapshot(ctx context.Context, options AddHostOptions) (WriteResult, error) {
	return s.addHostAtPath(ctx, options, true)
}

func (s *Store) addHostAtPath(ctx context.Context, options AddHostOptions, withSnapshot bool) (WriteResult, error) {
	normalized, err := NormalizeHostEdit(HostEdit{
		Name: options.Name, Host: options.Host, User: options.User, Port: options.Port,
		KeyPath: options.KeyPath, PasswordEnc: options.PasswordEnc, PassphraseEnc: options.PassphraseEnc,
		Tags: options.Tags, Icon: options.Icon, IconColor: options.IconColor, JumperID: options.JumperID,
	})
	if err != nil {
		return WriteResult{}, err
	}
	return s.runWrite(ctx, &options.ExpectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		groupID, err := resolveGroupPathTx(ctx, tx, options.GroupPath, options.CreateParents, now)
		if err != nil {
			return err
		}
		if normalized.JumperID != "" && options.JumperRowVersion > 0 {
			if err := verifyHostRowVersion(ctx, tx, normalized.JumperID, options.JumperRowVersion); err != nil {
				return err
			}
		}
		_, err = createHostInTx(ctx, tx, normalized, groupID, now)
		return err
	})
}

// UpdateHostByRowVersion updates one host guarded by its row version instead of
// the global revision; a successful write still increments the global revision.
func (s *Store) UpdateHostByRowVersion(ctx context.Context, hostID string, expectedRowVersion int64, patch HostPatch) (int64, error) {
	result, err := s.updateHostByRowVersion(ctx, hostID, expectedRowVersion, patch, false)
	return result.Revision, err
}

// UpdateHostByRowVersionWithSnapshot is UpdateHostByRowVersion plus the
// committed post-write tree.
func (s *Store) UpdateHostByRowVersionWithSnapshot(ctx context.Context, hostID string, expectedRowVersion int64, patch HostPatch) (WriteResult, error) {
	return s.updateHostByRowVersion(ctx, hostID, expectedRowVersion, patch, true)
}

func (s *Store) updateHostByRowVersion(ctx context.Context, hostID string, expectedRowVersion int64, patch HostPatch, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, nil, withSnapshot, func(tx *sql.Tx, now string) error {
		old, err := hostRecordByID(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if old.RowVersion != expectedRowVersion {
			return ErrRowConflict
		}
		edit := HostEdit{
			ID:            old.ID,
			Name:          old.Name,
			Host:          old.Host,
			User:          old.User,
			Port:          old.Port,
			KeyPath:       old.KeyPath,
			PasswordEnc:   old.PasswordEnc,
			PassphraseEnc: old.PassphraseEnc,
			JumperID:      old.JumperID,
			Tags:          append([]string(nil), old.Tags...),
			Icon:          old.Icon,
			IconColor:     old.IconColor,
		}
		if patch.Name != nil {
			edit.Name = *patch.Name
		}
		if patch.Host != nil {
			edit.Host = *patch.Host
		}
		if patch.User != nil {
			edit.User = *patch.User
		}
		if patch.Port != nil {
			edit.Port = *patch.Port
		}
		if patch.KeyPath != nil {
			edit.KeyPath = *patch.KeyPath
		}
		if patch.PasswordEnc != nil {
			edit.PasswordEnc = *patch.PasswordEnc
		}
		if patch.PassphraseEnc != nil {
			edit.PassphraseEnc = *patch.PassphraseEnc
		}
		if patch.Tags != nil {
			edit.Tags = append([]string(nil), (*patch.Tags)...)
		}
		if patch.Icon != nil {
			edit.Icon = *patch.Icon
		}
		if patch.IconColor != nil {
			edit.IconColor = *patch.IconColor
		}
		if patch.JumperID != nil {
			edit.JumperID = *patch.JumperID
		}
		normalized, err := NormalizeHostEdit(edit)
		if err != nil {
			return err
		}
		groupID := old.GroupID
		if patch.GroupPath != nil {
			groupID, err = resolveGroupPathTx(ctx, tx, *patch.GroupPath, patch.CreateParents, now)
			if err != nil {
				return err
			}
		}
		if patch.JumperID != nil && normalized.JumperID != "" && patch.JumperRowVersion > 0 {
			if err := verifyHostRowVersion(ctx, tx, normalized.JumperID, patch.JumperRowVersion); err != nil {
				return err
			}
		}
		return updateHostInTx(ctx, tx, old, normalized, groupID, now)
	})
}

// DeleteHostByRowVersion deletes one host guarded by its row version.
func (s *Store) DeleteHostByRowVersion(ctx context.Context, hostID string, expectedRowVersion int64) (int64, error) {
	result, err := s.deleteHostByRowVersion(ctx, hostID, expectedRowVersion, false)
	return result.Revision, err
}

// DeleteHostByRowVersionWithSnapshot is DeleteHostByRowVersion plus the
// committed post-write tree.
func (s *Store) DeleteHostByRowVersionWithSnapshot(ctx context.Context, hostID string, expectedRowVersion int64) (WriteResult, error) {
	return s.deleteHostByRowVersion(ctx, hostID, expectedRowVersion, true)
}

func (s *Store) deleteHostByRowVersion(ctx context.Context, hostID string, expectedRowVersion int64, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, nil, withSnapshot, func(tx *sql.Tx, now string) error {
		old, err := hostRecordByID(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if old.RowVersion != expectedRowVersion {
			return ErrRowConflict
		}
		dependents, err := dependentHosts(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if len(dependents) > 0 {
			return &JumperReferencedError{HostID: hostID, Dependents: dependents}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, hostID)
		return mapSQLiteError(err)
	})
}

func verifyHostRowVersion(ctx context.Context, q queryer, hostID string, expectedRowVersion int64) error {
	old, err := hostRecordByID(ctx, q, hostID)
	if err != nil {
		return err
	}
	if old.RowVersion != expectedRowVersion {
		return ErrRowConflict
	}
	return nil
}

// resolveGroupPathTx walks/creates each path segment inside the write transaction.
func resolveGroupPathTx(ctx context.Context, q queryer, path string, createParents bool, now string) (string, error) {
	segments, err := NormalizeGroupPath(path)
	if err != nil {
		return "", err
	}
	parentID := ""
	for _, segment := range segments {
		rows, err := q.QueryContext(ctx, `SELECT id, name FROM groups WHERE COALESCE(parent_id,'') = ?`, parentID)
		if err != nil {
			return "", err
		}
		var matches []string
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err != nil {
				rows.Close()
				return "", err
			}
			if strings.EqualFold(strings.TrimSpace(name), segment) {
				matches = append(matches, id)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", err
		}
		rows.Close()
		if len(matches) > 1 {
			return "", ErrGroupAmbiguous
		}
		if len(matches) == 1 {
			parentID = matches[0]
			continue
		}
		hostRows, err := q.QueryContext(ctx, `SELECT name FROM hosts WHERE COALESCE(group_id,'') = ?`, parentID)
		if err != nil {
			return "", err
		}
		for hostRows.Next() {
			var name string
			if err := hostRows.Scan(&name); err != nil {
				hostRows.Close()
				return "", err
			}
			if strings.EqualFold(strings.TrimSpace(name), segment) {
				hostRows.Close()
				return "", ErrGroupPathConflict
			}
		}
		if err := hostRows.Err(); err != nil {
			hostRows.Close()
			return "", err
		}
		hostRows.Close()
		if !createParents {
			return "", ErrGroupNotFound
		}
		depth, err := groupDepthForNewChild(ctx, q, parentID)
		if err != nil {
			return "", err
		}
		if depth > MaxGroupDepth {
			return "", ErrGroupDepth
		}
		sortOrder, err := nextGroupSortOrder(ctx, q, parentID)
		if err != nil {
			return "", err
		}
		newID := newUUIDv7()
		if _, err := q.ExecContext(ctx, `INSERT INTO groups(id, parent_id, name, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
			newID, nullableString(parentID), segment, sortOrder, now, now); err != nil {
			return "", mapSQLiteError(err)
		}
		parentID = newID
	}
	return parentID, nil
}
