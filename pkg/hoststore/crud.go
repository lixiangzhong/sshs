package hoststore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"slices"
)

// UpsertGroup creates or updates one group under global revision protection.
func (s *Store) UpsertGroup(ctx context.Context, expectedRevision int64, edit GroupEdit) (int64, error) {
	result, err := s.upsertGroup(ctx, expectedRevision, edit, false)
	return result.Revision, err
}

// UpsertGroupWithSnapshot is UpsertGroup plus the committed post-write tree.
func (s *Store) UpsertGroupWithSnapshot(ctx context.Context, expectedRevision int64, edit GroupEdit) (WriteResult, error) {
	return s.upsertGroup(ctx, expectedRevision, edit, true)
}

func (s *Store) upsertGroup(ctx context.Context, expectedRevision int64, edit GroupEdit, withSnapshot bool) (WriteResult, error) {
	name, err := normalizeGroupName(edit.Name)
	if err != nil {
		return WriteResult{}, err
	}
	icon, err := NormalizeIcon(edit.Icon)
	if err != nil {
		return WriteResult{}, err
	}
	iconColor, err := NormalizeIconColor(edit.IconColor)
	if err != nil {
		return WriteResult{}, err
	}
	edit.Name = name
	edit.Icon = icon
	edit.IconColor = iconColor
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if edit.ID == "" {
			parentID := edit.ParentID
			if err := ensureGroupExists(ctx, tx, parentID); err != nil {
				return err
			}
			depth, err := groupDepthForNewChild(ctx, tx, parentID)
			if err != nil {
				return err
			}
			if depth > MaxGroupDepth {
				return ErrGroupDepth
			}
			sortOrder, err := nextGroupSortOrder(ctx, tx, parentID)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO groups(id, parent_id, name, icon, icon_color, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				newUUIDv7(), nullableString(parentID), edit.Name, edit.Icon, edit.IconColor, sortOrder, now, now)
			return mapSQLiteError(err)
		}
		old, err := groupByID(ctx, tx, edit.ID)
		if err != nil {
			return err
		}
		if edit.ParentID == old.ParentID {
			_, err = tx.ExecContext(ctx, `UPDATE groups SET name = ?, icon = ?, icon_color = ?, updated_at = ? WHERE id = ?`, edit.Name, edit.Icon, edit.IconColor, now, edit.ID)
			return mapSQLiteError(err)
		}
		if err := validateGroupMove(ctx, tx, edit.ID, edit.ParentID); err != nil {
			return err
		}
		sortOrder, err := nextGroupSortOrder(ctx, tx, edit.ParentID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE groups SET parent_id = ?, name = ?, icon = ?, icon_color = ?, sort_order = ?, updated_at = ? WHERE id = ?`,
			nullableString(edit.ParentID), edit.Name, edit.Icon, edit.IconColor, sortOrder, now, edit.ID); err != nil {
			return mapSQLiteError(err)
		}
		if err := renumberGroups(ctx, tx, edit.ParentID, now); err != nil {
			return err
		}
		return renumberGroups(ctx, tx, old.ParentID, now)
	})
}

// UpsertHost creates or replaces one host row under global revision protection.
// HostEdit is the full desired state: an empty JumperID clears the jumper.
func (s *Store) UpsertHost(ctx context.Context, expectedRevision int64, edit HostEdit) (int64, error) {
	result, err := s.upsertHost(ctx, expectedRevision, edit, false)
	return result.Revision, err
}

// UpsertHostWithSnapshot is UpsertHost plus the committed post-write tree.
func (s *Store) UpsertHostWithSnapshot(ctx context.Context, expectedRevision int64, edit HostEdit) (WriteResult, error) {
	return s.upsertHost(ctx, expectedRevision, edit, true)
}

func (s *Store) upsertHost(ctx context.Context, expectedRevision int64, edit HostEdit, withSnapshot bool) (WriteResult, error) {
	normalized, err := NormalizeHostEdit(edit)
	if err != nil {
		return WriteResult{}, err
	}
	edit = normalized
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if edit.ID == "" {
			_, err := createHostInTx(ctx, tx, edit, edit.GroupID, now)
			return err
		}
		old, err := hostRecordByID(ctx, tx, edit.ID)
		if err != nil {
			return err
		}
		return updateHostInTx(ctx, tx, old, edit, edit.GroupID, now)
	})
}

// createHostInTx inserts one normalized host row into groupID and returns its ID.
func createHostInTx(ctx context.Context, tx *sql.Tx, edit HostEdit, groupID, now string) (string, error) {
	if err := ensureGroupExists(ctx, tx, groupID); err != nil {
		return "", err
	}
	if edit.JumperID != "" {
		if err := ensureHostExists(ctx, tx, edit.JumperID); err != nil {
			return "", err
		}
	}
	sortOrder, err := nextHostSortOrder(ctx, tx, groupID, "")
	if err != nil {
		return "", err
	}
	newID := newUUIDv7()
	_, err = tx.ExecContext(ctx, `INSERT INTO hosts(id, group_id, name, host, user, port, keypath, password_enc, passphrase_enc, jumper_id, icon, icon_color, sort_order, row_version, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		newID, nullableString(groupID), edit.Name, edit.Host, edit.User, edit.Port, edit.KeyPath,
		edit.PasswordEnc, edit.PassphraseEnc, nullableString(edit.JumperID), edit.Icon, edit.IconColor, sortOrder, now, now)
	if err != nil {
		return "", mapSQLiteError(err)
	}
	if err := replaceTags(ctx, tx, newID, edit.Tags); err != nil {
		return "", err
	}
	if err := validateJumperGraph(ctx, tx); err != nil {
		return "", err
	}
	return newID, nil
}

// updateHostInTx replaces one normalized host row and cascades row versions.
func updateHostInTx(ctx context.Context, tx *sql.Tx, old HostRecord, edit HostEdit, groupID, now string) error {
	if err := ensureGroupExists(ctx, tx, groupID); err != nil {
		return err
	}
	if edit.JumperID == edit.ID {
		return ErrJumperCycle
	}
	if edit.JumperID != "" {
		if err := ensureHostExists(ctx, tx, edit.JumperID); err != nil {
			return err
		}
	}
	groupChanged := groupID != old.GroupID
	sortOrder := old.SortOrder
	var err error
	if groupChanged {
		sortOrder, err = nextHostSortOrder(ctx, tx, groupID, edit.ID)
		if err != nil {
			return err
		}
	}
	connectionChanged := old.Host != edit.Host || old.User != edit.User || old.Port != edit.Port ||
		old.KeyPath != edit.KeyPath || old.PasswordEnc != edit.PasswordEnc ||
		old.PassphraseEnc != edit.PassphraseEnc || old.JumperID != edit.JumperID
	_, err = tx.ExecContext(ctx, `UPDATE hosts SET group_id = ?, name = ?, host = ?, user = ?, port = ?, keypath = ?,
		password_enc = ?, passphrase_enc = ?, jumper_id = ?, icon = ?, icon_color = ?, sort_order = ?, row_version = row_version + 1, updated_at = ?
		WHERE id = ?`,
		nullableString(groupID), edit.Name, edit.Host, edit.User, edit.Port, edit.KeyPath,
		edit.PasswordEnc, edit.PassphraseEnc, nullableString(edit.JumperID), edit.Icon, edit.IconColor, sortOrder, now, edit.ID)
	if err != nil {
		return mapSQLiteError(err)
	}
	if err := replaceTags(ctx, tx, edit.ID, edit.Tags); err != nil {
		return err
	}
	if groupChanged {
		if err := renumberHosts(ctx, tx, groupID, now); err != nil {
			return err
		}
		if err := renumberHosts(ctx, tx, old.GroupID, now); err != nil {
			return err
		}
	}
	if connectionChanged {
		if err := bumpJumperDependents(ctx, tx, edit.ID, now); err != nil {
			return err
		}
	}
	return validateJumperGraph(ctx, tx)
}

// DeleteHost deletes one host under global revision protection unless referenced as a jumper.
func (s *Store) DeleteHost(ctx context.Context, expectedRevision int64, hostID string) (int64, error) {
	result, err := s.deleteHost(ctx, expectedRevision, hostID, false)
	return result.Revision, err
}

// DeleteHostWithSnapshot is DeleteHost plus the committed post-write tree.
func (s *Store) DeleteHostWithSnapshot(ctx context.Context, expectedRevision int64, hostID string) (WriteResult, error) {
	return s.deleteHost(ctx, expectedRevision, hostID, true)
}

func (s *Store) deleteHost(ctx context.Context, expectedRevision int64, hostID string, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if err := ensureHostExists(ctx, tx, hostID); err != nil {
			return err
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

// DeleteGroup deletes a group subtree under global revision protection.
func (s *Store) DeleteGroup(ctx context.Context, expectedRevision int64, groupID string) (int64, error) {
	result, err := s.deleteGroup(ctx, expectedRevision, groupID, false)
	return result.Revision, err
}

// DeleteGroupWithSnapshot is DeleteGroup plus the committed post-write tree.
func (s *Store) DeleteGroupWithSnapshot(ctx context.Context, expectedRevision int64, groupID string) (WriteResult, error) {
	return s.deleteGroup(ctx, expectedRevision, groupID, true)
}

func (s *Store) deleteGroup(ctx context.Context, expectedRevision int64, groupID string, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		groups, err := groupSubtree(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if len(groups) == 0 {
			return ErrNotFound
		}
		subtreeGroupSet := make(map[string]bool, len(groups))
		for _, id := range groups {
			subtreeGroupSet[id] = true
		}
		hostIDs, err := hostsInGroups(ctx, tx, groups)
		if err != nil {
			return err
		}
		subtreeHostSet := make(map[string]bool, len(hostIDs))
		for _, id := range hostIDs {
			subtreeHostSet[id] = true
		}
		allHosts, err := loadAllHostJumperRefs(ctx, tx)
		if err != nil {
			return err
		}
		dependents := externalDependents(allHosts, subtreeGroupSet, subtreeHostSet)
		if len(dependents) > 0 {
			return &JumperReferencedError{HostID: groupID, Dependents: dependents}
		}
		for _, hostID := range hostIDs {
			if _, err := tx.ExecContext(ctx, `UPDATE hosts SET jumper_id = NULL, updated_at = ? WHERE id = ?`, now, hostID); err != nil {
				return mapSQLiteError(err)
			}
		}
		for _, hostID := range hostIDs {
			if _, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, hostID); err != nil {
				return mapSQLiteError(err)
			}
		}
		// groupSubtree returns deepest groups first so foreign keys never point at a missing parent.
		for _, groupID := range groups {
			if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, groupID); err != nil {
				return mapSQLiteError(err)
			}
		}
		return nil
	})
}

// ReorderHost moves one host within or across groups (same-type index).
func (s *Store) ReorderHost(ctx context.Context, expectedRevision int64, groupID, hostID string, index int) (int64, error) {
	result, err := s.reorderHost(ctx, expectedRevision, groupID, hostID, index, false)
	return result.Revision, err
}

// ReorderHostWithSnapshot is ReorderHost plus the committed post-write tree.
func (s *Store) ReorderHostWithSnapshot(ctx context.Context, expectedRevision int64, groupID, hostID string, index int) (WriteResult, error) {
	return s.reorderHost(ctx, expectedRevision, groupID, hostID, index, true)
}

func (s *Store) reorderHost(ctx context.Context, expectedRevision int64, groupID, hostID string, index int, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if err := ensureGroupExists(ctx, tx, groupID); err != nil {
			return err
		}
		host, err := hostRecordByID(ctx, tx, hostID)
		if err != nil {
			return err
		}
		destination, err := hostIDsInGroup(ctx, tx, groupID, hostID)
		if err != nil {
			return err
		}
		if index < 0 || index > len(destination) {
			return fmt.Errorf("排序索引超出范围: %d", index)
		}
		destination = slices.Insert(slices.Clone(destination), index, hostID)
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET group_id = ?, sort_order = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?`,
			nullableString(groupID), index, now, hostID); err != nil {
			return mapSQLiteError(err)
		}
		for position, id := range destination {
			if id == hostID {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE hosts SET sort_order = ? WHERE id = ?`, position, id); err != nil {
				return mapSQLiteError(err)
			}
		}
		if host.GroupID != groupID {
			if err := renumberHosts(ctx, tx, host.GroupID, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReorderGroup moves one group within or across parents (same-type index).
func (s *Store) ReorderGroup(ctx context.Context, expectedRevision int64, parentID, groupID string, index int) (int64, error) {
	result, err := s.reorderGroup(ctx, expectedRevision, parentID, groupID, index, false)
	return result.Revision, err
}

// ReorderGroupWithSnapshot is ReorderGroup plus the committed post-write tree.
func (s *Store) ReorderGroupWithSnapshot(ctx context.Context, expectedRevision int64, parentID, groupID string, index int) (WriteResult, error) {
	return s.reorderGroup(ctx, expectedRevision, parentID, groupID, index, true)
}

func (s *Store) reorderGroup(ctx context.Context, expectedRevision int64, parentID, groupID string, index int, withSnapshot bool) (WriteResult, error) {
	return s.runWrite(ctx, &expectedRevision, withSnapshot, func(tx *sql.Tx, now string) error {
		if err := ensureGroupExists(ctx, tx, parentID); err != nil {
			return err
		}
		old, err := groupByID(ctx, tx, groupID)
		if err != nil {
			return err
		}
		if err := validateGroupMove(ctx, tx, groupID, parentID); err != nil {
			return err
		}
		destination, err := groupIDsUnderParent(ctx, tx, parentID, groupID)
		if err != nil {
			return err
		}
		if index < 0 || index > len(destination) {
			return fmt.Errorf("排序索引超出范围: %d", index)
		}
		destination = slices.Insert(slices.Clone(destination), index, groupID)
		if _, err := tx.ExecContext(ctx, `UPDATE groups SET parent_id = ?, sort_order = ?, updated_at = ? WHERE id = ?`,
			nullableString(parentID), index, now, groupID); err != nil {
			return mapSQLiteError(err)
		}
		for position, id := range destination {
			if id == groupID {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE groups SET sort_order = ? WHERE id = ?`, position, id); err != nil {
				return mapSQLiteError(err)
			}
		}
		if old.ParentID != parentID {
			if err := renumberGroups(ctx, tx, old.ParentID, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) writeTx(ctx context.Context, expectedRevision int64, fn func(tx *sql.Tx, now string) error) (int64, error) {
	result, err := s.runWrite(ctx, &expectedRevision, false, fn)
	return result.Revision, err
}

func (s *Store) writeTxEntryLevel(ctx context.Context, fn func(tx *sql.Tx, now string) error) (int64, error) {
	result, err := s.runWrite(ctx, nil, false, fn)
	return result.Revision, err
}

// runWrite executes fn under the revision guard, bumps the global revision and
// optionally reads the post-write tree inside the same transaction so callers
// receive an authoritative snapshot without a second full-table load.
func (s *Store) runWrite(ctx context.Context, expectedRevision *int64, withSnapshot bool, fn func(tx *sql.Tx, now string) error) (WriteResult, error) {
	if s.readOnly {
		return WriteResult{}, ErrReadOnly
	}
	if err := ctx.Err(); err != nil {
		return WriteResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WriteResult{}, mapSQLiteError(err)
	}
	defer tx.Rollback()
	current, err := revisionFromQueryer(ctx, tx)
	if err != nil {
		return WriteResult{}, err
	}
	if expectedRevision != nil && *expectedRevision != current {
		return WriteResult{}, ErrConflict
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := fn(tx, now); err != nil {
		return WriteResult{}, err
	}
	next := current + 1
	if _, err := tx.ExecContext(ctx, `UPDATE store_meta SET value = ? WHERE key = ?`, strconv.FormatInt(next, 10), revisionKey); err != nil {
		return WriteResult{}, mapSQLiteError(err)
	}
	result := WriteResult{Revision: next}
	if withSnapshot {
		snapshot, _, err := loadSnapshot(ctx, tx)
		if err != nil {
			return WriteResult{}, err
		}
		result.Snapshot = snapshot
	}
	if err := tx.Commit(); err != nil {
		return WriteResult{}, mapSQLiteError(err)
	}
	return result, nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func ensureGroupExists(ctx context.Context, q queryer, groupID string) error {
	if groupID == "" {
		return nil
	}
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM groups WHERE id = ?`, groupID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrGroupNotFound
	}
	return err
}

func ensureHostExists(ctx context.Context, q queryer, hostID string) error {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE id = ?`, hostID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func groupByID(ctx context.Context, q queryer, groupID string) (groupRow, error) {
	var row groupRow
	err := q.QueryRowContext(ctx, `SELECT id, COALESCE(parent_id,''), name, icon, icon_color, sort_order FROM groups WHERE id = ?`, groupID).
		Scan(&row.ID, &row.ParentID, &row.Name, &row.Icon, &row.IconColor, &row.SortOrder)
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNotFound
	}
	return row, err
}

func nextGroupSortOrder(ctx context.Context, q queryer, parentID string) (int64, error) {
	var next int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort_order) + 1, 0) FROM groups WHERE COALESCE(parent_id,'') = ?`, parentID).Scan(&next)
	return next, err
}

func nextHostSortOrder(ctx context.Context, q queryer, groupID, excludeHostID string) (int64, error) {
	var next int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort_order) + 1, 0) FROM hosts WHERE COALESCE(group_id,'') = ? AND id <> ?`, groupID, excludeHostID).Scan(&next)
	return next, err
}

func renumberGroups(ctx context.Context, q queryer, parentID, now string) error {
	ids, err := groupIDsUnderParent(ctx, q, parentID, "")
	if err != nil {
		return err
	}
	for position, id := range ids {
		if _, err := q.ExecContext(ctx, `UPDATE groups SET sort_order = ?, updated_at = ? WHERE id = ?`, position, now, id); err != nil {
			return mapSQLiteError(err)
		}
	}
	return nil
}

func renumberHosts(ctx context.Context, q queryer, groupID, now string) error {
	ids, err := hostIDsInGroup(ctx, q, groupID, "")
	if err != nil {
		return err
	}
	for position, id := range ids {
		if _, err := q.ExecContext(ctx, `UPDATE hosts SET sort_order = ?, updated_at = ? WHERE id = ?`, position, now, id); err != nil {
			return mapSQLiteError(err)
		}
	}
	return nil
}

func groupIDsUnderParent(ctx context.Context, q queryer, parentID, excludeID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM groups WHERE COALESCE(parent_id,'') = ? AND id <> ? ORDER BY sort_order, id`, parentID, excludeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func hostIDsInGroup(ctx context.Context, q queryer, groupID, excludeID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM hosts WHERE COALESCE(group_id,'') = ? AND id <> ? ORDER BY sort_order, id`, groupID, excludeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func replaceTags(ctx context.Context, tx *sql.Tx, hostID string, tags []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_tags WHERE host_id = ?`, hostID); err != nil {
		return mapSQLiteError(err)
	}
	for position, tag := range tags {
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_tags(host_id, tag, position) VALUES (?, ?, ?)`, hostID, tag, position); err != nil {
			return mapSQLiteError(err)
		}
	}
	return nil
}

func groupDepthForNewChild(ctx context.Context, q queryer, parentID string) (int, error) {
	if parentID == "" {
		return 1, nil
	}
	count, err := groupAncestorCount(ctx, q, parentID)
	if err != nil {
		return 0, err
	}
	return count + 1, nil
}

func groupAncestorCount(ctx context.Context, q queryer, groupID string) (int, error) {
	count := 0
	seen := make(map[string]bool)
	current := groupID
	for current != "" {
		if seen[current] {
			return 0, ErrGroupCycle
		}
		seen[current] = true
		count++
		if count > MaxGroupDepth+1 {
			return 0, ErrGroupDepth
		}
		var parent sql.NullString
		err := q.QueryRowContext(ctx, `SELECT parent_id FROM groups WHERE id = ?`, current).Scan(&parent)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrGroupNotFound
		}
		if err != nil {
			return 0, err
		}
		current = parent.String
	}
	return count, nil
}

func groupSubtreeHeight(ctx context.Context, q queryer, groupID string) (int, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(parent_id,'') FROM groups`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	children := make(map[string][]string)
	for rows.Next() {
		var id, parentID string
		if err := rows.Scan(&id, &parentID); err != nil {
			return 0, err
		}
		children[parentID] = append(children[parentID], id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var walk func(id string, depth int, seen map[string]bool) (int, error)
	walk = func(id string, depth int, seen map[string]bool) (int, error) {
		if seen[id] {
			return 0, ErrGroupCycle
		}
		if depth > MaxGroupDepth {
			return 0, ErrGroupDepth
		}
		seen[id] = true
		defer delete(seen, id)
		height := 0
		for _, child := range children[id] {
			if child == id {
				return 0, ErrGroupCycle
			}
			childHeight, err := walk(child, depth+1, seen)
			if err != nil {
				return 0, err
			}
			if childHeight+1 > height {
				height = childHeight + 1
			}
		}
		return height, nil
	}
	return walk(groupID, 0, make(map[string]bool))
}

func validateGroupMove(ctx context.Context, q queryer, groupID, newParentID string) error {
	if newParentID == groupID {
		return ErrGroupCycle
	}
	parentDepth := 0
	if newParentID != "" {
		count, err := groupAncestorCount(ctx, q, newParentID)
		if err != nil {
			return err
		}
		// Reject moving a group below one of its own descendants.
		check := newParentID
		seen := make(map[string]bool)
		for check != "" {
			if check == groupID {
				return ErrGroupCycle
			}
			if seen[check] {
				return ErrGroupCycle
			}
			seen[check] = true
			var parent sql.NullString
			if err := q.QueryRowContext(ctx, `SELECT parent_id FROM groups WHERE id = ?`, check).Scan(&parent); err != nil {
				return err
			}
			check = parent.String
		}
		parentDepth = count
	}
	height, err := groupSubtreeHeight(ctx, q, groupID)
	if err != nil {
		return err
	}
	if parentDepth+1+height > MaxGroupDepth {
		return ErrGroupDepth
	}
	return nil
}

func validateJumperGraph(ctx context.Context, q queryer) error {
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(jumper_id,'') FROM hosts`)
	if err != nil {
		return err
	}
	defer rows.Close()
	jumpers := make(map[string]string)
	for rows.Next() {
		var id, jumperID string
		if err := rows.Scan(&id, &jumperID); err != nil {
			return err
		}
		jumpers[id] = jumperID
	}
	if err := rows.Err(); err != nil {
		return err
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
			if seen[next] {
				return ErrJumperCycle
			}
			if _, exists := jumpers[next]; !exists {
				return ErrCorruptDatabase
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

func bumpJumperDependents(ctx context.Context, tx *sql.Tx, hostID, now string) error {
	_, err := tx.ExecContext(ctx, `
		WITH RECURSIVE deps(id) AS (
			SELECT id FROM hosts WHERE jumper_id = ?
			UNION
			SELECT h.id FROM hosts h JOIN deps d ON h.jumper_id = d.id
		)
		UPDATE hosts SET row_version = row_version + 1, updated_at = ? WHERE id IN (SELECT id FROM deps)`, hostID, now)
	return mapSQLiteError(err)
}

func dependentHosts(ctx context.Context, q queryer, hostID string) ([]DependentHost, error) {
	rows, err := q.QueryContext(ctx, `
		WITH RECURSIVE deps(id) AS (
			SELECT id FROM hosts WHERE jumper_id = ?
			UNION
			SELECT h.id FROM hosts h JOIN deps d ON h.jumper_id = d.id
		)
		SELECT h.id, h.name FROM hosts h JOIN deps ON deps.id = h.id ORDER BY h.name, h.id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dependents []DependentHost
	for rows.Next() {
		var dependent DependentHost
		if err := rows.Scan(&dependent.ID, &dependent.Name); err != nil {
			return nil, err
		}
		dependents = append(dependents, dependent)
	}
	return dependents, rows.Err()
}

type hostJumperRef struct {
	ID, Name, GroupID, JumperID string
}

func loadAllHostJumperRefs(ctx context.Context, q queryer) ([]hostJumperRef, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, name, COALESCE(group_id,''), COALESCE(jumper_id,'') FROM hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []hostJumperRef
	for rows.Next() {
		var host hostJumperRef
		if err := rows.Scan(&host.ID, &host.Name, &host.GroupID, &host.JumperID); err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

func externalDependents(hosts []hostJumperRef, subtreeGroups, subtreeHosts map[string]bool) []DependentHost {
	byID := make(map[string]hostJumperRef, len(hosts))
	for _, host := range hosts {
		byID[host.ID] = host
	}
	inSubtree := func(host hostJumperRef) bool {
		return host.GroupID != "" && subtreeGroups[host.GroupID]
	}
	var dependents []DependentHost
	for _, host := range hosts {
		if subtreeHosts[host.ID] || inSubtree(host) {
			continue
		}
		seen := map[string]bool{}
		current := host.JumperID
		blocked := false
		for current != "" {
			if seen[current] {
				break
			}
			seen[current] = true
			if subtreeHosts[current] {
				blocked = true
				break
			}
			next, ok := byID[current]
			if !ok {
				break
			}
			current = next.JumperID
		}
		if blocked {
			dependents = append(dependents, DependentHost{ID: host.ID, Name: host.Name})
		}
	}
	sort.SliceStable(dependents, func(i, j int) bool {
		if dependents[i].Name != dependents[j].Name {
			return dependents[i].Name < dependents[j].Name
		}
		return dependents[i].ID < dependents[j].ID
	})
	return dependents
}

func groupSubtree(ctx context.Context, q queryer, groupID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `
		WITH RECURSIVE sub(id, depth) AS (
			SELECT id, 0 FROM groups WHERE id = ?
			UNION ALL
			SELECT g.id, sub.depth + 1 FROM groups g JOIN sub ON g.parent_id = sub.id
		)
		SELECT id FROM sub ORDER BY depth DESC, id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func hostsInGroups(ctx context.Context, q queryer, groupIDs []string) ([]string, error) {
	if len(groupIDs) == 0 {
		return nil, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(groupIDs)), ",")
	args := make([]any, 0, len(groupIDs))
	for _, id := range groupIDs {
		args = append(args, id)
	}
	rows, err := q.QueryContext(ctx, `SELECT id FROM hosts WHERE group_id IN (`+placeholders+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func mapSQLiteError(err error) error {
	if err == nil {
		return nil
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "sqlite_busy") || strings.Contains(message, "database is locked") || strings.Contains(message, "database table is locked") {
		return fmt.Errorf("%w: %v", ErrBusyTimeout, err)
	}
	return err
}
