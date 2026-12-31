package hoststore

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strconv"

	"slices"
)

type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Path returns the absolute database path.
func (s *Store) Path() string { return s.path }

// CurrentRevision reads the global configuration revision.
func (s *Store) CurrentRevision(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return revisionFromQueryer(ctx, s.db)
}

func revisionFromQueryer(ctx context.Context, q queryer) (int64, error) {
	var text string
	if err := q.QueryRowContext(ctx, `SELECT value FROM store_meta WHERE key = ?`, revisionKey).Scan(&text); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrCorruptDatabase
		}
		return 0, err
	}
	revision, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, ErrCorruptDatabase
	}
	return revision, nil
}

// SnapshotData is one consistent read of the ordered host tree together with
// every host record including stored credentials.
type SnapshotData struct {
	Snapshot TreeSnapshot
	Hosts    map[string]HostRecord
}

// Snapshot returns the ordered host tree pinned to the stored revision.
func (s *Store) Snapshot(ctx context.Context) (TreeSnapshot, error) {
	snapshot, _, err := loadSnapshot(ctx, s.db)
	return snapshot, err
}

// SnapshotWithSecrets loads the ordered host tree and every host record with
// its stored credentials in one consistent read pass. Callers that need
// credentials for many hosts (for example whole-database export) should use
// this instead of one GetHost or ResolveHost call per host.
func (s *Store) SnapshotWithSecrets(ctx context.Context) (SnapshotData, error) {
	snapshot, hosts, err := loadSnapshot(ctx, s.db)
	if err != nil {
		return SnapshotData{}, err
	}
	return SnapshotData{Snapshot: snapshot, Hosts: hosts}, nil
}

// loadSnapshot builds the ordered tree and returns the full host record map it
// was built from. Running it against a write transaction yields the exact
// post-write state at the updated revision.
func loadSnapshot(ctx context.Context, q queryer) (TreeSnapshot, map[string]HostRecord, error) {
	var snapshot TreeSnapshot
	if err := ctx.Err(); err != nil {
		return snapshot, nil, err
	}
	if err := q.QueryRowContext(ctx, `SELECT value FROM store_meta WHERE key = ?`, instanceKey).Scan(&snapshot.InstanceID); err != nil {
		return snapshot, nil, err
	}
	revision, err := revisionFromQueryer(ctx, q)
	if err != nil {
		return snapshot, nil, err
	}
	snapshot.Revision = revision
	if imported, err := metaFromQueryer(ctx, q, "imported_from"); err == nil {
		snapshot.ImportedFrom = imported
	}
	tags, err := loadTags(ctx, q)
	if err != nil {
		return snapshot, nil, err
	}
	hosts, err := loadHosts(ctx, q, tags)
	if err != nil {
		return snapshot, nil, err
	}
	groupRows, err := loadGroups(ctx, q)
	if err != nil {
		return snapshot, nil, err
	}

	hostsByGroup := make(map[string][]HostRecord)
	for _, host := range hosts {
		hostsByGroup[host.GroupID] = append(hostsByGroup[host.GroupID], host)
	}
	groupsByParent := make(map[string][]groupRow)
	for _, group := range groupRows {
		groupsByParent[group.ParentID] = append(groupsByParent[group.ParentID], group)
	}
	for parent := range hostsByGroup {
		sortHostRecords(hostsByGroup[parent])
	}
	for parent := range groupsByParent {
		sortGroupRows(groupsByParent[parent])
	}

	jumperHops := make(map[string][]JumperHop, len(hosts))
	for id := range hosts {
		chain, err := resolveChainFromMap(hosts, id)
		if err != nil {
			return snapshot, nil, err
		}
		hops := make([]JumperHop, 0, len(chain))
		for _, hop := range chain {
			hops = append(hops, JumperHop{
				HostID:        hop.ID,
				Name:          hop.Name,
				Host:          hop.Host,
				User:          hop.User,
				Port:          hop.Port,
				KeyPath:       hop.KeyPath,
				HasPassword:   hop.PasswordEnc != "",
				HasPassphrase: hop.PassphraseEnc != "",
				RowVersion:    hop.RowVersion,
			})
		}
		jumperHops[id] = hops
	}

	var build func(parent string) []TreeEntry
	build = func(parent string) []TreeEntry {
		entries := make([]TreeEntry, 0, len(hostsByGroup[parent])+len(groupsByParent[parent]))
		for _, host := range hostsByGroup[parent] {
			entries = append(entries, TreeEntry{
				ID:            host.ID,
				ParentID:      host.GroupID,
				Name:          host.Name,
				Host:          host.Host,
				User:          host.User,
				Port:          host.Port,
				KeyPath:       host.KeyPath,
				RowVersion:    host.RowVersion,
				Tags:          slices.Clone(host.Tags),
				Icon:          host.Icon,
				IconColor:     host.IconColor,
				JumperID:      host.JumperID,
				JumperChain:   jumperHops[host.ID],
				HasPassword:   host.PasswordEnc != "",
				HasPassphrase: host.PassphraseEnc != "",
			})
		}
		for _, group := range groupsByParent[parent] {
			entries = append(entries, TreeEntry{
				ID:        group.ID,
				ParentID:  group.ParentID,
				Name:      group.Name,
				Icon:      group.Icon,
				IconColor: group.IconColor,
				IsGroup:   true,
				Children:  build(group.ID),
			})
		}
		return entries
	}
	snapshot.Entries = build("")
	return snapshot, hosts, nil
}

func metaFromQueryer(ctx context.Context, q queryer, key string) (string, error) {
	var value string
	err := q.QueryRowContext(ctx, `SELECT value FROM store_meta WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return value, err
}

// GetHost loads one host row including stored credentials.
func (s *Store) GetHost(ctx context.Context, hostID string) (HostRecord, error) {
	if err := ctx.Err(); err != nil {
		return HostRecord{}, err
	}
	record, err := hostRecordByID(ctx, s.db, hostID)
	if err != nil {
		return HostRecord{}, err
	}
	tags, err := hostTags(ctx, s.db, hostID)
	if err != nil {
		return HostRecord{}, err
	}
	record.Tags = tags
	return record, nil
}

// ResolveHost loads one host and its outer-to-inner jumper chain with credentials.
func (s *Store) ResolveHost(ctx context.Context, hostID string) (ResolvedHost, error) {
	if err := ctx.Err(); err != nil {
		return ResolvedHost{}, err
	}
	tags, err := loadTags(ctx, s.db)
	if err != nil {
		return ResolvedHost{}, err
	}
	hosts, err := loadHosts(ctx, s.db, tags)
	if err != nil {
		return ResolvedHost{}, err
	}
	host, ok := hosts[hostID]
	if !ok {
		return ResolvedHost{}, ErrNotFound
	}
	chain, err := resolveChainFromMap(hosts, hostID)
	if err != nil {
		return ResolvedHost{}, err
	}
	return ResolvedHost{Host: host, JumperChain: chain}, nil
}

type groupRow struct {
	ID        string
	ParentID  string
	Name      string
	Icon      string
	IconColor string
	SortOrder int64
}

func loadGroups(ctx context.Context, q queryer) ([]groupRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(parent_id,''), name, icon, icon_color, sort_order FROM groups ORDER BY sort_order, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []groupRow
	for rows.Next() {
		var row groupRow
		if err := rows.Scan(&row.ID, &row.ParentID, &row.Name, &row.Icon, &row.IconColor, &row.SortOrder); err != nil {
			return nil, err
		}
		groups = append(groups, row)
	}
	return groups, rows.Err()
}

func loadHosts(ctx context.Context, q queryer, tags map[string][]string) (map[string]HostRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(group_id,''), name, host, user, port, keypath, password_enc, passphrase_enc, COALESCE(jumper_id,''), icon, icon_color, sort_order, row_version, created_at, updated_at FROM hosts ORDER BY sort_order, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := make(map[string]HostRecord)
	for rows.Next() {
		record, err := scanHostRecord(rows)
		if err != nil {
			return nil, err
		}
		record.Tags = slices.Clone(tags[record.ID])
		hosts[record.ID] = record
	}
	return hosts, rows.Err()
}

func scanHostRecord(scanner interface{ Scan(...any) error }) (HostRecord, error) {
	var record HostRecord
	err := scanner.Scan(&record.ID, &record.GroupID, &record.Name, &record.Host, &record.User, &record.Port,
		&record.KeyPath, &record.PasswordEnc, &record.PassphraseEnc, &record.JumperID,
		&record.Icon, &record.IconColor,
		&record.SortOrder, &record.RowVersion, &record.CreatedAt, &record.UpdatedAt)
	return record, err
}

func hostRecordByID(ctx context.Context, q queryer, hostID string) (HostRecord, error) {
	row := q.QueryRowContext(ctx, `SELECT id, COALESCE(group_id,''), name, host, user, port, keypath, password_enc, passphrase_enc, COALESCE(jumper_id,''), icon, icon_color, sort_order, row_version, created_at, updated_at FROM hosts WHERE id = ?`, hostID)
	record, err := scanHostRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return HostRecord{}, ErrNotFound
	}
	if err != nil {
		return HostRecord{}, err
	}
	record.Tags, err = hostTags(ctx, q, hostID)
	return record, err
}

func hostTags(ctx context.Context, q queryer, hostID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT tag FROM host_tags WHERE host_id = ? ORDER BY position`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tags := []string{}
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

func loadTags(ctx context.Context, q queryer) (map[string][]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, tag FROM host_tags ORDER BY host_id, position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tags := make(map[string][]string)
	for rows.Next() {
		var hostID, tag string
		if err := rows.Scan(&hostID, &tag); err != nil {
			return nil, err
		}
		tags[hostID] = append(tags[hostID], tag)
	}
	return tags, rows.Err()
}

// resolveChainFromMap returns the dial chain outer-to-inner (excluding host itself).
func resolveChainFromMap(hosts map[string]HostRecord, hostID string) ([]HostRecord, error) {
	host, ok := hosts[hostID]
	if !ok {
		return nil, ErrNotFound
	}
	seen := map[string]bool{hostID: true}
	reverse := make([]HostRecord, 0, 4)
	current := host.JumperID
	for current != "" {
		if seen[current] {
			return nil, ErrJumperCycle
		}
		hop, ok := hosts[current]
		if !ok {
			return nil, ErrCorruptDatabase
		}
		if len(reverse) >= MaxJumperDepth {
			return nil, ErrJumperDepth
		}
		seen[current] = true
		reverse = append(reverse, hop)
		current = hop.JumperID
	}
	slices.Reverse(reverse)
	return reverse, nil
}

func sortHostRecords(records []HostRecord) {
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].SortOrder != records[j].SortOrder {
			return records[i].SortOrder < records[j].SortOrder
		}
		return records[i].ID < records[j].ID
	})
}

func sortGroupRows(rows []groupRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].SortOrder != rows[j].SortOrder {
			return rows[i].SortOrder < rows[j].SortOrder
		}
		return rows[i].ID < rows[j].ID
	})
}
