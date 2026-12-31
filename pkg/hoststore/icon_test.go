package hoststore_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func strPtr(v string) *string { return &v }

func TestNormalizeIconAndIconColor(t *testing.T) {
	iconCases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"Server-Rack", "server-rack", false},
		{"  DB01-Primary  ", "db01-primary", false},
		{strings.Repeat("a", hoststore.MaxIconRunes), strings.Repeat("a", hoststore.MaxIconRunes), false},
		{strings.Repeat("a", hoststore.MaxIconRunes+1), "", true},
		{"bad icon", "", true},
		{"bad_icon", "", true},
		{"../icon", "", true},
		{"<svg>", "", true},
		{"服务器", "", true},
	}
	for _, tc := range iconCases {
		got, err := hoststore.NormalizeIcon(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeIcon(%q) = %q, nil; want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeIcon(%q) = %q, %v; want %q, nil", tc.in, got, err, tc.want)
		}
	}

	colorCases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"Blue-500", "blue-500", false},
		{"  EMERALD  ", "emerald", false},
		{"#AABBCC", "#aabbcc", false},
		{"  #0f1e2d  ", "#0f1e2d", false},
		{strings.Repeat("b", hoststore.MaxIconColorRunes), strings.Repeat("b", hoststore.MaxIconColorRunes), false},
		{strings.Repeat("b", hoststore.MaxIconColorRunes+1), "", true},
		{"#abc", "", true},
		{"#1234567", "", true},
		{"#gggggg", "", true},
		{"blue green", "", true},
		{"blue_green", "", true},
		{"rgb(0,0,0)", "", true},
	}
	for _, tc := range colorCases {
		got, err := hoststore.NormalizeIconColor(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeIconColor(%q) = %q, nil; want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeIconColor(%q) = %q, %v; want %q, nil", tc.in, got, err, tc.want)
		}
	}
}

func TestHostAndGroupIconCRUDAndSnapshot(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{
		Path:      dbPath,
		MasterKey: "test-master-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rev, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Reject invalid group icon/color.
	if _, err := store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "bad", Icon: "bad icon"}); err == nil {
		t.Fatal("expected invalid group icon to be rejected")
	}
	if _, err := store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "bad", IconColor: "#123"}); err == nil {
		t.Fatal("expected invalid group iconColor to be rejected")
	}

	res, err := store.UpsertGroupWithSnapshot(ctx, rev, hoststore.GroupEdit{
		Name:      "Prod",
		Icon:      "  Cloud-Prod  ",
		IconColor: "  #00AAFF ",
	})
	if err != nil {
		t.Fatal(err)
	}
	rev = res.Revision
	if len(res.Snapshot.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(res.Snapshot.Entries))
	}
	group := res.Snapshot.Entries[0]
	if !group.IsGroup || group.Icon != "cloud-prod" || group.IconColor != "#00aaff" {
		t.Fatalf("group = %+v", group)
	}

	// Create jumper host and dependent host.
	res, err = store.UpsertHostWithSnapshot(ctx, rev, hoststore.HostEdit{
		GroupID:   group.ID,
		Name:      "bastion",
		Host:      "10.0.0.1",
		Icon:      "  Shield  ",
		IconColor: "  Amber  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	rev = res.Revision
	bastion := res.Snapshot.Entries[0].Children[0]
	if bastion.Icon != "shield" || bastion.IconColor != "amber" {
		t.Fatalf("bastion = %+v", bastion)
	}

	res, err = store.UpsertHostWithSnapshot(ctx, rev, hoststore.HostEdit{
		GroupID:   group.ID,
		Name:      "app-01",
		Host:      "10.0.1.10",
		JumperID:  bastion.ID,
		Icon:      "server",
		IconColor: "#112233",
	})
	if err != nil {
		t.Fatal(err)
	}
	rev = res.Revision
	app := findEntryByID(res.Snapshot.Entries, findHostIDByName(res.Snapshot.Entries, "app-01"))
	if app.Icon != "server" || app.IconColor != "#112233" {
		t.Fatalf("app = %+v", app)
	}
	appRowVerBefore := app.RowVersion

	// Updating only bastion icon/color must NOT bump dependent row_version.
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID:        bastion.ID,
		GroupID:   group.ID,
		Name:      "bastion",
		Host:      "10.0.0.1",
		Icon:      "lock",
		IconColor: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	gotBastion, err := store.GetHost(ctx, bastion.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotBastion.Icon != "lock" || gotBastion.IconColor != "" {
		t.Fatalf("gotBastion = %+v", gotBastion)
	}
	gotApp, err := store.GetHost(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotApp.RowVersion != appRowVerBefore {
		t.Fatalf("dependent row_version bumped from %d to %d on icon-only change", appRowVerBefore, gotApp.RowVersion)
	}

	resolved, err := store.ResolveHost(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Host.Icon != "server" || resolved.Host.IconColor != "#112233" {
		t.Fatalf("resolved.Host = %+v", resolved.Host)
	}
	if len(resolved.JumperChain) != 1 || resolved.JumperChain[0].Icon != "lock" {
		t.Fatalf("resolved.JumperChain = %+v", resolved.JumperChain)
	}

	// SnapshotWithSecrets matches Snapshot.
	data, err := store.SnapshotWithSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if data.Hosts[app.ID].Icon != "server" || data.Hosts[app.ID].IconColor != "#112233" {
		t.Fatalf("SnapshotWithSecrets app = %+v", data.Hosts[app.ID])
	}

	// Group update clears icon & iconColor.
	res, err = store.UpsertGroupWithSnapshot(ctx, rev, hoststore.GroupEdit{
		ID:        group.ID,
		Name:      "Prod",
		Icon:      "",
		IconColor: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	groupAfter := res.Snapshot.Entries[0]
	if groupAfter.Icon != "" || groupAfter.IconColor != "" {
		t.Fatalf("cleared group = %+v", groupAfter)
	}
}

func TestHostPatchIconSemantics(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{
		Path:      dbPath,
		MasterKey: "test-master-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rev, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := store.AddHostAtPathWithSnapshot(ctx, hoststore.AddHostOptions{
		ExpectedRevision: rev,
		Name:             "db-01",
		Host:             "10.0.2.5",
		Icon:             "  Database  ",
		IconColor:        "  Indigo  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := res.Snapshot.Entries[0]
	if entry.Icon != "database" || entry.IconColor != "indigo" {
		t.Fatalf("created host = %+v", entry)
	}

	// Nil patch fields preserve existing Icon / IconColor.
	res, err = store.UpdateHostByRowVersionWithSnapshot(ctx, entry.ID, entry.RowVersion, hoststore.HostPatch{
		Name: strPtr("db-01-renamed"),
	})
	if err != nil {
		t.Fatal(err)
	}
	entry = res.Snapshot.Entries[0]
	if entry.Icon != "database" || entry.IconColor != "indigo" {
		t.Fatalf("after nil patch = %+v", entry)
	}

	// Invalid patch rejected without mutation.
	if _, err := store.UpdateHostByRowVersion(ctx, entry.ID, entry.RowVersion, hoststore.HostPatch{
		Icon: strPtr("invalid icon!"),
	}); err == nil {
		t.Fatal("expected invalid patch icon to fail")
	}

	// Explicit update normalizes values.
	res, err = store.UpdateHostByRowVersionWithSnapshot(ctx, entry.ID, entry.RowVersion, hoststore.HostPatch{
		Icon:      strPtr("  Terminal  "),
		IconColor: strPtr("  #22BB88  "),
	})
	if err != nil {
		t.Fatal(err)
	}
	entry = res.Snapshot.Entries[0]
	if entry.Icon != "terminal" || entry.IconColor != "#22bb88" {
		t.Fatalf("after update patch = %+v", entry)
	}

	// Explicit empty string clears values.
	res, err = store.UpdateHostByRowVersionWithSnapshot(ctx, entry.ID, entry.RowVersion, hoststore.HostPatch{
		Icon:      strPtr(""),
		IconColor: strPtr(""),
	})
	if err != nil {
		t.Fatal(err)
	}
	entry = res.Snapshot.Entries[0]
	if entry.Icon != "" || entry.IconColor != "" {
		t.Fatalf("after clear patch = %+v", entry)
	}
}

func TestImportReplaceAllAndBackupPreserveIcon(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	backupDir := filepath.Join(dir, "backups")

	payload := hoststore.ImportPayload{
		Nodes: []hoststore.ImportNode{
			{
				IsGroup:   true,
				Name:      "Edge",
				Icon:      "Globe",
				IconColor: "Sky",
				Children: []hoststore.ImportNode{
					{
						Name:      "gw-1",
						Host:      "192.0.2.1",
						Icon:      "Router",
						IconColor: "#FF5500",
						Jumper: &hoststore.ImportNode{
							Name:      "jump-1",
							Host:      "192.0.2.2",
							Icon:      "Shield",
							IconColor: "Slate",
						},
					},
					{
						Name: "plain-1",
						Host: "192.0.2.3",
					},
				},
			},
		},
	}
	if err := hoststore.ValidateImport(payload); err != nil {
		t.Fatal(err)
	}
	badPayload := hoststore.ImportPayload{
		Nodes: []hoststore.ImportNode{{IsGroup: true, Name: "bad", Icon: "has space"}},
	}
	if err := hoststore.ValidateImport(badPayload); err == nil {
		t.Fatal("expected ValidateImport to reject invalid group icon")
	}

	store, err := hoststore.Create(ctx, hoststore.CreateOptions{
		Path:      dbPath,
		MasterKey: "test-master-key",
		Import:    &payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	edge := findEntryByName(snap.Entries, "Edge")
	if edge == nil || edge.Icon != "globe" || edge.IconColor != "sky" {
		t.Fatalf("edge = %+v", edge)
	}
	gw := findEntryByName(edge.Children, "gw-1")
	if gw == nil || gw.Icon != "router" || gw.IconColor != "#ff5500" {
		t.Fatalf("gw = %+v", gw)
	}
	plain := findEntryByName(edge.Children, "plain-1")
	if plain == nil || plain.Icon != "" || plain.IconColor != "" {
		t.Fatalf("plain = %+v", plain)
	}
	jump := findEntryByName(snap.Entries, "jump-1")
	if jump == nil || jump.Icon != "shield" || jump.IconColor != "slate" {
		t.Fatalf("jump = %+v", jump)
	}

	// Online backup preserves icon/iconColor.
	backupPath, err := store.OnlineBackup(ctx, backupDir, 5)
	if err != nil {
		t.Fatal(err)
	}
	backupStore, err := hoststore.Open(ctx, hoststore.OpenOptions{
		Path:      backupPath,
		MasterKey: "test-master-key",
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backupStore.Close()
	backupSnap, err := backupStore.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backupEdge := findEntryByName(backupSnap.Entries, "Edge")
	if backupEdge == nil || backupEdge.Icon != "globe" || backupEdge.IconColor != "sky" {
		t.Fatalf("backup edge = %+v", backupEdge)
	}

	// ReplaceAllWithSnapshot preserves updated icon/iconColor.
	replaceRes, err := store.ReplaceAllWithSnapshot(ctx, hoststore.ReplaceOptions{
		ExpectedRevision: snap.Revision,
		Import: hoststore.ImportPayload{
			Nodes: []hoststore.ImportNode{
				{
					IsGroup:   true,
					Name:      "Core",
					Icon:      "Cpu",
					IconColor: "Violet",
					Children:  []hoststore.ImportNode{{Name: "api-1", Host: "10.1.0.1", Icon: "Box", IconColor: "#00cc88"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	core := findEntryByName(replaceRes.Snapshot.Entries, "Core")
	if core == nil || core.Icon != "cpu" || core.IconColor != "violet" {
		t.Fatalf("core = %+v", core)
	}
	if len(core.Children) != 1 || core.Children[0].Icon != "box" || core.Children[0].IconColor != "#00cc88" {
		t.Fatalf("core children = %+v", core.Children)
	}
}

func TestMigrateV1DatabaseToV2AddsIconColumnsIdempotently(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hosts.db")
	backupDir := filepath.Join(dir, "backups")
	const masterKey = "legacy-v1-master-key"

	// First create a v2 db only to borrow a valid master_key_check row, then
	// build a genuine v1 schema (no icon/icon_color columns) in dbPath.
	seedPath := filepath.Join(dir, "seed.db")
	seedStore, err := hoststore.Create(ctx, hoststore.CreateOptions{
		Path:      seedPath,
		MasterKey: masterKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = seedStore.Close()

	seedDB, err := sql.Open("sqlite", "file:"+seedPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var kdf, createdAt string
	var salt, verifier []byte
	var rounds int
	if err := seedDB.QueryRow(`SELECT kdf, salt, rounds, verifier, created_at FROM master_key_check WHERE id = 1`).
		Scan(&kdf, &salt, &rounds, &verifier, &createdAt); err != nil {
		_ = seedDB.Close()
		t.Fatal(err)
	}
	_ = seedDB.Close()

	v1SQL, err := os.ReadFile(filepath.Join("migrations", "000001_init.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(string(v1SQL)); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version uint64, dirty boolean)`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_migrations(version, dirty) VALUES (1, 0)`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := raw.Exec(`INSERT INTO store_meta(key, value) VALUES ('instance_id', 'inst-v1'), ('revision', '1')`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO master_key_check(id, kdf, salt, rounds, verifier, created_at) VALUES (1, ?, ?, ?, ?, ?)`,
		kdf, salt, rounds, verifier, createdAt); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO groups(id, parent_id, name, sort_order, created_at, updated_at) VALUES ('g1', NULL, 'LegacyGroup', 0, ?, ?)`, now, now); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO hosts(id, group_id, name, host, user, port, sort_order, row_version, created_at, updated_at) VALUES ('h1', 'g1', 'legacy-host', '10.9.9.9', 'root', 22, 0, 1, ?, ?)`, now, now); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	inspectBefore, err := hoststore.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if inspectBefore.SchemaVersion != 1 || inspectBefore.LatestSchemaVersion != 2 || !inspectBefore.NeedsMigration || inspectBefore.Dirty {
		t.Fatalf("inspectBefore = %+v", inspectBefore)
	}

	if _, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: masterKey, ReadOnly: true}); !errors.Is(err, hoststore.ErrSchemaTooOld) {
		t.Fatalf("read-only open v1 error = %v, want ErrSchemaTooOld", err)
	}

	// Read-write Open migrates v1 -> v2 with pre-migration backup.
	migrated, err := hoststore.Open(ctx, hoststore.OpenOptions{
		Path:      dbPath,
		MasterKey: masterKey,
		BackupDir: backupDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := migrated.Snapshot(ctx)
	if err != nil {
		_ = migrated.Close()
		t.Fatal(err)
	}
	if len(snap.Entries) != 1 || snap.Entries[0].Name != "LegacyGroup" || snap.Entries[0].Icon != "" || snap.Entries[0].IconColor != "" {
		_ = migrated.Close()
		t.Fatalf("migrated group = %+v", snap.Entries)
	}
	if len(snap.Entries[0].Children) != 1 || snap.Entries[0].Children[0].Name != "legacy-host" || snap.Entries[0].Children[0].Icon != "" {
		_ = migrated.Close()
		t.Fatalf("migrated host = %+v", snap.Entries[0].Children)
	}
	// Writing icon/iconColor to migrated rows succeeds.
	if _, err := migrated.UpdateHostByRowVersion(ctx, "h1", 1, hoststore.HostPatch{
		Icon:      strPtr("server"),
		IconColor: strPtr("#336699"),
	}); err != nil {
		_ = migrated.Close()
		t.Fatal(err)
	}
	if err := migrated.Close(); err != nil {
		t.Fatal(err)
	}

	// Backup was created before migration.
	backups, err := os.ReadDir(backupDir)
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups = %v, %v; want 1", backups, err)
	}

	// Re-open is idempotent at version 2.
	inspectAfter, err := hoststore.Inspect(ctx, dbPath)
	if err != nil || inspectAfter.SchemaVersion != 2 || inspectAfter.NeedsMigration || inspectAfter.Dirty {
		t.Fatalf("inspectAfter = %+v, %v", inspectAfter, err)
	}
	reopened, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: masterKey, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, err := reopened.GetHost(ctx, "h1")
	if err != nil || rec.Icon != "server" || rec.IconColor != "#336699" {
		t.Fatalf("reopened host = %+v, %v", rec, err)
	}
}

func findEntryByName(entries []hoststore.TreeEntry, name string) *hoststore.TreeEntry {
	for i := range entries {
		if entries[i].Name == name {
			return &entries[i]
		}
	}
	return nil
}

func findHostIDByName(entries []hoststore.TreeEntry, name string) string {
	for _, entry := range entries {
		if !entry.IsGroup && entry.Name == name {
			return entry.ID
		}
		if entry.IsGroup {
			if id := findHostIDByName(entry.Children, name); id != "" {
				return id
			}
		}
	}
	return ""
}

func findEntryByID(entries []hoststore.TreeEntry, id string) hoststore.TreeEntry {
	for _, entry := range entries {
		if entry.ID == id {
			return entry
		}
		if entry.IsGroup {
			if found := findEntryByID(entry.Children, id); found.ID != "" {
				return found
			}
		}
	}
	return hoststore.TreeEntry{}
}
