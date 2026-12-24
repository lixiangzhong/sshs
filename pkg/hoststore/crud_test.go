package hoststore_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func mustSnapshot(t *testing.T, store *hoststore.Store) hoststore.TreeSnapshot {
	t.Helper()
	snapshot, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	return snapshot
}

func findEntry(entries []hoststore.TreeEntry, id string) *hoststore.TreeEntry {
	for index := range entries {
		if entries[index].ID == id {
			return &entries[index]
		}
		if found := findEntry(entries[index].Children, id); found != nil {
			return found
		}
	}
	return nil
}

func entryNames(entries []hoststore.TreeEntry) []string {
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

func TestUpsertGroupHostOrderingSnapshotAndRevision(t *testing.T) {
	ctx := context.Background()
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: t.TempDir() + "/hosts.db", MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rev := int64(1)
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "zeta"})
	if err != nil {
		t.Fatalf("UpsertGroup zeta: %v", err)
	}
	if rev != 2 {
		t.Fatalf("revision after zeta = %d, want 2", rev)
	}
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: " alpha "})
	if err != nil {
		t.Fatalf("UpsertGroup alpha: %v", err)
	}
	snapshot := mustSnapshot(t, store)
	if got := entryNames(snapshot.Entries); !slices.Equal(got, []string{"zeta", "alpha"}) {
		t.Fatalf("root entries = %v, want [zeta alpha]", got)
	}
	alphaID := findEntry(snapshot.Entries, mustIDByName(t, snapshot.Entries, "alpha")).ID
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "prod", ParentID: alphaID})
	if err != nil {
		t.Fatalf("UpsertGroup prod: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	alpha := findEntry(snapshot.Entries, alphaID)
	if alpha == nil || !alpha.IsGroup || alpha.ParentID != "" {
		t.Fatalf("alpha entry = %+v", alpha)
	}
	if got := entryNames(alpha.Children); !slices.Equal(got, []string{"prod"}) {
		t.Fatalf("alpha children = %v, want [prod]", got)
	}
	prodID := alpha.Children[0].ID

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		Name:        "root-1",
		Host:        "10.0.0.1",
		User:        "",
		Port:        0,
		PasswordEnc: "",
		Tags:        []string{" web ", "WEB", "prod"},
	})
	if err != nil {
		t.Fatalf("UpsertHost root-1: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	if len(snapshot.Entries) != 3 {
		t.Fatalf("root entries count = %d, want 3: %+v", len(snapshot.Entries), entryNames(snapshot.Entries))
	}
	rootHost := snapshot.Entries[0]
	if rootHost.IsGroup || rootHost.Name != "root-1" || rootHost.ParentID != "" {
		t.Fatalf("root host ordering = %+v, want host first", snapshot.Entries)
	}
	if rootHost.User != "root" || rootHost.Port != 22 {
		t.Fatalf("root host defaults = %+v", rootHost)
	}
	if !slices.Equal(rootHost.Tags, []string{"web", "prod"}) {
		t.Fatalf("normalized tags = %v", rootHost.Tags)
	}
	if rootHost.RowVersion != 1 {
		t.Fatalf("new host row_version = %d", rootHost.RowVersion)
	}

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		Name:          "web-1",
		Host:          "10.0.0.5",
		User:          "ops",
		Port:          2222,
		KeyPath:       "/keys/web",
		PasswordEnc:   "ENC(v1:ciphertext)",
		PassphraseEnc: "ENC(v1:phrase)",
		Tags:          []string{"web"},
		GroupID:       prodID,
	})
	if err != nil {
		t.Fatalf("UpsertHost web-1: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	prod := findEntry(snapshot.Entries, prodID)
	if prod == nil || len(prod.Children) != 1 {
		t.Fatalf("prod children = %+v", prod)
	}
	web := prod.Children[0]
	if web.ParentID != prodID || web.IsGroup || !web.HasPassword || !web.HasPassphrase ||
		web.KeyPath != "/keys/web" || web.RowVersion != 1 {
		t.Fatalf("web entry = %+v", web)
	}
	record, err := store.GetHost(ctx, web.ID)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	if record.PasswordEnc != "ENC(v1:ciphertext)" || record.PassphraseEnc != "ENC(v1:phrase)" {
		t.Fatalf("stored secrets = %+v", record)
	}

	before := snapshot.Revision
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID:            web.ID,
		Name:          "web-1-renamed",
		Host:          "10.0.0.5",
		User:          "ops",
		Port:          2222,
		KeyPath:       "/keys/web",
		PasswordEnc:   "ENC(v1:ciphertext)",
		PassphraseEnc: "ENC(v1:phrase)",
		Tags:          []string{"prod", "web"},
		GroupID:       prodID,
	})
	if err != nil {
		t.Fatalf("UpsertHost update: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	if snapshot.Revision != before+1 {
		t.Fatalf("revision = %d, want %d", snapshot.Revision, before+1)
	}
	web = *findEntry(snapshot.Entries, web.ID)
	if web.Name != "web-1-renamed" || web.RowVersion != 2 || !slices.Equal(web.Tags, []string{"prod", "web"}) {
		t.Fatalf("updated web = %+v", web)
	}

	if _, err := store.UpsertHost(ctx, snapshot.Revision-1, hoststore.HostEdit{
		ID: web.ID, Name: "stale", Host: "10.0.0.5", User: "ops", Port: 2222, GroupID: prodID,
	}); !errors.Is(err, hoststore.ErrConflict) {
		t.Fatalf("stale revision error = %v, want ErrConflict", err)
	}

	for _, invalid := range []hoststore.HostEdit{
		{Name: "", Host: "10.0.0.5", Port: 22},
		{Name: "bad", Host: "http://10.0.0.5", Port: 22},
		{Name: "bad", Host: "10.0.0.5", Port: 70000},
		{Name: "bad\u0001", Host: "10.0.0.5", Port: 22},
	} {
		if _, err := store.UpsertHost(ctx, rev, invalid); err == nil {
			t.Fatalf("invalid host edit accepted: %+v", invalid)
		}
	}
	if got := mustSnapshot(t, store).Revision; got != rev {
		t.Fatalf("failed validation changed revision: %d != %d", got, rev)
	}
}

func mustIDByName(t *testing.T, entries []hoststore.TreeEntry, name string) string {
	t.Helper()
	for _, entry := range entries {
		if entry.Name == name {
			return entry.ID
		}
		if id := findIDByName(entry.Children, name); id != "" {
			return id
		}
	}
	t.Fatalf("entry %q not found", name)
	return ""
}

func findIDByName(entries []hoststore.TreeEntry, name string) string {
	for _, entry := range entries {
		if entry.Name == name {
			return entry.ID
		}
		if id := findIDByName(entry.Children, name); id != "" {
			return id
		}
	}
	return ""
}

func TestJumperReferencesCascadeAndCycle(t *testing.T) {
	ctx := context.Background()
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: t.TempDir() + "/hosts.db", MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev := int64(1)
	var j1, j2, target string
	rev, j1 = createHost(t, store, rev, hoststore.HostEdit{Name: "j1", Host: "10.0.0.1", Port: 22})
	rev, j2 = createHost(t, store, rev, hoststore.HostEdit{Name: "j2", Host: "10.0.0.2", Port: 22, JumperID: j1})
	rev, target = createHost(t, store, rev, hoststore.HostEdit{Name: "target", Host: "10.0.0.3", Port: 22, JumperID: j2})

	snapshot := mustSnapshot(t, store)
	targetEntry := findEntry(snapshot.Entries, target)
	if targetEntry == nil || targetEntry.JumperID != j2 {
		t.Fatalf("target entry = %+v", targetEntry)
	}
	if len(targetEntry.JumperChain) != 2 {
		t.Fatalf("jumper chain = %+v, want 2 hops", targetEntry.JumperChain)
	}
	if targetEntry.JumperChain[0].HostID != j1 || targetEntry.JumperChain[1].HostID != j2 {
		t.Fatalf("jumper chain order = %+v, want j1 then j2", targetEntry.JumperChain)
	}
	resolved, err := store.ResolveHost(ctx, target)
	if err != nil {
		t.Fatalf("ResolveHost: %v", err)
	}
	if resolved.Host.ID != target || len(resolved.JumperChain) != 2 || resolved.JumperChain[0].ID != j1 || resolved.JumperChain[1].ID != j2 {
		t.Fatalf("resolved host = %+v", resolved)
	}

	rj1, _ := store.GetHost(ctx, j1)
	rj2, _ := store.GetHost(ctx, j2)
	rt, _ := store.GetHost(ctx, target)

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: j1, Name: rj1.Name, Host: "10.0.0.11", User: rj1.User, Port: rj1.Port, GroupID: rj1.GroupID, JumperID: rj1.JumperID, Tags: rj1.Tags,
	})
	if err != nil {
		t.Fatalf("update j1 connection: %v", err)
	}
	rj1After, _ := store.GetHost(ctx, j1)
	rj2After, _ := store.GetHost(ctx, j2)
	rtAfter, _ := store.GetHost(ctx, target)
	if rj1After.RowVersion != rj1.RowVersion+1 || rj2After.RowVersion != rj2.RowVersion+1 || rtAfter.RowVersion != rt.RowVersion+1 {
		t.Fatalf("cascade row versions after j1 host change: j1 %d->%d j2 %d->%d target %d->%d",
			rj1.RowVersion, rj1After.RowVersion, rj2.RowVersion, rj2After.RowVersion, rt.RowVersion, rtAfter.RowVersion)
	}

	rev, unrelated := createHost(t, store, rev, hoststore.HostEdit{Name: "unrelated", Host: "10.0.0.9", Port: 22})
	ru, _ := store.GetHost(ctx, unrelated)
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: unrelated, Name: "unrelated-renamed", Host: ru.Host, User: ru.User, Port: ru.Port, GroupID: ru.GroupID, JumperID: ru.JumperID, Tags: ru.Tags,
	})
	if err != nil {
		t.Fatal(err)
	}
	ruAfter, _ := store.GetHost(ctx, unrelated)
	rtAfter2, _ := store.GetHost(ctx, target)
	if ruAfter.RowVersion != ru.RowVersion+1 || rtAfter2.RowVersion != rtAfter.RowVersion {
		t.Fatalf("display change cascaded unexpectedly: unrelated %d->%d target %d->%d", ru.RowVersion, ruAfter.RowVersion, rtAfter.RowVersion, rtAfter2.RowVersion)
	}

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: j2, Name: "j2-renamed", Host: rj2After.Host, User: rj2After.User, Port: rj2After.Port, GroupID: rj2After.GroupID, JumperID: rj2After.JumperID, Tags: rj2After.Tags,
	})
	if err != nil {
		t.Fatal(err)
	}
	rj2Renamed, _ := store.GetHost(ctx, j2)
	rtAfterRename, _ := store.GetHost(ctx, target)
	if rj2Renamed.RowVersion != rj2After.RowVersion+1 || rtAfterRename.RowVersion != rtAfter.RowVersion {
		t.Fatalf("j2 display change must not cascade: j2 %d->%d target %d->%d", rj2After.RowVersion, rj2Renamed.RowVersion, rtAfter.RowVersion, rtAfterRename.RowVersion)
	}

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: j2, Name: rj2Renamed.Name, Host: rj2Renamed.Host, User: rj2Renamed.User, Port: rj2Renamed.Port, GroupID: rj2Renamed.GroupID,
		PasswordEnc: "ENC(v1:new-jumper-secret)", JumperID: rj2Renamed.JumperID, Tags: rj2Renamed.Tags,
	})
	if err != nil {
		t.Fatal(err)
	}
	rj2Secret, _ := store.GetHost(ctx, j2)
	rtAfterSecret, _ := store.GetHost(ctx, target)
	if rj2Secret.RowVersion != rj2Renamed.RowVersion+1 || rtAfterSecret.RowVersion != rtAfterRename.RowVersion+1 {
		t.Fatalf("j2 secret change cascade: j2 %d->%d target %d->%d", rj2Renamed.RowVersion, rj2Secret.RowVersion, rtAfterRename.RowVersion, rtAfterSecret.RowVersion)
	}

	if _, err := store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: j1, Name: rj1After.Name, Host: "10.0.0.11", User: rj1After.User, Port: rj1After.Port, GroupID: rj1After.GroupID, JumperID: target, Tags: rj1After.Tags,
	}); !errors.Is(err, hoststore.ErrJumperCycle) {
		t.Fatalf("cycle error = %v, want ErrJumperCycle", err)
	}
	if _, err := store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: j1, Name: rj1After.Name, Host: "10.0.0.11", User: rj1After.User, Port: rj1After.Port, GroupID: rj1After.GroupID, JumperID: j1, Tags: rj1After.Tags,
	}); !errors.Is(err, hoststore.ErrJumperCycle) {
		t.Fatalf("self jumper error = %v, want ErrJumperCycle", err)
	}

	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: target, Name: rtAfterSecret.Name, Host: rtAfterSecret.Host, User: rtAfterSecret.User, Port: rtAfterSecret.Port, GroupID: rtAfterSecret.GroupID, JumperID: "", Tags: rtAfterSecret.Tags,
	})
	if err != nil {
		t.Fatalf("clear jumper: %v", err)
	}
	cleared := findEntry(mustSnapshot(t, store).Entries, target)
	if cleared.JumperID != "" || len(cleared.JumperChain) != 0 {
		t.Fatalf("cleared target = %+v", cleared)
	}
}

func createHost(t *testing.T, store *hoststore.Store, revision int64, edit hoststore.HostEdit) (int64, string) {
	t.Helper()
	next, err := store.UpsertHost(context.Background(), revision, edit)
	if err != nil {
		t.Fatalf("UpsertHost %q: %v", edit.Name, err)
	}
	snapshot := mustSnapshot(t, store)
	id := findIDByName(snapshot.Entries, edit.Name)
	if id == "" {
		t.Fatalf("created host %q not found in snapshot", edit.Name)
	}
	return next, id
}

func TestReorderDeleteAndGroupCycles(t *testing.T) {
	ctx := context.Background()
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: t.TempDir() + "/hosts.db", MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev := int64(1)
	rev, g1 := createGroup(t, store, rev, hoststore.GroupEdit{Name: "g1"})
	rev, g2 := createGroup(t, store, rev, hoststore.GroupEdit{Name: "g2"})
	rev, h1 := createHost(t, store, rev, hoststore.HostEdit{Name: "h1", Host: "10.0.0.1", Port: 22, GroupID: g1})
	rev, h2 := createHost(t, store, rev, hoststore.HostEdit{Name: "h2", Host: "10.0.0.2", Port: 22, GroupID: g1})
	rev, h3 := createHost(t, store, rev, hoststore.HostEdit{Name: "h3", Host: "10.0.0.3", Port: 22, GroupID: g1})
	rev, rootHost := createHost(t, store, rev, hoststore.HostEdit{Name: "root-host", Host: "10.0.0.4", Port: 22})

	rev, err = store.ReorderHost(ctx, rev, g1, h3, 0)
	if err != nil {
		t.Fatalf("ReorderHost: %v", err)
	}
	snapshot := mustSnapshot(t, store)
	g1Entry := findEntry(snapshot.Entries, g1)
	if got := entryNames(g1Entry.Children); !slices.Equal(got, []string{"h3", "h1", "h2"}) {
		t.Fatalf("g1 hosts after reorder = %v", got)
	}
	if findEntry(snapshot.Entries, h3).RowVersion != 2 {
		t.Fatalf("reordered host row_version = %d, want 2", findEntry(snapshot.Entries, h3).RowVersion)
	}
	if findEntry(snapshot.Entries, h1).RowVersion != 1 || findEntry(snapshot.Entries, h2).RowVersion != 1 {
		t.Fatal("reorder bumped unrelated sibling row versions")
	}

	rev, err = store.ReorderHost(ctx, rev, g2, h2, 0)
	if err != nil {
		t.Fatalf("move host to g2: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	if findEntry(snapshot.Entries, h2).ParentID != g2 {
		t.Fatalf("h2 parent = %q, want %q", findEntry(snapshot.Entries, h2).ParentID, g2)
	}
	if got := entryNames(findEntry(snapshot.Entries, g1).Children); !slices.Equal(got, []string{"h3", "h1"}) {
		t.Fatalf("g1 after move = %v", got)
	}
	if got := entryNames(findEntry(snapshot.Entries, g2).Children); !slices.Equal(got, []string{"h2"}) {
		t.Fatalf("g2 after move = %v", got)
	}

	rev, err = store.ReorderGroup(ctx, rev, "", g2, 0)
	if err != nil {
		t.Fatalf("reorder groups: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	rootGroups := make([]string, 0)
	for _, entry := range snapshot.Entries {
		if entry.IsGroup {
			rootGroups = append(rootGroups, entry.Name)
		}
	}
	if !slices.Equal(rootGroups, []string{"g2", "g1"}) {
		t.Fatalf("root groups = %v", rootGroups)
	}

	rev, gc := createGroup(t, store, rev, hoststore.GroupEdit{Name: "gc", ParentID: g1})
	if _, err := store.ReorderGroup(ctx, rev, gc, g1, 0); !errors.Is(err, hoststore.ErrGroupCycle) {
		t.Fatalf("group cycle error = %v, want ErrGroupCycle", err)
	}
	if _, err := store.ReorderHost(ctx, rev, g1, h1, 99); err == nil {
		t.Fatal("out-of-range reorder accepted")
	}

	// h2 references h1 as its jumper; deleting h1 must fail while referenced.
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{
		ID: h2, Name: "h2", Host: "10.0.0.2", User: "root", Port: 22, GroupID: g2, JumperID: h1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteHost(ctx, rev, h1); !errors.Is(err, hoststore.ErrJumperReferenced) {
		t.Fatalf("delete referenced error = %v, want ErrJumperReferenced", err)
	}
	var referenced *hoststore.JumperReferencedError
	_, err = store.DeleteHost(ctx, rev, h1)
	if !errors.As(err, &referenced) || len(referenced.Dependents) != 1 || referenced.Dependents[0].ID != h2 {
		t.Fatalf("referenced detail = %+v (%v)", referenced, err)
	}

	// External host referencing h1 blocks deleting group g1.
	rev, ext := createHost(t, store, rev, hoststore.HostEdit{Name: "ext", Host: "10.0.0.9", Port: 22, JumperID: h1})
	if _, err := store.DeleteGroup(ctx, rev, g1); !errors.Is(err, hoststore.ErrJumperReferenced) {
		t.Fatalf("delete group with external jumper = %v, want ErrJumperReferenced", err)
	}
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{ID: ext, Name: "ext", Host: "10.0.0.9", User: "root", Port: 22, JumperID: ""})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = store.UpsertHost(ctx, rev, hoststore.HostEdit{ID: h2, Name: "h2", Host: "10.0.0.2", User: "root", Port: 22, GroupID: g2, JumperID: ""})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = store.DeleteGroup(ctx, rev, g1)
	if err != nil {
		t.Fatalf("DeleteGroup g1: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	if findEntry(snapshot.Entries, g1) != nil || findEntry(snapshot.Entries, gc) != nil ||
		findEntry(snapshot.Entries, h3) != nil || findEntry(snapshot.Entries, h1) != nil {
		t.Fatal("deleted group subtree still present")
	}
	if _, err := store.DeleteHost(ctx, rev, rootHost); err != nil {
		t.Fatalf("delete root host: %v", err)
	}
	if _, err := store.DeleteHost(ctx, snapshot.Revision, rootHost); err == nil {
		t.Fatal("stale revision delete accepted")
	}
}

func createGroup(t *testing.T, store *hoststore.Store, revision int64, edit hoststore.GroupEdit) (int64, string) {
	t.Helper()
	next, err := store.UpsertGroup(context.Background(), revision, edit)
	if err != nil {
		t.Fatalf("UpsertGroup %q: %v", edit.Name, err)
	}
	id := findIDByName(mustSnapshot(t, store).Entries, edit.Name)
	if id == "" {
		t.Fatalf("created group %q not found", edit.Name)
	}
	return next, id
}
