package hoststore_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func stringPointer(value string) *string     { return &value }
func tagsPointer(values ...string) *[]string { return &values }

func TestPathBasedHostAddUpdateDelete(t *testing.T) {
	ctx := context.Background()
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: t.TempDir() + "/hosts.db", MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev := int64(1)

	rev, err = store.AddHostAtPath(ctx, hoststore.AddHostOptions{
		ExpectedRevision: rev,
		GroupPath:        "infra/prod",
		CreateParents:    true,
		Name:             "web",
		Host:             "10.0.0.1",
		User:             "ops",
		Port:             2222,
		KeyPath:          "/keys/web",
		PasswordEnc:      "ENC(v1:web)",
		Tags:             []string{"web"},
	})
	if err != nil {
		t.Fatalf("AddHostAtPath web: %v", err)
	}
	if rev != 2 {
		t.Fatalf("revision = %d, want 2", rev)
	}
	snapshot := mustSnapshot(t, store)
	webEntry := findEntry(snapshot.Entries, findIDByName(snapshot.Entries, "web"))
	if webEntry == nil || webEntry.ParentID != findIDByName(snapshot.Entries, "prod") {
		t.Fatalf("web entry = %+v", webEntry)
	}
	infra := findEntry(snapshot.Entries, findIDByName(snapshot.Entries, "infra"))
	if infra == nil || !infra.IsGroup || len(infra.Children) != 1 || !infra.Children[0].IsGroup || infra.Children[0].Name != "prod" {
		t.Fatalf("infra groups = %+v", infra)
	}

	rev, err = store.AddHostAtPath(ctx, hoststore.AddHostOptions{
		ExpectedRevision: rev,
		GroupPath:        "INFRA/Prod",
		CreateParents:    true,
		Name:             "api",
		Host:             "10.0.0.2",
		Port:             22,
	})
	if err != nil {
		t.Fatalf("AddHostAtPath api case-insensitive: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	if groups := countGroups(snapshot.Entries); groups != 2 {
		t.Fatalf("group count = %d, want 2 (reused)", groups)
	}
	prod := findEntry(snapshot.Entries, findIDByName(snapshot.Entries, "prod"))
	if got := entryNames(prod.Children); !slices.Equal(got, []string{"web", "api"}) {
		t.Fatalf("prod children = %v, want [web api]", got)
	}

	if _, err := store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev - 1, Name: "stale", Host: "10.0.0.50", Port: 22}); !errors.Is(err, hoststore.ErrConflict) {
		t.Fatalf("stale AddHostAtPath = %v, want ErrConflict", err)
	}
	if _, err := store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev, GroupPath: "missing/path", CreateParents: false, Name: "x", Host: "10.0.0.3", Port: 22}); !errors.Is(err, hoststore.ErrGroupNotFound) {
		t.Fatalf("missing path error = %v, want ErrGroupNotFound", err)
	}
	if _, err := store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev, GroupPath: "/bad", CreateParents: true, Name: "x", Host: "10.0.0.3", Port: 22}); err == nil {
		t.Fatal("invalid group path accepted")
	}
	rev, err = store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev, Name: "collision", Host: "10.0.0.4", Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev, GroupPath: "collision", CreateParents: true, Name: "x", Host: "10.0.0.5", Port: 22}); !errors.Is(err, hoststore.ErrGroupPathConflict) {
		t.Fatalf("path collision error = %v, want ErrGroupPathConflict", err)
	}
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "dup"})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "DUP"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddHostAtPath(ctx, hoststore.AddHostOptions{ExpectedRevision: rev, GroupPath: "dup", Name: "x", Host: "10.0.0.5", Port: 22}); !errors.Is(err, hoststore.ErrGroupAmbiguous) {
		t.Fatalf("ambiguous path error = %v, want ErrGroupAmbiguous", err)
	}

	// Entry-level patch update.
	webRecord, err := store.GetHost(ctx, webEntry.ID)
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "ENC(v1:web-new)"
	rev, err = store.UpdateHostByRowVersion(ctx, webEntry.ID, webRecord.RowVersion, hoststore.HostPatch{
		Name:          stringPointer("web-renamed"),
		PasswordEnc:   &newPassword,
		Tags:          tagsPointer("prod", "web"),
		GroupPath:     stringPointer("infra/staging"),
		CreateParents: true,
	})
	if err != nil {
		t.Fatalf("UpdateHostByRowVersion: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	updated := findEntry(snapshot.Entries, webEntry.ID)
	if updated == nil || updated.Name != "web-renamed" || updated.RowVersion != 2 || !slices.Equal(updated.Tags, []string{"prod", "web"}) {
		t.Fatalf("updated web = %+v", updated)
	}
	if updated.ParentID != findIDByName(snapshot.Entries, "staging") {
		t.Fatalf("web parent = %q, want staging", updated.ParentID)
	}
	updatedRecord, _ := store.GetHost(ctx, webEntry.ID)
	if updatedRecord.PasswordEnc != newPassword || updatedRecord.User != "ops" || updatedRecord.Port != 2222 || updatedRecord.KeyPath != "/keys/web" {
		t.Fatalf("updated record = %+v", updatedRecord)
	}

	if _, err := store.UpdateHostByRowVersion(ctx, webEntry.ID, webRecord.RowVersion, hoststore.HostPatch{Name: stringPointer("stale")}); !errors.Is(err, hoststore.ErrRowConflict) {
		t.Fatalf("stale row update = %v, want ErrRowConflict", err)
	}
	// nil fields keep existing values; empty password clears it.
	rev, err = store.UpdateHostByRowVersion(ctx, webEntry.ID, updated.RowVersion, hoststore.HostPatch{PasswordEnc: stringPointer("")})
	if err != nil {
		t.Fatalf("clear password update: %v", err)
	}
	clearedRecord, _ := store.GetHost(ctx, webEntry.ID)
	if clearedRecord.PasswordEnc != "" || clearedRecord.Name != "web-renamed" || len(clearedRecord.Tags) != 2 {
		t.Fatalf("cleared record = %+v", clearedRecord)
	}

	// Jumper patch with row-version-pinned target.
	rev, b1ID := addPathHost(t, store, rev, "b1", "10.0.0.9", 22, "")
	rev, b2ID := addPathHost(t, store, rev, "b2", "10.0.0.8", 22, b1ID)
	b2, _ := store.GetHost(ctx, b2ID)
	rev, targetID := addPathHost(t, store, rev, "target", "10.0.0.7", 22, "")
	target, _ := store.GetHost(ctx, targetID)
	if _, err := store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{
		JumperID: stringPointer(b2ID), JumperRowVersion: b2.RowVersion + 999,
	}); !errors.Is(err, hoststore.ErrRowConflict) {
		t.Fatalf("stale jumper ref = %v, want ErrRowConflict", err)
	}
	rev, err = store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{
		JumperID: stringPointer(b2ID), JumperRowVersion: b2.RowVersion,
	})
	if err != nil {
		t.Fatalf("set jumper: %v", err)
	}
	snapshot = mustSnapshot(t, store)
	targetEntry := findEntry(snapshot.Entries, targetID)
	if targetEntry == nil || len(targetEntry.JumperChain) != 2 || targetEntry.JumperChain[0].HostID != b1ID || targetEntry.JumperChain[1].HostID != b2ID {
		t.Fatalf("target jumper chain = %+v", targetEntry)
	}
	// nil JumperID keeps existing jumper; display patch does not cascade.
	target, _ = store.GetHost(ctx, targetID)
	b1Before, _ := store.GetHost(ctx, b1ID)
	rev, err = store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{Name: stringPointer("target-renamed")})
	if err != nil {
		t.Fatal(err)
	}
	b1After, _ := store.GetHost(ctx, b1ID)
	if b1After.RowVersion != b1Before.RowVersion {
		t.Fatal("display update cascaded to jumper")
	}
	// Empty JumperID clears.
	target, _ = store.GetHost(ctx, targetID)
	rev, err = store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{JumperID: stringPointer("")})
	if err != nil {
		t.Fatalf("clear jumper: %v", err)
	}
	if entry := findEntry(mustSnapshot(t, store).Entries, targetID); entry.JumperID != "" || len(entry.JumperChain) != 0 {
		t.Fatalf("cleared jumper = %+v", entry)
	}

	// DeleteHostByRowVersion guards.
	b2, _ = store.GetHost(ctx, b2ID)
	if _, err := store.DeleteHostByRowVersion(ctx, b2ID, b2.RowVersion-1); !errors.Is(err, hoststore.ErrRowConflict) {
		t.Fatalf("stale delete = %v, want ErrRowConflict", err)
	}
	target, _ = store.GetHost(ctx, targetID)
	rev, err = store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{JumperID: stringPointer(b2ID), JumperRowVersion: b2.RowVersion})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteHostByRowVersion(ctx, b2ID, b2.RowVersion); !errors.Is(err, hoststore.ErrJumperReferenced) {
		t.Fatalf("delete referenced = %v, want ErrJumperReferenced", err)
	}
	target, _ = store.GetHost(ctx, targetID)
	rev, err = store.UpdateHostByRowVersion(ctx, targetID, target.RowVersion, hoststore.HostPatch{JumperID: stringPointer("")})
	if err != nil {
		t.Fatal(err)
	}
	target, _ = store.GetHost(ctx, targetID)
	rev, err = store.DeleteHostByRowVersion(ctx, targetID, target.RowVersion)
	if err != nil {
		t.Fatalf("DeleteHostByRowVersion: %v", err)
	}
	if findEntry(mustSnapshot(t, store).Entries, targetID) != nil {
		t.Fatal("target survived delete")
	}
	_ = rev
}

func countGroups(entries []hoststore.TreeEntry) int {
	count := 0
	for _, entry := range entries {
		if entry.IsGroup {
			count++
			count += countGroups(entry.Children)
		}
	}
	return count
}

func addPathHost(t *testing.T, store *hoststore.Store, revision int64, name, host string, port int, jumperID string) (int64, string) {
	t.Helper()
	revision, err := store.AddHostAtPath(context.Background(), hoststore.AddHostOptions{
		ExpectedRevision: revision,
		Name:             name,
		Host:             host,
		Port:             port,
		JumperID:         jumperID,
	})
	if err != nil {
		t.Fatalf("AddHostAtPath %s: %v", name, err)
	}
	snapshot := mustSnapshot(t, store)
	id := findIDByName(snapshot.Entries, name)
	if id == "" {
		t.Fatalf("host %s not found", name)
	}
	return revision, id
}

func TestSharedHostImportReuseCreateAndChain(t *testing.T) {
	ctx := context.Background()
	codec := fakeCodec{}
	path := t.TempDir() + "/hosts.db"
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: path, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev := int64(1)
	// Seed existing shared bastion chain h0 (root) <- h1 (jumper_id=h0).
	h0Enc, _ := codec.Encrypt("jump-pass")
	h1Enc, _ := codec.Encrypt("edge-pass")
	rev, err = store.AddHostAtPath(ctx, hoststore.AddHostOptions{
		ExpectedRevision: rev, Name: "bastion", Host: "10.0.0.9", User: "root", Port: 22, PasswordEnc: h0Enc,
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mustSnapshot(t, store)
	h0ID := findIDByName(snapshot.Entries, "bastion")
	rev, err = store.AddHostAtPath(ctx, hoststore.AddHostOptions{
		ExpectedRevision: rev, Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, PasswordEnc: h1Enc, JumperID: h0ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot = mustSnapshot(t, store)
	h1ID := findIDByName(snapshot.Entries, "edge")
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "imported"})
	if err != nil {
		t.Fatal(err)
	}
	groupID := findIDByName(mustSnapshot(t, store).Entries, "imported")

	h1 := hoststore.SharedHostInput{Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, Password: "edge-pass"}
	h0 := hoststore.SharedHostInput{Name: "bastion", Host: "10.0.0.9", User: "root", Port: 22, Password: "jump-pass", Jumper: &h1}
	target := hoststore.SharedHostInput{Name: "shared-web", Host: "10.0.0.1", User: "ops", Port: 2222, KeyPath: "/share/key", Password: "target-pass", Jumper: &h0}

	preview, err := store.PreviewSharedHostImport(ctx, target, codec)
	if err != nil {
		t.Fatalf("PreviewSharedHostImport: %v", err)
	}
	if len(preview.Hops) != 2 || !preview.Hops[0].Reuse || preview.Hops[0].HostID != h0ID || !preview.Hops[1].Reuse || preview.Hops[1].HostID != h1ID {
		t.Fatalf("preview = %+v", preview)
	}

	rev, result, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{
		ExpectedRevision: rev,
		GroupID:          groupID,
		Target:           target,
		Codec:            codec,
	})
	if err != nil {
		t.Fatalf("ImportSharedHost: %v", err)
	}
	if result.HostID == "" || len(result.JumperHostIDs) != 2 || result.JumperHostIDs[0] != h0ID || result.JumperHostIDs[1] != h1ID || len(result.CreatedJumperIDs) != 0 {
		t.Fatalf("import result = %+v", result)
	}
	snapshot = mustSnapshot(t, store)
	imported := findEntry(snapshot.Entries, result.HostID)
	if imported == nil || imported.ParentID != groupID || len(imported.JumperChain) != 2 || imported.JumperChain[0].HostID != h0ID || imported.JumperChain[1].HostID != h1ID {
		t.Fatalf("imported entry = %+v", imported)
	}
	importedRecord, _ := store.GetHost(ctx, result.HostID)
	if importedRecord.PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("target-pass")) {
		t.Fatalf("imported password = %q", importedRecord.PasswordEnc)
	}
	if groups := countGroups(snapshot.Entries); groups != 1 {
		t.Fatalf("unexpected new groups: %d", groups)
	}

	// Second import of the same share reuses the existing jumpers and creates a new target.
	rev, result2, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{
		ExpectedRevision: rev, GroupID: groupID, Target: target, Codec: codec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result2.HostID == result.HostID || len(result2.JumperHostIDs) != 2 || result2.JumperHostIDs[0] != h0ID || result2.JumperHostIDs[1] != h1ID || len(result2.CreatedJumperIDs) != 0 {
		t.Fatalf("second import result = %+v", result2)
	}
	snapshot = mustSnapshot(t, store)
	if names := entryNames(snapshot.Entries); slices.Contains(names, "bastion") == false {
		t.Fatalf("existing jumpers lost: %v", names)
	}
	totalRootHosts := len(rootEntries(snapshot.Entries, false))
	if totalRootHosts != 2 {
		t.Fatalf("root host count = %d, want 2 (no duplicates created)", totalRootHosts)
	}

	// Unknown chain parts are created as new root hosts; non-root target placement remains.
	h1New := hoststore.SharedHostInput{Name: "new-hop", Host: "10.0.0.20", User: "root", Port: 22, Password: "hop-pass"}
	h0New := hoststore.SharedHostInput{Name: "new-edge", Host: "10.0.0.21", User: "root", Port: 22, Password: "edge2-pass", Jumper: &h1New}
	targetNew := hoststore.SharedHostInput{Name: "new-target", Host: "10.0.0.22", User: "root", Port: 22, Jumper: &h0New}
	preview2, err := store.PreviewSharedHostImport(ctx, targetNew, codec)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview2.Hops) != 2 || preview2.Hops[0].Reuse || preview2.Hops[1].Reuse {
		t.Fatalf("new preview = %+v", preview2)
	}
	rev, result3, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{ExpectedRevision: rev, Target: targetNew, Codec: codec})
	if err != nil {
		t.Fatal(err)
	}
	if len(result3.JumperHostIDs) != 2 || len(result3.CreatedJumperIDs) != 2 {
		t.Fatalf("new import result = %+v", result3)
	}
	entry3 := findEntry(mustSnapshot(t, store).Entries, result3.HostID)
	if entry3 == nil || entry3.ParentID != "" || len(entry3.JumperChain) != 2 || entry3.JumperChain[0].Name != "new-edge" || entry3.JumperChain[1].Name != "new-hop" {
		t.Fatalf("new target entry = %+v", entry3)
	}
	hopEnc, _ := store.GetHost(ctx, result3.JumperHostIDs[1])
	if hopEnc.PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("hop-pass")) {
		t.Fatalf("new hop password = %q", hopEnc.PasswordEnc)
	}

	// Stale revision and invalid group fail closed.
	if _, _, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{ExpectedRevision: rev - 1, Target: targetNew, Codec: codec}); !errors.Is(err, hoststore.ErrConflict) {
		t.Fatalf("stale import = %v, want ErrConflict", err)
	}
	if _, _, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{ExpectedRevision: rev, GroupID: "missing-group", Target: targetNew, Codec: codec}); err == nil {
		t.Fatal("import accepted missing group")
	}
	// Secrets require a codec.
	noCodecTarget := hoststore.SharedHostInput{Name: "x", Host: "10.0.0.30", Port: 22, Password: "plain"}
	if _, _, err := store.ImportSharedHost(ctx, hoststore.SharedHostImportOptions{ExpectedRevision: rev, Target: noCodecTarget}); err == nil {
		t.Fatal("share import accepted secret without codec")
	}
}
