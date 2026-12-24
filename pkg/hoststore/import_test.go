package hoststore_test

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

type fakeCodec struct{}

func (fakeCodec) Encrypt(plain string) (string, error) {
	return "enc:" + base64.StdEncoding.EncodeToString([]byte(plain)), nil
}

func (fakeCodec) Decrypt(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if strings.HasPrefix(stored, "enc:") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, "enc:"))
		if err != nil {
			return "", err
		}
		return string(decoded), nil
	}
	return stored, nil
}

func TestCreateWithImportMappingAndPlaintextEncryption(t *testing.T) {
	ctx := context.Background()
	codec := fakeCodec{}
	node := func(name, host, password string) hoststore.ImportNode {
		return hoststore.ImportNode{Name: name, Host: host, Port: 22, Password: password}
	}
	bastionHop := node("bastion", "10.0.0.9", "jump-pass")
	edgeHop := node("edge", "10.0.0.8", "edge-pass")
	bastionHop.Jumper = &edgeHop

	// web3 uses the same fields as the nested hop "edge" but as its first hop.
	soloEdge := node("edge", "10.0.0.8", "edge-pass")

	web1 := hoststore.ImportNode{
		Name:       "web1",
		Host:       "10.0.0.1",
		User:       "ops",
		Port:       2222,
		KeyPath:    "/keys/web1",
		Password:   "p1",
		Passphrase: "s1",
		Tags:       []string{"web", "PROD", "web"},
		Jumper:     &bastionHop,
	}
	web2 := hoststore.ImportNode{
		Name:     "web2",
		Host:     "10.0.0.1",
		Port:     2222,
		Password: "enc:" + base64.StdEncoding.EncodeToString([]byte("p2")),
		Jumper:   &bastionHop,
	}
	web3 := hoststore.ImportNode{
		Name:   "web3",
		Host:   "10.0.0.3",
		Port:   22,
		Jumper: &soloEdge,
	}
	rootHost := hoststore.ImportNode{Name: "root-host", Host: "10.0.0.100", Port: 0}
	bastion := hoststore.ImportNode{Name: "bastion", Host: "10.0.0.9", Port: 22, Password: "jump-pass"}
	payload := hoststore.ImportPayload{
		Codec: codec,
		Nodes: []hoststore.ImportNode{
			rootHost,
			{IsGroup: true, Name: "prod", Children: []hoststore.ImportNode{web1, web2, web3}},
			bastion,
		},
	}
	type1, pub1, fp1 := testHostKey(t)
	type2, pub2, fp2 := testHostKey(t)
	hostKeys := map[string][]hoststore.HostKeyRecord{
		hoststore.NormalizeHostAddress("10.0.0.1", 2222): {{KeyType: type1, PublicKey: pub1, Fingerprint: fp1}},
		hoststore.NormalizeHostAddress("10.0.0.9", 22):   {{KeyType: type2, PublicKey: pub2, Fingerprint: fp2}},
	}
	importedFrom := &hoststore.ImportedFrom{
		Path:          "/tmp/legacy/.sshs.yaml",
		CanonicalPath: "/tmp/legacy/.sshs.yaml",
		SHA256:        "abc123",
		ImportedAt:    "2026-12-23T00:00:00Z",
	}
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{
		Path:              t.TempDir() + "/hosts.db",
		MasterKey:         "master",
		Import:            &payload,
		ImportedFrom:      importedFrom,
		HostKeysByAddress: hostKeys,
	})
	if err != nil {
		t.Fatalf("Create with import: %v", err)
	}
	defer store.Close()
	snapshot := mustSnapshot(t, store)
	if snapshot.Revision != 1 {
		t.Fatalf("revision = %d, want 1", snapshot.Revision)
	}
	if !strings.Contains(snapshot.ImportedFrom, "/tmp/legacy/.sshs.yaml") || !strings.Contains(snapshot.ImportedFrom, "abc123") {
		t.Fatalf("imported_from = %q", snapshot.ImportedFrom)
	}
	if len(snapshot.Entries) == 0 {
		t.Fatal("empty snapshot after import")
	}
	rootNames := entryNames(rootEntries(snapshot.Entries, false))
	if len(rootNames) < 4 {
		t.Fatalf("root host names = %v", rootNames)
	}
	if rootNames[0] != "root-host" {
		t.Fatalf("root host ordering = %v, want root-host first", rootNames)
	}

	prod := findEntry(snapshot.Entries, findIDByName(snapshot.Entries, "prod"))
	if prod == nil || len(prod.Children) != 3 {
		t.Fatalf("prod children = %+v", prod)
	}
	web1Entry := prod.Children[0]
	web2Entry := prod.Children[1]
	web3Entry := prod.Children[2]
	if web1Entry.Name != "web1" || web1Entry.User != "ops" || web1Entry.Port != 2222 ||
		!web1Entry.HasPassword || !web1Entry.HasPassphrase || web1Entry.KeyPath != "/keys/web1" {
		t.Fatalf("web1 entry = %+v", web1Entry)
	}
	if got := web1Entry.Tags; len(got) != 2 || got[0] != "web" || got[1] != "PROD" {
		t.Fatalf("web1 tags = %v", got)
	}
	if len(web1Entry.JumperChain) != 2 || web1Entry.JumperChain[0].Name != "bastion" || web1Entry.JumperChain[1].Name != "edge" {
		t.Fatalf("web1 jumper chain = %+v", web1Entry.JumperChain)
	}
	bastionID := findIDByName(snapshot.Entries, "bastion")
	edgeID := web1Entry.JumperChain[1].HostID
	if web1Entry.JumperChain[0].HostID != bastionID || web1Entry.JumperID != edgeID {
		t.Fatalf("jumper ids: web1.JumperID=%q bastion=%q chain=%+v", web1Entry.JumperID, bastionID, web1Entry.JumperChain)
	}
	if web2Entry.JumperID != edgeID || len(web2Entry.JumperChain) != 2 {
		t.Fatalf("web2 did not reuse jumper hosts: %+v", web2Entry)
	}
	if web3Entry.Name != "web3" || len(web3Entry.JumperChain) != 1 || web3Entry.JumperChain[0].HostID == edgeID {
		t.Fatalf("web3 jumper dedupe ignored upstream: %+v", web3Entry)
	}

	web1Record, err := store.GetHost(ctx, web1Entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if web1Record.PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("p1")) {
		t.Fatalf("web1 password not encrypted on import: %q", web1Record.PasswordEnc)
	}
	if strings.Contains(web1Record.PasswordEnc, "p1") {
		t.Fatalf("web1 plaintext leaked: %q", web1Record.PasswordEnc)
	}
	web2Record, err := store.GetHost(ctx, web2Entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if web2Record.PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("p2")) {
		t.Fatalf("web2 password not encrypted on import: %q", web2Record.PasswordEnc)
	}
	rootHostID := findIDByName(snapshot.Entries, "root-host")
	rootRecord, err := store.GetHost(ctx, rootHostID)
	if err != nil {
		t.Fatal(err)
	}
	if rootRecord.User != "root" || rootRecord.Port != 22 {
		t.Fatalf("root host defaults = %+v", rootRecord)
	}

	resolved, err := store.ResolveHost(ctx, web1Entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved.JumperChain) != 2 || resolved.JumperChain[0].ID != bastionID || resolved.JumperChain[1].ID != edgeID {
		t.Fatalf("resolved chain = %+v", resolved.JumperChain)
	}
	if resolved.JumperChain[0].PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("jump-pass")) ||
		resolved.JumperChain[1].PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("edge-pass")) {
		t.Fatalf("jumper secrets = %+v", resolved.JumperChain)
	}

	if result, err := store.CheckHostKey(ctx, web1Entry.ID, type1, pub1, fp1); err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("web1 host key = %+v, %v", result, err)
	}
	if result, err := store.CheckHostKey(ctx, web2Entry.ID, type1, pub1, fp1); err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("web2 host key = %+v, %v", result, err)
	}
	if result, err := store.CheckHostKey(ctx, bastionID, type2, pub2, fp2); err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("bastion host key = %+v, %v", result, err)
	}
}

func rootEntries(entries []hoststore.TreeEntry, groups bool) []hoststore.TreeEntry {
	var result []hoststore.TreeEntry
	for _, entry := range entries {
		if entry.IsGroup == groups {
			result = append(result, entry)
		}
	}
	return result
}

func TestReplaceAllRotatesInstanceAndRollsBackOnError(t *testing.T) {
	ctx := context.Background()
	codec := fakeCodec{}
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: t.TempDir() + "/hosts.db", MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev, oldHost := createHost(t, store, 1, hoststore.HostEdit{Name: "old", Host: "10.0.0.1", Port: 22})
	type1, pub1, fp1 := testHostKey(t)
	if err := store.TrustHostKey(ctx, oldHost, type1, pub1, fp1); err != nil {
		t.Fatal(err)
	}
	before := mustSnapshot(t, store)

	payload := hoststore.ImportPayload{
		Codec: codec,
		Nodes: []hoststore.ImportNode{
			{IsGroup: true, Name: "new-group", Children: []hoststore.ImportNode{
				{Name: "new-host", Host: "10.0.0.2", Port: 2202, Password: "secret"},
			}},
		},
	}
	importedFrom := &hoststore.ImportedFrom{Path: "/tmp/new.yaml", CanonicalPath: "/tmp/new.yaml", SHA256: "def456", ImportedAt: "2026-12-23T00:00:00Z"}
	type2, pub2, fp2 := testHostKey(t)
	newKeys := map[string][]hoststore.HostKeyRecord{
		hoststore.NormalizeHostAddress("10.0.0.2", 2202): {{KeyType: type2, PublicKey: pub2, Fingerprint: fp2}},
	}
	next, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{
		ExpectedRevision:  rev,
		Import:            payload,
		ImportedFrom:      importedFrom,
		HostKeysByAddress: newKeys,
	})
	if err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}
	if next != rev+1 {
		t.Fatalf("revision after ReplaceAll = %d, want %d", next, rev+1)
	}
	after := mustSnapshot(t, store)
	if after.InstanceID == before.InstanceID {
		t.Fatal("ReplaceAll did not rotate instance_id")
	}
	if findEntry(after.Entries, oldHost) != nil {
		t.Fatal("old host survived ReplaceAll")
	}
	newHostID := findIDByName(after.Entries, "new-host")
	if newHostID == "" {
		t.Fatalf("new host missing: %+v", after.Entries)
	}
	newRecord, err := store.GetHost(ctx, newHostID)
	if err != nil {
		t.Fatal(err)
	}
	if newRecord.PasswordEnc != "enc:"+base64.StdEncoding.EncodeToString([]byte("secret")) {
		t.Fatalf("new host secret = %q", newRecord.PasswordEnc)
	}
	if result, err := store.CheckHostKey(ctx, newHostID, type2, pub2, fp2); err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("new host key = %+v, %v", result, err)
	}
	if !strings.Contains(after.ImportedFrom, "def456") {
		t.Fatalf("imported_from = %q", after.ImportedFrom)
	}

	// Stale revision leaves the database untouched.
	if _, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{ExpectedRevision: rev, Import: payload}); !errors.Is(err, hoststore.ErrConflict) {
		t.Fatalf("stale ReplaceAll error = %v, want ErrConflict", err)
	}
	if got := mustSnapshot(t, store); got.Revision != next || got.InstanceID != after.InstanceID {
		t.Fatalf("stale ReplaceAll changed store: %+v", got)
	}

	// Invalid imports roll back entirely.
	badTag := hoststore.ImportPayload{Codec: codec, Nodes: []hoststore.ImportNode{{Name: "x", Host: "10.0.0.3", Port: 22, Tags: []string{""}}}}
	if _, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{ExpectedRevision: next, Import: badTag}); err == nil {
		t.Fatal("ReplaceAll accepted invalid tags")
	}
	noCodec := hoststore.ImportPayload{Nodes: []hoststore.ImportNode{{Name: "x", Host: "10.0.0.3", Port: 22, Password: "plain"}}}
	if _, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{ExpectedRevision: next, Import: noCodec}); err == nil {
		t.Fatal("ReplaceAll accepted secrets without a codec")
	}
	decryptFail := hoststore.ImportPayload{Codec: failingCodec{}, Nodes: []hoststore.ImportNode{{Name: "x", Host: "10.0.0.3", Port: 22, Password: "enc:!!!"}}}
	if _, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{ExpectedRevision: next, Import: decryptFail}); err == nil {
		t.Fatal("ReplaceAll accepted undecryptable ciphertext")
	}
	if got := mustSnapshot(t, store); got.Revision != next || got.InstanceID != after.InstanceID || findEntry(got.Entries, newHostID) == nil {
		t.Fatalf("failed ReplaceAll mutated store: %+v", got)
	}
}

type failingCodec struct{}

func (failingCodec) Encrypt(string) (string, error) { return "", errors.New("encrypt failed") }
func (failingCodec) Decrypt(string) (string, error) { return "", errors.New("decrypt failed") }

func TestReplaceAllClearsExistingJumperReferences(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: filepath.Join(dir, "hosts.db"), MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev, err := store.UpsertHost(ctx, 1, hoststore.HostEdit{Name: "jump", Host: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	snap := mustSnapshot(t, store)
	jumpID := snap.Entries[0].ID
	if _, err := store.UpsertHost(ctx, rev, hoststore.HostEdit{Name: "target", Host: "10.0.0.2", JumperID: jumpID}); err != nil {
		t.Fatal(err)
	}
	current, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceAll(ctx, hoststore.ReplaceOptions{
		ExpectedRevision: current,
		Import:           hoststore.ImportPayload{Nodes: []hoststore.ImportNode{{Name: "fresh", Host: "10.0.0.3"}}},
	}); err != nil {
		t.Fatalf("ReplaceAll with existing jumper chain: %v", err)
	}
	after := mustSnapshot(t, store)
	if len(after.Entries) != 1 || after.Entries[0].Name != "fresh" {
		t.Fatalf("replaced tree = %+v", after.Entries)
	}
}
