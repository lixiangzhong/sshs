package hoststore_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) (keyType, publicKey, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()), ssh.FingerprintSHA256(key)
}

func TestHostKeysTrustCheckReplaceAndRevisionIsolation(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/hosts.db"
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: path, MasterKey: "master"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rev := int64(1)
	rev, hostID := createHost(t, store, rev, hoststore.HostEdit{Name: "web", Host: "10.0.0.1", Port: 2222})
	rev, otherHost := createHost(t, store, rev, hoststore.HostEdit{Name: "web-alias", Host: "10.0.0.1", Port: 2222})
	rev, _ = createHost(t, store, rev, hoststore.HostEdit{Name: "default-port", Host: "10.0.0.3", Port: 0})

	before := mustSnapshot(t, store)
	hostBefore, err := store.GetHost(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}

	type1, pub1, fp1 := testHostKey(t)
	type2, pub2, fp2 := testHostKey(t)

	result, err := store.CheckHostKey(ctx, hostID, type1, pub1, fp1)
	if err != nil || result.Status != hoststore.HostKeyUnknown {
		t.Fatalf("unknown check = %+v, %v", result, err)
	}
	if err := store.TrustHostKey(ctx, hostID, type1, pub1, fp1); err != nil {
		t.Fatalf("TrustHostKey: %v", err)
	}
	if err := store.TrustHostKey(ctx, hostID, type1, pub1, fp1); err != nil {
		t.Fatalf("idempotent TrustHostKey: %v", err)
	}
	after := mustSnapshot(t, store)
	hostAfter, _ := store.GetHost(ctx, hostID)
	if after.Revision != before.Revision || hostAfter.RowVersion != hostBefore.RowVersion {
		t.Fatalf("trust write changed config state: revision %d->%d row_version %d->%d", before.Revision, after.Revision, hostBefore.RowVersion, hostAfter.RowVersion)
	}

	result, err = store.CheckHostKey(ctx, hostID, type1, pub1, fp1)
	if err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("matched check = %+v, %v", result, err)
	}
	result, err = store.CheckHostKey(ctx, hostID, type2, pub2, fp2)
	if err != nil || result.Status != hoststore.HostKeyMismatch || len(result.Stored) != 1 || result.Stored[0].Fingerprint != fp1 {
		t.Fatalf("mismatch check = %+v, %v", result, err)
	}
	if err := store.TrustHostKey(ctx, hostID, type2, pub2, fp2); !errors.Is(err, hoststore.ErrHostKeyChanged) {
		t.Fatalf("trust conflicting key = %v, want ErrHostKeyChanged", err)
	}
	if err := store.ReplaceHostKey(ctx, hostID, type2, pub2, fp2); err != nil {
		t.Fatalf("ReplaceHostKey: %v", err)
	}
	result, err = store.CheckHostKey(ctx, hostID, type2, pub2, fp2)
	if err != nil || result.Status != hoststore.HostKeyMatched {
		t.Fatalf("replaced check = %+v, %v", result, err)
	}
	result, err = store.CheckHostKey(ctx, hostID, type1, pub1, fp1)
	if err != nil || result.Status != hoststore.HostKeyMismatch || result.Stored[0].Fingerprint != fp2 {
		t.Fatalf("old key check = %+v, %v", result, err)
	}

	byAddress, err := store.CheckHostKeyByAddress(ctx, "10.0.0.1", 2222, type2, pub2, fp2)
	if err != nil || byAddress.Status != hoststore.HostKeyMatched {
		t.Fatalf("address matched = %+v, %v", byAddress, err)
	}
	byAddress, err = store.CheckHostKeyByAddress(ctx, "10.0.0.1", 2222, type1, pub1, fp1)
	if err != nil || byAddress.Status != hoststore.HostKeyMismatch {
		t.Fatalf("address mismatch = %+v, %v", byAddress, err)
	}
	if err := store.ReplaceHostKey(ctx, otherHost, type1, pub1, fp1); err != nil {
		t.Fatal(err)
	}
	byAddress, err = store.CheckHostKeyByAddress(ctx, "10.0.0.1", 2222, type1, pub1, fp1)
	if err != nil || byAddress.Status != hoststore.HostKeyMatched {
		t.Fatalf("address alias matched = %+v, %v", byAddress, err)
	}
	byAddress, err = store.CheckHostKeyByAddress(ctx, "10.0.0.1", 22, type1, pub1, fp1)
	if err != nil || byAddress.Status != hoststore.HostKeyUnknown {
		t.Fatalf("wrong port = %+v, %v", byAddress, err)
	}
	rev, _ = createHost(t, store, rev, hoststore.HostEdit{Name: "other", Host: "10.0.0.4", Port: 22})
	byAddress, err = store.CheckHostKeyByAddress(ctx, "10.0.0.4", 22, type1, pub1, fp1)
	if err != nil || byAddress.Status != hoststore.HostKeyUnknown {
		t.Fatalf("unknown address = %+v, %v", byAddress, err)
	}

	if err := store.TrustHostKey(ctx, "", type1, pub1, fp1); !errors.Is(err, hoststore.ErrNotFound) {
		t.Fatalf("trust missing host = %v", err)
	}
	if err := store.TrustHostKey(ctx, hostID, "ssh-ed25519", "not-base64", fp1); err == nil {
		t.Fatal("trust accepted invalid public key")
	}
	if err := store.TrustHostKey(ctx, hostID, type1, pub1, "SHA256:invalid"); err == nil {
		t.Fatal("trust accepted mismatched fingerprint")
	}

	readonly, err := hoststore.Open(ctx, hoststore.OpenOptions{Path: path, MasterKey: "master", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := readonly.TrustHostKey(ctx, hostID, type1, pub1, fp1); !errors.Is(err, hoststore.ErrReadOnly) {
		t.Fatalf("readonly trust = %v, want ErrReadOnly", err)
	}
	if err := readonly.ReplaceHostKey(ctx, hostID, type1, pub1, fp1); !errors.Is(err, hoststore.ErrReadOnly) {
		t.Fatalf("readonly replace = %v, want ErrReadOnly", err)
	}
	if _, err := readonly.CheckHostKey(ctx, hostID, type2, pub2, fp2); err != nil {
		t.Fatalf("readonly check: %v", err)
	}
	_ = readonly.Close()

	// Deleting a host cascades its trust rows.
	if _, err := store.DeleteHost(ctx, rev, hostID); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	raw, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var count int
	if err := raw.QueryRow(`SELECT count(*) FROM host_keys WHERE host_id = ?`, hostID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("host_keys rows after host delete = %d, want 0", count)
	}

	// Corrupt a stored row and verify fail-closed behavior.
	current, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev2, corruptHost := createHost(t, store, current, hoststore.HostEdit{Name: "corrupt", Host: "10.0.0.9", Port: 22})
	_ = rev2
	if err := store.TrustHostKey(ctx, corruptHost, type1, pub1, fp1); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE host_keys SET public_key = 'broken' WHERE host_id = ?`, corruptHost); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckHostKey(ctx, corruptHost, type1, pub1, fp1); !errors.Is(err, hoststore.ErrHostKeyCorrupt) {
		t.Fatalf("corrupt host key error = %v, want ErrHostKeyCorrupt", err)
	}
}

func TestHostRefFormula(t *testing.T) {
	got := hoststore.HostRef("inst-1", "host-1", 1)
	const want = "host_2303a57dc69cc4e083d3002dc37c64d5b703850b23cb6b1f199d40e70173f333"
	if got != want {
		t.Fatalf("HostRef = %q, want %q", got, want)
	}
	if hoststore.HostRef("inst-1", "host-1", 2) == got {
		t.Fatal("HostRef did not change with row version")
	}
}
