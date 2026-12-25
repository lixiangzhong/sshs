package hoststore

import "testing"

func TestHostSeedMatchRulesSharedByImportAndShare(t *testing.T) {
	seed := importHostSeed{
		name: "edge", host: "10.0.0.8", user: "root", port: 22,
		keyPath: "/key", passwordPlain: "pass", passphrasePlain: "phrase",
	}
	states := []hostSeedMatch{
		{ID: "self", JumperID: "", Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, KeyPath: "/key", PasswordPlain: "pass", PassphrasePlain: "phrase"},
		{ID: "wrong-prev", JumperID: "other", Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, KeyPath: "/key", PasswordPlain: "pass", PassphrasePlain: "phrase"},
		{ID: "unmatchable", JumperID: "", Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, KeyPath: "/key", PasswordPlain: "pass", PassphrasePlain: "phrase", Unmatchable: true},
		{ID: "match", JumperID: "", Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, KeyPath: "/key", PasswordPlain: "pass", PassphrasePlain: "phrase"},
		{ID: "later", JumperID: "", Name: "edge", Host: "10.0.0.8", User: "root", Port: 22, KeyPath: "/key", PasswordPlain: "pass", PassphrasePlain: "phrase"},
	}
	if got := findHostSeedMatch(states, seed, "", "self"); got != 3 {
		t.Fatalf("first non-excluded match = %d, want 3", got)
	}
	if got := findHostSeedMatch(states, seed, "", ""); got != 0 {
		t.Fatalf("first match = %d, want 0", got)
	}
	if got := findHostSeedMatch(states, seed, "other", "self"); got != 1 {
		t.Fatalf("other upstream match = %d, want 1", got)
	}
	if got := findHostSeedMatch(states, seed, "missing", "self"); got != -1 {
		t.Fatalf("missing upstream match = %d, want -1", got)
	}
	seed.passwordPlain = "different"
	if got := findHostSeedMatch(states, seed, "", ""); got != -1 {
		t.Fatalf("different secret match = %d, want -1", got)
	}
}
