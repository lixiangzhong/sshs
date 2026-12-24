package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
	"github.com/urfave/cli/v2"
)

func setupCLIHostDB(t *testing.T, master string) (dbPath string, webEnc, bastionEnc string) {
	t.Helper()
	ctx := context.Background()
	dbPath = filepath.Join(t.TempDir(), "hosts.db")
	store, err := hoststore.Create(ctx, hoststore.CreateOptions{Path: dbPath, MasterKey: master})
	if err != nil {
		t.Fatal(err)
	}
	rev := int64(1)
	rev, err = store.UpsertGroup(ctx, rev, hoststore.GroupEdit{Name: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	status, err := store.CurrentRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prodID := entryIDByName(snapshot.Entries, "prod")
	if prodID == "" {
		t.Fatal("prod group missing")
	}
	status = rev
	webEnc, err = EncryptPassword("web-pass", master)
	if err != nil {
		t.Fatal(err)
	}
	bastionEnc, err = EncryptPassword("bastion-pass", master)
	if err != nil {
		t.Fatal(err)
	}
	edgeEnc, err := EncryptPassword("edge-pass", master)
	if err != nil {
		t.Fatal(err)
	}
	status, err = store.UpsertHost(ctx, status, hoststore.HostEdit{Name: "edge", Host: "10.0.0.8", Port: 22, PasswordEnc: edgeEnc})
	if err != nil {
		t.Fatal(err)
	}
	_ = rev
	snapshot, _ = store.Snapshot(ctx)
	edgeID := entryIDByName(snapshot.Entries, "edge")
	status, err = store.UpsertHost(ctx, status, hoststore.HostEdit{Name: "bastion", Host: "10.0.0.9", Port: 22, PasswordEnc: bastionEnc, JumperID: edgeID})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ = store.Snapshot(ctx)
	bastionID := entryIDByName(snapshot.Entries, "bastion")
	status, err = store.UpsertHost(ctx, status, hoststore.HostEdit{
		Name: "web", Host: "10.0.0.1", User: "ops", Port: 2222, KeyPath: "/keys/web",
		PasswordEnc: webEnc, Tags: []string{"web"}, GroupID: prodID, JumperID: bastionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertGroup(ctx, status, hoststore.GroupEdit{Name: "empty"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return dbPath, webEnc, bastionEnc
}

func entryIDByName(entries []hoststore.TreeEntry, name string) string {
	for _, entry := range entries {
		if entry.Name == name {
			return entry.ID
		}
		if id := entryIDByName(entry.Children, name); id != "" {
			return id
		}
	}
	return ""
}

func useCLIHostDB(t *testing.T, dbPath string) {
	t.Helper()
	previous := hostDBPathResolver
	hostDBPathResolver = func() (string, error) { return dbPath, nil }
	t.Cleanup(func() { hostDBPathResolver = previous })
}

func TestHostDBModeLoadsTreeAndJumperChain(t *testing.T) {
	const master = "cli-master-key"
	dbPath, webEnc, bastionEnc := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": master}})

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, ".sshs.yaml"), []byte("- name: yaml-host\n  host: 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workDir)

	cfg, configPath, err := loadConfigFile(configFileList(configFilenames...)...)
	if err != nil {
		t.Fatalf("loadConfigFile DB mode: %v", err)
	}
	if configPath != dbPath {
		t.Fatalf("config path = %q, want DB path %q", configPath, dbPath)
	}
	if containsConfigName(cfg, "yaml-host") {
		t.Fatal("DB mode fell back to YAML file")
	}
	if containsConfigName(cfg, "empty") {
		t.Fatal("DB mode exposed empty group")
	}
	web := findConfigByName(cfg, "web")
	if web == nil {
		t.Fatalf("web host missing: %+v", cfg)
	}
	if web.Host != "10.0.0.1" || web.User != "ops" || web.Port != 2222 || web.KeyPath != "/keys/web" || web.Password != webEnc {
		t.Fatalf("web config = %+v", web)
	}
	if web.Jumper == nil || web.Jumper.Name != "edge" || web.Jumper.Host != "10.0.0.8" || web.Jumper.Password == "" {
		t.Fatalf("web first jumper = %+v", web.Jumper)
	}
	if web.Jumper.Jumper == nil || web.Jumper.Jumper.Name != "bastion" || web.Jumper.Jumper.Host != "10.0.0.9" || web.Jumper.Jumper.Password != bastionEnc {
		t.Fatalf("web second jumper = %+v", web.Jumper.Jumper)
	}
	if web.Jumper.Jumper.Jumper != nil {
		t.Fatal("jumper chain should end after bastion")
	}

	// Flattening via loadSortedHosts uses the DB tree.
	if hosts, err := loadConfig(configFileList(configFilenames...)...); err != nil {
		t.Fatal(err)
	} else if flattened := flattenForTest(hosts); len(flattened) != 3 {
		t.Fatalf("flattened host count = %d (%v), want 3", len(flattened), flattened)
	}
}

func containsConfigName(configs []Config, name string) bool {
	return findConfigByName(configs, name) != nil
}

func findConfigByName(configs []Config, name string) *Config {
	for index := range configs {
		if configs[index].Name == name {
			return &configs[index]
		}
		if found := findConfigByName(configs[index].Children, name); found != nil {
			return found
		}
	}
	return nil
}

func flattenForTest(configs []Config) []string {
	var names []string
	for _, config := range configs {
		if len(config.Children) > 0 {
			names = append(names, flattenForTest(config.Children)...)
		} else {
			names = append(names, config.Name)
		}
	}
	return names
}

func TestHostDBModeRequiresMatchingMasterKeyAndDoesNotPrompt(t *testing.T) {
	const master = "cli-master-key"
	dbPath, _, _ := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)

	// Wrong configured key fails closed and never falls back to YAML.
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": "wrong-key"}})
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, ".sshs.yaml"), []byte("- name: yaml-host\n  host: 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workDir)
	if _, _, err := loadConfigFile(configFileList(configFilenames...)...); err == nil || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("wrong master key error = %v", err)
	}

	// Missing master key: BeforeAction must not create or persist a new key.
	t.Setenv(masterKeyEnv, "")
	keyFile := filepath.Join(t.TempDir(), "master-key")
	t.Setenv(masterKeyFileEnv, keyFile)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{}})
	app := newApp()
	app.Writer = &bytes.Buffer{}
	app.ErrWriter = &bytes.Buffer{}
	err := app.Run([]string{"sshs", "list"})
	if err == nil || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("missing master key error = %v", err)
	}
	if _, statErr := os.Stat(keyFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("DB mode persisted a master key file: %v", statErr)
	}

	// Correct key via environment works.
	t.Setenv(masterKeyEnv, master)
	setCachedMasterKey("")
	if _, _, err := loadConfigFile(configFileList(configFilenames...)...); err != nil {
		t.Fatalf("env master key load: %v", err)
	}
}

func TestHostDBModeDisablesEditAndAutoEncrypt(t *testing.T) {
	const master = "cli-master-key"
	dbPath, _, _ := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": master}})

	workDir := t.TempDir()
	yamlPath := filepath.Join(workDir, ".sshs.yaml")
	yamlContent := "- name: yaml-host\n  host: 192.0.2.1\n  password: \"plaintext\"\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workDir)
	oldFilenames := configFilenames
	configFilenames = []string{yamlPath}
	defer func() { configFilenames = oldFilenames }()

	app := newApp()
	app.ExitErrHandler = func(*cli.Context, error) {}
	app.Writer = &bytes.Buffer{}
	app.ErrWriter = &bytes.Buffer{}
	err := app.Run([]string{"sshs", "edit"})
	if err == nil || !strings.Contains(err.Error(), "disabled") || !strings.Contains(err.Error(), "hosts.db") {
		t.Fatalf("edit in DB mode error = %v", err)
	}

	// Running a command in DB mode must not auto-encrypt the legacy YAML file.
	if err := app.Run([]string{"sshs", "list"}); err != nil {
		t.Fatalf("list in DB mode: %v", err)
	}
	after, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != yamlContent {
		t.Fatalf("DB mode rewrote legacy YAML:\n%s", after)
	}
}

func TestHostDBModeDoctorAndYAMLFlag(t *testing.T) {
	const master = "cli-master-key"
	dbPath, _, _ := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": master}})

	raw, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE hosts SET keypath = ''`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	runDoctor := func(args ...string) (string, error) {
		t.Helper()
		app := newApp()
		app.ExitErrHandler = func(*cli.Context, error) {}
		buffer := &bytes.Buffer{}
		app.Writer = buffer
		app.ErrWriter = buffer
		err := app.Run(args)
		return buffer.String(), err
	}

	output, err := runDoctor("sshs", "doctor")
	if err != nil {
		t.Fatalf("doctor DB mode: %v\n%s", err, output)
	}
	for _, want := range []string{"mode: database", "config file: " + dbPath, "schema version:", "status: ok"} {
		if !strings.Contains(output, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, output)
		}
	}

	yamlPath := filepath.Join(t.TempDir(), "explicit.yaml")
	if err := os.WriteFile(yamlPath, []byte("- name: yaml-host\n  host: 192.0.2.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err = runDoctor("sshs", "doctor", "--yaml", yamlPath)
	if err != nil {
		t.Fatalf("doctor --yaml: %v\n%s", err, output)
	}
	if !strings.Contains(output, "mode: yaml") || !strings.Contains(output, "config file: "+yamlPath) || !strings.Contains(output, "status: ok") {
		t.Fatalf("doctor --yaml output:\n%s", output)
	}

	// Wrong master key produces an issue report, not a silent pass.
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": "wrong"}})
	output, err = runDoctor("sshs", "doctor")
	if err == nil || !strings.Contains(output, "status: issue found") || !strings.Contains(output, "master key") {
		t.Fatalf("doctor wrong key = %v\n%s", err, output)
	}
}

func TestHostDBModeSchemaTooOldAndCorruption(t *testing.T) {
	const master = "cli-master-key"
	dbPath, _, _ := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": master}})

	raw, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO schema_migrations(version, dirty) VALUES (0, 0)`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	original, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = loadConfigFile(configFileList(configFilenames...)...)
	if err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("old schema error = %v", err)
	}
	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("CLI read-only DB mode modified hosts.db on schema-too-old error")
	}

	if err := os.WriteFile(dbPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfigFile(configFileList(configFilenames...)...); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("corrupt DB error = %v", err)
	}
}

func TestListJSONOutputFromDB(t *testing.T) {
	const master = "cli-master-key"
	dbPath, _, _ := setupCLIHostDB(t, master)
	useCLIHostDB(t, dbPath)
	isolateMasterKeyState(t, &mockKeyring{data: map[string]string{"sshs/master-key": master}})
	hosts, err := loadConfig(configFileList(configFilenames...)...)
	if err != nil {
		t.Fatal(err)
	}
	flat := filter_unfolding(hosts, "")
	var web *Config
	for index := range flat {
		if strings.HasSuffix(flat[index].Name, "/web") {
			web = &flat[index]
		}
	}
	if web == nil || web.Name != "/prod/web" {
		t.Fatalf("flattened hosts = %+v", flat)
	}
	info := toHostInfo(*web)
	infoBytes, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(infoBytes), `"jumper":["edge","bastion"]`) {
		t.Fatalf("host info JSON = %s", infoBytes)
	}

}
