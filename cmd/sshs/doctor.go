package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh"
)

type doctorIssue struct {
	Message string
}

func DoctorAction(c *cli.Context) error {
	writer := doctorWriter(c)
	if explicit := strings.TrimSpace(c.String("yaml")); explicit != "" {
		cfg, configPath, err := loadYAMLConfigFile(explicit)
		if err != nil {
			return cli.Exit(fmt.Sprintf("config: %v", err), 1)
		}
		fmt.Fprintln(writer, "mode: yaml")
		fmt.Fprintf(writer, "config file: %s\n", configPath)
		return reportDoctor(writer, cfg)
	}
	active, dbPath, err := hostDatabaseMode()
	if err != nil {
		return cli.Exit(fmt.Sprintf("config: %v", err), 1)
	}
	if active {
		return doctorDatabase(writer, dbPath)
	}
	cfg, configPath, err := loadConfigFile(configFileList(configFilenames...)...)
	if err != nil {
		return cli.Exit(fmt.Sprintf("config: %v", err), 1)
	}

	fmt.Fprintln(writer, "mode: yaml")
	fmt.Fprintf(writer, "config file: %s\n", configPath)
	return reportDoctor(writer, cfg)
}

func reportDoctor(writer io.Writer, cfg []Config) error {
	issues := checkDoctorIssues(cfg)
	if len(issues) == 0 {
		fmt.Fprintln(writer, "status: ok")
		return nil
	}

	fmt.Fprintln(writer, "status: issue found")
	for _, issue := range issues {
		fmt.Fprintf(writer, "- %s\n", issue.Message)
	}
	return cli.Exit("doctor found issues", 1)
}

func doctorDatabase(writer io.Writer, dbPath string) error {
	ctx := context.Background()
	fmt.Fprintln(writer, "mode: database")
	fmt.Fprintf(writer, "config file: %s\n", dbPath)
	if key, _ := LoadMasterKey(); key != "" {
		setCachedMasterKey(key)
	}
	var issues []doctorIssue
	info, err := os.Stat(dbPath)
	if err != nil {
		issues = append(issues, doctorIssue{Message: fmt.Sprintf("database: %v", err)})
	} else if perm := info.Mode().Perm(); perm&0077 != 0 {
		issues = append(issues, doctorIssue{Message: fmt.Sprintf("database file %s permissions %#o too open (expected 0600)", dbPath, perm)})
	}
	inspect, inspectErr := hoststore.Inspect(ctx, dbPath)
	if inspectErr != nil {
		issues = append(issues, doctorIssue{Message: fmt.Sprintf("database: %v", inspectErr)})
	} else {
		fmt.Fprintf(writer, "schema version: %d\n", inspect.SchemaVersion)
		if inspect.Dirty {
			issues = append(issues, doctorIssue{Message: "database schema migration is dirty; restore from ~/.sshs/backups/ or the original YAML"})
		}
		if inspect.SchemaVersion > inspect.LatestSchemaVersion {
			issues = append(issues, doctorIssue{Message: fmt.Sprintf("database schema version %d is newer than this sshs binary (%d); upgrade sshs", inspect.SchemaVersion, inspect.LatestSchemaVersion)})
		} else if inspect.SchemaVersion < inspect.LatestSchemaVersion {
			issues = append(issues, doctorIssue{Message: fmt.Sprintf("database schema version %d requires migration by updated SSHS Desktop", inspect.SchemaVersion)})
		}
		masterKey, _ := LoadMasterKey()
		if masterKey == "" {
			issues = append(issues, doctorIssue{Message: "master key is not configured (keyring, master key file or SSHS_MASTER_KEY)"})
		} else if !inspect.Dirty && inspect.SchemaVersion == inspect.LatestSchemaVersion {
			store, openErr := hoststore.Open(ctx, hoststore.OpenOptions{Path: dbPath, MasterKey: masterKey, ReadOnly: true})
			if openErr != nil {
				issues = append(issues, doctorIssue{Message: describeHostDatabaseError(openErr, dbPath).Error()})
			} else {
				data, snapErr := store.SnapshotWithSecrets(ctx)
				if snapErr != nil {
					issues = append(issues, doctorIssue{Message: describeHostDatabaseError(snapErr, dbPath).Error()})
				} else {
					hostCount, groupCount := countSnapshotNodes(data.Snapshot.Entries)
					fmt.Fprintf(writer, "hosts: %d groups: %d\n", hostCount, groupCount)
					configs, convertErr := configsFromSnapshot(data.Snapshot.Entries, data.Hosts)
					if convertErr != nil {
						issues = append(issues, doctorIssue{Message: describeHostDatabaseError(convertErr, dbPath).Error()})
					} else {
						issues = append(issues, checkDoctorIssues(configs)...)
					}
				}
				_ = store.Close()
			}
		}
	}
	issues = append(issues, checkMasterKeyBackend()...)
	if len(issues) == 0 {
		fmt.Fprintln(writer, "status: ok")
		return nil
	}
	fmt.Fprintln(writer, "status: issue found")
	for _, issue := range issues {
		fmt.Fprintf(writer, "- %s\n", issue.Message)
	}
	return cli.Exit("doctor found issues", 1)
}

func countSnapshotNodes(entries []hoststore.TreeEntry) (hosts, groups int) {
	for _, entry := range entries {
		if entry.IsGroup {
			groups++
			childHosts, childGroups := countSnapshotNodes(entry.Children)
			hosts += childHosts
			groups += childGroups
		} else {
			hosts++
		}
	}
	return hosts, groups
}

func doctorWriter(c *cli.Context) io.Writer {
	if c == nil || c.App == nil || c.App.Writer == nil {
		return os.Stdout
	}
	return c.App.Writer
}

func checkDoctorIssues(cfg []Config) []doctorIssue {
	flatHosts := filter_unfolding(cfg, "")
	var issues []doctorIssue

	// 1. 重复远程主机地址检测
	issues = append(issues, checkDuplicateHosts(flatHosts)...)

	// 2. 主密码持久化后端检查（文件权限、不可用原因）
	issues = append(issues, checkMasterKeyBackend()...)

	// 3. 主机静态规范与凭据健康检查
	for _, h := range flatHosts {
		name := strings.TrimPrefix(h.Name, "/")

		// 端口合法性校验
		if issue := checkPort(name, h.Port); issue != nil {
			issues = append(issues, *issue)
		}

		// 私钥文件有效性与权限校验（passphrase 先按 ENC 规则解密）
		passphrase, passErr := resolvedSecret(h.Passphrase, "passphrase")
		if passErr != nil {
			issues = append(issues, doctorIssue{Message: fmt.Sprintf("host %s: %v", name, passErr)})
		} else if issue := checkKeyPath(name, h.KeyPath, passphrase); issue != nil {
			issues = append(issues, *issue)
		}

		// 密码密文解密校验
		if issue := checkEncryptedPassword(name, h.Password); issue != nil {
			issues = append(issues, *issue)
		}

		// 跳板机链路校验（循环依赖与跳板机凭据）
		if h.Jumper != nil {
			visited := make(map[string]bool)
			if h.Host != "" {
				visited[h.RemoteAddr()] = true
			}
			issues = append(issues, checkJumperChain(name, h.Jumper, visited)...)
		}
	}

	return issues
}

func checkDuplicateHosts(flatHosts []Config) []doctorIssue {
	hosts := make(map[string][]string)
	for _, h := range flatHosts {
		if h.Host == "" {
			continue
		}
		name := strings.TrimPrefix(h.Name, "/")
		remoteAddr := h.RemoteAddr()
		hosts[remoteAddr] = append(hosts[remoteAddr], name)
	}

	var issues []doctorIssue
	remoteAddrs := make([]string, 0, len(hosts))
	for remoteAddr := range hosts {
		remoteAddrs = append(remoteAddrs, remoteAddr)
	}
	sort.Strings(remoteAddrs)
	for _, remoteAddr := range remoteAddrs {
		names := hosts[remoteAddr]
		if len(names) <= 1 {
			continue
		}
		issues = append(issues, doctorIssue{
			Message: fmt.Sprintf("duplicate host %s in %v", remoteAddr, names),
		})
	}
	return issues
}

func checkPort(name string, port int) *doctorIssue {
	if port != 0 && (port < 1 || port > 65535) {
		return &doctorIssue{
			Message: fmt.Sprintf("host %s: invalid port %d (must be between 1 and 65535)", name, port),
		}
	}
	return nil
}

func checkKeyPath(name, rawPath, passphrase string) *doctorIssue {
	if rawPath == "" {
		return nil
	}
	expanded := parsePath(rawPath)
	info, err := os.Stat(expanded)
	if err != nil {
		if os.IsNotExist(err) {
			return &doctorIssue{
				Message: fmt.Sprintf("host %s: private key file %q not found", name, rawPath),
			}
		}
		return &doctorIssue{
			Message: fmt.Sprintf("host %s: private key file %q inaccessible: %v", name, rawPath, err),
		}
	}
	if info.IsDir() {
		return &doctorIssue{
			Message: fmt.Sprintf("host %s: private key path %q is a directory", name, rawPath),
		}
	}

	// 权限安全校验（Unix 系统）：私钥不可对 group 或 others 开放权限 (推荐 0600 或 0400)
	if runtime.GOOS != "windows" {
		perm := info.Mode().Perm()
		if perm&0077 != 0 {
			return &doctorIssue{
				Message: fmt.Sprintf("host %s: private key file %q permissions %#o too open (expected 0600 or 0400)", name, rawPath, perm),
			}
		}
	}

	// 解析校验：验证私钥内容格式及密码短语
	keyBytes, err := os.ReadFile(expanded)
	if err != nil {
		return &doctorIssue{
			Message: fmt.Sprintf("host %s: failed to read private key %q: %v", name, rawPath, err),
		}
	}
	var parseErr error
	if passphrase != "" {
		_, parseErr = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(passphrase))
	} else {
		_, parseErr = ssh.ParsePrivateKey(keyBytes)
		if _, ok := parseErr.(*ssh.PassphraseMissingError); ok {
			return &doctorIssue{
				Message: fmt.Sprintf("host %s: private key file %q is encrypted but passphrase not configured", name, rawPath),
			}
		}
	}
	if parseErr != nil {
		return &doctorIssue{
			Message: fmt.Sprintf("host %s: failed to parse private key %q: %v", name, rawPath, parseErr),
		}
	}
	return nil
}

// checkMasterKeyBackend 检查主密码持久化后端可用性：
// 未配置主密码安静通过（可能使用明文密码或 SSHS_MASTER_KEY）；已配置文件但权限/内容异常则报问题，
// 避免 Linux 服务器上主密码静默失效后才发现所有 ENC 密文都解不开。
func checkMasterKeyBackend() []doctorIssue {
	path, err := MasterKeyFilePath()
	if err != nil {
		return []doctorIssue{{Message: fmt.Sprintf("master key file path unresolved: %v", err)}}
	}
	if _, statErr := os.Stat(path); statErr != nil {
		if errors.Is(statErr, fs.ErrNotExist) {
			return nil
		}
		return []doctorIssue{{Message: fmt.Sprintf("master key file %q inaccessible: %v", path, statErr)}}
	}
	if _, readErr := readMasterKeyFile(); readErr != nil {
		return []doctorIssue{{Message: fmt.Sprintf("master key file unusable: %v", readErr)}}
	}
	return nil
}

func checkEncryptedPassword(name, password string) *doctorIssue {
	if !IsEncrypted(password) {
		return nil
	}
	if _, err := resolvedSecret(password, "password"); err != nil {
		return &doctorIssue{Message: fmt.Sprintf("host %s: %v", name, err)}
	}
	return nil
}

// resolvedSecret turns one stored credential into the plaintext used for real
// authentication checks. Plaintext stays as-is; ENC(v1:...) needs the master key
// from the process cache, keyring or master-key file.
func resolvedSecret(raw, kind string) (string, error) {
	if !IsEncrypted(raw) {
		return raw, nil
	}
	masterKey := getCachedMasterKey()
	if masterKey == "" {
		masterKey, _ = LoadMasterKey()
	}
	if masterKey == "" {
		return "", fmt.Errorf("encrypted %s present but master key is not configured (keyring, file or %s)", kind, masterKeyEnv)
	}
	plain, err := DecryptPassword(raw, masterKey)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt %s: %v", kind, err)
	}
	return plain, nil
}

func checkJumperChain(hostName string, jumper *Config, visited map[string]bool) []doctorIssue {
	var issues []doctorIssue
	curr := jumper
	depth := 0
	const maxJumperDepth = 10

	for curr != nil {
		depth++
		if depth > maxJumperDepth {
			issues = append(issues, doctorIssue{
				Message: fmt.Sprintf("host %s: jumper chain exceeds max depth (%d), possible cycle", hostName, maxJumperDepth),
			})
			break
		}

		if curr.Host != "" {
			jumperAddr := curr.RemoteAddr()
			if visited[jumperAddr] {
				issues = append(issues, doctorIssue{
					Message: fmt.Sprintf("host %s: circular jumper reference detected at %s", hostName, jumperAddr),
				})
				break
			}
			visited[jumperAddr] = true
		}

		jName := fmt.Sprintf("%s (jumper %s)", hostName, curr.Host)
		if issue := checkPort(jName, curr.Port); issue != nil {
			issues = append(issues, *issue)
		}
		passphrase, passErr := resolvedSecret(curr.Passphrase, "passphrase")
		if passErr != nil {
			issues = append(issues, doctorIssue{Message: fmt.Sprintf("%s: %v", jName, passErr)})
		} else if issue := checkKeyPath(jName, curr.KeyPath, passphrase); issue != nil {
			issues = append(issues, *issue)
		}
		if issue := checkEncryptedPassword(jName, curr.Password); issue != nil {
			issues = append(issues, *issue)
		}

		curr = curr.Jumper
	}
	return issues
}
