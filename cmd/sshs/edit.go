package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v2"
)

func EditAction(c *cli.Context) error {
	if active, path, err := hostDatabaseMode(); err != nil {
		return cli.Exit(fmt.Sprintf("host database: %v", err), 1)
	} else if active {
		return cli.Exit(fmt.Sprintf("sshs edit is disabled while the host database is active (%s); edit hosts in SSHS Desktop", path), 1)
	}
	configPath, err := findTargetConfigFile(c)
	if err != nil {
		return cli.Exit(fmt.Sprintf("find config file: %v", err), 1)
	}

	b, err := os.ReadFile(configPath)
	if err != nil {
		return cli.Exit(fmt.Sprintf("read config file: %v", err), 1)
	}

	info, err := os.Stat(configPath)
	if err != nil {
		return cli.Exit(fmt.Sprintf("stat config file: %v", err), 1)
	}

	// 1. edit 强制要求人工在终端手动输入 Master Key 认证身份
	masterKey, err := PromptMasterKeyManual()
	if err != nil {
		return cli.Exit(err.Error(), 1)
	}
	setCachedMasterKey(masterKey)

	// 2. 若配置中包含密文，使用手动输入的 Master Key 解密；若口令错误直接拦截退出
	editContent := b
	if strings.Contains(string(b), "ENC(v1:") {
		decrypted, _, err := DecryptSecretsInYAML(b, masterKey)
		if err != nil {
			return cli.Exit(fmt.Sprintf("failed to decrypt config: %v", err), 1)
		}
		editContent = decrypted
	}

	// 3. 调起终端编辑器供用户直观编辑
	edited, err := Edit(editContent)
	if err != nil {
		return err
	}

	// 4. 用户保存退出后，立即使用该 Master Key 将所有明文密码与私钥口令重新全量加密
	toWrite := edited
	if encrypted, _, err := EncryptSecretsInYAML(edited, masterKey); err == nil {
		toWrite = encrypted
	}

	// 4. 原子安全写入磁盘目标配置文件
	if err := writeFileAtomic(configPath, toWrite, info.Mode()); err != nil {
		return cli.Exit(fmt.Sprintf("write config file: %v", err), 1)
	}
	return nil
}

func Edit(b []byte) ([]byte, error) {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		// 检查vim是否存在
		_, err := exec.LookPath("vim")
		if err == nil {
			editor = "vim"
		} else {
			editor = "vi"
		}
	}

	tempDir := os.TempDir()
	tempFile, err := os.CreateTemp(tempDir, "sshs-edit-*.yaml")
	if err != nil {
		return nil, err
	}
	defer func() {
		// 安全擦除：退出前用 0 字节覆写，防止底层物理残留
		if f, err := os.OpenFile(tempFile.Name(), os.O_WRONLY, 0600); err == nil {
			if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
				zeroBytes := make([]byte, fi.Size())
				_, _ = f.Write(zeroBytes)
				_ = f.Sync()
			}
			_ = f.Close()
		}
		_ = os.Remove(tempFile.Name())
	}()

	// 权限严格控制为 0600，仅限当前用户读写
	if err := tempFile.Chmod(0600); err != nil {
		tempFile.Close()
		return nil, err
	}

	if _, err := tempFile.Write(b); err != nil {
		tempFile.Close()
		return nil, err
	}
	if err := tempFile.Close(); err != nil {
		return nil, err
	}

	var args []string
	baseEditor := filepath.Base(editor)
	if strings.Contains(baseEditor, "vim") || strings.Contains(baseEditor, "vi") {
		// -n: 禁用 swap 交换文件，内容仅驻留内存
		// -i NONE: 不读取/写入 viminfo，避免命令或输入历史泄露到 ~/.viminfo
		args = append(args, "-n", "-i", "NONE")
	}
	args = append(args, tempFile.Name())

	cmd := exec.Command(editor, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return nil, err
	}

	return os.ReadFile(tempFile.Name())
}
