package hoststore

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	iconKeyPattern           = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	iconColorSemanticPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	iconColorHexPattern      = regexp.MustCompile(`^#[0-9a-f]{6}$`)
)

// NormalizeIcon trims and lowercases an optional icon key. An empty string
// clears/disables the custom icon; non-empty values must match ^[a-z0-9-]{1,64}$.
func NormalizeIcon(icon string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(icon))
	if value == "" {
		return "", nil
	}
	if !iconKeyPattern.MatchString(value) {
		return "", errors.New("图标键只能包含小写字母、数字和连字符，长度 1 至 64")
	}
	return value, nil
}

// NormalizeIconColor trims and lowercases an optional icon color. An empty
// string clears/disables the custom color; non-empty values must match either
// a semantic key (^[a-z0-9-]{1,32}$) or a 6-digit hex color (^#[0-9a-f]{6}$).
func NormalizeIconColor(color string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(color))
	if value == "" {
		return "", nil
	}
	if !iconColorSemanticPattern.MatchString(value) && !iconColorHexPattern.MatchString(value) {
		return "", errors.New("图标颜色必须是 1 至 32 位语义键（小写字母、数字和连字符）或 #RRGGBB 十六进制色值")
	}
	return value, nil
}

// ValidateGroupName checks one display name: surrounding whitespace is ignored,
// while empty names and control characters are rejected.
func ValidateGroupName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("名称不能为空或包含控制字符")
	}
	return nil
}

// NormalizeTags trims, validates and case-insensitively deduplicates host tags.
func NormalizeTags(tags []string) ([]string, error) {
	normalized := make([]string, 0, min(len(tags), MaxHostTags))
	seen := make(map[string]bool, min(len(tags), MaxHostTags))
	for _, value := range tags {
		value = strings.TrimSpace(value)
		if value == "" || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, errors.New("标签不能为空或包含控制字符")
		}
		if utf8.RuneCountInString(value) > MaxTagRunes {
			return nil, fmt.Errorf("每个标签最多 %d 个字符", MaxTagRunes)
		}
		key := strings.ToLower(value)
		if !seen[key] {
			if len(normalized) == MaxHostTags {
				return nil, fmt.Errorf("每台主机最多 %d 个标签", MaxHostTags)
			}
			seen[key] = true
			normalized = append(normalized, value)
		}
	}
	return normalized, nil
}

// ValidateUser checks a login user name. An empty user is valid and resolves to
// DefaultUser when written.
func ValidateUser(user string) error {
	if strings.IndexFunc(user, func(value rune) bool { return unicode.IsSpace(value) || unicode.IsControl(value) }) >= 0 {
		return errors.New("用户名不能包含空白或控制字符")
	}
	return nil
}

// ValidateKeyPath checks a private-key path for NUL bytes. Empty paths are
// valid and mean password-only authentication.
func ValidateKeyPath(keyPath string) error {
	if strings.ContainsRune(keyPath, 0) {
		return errors.New("私钥路径无效")
	}
	return nil
}

// ValidateHost validates a host address and port. A zero port selects
// DefaultPort; invalid ports, protocols, paths, whitespace and control
// characters are rejected.
func ValidateHost(hostname string, port int) error {
	if port == 0 {
		port = DefaultPort
	}
	if hostname == "" || strings.ContainsAny(hostname, "/\\[]@") || strings.IndexFunc(hostname, func(value rune) bool { return unicode.IsSpace(value) || unicode.IsControl(value) }) >= 0 {
		return errors.New("主机地址不能为空，且不能包含协议、路径、空白或控制字符")
	}
	if strings.Contains(hostname, ":") {
		if _, err := netip.ParseAddr(hostname); err != nil {
			return errors.New("IPv6 地址无效；端口请填写在端口字段")
		}
	}
	if port < 1 || port > MaxPort {
		return fmt.Errorf("端口必须在 1 至 %d 之间", MaxPort)
	}
	return nil
}

// NormalizeGroupPath validates a slash-separated display group path and returns
// its trimmed segments. An empty or whitespace-only path yields no segments.
func NormalizeGroupPath(path string) ([]string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	if strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return nil, errors.New("分组路径不能以 / 开头或结尾")
	}
	segments := strings.Split(path, "/")
	if len(segments)+1 > MaxGroupDepth {
		return nil, fmt.Errorf("分组路径最多 %d 层", MaxGroupDepth-1)
	}
	for index, segment := range segments {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			return nil, errors.New("分组路径不能包含空段")
		}
		if strings.IndexFunc(segment, unicode.IsControl) >= 0 {
			return nil, errors.New("分组名称不能包含控制字符")
		}
		segments[index] = segment
	}
	return segments, nil
}

// NormalizeHostEdit applies the shared host defaults (Port 0 -> DefaultPort,
// empty User -> DefaultUser), trims display/path fields, validates all fields
// and normalizes tags. The input order matches the historical write path so
// validation errors stay stable.
func NormalizeHostEdit(edit HostEdit) (HostEdit, error) {
	edit.Name = strings.TrimSpace(edit.Name)
	if err := ValidateGroupName(edit.Name); err != nil {
		return edit, err
	}
	edit.Host = strings.TrimSpace(edit.Host)
	edit.User = strings.TrimSpace(edit.User)
	if err := ValidateUser(edit.User); err != nil {
		return edit, err
	}
	if edit.User == "" {
		edit.User = DefaultUser
	}
	if edit.Port == 0 {
		edit.Port = DefaultPort
	}
	if err := ValidateHost(edit.Host, edit.Port); err != nil {
		return edit, err
	}
	edit.KeyPath = strings.TrimSpace(edit.KeyPath)
	if err := ValidateKeyPath(edit.KeyPath); err != nil {
		return edit, err
	}
	edit.PassphraseEnc = strings.TrimSpace(edit.PassphraseEnc)
	tags, err := NormalizeTags(edit.Tags)
	if err != nil {
		return edit, err
	}
	edit.Tags = tags
	icon, err := NormalizeIcon(edit.Icon)
	if err != nil {
		return edit, err
	}
	edit.Icon = icon
	iconColor, err := NormalizeIconColor(edit.IconColor)
	if err != nil {
		return edit, err
	}
	edit.IconColor = iconColor
	return edit, nil
}

// ValidateHostEdit validates one host edit using the shared defaults and rules.
func ValidateHostEdit(edit HostEdit) error {
	_, err := NormalizeHostEdit(edit)
	return err
}

func normalizeGroupName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if err := ValidateGroupName(name); err != nil {
		return "", err
	}
	return name, nil
}
