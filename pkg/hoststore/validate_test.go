package hoststore_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func TestSharedValidationHelpersMatchWriteRules(t *testing.T) {
	if hoststore.DefaultPort != 22 || hoststore.DefaultUser != "root" || hoststore.MaxPort != 65535 ||
		hoststore.MaxHostTags != 20 || hoststore.MaxTagRunes != 32 || hoststore.MaxGroupDepth != 64 || hoststore.MaxJumperDepth != 64 {
		t.Fatalf("exported constants changed: %d %q %d %d %d %d %d", hoststore.DefaultPort, hoststore.DefaultUser,
			hoststore.MaxPort, hoststore.MaxHostTags, hoststore.MaxTagRunes, hoststore.MaxGroupDepth, hoststore.MaxJumperDepth)
	}

	hostCases := []struct {
		host string
		port int
		want string
	}{
		{"10.0.0.1", 0, ""},
		{"10.0.0.1", 22, ""},
		{"2001:db8::1", 22, ""},
		{"", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"http://10.0.0.1", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"10.0.0.1/x", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"[2001:db8::1]", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"host name", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"bad\x01host", 22, "主机地址不能为空，且不能包含协议、路径、空白或控制字符"},
		{"not:ipv6", 22, "IPv6 地址无效；端口请填写在端口字段"},
		{"10.0.0.1", -1, "端口必须在 1 至 65535 之间"},
		{"10.0.0.1", 65536, "端口必须在 1 至 65535 之间"},
	}
	for _, testCase := range hostCases {
		err := hoststore.ValidateHost(testCase.host, testCase.port)
		if testCase.want == "" {
			if err != nil {
				t.Errorf("ValidateHost(%q, %d) = %v", testCase.host, testCase.port, err)
			}
			continue
		}
		if err == nil || err.Error() != testCase.want {
			t.Errorf("ValidateHost(%q, %d) = %v, want %q", testCase.host, testCase.port, err, testCase.want)
		}
	}

	tagCases := []struct {
		tags []string
		want []string
		err  string
	}{
		{nil, []string{}, ""},
		{[]string{" prod ", "Prod", "web"}, []string{"prod", "web"}, ""},
		{[]string{""}, nil, "标签不能为空或包含控制字符"},
		{[]string{"\x01"}, nil, "标签不能为空或包含控制字符"},
		{[]string{strings.Repeat("x", 33)}, nil, "每个标签最多 32 个字符"},
		{func() []string {
			tags := make([]string, 21)
			for index := range tags {
				tags[index] = fmt.Sprintf("tag-%d", index)
			}
			return tags
		}(), nil, "每台主机最多 20 个标签"},
	}
	for _, testCase := range tagCases {
		got, err := hoststore.NormalizeTags(testCase.tags)
		if testCase.err != "" {
			if err == nil || err.Error() != testCase.err {
				t.Errorf("NormalizeTags(%v) error = %v, want %q", testCase.tags, err, testCase.err)
			}
			continue
		}
		if err != nil || !equalStrings(got, testCase.want) {
			t.Errorf("NormalizeTags(%v) = %v, %v; want %v", testCase.tags, got, err, testCase.want)
		}
	}

	pathCases := []struct {
		path string
		want []string
		err  string
	}{
		{"", nil, ""},
		{"  ", nil, ""},
		{" a / b ", []string{"a", "b"}, ""},
		{"/a", nil, "分组路径不能以 / 开头或结尾"},
		{"a/", nil, "分组路径不能以 / 开头或结尾"},
		{"a//b", nil, "分组路径不能包含空段"},
		{"a/\x01", nil, "分组名称不能包含控制字符"},
		{strings.Repeat("g/", 63) + "g", nil, "分组路径最多 63 层"},
	}
	for _, testCase := range pathCases {
		got, err := hoststore.NormalizeGroupPath(testCase.path)
		if testCase.err != "" {
			if err == nil || err.Error() != testCase.err {
				t.Errorf("NormalizeGroupPath(%q) error = %v, want %q", testCase.path, err, testCase.err)
			}
			continue
		}
		if err != nil || !equalStrings(got, testCase.want) {
			t.Errorf("NormalizeGroupPath(%q) = %v, %v; want %v", testCase.path, got, err, testCase.want)
		}
	}

	if err := hoststore.ValidateGroupName(" ok "); err != nil {
		t.Errorf("ValidateGroupName valid = %v", err)
	}
	for _, invalid := range []string{" ", "bad\x01name"} {
		if err := hoststore.ValidateGroupName(invalid); err == nil || err.Error() != "名称不能为空或包含控制字符" {
			t.Errorf("ValidateGroupName(%q) = %v", invalid, err)
		}
	}
	if err := hoststore.ValidateUser("ops"); err != nil {
		t.Errorf("ValidateUser valid = %v", err)
	}
	if err := hoststore.ValidateUser("ops user"); err == nil || err.Error() != "用户名不能包含空白或控制字符" {
		t.Errorf("ValidateUser invalid = %v", err)
	}
	if err := hoststore.ValidateKeyPath("bad\x00path"); err == nil || err.Error() != "私钥路径无效" {
		t.Errorf("ValidateKeyPath invalid = %v", err)
	}
}

func TestNormalizeHostEditAppliesDefaultsAndOrdering(t *testing.T) {
	normalized, err := hoststore.NormalizeHostEdit(hoststore.HostEdit{
		Name: " web ", Host: " 10.0.0.1 ", User: " ", Port: 0, KeyPath: " ~/.ssh/key ", PassphraseEnc: "  enc  ", Tags: []string{" Prod ", "prod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Name != "web" || normalized.Host != "10.0.0.1" || normalized.User != "root" || normalized.Port != 22 ||
		normalized.KeyPath != "~/.ssh/key" || normalized.PassphraseEnc != "enc" || len(normalized.Tags) != 1 || normalized.Tags[0] != "Prod" {
		t.Fatalf("normalized edit = %+v", normalized)
	}
	if err := hoststore.ValidateHostEdit(normalized); err != nil {
		t.Fatalf("ValidateHostEdit(normalized) = %v", err)
	}

	cases := []struct {
		edit hoststore.HostEdit
		want string
	}{
		{hoststore.HostEdit{Name: "web", Host: "10.0.0.1", Port: 70000}, "端口必须在 1 至 65535 之间"},
		{hoststore.HostEdit{Name: "web", Host: "10.0.0.1", User: "bad user"}, "用户名不能包含空白或控制字符"},
		{hoststore.HostEdit{Name: "web", Host: "10.0.0.1", KeyPath: "bad\x00key"}, "私钥路径无效"},
		{hoststore.HostEdit{Name: "web", Host: "10.0.0.1", Tags: []string{""}}, "标签不能为空或包含控制字符"},
		{hoststore.HostEdit{Name: "web", Host: "10.0.0.1", Port: 22, User: ""}, ""},
	}
	for _, testCase := range cases {
		err := hoststore.ValidateHostEdit(testCase.edit)
		if testCase.want == "" {
			if err != nil {
				t.Errorf("ValidateHostEdit(%+v) = %v", testCase.edit, err)
			}
			continue
		}
		if err == nil || err.Error() != testCase.want {
			t.Errorf("ValidateHostEdit(%+v) = %v, want %q", testCase.edit, err, testCase.want)
		}
	}
}

func equalStrings(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}
