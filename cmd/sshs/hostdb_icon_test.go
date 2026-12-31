package main

import (
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/lixiangzhong/sshs/pkg/hoststore"
)

func TestConfigYAMLOmitsEmptyIconFieldsAndRoundTrips(t *testing.T) {
	plain := Config{Name: "web", Host: "10.0.0.1", User: "root", Port: 22}
	raw, err := yaml.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "icon:") || strings.Contains(text, "iconColor:") {
		t.Fatalf("empty icon fields were not omitted in YAML:\n%s", text)
	}

	custom := Config{
		Name:      "prod",
		Icon:      "cloud",
		IconColor: "blue",
		Children: []Config{
			{Name: "api", Host: "10.0.0.2", User: "ops", Port: 2222, Icon: "server", IconColor: "#11aaee"},
		},
	}
	raw, err = yaml.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := yaml.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Icon != "cloud" || decoded.IconColor != "blue" {
		t.Fatalf("decoded group icon = %q/%q", decoded.Icon, decoded.IconColor)
	}
	if len(decoded.Children) != 1 || decoded.Children[0].Icon != "server" || decoded.Children[0].IconColor != "#11aaee" {
		t.Fatalf("decoded child = %+v", decoded.Children)
	}
}

func TestConfigsFromSnapshotPreservesIcon(t *testing.T) {
	entries := []hoststore.TreeEntry{
		{
			ID:        "g1",
			Name:      "Prod",
			Icon:      "cloud-prod",
			IconColor: "emerald",
			IsGroup:   true,
			Children: []hoststore.TreeEntry{
				{
					ID:        "h1",
					ParentID:  "g1",
					Name:      "app-01",
					Host:      "10.0.0.5",
					User:      "root",
					Port:      22,
					Icon:      "server",
					IconColor: "#334455",
				},
			},
		},
	}
	hosts := map[string]hoststore.HostRecord{
		"h1": {ID: "h1", GroupID: "g1", Name: "app-01", Host: "10.0.0.5", User: "root", Port: 22, Icon: "server", IconColor: "#334455"},
	}
	configs, err := configsFromSnapshot(entries, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if len(configs) != 1 || configs[0].Icon != "cloud-prod" || configs[0].IconColor != "emerald" {
		t.Fatalf("group config = %+v", configs)
	}
	if len(configs[0].Children) != 1 || configs[0].Children[0].Icon != "server" || configs[0].Children[0].IconColor != "#334455" {
		t.Fatalf("host config = %+v", configs[0].Children)
	}
}
