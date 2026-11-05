package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad_Defaults(t *testing.T) {
	tomlContent := `
[[source]]
id = "s1"
url = "https://example.com/rules.txt"
expect = "ruleset"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "res/sub.txt"
`
	cfg, err := LoadString(tomlContent)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.General.Data != "/data" {
		t.Errorf("expected data to default to /data, got %q", cfg.General.Data)
	}
	if cfg.General.Interval != 30*time.Minute {
		t.Errorf("expected interval 30m, got %v", cfg.General.Interval)
	}
	if cfg.General.Concurrency != 4 {
		t.Errorf("expected concurrency 4, got %d", cfg.General.Concurrency)
	}
	if cfg.General.Timeout != 20*time.Second {
		t.Errorf("expected timeout 20s, got %v", cfg.General.Timeout)
	}
	if cfg.General.LogLevel != "info" {
		t.Errorf("expected log_level info, got %q", cfg.General.LogLevel)
	}
	if cfg.General.UserAgent == "" {
		t.Errorf("expected non-empty default user_agent")
	}
}

func TestLoad_UnknownKey(t *testing.T) {
	tomlContent := `
unknown_root_key = "bar"

[[source]]
id = "s1"
url = "https://example.com"
`
	_, err := LoadString(tomlContent)
	if err == nil {
		t.Fatalf("expected error for unknown key, got nil")
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Errorf("expected error message to mention unknown key, got %v", err)
	}
}

func TestLoad_MissingField(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "missing source id",
			content: `
[[source]]
url = "https://example.com"
`,
			wantErr: "source id is required",
		},
		{
			name: "missing target id",
			content: `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
kind = "copy"
sources = ["s1"]
out = "res/a.txt"
`,
			wantErr: "target id is required",
		},
		{
			name: "missing target out",
			content: `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
`,
			wantErr: "target out path is required",
		},
		{
			name: "missing target sources",
			content: `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
id = "t1"
kind = "copy"
out = "res/a.txt"
`,
			wantErr: "target sources is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadString(tt.content)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestLoad_URLAndFileBoth(t *testing.T) {
	content := `
[[source]]
id = "s1"
url = "https://example.com"
file = "local/a.list"
`
	_, err := LoadString(content)
	if err == nil {
		t.Fatalf("expected error when both url and file are present, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("expected mutually exclusive error, got %v", err)
	}

	contentNeither := `
[[source]]
id = "s1"
`
	_, err = LoadString(contentNeither)
	if err == nil {
		t.Fatalf("expected error when neither url nor file is present, got nil")
	}
}

func TestLoad_EnvUndefined(t *testing.T) {
	os.Unsetenv("TEST_UNDEFINED_VAR_RULESMITH")
	content := `
[[source]]
id = "s1"
url = "https://example.com/sub?token=${TEST_UNDEFINED_VAR_RULESMITH}"
`
	_, err := LoadString(content)
	if err == nil {
		t.Fatalf("expected error for undefined environment variable, got nil")
	}
	if !strings.Contains(err.Error(), "TEST_UNDEFINED_VAR_RULESMITH") {
		t.Errorf("expected error to name undefined var, got %v", err)
	}

	// Now set it and verify it expands correctly
	os.Setenv("TEST_DEFINED_VAR_RULESMITH", "my-secret-token")
	defer os.Unsetenv("TEST_DEFINED_VAR_RULESMITH")

	contentValid := `
[[source]]
id = "s1"
url = "https://example.com/sub?token=${TEST_DEFINED_VAR_RULESMITH}"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "res/test.txt"
`
	cfg, err := LoadString(contentValid)
	if err != nil {
		t.Fatalf("unexpected error when env var is set: %v", err)
	}
	if !strings.Contains(cfg.Sources[0].URL, "token=my-secret-token") {
		t.Errorf("expected expanded URL, got %q", cfg.Sources[0].URL)
	}
}

func TestLoad_TargetRefOrder(t *testing.T) {
	// Referring to an unknown source/target
	unknownRef := `
[[target]]
id = "t1"
kind = "copy"
sources = ["nonexistent"]
out = "res/a.txt"
`
	_, err := LoadString(unknownRef)
	if err == nil {
		t.Fatalf("expected error for unknown source reference, got nil")
	}

	// Referring to a target defined later (forward reference)
	forwardRef := `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
id = "t1"
kind = "mrs"
sources = ["t2"]
out = "results/t1.mrs"

[[target]]
id = "t2"
kind = "domainset"
sources = ["s1"]
out = "results/t2.txt"
`
	_, err = LoadString(forwardRef)
	if err == nil {
		t.Fatalf("expected error for forward target reference, got nil")
	}
	if !strings.Contains(err.Error(), "t2") {
		t.Errorf("expected error message to mention t2, got %v", err)
	}

	// Valid backward reference (t2 references t1, defined previously)
	validRef := `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
id = "t1"
kind = "domainset"
sources = ["s1"]
out = "results/t1.txt"

[[target]]
id = "t2"
kind = "mrs"
sources = ["t1"]
out = "results/t2.mrs"
`
	cfg, err := LoadString(validRef)
	if err != nil {
		t.Fatalf("unexpected error for valid backward reference: %v", err)
	}
	if len(cfg.Targets) != 2 {
		t.Errorf("expected 2 targets, got %d", len(cfg.Targets))
	}
}

func TestLoad_InvalidID(t *testing.T) {
	// Source with path traversal in ID
	badSourceID := `
[[source]]
id = "../evil"
url = "https://example.com"
`
	_, err := LoadString(badSourceID)
	if err == nil {
		t.Fatalf("expected error for path traversal source ID, got nil")
	}

	// Target with path separator in ID
	badTargetID := `
[[source]]
id = "s1"
url = "https://example.com"

[[target]]
id = "sub/dir"
kind = "copy"
sources = ["s1"]
out = "res/a.txt"
`
	_, err = LoadString(badTargetID)
	if err == nil {
		t.Fatalf("expected error for target ID with path separator, got nil")
	}
}

func TestCheckLocalFiles(t *testing.T) {
	tmpDir := t.TempDir()
	localDir := filepath.Join(tmpDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	validFile := filepath.Join(localDir, "rules.list")
	if err := os.WriteFile(validFile, []byte("DOMAIN,example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	emptyFile := filepath.Join(localDir, "empty.list")
	if err := os.WriteFile(emptyFile, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDir + `"

[[source]]
id = "s-valid"
file = "local/rules.list"

[[target]]
id = "t-valid"
kind = "ruleset"
sources = ["s-valid"]
out = "results/valid.list"
`
	cfg, err := LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid local file should pass check
	if err := cfg.CheckLocalFiles(); err != nil {
		t.Fatalf("expected valid local file to pass check, got: %v", err)
	}

	// 2. Missing local file should fail check
	cfg.Sources[0].File = "local/not_found.list"
	if err := cfg.CheckLocalFiles(); err == nil {
		t.Fatalf("expected error for missing local file, got nil")
	}

	// 3. Empty local file should fail check
	cfg.Sources[0].File = "local/empty.list"
	if err := cfg.CheckLocalFiles(); err == nil {
		t.Fatalf("expected error for empty local file, got nil")
	}

	// 4. Missing target exclude file should fail check
	cfg.Sources[0].File = "local/rules.list"
	cfg.Targets[0].Exclude = "local/not_found_exclude.list"
	if err := cfg.CheckLocalFiles(); err == nil {
		t.Fatalf("expected error for missing target exclude file, got nil")
	}
}

func TestLoad_InvalidExpect(t *testing.T) {
	cfgContent := `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/rule.txt"
expect = "invalid-expect-kind"

[[target]]
id = "t1"
kind = "ruleset"
sources = ["s1"]
out = "results/out.list"
`
	_, err := LoadString(cfgContent)
	if err == nil {
		t.Fatalf("expected error for invalid source expect, got nil")
	}
	if !strings.Contains(err.Error(), "invalid expect") {
		t.Errorf("expected error message to mention 'invalid expect', got: %v", err)
	}
}

func TestLoad_InvalidKind(t *testing.T) {
	cfgContent := `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/rule.txt"

[[target]]
id = "t1"
kind = "non-existent-kind"
sources = ["s1"]
out = "results/out.list"
`
	_, err := LoadString(cfgContent)
	if err == nil {
		t.Fatalf("expected error for invalid target kind, got nil")
	}
	if !strings.Contains(err.Error(), "invalid kind") {
		t.Errorf("expected error message to mention 'invalid kind', got: %v", err)
	}
}

func TestLoad_SkipTypesOnlyForRuleset(t *testing.T) {
	cfgContent := `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/rule.txt"

[[target]]
id = "t1"
kind = "clash-provider"
sources = ["s1"]
skip_types = ["DOMAIN"]
out = "results/out.yaml"
`
	_, err := LoadString(cfgContent)
	if err == nil {
		t.Fatalf("expected error when skip_types is used on non-ruleset target, got nil")
	}
	if !strings.Contains(err.Error(), "skip_types") {
		t.Errorf("expected error message to mention 'skip_types', got: %v", err)
	}
}

func TestLoad_SourceInlineUA(t *testing.T) {
	cfgContent := `
[general]
data = "/tmp"

[ua.clash]
user_agent = "clash.meta"

[[source]]
id = "s-preset"
url = "https://example.com/sub1"
ua = "clash"

[[source]]
id = "s-inline"
url = "https://example.com/sub2"
ua = "Shadowrocket/2279 CFNetwork/1498.700.2 Darwin/23.6.0"

[[target]]
id = "t1"
kind = "copy"
sources = ["s-preset", "s-inline"]
out = "results/sub.txt"
`
	cfg, err := LoadString(cfgContent)
	if err != nil {
		t.Fatalf("expected inline UA to be valid, got: %v", err)
	}

	if cfg.Sources[0].UA != "clash" {
		t.Errorf("expected s-preset UA to be clash, got %q", cfg.Sources[0].UA)
	}
	if cfg.Sources[1].UA != "Shadowrocket/2279 CFNetwork/1498.700.2 Darwin/23.6.0" {
		t.Errorf("expected s-inline UA to be preserved, got %q", cfg.Sources[1].UA)
	}
}

func TestLoad_ExpectSubAndYaml(t *testing.T) {
	for _, expect := range []string{"sub", "yaml", "base64|yaml", "yaml|base64", "SUB", "YAML", "Base64|Yaml"} {
		cfgContent := `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/sub"
expect = "` + expect + `"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`
		_, err := LoadString(cfgContent)
		if err != nil {
			t.Errorf("expected expect=%q to be valid, got error: %v", expect, err)
		}
	}
}

func TestLoad_ExpectWithSpacesAroundPipe(t *testing.T) {
	for _, expect := range []string{"base64 | yaml", "yaml | base64", " sub ", " base64|yaml ", " YAML | BASE64 "} {
		cfgContent := `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/sub"
expect = "` + expect + `"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`
		_, err := LoadString(cfgContent)
		if err != nil {
			t.Errorf("expected expect=%q with spaces around pipe to be valid, got error: %v", expect, err)
		}
	}
}

func TestLoad_HeaderInjectionReject(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{
			name: "source inline UA with newline",
			content: `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/sub"
ua = "EvilUA/1.0\nInjected-Header: evil"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`,
		},
		{
			name: "source inline UA with carriage return",
			content: `
[general]
data = "/tmp"

[[source]]
id = "s1"
url = "https://example.com/sub"
ua = "EvilUA/1.0\rInjected-Header: evil"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`,
		},
		{
			name: "preset UA with newline",
			content: `
[general]
data = "/tmp"

[ua.evil]
user_agent = "EvilPreset/1.0\r\nInjected: evil"

[[source]]
id = "s1"
url = "https://example.com/sub"
ua = "evil"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`,
		},
		{
			name: "general user_agent with newline",
			content: `
[general]
data = "/tmp"
user_agent = "EvilGeneral/1.0\nInjected: evil"

[[source]]
id = "s1"
url = "https://example.com/sub"

[[target]]
id = "t1"
kind = "copy"
sources = ["s1"]
out = "results/sub.txt"
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadString(tt.content)
			if err == nil {
				t.Fatalf("expected error for header injection in UA, got nil")
			}
			if !strings.Contains(err.Error(), "newline") && !strings.Contains(err.Error(), "header") && !strings.Contains(err.Error(), "invalid") {
				t.Errorf("expected error message to mention invalid characters, got %v", err)
			}
		})
	}
}
