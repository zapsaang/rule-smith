package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zapsaang/rule-smith/internal/config"
)

func TestEngine_Build(t *testing.T) {
	tmpDataDir := t.TempDir()

	var reqCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&reqCount, 1)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("DOMAIN,example.com\nDOMAIN-SUFFIX,google.com\n"))
	}))
	defer server.Close()

	// Write a local rule file
	localDir := filepath.Join(tmpDataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "my.list"), []byte("DOMAIN,apple.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 2
timeout = "5s"

[[source]]
id = "web-rules"
url = "` + server.URL + `"
expect = "ruleset"

[[source]]
id = "local-rules"
file = "local/my.list"

[[target]]
id = "combined-rules"
kind = "ruleset"
sources = ["web-rules", "local-rules"]
action = "REJECT"
out = "results/rules/Combined.list"

[[target]]
id = "combined-clash"
kind = "clash-provider"
sources = ["web-rules", "local-rules"]
out = "results/clash/Combined.yaml"

[[target]]
id = "combined-domainset"
kind = "domainset"
sources = ["web-rules"]
out = "results/domainset/Combined.txt"

[[target]]
id = "copy-sub"
kind = "copy"
sources = ["web-rules"]
out = "res/sub/web.txt"
`

	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)

	// First build (First run)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("first build failed: %v", err)
	}

	if res.Sources["web-rules"].Status != "ok" {
		t.Errorf("expected web-rules status ok, got %s", res.Sources["web-rules"].Status)
	}
	if res.Sources["local-rules"].Status != "ok" {
		t.Errorf("expected local-rules status ok, got %s", res.Sources["local-rules"].Status)
	}

	// Verify current link exists
	currentSymlink := filepath.Join(tmpDataDir, "out/current")
	targetListPath := filepath.Join(currentSymlink, "results/rules/Combined.list")
	data, err := os.ReadFile(targetListPath)
	if err != nil {
		t.Fatalf("read target list: %v", err)
	}

	expectedRules := "DOMAIN,example.com,REJECT\nDOMAIN-SUFFIX,google.com,REJECT\nDOMAIN,apple.com,REJECT\n"
	if string(data) != expectedRules {
		t.Errorf("expected rules:\n%s\ngot:\n%s", expectedRules, string(data))
	}

	// Verify copy output is verbatim
	copyPath := filepath.Join(currentSymlink, "res/sub/web.txt")
	copyData, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatalf("read copy output: %v", err)
	}
	expectedCopy := "DOMAIN,example.com\nDOMAIN-SUFFIX,google.com\n"
	if string(copyData) != expectedCopy {
		t.Errorf("expected copy:\n%s\ngot:\n%s", expectedCopy, string(copyData))
	}

	// Second build with simulated upstream error -> verify fallback to cache/sources/<id>.body
	brokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer brokenServer.Close()

	cfg.Sources[0].URL = brokenServer.URL
	eng2 := NewEngine(cfg)

	res2, err := eng2.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("second build should succeed using cache fallback, got: %v", err)
	}

	if !strings.HasPrefix(res2.Sources["web-rules"].Status, "rejected") && res2.Sources["web-rules"].Status != "missing" {
		t.Logf("web-rules status under failure: %s (used cache fallback)", res2.Sources["web-rules"].Status)
	}

	// Verify current still works and contains cached rules
	data2, err := os.ReadFile(targetListPath)
	if err != nil {
		t.Fatalf("read target list on 2nd build: %v", err)
	}
	if string(data2) != expectedRules {
		t.Errorf("expected cached rules to persist:\n%s\ngot:\n%s", expectedRules, string(data2))
	}
}

func TestEngine_FirstRunFailureAborts(t *testing.T) {
	tmpDataDir := t.TempDir()

	brokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer brokenServer.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"

[[source]]
id = "s1"
url = "` + brokenServer.URL + `"
expect = "ruleset"

[[target]]
id = "t1"
kind = "ruleset"
sources = ["s1"]
out = "results/rules/t1.list"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg)
	_, err = eng.Build(context.Background(), "")
	if err == nil {
		t.Fatalf("expected build failure when first run has no baseline, got nil")
	}

	// out/current should NOT exist
	currentSymlink := filepath.Join(tmpDataDir, "out/current")
	if _, err := os.Lstat(currentSymlink); !os.IsNotExist(err) {
		t.Errorf("expected out/current not to exist on failed first build")
	}
}

func TestEngine_ForceTargeted(t *testing.T) {
	tmpDataDir := t.TempDir()

	// Initial baseline cache (> 4096 bytes each)
	cacheDir := filepath.Join(tmpDataDir, "cache/sources")
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		t.Fatal(err)
	}

	largeBaseline := strings.Repeat("DOMAIN,baseline.com\n", 300) // ~6000 bytes
	if err := os.WriteFile(filepath.Join(cacheDir, "s1.body"), []byte(largeBaseline), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "s2.body"), []byte(largeBaseline), 0644); err != nil {
		t.Fatal(err)
	}

	// Server returning small content (50 bytes < 10% of 6000 bytes)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("DOMAIN,newsmall.com\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"

[[source]]
id = "s1"
url = "` + server.URL + `"
expect = "ruleset"

[[source]]
id = "s2"
url = "` + server.URL + `"
expect = "ruleset"

[[target]]
id = "t1"
kind = "ruleset"
sources = ["s1", "s2"]
out = "results/rules/t1.list"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg)

	// Build with forceTarget = "s1"
	res, err := eng.Build(context.Background(), "s1")
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	// s1 should have bypassed guardrail and be "ok" with new small size
	if res.Sources["s1"].Status != "ok" {
		t.Errorf("expected s1 status 'ok', got %q", res.Sources["s1"].Status)
	}
	// s2 should have been blocked by guardrail and fell back to cache ("rejected-shrink")
	if res.Sources["s2"].Status != "rejected-shrink" {
		t.Errorf("expected s2 status 'rejected-shrink', got %q", res.Sources["s2"].Status)
	}
}

func TestEngine_BitwiseIdentical(t *testing.T) {
	tmpDataDir := t.TempDir()

	localDir := filepath.Join(tmpDataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	content := "DOMAIN,google.com\nDOMAIN-SUFFIX,apple.com\nIP-CIDR,1.1.1.1/32\n"
	if err := os.WriteFile(filepath.Join(localDir, "rules.list"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDataDir + `"

[[source]]
id = "local-src"
file = "local/rules.list"

[[target]]
id = "t-ruleset"
kind = "ruleset"
sources = ["local-src"]
action = "REJECT"
out = "results/rules/t.list"

[[target]]
id = "t-clash"
kind = "clash-provider"
sources = ["local-src"]
out = "results/clash/t.yaml"

[[target]]
id = "t-domainset"
kind = "domainset"
sources = ["local-src"]
out = "results/domainset/t.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg)

	// Build 1
	run1, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build 1 failed: %v", err)
	}

	// Read outputs of build 1
	out1Rules, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/rules/t.list"))
	out1Clash, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/clash/t.yaml"))
	out1Domainset, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/domainset/t.txt"))

	// Build 2 with same inputs
	run2, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build 2 failed: %v", err)
	}

	// Read outputs of build 2
	out2Rules, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/rules/t.list"))
	out2Clash, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/clash/t.yaml"))
	out2Domainset, _ := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/domainset/t.txt"))

	if string(out1Rules) != string(out2Rules) {
		t.Errorf("ruleset output differs across builds:\n%s\nvs\n%s", string(out1Rules), string(out2Rules))
	}
	if string(out1Clash) != string(out2Clash) {
		t.Errorf("clash output differs across builds:\n%s\nvs\n%s", string(out1Clash), string(out2Clash))
	}
	if string(out1Domainset) != string(out2Domainset) {
		t.Errorf("domainset output differs across builds:\n%s\nvs\n%s", string(out1Domainset), string(out2Domainset))
	}

	for k, v1 := range run1.Targets {
		v2 := run2.Targets[k]
		if v1.SHA256 != v2.SHA256 {
			t.Errorf("target %s sha256 mismatch between builds: %s vs %s", k, v1.SHA256, v2.SHA256)
		}
	}
}

func TestEngine_AutoDetect(t *testing.T) {
	tmpDataDir := t.TempDir()

	localDir := filepath.Join(tmpDataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	clashContent := "proxies:\n  - name: test\n    type: ss\n"
	if err := os.WriteFile(filepath.Join(localDir, "sub.yaml"), []byte(clashContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDataDir + `"

[[source]]
id = "auto-clash"
file = "local/sub.yaml"
expect = "auto"

[[target]]
id = "t-copy"
kind = "copy"
sources = ["auto-clash"]
out = "res/sub.yaml"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	if res.Sources["auto-clash"].Detected != "clash" {
		t.Errorf("expected detected kind 'clash', got %q", res.Sources["auto-clash"].Detected)
	}
}

func TestMaskSensitive(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{
			input:    "https://example.com/api?token=secret123&other=val",
			expected: "https://example.com/api?token=***&other=val",
		},
		{
			input:    "https://example.com/api?TOKEN=Secret456",
			expected: "https://example.com/api?TOKEN=***",
		},
		{
			input:    "http://user:password123@example.com/rule.list",
			expected: "http://user:***@example.com/rule.list",
		},
		{
			input:    "status 500: failed fetching https://subs.com/?key=mykey&password=mypass",
			expected: "status 500: failed fetching https://subs.com/?key=***&password=***",
		},
		{
			input:    "https://example.com/api?access_token=token123&api_key=mykey456&auth=basic789",
			expected: "https://example.com/api?access_token=***&api_key=***&auth=***",
		},
	}

	for _, c := range cases {
		masked := maskSensitive(c.input)
		if masked != c.expected {
			t.Errorf("input: %s\nexpected: %s\ngot:      %s", c.input, c.expected, masked)
		}
	}
}
