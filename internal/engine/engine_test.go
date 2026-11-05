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

func TestEngine_UAPriority(t *testing.T) {
	tmpDataDir := t.TempDir()

	receivedUAs := make(map[string]string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUAs[r.URL.Path] = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
		// Return valid YAML subscription content
		w.Write([]byte("proxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1
user_agent = "GlobalUA/1.0"

[ua.clash]
user_agent = "ClashMeta/v1.18.0"

[[source]]
id = "src-default"
url = "` + server.URL + `/default"
expect = "sub"

[[source]]
id = "src-preset"
url = "` + server.URL + `/preset"
ua = "clash"
expect = "sub"

[[source]]
id = "src-inline"
url = "` + server.URL + `/inline"
ua = "Shadowrocket/2279"
expect = "sub"

[[target]]
id = "copy-all"
kind = "copy"
sources = ["src-default", "src-preset", "src-inline"]
out = "res/sub.txt"
`

	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	// 1. Check HTTP request headers received by the server
	if got := receivedUAs["/default"]; got != "GlobalUA/1.0" {
		t.Errorf("expected /default UA to be 'GlobalUA/1.0', got %q", got)
	}
	if got := receivedUAs["/preset"]; got != "ClashMeta/v1.18.0" {
		t.Errorf("expected /preset UA to be 'ClashMeta/v1.18.0', got %q", got)
	}
	if got := receivedUAs["/inline"]; got != "Shadowrocket/2279" {
		t.Errorf("expected /inline UA to be 'Shadowrocket/2279', got %q", got)
	}

	// 2. Check UA recorded in last_run.json
	if got := res.Sources["src-default"].UA; got != "default" {
		t.Errorf("expected src-default last_run UA to be 'default', got %q", got)
	}
	if got := res.Sources["src-preset"].UA; got != "clash" {
		t.Errorf("expected src-preset last_run UA to be 'clash', got %q", got)
	}
	if got := res.Sources["src-inline"].UA; got != "Shadowrocket/2279" {
		t.Errorf("expected src-inline last_run UA to be 'Shadowrocket/2279', got %q", got)
	}
}

func TestEngine_SubValidation_AtomicReject(t *testing.T) {
	tmpDataDir := t.TempDir()

	var serverPayload string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(serverPayload))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "my-sub"
url = "` + server.URL + `"
expect = "sub"

[[target]]
id = "sub-target"
kind = "copy"
sources = ["my-sub"]
out = "res/sub.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	cacheFile := filepath.Join(tmpDataDir, "cache/sources/my-sub.body")
	currentSymlink := filepath.Join(tmpDataDir, "out/current")

	// Phase 1: First run with corrupted sub (plain text scalar error message)
	serverPayload = "Subscription token has expired or is invalid\n"
	eng := NewEngine(cfg)
	_, err = eng.Build(context.Background(), "")
	if err == nil {
		t.Fatalf("expected build to fail on first run with corrupted sub, got nil")
	}

	// Cache file should NOT be created
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Errorf("expected cache file to not exist after rejected first run, got err: %v", err)
	}

	// out/current should NOT exist
	if _, err := os.Lstat(currentSymlink); !os.IsNotExist(err) {
		t.Errorf("expected out/current symlink to not exist after rejected first run")
	}

	// Phase 2: Seed a valid cache file
	validYAML := "proxies:\n  - name: cached-node\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"
	if err := os.MkdirAll(filepath.Dir(cacheFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cacheFile, []byte(validYAML), 0644); err != nil {
		t.Fatal(err)
	}

	// Phase 3: Run again while server still returns corrupted sub
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("expected build to succeed using cache fallback, got: %v", err)
	}

	// Verify status is rejected-check:bad-structure
	if res.Sources["my-sub"].Status != "rejected-check:bad-structure" {
		t.Errorf("expected status 'rejected-check:bad-structure', got %q", res.Sources["my-sub"].Status)
	}

	// Verify cache file was NOT overwritten with corrupted content
	cachedData, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(cachedData) != validYAML {
		t.Errorf("cache file was corrupted! got:\n%s", string(cachedData))
	}

	// Verify target output contains cached YAML
	targetFile := filepath.Join(currentSymlink, "res/sub.txt")
	outData, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read target file: %v", err)
	}
	if string(outData) != validYAML {
		t.Errorf("expected output to be cached YAML, got:\n%s", string(outData))
	}
}

func TestEngine_SubWithBOMAndSpaces(t *testing.T) {
	tmpDataDir := t.TempDir()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Return valid YAML with UTF-8 BOM
		w.Write([]byte("\xef\xbb\xbfproxies:\n  - name: test-bom\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "bom-sub"
url = "` + server.URL + `"
expect = " base64 | yaml "

[[target]]
id = "t-copy"
kind = "copy"
sources = ["bom-sub"]
out = "res/sub.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build should succeed for sub with BOM and pipe spaces, got: %v", err)
	}

	if res.Sources["bom-sub"].Status != "ok" {
		t.Errorf("expected bom-sub status ok, got %q", res.Sources["bom-sub"].Status)
	}
}

func TestEngine_SubRejectNonSharePrefix(t *testing.T) {
	tmpDataDir := t.TempDir()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Return an error sentence that mentions vmess:// in the middle of a sentence
		w.Write([]byte("Error: failed to connect to upstream vmess://1.1.1.1:443 - Connection reset by peer\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "err-sub"
url = "` + server.URL + `"
expect = "sub"

[[target]]
id = "t-copy"
kind = "copy"
sources = ["err-sub"]
out = "res/sub.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	_, err = eng.Build(context.Background(), "")
	if err == nil {
		t.Fatalf("expected build to fail when server returns error sentence mentioning vmess://, got nil")
	}

	// Cache file should NOT exist
	cacheFile := filepath.Join(tmpDataDir, "cache/sources/err-sub.body")
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Errorf("cache file should not exist, got err: %v", err)
	}
}

func TestEngine_MultiSourceCopyNewlineSeparation(t *testing.T) {
	tmpDataDir := t.TempDir()

	localDir := filepath.Join(tmpDataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	// File 1 has no trailing newline
	file1 := filepath.Join(localDir, "s1.txt")
	if err := os.WriteFile(file1, []byte("DOMAIN,example1.com"), 0644); err != nil {
		t.Fatal(err)
	}

	// File 2 has trailing newline
	file2 := filepath.Join(localDir, "s2.txt")
	if err := os.WriteFile(file2, []byte("DOMAIN,example2.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "s1"
file = "local/s1.txt"

[[source]]
id = "s2"
file = "local/s2.txt"

[[target]]
id = "t-copy"
kind = "copy"
sources = ["s1", "s2"]
out = "res/combined.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	_, err = eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	outPath := filepath.Join(tmpDataDir, "out/current/res/combined.txt")
	outData, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	expected := "DOMAIN,example1.com\nDOMAIN,example2.com\n"
	if string(outData) != expected {
		t.Errorf("expected clean newline-separated output:\n%q\ngot:\n%q", expected, string(outData))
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

func TestEngine_AutoDetect_RejectUnrecognized(t *testing.T) {
	tmpDataDir := t.TempDir()

	localDir := filepath.Join(tmpDataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	badContent := "some random text that matches no rule or subscription format whatsoever"
	if err := os.WriteFile(filepath.Join(localDir, "bad.txt"), []byte(badContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfgContent := `
[general]
data = "` + tmpDataDir + `"

[[source]]
id = "auto-bad"
file = "local/bad.txt"
expect = "auto"

[[target]]
id = "t-copy"
kind = "copy"
sources = ["auto-bad"]
out = "res/bad.txt"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg)
	// Build should fail with no-baseline because auto-bad fails structure check on first run
	_, err = eng.Build(context.Background(), "")
	if err == nil {
		t.Fatalf("expected build to fail when auto-detect encounters unrecognized content, got nil")
	}

	// Cache file should NOT be created
	cacheFile := filepath.Join(tmpDataDir, "cache/sources/auto-bad.body")
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Errorf("cache file should not exist for unrecognized auto-detect source, got err: %v", err)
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

func TestEngine_Target_BOM_Not_Dropping_First_Rule(t *testing.T) {
	tmpDataDir := t.TempDir()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Return ruleset starting with UTF-8 BOM
		w.Write([]byte("\xef\xbb\xbfDOMAIN,first-domain.com\nDOMAIN,second-domain.com\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "bom-ruleset"
url = "` + server.URL + `"
expect = "ruleset"

[[target]]
id = "t-rules"
kind = "ruleset"
sources = ["bom-ruleset"]
out = "results/rules.list"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}

	outTarget := res.Targets["results/rules.list"]
	if outTarget.Entries != 2 {
		t.Errorf("expected 2 entries in ruleset output, got %d", outTarget.Entries)
	}

	outContent, err := os.ReadFile(filepath.Join(tmpDataDir, "out/current/results/rules.list"))
	if err != nil {
		t.Fatalf("read target output: %v", err)
	}
	if !strings.Contains(string(outContent), "DOMAIN,first-domain.com") {
		t.Errorf("first rule with BOM was dropped! Output:\n%s", string(outContent))
	}
}

func TestEngine_AutoDetect_RulesetWithClashComment(t *testing.T) {
	tmpDataDir := t.TempDir()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// A ruleset that mentions clash keyword in a comment
		w.Write([]byte("# proxies: none\n# [Proxy] deprecated\nDOMAIN,google.com\nDOMAIN,github.com\n"))
	}))
	defer server.Close()

	cfgContent := `
[general]
data = "` + tmpDataDir + `"
concurrency = 1

[[source]]
id = "s-auto-comment"
url = "` + server.URL + `"
expect = "auto"

[[target]]
id = "t-rules"
kind = "ruleset"
sources = ["s-auto-comment"]
out = "results/auto-rules.list"
`
	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := NewEngine(cfg)
	res, err := eng.Build(context.Background(), "")
	if err != nil {
		t.Fatalf("build should succeed for ruleset with clash comment under auto detect, got: %v", err)
	}

	srcStatus := res.Sources["s-auto-comment"]
	if srcStatus.Status != "ok" {
		t.Errorf("expected source status ok, got %q", srcStatus.Status)
	}
	if srcStatus.Detected != "ruleset" {
		t.Errorf("expected detected ruleset, got %q", srcStatus.Detected)
	}
}
