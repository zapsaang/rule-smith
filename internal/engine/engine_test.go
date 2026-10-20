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
	res, err := eng.Build(context.Background(), false)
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

	res2, err := eng2.Build(context.Background(), false)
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
	_, err = eng.Build(context.Background(), false)
	if err == nil {
		t.Fatalf("expected build failure when first run has no baseline, got nil")
	}

	// out/current should NOT exist
	currentSymlink := filepath.Join(tmpDataDir, "out/current")
	if _, err := os.Lstat(currentSymlink); !os.IsNotExist(err) {
		t.Errorf("expected out/current not to exist on failed first build")
	}
}
