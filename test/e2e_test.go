package test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zapsaang/rule-smith/internal/config"
	"github.com/zapsaang/rule-smith/internal/engine"
)

func TestE2E_FullPipeline(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Setup mock upstream HTTP server
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`
# Upstream rules sample
DOMAIN,upstream.com
DOMAIN-SUFFIX,service.net
IP-CIDR,198.51.100.0/24,no-resolve
IP-CIDR6,2001:db8::/32
`))
	}))
	defer upstreamServer.Close()

	// 2. Setup local files
	localDir := filepath.Join(dataDir, "local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		t.Fatal(err)
	}

	localRules := "DOMAIN,local.org\n.sub.local.org\n"
	if err := os.WriteFile(filepath.Join(localDir, "custom.list"), []byte(localRules), 0644); err != nil {
		t.Fatal(err)
	}

	adgExclude := "apple.com\nbytedance.net\n"
	if err := os.WriteFile(filepath.Join(localDir, "adg_exclude.list"), []byte(adgExclude), 0644); err != nil {
		t.Fatal(err)
	}

	// Copy clash_core binary if present locally for mrs test
	testCorePath := "../test_case/data/clash/clash_core"
	if _, err := os.Stat(testCorePath); err == nil {
		clashDir := filepath.Join(dataDir, "clash")
		_ = os.MkdirAll(clashDir, 0755)
		coreBytes, err := os.ReadFile(testCorePath)
		if err == nil {
			_ = os.WriteFile(filepath.Join(clashDir, "clash_core"), coreBytes, 0755)
		}
	}

	// 3. Write configuration
	cfgContent := `
[general]
data = "` + dataDir + `"
concurrency = 2
timeout = "10s"

[[source]]
id = "upstream-rules"
url = "` + upstreamServer.URL + `"
expect = "ruleset"

[[source]]
id = "local-rules"
file = "local/custom.list"

[[target]]
id = "copy-raw"
kind = "copy"
sources = ["upstream-rules"]
out = "res/sub/upstream.txt"

[[target]]
id = "all-rules"
kind = "ruleset"
sources = ["upstream-rules", "local-rules"]
action = "REJECT"
out = "results/rules/Combined_Rules.list"

[[target]]
id = "clash-yaml"
kind = "clash-provider"
sources = ["upstream-rules", "local-rules"]
out = "results/clash/Combined_Provider.yaml"

[[target]]
id = "domainset-txt"
kind = "domainset"
sources = ["upstream-rules", "local-rules"]
out = "results/domainset/Combined_domainset.txt"

[[target]]
id = "other-rules"
kind = "ruleset"
sources = ["upstream-rules", "local-rules"]
action = "DIRECT"
skip_types = ["DOMAIN", "DOMAIN-SUFFIX"]
out = "results/other-rules/Combined_other.txt"

[[target]]
id = "adguard-filter"
kind = "adguard"
sources = ["upstream-rules", "local-rules"]
exclude = "local/adg_exclude.list"
out = "results/adguard/dns_filter.list"
`

	// If clash_core exists, test mrs target as well
	if _, err := os.Stat(filepath.Join(dataDir, "clash/clash_core")); err == nil {
		cfgContent += `
[[target]]
id = "mrs-binary"
kind = "mrs"
sources = ["domainset-txt"]
out = "results/domainset/Combined_domainset.mrs"
`
	}

	cfg, err := config.LoadString(cfgContent)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	eng := engine.NewEngine(cfg)
	meta, err := eng.Build(context.Background(), false)
	if err != nil {
		t.Fatalf("build execution failed: %v", err)
	}

	current := filepath.Join(dataDir, "out/current")

	// Verify copy output
	copyBytes, err := os.ReadFile(filepath.Join(current, "res/sub/upstream.txt"))
	if err != nil {
		t.Fatalf("read copy output: %v", err)
	}
	if !strings.Contains(string(copyBytes), "DOMAIN,upstream.com") {
		t.Errorf("copy output mismatch: %s", string(copyBytes))
	}

	// Verify ruleset output
	rulesBytes, err := os.ReadFile(filepath.Join(current, "results/rules/Combined_Rules.list"))
	if err != nil {
		t.Fatalf("read ruleset output: %v", err)
	}
	rulesStr := string(rulesBytes)
	if !strings.Contains(rulesStr, "DOMAIN,upstream.com,REJECT") {
		t.Errorf("expected DOMAIN,upstream.com,REJECT, got:\n%s", rulesStr)
	}
	if !strings.Contains(rulesStr, "IP6-CIDR,2001:db8::/32,REJECT") {
		t.Errorf("expected IPv6 rule preserved, got:\n%s", rulesStr)
	}
	if !strings.Contains(rulesStr, "DOMAIN-SUFFIX,sub.local.org,REJECT") {
		t.Errorf("expected normalized .sub.local.org -> DOMAIN-SUFFIX, got:\n%s", rulesStr)
	}

	// Verify clash provider YAML
	clashBytes, err := os.ReadFile(filepath.Join(current, "results/clash/Combined_Provider.yaml"))
	if err != nil {
		t.Fatalf("read clash output: %v", err)
	}
	if !strings.HasPrefix(string(clashBytes), "payload:\n") {
		t.Errorf("clash output missing payload header: %s", string(clashBytes))
	}

	// Verify other-rules (should NOT contain DOMAIN or DOMAIN-SUFFIX)
	otherBytes, err := os.ReadFile(filepath.Join(current, "results/other-rules/Combined_other.txt"))
	if err != nil {
		t.Fatalf("read other-rules output: %v", err)
	}
	otherStr := string(otherBytes)
	if strings.Contains(otherStr, "DOMAIN,") || strings.Contains(otherStr, "DOMAIN-SUFFIX,") {
		t.Errorf("other-rules must not contain DOMAIN or DOMAIN-SUFFIX, got:\n%s", otherStr)
	}
	if !strings.Contains(otherStr, "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve") {
		t.Errorf("other-rules missing IP-CIDR: %s", otherStr)
	}

	// Verify adguard
	adgBytes, err := os.ReadFile(filepath.Join(current, "results/adguard/dns_filter.list"))
	if err != nil {
		t.Fatalf("read adguard output: %v", err)
	}
	adgStr := string(adgBytes)
	if !strings.Contains(adgStr, "@@||apple.com^$important") {
		t.Errorf("adguard missing important exception: %s", adgStr)
	}
	if !strings.Contains(adgStr, "||upstream.com^") {
		t.Errorf("adguard missing converted domain rule: %s", adgStr)
	}

	// Verify mrs if included
	if _, err := os.Stat(filepath.Join(dataDir, "clash/clash_core")); err == nil {
		mrsFi, err := os.Stat(filepath.Join(current, "results/domainset/Combined_domainset.mrs"))
		if err != nil || mrsFi.Size() == 0 {
			t.Fatalf("mrs file missing or empty: %v", err)
		}
	}

	t.Logf("E2E passed: generated %d targets in %d ms", len(meta.Targets), meta.DurationMS)
}
