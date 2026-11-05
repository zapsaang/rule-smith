package check

import (
	"encoding/base64"
	"testing"
)

func TestRejectReasons(t *testing.T) {
	tests := []struct {
		name       string
		content    string
		expectKind string
		wantReason string // empty, error-page, bad-structure, or "" if valid
	}{
		{
			name:       "empty content",
			content:    "   \n\t  \r\n  ",
			expectKind: "ruleset",
			wantReason: ReasonEmpty,
		},
		{
			name:       "html doctype error page",
			content:    "<!DOCTYPE html><html><head><title>404</title></head><body>Not Found</body></html>",
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "cloudflare challenge page",
			content:    "<html>Just a moment...<script>check();</script></html>",
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "json error response",
			content:    `{"error": "Unauthorized", "code": 401}`,
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "json message error response",
			content:    `{"message": "Subscription token has expired", "code": 401}`,
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "json detail error response",
			content:    `{"detail": "Not authenticated"}`,
			expectKind: "yaml",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "json msg error response",
			content:    `{"msg": "Token invalid or expired"}`,
			expectKind: "yaml",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "subscription expired signature",
			content:    "您的订阅已过期，请前往官网续费",
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "traffic exhausted signature",
			content:    "本月流量已用尽，将在次月重置",
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "access denied signature",
			content:    "Error: Access denied. IP restricted.",
			expectKind: "ruleset",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "bad structure ruleset (only comments)",
			content:    "# This is a comment\n// Another comment\n",
			expectKind: "ruleset",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (missing proxies/proxy-providers)",
			content:    "port: 7890\nsocks-port: 7891\nmode: rule\n",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure surge (missing [Proxy])",
			content:    "[General]\nloglevel = notify\n[Rule]\nFINAL,DIRECT\n",
			expectKind: "surge",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure base64 (invalid characters and no share links)",
			content:    "This is completely random text that cannot be decoded as valid base64 or proxy links!@#$%",
			expectKind: "base64",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "valid ruleset",
			content:    "# comment\nDOMAIN-SUFFIX,google.com\nDOMAIN,example.com\n",
			expectKind: "ruleset",
			wantReason: "",
		},
		{
			name:       "valid clash",
			content:    "proxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n",
			expectKind: "clash",
			wantReason: "",
		},
		{
			name:       "valid surge",
			content:    "[Proxy]\nNode1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=pass\n",
			expectKind: "surge",
			wantReason: "",
		},
		{
			name:       "valid base64 with share link",
			content:    "vmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6IjQ0MyJ9",
			expectKind: "base64",
			wantReason: "",
		},
		{
			name:       "bad structure ruleset (non-comment invalid lines discarded by normalization)",
			content:    "invalid <line> 1\ninvalid \\escape 2\n",
			expectKind: "ruleset",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure adguard (0 valid rules)",
			content:    "! title\n! comment\ninvalid <line> without rule syntax\n",
			expectKind: "adguard",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "valid adguard filter",
			content:    "! comment\n||ad.example.com^\n@@||whitelist.example.com^$important\n",
			expectKind: "adguard",
			wantReason: "",
		},
		{
			name:       "bad structure ruleset (plain text error message)",
			content:    "An unexpected server error occurred\nPlease contact administrator\n",
			expectKind: "ruleset",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure adguard (ruleset lines without adguard syntax)",
			content:    "DOMAIN,example.com\nDOMAIN-SUFFIX,ad.com\n",
			expectKind: "adguard",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (corrupted YAML with proxies keyword)",
			content:    "proxies:\n  - name: [broken syntax\n    server:",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (proxies keyword only in comment)",
			content:    "# This comment mentions proxies: none\npayload:\n  - DOMAIN,google.com\n",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure base64 (error sentence mentioning share protocol)",
			content:    "Error: failed to connect to upstream vmess://1.1.1.1:443 - Connection reset by peer\n",
			expectKind: "base64",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "valid base64 with utf8 bom",
			content:    "\xef\xbb\xbfc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemNFRXhMakV1TVM0eE9qZ3pPRDAjTm9kZTEK",
			expectKind: "base64",
			wantReason: "",
		},
		{
			name:       "valid yaml with utf8 bom",
			content:    "\xef\xbb\xbfproxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n",
			expectKind: "yaml",
			wantReason: "",
		},
		{
			name:       "valid yaml mapping",
			content:    "port: 7890\nmode: rule\nproxies:\n  - name: test\n",
			expectKind: "yaml",
			wantReason: "",
		},
		{
			name:       "valid yaml sequence",
			content:    "- name: node1\n  type: ss\n- name: node2\n  type: vmess\n",
			expectKind: "yaml",
			wantReason: "",
		},
		{
			name:       "bad structure yaml (scalar plain text)",
			content:    "Just some arbitrary regular plain text scalar\n",
			expectKind: "yaml",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure yaml (corrupted indentation)",
			content:    "proxies:\n  - name: a\n invalid:   - bad",
			expectKind: "yaml",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure yaml (empty mapping)",
			content:    "{}\n",
			expectKind: "yaml",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure yaml (empty sequence)",
			content:    "[]\n",
			expectKind: "yaml",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "valid sub (yaml mapping)",
			content:    "proxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n",
			expectKind: "sub",
			wantReason: "",
		},
		{
			name: "valid sub (base64 encoded proxies)",
			// base64 of "vmess://eyJhZGQiOiIxLjEuMS4xIn0=\nss://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjgzODg=\n"
			content:    "dm1lc3M6Ly9leUpoWkdRaU9pSXhMakV1TVM0eEluMD0Kc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemNFRXhMakV1TVM0eE9qZ3pPRDQ9Cg==",
			expectKind: "sub",
			wantReason: "",
		},
		{
			name:       "valid sub via pipe syntax base64|yaml",
			content:    "proxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n",
			expectKind: "base64|yaml",
			wantReason: "",
		},
		{
			name:       "valid sub via pipe syntax yaml|base64",
			content:    "vmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6IjQ0MyJ9",
			expectKind: "yaml|base64",
			wantReason: "",
		},
		{
			name:       "bad structure sub (plain text error message)",
			content:    "Subscription token has expired or is invalid\n",
			expectKind: "sub",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (proxies empty list)",
			content:    "proxies: []\n",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (proxies null)",
			content:    "proxies: null\n",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure clash (proxies tilde)",
			content:    "proxies: ~\n",
			expectKind: "clash",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure sub (empty proxies list)",
			content:    "proxies: []\n",
			expectKind: "sub",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure surge (comment only)",
			content:    "# [Proxy]\n# no proxies here\n",
			expectKind: "surge",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure surge (empty section)",
			content:    "[Proxy]\n# only comments under proxy\n",
			expectKind: "surge",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "bad structure surge (error message mentioning proxy)",
			content:    "Error: [Proxy] connection refused\n",
			expectKind: "surge",
			wantReason: ReasonBadStructure,
		},
		{
			name:       "valid base64 with uppercase scheme",
			content:    "VMESS://eyJhZGQiOiIxLjEuMS4xIn0=\nSS://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjgzODg=\n",
			expectKind: "base64",
			wantReason: "",
		},
		{
			name:       "valid sub with uppercase scheme",
			content:    "VMESS://eyJhZGQiOiIxLjEuMS4xIn0=\n",
			expectKind: "sub",
			wantReason: "",
		},
		{
			name:       "502 bad gateway signature",
			content:    "502 Bad Gateway\nnginx/1.18.0\n",
			expectKind: "sub",
			wantReason: ReasonErrorPage,
		},
		{
			name:       "subscription not found signature",
			content:    "Error: Subscription not found for user 12345\n",
			expectKind: "sub",
			wantReason: ReasonErrorPage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, err := ValidateContent([]byte(tt.content), tt.expectKind)
			if tt.wantReason == "" {
				if err != nil || reason != "" {
					t.Errorf("expected valid, got reason=%q, err=%v", reason, err)
				}
			} else {
				if reason != tt.wantReason {
					t.Errorf("expected reason %q, got %q (err: %v)", tt.wantReason, reason, err)
				}
			}
		})
	}
}

func TestValidateYAMLStructure_ValidMapping(t *testing.T) {
	content := "proxies:\n  - name: test-node\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"
	reason, err := ValidateContent([]byte(content), "yaml")
	if err != nil || reason != "" {
		t.Fatalf("expected valid YAML mapping, got reason=%q, err=%v", reason, err)
	}
}

func TestValidateYAMLStructure_ValidSequence(t *testing.T) {
	content := "- name: node1\n  server: 1.1.1.1\n- name: node2\n  server: 2.2.2.2\n"
	reason, err := ValidateContent([]byte(content), "yaml")
	if err != nil || reason != "" {
		t.Fatalf("expected valid YAML sequence, got reason=%q, err=%v", reason, err)
	}
}

func TestValidateYAMLStructure_ScalarReject(t *testing.T) {
	scalars := []string{
		"Just a normal plain text sentence",
		"Hello world this is not a map",
		"DOMAIN-SUFFIX,google.com,PROXY",
		"123456789",
		"true",
	}
	for _, s := range scalars {
		reason, err := ValidateContent([]byte(s), "yaml")
		if reason != ReasonBadStructure || err == nil {
			t.Errorf("expected scalar %q to be rejected as bad-structure, got reason=%q, err=%v", s, reason, err)
		}
	}
}

func TestValidateYAMLStructure_CorruptedReject(t *testing.T) {
	corrupted := []string{
		"proxies:\n  - name: [broken syntax",
		"key: : invalid",
		"--- \n [unclosed bracket",
	}
	for _, c := range corrupted {
		reason, err := ValidateContent([]byte(c), "yaml")
		if reason != ReasonBadStructure || err == nil {
			t.Errorf("expected corrupted YAML %q to be rejected as bad-structure, got reason=%q, err=%v", c, reason, err)
		}
	}
}

func TestValidateBase64Sub_Valid(t *testing.T) {
	// Base64 encoded ss:// and vmess:// nodes
	rawLinks := "ss://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjgzODg=#Node1\nvmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6NDQzfQ==#Node2\n"
	b64Encoded := "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemNFRXhMakV1TVM0eE9qZ3pPRDAjTm9kZTEKdm1lc3M6Ly9leUpoWkdRaU9pSXhMakV1TVM0eElpd2ljRzl5ZENJNk5EUXpmUT09I05vZGUyCg=="

	reason, err := ValidateContent([]byte(b64Encoded), "base64")
	if err != nil || reason != "" {
		t.Fatalf("expected valid base64 sub, got reason=%q, err=%v", reason, err)
	}

	// Also test rawLinks with expectKind="base64"
	reason, err = ValidateContent([]byte(rawLinks), "base64")
	if err != nil || reason != "" {
		t.Fatalf("expected valid raw share links for base64, got reason=%q, err=%v", reason, err)
	}

	// Also test Base64-wrapped YAML
	yamlContent := "proxies:\n  - name: node1\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"
	b64YamlReal := "cHJveGllczoKICAtIG5hbWU6IG5vZGUxCiAgICB0eXBlOiBzc1xuICAgIHNlcnZlcjogMS4xLjEuMQogICAgcG9ydDogODM4OAo="
	_ = b64YamlReal
	encodedYAML := base64.StdEncoding.EncodeToString([]byte(yamlContent))
	reason, err = ValidateContent([]byte(encodedYAML), "base64")
	if err != nil || reason != "" {
		t.Fatalf("expected valid base64-wrapped yaml sub, got reason=%q, err=%v", reason, err)
	}
}

func TestValidateBase64Sub_RejectPlainText(t *testing.T) {
	plainTexts := []string{
		"Subscription token has expired or is invalid",
		"Service temporarily unavailable please retry later",
		"Account traffic quota has been completely used up",
	}

	for _, text := range plainTexts {
		reason, err := ValidateContent([]byte(text), "base64")
		if reason != ReasonBadStructure || err == nil {
			t.Errorf("expected plain text %q to be rejected as bad-structure, got reason=%q, err=%v", text, reason, err)
		}
	}
}

func TestValidateSub_Combined(t *testing.T) {
	validYAML := "proxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n"
	validB64 := "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0dGemNFRXhMakV1TVM0eE9qZ3pPRDAjTm9kZTEK"
	invalidText := "Subscription has expired"

	// 1. Valid YAML passes
	if reason, err := ValidateContent([]byte(validYAML), "sub"); err != nil || reason != "" {
		t.Errorf("expected YAML to pass sub, got %q, %v", reason, err)
	}

	// 2. Valid Base64 passes
	if reason, err := ValidateContent([]byte(validB64), "sub"); err != nil || reason != "" {
		t.Errorf("expected Base64 to pass sub, got %q, %v", reason, err)
	}

	// 3. Invalid text fails
	if reason, err := ValidateContent([]byte(invalidText), "sub"); reason != ReasonBadStructure || err == nil {
		t.Errorf("expected invalid text to fail sub, got %q, %v", reason, err)
	}

	// 4. Test "base64|yaml" and "yaml|base64"
	if reason, err := ValidateContent([]byte(validYAML), "base64|yaml"); err != nil || reason != "" {
		t.Errorf("expected YAML to pass base64|yaml, got %q, %v", reason, err)
	}
	if reason, err := ValidateContent([]byte(validB64), "yaml|base64"); err != nil || reason != "" {
		t.Errorf("expected Base64 to pass yaml|base64, got %q, %v", reason, err)
	}
}
