package check

import (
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
