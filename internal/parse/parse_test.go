package parse

import (
	"testing"
)

func TestDetect(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected string
	}{
		{
			name:     "valid ruleset",
			content:  "# comment\nDOMAIN-SUFFIX,google.com\nDOMAIN,example.com,REJECT\n",
			expected: "ruleset",
		},
		{
			name:     "valid clash with proxies",
			content:  "port: 7890\nproxies:\n  - name: test\n    type: ss\n    server: 1.1.1.1\n    port: 8388\n",
			expected: "clash",
		},
		{
			name:     "valid clash with proxy-providers",
			content:  "proxy-providers:\n  provider1:\n    type: http\n    url: https://example.com\n",
			expected: "clash",
		},
		{
			name:     "valid sing-box with outbounds",
			content:  "outbounds:\n  - type: ss\n    server: 1.1.1.1\n",
			expected: "yaml",
		},
		{
			name:     "valid surge with [Proxy]",
			content:  "[General]\nloglevel = notify\n[Proxy]\nNode1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm\n",
			expected: "surge",
		},
		{
			name:     "valid base64 with share protocols",
			content:  "vmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6IjQ0MyJ9\nss://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjgzODg=\n",
			expected: "base64",
		},
		{
			name:     "valid base64 encoded block",
			content:  "dm1lc3M6Ly9leUpoWkdRaU9pSXhMakV1TVM0eElpd2ljRzl5ZENJNmI0NDNKOX0K",
			expected: "base64",
		},
		{
			name:     "valid adguard filter",
			content:  "! Title: AdBlock\n@@||apple.com^$important\n||tracking.com^$third-party\n||ads.example.com^\n",
			expected: "adguard",
		},
		{
			name: "ambiguity clash over ruleset",
			// If a clash config contains rule keywords, it should still be detected as clash
			content:  "proxies:\n  - name: ss1\n    type: ss\nrules:\n  - DOMAIN-SUFFIX,google.com,PROXY\n",
			expected: "clash",
		},
		{
			name: "ambiguity surge over ruleset",
			// If a surge profile contains [Rule] DOMAIN, it should still be detected as surge due to [Proxy]
			content:  "[Proxy]\nNode1 = direct\n[Rule]\nDOMAIN,google.com,DIRECT\n",
			expected: "surge",
		},
		{
			name:     "unknown empty or comment only",
			content:  "# just comments\n# no rules\n",
			expected: "",
		},
		{
			name:     "unknown random text",
			content:  "this is completely unstructured plain text with no rules or proxies",
			expected: "",
		},
		{
			name:     "plain error text not detected as base64",
			content:  "Subscription expired or token is invalid",
			expected: "",
		},
		{
			name:     "ruleset with clash keyword in comment not detected as clash",
			content:  "# proxies: none\n# proxy-providers: none\nDOMAIN,google.com\nDOMAIN,github.com\n",
			expected: "ruleset",
		},
		{
			name:     "ruleset with surge keyword in comment not detected as surge",
			content:  "# [Proxy] comment\nDOMAIN,google.com\nDOMAIN,github.com\n",
			expected: "ruleset",
		},
		{
			name:     "ruleset with singbox keyword in comment not detected as yaml",
			content:  "# outbounds: direct\nDOMAIN,google.com\nDOMAIN,github.com\n",
			expected: "ruleset",
		},
		{
			name:     "base64 with uppercase scheme",
			content:  "VMESS://eyJhZGQiOiIxLjEuMS4xIn0=\nSS://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjgzODg=\n",
			expected: "base64",
		},
		{
			name:     "adguard hosts syntax detected as adguard",
			content:  "! Title: Hosts\n0.0.0.0 ad.example.com\n127.0.0.1 tracker.com\n",
			expected: "adguard",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Detect([]byte(tt.content))
			if got != tt.expected {
				t.Errorf("Detect() = %q, expected %q", got, tt.expected)
			}
		})
	}
}
