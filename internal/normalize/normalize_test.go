package normalize

import (
	"reflect"
	"regexp"
	"testing"
)

func TestTable(t *testing.T) {
	tests := []struct {
		input    string
		action   string
		expected string // empty means discarded
	}{
		// 1. .x.com / +.x.com -> DOMAIN-SUFFIX,x.com
		{input: ".example.com", action: "DIRECT", expected: "DOMAIN-SUFFIX,example.com,DIRECT"},
		{input: "+.example.com", action: "REJECT", expected: "DOMAIN-SUFFIX,example.com,REJECT"},

		// 2. full:x.com / naked domain x.com -> DOMAIN,x.com
		{input: "full:example.com", action: "DIRECT", expected: "DOMAIN,example.com,DIRECT"},
		{input: "example.com", action: "DIRECT", expected: "DOMAIN,example.com,DIRECT"},

		// 3. HOST,x / HOST-SUFFIX,x -> DOMAIN,x / DOMAIN-SUFFIX,x
		{input: "HOST,example.com", action: "REJECT", expected: "DOMAIN,example.com,REJECT"},
		{input: "HOST-SUFFIX,example.com", action: "REJECT", expected: "DOMAIN-SUFFIX,example.com,REJECT"},

		// 4. HOST-WILDCARD,*.x -> DOMAIN-SUFFIX,x
		{input: "HOST-WILDCARD,*.example.com", action: "DIRECT", expected: "DOMAIN-SUFFIX,example.com,DIRECT"},

		// 5. IP-CIDR6,x -> IP6-CIDR,x (with action and colons preserved)
		{input: "IP-CIDR6,2400:3200::/32", action: "DIRECT", expected: "IP6-CIDR,2400:3200::/32,DIRECT"},

		// 6. Standard types preserved as-is
		{input: "DOMAIN,example.com", action: "REJECT", expected: "DOMAIN,example.com,REJECT"},
		{input: "DOMAIN-SUFFIX,example.com", action: "REJECT", expected: "DOMAIN-SUFFIX,example.com,REJECT"},
		{input: "DOMAIN-KEYWORD,google", action: "PROXY", expected: "DOMAIN-KEYWORD,google,PROXY"},
		{input: "PROCESS-NAME,curl", action: "DIRECT", expected: "PROCESS-NAME,curl,DIRECT"},
		{input: "USER-AGENT,curl*", action: "DIRECT", expected: "USER-AGENT,curl*,DIRECT"},
		{input: "IP-CIDR,192.168.1.0/24", action: "DIRECT", expected: "IP-CIDR,192.168.1.0/24,DIRECT"},
		{input: "IP-ASN,13335", action: "DIRECT", expected: "IP-ASN,13335,DIRECT"},
		{input: "GEOIP,CN", action: "DIRECT", expected: "GEOIP,CN,DIRECT"},

		// 7. NOT / OR / AND logic rules returned as-is (no type mapping, no action injection)
		{input: "AND,((DOMAIN,example.com),(IP-CIDR,1.1.1.1/32))", action: "REJECT", expected: "AND,((DOMAIN,example.com),(IP-CIDR,1.1.1.1/32))"},
		{input: "OR,((DOMAIN,a.com),(DOMAIN,b.com))", action: "DIRECT", expected: "OR,((DOMAIN,a.com),(DOMAIN,b.com))"},
		{input: "NOT,((DOMAIN,c.com))", action: "DIRECT", expected: "NOT,((DOMAIN,c.com))"},

		// 8. Third field handling and no-resolve placement
		{input: "IP-CIDR,1.1.1.1/32,no-resolve", action: "REJECT", expected: "IP-CIDR,1.1.1.1/32,REJECT,no-resolve"},
		{input: "IP-CIDR,1.1.1.1/32,DIRECT,no-resolve", action: "REJECT", expected: "IP-CIDR,1.1.1.1/32,REJECT,no-resolve"},
		{input: "DOMAIN,example.com,DIRECT", action: "REJECT", expected: "DOMAIN,example.com,REJECT"},

		// 9. Lines with <, >, or \ are discarded
		{input: "DOMAIN,example<test>.com", action: "DIRECT", expected: ""},
		{input: "DOMAIN,example\\escape.com", action: "DIRECT", expected: ""},

		// Invalid lines / types discarded
		{input: "This is a random sentence not a domain", action: "DIRECT", expected: ""},
		{input: "UNKNOWN-TYPE,payload.com", action: "DIRECT", expected: ""},

		// Comments stripping
		{input: "DOMAIN,example.com # inline comment", action: "DIRECT", expected: "DOMAIN,example.com,DIRECT"},
		{input: "DOMAIN,example.com // inline slash comment", action: "DIRECT", expected: "DOMAIN,example.com,DIRECT"},
		{input: "# full comment", action: "DIRECT", expected: ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			rule, ok := ParseAndNormalizeLine(tt.input, tt.action)
			if tt.expected == "" {
				if ok {
					t.Errorf("expected line to be discarded, got %q", rule.FormatRuleset(tt.action))
				}
			} else {
				if !ok {
					t.Fatalf("expected line to be kept, but was discarded")
				}
				got := rule.FormatRuleset(tt.action)
				if got != tt.expected {
					t.Errorf("expected %q, got %q", tt.expected, got)
				}
			}
		})
	}
}

func TestDedupePerTarget(t *testing.T) {
	inputLines := []string{
		"DOMAIN,google.com",
		"DOMAIN-SUFFIX,apple.com",
		"DOMAIN,google.com", // duplicate
		"DOMAIN,baidu.com",
		"DOMAIN-SUFFIX,apple.com", // duplicate
	}

	rules, discardedCount := NormalizeLines(inputLines, "REJECT", nil, nil)
	if discardedCount != 0 {
		t.Errorf("expected 0 discarded invalid lines, got %d", discardedCount)
	}

	var results []string
	for _, r := range rules {
		results = append(results, r.FormatRuleset("REJECT"))
	}

	expected := []string{
		"DOMAIN,google.com,REJECT",
		"DOMAIN-SUFFIX,apple.com,REJECT",
		"DOMAIN,baidu.com,REJECT",
	}

	if !reflect.DeepEqual(results, expected) {
		t.Errorf("expected deduped result %v, got %v", expected, results)
	}
}

func TestExcludeRegex(t *testing.T) {
	inputLines := []string{
		"DOMAIN,google.com",
		"DOMAIN,yandex.ru",
		"DOMAIN-SUFFIX,volcengine.com",
		"DOMAIN,apple.com",
	}

	excludeRegex := []*regexp.Regexp{
		regexp.MustCompile(`yandex\.ru`),
		regexp.MustCompile(`volcengine`),
	}

	rules, _ := NormalizeLines(inputLines, "DIRECT", excludeRegex, nil)

	var results []string
	for _, r := range rules {
		results = append(results, r.Payload)
	}

	expected := []string{"google.com", "apple.com"}
	if !reflect.DeepEqual(results, expected) {
		t.Errorf("expected %v after exclude, got %v", expected, results)
	}
}

func TestSkipTypes(t *testing.T) {
	inputLines := []string{
		"DOMAIN,google.com",
		"DOMAIN-SUFFIX,apple.com",
		"IP-CIDR,1.1.1.1/32",
		"USER-AGENT,curl*",
	}

	skipTypes := []string{"DOMAIN", "DOMAIN-SUFFIX"}
	rules, _ := NormalizeLines(inputLines, "DIRECT", nil, skipTypes)

	var results []string
	for _, r := range rules {
		results = append(results, r.Type)
	}

	expected := []string{"IP-CIDR", "USER-AGENT"}
	if !reflect.DeepEqual(results, expected) {
		t.Errorf("expected types %v, got %v", expected, results)
	}
}
