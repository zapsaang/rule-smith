package render

import (
	"strings"
	"testing"

	"github.com/zapsaang/rule-smith/internal/normalize"
)

func TestCopyPassthrough(t *testing.T) {
	input := []byte("any raw bytes \x00\x01\x02 \r\n special text\n")
	out := RenderCopy(input)
	if string(out) != string(input) {
		t.Errorf("expected verbatim copy, got %q", string(out))
	}
}

func TestRulesetRenderer(t *testing.T) {
	rules := []*normalize.Rule{
		{Type: "DOMAIN", Payload: "google.com"},
		{Type: "DOMAIN-SUFFIX", Payload: "apple.com"},
		{Type: "IP-CIDR", Payload: "1.1.1.1/32", NoResolve: true},
	}

	out := RenderRuleset(rules, "REJECT")
	expected := "DOMAIN,google.com,REJECT\nDOMAIN-SUFFIX,apple.com,REJECT\nIP-CIDR,1.1.1.1/32,REJECT,no-resolve\n"
	if string(out) != expected {
		t.Errorf("expected:\n%s\ngot:\n%s", expected, string(out))
	}
}

func TestClashProviderRenderer(t *testing.T) {
	rules := []*normalize.Rule{
		{Type: "DOMAIN", Payload: "google.com"},
		{Type: "DOMAIN-SUFFIX", Payload: "apple.com"},
		{Type: "IP-CIDR", Payload: "1.1.1.1/32", NoResolve: true},
	}

	out := RenderClashProvider(rules)
	expected := "payload:\n  - 'DOMAIN,google.com'\n  - 'DOMAIN-SUFFIX,apple.com'\n  - 'IP-CIDR,1.1.1.1/32,no-resolve'\n"
	if string(out) != expected {
		t.Errorf("expected:\n%s\ngot:\n%s", expected, string(out))
	}
}

func TestDomainsetRenderer(t *testing.T) {
	rules := []*normalize.Rule{
		{Type: "DOMAIN", Payload: "google.com"},
		{Type: "DOMAIN-SUFFIX", Payload: "apple.com"},
		{Type: "IP-CIDR", Payload: "1.1.1.1/32"}, // Should be omitted from domainset
	}

	out := RenderDomainset(rules)
	expected := "google.com\n.apple.com\n"
	if string(out) != expected {
		t.Errorf("expected:\n%s\ngot:\n%s", expected, string(out))
	}
}

func TestAdguardRenderer(t *testing.T) {
	rules := []*normalize.Rule{
		{Type: "DOMAIN", Payload: "ad.example.com"},
		{Type: "DOMAIN-SUFFIX", Payload: "tracking.com"},
		{Raw: "||modifier.com^$third-party", IsLogic: false, Payload: "modifier.com^$third-party"},
	}

	excludeList := []string{
		"apple.com",
		"bytedance.net",
	}

	out := RenderAdguard(rules, excludeList)
	outStr := string(out)

	// Check that important exceptions come first
	if !strings.Contains(outStr, "@@||apple.com^$important") {
		t.Errorf("expected @@||apple.com^$important in output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "@@||bytedance.net^$important") {
		t.Errorf("expected @@||bytedance.net^$important in output, got:\n%s", outStr)
	}

	// Check rule conversions
	if !strings.Contains(outStr, "||ad.example.com^") {
		t.Errorf("expected ||ad.example.com^ in output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "||tracking.com^") {
		t.Errorf("expected ||tracking.com^ in output, got:\n%s", outStr)
	}

	// Check modifier retention (Difference #4)
	if !strings.Contains(outStr, "||modifier.com^$third-party") {
		t.Errorf("expected modifier preserved, got:\n%s", outStr)
	}
}
