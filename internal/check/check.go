package check

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/zapsaang/rule-smith/internal/normalize"
)

const (
	ReasonEmpty        = "empty"
	ReasonErrorPage    = "error-page"
	ReasonBadStructure = "bad-structure"
)

var (
	errorSignatures = []string{
		"<!doctype html",
		"<html",
		"</html>",
		"<body",
		"<script",
		`{"error"`,
		`"error":`,
		"just a moment...",
		"cf-mitigated",
		"access denied",
		"订阅已过期",
		"流量已用尽",
		"请开启 javascript",
		"attention required!",
	}

	shareProtocols = []string{
		"vmess://",
		"vless://",
		"ss://",
		"ssr://",
		"trojan://",
		"hysteria://",
		"hysteria2://",
		"hy2://",
		"tuic://",
	}
)

// ValidateContent performs the 3 hard checks:
// 1. empty check
// 2. error page signature check
// 3. structural check based on expectKind
func ValidateContent(data []byte, expectKind string) (string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return ReasonEmpty, fmt.Errorf("content is empty")
	}

	lower := strings.ToLower(string(trimmed))
	for _, sig := range errorSignatures {
		if strings.Contains(lower, sig) {
			return ReasonErrorPage, fmt.Errorf("matched error page signature: %q", sig)
		}
	}

	if expectKind == "" || expectKind == "auto" {
		return "", nil
	}

	if !checkStructure(string(trimmed), expectKind) {
		return ReasonBadStructure, fmt.Errorf("content does not match expected structure for kind %q", expectKind)
	}

	return "", nil
}

func checkStructure(content, expectKind string) bool {
	switch strings.ToLower(expectKind) {
	case "ruleset":
		return validateRulesetStructure(content)
	case "clash":
		return validateClashStructure(content)
	case "surge":
		return validateSurgeStructure(content)
	case "base64":
		return validateBase64Structure(content)
	case "adguard":
		return validateAdguardStructure(content)
	default:
		// Unknown kind defaults to ruleset structure check
		return validateRulesetStructure(content)
	}
}

func validateRulesetStructure(content string) bool {
	lines := strings.Split(content, "\n")
	validRules := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if _, ok := normalize.ParseAndNormalizeLine(line, ""); ok {
			validRules++
		}
	}
	return validRules > 0
}

func validateAdguardStructure(content string) bool {
	lines := strings.Split(content, "\n")
	validRules := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "@@") || strings.HasPrefix(line, "||") || strings.HasPrefix(line, "|") ||
			strings.Contains(line, "$important") || strings.Contains(line, "$third-party") ||
			strings.HasSuffix(line, "^") || strings.Contains(line, "^$") {
			validRules++
			continue
		}
		if strings.HasPrefix(line, "0.0.0.0 ") || strings.HasPrefix(line, "127.0.0.1 ") {
			validRules++
			continue
		}
	}
	return validRules > 0
}

func validateClashStructure(content string) bool {
	hasProxies := strings.Contains(content, "proxies:") || strings.Contains(content, "proxy-providers:")
	return hasProxies
}

func validateSurgeStructure(content string) bool {
	return strings.Contains(content, "[Proxy]")
}

func validateBase64Structure(content string) bool {
	for _, proto := range shareProtocols {
		if strings.Contains(content, proto) {
			return true
		}
	}

	clean := regexp.MustCompile(`\s+`).ReplaceAllString(content, "")
	if len(clean) == 0 {
		return false
	}

	// Try standard base64 decoding
	if dec, err := base64.StdEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
		return true
	}
	// Try raw std
	if dec, err := base64.RawStdEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
		return true
	}
	// Try URL encoding
	if dec, err := base64.URLEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
		return true
	}
	if dec, err := base64.RawURLEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
		return true
	}

	return false
}
