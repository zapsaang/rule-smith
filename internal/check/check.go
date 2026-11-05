package check

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/zapsaang/rule-smith/internal/normalize"
	"gopkg.in/yaml.v3"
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
		`{"message"`,
		`"message":`,
		`{"msg"`,
		`"msg":`,
		`{"detail"`,
		`"detail":`,
		`"error_code":`,
		"just a moment...",
		"cf-mitigated",
		"access denied",
		"token not found",
		"token is invalid",
		"订阅已过期",
		"流量已用尽",
		"请开启 javascript",
		"attention required!",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway time-out",
		"504 gateway timeout",
		"404 not found",
		"subscription not found",
		"user not found",
		"subscription expired",
		"invalid token",
		"rate limit exceeded",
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
		"snell://",
		"wireguard://",
		"wg://",
		"socks5://",
		"socks://",
	}

	yamlSubKeywords = []string{
		"proxies",
		"proxy-providers",
		"outbounds",
		"nodes",
		"servers",
		"payload",
	}

	whitespacePattern = regexp.MustCompile(`\s+`)
)

// ValidateContent performs the 3 hard checks:
// 1. empty check
// 2. error page signature check
// 3. structural check based on expectKind
func ValidateContent(data []byte, expectKind string) (string, error) {
	trimmed := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return ReasonEmpty, fmt.Errorf("content is empty")
	}

	lower := strings.ToLower(string(trimmed))
	for _, sig := range errorSignatures {
		if strings.Contains(lower, sig) {
			return ReasonErrorPage, fmt.Errorf("matched error page signature: %q", sig)
		}
	}

	normalizedKind := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(expectKind)), " ", "")
	if normalizedKind == "" || normalizedKind == "auto" {
		return "", nil
	}

	if !checkStructure(string(trimmed), normalizedKind) {
		return ReasonBadStructure, fmt.Errorf("content does not match expected structure for kind %q", expectKind)
	}

	return "", nil
}

func checkStructure(content, expectKind string) bool {
	kind := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(expectKind)), " ", "")
	switch kind {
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
	case "yaml":
		return validateYAMLStructure(content)
	case "sub", "base64|yaml", "yaml|base64":
		return validateSubStructure(content)
	default:
		// Unknown kind defaults to ruleset structure check
		return validateRulesetStructure(content)
	}
}

func validateYAMLStructure(content string) bool {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(content), &node); err != nil {
		return false
	}
	if len(node.Content) == 0 {
		return false
	}
	top := node.Content[0]
	return (top.Kind == yaml.MappingNode || top.Kind == yaml.SequenceNode) && len(top.Content) > 0
}

func isYAMLSub(content string) bool {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(content), &node); err != nil {
		return false
	}
	if len(node.Content) == 0 {
		return false
	}
	top := node.Content[0]
	if top.Kind == yaml.MappingNode && len(top.Content) > 0 {
		for i := 0; i < len(top.Content); i += 2 {
			k := strings.ToLower(top.Content[i].Value)
			for _, kw := range yamlSubKeywords {
				if k == kw {
					if i+1 < len(top.Content) {
						val := top.Content[i+1]
						if val.Tag == "!!null" || val.Value == "null" || val.Value == "~" {
							continue
						}
						if (val.Kind == yaml.SequenceNode || val.Kind == yaml.MappingNode) && len(val.Content) == 0 {
							continue
						}
						return true
					}
				}
			}
		}
		return false
	}
	if top.Kind == yaml.SequenceNode && len(top.Content) > 0 {
		first := top.Content[0]
		return first.Kind == yaml.MappingNode && len(first.Content) > 0
	}
	return false
}

func validateSubStructure(content string) bool {
	if isYAMLSub(content) {
		return true
	}
	if validateBase64Structure(content) {
		return true
	}
	return false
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
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(content), &node); err != nil {
		return false
	}
	if len(node.Content) == 0 {
		return false
	}
	top := node.Content[0]
	if top.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(top.Content); i += 2 {
		k := strings.ToLower(top.Content[i].Value)
		if k == "proxies" || k == "proxy-providers" {
			if i+1 < len(top.Content) {
				val := top.Content[i+1]
				if val.Tag == "!!null" || val.Value == "null" || val.Value == "~" {
					continue
				}
				if (val.Kind == yaml.SequenceNode || val.Kind == yaml.MappingNode) && len(val.Content) == 0 {
					continue
				}
				return true
			}
		}
	}
	return false
}

func validateSurgeStructure(content string) bool {
	lines := strings.Split(content, "\n")
	inProxySection := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.EqualFold(line, "[Proxy]") {
			inProxySection = true
			continue
		}
		if inProxySection {
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				inProxySection = false
				continue
			}
			if strings.Contains(line, "=") {
				return true
			}
		}
	}
	return false
}

func hasShareProtocolPrefix(text string) bool {
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		lowerLine := strings.ToLower(line)
		for _, proto := range shareProtocols {
			if strings.HasPrefix(lowerLine, proto) {
				return true
			}
		}
	}
	return false
}

func validateBase64Structure(content string) bool {
	if hasShareProtocolPrefix(content) {
		return true
	}

	clean := whitespacePattern.ReplaceAllString(content, "")
	clean = strings.TrimPrefix(clean, "\xef\xbb\xbf")
	if len(clean) < 16 {
		return false
	}

	decodeCandidates := []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	}

	for _, decode := range decodeCandidates {
		dec, err := decode(clean)
		if err == nil && len(dec) > 0 {
			if utf8.Valid(dec) {
				decodedStr := string(dec)
				if hasShareProtocolPrefix(decodedStr) || isYAMLSub(decodedStr) {
					return true
				}
			}
		}
	}

	return false
}
